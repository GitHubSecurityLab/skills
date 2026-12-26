# Running C/C++ fuzzers

Every run goes through `launcher.py` (`fuzz-harness`'s runs.md explains `F`,
`L` and placeholders like `{run}`), and every command starts with
`. .seclab/fuzz/env.sh; H=<harness>;`. Build before the run, and run the
built binary directly. Never `bazel run` through the launcher: Bazel's
server and cache live in the real `HOME`.

## Settings to flags

| Setting | libFuzzer | AFL++ | FuzzTest |
|---|---|---|---|
| `memory_mb` | `-rss_limit_mb=<m>` (single allocations get the same limit) | `-m <m>` without ASan; `-m none` with ASan, plus `max_allocation_size_mb=<m>` in `ASAN_OPTIONS` | `--rss_limit_mb=<m>` (macOS: `fuzztest.md`, "Run") |
| `input_timeout_s` | `-timeout=<s>` | `AFL_HANG_TMOUT=<s × 1000>` (milliseconds); `-t`: `aflpp.md`, "Timeouts" | `--time_limit_per_input=<s>s` |
| run time (the launcher's `--time`) | `-max_total_time=<s>` | `-V <s>` | `--fuzz_for=<s>s` |

- If the run has no duration: leave out `--time` (a spec's `"time"`) and
  the engine's time limit. The engines then run until stopped.
- If AFL++ runs ASan targets: AFL++ doesn't cap their total memory, so
  count the instances' memory against the machine's.

## Environment (`--env`)

For libFuzzer and FuzzTest, fill in this block and add it to
`.seclab/fuzz/env.sh`, below `F` and `L`. The commands below pass its
variables with `--env`:
<!-- ci: c-env -->
```sh
ASAN_OPTIONS=allocator_may_return_null=1:detect_leaks=<detect_leaks>:detect_stack_use_after_return=1:handle_abort=1:handle_segv=2:handle_sigbus=2:handle_sigtrap=1:print_scariness=1:symbolize=1
UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1:print_summary=1:symbolize=1
PATH=<llvm_bin>:$PATH
RUN_PATH=<llvm_bin>:/usr/bin:/bin
```
- `<detect_leaks>`: `1`, but `0` on macOS when the harnesses run on
  libFuzzer, which reports a false leak there (`SKILL.md`, "Pitfalls and
  shortcuts to reject"). It's also `0` in a sandbox that blocks `ptrace`
  (Codex's default sandbox): LeakSanitizer stops there with
  "LeakSanitizer has encountered a fatal error".
- `handle_segv=2:handle_sigbus=2` keep ASan's signal handlers, which
  FuzzTest would replace. A `SEGV` would then show a wrong address, and a
  stack overflow would look like a `SEGV`. If the project handles these
  signals itself, as WebAssembly and JIT runtimes do, leave both out.
- `handle_sigtrap=1` is for checks that fail with `__builtin_trap()`. On
  ARM64, libFuzzer before LLVM 22 would otherwise end there without a
  report or a crash file.
- `<llvm_bin>`: the LLVM `bin` directory (`install.md`, "Check without
  running project code"). Runs need it for `llvm-symbolizer`, and the
  shell for `llvm-profdata` and `llvm-cov`.
- The shell keeps its own `PATH` behind the LLVM directory, for build
  tools (CMake, Ninja, Meson). Runs get only `RUN_PATH`.
- If a harness has LeakSanitizer suppressions (`fuzz-triage`): its
  commands also get `--env LSAN_OPTIONS=suppressions="$F/leaks/$H.supp"`.
  A long run passes a copy of the file in its run directory instead.
  Reproductions run without the suppressions.
- If the engine is AFL++: AFL++ parses unsymbolized reports itself and
  has its own variables. They're in the run-level `env` of the spec in
  `aflpp.md` next to this file.

### Allocation limit

If a harness has an allocation limit (`fuzz-triage`, "Blocking bugs"),
each of its commands adds it right after loading `env.sh`:
`ASAN_OPTIONS="$ASAN_OPTIONS:max_allocation_size_mb=<limit>"`.
- `<limit>` is an eighth of `memory_mb`, e.g. 256 for 2048, so that
  several allocations below it still fit into `memory_mb` together.
- Larger allocations return NULL. Only C++'s plain `new`, which the
  standard containers use, ends the run instead.
- Raise the limit, but keep it below `memory_mb`, if a valid seed needs
  more or a plain `new` still ends the runs.
- Reproduce oversized allocations without the limit, and the harness's
  other findings with it.
- A crash after a failed allocation is a bug of its own: the code doesn't
  check for NULL.
- In the reproducer of such a crash (`regression.md`) and in an AFL++ spec
  (`aflpp.md`), set `max_allocation_size_mb=<limit>` and
  `allocator_may_return_null=1` instead of the values there.

## Develop runs (gate, rounds)

A develop run starts one or more copies of libFuzzer. They share the
persistent corpus: each copy writes its new inputs into it, and reads what
the others wrote.
- `<copies>`: see `fuzz-harness`'s runs.md, "Develop runs".
- `<max_len>` is the harness's input cap (target file, Harness;
  `harness.md` next to this file). Always pass it. Otherwise, libFuzzer
  guesses it from the corpus: a few imported 1 MiB files make every input
  up to 1 MiB long, and small seeds cap inputs at 4 KiB.

<!-- ci: c-develop -->
```sh
$L start --id r<round>-$H --harness $H --copies <copies> --time <run_s> --corpus "$F/corpus/$H" \
  --env ASAN_OPTIONS="$ASAN_OPTIONS" --env UBSAN_OPTIONS="$UBSAN_OPTIONS" --env PATH="$RUN_PATH" -- \
  "$F/build/libfuzzer/<binary>" -max_total_time=<run_s> -rss_limit_mb=<memory_mb> -max_len=<max_len> \
  -timeout=<input_timeout_s> -print_final_stats=1 -artifact_prefix="{run}/artifacts/copy-{copy}/" \
  -dict="$F/dict/$H.dict" "$F/corpus/$H"
```

- New inputs go into the first corpus directory.
- If there are extra seed directories: they go after the first, and
  libFuzzer only reads them.
- Each copy stops at its first finding (`crash-*`, `leak-*`, `timeout-*`,
  `oom-*`); the others continue. The next round resumes from the corpus.
- Status lines read `#<n> NEW|REDUCE|pulse|DONE cov: <edges>
  ft: <features> corp: <inputs>/<bytes> exec/s: <n> rss: <mb>`. The final
  statistics (`-print_final_stats=1`) include
  `stat::average_exec_per_sec`, `stat::new_units_added` and
  `stat::peak_rss_mb`.

## Seed replay

Before the gate run (`fuzz-harness`'s gate.md, "Replay the seeds"),
replay `$F/corpus/$H` on the `libfuzzer` ASan+UBSan build:

<!-- ci: c-seed-replay -->
```sh
$L start --id seeds-$H-<n> --harness $H --timeout <timeout_s> \
  --env ASAN_OPTIONS="$ASAN_OPTIONS" --env UBSAN_OPTIONS="$UBSAN_OPTIONS" --env PATH="$RUN_PATH" -- \
  "$F/build/libfuzzer/<binary>" -merge=1 -rss_limit_mb=<memory_mb> -max_len=<max_len> \
  -timeout=<input_timeout_s> -artifact_prefix="{run}/artifacts/copy-{copy}/" \
  "{scratch}/out" "$F/corpus/$H"
```

- `-merge=1` into the empty `{scratch}/out` replays `$F/corpus/$H`
  without changing it. It spawns one child when clean and continues past
  ASan, UBSan, abort, OOM and timeout crashes, writing each crashing
  input as a finding.
- The replay exits 0 (`finished`) even after crashes: check the result
  line's findings. A non-zero exit means startup or configuration failed.
- LeakSanitizer runs only at child exit (writing no `leak-*` artifact),
  so seed leaks appear in the log or in the gate run.
- FuzzTest harnesses: see `fuzztest.md`, "Seed replay", next to this
  file.

## Long runs

The engine depends on the system and the harness:

| Long runs on | Engine |
|---|---|
| Linux, except as below | AFL++, the mix in `aflpp.md` next to this file. If it's missing: `install.md`, "Install plan" |
| macOS; Linux if the user declined AFL++ (`decisions.md`) or it can't be installed; a harness with a libFuzzer custom mutator | libFuzzer, N copies |
| FuzzTest | N copies of the fuzz test (`fuzztest.md`) |

`<tree>` is the run's worktree, and `<tree_build>` its
`.seclab/fuzz/build` directory (`fuzz-campaign`). If the project builds
only in-tree: `build.md`, "In-tree builds".

**libFuzzer, N copies:** list the run's own corpus first and the
persistent corpus second. Every copy writes new inputs into the run's
corpus and re-reads them from there; the persistent corpus is only
read.

<!-- ci: c-long -->
```sh
$L start --prepare --id $H-long<n> --harness $H --copies <copies> --time <run_s> --tree "<tree>" \
  --env ASAN_OPTIONS="$ASAN_OPTIONS" --env UBSAN_OPTIONS="$UBSAN_OPTIONS" --env PATH="$RUN_PATH" -- \
  "<tree_build>/libfuzzer/<binary>" -max_total_time=<run_s> -rss_limit_mb=<memory_mb> -max_len=<max_len> \
  -timeout=<input_timeout_s> -print_final_stats=1 -artifact_prefix="{run}/artifacts/copy-{copy}/" \
  -dict="{run}/$H.dict" "{run}/corpus" "$F/corpus/$H"
python3 -c 'import json, sys; s = json.load(open(sys.argv[1]))
for c in s["copies"][2::3]: c["command"].insert(1, "-use_value_profile=1")
json.dump(s, open(sys.argv[1], "w"), indent=1)' "$F/runs/$H-long<n>/spec.json"
```

- Copies share inputs through libFuzzer's `-reload`, which is on by
  default and reloads about once a second. Each copy picks its own random
  seed (no `-seed`).
- Every third copy gets `-use_value_profile=1`, from the block's second
  command. The flag rewards getting closer on comparisons, so those
  copies search differently. The analysis merge keeps their inputs only
  where they add coverage.
- Each copy stops at its first finding; the others continue.
- No `-fork` or `-jobs`/`-workers`: they share one scratch directory,
  write `fuzz-<n>.log` files, and `-fork`'s exit status differs between
  macOS and Linux.
- If the run has no duration: "Settings to flags", above.

## Merging a run's corpus back (analysis, `fuzz-campaign`)

Merge on the **current** libFuzzer ASan+UBSan build, into the merge run's
own corpus. That corpus then replaces the persistent corpus
(`fuzz-campaign`). `-set_cover_merge=1` keeps the same features in fewer
inputs than `-merge=1`:

<!-- ci: c-merge -->
```sh
$L start --id merge-$H-<n> --harness $H --timeout <timeout_s> \
  --env ASAN_OPTIONS="$ASAN_OPTIONS" --env UBSAN_OPTIONS="$UBSAN_OPTIONS" --env PATH="$RUN_PATH" -- \
  "$F/build/libfuzzer/<binary>" -set_cover_merge=1 -rss_limit_mb=<memory_mb> -max_len=<max_len> \
  -timeout=<input_timeout_s> -artifact_prefix="{run}/artifacts/copy-{copy}/" \
  "{run}/corpus" "$F/corpus/$H" "$F/runs/<long_run>/corpus"
```

- A crashing input is recorded as a finding and left out of the result.
- The merge exits 0 even after crashes: read the result line's findings.
- If there's no long run (minimizing the persistent corpus alone): use
  the same command, without the long run's directory.
- If the long run was AFL++: list every instance's queue instead of the
  long run's `corpus`. The ASan build catches inputs that crash only
  under ASan:
  <!-- ci: aflpp-merge -->
  ```sh
  $L start --id merge-$H-<n> --harness $H --timeout <timeout_s> \
    --env ASAN_OPTIONS="$ASAN_OPTIONS" --env UBSAN_OPTIONS="$UBSAN_OPTIONS" --env PATH="$RUN_PATH" -- \
    "$F/build/libfuzzer/<binary>" -set_cover_merge=1 -rss_limit_mb=<memory_mb> -max_len=<max_len> \
    -timeout=<input_timeout_s> -artifact_prefix="{run}/artifacts/copy-{copy}/" \
    "{run}/corpus" "$F/corpus/$H" "$F/runs/<long_run>"/out/*/queue
  ```

## Checking a run

<!-- ci: c-check-run -->
```sh
$L status <id>                                          # states, findings, status lines
tail -n 3 .seclab/fuzz/runs/<id>/copy-0/log             # libFuzzer status
<aflpp_bin>/afl-whatsup -s .seclab/fuzz/runs/<id>/out   # AFL++ summary while it runs
```
