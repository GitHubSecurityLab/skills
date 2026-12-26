# Jazzer.js coverage

Jest `it.fuzz` tests: see `jest.md`, "Coverage", which points back here
for the export and the state-leak check.

Jazzer.js reports coverage through Istanbul. Coverage instrumentation
slows fuzzing, so it's only used for replays. `L`, `F`, `H` and `P` are as
in `run.md` next to this file.

## CLI targets

1. **Replay** the corpus with coverage:
   <!-- ci: js-cli-cov-replay -->
   ```sh
   $L start --id cov-$H-<n> --harness $H --timeout <timeout_s> --env PATH="$RUN_PATH" -- \
     "$P/node_modules/.bin/jazzer" "$P/<target_file>" "$F/corpus/$H" \
     --timeout=<input_timeout_ms> --mode=regression --coverage --coverageReporters=json \
     --coverageDirectory="{run}/raw" -- -rss_limit_mb=<memory_mb> -artifact_prefix="{run}/artifacts/copy-{copy}/"
   ```
   - `--mode=regression` runs every input once. More corpus directories go
     after the first.
   - **A finding stops it** with a partial report. A timeout or a native
     abort loses the report. Either way, the finding file names the
     input, and the finding is a blocking bug. Replay a copy of the
     corpus without that input, and mark the snapshot partial until the
     bug is fixed.
2. **Export** Istanbul's JSON report to lcov (reads files only).
   Istanbul's own lcov report doesn't say where a function ends, which
   `gaps` and `show` need:
   <!-- ci: js-cov-export -->
   ```sh
   R="$F/runs/cov-$H-<n>"; mkdir -p "$F/coverage/$H"
   python3 "$F/bin/coverage.py" merge "$R/raw/coverage-final.json" --root "$F/../.." \
     -o "$F/coverage/$H/r<round>.lcov"
   ```
   - Istanbul names class methods, object methods and arrow functions
     `(anonymous_<n>)`. `gaps` lists them under that name, and
     `show --function '(anonymous_<n>)'` shows one.

**Exact subset** (`reach.py`, the gate's state-leak check): to run
exactly the inputs in `{files}`, use step 1's command with `{files}`
instead of the corpus directories.

**Inputs that reach a line**: `reach.py` finds them, for targeted inputs
(`fuzz-coverage`'s corpus.md):

<!-- ci: js-cli-reach -->
```sh
python3 "$F/bin/reach.py" --harness $H --corpus "$F/corpus/$H" --file <file> --line <line> \
  --env PATH="$RUN_PATH" --timeout <timeout_s> \
  --replay "'$P/node_modules/.bin/jazzer' '$P/<target_file>' {files} --timeout=<input_timeout_ms> --mode=regression --coverage --coverageReporters=json --coverageDirectory={out} -- -rss_limit_mb=<memory_mb>" \
  --export "python3 '$F/bin/coverage.py' merge {out}/coverage-final.json --root '$F/../..' -o {lcov}"
```

**The gate's state-leak check** is the block below, for `fuzz-harness`'s
gate.md, "No state leaking between inputs". It replays a sample in one
process, then each input of the sample in a fresh process:

<!-- ci: js-cli-leak-check -->
```sh
G="$F/runs/gate-$H-<n>"; S="$G/sample"; mkdir -p "$S" "$F/coverage/$H"; ok=1
rm -f "$F/coverage/$H/gate-one.lcov" "$F/coverage/$H/gate-fresh.lcov"
find "$F/corpus/$H" -type f -size +0c | sort -R | awk 'NR <= <sample_size>' | while IFS= read -r f; do i=$((i+1)); cp "$f" "$S/$i-${f##*/}"; done
for side in one fresh; do
  $L start --id "gate-$H-<n>-$side" --harness $H --timeout <timeout_s> --env PATH="$RUN_PATH" -- sh -c '
      jazzer=$1 target=$2 run=$3 side=$4; shift 4; i=0
      j() { "$jazzer" "$target" "$@" --timeout=<input_timeout_ms> --mode=regression --coverage \
        --coverageReporters=json --coverageDirectory="$run/raw-$i" -- -rss_limit_mb=<memory_mb>; }
      if [ "$side" = one ]; then j "$@"; exit; fi
      for f; do i=$((i+1)); j "$f" || exit; done' sh "$P/node_modules/.bin/jazzer" "$P/<target_file>" "{run}" "$side" "$S"/* > /dev/null ||
    { echo "inconclusive: the $side side didn't finish (status $?, log $F/runs/gate-$H-<n>-$side/copy-0/log)"; ok=0; break; }
  python3 "$F/bin/coverage.py" merge "$F/runs/gate-$H-<n>-$side"/raw-*/coverage-final.json --root "$F/../.." \
    -o "$F/coverage/$H/gate-$side.lcov"
done
[ $ok = 1 ] && python3 "$F/bin/coverage.py" overlap "$F/coverage/$H/gate-one.lcov" "$F/coverage/$H/gate-fresh.lcov" \
  --counts --processes $(ls "$S" | wc -l) --root .
```

## Combining harnesses

For Jest fuzz tests, use `jest.md`, "Combining harnesses", instead.

Istanbul reports only the files that a harness loads. This command merges
the harnesses' snapshots, and adds the other production files, as
uncovered. It takes the list of production files from
`coverage/project.scope`. If that file is missing, write it first
(`fuzz-campaign`'s ledger.md, "Define the project scope"). `<snapshots>`
are each harness's latest `r<round>.lcov`:

<!-- ci: js-cov-combine -->
```sh
mkdir -p "$F/coverage/merged"
python3 "$F/bin/coverage.py" merge <snapshots> --unloaded "$F/coverage/project.scope" --package "$P" \
  --root "$F/../.." -o "$F/coverage/merged/<n>.lcov"
```

## TypeScript

lcov names the compiled files (`.seclab/fuzz/build/ts/src/<file>.js`,
`build.md`), even with source maps. The project scope, scope files, sinks
and `reach.py` use those paths and their line numbers. The target file's
reasons name the `.ts` files.
