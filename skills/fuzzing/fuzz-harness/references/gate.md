# Harness gate

The gate shows that a harness works before it fuzzes for long: the
target is instrumented and reached, the seeds don't crash it, no state
leaks between inputs, it's fast enough, it respects the threat model,
and it leaves no stray files. Run the checks in order. If Prepare saved
the working tree, finish "No stray files" even on an early failure.

Commands here are language-neutral; the language skill gives the exact
engine and coverage commands. `<h>` is the harness id and `<id>` the
target id.

A **new harness** is one written from scratch, not an existing one being
extended, until it first passes the gate.

## Reusing a gate result

Read the harness's latest Gate row in `targets/<id>.md`, ignoring
upstreaming rows. After a shared fix, check each affected harness when
it's next needed.

A pass is **current** only if the code and build the harness uses are
unchanged. Unrelated edits don't count. Check both:
- **Project files:** for a clean recorded commit `<sha>`, check
  `git diff --no-renames --name-only <sha>..HEAD` and `git status --short`.
  A missing or unresolvable commit isn't usable. Reuse a `+uncommitted`
  row only in the same standalone request, with the same `HEAD` and
  exactly the edits that passed.
- **Local build scripts:** compare their paths and hashes with those
  recorded in the row ("Record"), including added or removed scripts.

Reuse a current `pass`. For a current `pass (light)`, follow "After a
light gate". Never carry deferred checks over to changed code.

If there's no current pass or you're unsure, rebuild and run the gate.
Run it in full when adopting a standalone harness or preparing a long run.

**Light gate:** every step except "No state leaking between inputs" and
"Respects the threat model", which examine the harness. It's for:
- a skill used on its own: `fuzz-harness`, `fuzz-coverage` on a harness
  without a gate result, or `fuzz-triage` fixing a crash;
- in a campaign, validating fixes (`fuzz-triage`'s fix.md, "Validate")
  or resuming develop rounds after a shared code change, if the latest
  row is `pass`, `pass (light)` or `fail (light)` and the comparison
  above confirms that the harness itself hasn't changed.

Every other gate is full. The harness itself includes:
- its source, helpers or custom hooks;
- its engine or test-runner configuration (e.g. `.jazzerjsrc.json`,
  `junit-platform.properties`, `jest.fuzz.config.js`, the `jest` key of
  `package.json`);
- the flags and dependencies of the fuzz variants' build. Adding a
  regression test to the project's tests doesn't count;
- a type a Jazzer typed fuzz test takes as a parameter: Jazzer fuzzes
  its new fields.

## 1. Prepare

Prepare what the checks need: seeds, builds, the working tree before the
gate run, and the corpus's coverage before fuzzing.

- Seeds and dictionary come first (seeds.md next to this file). The seeds
  are in `corpus/<h>/` (Jest: `.cifuzz-corpus/...`), with at least one
  valid input if the format has one.
- The variants are built (build.md next to this file). Pick the gate
  run's id, `gate-<h>-<n>`, with `$L next-id gate-<h>` (runs.md next to
  this file): the next item saves the working tree into the run's
  directory.
- Save the working tree's content, untracked files included, before the
  replay below, so that "No stray files" also sees files the replay
  writes. Save it into the gate run's directory, which the launcher
  accepts without a `meta.json`. Git's new objects go there too, not into
  `.git`, which Codex's sandbox makes read-only:
  <!-- ci: gate-tree-before -->
  ```sh
  G="$PWD/.seclab/fuzz/runs/gate-<h>-<n>" && O=$(cd "$(git rev-parse --git-path objects)" && pwd) &&
    mkdir -p "$G/objects" && (export GIT_INDEX_FILE="$G/tree.index" GIT_OBJECT_DIRECTORY="$G/objects" \
      GIT_ALTERNATE_OBJECT_DIRECTORIES="$O"; git add -A && git write-tree) > "$G/tree-before.txt"
  ```
- **Replay the corpus** on the coverage build, before the gate run. At a
  harness's first gate, the corpus is only the seeds; for Jazzer typed
  parameters, which have no seed files, a short develop run fills it
  first (`fuzz-java`'s harness.md). Export lcov to the
  harness's next snapshot, `coverage/<h>/r<round>.lcov` (`r0` if the
  harness has none), with the commands in the language skill's
  coverage.md. "Reaches the target" uses this snapshot. After a harness,
  build or code change, it's also the new baseline (`fuzz-coverage`,
  "Measure the action").

## 2. Reaches the target

**Valid inputs reach the core,** before any fuzzing: fuzzing could hide
a harness that feeds the input wrongly. Jazzer typed parameters are the
exception: at their first gate, Prepare's replay follows a short develop
run.

Name the target's core function from its candidate entry: the dispatch or
main loop that processes a valid input, e.g. `apply_patch`, the record
loop or a chunk handler. Prepare's replay must cover it. For a function
the coverage data doesn't name, such as a JS class method, pass
`--lines <first>-<last>` instead of `--function`:

```sh
python3 .seclab/fuzz/bin/coverage.py show .seclab/fuzz/coverage/<h>/r<round>.lcov --root . --file <core-file> --function <core-function>
```

- If valid inputs stop at the entry point or in input validation, the
  harness feeds the input wrongly: the wrong argument, a truncation, the
  wrong mode or length. Fix the harness, even if fuzzing would later find
  a way around the problem. If a crash cut Prepare's replay short before
  valid inputs reached the core function, check the crash in step 3
  ("Replay the seeds") first.

## 3. Replay the seeds

Replay the harness's corpus on the sanitizer or detector build as
the language skill's run.md, "Seed replay", says. A replay that stops
early says nothing about the remaining inputs.

If either replay reports findings, stop before "The gate run" and follow
"No crash in the gate" with the findings from both replays. Count a
finding seen by both only once.

## 4. The gate run

Fuzz for `gate_seconds` (default 60) in a launcher develop run of one
copy, with the id from Prepare. Start it as runs.md next to this file
says, with the command from the language skill's run.md. The steps below
read the run's log and statistics.

A gate that validates fixes (`fuzz-triage`'s fix.md, "Validate") fuzzes
for the longer of `gate_seconds` and the first value of `round_minutes`,
in seconds: its run is also the fixes' validation round. It doesn't count
as a coverage round (`fuzz-coverage`).

## 5. The target library is instrumented

Check the instrumentation in the target library itself, not only in the
fuzz binary: the language skill's build.md, "Instrumentation checks".

## 6. No crash in the gate

A crash during any check fails the gate. Record the failure before
handing over the findings together:
- During fix validation, return them to `fuzz-triage`'s fix.md,
  "Validate". That step handles the failure and any retry.
- Otherwise, hand them to `fuzz-triage`. Correct any `harness_bug`
  before starting target fixes (`SKILL.md`, "Gate"). A fix's validation
  gate is the retry. Use its result on return. If no validation ran,
  retry only after the blocker has been addressed.

## 7. Fast enough

Record executions per second from the gate run's final statistics. Find
the cause before long runs in two cases:
- The speed is below `min_exec_per_sec` (default 100).
- After a corpus import, or a change to the code, the build or the
  harness, the speed is less than half of the latest one before. If a
  round has counted since the last gate, that's the round's speed per
  copy. Otherwise, it's the last gate's speed. Skip gate rows without a
  speed and upstreaming rows ("Record").

Neither case is a gate failure. Look for the cause among setup per input,
logging, large inputs (a missing or raised input cap) and slow I/O.

## 8. Fuzzing gets past the seeds

Replay the corpus in the coverage build again, into the next snapshot
`r<next>`: the baseline that the inner loop's first round compares with
(`fuzz-coverage`). Compare it with Prepare's snapshot on the scope files:

<!-- ci: gate-progress -->
```sh
python3 .seclab/fuzz/bin/coverage.py summary .seclab/fuzz/coverage/<h>/r<next>.lcov --prev .seclab/fuzz/coverage/<h>/r<round>.lcov --root . --scope .seclab/fuzz/targets/<id>.scope
```

- The entry point and its callees in scope must be covered.
- For a new harness whose seeds don't already cover the scope, the
  scope's covered branches must also grow over the seeds' (`change`). If
  they don't grow, the gate fails: mutations don't get past an early check,
  such as a checksum, or a length or magic that the layout breaks.
  Diagnose the cause (`fuzz-coverage`'s diagnosis.md), fix it, and run
  the gate again.

## 9. No state leaking between inputs (a smoke check, not a proof)

Replay a sample of the corpus twice, all inputs in one process and each
input in a fresh process, and compare their coverage. The state-leak check
block in the language skill's coverage.md does all of it, as two launcher
runs:

- **Sample:** `sample_size` (default 10) non-empty inputs at random, fewer
  if the fresh replays would take more than about a minute. With fewer
  than two inputs the check doesn't apply; record that.
- **Compare hit counts** (`coverage.py overlap --counts --processes <n>`),
  without `--scope`: state often leaks in the harness itself. A line or
  branch that ran a different number of times in the two replays points
  at state leaking between inputs. Fix the harness (reset the state per input), or
  record why the difference is harmless.
- **Once per process:** code that ran once in each process gets its own
  list in `overlap`'s output, because the fresh-process replay ran it
  once per input. Setup
  such as module loading, `LLVMFuzzerInitialize` or a static table is
  harmless; record that, with the lines. Work on the input that ran only
  for the first input, such as a cache or a "parsed" flag, is a leak.
- If the harness is Java: the block compares covered sets
  (`fuzz-java`'s coverage.md).
- If a side didn't finish (the block prints `inconclusive:` with the
  side's exit status and log): the check is **inconclusive**. Status 124
  means the kill limit ended it: run the block again with a longer one
  and the next `<n>`. Otherwise the log shows the cause; an input that
  crashed or timed out is a crash in the gate (step 6).
- If `overlap` exits 1 (a side has no coverage): the check is
  **inconclusive**; the replay or the paths are broken. It isn't a pass.

## 10. Respects the threat model (checklist review)

- [ ] The input carries only attacker-controlled data, and options the
      attacker or a deployment chooses (`SKILL.md`, "Design the harness").
- [ ] The entry point is the real trust boundary.
- [ ] Documented API contracts are honoured.
- [ ] Only documented exceptions are caught (C++: no `catch (...)`; JS: a
      plain `Error` by its class, `fuzz-js`'s harness.md), and a check's
      failure is raised outside the `try` that catches them.
- [ ] Checks match the target's candidate entry; properties are guaranteed
      by the spec or docs, and each one can fail and prints its
      `PROPERTY:` line (`properties.md`).
- [ ] A configuration whose docs tell callers to bound it runs with that
      bound (`properties.md`, "The engine's caps are checks too").
- [ ] Input feeding and side effects follow
      `input-and-side-effects.md` (next to this file).

## 11. No stray files

The fuzzed code must leave no files in the working tree. Compare the
working tree with the one Prepare saved:

<!-- ci: gate-tree-after -->
```sh
G="$PWD/.seclab/fuzz/runs/gate-<h>-<n>" O=$(cd "$(git rev-parse --git-path objects)" && pwd)
(export GIT_INDEX_FILE="$G/tree.index" GIT_OBJECT_DIRECTORY="$G/objects" GIT_ALTERNATE_OBJECT_DIRECTORIES="$O"
 git add -A && git write-tree > "$G/tree-after.txt" &&
   git diff-tree -r --name-status "$(cat "$G/tree-before.txt")" "$(cat "$G/tree-after.txt")"
 s=$?; rm -rf "$G/objects" "$G/tree.index"; exit $s)
```

Each listed path is a side effect of the fuzzed code, even one that was
already changed or untracked before the gate. The only exceptions are the
engine's own output locations, which the language skill lists. Fix the
harness so these side effects go to the copy's scratch.

The block deletes the saved objects and index: with a read-only `.git`,
they hold a copy of every tracked file. Files written into directories the
project already ignores aren't visible here.

## Record

Write one row into the target file's Gate table as soon as the gate
ends, also when a check fails, and before a crash goes to `fuzz-triage`.
The harness's latest row then always tells what the harness passed and
at which commit. The row holds the date, the harness, the result, the
commit, the failed check, the core function the seeds reach, executions
per second and the state-leak check's result:
- **Result:** `pass` or `fail`, with `(light)` for the light gate and
  `(upstreaming)` for a gate in an upstreaming worktree (`fuzz-campaign`'s
  upstreaming.md). That gate checks upstream's code, not the campaign's,
  so a harness's latest row never means an upstreaming one.
- **Commit:** record the revision checked (`git rev-parse HEAD`), with
  `+uncommitted` for a dirty tree. If the exact tree that passed is
  committed immediately afterwards, update the row and `built-from`
  (build.md, "Commit and record") instead of repeating the gate.
- **Local build scripts:** for each `.seclab/fuzz/build/<variant>.sh`
  used, record its path and `git hash-object <path>` in Notes.
- **Speed:** a gate stopped before "Fast enough" records none.

## After a light gate

A **current** light pass suffices for standalone develop rounds. If the
harness already has a full pass in this campaign, resume develop rounds
immediately. Don't run the two deferred checks between rounds.

Complete a current light pass once, before the next long run. For a
standalone harness joining a campaign without a full pass, do this
before its first campaign round instead.
Run only "No state leaking between inputs" and "Respects the threat model".
Write one row ("Record", without a speed): `pass` if both checks pass,
or `fail` naming the failed check. After a `fail`, the cause decides:
- a defect in the harness: fix the harness, then run the full gate;
- a state leak that one of our fixes added: correct that fix by redoing
  `fuzz-triage`'s fix.md, "Write the fix", and the steps after it, with
  its bucket's reproducer and regression test still passing. The gate
  that validates the correction runs in full. The correction's commit
  names that bucket, and the bucket's fix branch and report draft, if it
  has them, get the correction (`fuzz-triage`'s fix.md, "The fix's
  branch"). If the user already sent that report, tell them to send the
  correction;
- a crash or a timeout in the replays: as "No crash in the gate" says;
- an inconclusive state-leak check: as "No state leaking between inputs"
  says; it doesn't count as a pass.
