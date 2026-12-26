# Campaign ledger

All campaign state lives in `.seclab/fuzz/`. `fuzz-campaign` owns the
templates below; other skills read and write only the headings they name.

Paths in the skills' prose, such as `targets/<id>.md`, are relative to
`.seclab/fuzz/`. Shell commands run from the repository root and spell out
the full path, e.g. `.seclab/fuzz/targets/<id>.scope`.

Rules:
- Write each result a step records into its file as soon as you have it,
  not at the end of the step: a commit's sha, a verdict or review answer,
  a coverage round, a run id, a decision. Commands that leave no such
  result, like reading code or searching, aren't recorded. A compaction
  keeps little of the conversation, so a result kept only there gets
  lost or misremembered.
- `CAMPAIGN.md` stays a short index (about 200 lines at most). Details go
  into the per-target and per-crash files.
- Record facts and decisions, not narration. One line per event.
- Never paste long tool output into the ledger; summarize and link to the
  log file.

## Layout

```
.seclab/
  threat-model.md                 (security-threat-model)
  fuzz/
    CAMPAIGN.md                   index (template below)
    decisions.md                  append-only log of decisions
    bin/                          coverage.py, crash_buckets.py, jest_runner.cjs, launcher.py, reach.py (copied by init.py)
    cmd/                          saved commands, as scripts (fuzz-harness's runs.md)
    targets/<target>.md           one per target (template below)
    targets/<target>.scope        scope files, one path from the repository root per line (coverage.py --scope)
    crashes/<bucket>.md           one per crash bucket (template below)
    crashes/<bucket>/             inputs/, minimized input, reproducer, regression test, logs
    reports/<id>.md               report drafts
    build/<variant>/              build directories (in-tree-only builds: links to worktrees under
                                  <checkout>/../<repo>.seclab-worktrees/)
    corpus/<harness>/             persistent corpus per harness (Jest: the package's .cifuzz-corpus)
    dict/<harness>.dict           dictionaries
    oss-fuzz/                     copies of harnesses kept in google/oss-fuzz (baseline only)
    leaks/<harness>.supp          LeakSanitizer suppressions of queued leaks (fuzz-triage)
    coverage/<harness>/           snapshots r<round>.lcov (also .profdata or .exec), gate-*.lcov
    coverage/project.scope        paths of the production code, one per line
    coverage/merged/<n>.lcov      all harnesses together (also .profdata or .exec)
    upstreaming/                  held-back.tsv, PR texts (upstreaming.md)
    sinks/<target>.tsv            sink sites (id, file, line, code, group, kind, note)
    runs/<id>/                    one per run (launcher.py): spec.json, meta.json, progress.tsv,
                                  artifacts/copy-<i>/ (findings), copy-<i>/log,
                                  copy-<i>/work/ (scratch; deleted after develop runs);
                                  long runs also corpus/ (AFL++: out/<instance>/)
    generators/                   generator scripts for seeds (fuzz-harness) and targeted inputs (fuzz-coverage)
    archive/<date>/               ledger files of earlier campaigns
```

## `CAMPAIGN.md`

```markdown
# Fuzzing campaign: <project>

Resume in a new session: invoke `fuzz-campaign`, which runs `init.py`.
Next actions are pending work, not permission to do it.

- **Status:** standalone | running | finished
- **Base commit:** <sha> (<branch or tag>), chosen <date>
- **Branch:** seclab/fuzz-<date> | <current branch>
- **Plugin:** seclab-skills <version>; scripts in .seclab/fuzz/bin/
- **First-build notice:** shown <date> | not yet shown
- **Disposable environment:** yes (detected: CODESPACES) | yes (declared) | no

## In progress
The skills working now, outermost first (`fuzz-campaign`'s ledger.md,
"The In progress stack"):
- <skill>: <step> — <target or bucket>; <what's owed>

## Settings
| Setting | Value |
|---|---|
| request | none |
| autonomy | interactive |
| report_format | advisory |
| stop_rule | none: ask before each new target |
| coverage_goal | <percent of branches in combined scope, or none> |
| gate_seconds | 60 |
| min_exec_per_sec | 100 |
| round_minutes | 1, 2, 4 with at least four fuzzer copies; 1, 2, 4, 8 with fewer |
| long_run_hours | 4 |
| memory_mb | 2048 |
| input_timeout_s | 10 |
| sink_groups | 20 |
| sample_size | 10 |

## Coverage
- Started: <date>
- Project (coverage build): not measured
- Combined target scopes: not measured

## Targets
| Target | Entry point | Lang | Status | Scope branches | File |
|---|---|---|---|---|---|
| png-read | png_read_info | c | develop | 12.0% → 41.2% | targets/png-read.md |

- Status: `candidate` (ranked), `develop` (picked: harness, gate, inner
  loop), `long-run` (`fuzz-coverage` left the loop), `set-aside` (an
  effort limit, or a blocking bug without a fix; the reason in its file),
  `done` (analysis found nothing left worth the cost).
- Scope branches: when the scope was set (the baseline; `not measured`
  without one) → now.

## Harnesses
| Harness | Target | Path | Engine(s) | Gate | Workflow |
|---|---|---|---|---|---|
| png_read | png-read | fuzz/png_read_fuzzer.c | libfuzzer, aflpp | pass <date> | read_info + read_image, all transforms |

## Open crashes
| Bucket | Harness | Kind | Verdict | State | Progress | Report | File |
|---|---|---|---|---|---|---|---|
| 4a1f9c20 | png_read | heap-buffer-overflow READ | possible_vulnerability | open | fixed-locally | drafted | crashes/4a1f9c20.md |

- Bucket: `crash_buckets.py`'s 8-char hex ID (with a `-2`, `-3`, ...
  suffix on splits or collisions); never renamed (`fuzz-triage`,
  "Group").
- State: the bucket file's (`fuzz-triage`'s verdicts.md).
- Progress: `triaged` (verdict assigned), `queued` (its fix waits for
  the batch, `fuzz-triage`'s Route), `fixed-locally` (`fuzz-triage`'s
  Route), `needs-decision` (no safe fix).
- Report: `-`, or `drafted` (`fuzz-triage`'s report.md). Whether the
  user reported it is the bucket file's Disclosure.

## Long runs
| Run id | Harness | Command | Tree | Cores | Duration | State | Findings | Analysis |
|---|---|---|---|---|---|---|---|---|
| png_read-long1 | png_read | `python3 .../launcher.py start --spec ...` | worktree 3f2a9c1 | 14 | 24 h | finished | 2 | phase 1 |

- State: `prepared` until started, then from `launcher.py status`.
- Analysis: `no`, `phase 1` or `done` (`fuzz-campaign`'s analyze.md).

## Next actions
1. <skill>: <step> — <target or detail>
```

`init.py` rewrites the First-build notice and Disposable environment lines
on every run. It writes them from what `--notice-shown` and `--disposable`
recorded in git's directory (`git rev-parse --git-path seclab`). Editing
the lines changes nothing, and a copied `.seclab/` doesn't carry those
records.

## Reporting coverage

Use one merged LCOV snapshot for both summaries. No second replay is
needed. In `CAMPAIGN.md` under **Coverage**, name the snapshot and
revision. Show covered and total counts, with percentages:

- **Project:** lines of all production code in this build, regardless of
  the selected targets.
- **Combined target scopes:** lines and branches of the files listed by
  any target, counting each file once. Only combined target-scope branch
  coverage is compared with `coverage_goal`. Do not skip a viable target
  or exclude relevant scope files just to increase that percentage.

### Define the project scope

After the first coverage build, list the build's production code in
`coverage/project.scope`: its directories, such as `src/`, or single
files, one path from the repository root per line. Include bundled
libraries and generated code. Leave out the tests, benchmarks, harnesses,
examples and build tools in those directories, with lines such as
`!src/test/`, `!*_test.cc` or `!*.spec.ts`.
- JS code often exists twice: in `src/`, and as a build in `lib/` or
  `dist/`. List only the copy that the targets load. For Jazzer.js CLI
  targets in TypeScript, that's our build, `.seclab/fuzz/build/ts/`.

Keep this list when targets change. If it has to change, save the old
one with its last snapshot.

### Report project coverage

Run `coverage.py project` on the merged snapshot with `--root .` and
`--scope .seclab/fuzz/coverage/project.scope`. It counts all code that
the build has under those paths. Code that no harness reaches counts as
uncovered.
- If it reports `incomplete` instead of a percentage: some paths have no
  data. Correct a wrong path, and remove one that this build doesn't
  compile.
- Without a reliable snapshot, report "not measured" and say why.

### Inspect project-wide gaps

On the current merged snapshot, run `coverage.py summary` for files
and `coverage.py gaps` for uncovered functions. Pass
`--scope .seclab/fuzz/coverage/project.scope` and `--root .` to both;
raise `--top` as needed to inspect major areas.

On an incomplete snapshot, use its measured-file results and
inspect build inputs and public APIs for unmeasured files. Without a
current snapshot or coverage build, inspect those inputs and APIs
directly. Record the measurement gap in `decisions.md`.

### Report combined target coverage

Run `coverage.py summary` on the same snapshot with one `--scope` per
target scope file. Keep any incomplete warning. If there are no scopes
yet, report "not measured."

### Compare results

Label partial replays separately. Record the snapshot, build
configuration, bundled libraries, exporter version and options in
`decisions.md`. Compare only complete measurements of the same code,
files, build and exporter.

## The In progress stack

`CAMPAIGN.md`'s In progress section names the skills working now, one
line each, outermost first, in the form of a next action:
`<skill>: <step> — <target or bucket>; <what's owed>`. After a
compaction, it says which skills to load again and where each was. It's
a stack because skills call each other. For example, fuzz-campaign invokes
the step skills and `security-threat-model`; fuzz-coverage hands crashes to
fuzz-triage and harness changes to fuzz-harness; the harness gate hands
crashes to fuzz-triage. When a skill returns, the caller's line, now the
last, says where the caller was. The same skill can appear twice
(harness, triage, harness). The language skills get no line: they're
references of the step that uses them. Next actions stays the plan, what
to do next.

The rules:
- **Change it only at boundaries:** when a request starts or ends, when
  a skill invokes another or one returns, and when the work moves to
  another target, bucket or campaign stage (setup, develop, fix and
  report, analyze, finishing). Not at each phase inside a step: the
  results, written as they come, show the phase.
- **Whoever adds a line removes it.**
  - The outermost skill adds its own line once `CAMPAIGN.md` exists.
    When the request ends, remove that line and prefix Settings' `request`
    with `complete:` or `blocked:` in the same edit.
  - The caller adds a nested skill's line before invoking it and removes
    it when the skill returns. A compaction during the call still finds
    the skill on the stack, and a skill that doesn't know the stack
    (`security-threat-model`) leaves no line behind.
- **Each skill keeps its own line current:** the last line with its name.
- **Leftover lines:** when a user's request starts a skill (not when a
  skill invokes it, and not after a compaction) and the stack still has
  lines, from a session that stopped mid-step or a request the user
  changed, deal with them before adding the skill's line:
  - status `running`: move them to the top of Next actions, marked
    unfinished, innermost first. When the user resumes that work,
    finish an interrupted step before the one that called it;
  - status `standalone` or `finished`: drop them, and tell the user what
    was unfinished. Their results are in the working files.
- **The user's request:** when adding the outermost skill, record the
  requested work, where to stop and any restrictions in Settings'
  `request` (e.g. "develop only; stop before Fix and report"). Update it
  immediately on a correction. A status question doesn't replace it.
  After compaction, restore it, not an older plan.
- **Mode and budget:** set `autonomy` from the new request, not the
  previous one: `autonomous` only if the user asks. For `fuzz-campaign`,
  set `stop_rule` for a new pass to the requested budget or the mode's
  default (`fuzz-campaign`, "The stopping rule"). A campaign budget
  never sets `long_run_hours`. A nested skill or compaction changes
  none of these.
- **When the user ends the work,** empty the section.

## `targets/<target>.md`

```markdown
# Target: <id>

- **Entry point:** <function/method/API> [code: path:line]
- **Language:** c | cpp | java | js | ts
- **Status:** <status> · **Rank:** <n> · **Picked:** <date>

## Candidate
- Attacker controls: <...>
- Checks (oracles): <sanitizers, detectors, properties>
- Needs: <setup, prior state>
- How to call: <from tests/examples: path:line>
- Why ranked here: <one line>

## Scope files
<path> — <one-line reason>   (mirror in targets/<id>.scope)

## Sinks
<n of m groups tracked> — details in sinks/<id>.tsv
| Group | Sites | State | Note |

## Harness
One block per harness (a specialist adds one):
- Name/path: <...> · Format: <...> · Engine(s): <...> · Input cap: <bytes>
- Workflow: entry point <...>; call sequence <...>; input selects <...>; checks <...>
- Corpus: corpus/<harness>/ | .cifuzz-corpus/<...> · Dictionary: dict/<harness>.dict
- Build variants: <...> · Tool versions: <compiler, engine, build tool>
- Saved commands: cmd/<script> (<what it runs>), ...

Configuration matrix: <harness: the configurations it covers, and the bounds it sets>

## Gate
| Date | Harness | Result | Notes (commit, local build script hashes, failed check, core function reached by the seeds, speed, state-leak check) |

## Coverage rounds
| Round | Harness | Duration | Copies at full time | Executions | Speed per copy | Scope branches | Change | Action before this round (its aim) | Kept |

## Notes
```

## `crashes/<bucket>.md`

`<bucket>` is the stable ID (`fuzz-triage`, "Group").

```markdown
# Crash bucket: <bucket>

- **Harness:** <h> · **Kind:** <crash type> · **Top frames:** <a > b > c>
- **Inputs:** <n> (kept: crashes/<bucket>/inputs/; minimized: crashes/<bucket>/minimized)
- **Reproduce:** `<command>`
- **Verdict:** <verdict> · **Confidence:** high | medium | low
- **State:** open | duplicate of <bucket> | introduced by our fix for <bucket> | non-reproducible | needs investigation
- **Disclosure:** unreported | reported <date, channel> | public
- **Fixed upstream:** no | <commit> (released in <version> | not yet released)

## Evidence
<sanitizer/detector summary, reproduction on base commit, HEAD, latest release>

## Root cause
<what is wrong, where, why the input reaches it> [code: path:line]

## Fix
- Commit: <sha> on <branch> · Validation: <results>
- Review: <answers to fix.md's five questions> · User review: pending | <date>

## Report
- Draft: reports/<id>.md
```

## `decisions.md`

Append one line per decision: `<date> <who: user|agent> <decision> — <reason>`.
