---
name: fuzz-coverage
description: >-
  Measures a fuzz harness's source coverage, explains why attack-surface
  code stays uncovered, and applies the most valuable fix: seeds,
  dictionary, targeted inputs, harness or build change; also corpus merges.
  Use for "why is coverage stuck?" or "improve this fuzzer's coverage". Not
  for writing a new harness (fuzz-harness).
license: MIT
---

# Fuzz coverage

This skill measures source coverage after each round, explains why code in
the target's scope stays uncovered, and picks the action that unlocks the
most security-relevant code. It owns the inner loop: fuzz in rounds →
diagnose the gaps → take the best action → fuzz again. The loop ends when
no action left unlocks security-relevant code, or when a new target is
worth more (step 10).

**Run every step** this skill gives for the request; skip one only when the user asks. Later steps rely on what earlier ones measured and recorded, so a skipped step makes later results wrong, not the work faster.

## When to use

- After a harness passes the gate (inner loop of a campaign).
- "Why is coverage stuck?", "improve coverage of this fuzzer", "what does
  this harness not reach?".
- "Find inputs for this branch", "try the reached sinks again", corpus
  merges and minimizing ([references/corpus.md](references/corpus.md)).

Not for writing the harness or its first seeds (`fuzz-harness`); this skill
decides when to change them.

## Start

Before anything else, and again in a new session, run from the
repository root and follow what it prints:

```sh
python3 <this skill's directory>/../fuzz-campaign/scripts/init.py
```

- Read its whole output, unfiltered (no `head`, `tail` or `grep`): it's
  short, and the safety rules it prints apply here too.
- Exit 2 (no ledger yet): rerun with `--branch current`.
- Ledger status `standalone`: first send the user one message.
  Answering it is agreeing to continue. A request that only reads code
  skips it. The message has whichever of these the request needs:
  - the first-build notice, if `init.py` printed it and the request
    builds or runs project code;
  - whether the work moves to a new `seclab/fuzz-<date>` branch
    (`--branch new`), if the request commits;
  - in interactive mode, the command that gives the agent access to
    `<repo>.seclab-worktrees/`, if the request writes there
    (`fuzz-campaign`'s permissions.md lists what does).
- If the message showed the notice, run `init.py --notice-shown` before
  going on.
- If `init.py` is missing, the skill was installed without its plugin: ask
  the user to install the `seclab-skills` plugin; don't look for another
  copy.
- Keep `CAMPAIGN.md`'s In progress stack (`fuzz-campaign`'s ledger.md,
  "The In progress stack"). If a user's request started this skill, add
  its line once the ledger exists. Before invoking another skill, add
  that skill's line, and take it off when the skill returns.
- After a compaction, run `init.py` again, but don't send the message
  above again. Reread `CAMPAIGN.md`, invoke again the skills its In
  progress stack names whose instructions are gone or cut short, reread
  the working file and the references of the innermost step, and
  continue that step. Where the plugin's hooks run, they ask for this
  before any other tool call.

## Reads

What the steps in this file read. Paths are relative to `.seclab/fuzz/`
unless they start with `.seclab/`:
- `targets/<id>.md`: Scope files, Sinks, Harness, Coverage rounds.
- `targets/<id>.scope`, `sinks/<id>.tsv`.
- `CAMPAIGN.md`: Settings (`round_minutes`), Open crashes, In progress.
- `.seclab/threat-model.md`: what's attack surface, for scope corrections
  (step 5) and the gaps it excludes.
- The language skill: how to replay the corpus in the coverage build and
  export lcov.

## Steps

Which steps run depends on the request:

| Request | Steps |
|---|---|
| The inner loop: a campaign, or a request to improve coverage, such as "improve coverage of this fuzzer" | 1–11 |
| A diagnosis, such as "why is coverage stuck?" or "what does this harness not reach?", on a harness with a corpus | 2–3, then 5–8; stop after step 8 with the diagnosis and the proposed action, without applying it |
| **Measure only:** a baseline, combined coverage, or another skill asks for a number | 2–3 on the current corpus, without a round; return the number. Before any target exists: `summary` without `--scope` (reported files only, not project coverage) and no Coverage rounds row |
| Inputs for a branch, the next sink tries, a corpus merge or minimization, such as "find inputs for this branch" or "try the reached sinks again" | [references/corpus.md](references/corpus.md) |

**Standalone use** may lack what the steps need. Supply each missing item
before the steps that need it:
- No target file: write the minimal one first (`fuzz-harness`'s
  target-file.md).
- No coverage variant: check the toolchain with the language skill's
  install.md, then build the variant (`fuzz-harness`'s build.md).
- The harness has a corpus elsewhere, such as its own fuzzing output,
  OSS-Fuzz's or a CI artifact: copy only that corpus into `corpus/<h>/`
  (Jest: the test's directory in `.cifuzz-corpus/`), so the replay
  measures it.

A missing sink list needs nothing supplied: step 7 then skips `sites` and
only reads the gaps' code.

1. **Run a round.** A round is one develop run that resumes from the
   harness's corpus. Start it as `fuzz-harness`'s runs.md says, with the
   command and environment from the language skill's run.md.
   - **Before it:** check that the harness has a current pass
     (`fuzz-harness`'s gate.md, "Reusing a gate result").
   - **Copies:** a round runs one or more fuzzer processes at once, called
     copies. How many: `fuzz-harness`'s runs.md, "Develop runs".
   - **Length:** the next value of the `round_minutes` schedule. The
     default is 1, 2 and 4 minutes with at least four copies, and 1, 2, 4
     and 8 with fewer. Rounds are short; the hours go into long runs.
   - **Id:** `r<round>-<h>`, where `<h>` is the harness id and `<round>`
     is the number its snapshot gets (step 2).
   - **If it found crashes:** first take its snapshot (step 2) and add its
     row (step 3). Then hand the findings to `fuzz-triage`. For a blocking
     bug, follow `fuzz-triage`, "Blocking bugs".
2. **Snapshot.** Replay the corpus in the coverage build and export lcov
   to `coverage/<h>/r<round>.lcov`, with the commands in the language
   skill's coverage.md. Every replay of a harness's corpus takes the next
   `<round>`: the gate's, a new baseline's and each round's. Numbering
   starts at 0 and never restarts, so no snapshot or run id is
   overwritten, and `r<round-1>` is always the snapshot before.
3. **Measure.** One `summary` call on the scope files gives the scope's
   coverage and its change since the previous snapshot. Between rounds,
   that's all the analysis. Leave out `--prev` for a harness's first
   snapshot:
   ```sh
   python3 .seclab/fuzz/bin/coverage.py summary .seclab/fuzz/coverage/<h>/r<round>.lcov --prev .seclab/fuzz/coverage/<h>/r<round-1>.lcov --scope .seclab/fuzz/targets/<id>.scope --root .
   ```
   - `summary` can't compare the two snapshots if the scope code differs,
     as after a fix or a build patch, or if this one lacks a scope file
     that the previous one has. It says so, and this snapshot is the new
     baseline.

   Add a row to Coverage rounds:
   - **Copies at full time:** how many copies ran until the end, such as
     5 of 6. A crash ends a copy early.
   - **Executions:** those of all copies together.
   - **Speed per copy:** the average executions per second of the copies
     that ran the full time.
4. **Another round?** Diagnosis (steps 5–8) starts when the rounds end, not
   earlier: until then, the fuzzer may still reach the gaps by itself.

   **First: does this round count?** Yes, even if it found nothing new. In
   three cases it doesn't, and you rerun it at the same length. Write the
   reason into its row's Change:

   | The round doesn't count if | Rerun it |
   |---|---|
   | crashes ended every copy early | after triage |
   | `summary` couldn't compare it (step 3) | right away |
   | it was too slow | right away, once; if the rerun is slow too, it counts |

   To check whether it was too slow, take the last round that counted and
   had the same number of copies at full time. Less than half its speed per
   copy is too slow.
   - If there's no such round: skip this check. Don't take the gate's speed
     instead: it runs one copy, and copies slow each other down.
   - If the rerun is slow too: the harness itself got slower. Find the
     cause (`fuzz-harness`'s gate.md, "Fast enough"). Otherwise, a busy
     host or a slow input held the round back.

   **Then: what next?** After a round that counts, take the first row that
   fits:

   | Situation | Next |
   |---|---|
   | The last two rounds found nothing new | diagnose, even if the schedule has a round left |
   | The schedule has a round left | run it, whatever this round gained |
   | The schedule is used up, and two extra rounds have run | diagnose |
   | The schedule is used up, and this round gained less than 1% | diagnose |
   | The schedule is used up, and this round gained 1% or more | run an extra round of the same length |

   - **Nothing new:** both rounds covered no new scope branches, with at
     least 100,000 executions together. Look only at rounds since the last
     action, and skip those that don't count.
   - **Gain:** the new scope branches, as a share of those covered before
     the round. 18 new ones on 1,410 are 1.3%. The points in `summary` are
     smaller, because they're a share of all branches.
5. **Correct the scope.** Gaps and coverage count only the scope files, so
   first make the scope match the attack surface the harness reaches:
   - Run `summary` without `--scope` to see the files the harness reaches,
     and add each reached attack-surface file the scope doesn't list, with
     a reason.
   - A scope file still at 0% is one of two things. If it's a gap for an
     action, it stays. If it was a wrong estimate, remove it, with a
     reason.
   - If step 3's `summary` marks a scope entry as having no coverage data:
     - check that the entry is a path from the repository root and, for
       TypeScript, the file the lcov names: the compiled `.js` file for
       CLI targets (`fuzz-js`'s coverage.md, "TypeScript"), the `.ts` file
       for Jest fuzz tests (`fuzz-js`'s jest.md, "Coverage"). Fix the
       entry if not;
     - if the path is right, find out why the file isn't compiled or, in
       JS, loaded.
   - If a file is macro-heavy C (macro branches count at every expansion)
     or also holds API the harness doesn't target: judge its gaps by lines
     and blocked branches, not the branch share.

   Log every scope change in the target's Notes.
6. **Diagnose the gaps.** List them with `gaps`, then `show` each top
   gap's function:
   ```sh
   python3 .seclab/fuzz/bin/coverage.py gaps .seclab/fuzz/coverage/<h>/r<round>.lcov --scope .seclab/fuzz/targets/<id>.scope --root .
   python3 .seclab/fuzz/bin/coverage.py show .seclab/fuzz/coverage/<h>/r<round>.lcov --root . --file <file> --function <function>
   ```
   `gaps` lists **blocked branches** (JaCoCo: blocked lines) first, with
   their guards' source lines, ranked by an estimate of the uncovered
   lines each blocks. A blocked branch is one never taken at a point where
   another branch was taken. Each blocked branch also lists its
   never-called callees: functions that never ran and are called from the
   lines it blocks. Such a callee is a whole function that the branch
   blocks, so the branch blocks more than its estimate shows. The
   remaining gaps follow, per function.

   Read each top gap in scope in context and classify why it's uncovered,
   using [references/diagnosis.md](references/diagnosis.md). The reason
   decides the action (step 8). Write each gap's reason into the
   target's Notes as you classify it. Keep incidental issues out of the
   list of coverage actions (`fuzz-campaign`, "Crash path").
7. **Check the sinks.** A sink group's state, and for a reached group its
   tries, say whether the group still needs inputs. Run `sites`:
   ```sh
   python3 .seclab/fuzz/bin/coverage.py sites .seclab/fuzz/coverage/<h>/r<round>.lcov --sites .seclab/fuzz/sinks/<id>.tsv --root .
   ```
   - If it reports moved sites: update their lines in the TSV.
   - If it can't find a site's code: find the site again and correct its
     row.
   - If it marks a site *to confirm*: check that its call ran before
     counting it (diagnosis.md, "Sites to confirm").

   Update each group's state: **not reached** or **reached**, as `sites`
   reports, or the first of these that applies:
   - **triggered:** a bucket in `crashes/` has its crash location or root
     cause at one of the group's sites;
   - **sanitized:** the code blocks the attack before the sink, recorded
     with the `file:line` that does;
   - **uncheckable:** no sanitizer, engine detector or check in the
     harness can see a bug at its sites, and the harness can't get a
     check that does (`fuzz-harness`'s properties.md, "Security checks at
     sinks without an engine detector"). Its Note says what goes unseen.

   A reached group's Note counts its tries, e.g. "2 of 4 tries"
   ([references/corpus.md](references/corpus.md), "Sink tries").

   Then act on each group by its state:
   - A high-ranked group **not reached**: follow its call path back to the
     deepest covered call with `show`, and diagnose the branch there as a
     gap (step 6).
   - Groups **reached** without a try: their first tries, together, are
     one action for step 8 (corpus.md, "Sink tries"). What each group
     gets depends on its language and sink kind
     ([references/diagnosis.md](references/diagnosis.md), "Sinks reached
     but not triggered"); for Java/JS regular expressions, it's the
     check in [references/redos.md](references/redos.md). A group that
     needs a check in the harness first gets it as an action of its own.
   - Groups **reached** with one to three tries: no more inputs in this
     loop. They get their next tries at the analysis of the harness's
     long run, or on request (corpus.md, "Sink tries").
   - **Triggered** and **sanitized** groups, and **reached** ones after
     four tries: no more inputs until their code changes.
   - **Uncheckable** groups: no inputs until something can see a bug at
     their sites. The summary lists them for review by hand (step 10).

   When a group's code or checks change, set its state again from
   `sites`, with its tries back at 0.
8. **Choose the next action.** A gap that got 3 actions without covering
   their aim is **hard**: mark it so in the target's Notes, and aim no
   further action at it until there's new evidence. Choose the action by
   the rule in [references/diagnosis.md](references/diagnosis.md),
   "Choosing the next action".
   - Record the action and its **aim** in the target file: the blocked
     branch, function or condition it should cover. For a sink reached but
     not triggered, the aim is the untaken branch or condition at the
     sink.
   - A request only for a diagnosis, such as "why is coverage stuck?",
     stops here: propose the action, don't apply it.

   Otherwise, apply the action:
   - seeds or dictionary entries → `fuzz-harness`'s seeds.md,
     "Write seeds in the harness's input layout" and "Dictionary";
   - targeted inputs for a blocked branch →
     [references/corpus.md](references/corpus.md);
   - first tries for reached sink groups →
     [references/corpus.md](references/corpus.md), "Sink tries";
   - structure-aware escalation → `fuzz-harness`;
   - harness change for a variant it never selects, a stateful sequence,
     speed or determinism → `fuzz-harness`, which rebuilds and gates; the
     gate's corpus replay is the new baseline (step 9);
   - build patch for a checksum, a signature or randomness →
     `fuzz-harness`'s build.md, then the gate, whose corpus replay is the
     new baseline (step 9);
   - a new target worth more than every action left → leave the loop.
9. **Measure the action** against the snapshot before it.
   - **When an action is applied,** the round schedule restarts at its
     first value; reverting a change doesn't restart it. Snapshot numbers
     keep counting.
   - **Seeds, dictionary, flags (same build):** they stay. Replay right
     away only if inputs were added, and compare with the snapshot before
     the action; dictionary and flag changes act only while fuzzing.
   - **A code, build or harness change made to reach something (new build):**
     replay the corpus on the new build first, before the gate's fuzzing
     or any round. That replay is the new baseline. New harness variants,
     added to a harness or as a harness of their own, are kept or dropped
     by `fuzz-harness`'s rule instead (`fuzz-harness`, "No unjustified
     duplication"). Bug fixes aren't judged here. **Keep any other change
     made to reach something only if its aim becomes covered or scope
     coverage clearly rises:**
     - The aim counts as covered when that replay, the restarted rounds,
       or targeted inputs written for it right after the change
       ([references/corpus.md](references/corpus.md)) cover it.
     - Scope coverage clearly rises if the last of the restarted rounds
       covers at least 5% more scope branches than the last snapshot
       before the change. Run `summary` once for each of the two, with the
       current scope file: step 5 may have changed the scope. Compare how
       many branches are covered, not the percentages: the change can add
       or remove branches.

     Otherwise revert its commit, rebuild, and replay the corpus again for
     a new baseline.
10. **Leave the loop** when no action left unlocks security-relevant code
    or tries a reached sink, or a new target beats every action left; the
    harness is then ready for a long run. First minimize its corpus
    ([references/corpus.md](references/corpus.md), corpus upkeep). Then
    write a short summary into the target file: final scope coverage, main
    remaining gaps with their classification, sink states with the
    uncheckable groups to review by hand and the reached groups with
    tries left, and whether a long run is worthwhile (reached sinks, deep
    code still being found).
11. **Overlap check** when the target has more than one harness, or after
    a new harness for an existing workflow: it finds harnesses that
    duplicate each other. `<last>` is each harness's latest snapshot. For
    Java, also pass `--union` with the report from merging the two
    harnesses' `.exec` files (`fuzz-java`'s coverage.md, "Combining Java
    coverage"):
    ```sh
    python3 .seclab/fuzz/bin/coverage.py overlap .seclab/fuzz/coverage/<a>/<last>.lcov .seclab/fuzz/coverage/<b>/<last>.lcov --scope .seclab/fuzz/targets/<id>.scope --root .
    ```
    A harness that covers nothing the other doesn't is a hint, not a
    decision. A recorded specialist stays (`fuzz-harness`, "No unjustified
    duplication"); for any other such harness, propose merging or removing
    it.

## Done when

- The loop ended for a recorded reason, with every round's numbers, and
  every action with its aim and whether it was kept, in the target file.
- Remaining gaps in scope are classified, and sink states are current.

## Pitfalls and shortcuts to reject

- Judging one harness's progress by line coverage or whole-project
  percentages. Use branch coverage on that target's scope files.
- Analyzing gaps before the fuzzer had time. The first rounds are short on
  purpose; diagnose what remains when the rounds end (step 4).
- Keeping a harness or build change because coverage rose after it.
  Compare with the snapshot before it (step 9).
- "Coverage went up, so the harness is fine." Look at which code: CLI,
  logging and test helpers don't count.
- Chasing 100%. Dead code, platform branches and allocation-failure paths
  stay uncovered; classify and move on.
- Taking the cheapest action instead of the most valuable one.

## Writes

What the steps in this file write or change. Paths are relative to
`.seclab/fuzz/` unless they start with `.seclab/`:
- `coverage/<h>/r<round>.lcov`.
- `corpus/<h>/` (Jest: the test's directory in `.cifuzz-corpus/`): each
  round's new inputs, a corpus copied in for standalone use, seeds,
  targeted inputs, merged and minimized corpora (corpus.md).
- `dict/<h>.dict`: dictionary entries.
- `generators/`: generators of targeted inputs (corpus.md).
- `targets/<id>.md`: Coverage rounds, Scope files (corrections), Sinks
  (states), Notes; `targets/<id>.scope`. The target file's layout:
  `fuzz-campaign`'s ledger.md, "`targets/<target>.md`".
- `CAMPAIGN.md`: Targets (status, scope branch coverage); In progress,
  Next actions for lines left over in it, and Settings' `autonomy`
  (`fuzz-campaign`'s ledger.md, "The In progress stack").

Write each result as soon as you have it, not at the end of the step
(`fuzz-campaign`'s ledger.md).

## Next

- **Before stopping,** check the Done when items that this request's steps produce: do the step behind a missing one, or record why it can't be done. If a user's request started this skill, take its line off `CAMPAIGN.md`'s In progress stack.
- In a campaign: the skill for the chosen action, or back to
  `fuzz-campaign` when the loop ends. Called by another skill for one
  step: return to it with the result.
- Standalone: stop when the request is done. Show the result, using the skills' terms, each explained in a few words the first time (e.g. "the gate (the harness checks)"), and offer the next step without starting it.

