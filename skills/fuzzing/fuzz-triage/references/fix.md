# Fix

A tested fix makes a report far more useful to maintainers. Fix commits
reveal the bug. They stay on the campaign's branch, and a fix is shared
outside the campaign only from a branch of its own ("The fix's branch",
below).

## Reads

What the steps in this file read. Paths are relative to `.seclab/fuzz/`
unless they start with `.seclab/`:
- `crashes/<bucket>.md`: Root cause, Reproduce, inputs in
  `crashes/<bucket>/`, reproduction logs in `runs/repro-<h>-<n>/`.
- `targets/<id>.md`: Harness, build variants.
- `CAMPAIGN.md`: base commit, for the fix's branch.
- The language skill: regression test style and sanitizer builds.

## Steps

1. **Check the precondition, then freshness.** The precondition: the
   bucket has a root cause and a real-bug verdict. If it lacks either,
   triage it first (`fuzz-triage`'s steps). Then check freshness: make
   sure upstream hasn't fixed the bug already. Run the bug's reproducer
   on upstream's HEAD and on its latest release.
   - **Find the latest release** (`<release_tag>`) in the release
     metadata: `gh release list --limit 5 --json tagName,publishedAt`,
     which covers every branch. If that doesn't identify the latest
     release, use the project's changelog or the tags sorted by date.
     Don't use `git describe` on HEAD: it misses releases cut from
     maintenance branches.
   - **Check out both** as the git worktrees `fresh-head` and
     `fresh-release` in `<checkout>/../<repo>.seclab-worktrees/`. The
     project's remote is `upstream` in a fork's clone, and `origin`
     otherwise:
     <!-- ci: fresh-worktrees -->
     ```sh
     R=origin; git remote get-url upstream > /dev/null 2>&1 && R=upstream
     git fetch --tags "$R" && git remote set-head "$R" -a > /dev/null
     W="<checkout>/../<repo>.seclab-worktrees"
     [ -d "$W/fresh-head" ] || git worktree add --detach "$W/fresh-head" "$R/HEAD"
     git -C "$W/fresh-head" checkout -q --detach "$R/HEAD"
     [ -d "$W/fresh-release" ] || git worktree add --detach "$W/fresh-release" <release_tag>
     git -C "$W/fresh-release" checkout -q --detach <release_tag>
     ```
     Later freshness checks move the same worktrees to the new commits.
     Remove them when the campaign finishes, or, without a running
     campaign, when the request is done (`fuzz-campaign`'s long-runs.md,
     "Cleanup").
   - **Build and run the reproducer in each.** The reproducer calls the
     project's API directly, not through a harness, so build only what it
     needs (`fuzz-harness`'s build.md and runs.md). Then run it as the
     language skill's regression.md, "The bug's reproducer", says.
   - **Record** both results in the bucket's Evidence: they show which
     versions are affected.
   - If the reproducer passes on HEAD, upstream fixed the bug. Find the
     fixing commit with `git log` on the files involved, and record it as
     Fixed upstream (verdicts.md, "State and Fixed upstream"). Then:
     - If the bug is blocking, use upstream's commit as our fix. Do step
       2, then apply the commit with `git cherry-pick -n <sha>` in place
       of step 3, and go on with steps 4, 6, 7 and 8; step 5's review is
       upstream's. Step 6's commit names the upstream commit.
       - If the commit doesn't apply, as can happen on a base far
         behind, adapt it, and review the adaptation (step 5).
       - If it can't be adapted, for example because it builds on a
         rewrite, the bug has no safe fix: follow "When no safe fix is
         possible", below, but report it only as `SKILL.md`, "Route",
         says for bugs fixed upstream. In interactive mode, the user may
         instead choose a newer base (`fuzz-campaign`'s new-release.md).
     - Otherwise the bug needs no fix of ours: set its Progress to
       `triaged`. It goes on to report.md only if the hold-back rule
       covers it (`SKILL.md`, "Route").
2. **The regression test is the bug's reproducer** from
   `crashes/<bucket>/` (`SKILL.md`, "Write the reproducer"). Run it as
   the language skill's regression.md, "The bug's reproducer", says: it
   must fail on the current code. Turn it into a test in the project's
   own framework and style, named after the bug.
   - If the project is C/C++, its tests build with sanitizers
     (`fuzz-c-cpp`'s regression.md, "Sanitizer build for the tests").
     Memory bugs often don't fail without sanitizers; the test's comment
     says so.
3. **Write the fix.** Keep it minimal and at the root cause: the missing
   or wrong check, the incorrect size computation, the unsafe API use.
   Fixing only the line that crashed isn't enough. Follow the project's
   style and error-handling conventions.
   - If the same mistake appears in sibling code, note those places in
     the bucket file. Fix them only when they're part of the same root
     cause.
   - If no safe fix is possible, follow "When no safe fix is possible"
     below.
4. **Validate.** All of the checks below must hold; write each result
   into the bucket's Fix section as it comes in. For a queued bug's
   fix (`SKILL.md`, Route), run the reproducer, its regression test and
   the replay checks now. Run the other two checks once for the whole
   batch, with the gate of every harness that has a bug in it and whose
   target wasn't set aside; if the batch fails, check its fixes one at a
   time.
   The checks:
   - The reproducer, and the regression test made from it, now pass.
     This check decides.
   - If the harness is unchanged since the inputs were found: on the
     fixed build, replay the bucket's kept inputs
     (`crashes/<bucket>/inputs/`) and one input of every other open
     bucket of the harness, as `SKILL.md`, "Reproduce" and "Group", say.
     - An input of this bucket that still crashes is another bug: a new
       bucket.
     - Another bucket that stops crashing is a duplicate candidate.
       Confirm it by root cause, with its reproducer passing with the fix
       and failing without it (a fix can also mask a bug).
   - The project's own tests pass. They're project code, so the
     first-build notice applies to them too.
   - The harness's gate passes again (`fuzz-harness`'s gate.md): the
     light gate where its "Light gate" allows it, the full gate
     otherwise. Its run is also the fix's validation round, at least as
     long as the schedule's first round (`fuzz-harness`'s gate.md, "The
     gate run"), and it must run its full time without a crash.
     - If it hits the bug again, go back to step 3.
     - If another bug cuts it short, that bug is blocking (`SKILL.md`,
       "Blocking bugs"): skip or fix it, then run the gate again. Only
       when it can be neither skipped nor fixed (the harness's target is
       set aside, or the user of a standalone request doesn't want it
       fixed now), record "cut short at <bucket> after <n> s" with the
       gate's `fail` row.
5. **Review what the patch means.** Passing checks don't make a fix right.
   Answer each question below in the bucket's Fix section, and go back to
   step 3 on any no. Write n/a where a question doesn't apply (e.g. the
   patch has no early return). The questions:
   - Does it repair the root cause where the bad state is computed,
     rather than clamp at the crash site, cap a loop or catch the error?
   - Are the guard's operands trusted (the buffer's real length, not a
     length field from the input)?
   - Does an early return or `goto` release what was allocated and leave
     the state callers see valid?
   - Does the check also hold for sibling call sites, off-by-one values
     and wrap-around?
   - Do valid inputs behave as before: the same outputs, or the same
     coverage of the core function, on the harness's valid seeds?
6. **Commit** the fix with its regression test as one commit on the
   campaign's branch: `fuzz(fix): <bucket> <one-line summary>`. Never
   push it. Record the commit in the bucket's Fix section right away.
7. **Mark it fixed:** set the bucket's Progress to `fixed-locally`. For a
   queued bug, Progress stays `queued` until the batch's checks (step 4)
   pass. The fix counts as mechanically validated until the user reviews
   the patch (report.md, "Report checkpoint").
8. **Clean up after the fix:**
   - If the bucket's original input is missing from the harness's
     persistent corpus (a merge or a sink try left it out while it
     crashed), copy it back. It now runs code the fuzzer couldn't pass
     before.
   - If the bug is a leak in `leaks/<h>.supp`, remove its line.
   - If long runs are going on the unfixed build, leave them running:
     they belong to the user. Their analysis (`fuzz-campaign`) offers a
     new run's command on the fixed build.

## When no safe fix is possible

Fixing before reporting is the default. The report goes out without a
patch when:
- the root cause is unclear;
- the problem is at the design level;
- the fix needs a large refactor;
- the fix needs the maintainers' knowledge of the intended behaviour.

In interactive mode, ask the user before going without a fix, with the
reason. They may know the intended behaviour or accept the large
refactor; then go back to step 3. For a blocking bug, also say that the
target is then set aside. Autonomous mode doesn't ask (`fuzz-campaign`'s
autonomous.md).

The report then says why: "Suggested fix: none" and the reason
(report.md). Set the bucket's Progress to `needs-decision`. If the bug
blocks fuzzing and the engine can't skip it, the target is set aside
(`SKILL.md`, "Blocking bugs").

Never "fix" by suppressing the symptom: catching the exception, removing
the check that fires, raising a limit, or disabling a sanitizer.

## The fix's branch

A fix stays on the campaign's branch, which the campaign's builds need.
Whenever it's shared outside the campaign, it's shared from a branch of
its own, `seclab/fix-<bucket>`. The skills share a fix in three places:
as the patch in a report draft (report.md), in the advisory's private
fork, and in an upstreaming pull request. That branch starts at
upstream's HEAD and gets a copy of this bug's `fuzz(fix)` commits,
cherry-picked from the campaign's branch and adapted where they don't
apply cleanly, so its patch applies upstream and carries nothing else
from the campaign, such as another bug's fix or test. A bug without a fix of ours, Fixed upstream or
without a safe fix, has no such branch.

- **Build it** when the fix is first shared, in a worktree, so the
  checkout stays on the campaign's branch. It takes the bug's commits
  since the ledger's base commit, squashed into one, so the patch shows
  only their result:
  <!-- ci: fix-branch -->
  ```sh
  R=origin; git remote get-url upstream > /dev/null 2>&1 && R=upstream
  git fetch "$R" && git remote set-head "$R" -a > /dev/null
  W="<checkout>/../<repo>.seclab-worktrees/fix-<bucket>"
  c=$(git rev-list --reverse --no-merges --grep="^fuzz(fix): <bucket> " <base_commit>..HEAD)
  git worktree add -b seclab/fix-<bucket> "$W" "$R/HEAD" && git -C "$W" cherry-pick $c &&
    git -C "$W" reset -q --soft "$R/HEAD" && git -C "$W" commit -q -C "$(echo "$c" | head -n 1)"
  ```
  Below, `<worktree>` and `<remote>` are the block's `W` and `R`. If a
  commit conflicts, adapt it in `<worktree>` and go on with
  `git cherry-pick --continue` there. Then squash there, with
  `git reset -q --soft <remote>/HEAD` and `git commit -q -C <commit>`,
  where `<commit>` is the first of the bug's commits. Review the
  adaptation as step 5 says.
- **Check it:** build and run the regression test in the worktree, as
  step 2 says. It must pass there. If it fails with another bug's
  report, the reproducer and its test reach more than this bug: change
  both until they don't, and commit the new test as a new
  `fuzz(fix): <bucket>` commit. Then remove the worktree, delete the
  branch and build it again, so no commit on it holds the old test.
  Once the test passes, remove the worktree (`fuzz-campaign`'s
  long-runs.md, "Cleanup"); the branch stays.
- **Keep it current,** each time in a worktree of the branch
  (`git worktree add <worktree> seclab/fix-<bucket>`), and check it
  again afterwards:
  - When the fix changes, by a correction (`SKILL.md`, "Route") or after
    the user's review, cherry-pick the new commit onto the branch.
  - Before handing the branch or its patch to the user again, such as
    for the advisory's private fork or at upstreaming, fetch upstream. If
    it moved, run the freshness check (step 1) again. If the bug is still
    open, rebase the branch onto `<remote>/HEAD`, adapting as above. If
    upstream fixed it, remove the worktree and delete the branch: the
    report gives upstream's commit instead (report.md).

## Done when

- Either the fix commit exists, every validation check passed and is
  recorded, and the review's questions are answered; or the no-fix path
  was taken and recorded.

## Pitfalls and shortcuts to reject

- Validating with the raw crash input after the harness changed: its bytes
  may now mean something else. The reproducer decides.
- A fix that silences the sanitizer report but leaves the root cause
  (clamping an index after the out-of-bounds read already happened).
- Fixing in the harness what is a bug in the target, or the other way round.
- Pushing fix commits. The user pushes.
- Sending a fix as a patch or commits of the campaign's branch: they
  carry other bugs' fixes and tests along. A fix is shared only from its
  own branch ("The fix's branch"), a held-back bug's only privately (its
  private report and the advisory's private fork), and never inside a
  harness pull request.

## Writes

What the steps in this file write or change. Paths are relative to
`.seclab/fuzz/` unless they start with `.seclab/`:
- A `fuzz(fix): ...` commit on the campaign's branch, with the
  regression test made from the reproducer.
- The fix's branch, `seclab/fix-<bucket>`.
- `crashes/<bucket>.md`: Evidence (HEAD, latest release), Fixed upstream,
  Fix. `CAMPAIGN.md`: Open crashes (Progress).
