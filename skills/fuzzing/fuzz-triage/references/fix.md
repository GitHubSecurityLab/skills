# Fix

A tested fix makes a report far more useful to maintainers. Fix commits
reveal the bug. They stay on the campaign's branch, and a fix is shared
outside the campaign only from a branch of its own ("The fix's branch",
below).

## Reads

What the steps in this file read. Paths are relative to `.seclab/fuzz/`
unless they start with `.seclab/`:
- `crashes/<bucket>.md`: Root cause, Verdict, Reproduce, inputs in
  `crashes/<bucket>/`, reproduction logs in `runs/repro-<h>-<n>/`.
- `targets/<id>.md`: Harness, build variants.
- `CAMPAIGN.md`: Open crashes; base commit, for the fix's branch.
- The language skill: regression test style and sanitizer builds.

## Steps

1. **Check the precondition, then freshness.** Before fixing a project
   bug, make sure Open crashes lists its bucket and the bucket file
   records a root cause and a real-bug verdict. If the crash hasn't
   been triaged, follow `fuzz-triage`'s steps first.

   Then check whether upstream has already fixed the bug. Run the
   bug's reproducer on upstream's HEAD and on its latest release.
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
       of step 3, and go on with steps 4 and 6–9; step 5's review is
       upstream's. Step 6's commit names the upstream commit.
       - If the commit doesn't apply, as can happen on a base far
         behind, adapt it, and review the adaptation (step 5).
       - If it can't be adapted, for example because it builds on a
         rewrite, the bug has no safe fix: follow "When no safe fix is
         possible", below, but report it only as `SKILL.md`, "Route",
         says for bugs fixed upstream. In interactive mode, the user may
         instead choose a newer base (`fuzz-campaign`'s new-release.md).
     - Otherwise the bug needs no fix of ours: set its Progress to
       `triaged`. It goes on to report.md only if it's held back
       (`SKILL.md`, "Route").
2. **The regression test is the bug's reproducer** from
   `crashes/<bucket>/` (`SKILL.md`, "Write the reproducer"). Run it as
   the language skill's regression.md, "The bug's reproducer", says: it
   must fail on the current code.

   Before editing, check the project's test setup once per batch:
   - Use the project's documentation, CI and build files to identify
     the existing test suites and how to run them.
   - Check that the tests build in the configuration you'll use. Reuse
     a current build if available. Follow `fuzz-harness`'s build.md for
     the first-build notice, installs and changes to build files.
   - Compare the expected suites with what the test runner discovers.
     A test executable can build without being registered. Record any
     separate test commands in the bucket's Fix section.

   For C/C++, build the tests with sanitizers (`fuzz-c-cpp`'s
   regression.md, "Sanitizer build for the tests"). Memory bugs often
   don't fail without sanitizers; the test's comment says so.

   Turn the reproducer into a test in the project's own framework and
   style, named after the bug. Include it in the normal test build and
   use the project's test runner even when running just this test.

   If the environment blocks the test build or run at any step, record
   the command and reason in each affected bucket's Fix section. Tell
   the user why validation is incomplete. Report standalone checks
   separately: they don't show that the project builds and runs the test.
3. **Write the fix.** Keep it minimal and at the root cause: the missing
   or wrong check, the incorrect size computation, the unsafe API use.
   Fixing only the line that crashed isn't enough. Follow the project's
   style and error-handling conventions.
   - If the same mistake appears in sibling code, note those places in
     the bucket file. Fix them only when they're part of the same root
     cause.
   - If no safe fix is possible, follow "When no safe fix is possible"
     below.
4. **Check the fix.** If a harness has an allocation limit because of
   this bug, remove the limit first: it would hide a fix that doesn't
   work. Run these checks for this fix before committing, and write each
   result into the bucket's Fix section:
   - The reproducer, and the regression test made from it, now pass.
     This check decides.
   - If the harness is unchanged since the inputs were found: on the
     fixed build, replay the bucket's kept inputs
     (`crashes/<bucket>/inputs/`) and one input of every other open
     bucket of the harness, as `SKILL.md`, "Reproduce" and "Group", say.
     - If an input of this bucket still crashes, the fix may have missed a
       path of this bug, such as another path of a recursion. Then go back
       to step 3. Otherwise, it's another bug: a new bucket.
     - Another bucket that stops crashing is a duplicate candidate.
       Confirm it by root cause, with its reproducer passing with the fix
       and failing without it (a fix can also mask a bug).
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
6. **Commit** the fix and its regression test together on the campaign's
   branch: `fuzz(fix): <bucket> <one-line summary>`. Use the exact bucket
   id: "The fix's branch" selects commits by it. Keep each commit to
   **one bucket**, even in a batch or when fixes touch the same file.
   This includes fixes taken from upstream. Corrections use the original
   fix's id. Record the commit in the bucket's Fix section right away.
   Never push it.
7. **Validate.** For a queued batch or several blocking bugs from one
   run, finish steps 1–6 for each bug first. Run the shared checks once
   on the committed code. Record each result in the relevant buckets'
   Fix sections as it comes in:
   - Rebuild the fuzz and coverage variants from the committed code and
     record `built-from` (`fuzz-harness`'s build.md, "Commit and
     record").
   - Run the project's full test suite, including any tests that need
     separate commands (step 2). Confirm from the output that the
     existing suites and every new regression test ran and passed.
     If a required test didn't run, record why and leave validation
     incomplete.
   - Each harness with a bug in this set whose target wasn't set aside
     must pass its validation gate. The gate is also the validation
     round: it must run its full time without a crash (`fuzz-harness`'s
     gate.md, "Light gate" and "The gate run").

   If all checks pass, go to step 8. On failure:
   - If the suite missed a new regression test, correct its integration
     and repeat steps 4–6 for that bucket.
   - If the changes broke the build or tests, or the same bug recurs,
     identify the responsible fix and repeat steps 3–6 for that bucket.
   - Hand new findings to `fuzz-triage`, including "Rule out our own
     fixes" and "Route". Add any corrections and new blocking fixes to
     this set through step 6 rather than starting a separate validation.
   - If the target is set aside because of a blocker, record "cut short at
     <bucket> after <n> s" on the failed row and leave validation
     incomplete.

   After a repair, retry the shared checks here. Don't repeat a gate
   that passed during the repair if the result is current and the gate
   met the required checks and duration (`fuzz-harness`'s gate.md,
   "Reusing a gate result").
8. **Mark it fixed:** keep Progress `triaged` or `queued` until step 7
   passes. Then set Progress to `fixed-locally` for each validated
   bucket. The fix counts as mechanically validated until the user
   reviews the patch (report.md, "Report checkpoint").
9. **Clean up after the fix** (for each validated bucket):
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
reason and, for a blocking bug, what then happens to the target
(`SKILL.md`, "Blocking bugs"). They may know the intended behaviour or
accept the large refactor; then go back to step 3. Autonomous mode
doesn't ask (`fuzz-campaign`'s autonomous.md).

The report then says why: "Suggested fix: none" and the reason
(report.md). Set the bucket's Progress to `needs-decision`. If the bug
blocks fuzzing, continue with `SKILL.md`, "Blocking bugs".

Never "fix" by suppressing the symptom: catching the exception, removing
the check that fires, raising a limit, or disabling a sanitizer. The
allocation limit in "Blocking bugs" isn't a fix either: the bug stays
`needs-decision`.

## The fix's branch

The campaign's builds need all the fixes. Share each one separately,
from `seclab/fix-<bucket>`: upstream's HEAD plus only that bug's fix
and test. This applies to report drafts (one branch per fix even in a
grouped draft), the advisory's private fork and upstreaming pull
requests. Bugs already fixed upstream or without a safe fix need no
branch.

- **Build it** when the fix is first shared. On retry, resume any
  interrupted work in its worktree. For a completed branch, follow
  "Keep it current" below. If the branch contains changes you can't
  account for, leave it alone and flag the conflict. Never reset an
  existing branch to start over.

  For a new branch, use upstream's HEAD from the freshness check
  (step 1). Record that SHA in Evidence; if it moved, repeat the
  check first. From the campaign checkout, copy the bucket's commits
  into a worktree and squash them into one:
  <!-- ci: fix-branch -->
  ```sh
  R=origin; git remote get-url upstream > /dev/null 2>&1 && R=upstream
  W="<checkout>/../<repo>.seclab-worktrees/fix-<bucket>"
  start=$(git rev-parse --verify "$R/HEAD") &&
  c=$(git rev-list --reverse --no-merges \
    --grep="^fuzz(fix): <bucket> " <base_commit>..HEAD) &&
  [ -n "$c" ] && git worktree add -b seclab/fix-<bucket> "$W" "$start" &&
    git -C "$W" cherry-pick $(printf '%s\n' "$c") &&
    git -C "$W" reset -q --soft "$start" &&
    git -C "$W" commit -q -C "$(printf '%s\n' "$c" | head -n 1)"
  ```
  Below, `<worktree>` and `<remote>` are the block's `W` and `R`.
  If `c` is empty, compare the bucket's Fix section with `git log`:
  the id may be misspelled. If a commit conflicts, adapt it in the
  worktree, run `git cherry-pick --continue` there and review the
  adaptation as step 5 says. Finish the squash with the original
  `start` from Evidence, even if a later fetch moved upstream's HEAD.
  Bring the branch up to date separately ("Keep it current" below).

  **For several bugs**, reuse the clean worktree after checking each
  branch. Keep the same `R` and `W`. For each new bucket, repeat from
  `start=` in the campaign checkout, replacing `git worktree add ...` with
  `git -C "$W" switch -c seclab/fix-<bucket> "$start"`. Keep the build
  cache alongside the worktree, but rebuild each branch's test.
- **If the fix can't be safely adapted,** abort the operation in
  progress (`git cherry-pick --abort` or `git rebase --abort`). Keep
  Progress `fixed-locally`: the campaign still uses the fix. Record why
  it can't go upstream in the bucket's Fix section and raise it at the
  report checkpoint. Don't export a patch.
- **Check it:** compare the diff against upstream's HEAD with the
  bucket's fix and test. Nothing else belongs on the branch. Build and
  run that test in the worktree as step 2 says. It must pass there.
  If it fails with another bug's report, the reproducer and its test
  reach more than this bug: change both until they don't, and commit
  the new test as a new `fuzz(fix): <bucket>` commit. Clean up the
  failed attempt and rebuild so no commit holds the old test. For a
  pre-existing branch, check the replacement under a temporary name
  and get the user's approval before replacing their work.

  Export only the checked patch with
  `git format-patch --stdout <remote>/HEAD..seclab/fix-<bucket>`.
- **Keep it current** in the branch's worktree. If it has none, use
  `git worktree add <worktree> seclab/fix-<bucket>`. Check it again
  after any change:
  - For a correction (`SKILL.md`, "Route") or a change after the
    user's review, cherry-pick the new commit. Squash as above, keeping
    the original fix's message and using the branch's own base
    (`git merge-base <remote>/HEAD HEAD` in the worktree) as `start`,
    not the possibly newer upstream HEAD.
  - Before handing the branch or its patch to the user again, such as
    for the advisory's private fork or at upstreaming, fetch upstream. If
    it moved, run the freshness check (step 1) again. If the bug is still
    open, rebase the branch onto `<remote>/HEAD`. After resolving any
    conflicts, run `git rebase --continue` and review the adaptation
    (step 5). If upstream fixed it, stop using the branch and give
    upstream's commit in the report instead (report.md).
- **Clean up** the worktree and build directory you created after the
  last bug or before rebuilding a failed branch (`fuzz-campaign`'s
  long-runs.md, "Cleanup"). Delete a failed branch only if you created
  it in this attempt. Keep the checked branches.

## Done when

- One of these holds and is recorded:
  - **Our fix:** the fix commit exists, every validation check passed,
    and the review's questions are answered.
  - **Fixed upstream (step 1):** for a non-blocking bug, upstream's
    commit is recorded as Fixed upstream and Progress is `triaged`; for
    a blocking bug, upstream's commit is applied and validated (with
    step 5's review if it had to be adapted).
  - **No safe fix:** the no-fix path was taken with its reason, and
    Progress is `needs-decision`.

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
- `targets/<id>.md`: Harness (allocation limit removed).
