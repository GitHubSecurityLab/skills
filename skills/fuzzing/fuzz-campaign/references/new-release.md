# A new campaign on a new release

Start a new campaign only when the user asks for one. A base that's far
behind, or bugs that upstream has fixed, are no reason to start one on
your own: the base stays the one chosen at the setup card (`SKILL.md`,
"Setup").

1. Ask the user to stop the runs still going, and secure the evidence of
   every ended run (analyze.md's phase 1, or a full analysis). Then
   remove the ended runs' worktrees (long-runs.md, "Cleanup"), copying
   Jest corpus files out first. Run corpora that weren't merged stay in
   their run directories.
2. Keep the old branch tip as a ref:
   `git update-ref refs/seclab/campaign-<date> HEAD`. The archived ledger
   can then still name the old branch's commits, and steps 3 and 6 bring
   them over from it. Then move the old ledger, `CAMPAIGN.md`, to
   `archive/<date>/`: `init.py` writes a new one only if there's none.
   Every other file stays where it is, bucket files and corpora included.
   The steps below update them.
3. Start a new branch at the release with
   `init.py --branch new --base <release tag>`, which also writes the new
   ledger. Set the new ledger's status to `running`, and add
   fuzz-campaign's line to its In progress stack (ledger.md). The old branch stays
   as it is. Then bring over the old campaign's commits since its base,
   without the `fuzz(fix)` ones:
   <!-- ci: release-rebase -->
   ```sh
   c=$(git rev-list --reverse --no-merges --invert-grep --grep='^fuzz(fix)' <old_base>..refs/seclab/campaign-<date>)
   [ -z "$c" ] || git cherry-pick $(printf '%s\n' "$c")
   ```
   If a commit conflicts, resolve the conflict, then run
   `git cherry-pick --continue`.
4. Remove the old `base` worktree, then build the new `base`: the release
   plus our harnesses, without our fixes.
5. Run each still-open bug's reproducer on the new base. The reproducer
   doesn't go through the harness, so a harness change since the bug was
   found doesn't affect the verdict.
6. Still-open bugs are blocking, so they're handled before the gate. For
   each bug:
   - **fixed upstream** (the reproducer passes): record the fixing commit
     as the bucket's Fixed upstream, released in `<release tag>`
     (`fuzz-triage`'s fix.md, "Check the precondition, then freshness").
     Our old fix isn't re-applied.
   - **still open, with a fix:** cherry-pick the old fix's commits
     (`fuzz(fix): <bucket>`, from the archive ref) onto the new branch.
     If they apply, rerun the validation (`fuzz-triage`). If the
     cherry-pick conflicts or the fix no longer fixes the bug, fix the
     bug again instead.
   - **still open, without a fix:** fix it (`fuzz-triage`).
7. Merge the old corpora right away, on the current build of the new
   release: the persistent corpora plus every unmerged run corpus, as in
   analyze.md, "Merge and minimize". Mark those runs' analysis `done` in
   the archived ledger.

   Then update the threat model (`security-threat-model`), and rank
   changed code first. For each old target with scope files:
   - update the scope files for files the release moved, removed or
     added;
   - write the target's sinks again (targets.md, "Sinks"): their files
     and lines may have changed, so their states start over.

   Then run the gate, develop, long runs and analysis as usual.
