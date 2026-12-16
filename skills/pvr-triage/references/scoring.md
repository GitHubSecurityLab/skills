# Scoring And Evidence Rules

## Inbox Completeness

GitHub shows a repository's private reports and draft advisories only to its
admins, security managers, and each one's collaborators, and only through a
classic token with the `repo` scope or a fine-grained or app token with
"Repository security advisories" read permission. It leaves out the rest
without an error, so a short or empty list can hide reports. `inbox` checks
the user's role and, when it lists nothing, gh's token, and explains any gap
in `warnings`, which `compare` and `rank` repeat. The helper can't read the
permissions of a fine-grained or app token, such as a codespace's
`GITHUB_TOKEN`, so it warns about one whenever nothing is listed, naming
`GH_TOKEN` or `GITHUB_TOKEN` if gh uses that instead of a stored login. If
GitHub doesn't show the user's role, or reading the repository fails, `inbox`
keeps the reports it listed and warns that the list may be incomplete. An
inbox cached by an older helper, or by an older copy of this skill, recorded
no check, so `compare` and `rank` warn about it until `inbox` runs again. The
inbox has no reports only if `count` is 0 and `warnings` is empty.

## Inbox Priority

Priority is an intake heuristic, not CVSS, exploitability, or verified severity.

| Claimed severity | Weight |
| --- | ---: |
| critical | 4 |
| high | 3 |
| medium | 2 |
| low or unknown | 1 |

Add one each for a cited file path, reproduction steps/PoC, and line numbers.
Maximum score: 7. The helper requires all three fields to be JSON booleans;
missing keys, numeric booleans, and strings such as `"false"` are errors.

| Score | Suggested action |
| --- | --- |
| 5-7 | Triage Immediately |
| 3-4 | Triage Soon |
| 2 | Triage |
| 1, no comments | Likely Low Quality -- Request Details |
| 1, comments or no count | Likely Low Quality -- Read Discussion First |

The signals come from the description alone, so a report with comments may
already have the details a request would ask for.

A bare critical report scores 4, not 7. Scores are sorted descending, with
oldest `created_at` first for ties. Missing dates show unknown age and sort last
within their score. `rank` skips an advisory whose saved assessment has the
same advisory `updated_at`, was made against the source repository that the
advisory's latest `fetch` selected, and saw as many comments as GitHub's list
now counts. Comments don't change `updated_at`, so a reply posted or deleted
since the assessment, such as one sending details the reply asked for, returns
the report to the queue; an assessment saved before the helper read comments
saw none. An edited comment leaves the count alone, but a later `fetch` that
sees it marks the assessment `stale`, as `pending` shows, and `rank` queues
every stale report. It also queues one saved with the fast-close shortcut an
earlier version had, which skipped the code check, until a full triage
replaces it. Each queued report shows GitHub's count as `comments`. GitHub
doesn't document it; where it's missing, `rank` says so in `warnings`, the
report's `comments` is null, and an assessed report is listed in
`unconfirmed` rather than skipped, since a reply can't be ruled out: check it
with `status`. So is one whose latest `fetch` didn't confirm that every
comment was read, such as none of three for a caller with only read access:
the reporter may have sent details there that the assessment never saw. Each
`unconfirmed` entry gives its `reason`. The inbox can mix code repositories; each
advisory is checked against its own selection. If an advisory is fetched again
with a different `--source-repo`, it returns to the queue until it is
assessed again; a `fetch` without one keeps the saved selection. Updating
source code without changing the advisory does not invalidate this cache:
re-triage to refresh patch status when needed.

For `rank --signals FILE`, the file is an object like:

```json
{
  "GHSA-xxxx-xxxx-xxxx": {
    "has_file_references": true,
    "has_poc": false,
    "has_line_numbers": true
  }
}
```

Presence measures specificity only. A nonexistent filename still needs
verification and may later lower the report's quality rating. Version
information and code snippets influence the quality rating, not priority.

## Prior Reports

`similar` finds earlier assessments in the same reporting repository about the
same selected source repository, including reports closed since. It compares
the bug class with each saved `vuln_type` and the component with each saved
`affected_component`. Two values agree when they share a CWE ID or, CWE IDs
aside, one contains the other as whole words: `CWE-22`, `path traversal`, and
`directory traversal (CWE-22)` all agree with `path traversal (CWE-22)`, and
`StaticFiles` agrees with `StaticFiles.lookup_path`. A plain `path traversal`
doesn't agree with a bare `CWE-22`, so write both, as step 2 of SKILL.md asks.
`similar` ignores `unknown`, and `unclassified` and `unspecified` from older
copies of the assessment example. It searches a saved `triage.md` only when
that assessment records neither value, skipping the template's headings and
labels. A word match alone may be spurious: inspect whether it actually
concerns the same component or issue. Each match gives its security
`verdict`, never `code_finding`, its `quality`, whether it's `reviewed`, and
whether it's `stale`: a later `fetch` found that report's advisory, comments,
or selected source changed since its assessment. A stale match keeps its
review, which records what the maintainer approved, but its verdict may be
out of date: read the report again before relying on it.
An older verdict may refer only to code behavior: check its scope before
relying on it.

## Saved Reports

Only the maintainer's `review` command, run in their own terminal, marks a
bundle reviewed. It saves a hash of the assessment, report, and reply:
changing any of them, or the bundle's selected source repository, removes the
review until the maintainer reviews it again. `review` applies `record`'s
checks to the saved files, so a hand edit that breaks them, such as a
lowercase verdict, is refused before the maintainer is asked to confirm. It
hashes the files when it asks and refuses if they change before the
maintainer confirms, so a save in the meantime isn't approved unseen.
`pending` and `similar` show whether each bundle is `reviewed`, and
`respond-batch` skips unreviewed ones.
Review hashes detect edits; they are not cryptographic proof of reviewer
identity. Re-running a GHSA replaces its local assessment.

A bundle that can't be read in full, such as one missing `response.md`, with
invalid JSON, or whose verdict, code finding, or quality isn't a supported
value, doesn't stop `rank`, `pending`, or `similar`: they leave its saved
triage out and name the GHSA and the problem in `warnings`, so
`rank` queues the report again. Restoring or fixing the file, or triaging the
report again, repairs it; ask before replacing a reviewed or edited bundle.

`record` checks a new assessment more strictly than older bundles are read.
Its `snapshot_id` must be the one the advisory's latest `fetch` returned, so a
draft written before a fetch that brought a reply can't be saved as if it had
read it. Its `source_selection` must be `explicit` or `automatic`, with a
`reason`, and an `automatic` one needs `evidence`. A CONFIRMED or UNCONFIRMED
verdict or code finding needs an `evidence` entry citing a line of the
selected source repository at `ref_sha`, as `owner/repo@SHA:src/file.py:42`
or `https://github.com/owner/repo/blob/SHA/src/file.py#L42` (line ranges such
as `:42-50` or `#L42-L50` too); a bare SHA, a path without a line, line 0, a
line number with more after it, a path outside the repository (leading `/`
or `..`), or another repository doesn't count, and notes can
accompany it. `patched` and `still_vulnerable` need such a citation at
`head_sha`; without one, use `could_not_determine`. These rules check that
evidence can be traced, not that a conclusion is right. `record` reads the
snapshot files once, so a refresh during a save can't make it record comments
it never checked. It also notes a hash of each file it saves, and refuses to
save over files edited since, naming them, or over files an older helper
saved, which it can't tell from edits, unless rerun with `--replace-edits`
after the maintainer agrees.

The assessment's `source_comments` records what the fetch saw of the
discussion: GitHub's total (`count`, null if it gave none), how many comments
were listed (`visible`), whether that's all of them (`complete`, null if
unknown), the latest post or edit, and a `fingerprint` of the listed comments'
IDs, bodies, and times. Any later difference in the total, the listed
comments, the latest time, or the fingerprint, which covers posts, edits
(even within the same second), and deletions, makes the assessment `stale`.
While the snapshot is the one it was saved from, every value it records must
be exactly what `record` wrote, so a hand edit, such as an unknown total
claimed as zero, makes it `stale` too, and `review` refuses it. A refetch
that only learns what was unknown, with the discussion unchanged, doesn't.

The helper writes reports only where no other user can reach them or replace
the way to them. The directory, or one above it, must be the current user's
and closed to everyone else, and each directory above the topmost such one
must be the user's or root's and closed to writes by others, unless it's
sticky, like `/tmp`, and what's in it is the user's. It refuses otherwise,
before anything is saved, naming the directory at fault, and never changes
permissions itself: `chmod 700` the output directory, `chmod go-w` the one
named, or choose a private directory. Windows permissions can't be checked
this way, so there it writes only inside the user profile, which only that
user can read by default.

`record` takes the reporter from the advisory, whatever the assessment says:
the account that submitted the report, which GitHub makes the advisory's
author, or for an advisory a maintainer created, its first credited reporter.
Credits never decide a submitted report's reporter, even when GitHub gives no
author, since the reporter becomes a collaborator on the advisory and can edit
them. `fetch` gives this `reporter`, lowercased, or null when there's none.

## Duplicate Detection

`compare` reads the cached inbox from `inbox`. It and `rank` refuse one cached
for a state other than their `--state`, `triage` by default, since `inbox
--state draft`, for testing, replaces the triage inbox; both label their output
with the state. Given the GHSA being triaged, `compare` includes that report
from its latest `fetch` when the inbox doesn't list it, such as a draft, and
says so in `warnings`. Fingerprints use nonempty CWE IDs,
from `cwes` or `cwe_ids`, ecosystem/package names, exact version-range strings,
source file paths, and normalized summaries. Version strings are not evaluated
as semver intervals, and each is kept with its package: the same range for two
packages isn't shared, and a range for a package the report doesn't name is
ignored. Package names are compared ignoring case, even where a registry keeps
it: names that differ only in case almost always name the same project, such
as the Go modules `github.com/Sirupsen/logrus` and `github.com/sirupsen/logrus`,
one repository on GitHub. pip names (PEP 503) also treat runs of `-`, `_`, and
`.` alike, and Rust names `-` and `_`. File paths
come from the description's text and its links to files on GitHub, without a
leading `./` or a `#L10` line anchor; a path with `..`, such as `../config.yaml`
in a PoC, is a traversal payload rather than a project file and is ignored.
So are names that run on, such as `tool.js.map`, a source map rather than
`tool.js`, or `src/worker.js/README.md`, which isn't `src/worker.js`, and paths
over 1,024 characters or 64 segments, which no project
plausibly has and which would make comparing reports costly.
System headers in PoC code, such as `stdio.h` in `#include <stdio.h>`, are
ignored too, since unrelated PoCs share them; `#include "lib/ws.h"` names a
project file and counts.

- Strong: same package plus a shared CWE, file, or version string.
- Moderate: same package alone, or a shared CWE and file.
- Weak: any other structural overlap, including an identical normalized summary.
- None: insufficient shared metadata, not proof of distinct vulnerabilities.

Differences count against a match: when both reports name packages, CWEs, or
files and none could be the same, the pair is at most weak, whatever else it
shares. So is a pair whose latest fetches selected different code
repositories, `source_repos` in `differences`: reports about different code are
different bugs, however alike they read, and stay leads without becoming a
`Likely Duplicate`. A report not fetched yet has no selection to differ by.
An XSS (CWE-79) in `src/render.js` and an SQL injection (CWE-89) in
`src/db.js` of the same package and version range are weak, not strong. Each
match lists these fields in `differences`. A path that ends another, such as
`upload.py` and `src/upload.py`, could name the same file, and a package whose
ecosystem is `other` or missing could be any package of that name, so neither
is a difference; only identical paths and packages count as shared, though.
CWE IDs must match exactly: CWE-22 and CWE-23 differ.

Strong matches join reports into clusters, also through other reports, but a
cluster never holds two reports that differ. A report that names no CWE, for
example, can strongly match both an XSS and an SQL injection in the same
package: it could duplicate either, so it's listed in `ambiguous` instead of
joining them, and the other reports are regrouped by their strong matches.
Specifically, a report is left out when, for any of packages, CWEs, files, and
code repositories, the other reports in its group that it doesn't differ from,
and that name one, couldn't all name the same one. Those reports are its
`candidates`, whether or
not it strongly matches them, and `differ_on` lists, for each such field, the
candidates that name each value. Compare its description with each candidate.
A cluster joined through other reports can still hold different bugs, so
review pairwise evidence.

All pairs are examined for clustering and ambiguity and counted by strength,
but only 1,000 matching pairs retain detailed evidence: strong pairs first,
then moderate, then weak, each in input order. `total_matches`, `match_counts`,
`omitted_matches`, and `matches_truncated` describe that limit in both `compare`
and `rank` output. Always disclose omitted evidence; a retained sample is not
an exhaustive duplicate review. Semantic comparison is
the model's separate, labelled judgment from actual descriptions and code paths.
An advisory inbox can contain reports for different codebases; do not assume
that a shared reporting repository or a batch source selection proves identity.
Never infer a duplicate from who the reporter is.