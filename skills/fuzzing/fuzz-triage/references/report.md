# Report

A report is useful when a maintainer can confirm the bug in minutes, see
why it matters, and apply a tested fix. It must not be stale (already
fixed), already known, or sent to the wrong project. The user sends the
report; for a vulnerability, through the project's private channel. The
one exception is step 10: a report the user approved goes out through the
project's private vulnerability reporting.

## Reads

What the steps in this file read. Paths are relative to `.seclab/fuzz/`
unless they start with `.seclab/`:
- `crashes/<bucket>.md` and `crashes/<bucket>/`: verdict, root cause,
  minimized input, reproducer, regression test, fix commit, validation
  and review, Fixed upstream, Report.
- `.seclab/threat-model.md`: deployment and attacker, for the impact.
- `CAMPAIGN.md`: Settings (`report_format`), base commit, Next actions.
- `reports/<id>.md`, at a checkpoint that waited (step 8).

## Steps

1. **Freshness:** run fix.md's check ("Check the precondition, then
   freshness") again if upstream moved since it last ran. If it never ran,
   as for a report asked for before any fix, run it now. Here the check
   only records what it finds; it never leads to a fix or a commit. If
   upstream fixed the bug, step 5 says what the draft gives as the fix.
2. **Known-bug search** in:
   - public issues and pull requests
     (`gh search issues --repo OWNER/REPO "<function>"`, the same with
     `gh search prs`);
   - recent commits touching the function;
   - OSV:
     `curl -s -d '{"package":{"name":"<pkg>","ecosystem":"<ecosystem>"}}' https://api.osv.dev/v1/query`.
     For C/C++ libraries without a package ecosystem, query by commit:
     `curl -s -d '{"commit":"<tested sha>"}' https://api.osv.dev/v1/query`;
   - GitHub Security Advisories
     (`gh api 'advisories?ecosystem=<ecosystem>&affects=<pkg>'`).

   If the project is in OSS-Fuzz: note that OSS-Fuzz issues stay private
   until fixed, so a shallow bug may already be known to the maintainers.
3. **Ownership.** If the root cause is in a dependency, vendored or not,
   the report goes to that project; note the downstream impact on this
   one.
4. **Project rules.** Read `SECURITY.md`, CONTRIBUTING and any policy on
   AI-assisted reports or contributions, and follow them (reporting
   channel, required details, language rules). Some projects ask for
   reports written in the reporter's own words; raise such rules at the
   report checkpoint. For a project on GitHub:
   - Without a `SECURITY.md` of its own (in the root, `docs/` or
     `.github/`), it may use its owner's:
     `gh api -H 'Accept: application/vnd.github.raw' repos/<owner>/.github/contents/SECURITY.md`.
   - Check whether it takes private vulnerability reports:
     `gh api repos/<owner>/<repo>/private-vulnerability-reporting` prints
     `{"enabled":true}` if it does.
5. **Write the draft** to `.seclab/fuzz/reports/<id>.md`. A
   `vulnerability` gets a security report:
   - default (`report_format: advisory`): the fields of a GitHub Security
     Advisory, with the template in advisory.md next to this file;
   - `report_format: ghsl`: GitHub Security Lab's report format, see
     ghsl.md next to this file.

   Every other real bug goes into a "bugs found by fuzzing" draft for its
   project: an ordinary bug report without CVSS. A project gets at most
   two such drafts, one for the bugs sent privately and one for those sent
   in public:
   - If the hold-back rule (`fuzz-campaign`, safety rules) covers the
     bug, the report is still sent privately, through step 9's channels,
     since the attacker-path judgment can be wrong. A
     `possible_vulnerability`'s entry says which callers it would affect
     and that none was found, so the maintainers can judge.
   - Otherwise it's sent in public, through step 9's channels.

   All drafts draw on the same facts. Keep each one short and factual:
   what, where, how to reproduce, impact, fix. No long generated prose.
   Include the removable disclosure line, e.g. "Found with AI-assisted
   fuzzing; reproduced and reviewed by <name>." The draft's fix:
   - A fix of ours comes from its branch (fix.md, "The fix's branch"):
     the draft's patch is `git format-patch` of the branch's commits, and
     its tested commit is the upstream commit the branch starts at. Until
     the user has reviewed the patch as it is now, it's labeled
     "mechanically validated; semantic review pending".
   - If the bucket is Fixed upstream, the fix is upstream's commit, not a
     patch of ours, and gets no review label. Give that commit where the
     draft has the fix (advisory.md: Suggested fix; ghsl.md:
     Remediation), with the fix tested by the reproducer failing on the
     tested commit and passing on HEAD. Give the first release with the
     fix as the patched version, or "none yet". If no release has the
     fix, ask the maintainers to release it. In a security report, ask
     them to publish an advisory.
   - If the bug has no fix of ours and isn't Fixed upstream, the draft's
     fix is one of these:
     - "Suggested fix: none" and the reason, when fix.md found no safe
       fix;
     - otherwise "Suggested fix: not attempted", as for a report asked
       for before any fix.
6. **Severity** (vulnerabilities). Start from the crash type's impact in
   `verdicts.md`. Then write a CVSS 3.1 vector based on the worst
   deployment the verdict names (verdicts.md, "Attacker path"), which
   sets metrics such as attack vector, privileges and user interaction,
   and justify each choice in one line. The score follows from the
   vector (FIRST calculator: https://www.first.org/cvss/calculator/3.1),
   and its rating (Low, Medium, High or Critical) is the bug's only
   severity, wherever one is given.
   - If the project uses CVSS 4.0, use it; GitHub advisories also accept
     it.
7. **Reproducer package** in `crashes/<bucket>/`, referenced from the
   draft. It holds:
   - the harness-independent reproducer and its output. A maintainer can
     build and run the reproducer against the tested commit without our
     harness. For C/C++, it comes with a short build script that builds
     the library and the reproducer with the campaign's sanitizer flags
     (`fuzz-c-cpp`'s regression.md);
   - the tested commit.

   It holds no harness and no crashing input: the reproducer shows the
   bug on its own, and a harness may reach another bug that isn't public
   yet. Harnesses go upstream later (`fuzz-campaign`'s upstreaming.md).
8. **Report checkpoint** in interactive mode, or when the user wants to
   review a draft. Show the user:
   - the draft;
   - the patch with the review's answers (fix.md, "Review what the patch
     means");
   - the open points, such as fixed upstream but unreleased, project
     rules and severity choices;
   - the next steps.

   Once the user has reviewed the patch, drop the draft's review label
   and record the review in the bucket's Fix section. When the checkpoint
   is done, take its `report checkpoint` line off Next actions, if it has
   one.
   - In autonomous mode, unless the user wants to review the draft now,
     the checkpoint waits for them, and the label stays. Add
     `fuzz-triage: report checkpoint — reports/<id>.md` to Next actions,
     once per draft, not per bucket. An autonomous session that reaches
     that line leaves it there and goes on with the next action. The
     handover lists the draft (`fuzz-campaign`'s autonomous.md).
   - If the draft's fix is "not attempted": offer the fix ("fix this
     crash", fix.md), then update the draft.
9. **Next steps for the user** (in the summary, not in the draft). For a
   vulnerability, or another bug sent privately (step 5):
   - For maintainers of the project: create a draft repository security
     advisory
     (https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/fix-reported-vulnerabilities/create-repository-advisory).
     Develop the fix in the advisory's temporary private fork
     (https://docs.github.com/en/code-security/tutorials/fix-reported-vulnerabilities/collaborate-in-a-fork),
     not in the public repository. The bug's fix branch goes there
     (fix.md, "The fix's branch"). A bug fixed upstream
     needs no fork: its fix is already public. Once the fix is merged,
     publish a new release that contains it, unless a release already
     does. Then publish the advisory, or close it if the maintainers don't
     judge the bug a vulnerability: a bug sent as an ordinary bug report
     may not be one. The held-back harnesses and tests land once the bug
     is public and fixed upstream (`fuzz-campaign`'s upstreaming.md).
   - For everyone else: report through the first of these the project
     has:
     - the channel its `SECURITY.md` names (step 4). Private
       vulnerability reporting counts only if step 4 found it enabled;
     - private vulnerability reporting
       (https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately),
       if enabled;
     - a private contact the maintainers give when asked, in an issue or
       message with no details of the bug.

     Follow GitHub Security Lab's coordinated disclosure policy
     (https://securitylab.github.com/advisories/#policy) as a reference.
     If the channel is private vulnerability reporting, offer to submit
     the report (step 10).

   For a bug sent in public: the user files its draft as an issue or pull
   request, following the project's rules. Each fix of ours goes upstream
   on its own branch (fix.md, "The fix's branch").

   Record each bug's Disclosure in its bucket file from what the user
   says: `reported <date, channel>` once they sent the report, and
   `public` once the bug is public. That's when its advisory or issue is
   published, the release notes name it, or the maintainers agree that it
   can be discussed openly. A fix in the public repository alone doesn't
   make it public.
10. **Submit through private vulnerability reporting,** in interactive
    mode only, when step 9's channel is the project's private
    vulnerability reporting and the user wants the agent to send it. The
    user approves each report after seeing what is sent and where;
    approval for the campaign or for several reports doesn't count. Don't
    submit if step 4 found a rule against AI-assisted reports, or one
    asking for the reporter's own words, or if the repository isn't the
    bug's own project (step 3).
    - Write the request body to `.seclab/fuzz/reports/<id>.json`, from
      the draft:
      - `summary`: the draft's title, at most 1024 characters;
      - `description`: the rest of the draft in Markdown, at most 65535
        characters. A report takes no attachments: put the reproducer
        inline, or, if it doesn't fit, say it's available on request;
      - `vulnerabilities`: one entry per affected package, e.g.
        `{"package": {"ecosystem": "npm", "name": "<package>"}, "vulnerable_version_range": "<= 1.4.2", "patched_versions": null}`.
        The ecosystem is one of GitHub's (`npm`, `maven`, `pip`, ...), or
        `other`, as for a C/C++ library. `patched_versions` is `null`
        while no release has the fix;
      - `cvss_vector_string`: the draft's CVSS vector, if it has one;
      - `cwe_ids`: the draft's CWEs, e.g. `["CWE-787"]`.
    - Show the user the body and the repository, and submit only on their
      yes. The command prints the report's URL:
      `gh api --method POST repos/<owner>/<repo>/security-advisories/reports --input .seclab/fuzz/reports/<id>.json --jq .html_url`.
    - Record the bug's Disclosure as `reported <date, private
      vulnerability reporting>`, with that URL.
    - Leave out `start_private_fork`: pushing our fix to the advisory's
      private fork is the user's step, once the maintainers invite them.

## Done when

- Freshness, known-bug search and ownership are checked and recorded.
- The draft exists, with reproducer package and fix. The fix is one of
  these: ours, upstream's commit, "Suggested fix: not attempted", or
  "Suggested fix: none" and the reason.
- A vulnerability's draft is in the chosen format, with severity.
- The user has the next steps.

## Pitfalls and shortcuts to reject

- Skipping the freshness check.
- Inflating severity. Justify each CVSS metric from the deployment the
  verdict names.
- Long, generic text.
- Sending, posting or filing anything, apart from step 10's approved
  report. The user does that.
- Putting a held-back bug's regression test or fix (`fuzz-campaign`,
  safety rules) into a public pull request before the bug is public and
  fixed upstream.

## Writes

What the steps in this file write or change. Paths are relative to
`.seclab/fuzz/` unless they start with `.seclab/`:
- `reports/<id>.md`, the reproducer package in `crashes/<bucket>/`;
  with step 10, `reports/<id>.json` and the report on GitHub.
- The fix's branch, `seclab/fix-<bucket>` (fix.md).
- `crashes/<bucket>.md`: Report, Disclosure. `CAMPAIGN.md`: Open crashes
  (Report `drafted`), Next actions (step 8).
