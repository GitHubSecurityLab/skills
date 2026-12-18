# PVR Triage Analysis: [GHSA]

Provisional AI assessment. Maintainer review required.

**Advisory repository:** [reporting owner/repo]
**Source repository:** [code owner/repo; may differ from the advisory repository]
**Advisory:** [private advisory URL]
**Advisory updated:** [source_updated_at]
**Comments read:** [number, and whether that's all of them; which couldn't be read and why, or that it couldn't be told]
**Claimed severity:** [severity]
**Vulnerability type:** [class]
**Affected revision examined:** [full SHA, version, or unavailable]
**Current revision examined:** [separately resolved HEAD SHA, or unavailable]

## Source Selection

[Automatic discovery or explicit override. Explain the project-identity and
source evidence for the chosen repository: observed documentation/package
mapping and pinned file/function/manifest checks. Note relevant alternatives
actually considered, unresolved version/access limitations, and why the source
is a clear match. Selecting a repository is not confirmation of a vulnerability.]

## Verdict

**Verdict:** [CONFIRMED / UNCONFIRMED / INCONCLUSIVE] for the reported security vulnerability.

**Code finding:** [CONFIRMED / UNCONFIRMED / INCONCLUSIVE] for [specific code behavior].

[State the security scenario assessed, its primary reason and degree of
confidence. Separate missing evidence from disconfirming evidence. A confirmed
code finding does not by itself establish a security violation. Static evidence
can suffice; a PoC is not mandatory. When
evidence establishes a non-security issue, say "This is
not a security vulnerability in the reported scenario" under the UNCONFIRMED
security verdict, even if the code finding is CONFIRMED. Missing evidence remains
INCONCLUSIVE, not proof of a non-security issue.]

## Code Verification

[Source repository, pinned paths/lines, entry point, attacker control,
preconditions, propagation, dangerous operation, and existing checks. Both
examined SHAs belong to the source repository. Cite evidence for and against
the claim. If the reported behavior wasn't checked, say so plainly; code read
only to identify the repository belongs under Source Selection.]

## Validation Results

[Omit when no supervised validation was performed. Otherwise list exact
revision, approved commands, scanner results, PoC and control results, exit
codes, reachability evidence, and environment limitations.]

## Severity And CVSS 3.1

[Is claimed severity accurate, overstated, understated, or unresolved? Explain
actual impact and preconditions. Give the justified vector and verified base
score, or explicitly state that numeric scoring is unverified/not applicable.
For inconclusive claims, distinguish a hypothetical scenario from observed risk.]

[For an established non-security issue, state that security severity and CVSS
are not applicable; do not assign a Low vulnerability rating to an ordinary bug.]

## Duplicate And Prior Reports

[Other GHSA IDs, structural versus semantic match, reasons, differences, and
whether this report adds evidence. Do not copy other private descriptions into
the reporter-facing reply.]

## Patch Status

[still_vulnerable / patched / could_not_determine, at the recorded HEAD SHA.
Explain any relevant code change and remaining affected releases.]

## Security Policy Compliance

[Omit if no policy is accessible. Otherwise distinguish reporting-repository
and source-repository policies by their repository and path. Cite supported
versions, scope, required evidence, exclusions, reporting channel, and any
conflicts or unavailable policies.]

## Report Quality

[High / Medium / Low, with concrete accurate/missing/incorrect details,
including those in the reporter's comments.
Known reporter login or unidentified.
Report quality measures evidence quality, not whether a vulnerability exists.]

## Recommendations

[One to three specific maintainer actions. No GitHub state has been changed and
no response has been sent. Apply the [disposition rules](../references/responses.md#recommended-disposition).
Include unresolved questions and reply draft path.
For an established non-security bug or feature request, recommend a public issue
only after a maintainer confirms disclosure is safe. Do not redirect unresolved
security claims or copy private report details into a public issue.]