# Targets

A target is an entry point where attacker-controlled data enters, plus the
checks that decide what counts as a bug.

## Reads

What the steps in this file read. Paths are relative to `.seclab/fuzz/`
unless they start with `.seclab/`:
- `.seclab/threat-model.md`: Context, Past advisories and CVEs, Sources,
  Sinks, Paths. If it's missing, invoke `security-threat-model` first.
- `CAMPAIGN.md`: Targets, Harnesses.
- `coverage/project.scope` and `coverage/merged/` when they exist;
  `decisions.md`: rejected gap groups and measurement gaps.

## Steps

1. **Recon of existing fuzzing.** Look before writing anything new:
   existing harnesses count as targets already covered, and their gaps are
   candidates for extension, not for new harnesses. Look at:
   - Harnesses in the repo:
     `rg -n -e 'LLVMFuzzerTestOneInput|DEFINE_\w*PROTO_FUZZER|FUZZ_TEST|@FuzzTest|fuzzerTestOneInput|it\.fuzz|module\.exports\.fuzz|__AFL_LOOP'`,
     plus folders such as `fuzz/`, `fuzzing/`, `oss-fuzz/`, `tests/fuzz/`.
   - OSS-Fuzz (optional extra information; nothing depends on it):
     `gh api repos/google/oss-fuzz/contents/projects/<name>`. If the
     project is there, read `project.yaml`, `build.sh` and the harnesses
     in that folder. Public coverage:
     `curl -s https://storage.googleapis.com/oss-fuzz-coverage/latest_report_info/<name>.json`
     points to the latest HTML report and a per-file `summary.json`
     (replace `gs://` with `https://storage.googleapis.com/`). Fuzz
     Introspector shows reachable-but-unfuzzed functions at
     `https://introspector.oss-fuzz.com/project-profile?project=<name>`.

   **Baseline:** build the existing harnesses locally and replay their
   corpora (`fuzz-harness`, `fuzz-coverage`), so ranking uses measured
   coverage. Build the harnesses kept in `google/oss-fuzz` from copies
   (language skill). A harness that doesn't build after one attempt is
   recorded as unmeasured, and one still replaying as pending. The
   repository's seeds are often not the corpus to replay: for an OSS-Fuzz
   project, replay its public corpus (`fuzz-harness`'s seeds.md).
   - If a harness's baseline doesn't reach the entry point's callees, it
     used the wrong corpus: record that harness as unmeasured and look
     for the right corpus.
2. **Project-wide gaps.** At baseline (`SKILL.md`, "Recon and ranking")
   and each Refresh, inspect uncovered production code
   (`fuzz-campaign`'s ledger.md, "Inspect project-wide gaps"). Look for:
   - **modules no harness links:** production files built as executables
     or libraries that no harness links. They show zero hits. A JS module
     that no harness loads has no data: `summary --scope` marks it as
     incomplete, not 0%. OSS-Fuzz coverage and Fuzz Introspector don't
     show these modules. A module that only a pending harness links isn't
     a gap.
   - **Untested public workflows:** Public APIs, modes or call sequences
     that existing harnesses do not exercise. Compare public interfaces
     (headers, exports or API documentation) with harness calls and
     merged coverage by function, not just by file: a covered file
     can contain an untouched API.
     Group related gaps into workflows.
   - **variants of a fuzzed entry point** that no harness calls, with a
     different buffer or state contract, such as a length-taking or
     streaming variant, or an in-place API. They run the same code under
     other preconditions: rank them by that difference, not by uncovered
     branches.
   - **harnesses that check nothing:** they call a transformer, such as a
     serializer, normalizer, diff or minifier, without checking its
     output or calling its inverse, or call a validator without checking
     its verdict. A round-trip, validator or differential property there
     is a cheap extension (`fuzz-harness`'s properties.md).
3. **List candidates** from:
   - the threat model's sources;
   - **Public APIs that process untrusted data**, either directly or
     through handles or objects created from that data;
   - the fix sites in the threat model's Past advisories and CVEs: the
     fixed function and its siblings;
   - the gaps from step 2, including those of existing harnesses;
   - sinks the threat model doesn't mark unreachable.

   For each candidate, fill in the Entry point line and the Candidate
   section of `targets/<id>.md` (template in ledger.md next to this file):
   - entry point, using the outermost function real callers use;
   - what the attacker controls;
   - **checks**: sanitizers or the engine's detectors, DoS signals, and
     properties. Flag the candidates that suit property checks:
     - an encode/decode or parse/serialize pair (round-trip);
     - two implementations or modes of one operation (differential);
     - normalizers (idempotence);
     - validators (postconditions or differential);
     - those the project's property-based tests cover (the Property tests
       column of the threat model's Sources);
   - setup and prior state it needs;
   - how to call it, from the project's tests and examples (`path:line`).
4. **Rank all candidates cheaply.** Rough estimates rank them all; only
   the top 1–3 get scope files and sinks (steps 5–6). Rank in this order:
   1. Keep public APIs with plausible attacker-influenced input paths
      as candidates even if no deployed caller is known. Drop only
      candidates the threat model shows are unreachable or take only
      trusted inputs, or that lie outside the requested scope; record why.
   2. Uncovered attack-surface code the candidate would reach. Estimate it
      roughly from the module or files the candidate obviously calls, and
      from their coverage in the baseline when there is one.
   3. Bug likelihood: reachable sinks and hotspots, complexity, bug
      history, never fuzzed before, changed since the last release
      (`git diff --stat <latest tag>..HEAD`). A new campaign on a new
      release ranks changed code first.
   4. Cost: setup and state the harness must build, external
      dependencies, build difficulty. Among similar candidates, the
      cheaper one goes first.
5. **Scope files for the top 1–3 only** (static estimate). A target's
   coverage counts only its scope files, where its attacker-controlled
   data is processed. Starting at the entry point, follow the calls with
   `rg`, ctags or the agent's code navigation. Keep files where attacker
   data is processed (parsing, decoding, validation, sinks). Stop at code
   the threat model excludes (logging, CLI front ends, tests, trusted
   configuration).
   - If the code is C/C++ and `fuzz-reachability` from the AFL++ project
     is installed, it can replace the manual walk (`fuzz-c-cpp`'s
     coverage.md, "Optional tools").
   - If the code is TypeScript, the paths depend on the format
     (`fuzz-js`, "Choose the harness format"):
     - CLI targets (`fuzz-js`'s coverage.md, "TypeScript"): first build
       the candidate's modules as `fuzz-js`'s build.md says; it takes
       seconds. Write their `.js` paths here, and their lines in step 6;
       the reasons name the `.ts` files.
     - Jest fuzz tests through `ts-jest`: coverage names the `.ts` files
       and, with `"sourceMap": true`, their lines (`fuzz-js`'s jest.md,
       "Setup"). Write those paths here, and those lines in step 6.

   Write each file with a one-line reason into the target file, and the
   bare paths into `targets/<id>.scope`. With coverage data, measure the
   scope:
   `python3 .seclab/fuzz/bin/coverage.py summary .seclab/fuzz/coverage/merged/<latest>.lcov --scope .seclab/fuzz/targets/<id>.scope --root .`.
   If you measured scope coverage, its uncovered branches may reorder the
   top candidates. The scope's branch coverage is the first value of the
   target's Scope branches in the index: `not measured` without data, or
   if a harness that may cover the scope hasn't been measured yet.
6. **Sinks** for the same top candidates, leaving out the sinks and
   hotspots the threat model marks unreachable: at most `sink_groups`
   groups (Settings) per target in every language, those on the threat
   model's paths first.
   - Java/JS: the threat model's sinks that fall into the scope files,
     one group per sink kind and function. Record whether the engine's
     detector sees each group: yes, partly or no.
   - C/C++: files, processes, network and output sinks as for Java/JS; no
     detector sees them. For memory safety, only the threat model's
     hotspots in the scope files: one row per hotspot function, at its
     first statement, with kind `hotspot`. Don't group their sites yet.
     The diagnosis does that, and only for hotspots that fuzzing reaches
     but doesn't trigger (`fuzz-coverage`, "Check the sinks").
   - Write the sinks to `sinks/<id>.tsv`, tab-separated, with the header
     `id file line code group kind note`. Write a summary into the target
     file, such as "20 of 140 groups tracked".
     `code` is the site's call or statement as written on its line, such
     as `memcpy(out, d + 1, len)`. After a fix or patch shifts the code,
     `coverage.py sites` finds the line again by its `code`, if no other
     line in the file has the same text.
7. **Present.** Interactive mode shows the ranked list, with checks and
   scope, at the targets checkpoint (`fuzz-campaign`), and asks whether
   develop gets a budget. Develop takes candidates from the top of the
   ranking until the user or the budget ends develop, or none is left.

**Refresh** when develop picks the next target:
- recheck step 2 against current harnesses and merged coverage, not
  just the existing ranking; add useful missed candidates;
- record rejected gap groups in `decisions.md` with a brief reason;
  revisit them when that reason no longer holds;
- update the threat model if a new source or path changes its assumptions;
- mark done targets and re-rank with the current merged coverage;
- do steps 5–6 for new top candidates.

**Before an early exit,** do a Refresh, then check project-wide line
coverage in the current merged snapshot (`fuzz-campaign`'s ledger.md,
"Reporting coverage"):
- **Below 80%, or with missing, incomplete or stale coverage:** strongly
  challenge "no useful work remains": recheck major gaps and public
  workflows from Refresh for viable in-scope, attacker-reachable work.
- **Below 50%:** presume useful work remains until specific evidence
  rules out each promising area or workflow group.

These thresholds trigger scrutiny but do not prove that uncovered code
is reachable. A blocker on one harness does not rule out other
workflows.

## Done when

- Every candidate has an entry point, attacker control and checks.
- The top 1–3 also have scope files with reasons, and sinks (C/C++:
  hotspots).
- The ranking is written with a one-line reason per target.
- Existing harnesses were built and replayed first, or recorded as
  unmeasured, or as pending if the user chose to rank on partial results.

## Pitfalls and shortcuts to reject

- Ranking by "this function looks important". Rank by uncovered attack
  surface.
- Internal helpers as entry points. Bugs there may be impossible through
  the real API, and they make false positives likely.
- A CLI `main()` as the target when the code is used as a library. Fuzz
  the library API unless the CLI on untrusted files is the deployment.
- A new target whose workflow an existing harness already contains. Extend
  that harness instead.
- Grouping C/C++ sink sites before the first diagnosis (step 6).

## Writes

What the steps in this file write or change. Paths are relative to
`.seclab/fuzz/` unless they start with `.seclab/`:
- `targets/<id>.md`: Entry point and Candidate; for the top 1–3, Scope
  files and Sinks, `targets/<id>.scope` and `sinks/<id>.tsv`.
- `CAMPAIGN.md`: Targets table (status `candidate`, rank order; scope
  branches when the scope is set).
- `coverage/project.scope`: the production code's paths, if missing.
- `decisions.md`: reasons for rejecting gap groups; measurement gaps.
- `.seclab/threat-model.md`: changed assumptions, if any.
