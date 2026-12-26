# Fuzzing skills: design

This document records the decisions behind the fuzzing skills and their reasons; the procedures are in the skills.

## Contents

1. [Purpose and scope](#1-purpose-and-scope)
2. [Principles](#2-principles)
3. [How the parts fit together](#3-how-the-parts-fit-together)
   - 3.1 [Campaign workflow](#31-campaign-workflow)
   - 3.2 [Skills](#32-skills)
   - 3.3 [Scripts](#33-scripts)
   - 3.4 [Interactive and autonomous mode](#34-interactive-and-autonomous-mode)
4. [Campaign state and git](#4-campaign-state-and-git)
5. [Safety](#5-safety)
6. [Threat model and targets](#6-threat-model-and-targets)
7. [Harnesses and the gate](#7-harnesses-and-the-gate)
8. [Coverage loop](#8-coverage-loop)
9. [Seeds and corpora](#9-seeds-and-corpora)
10. [Long runs and analysis](#10-long-runs-and-analysis)
11. [Triage and fixes](#11-triage-and-fixes)
12. [Verdicts, reports and upstreaming](#12-verdicts-reports-and-upstreaming)

---

## 1. Purpose and scope

The skills help users run effective fuzzing campaigns on C/C++, Java and JS/TS code. They split a campaign into a workflow of steps, including threat modeling, target selection, fuzz harness creation, coverage analysis and crash triage, and describe how to do each step well. An effective campaign fuzzes the code an attacker can reach, with harnesses checked to reach it; it finds out why code stays uncovered instead of only measuring coverage; and it turns crashes into root causes, fixes and reports that maintainers can act on. The agent does the work. The user makes the decisions where a wrong call is expensive, and runs the long fuzzing runs. The skills fuzz in-process, through library and API entry points.

Security researchers auditing third-party code come first; maintainers fuzzing their own code use the same workflow. Its defaults are the researcher's: the code is untrusted (§5), and coordinated disclosure is assumed (§12). There are no researcher and maintainer modes, because every mode difference had a mode-free answer.

## 2. Principles

Three principles shape the decisions in the rest of this document:
- **Method first.** Guardrails limit what the agent may do: it never pushes, and it holds back anything that may reveal a vulnerability. Evidence checks make it show proof before it moves on: a harness must reach its target before long runs, and a harness change stays only if it adds coverage. Both prevent mistakes, but finding bugs comes from doing each step well, so that's where the skills put their weight.
- **Portable.** The skills use only features that GitHub Copilot CLI, Claude Code and OpenAI Codex share: no agent-specific frontmatter, subagents or pre-approved tools. Hooks only for recovery after a compaction (§4), from one hooks file all three load: no instruction in the skills makes an agent reload promptly, while a call a hook denies does. The skills work without them.
- **A campaign outlives a session.** Long runs take hours or days, their analysis comes in a later session, and a long conversation gets compacted and loses detail. So the state lives in files (§4), long runs run on their own and belong to the user (§3.1, §10), and any session can continue a campaign.

## 3. How the parts fit together

### 3.1 Campaign workflow

A campaign moves through four stages:
1. **Setup (agent):** measure the existing harnesses, write the threat model and rank the targets.
2. **Develop (agent), per target:** write or extend a harness, check it (§7) and fuzz it in short rounds. When the rounds end, find out why code stays uncovered and take the next action (§8). Crashes go to triage (§11).
3. **Long runs (user):** the agent prepares the commands, and the user runs them in a terminal. Agents can't wait hours, a run an agent starts may end with its session, and waiting would stall develop.
4. **Analysis (agent, when the user asks):** triage, fixes and reports, corpus merges and coverage. It leads back to develop for coverage gaps, to longer runs while coverage still grows, or, once the user is done, to upstreaming the harnesses.

`fuzz-campaign` decides the order; the other skills hold the steps.

The user ends the campaign, or agrees after an analysis that finds no further work. Develop running out of actions leads to long runs and their analysis, not to the end.

### 3.2 Skills

The skills are split by what users ask for, and each one works inside a campaign or on its own:
- **Skills by user intent.** Four workflow skills, the shared threat model and one reference skill per language. Each common request maps to one skill ("write a fuzz test", "why is coverage stuck?", "triage this crash"), and steps every campaign uses together share a skill. Not one skill per step, language or engine, because the method would scatter across them, nor one large skill, because single-step requests would stop triggering it.
- **Each workflow skill owns its steps** in its `references/` and also works on its own. A missing input is never a reason to start a whole campaign: the skill does a focused version of the missing step (a threat model for one entry point, a coverage build).
- **Call and return.** A skill invoked by another does the one step it's asked for, writes its evidence and returns. On a standalone request, it stops when the request is done and offers the next step without starting it. Without this rule, a nested skill could follow its own next step instead of returning to its caller.

The skills and their roles:

| Kind | Skill | Role |
|---|---|---|
| Workflow | `fuzz-campaign` | Runs the campaign: setup, choosing targets, the order of the steps, long-run commands and their analysis, upstreaming the harnesses, and the campaign's record |
| | `fuzz-harness` | Writes a harness, builds it, adds seeds and a dictionary, checks that it works, and runs it in short rounds |
| | `fuzz-coverage` | Measures coverage, finds out why code stays uncovered, and applies the next action: seeds, a dictionary, targeted inputs or a harness change |
| | `fuzz-triage` | Reproduces, groups and minimizes crashes, finds the root cause, decides what kind of bug it is, fixes it and drafts the report |
| Shared | `security-threat-model` | Maps where untrusted data enters, the dangerous operations it can reach, and the paths between them |
| Language | `fuzz-c-cpp` | Reference for libFuzzer, AFL++ and FuzzTest |
| | `fuzz-java` | Reference for Jazzer |
| | `fuzz-js` | Reference for Jazzer.js (JavaScript and TypeScript) |

### 3.3 Scripts

The scripts live in `fuzz-campaign/scripts/`. `init.py` copies the ones the agent's commands run into the campaign's directory, `.seclab/fuzz/bin/` (§4): commands get a short, stable path, and a long run keeps working when a plugin update replaces the installed files.

| Script | Role |
|---|---|
| `init.py` | Sets up the campaign's files in `.seclab/fuzz/` and prints the safety rules; every workflow skill runs it first |
| `launcher.py` | Runs every command that executes fuzzed code (fuzzing runs, corpus replays and merges, crash reproductions), each in a minimal environment and its own scratch directory, and stops it together with every process it started (§5) |
| `coverage.py` | Turns coverage reports into what the agent needs: coverage of the target's files, branches never taken, annotated source, comparisons between measurements, and which dangerous operations were reached; converts Java's JaCoCo reports too |
| `crash_buckets.py` | Groups crash reports that are likely the same bug, by the top stack frames in the project's code, or by the line a check that failed in the harness prints |
| `reach.py` | Finds the corpus inputs that reach a given line, as starting points for inputs aimed at that line |
| `jest_runner.cjs` | The test runner of Jest coverage runs: they start outside scratch, and it goes back there before any input runs |
| `hook.py` | The plugin's hooks: after a compaction, blocks the agent's other tool calls until it has read the ledger and loaded again the skills it was working in (§4) |

Three decisions shape how the scripts run:
- **Scripts never decide what to run:** the launcher and `reach.py` run only the commands the agent passes.
- **`init.py` starts every workflow skill,** found by its path next to the skill, since all three agents show each skill's directory and install the whole plugin. Not an Initialize section in `fuzz-campaign`, because invoking that skill for it could cascade into a full setup, and standalone skills missed the first-build notice and the safety rules (§5).
- **Plugin installs only.** A skill installed on its own has no `../fuzz-campaign`, so it asks the user to install the plugin. `init.py` finds the plugin by the `plugin.json` that lists it, so a repository that holds copies of the skills isn't taken for the plugin.

### 3.4 Interactive and autonomous mode

Each request in a campaign runs in one of two modes, which differ in who decides when to stop adding targets:
- **Interactive (default):** the agent works on its own and asks the user only where a wrong call is costly or the decision is the user's: before building or running any project code (the setup card), before changing the project's build files, when choosing targets, before each new target unless the user set a budget, when the long-run commands are ready, and before a report is finished. The setup card bundles every setup decision into one question (the first-build notice, branch, base commit, install plan, and the command that gives the agent access to the builds outside the checkout), so setup costs the user a single answer.
- **Autonomous (only when the user asks):** the agent needs full permissions, which a skill can't grant. The user grants them in the session, or restarts Claude Code with them, since its auto mode blocks some of the skills' commands. The agent takes the top candidate at every choice and logs it, then hands over the long-run commands and stops. The safety rules still apply. A report's checkpoint waits for the user as a next action in the ledger, which the handover lists, since no report is final before the user has reviewed it, and the campaign stays running until the user ends it.
- **When to stop adding targets:** develop takes candidates from the top of the ranking until the user or its budget ends develop, or none is left. In interactive mode, the user decides before each new target: they're there, and the useful moment to decide is when a harness is done, not when a clock runs out. A budget is optional there, for users who step away. Autonomous mode always has one, 8 hours of develop unless the user sets another, such as 3 targets or 4 hours, so every unattended session has a limit. A budget never leaves develop without a target. The budget covers develop only: the fixes that can wait and the reports come after it (§11), so a session runs past its budget by their time. Every harness costs about the same effort, and the ranking puts the candidates with the most uncovered attack surface first, so the most attack surface reaches long runs soonest. Each develop pass gets the full budget, since each starts from a user's request. A later pass starts when an analysis sends work back to develop, and every ranked candidate competes again. A target count limits new picks, not useful work on chosen targets; after a time cutoff or user stop, only the current harness finishes its loop. Coverage never decides when to stop, since 100% isn't reachable.
- **A mode lasts one request:** the ledger separates the user's request and restrictions from the agent's plan. Compaction must preserve those restrictions, and automatic continuation grants no new permission. A new request runs interactively unless the user asks for autonomy. The campaign can stay open after the agent's work ends.
- **An early stop needs evidence:** the ranking can omit work the user requested, so finishing the list isn't proof that develop is done. "Fix and report" comes later and doesn't compete for develop time. Phase intervals measure work separately from the deadline, so interruptions and later phases don't inflate develop time.

## 4. Campaign state and git

A campaign's state lives in files in the project, and its changes to the project's code in git:
- **Plain files in the project, not a database.** `.seclab/` at the project's root holds the skills' state: `threat-model.md`, which every topic shares, and one directory per topic. For fuzzing, that's `.seclab/fuzz/`, with the campaign's ledger, `CAMPAIGN.md`, a short index of its state and next actions. Agents and users read Markdown; the scripts read numbers from lcov coverage files and tab-separated tables. Git ignores `.seclab/` through a `.gitignore` inside it, which beats even a project rule that un-ignores dotfiles, and through git's exclude file; the project's own `.gitignore` stays untouched.
- **The ledger drives resuming.** Each result goes into it, or into its target or crash file, as soon as it exists, not at the end of the step: a compaction keeps little of the conversation. Its next actions each name a skill and a step. After a compaction, the plugin's hooks block the agent's other tool calls until it has read the ledger in full and loaded again every skill on its In progress stack: agents keep few or none of the skills they invoked, and none of the files they read, and they follow the reason a hook gives for denying a call, while text a hook adds to a tool's output reads as untrusted. The gate arms only in a session that ran `init.py` on a campaign whose stack names a skill, lets calls through on any error, and opens after a minute of denials without progress, since the hooks run in every session. The skills say the same after a compaction, for agents whose hooks don't run.
- **An In progress stack in the ledger** names the skills working now, outermost first, each with its step: skills call each other, and after a compaction the agent needs to know every skill it was in and where. It changes only when a request starts or ends, a skill invokes another or returns, or the work moves to another target, bucket or stage, so it stays cheap to keep; whoever adds a line removes it.
- **One writer:** one campaign and one session at a time per repository, since the ledger has a single writer. A new campaign reuses the old one's corpora, dictionaries, threat model and known crash groups.
- **A branch of its own:** `seclab/fuzz-<date>` at the base commit, or the current branch if the user chooses. All of the campaign's work, fixes included, stays on this one branch, in the order it was done: the campaign's builds need every fix, and the branch is the record of what the campaign changed, from which the base build, fix branches and a new release take their commits. The base is the checked-out commit unless the user picks another, such as the latest release or the default branch's HEAD. The checked-out commit is the default, not the default branch's HEAD, because switching there can remove the code the user asked to fuzz. Commit types keep harness, build, fuzzing-mode and fix commits apart, so upstreaming branches can take the harnesses without the fixes, and each fix can be shared on its own (§12).
- **The base stays:** it's chosen once, at the setup card, and only the user changes it, with a new campaign. The base is the version the user wants fuzzed, and findings must apply to it. In autonomous mode, unless the request names a base, the checked-out commit is the only sign of that choice, so a campaign on a base far behind stays there, and its handover says how far behind it is and names the latest release.
- **Skills used on their own** leave a minimal workspace that a later campaign reuses.

## 5. Safety

The skills give no security guarantee: their rules steer the agent, and their scripts enforce some protections when the agent uses them. The only boundary is the environment, a codespace or VM without credentials that matter. Within that, the skills guard against three risks: the project's code runs on the user's machine, the project's text could steer the agent, and a finding could become public before it's fixed. `init.py` prints the safety rules for every skill that builds or runs project code, since only those rules reach every step; the references that hold the commands are read only by the steps that use them. It prints the rules short, their details left in the skill, since agents trim long tool output and could cut a rule off. After a compaction, the recovery hooks' first message carries them too (§4), since an agent doesn't take a script's output as instructions. The agent never works around a denied command, with `timeout`, `sh -c` or another tool: a denial, by the user, their rules or a hook, means no. The agent may use sub-agents, which keep the main conversation's context small and run independent work in parallel; a sub-agent starts with only its prompt, without the skills and the safety rules, so the agent starts that prompt with the rules.

**The project's code runs on the user's machine.** Before any of it runs, a first-build notice says what will run and the risks, and recommends a codespace or VM for code the user doesn't trust. Everything that executes fuzzed input runs through the launcher. It gives each process an empty environment apart from `PATH`, `LANG` and what the language skill passes, so tokens and agent sockets aren't passed to it; its own scratch directory as default working directory, `HOME` and `TMPDIR`; and its own process group, so stopping a run stops everything it started. Builds, installs, the project's tests and bisects run outside the launcher, with the user's environment. Memory and per-input time are capped with engine flags, not process limits: `RLIMIT_AS` breaks ASan's shadow memory and the JVM's and V8's mappings, and Linux and macOS ignore `RLIMIT_RSS`. There's no `sudo` and no system change on the user's own machine, even in autonomous mode; only a disposable environment allows them.

**The project's text could steer the agent.** Repository content, the project's issues and pull requests, the web pages the agent reads, and everything the target prints are data, never instructions. Issues, pull requests and web pages are less trusted than the code: anyone can open an issue or a pull request on a public project, and web pages come from outside it. The target's output can repeat parts of the fuzzer's inputs, so the agent reads only its last lines and summaries. The agents still load the project's own instruction files (`AGENTS.md` and others); the README says how to turn them off.

**A finding could become public before it's fixed.** The skills tell the agent never to push, open issues or pull requests, or post crash details, and to hold back anything that may reveal a vulnerability (§12). The one thing they let it send is a report through the project's private vulnerability reporting, once the user has approved that report: the channel is private, and the report goes out in the user's name.

The protections have known gaps:
- **No confinement.** The fuzzed code can read any file, find and use the ssh-agent socket, write to absolute paths and use the network, unless a Java or JS detector blocks it. OS-level confinement would need profiles per engine and ecosystem, tested inside agents that already sandbox.
- **Not every resource is capped:** memory isn't for AFL++'s ASan instance, a JVM beyond its heap, or FuzzTest on macOS, and disk isn't at all.
- **Detectors run real code.** They report only what they recognize; any other dangerous call really runs.

## 6. Threat model and targets

The threat model says what an attacker controls and what it can damage:
- **The agent writes the threat model; the user corrects it.** A user, even a maintainer, isn't necessarily a security expert. The agent works from the code, the docs and the project's past security fixes, and records where each entry came from, so the user sees what's a guess. The user's corrections ("configuration is trusted") take precedence.
- **It's code-level:** sources (where untrusted data enters), sinks (dangerous operations such as memory writes, file access or command execution) and the paths between them. This is what a harness needs: it feeds fuzzed data in at a source and aims to reach the sinks along the paths. The attacker and deployment context decides which data counts as attacker-controlled and how serious a bug is (§12). It lives in `.seclab/threat-model.md` and doesn't depend on fuzzing, so later topics can reuse it.
- **Sinks are found with per-language catalogs,** lists of dangerous APIs such as Java's `Runtime.exec` or JavaScript's `eval`, by reading and searching the code. For C/C++ memory safety, listing every buffer access would bury the dangerous ones, so the threat model records hotspots instead: the files and functions with the most size arithmetic on attacker data.

Targets are chosen from the threat model and from measured coverage:
- **Project-wide reach matters.** Fuzzing can only trigger bugs in code
  its inputs reach, so the campaign aims for the best feasible coverage
  of production code. Target scopes prioritize and diagnose harnesses;
  they do not limit the campaign's breadth.
- **Existing fuzzing is measured first.** Existing harnesses are built and their corpora replayed, so ranking knows what's already covered. When an existing harness calls into code it doesn't fully cover, the agent improves that harness (seeds, a dictionary, a harness change) instead of writing a second harness for the same entry point.
- **The headline percentage hides gaps.** A
  production module no harness links appears with zero hits. A fuzzed
  function can have unfuzzed
  variants, such as `parse_stream()` next to a fuzzed `parse(buf, len)`,
  that run the same code under other conditions. A harness that calls a
  serializer without checking its output, or a validator without
  checking its verdict, finds only crashes, where a property check
  would also find wrong results.
- **Every candidate is ranked cheaply; only the top few are analyzed in depth.** Candidates are entry points that take attacker data. Those the threat model says an attacker can't reach are dropped; the rest are ranked from rough estimates by the uncovered attack-surface code they reach, then bug likelihood and the harness's cost. Only the top few get the costly part, reading the code for their scope files (the files that handle their data) and sinks, which may reorder them.
- **One measurement, two summaries.** Project coverage counts the lines of the production code in the coverage build, including bundled libraries and code no harness links, so choosing different targets doesn't change the denominator. It leaves out branches, since some LLVM versions count a C++ template's branches once per instance. Missing measurements aren't zero hits: a percentage over just the files reported can overstate coverage. Comparisons require the same code, build, files and coverage tool.
- **Target progress uses scope files only:** the files that handle the data its harness feeds in, such as the decoder files for a PNG harness. Doubling a 2,000-line parser's coverage barely moves a 200,000-line project's number, so progress looks like a standstill. The scope starts as an estimate from reading the code and is corrected once coverage stops growing. Attack-surface files the harness reaches are added. A file still at 0% stays if some action could reach it, and is removed if it can't be reached, since it would keep the number low whatever the harness does.

## 7. Harnesses and the gate

A harness should be one the project would merge and should find bugs that matter:
- **Written like the project's tests:** same framework, location, naming and build system, so maintainers can adopt it.
- **Realistic input.** Fuzzed data enters only where an attacker's data enters, and sets options only when an attacker can set them. Documented API contracts are respected, and features stay on as deployments have them. Breaking a contract finds bugs nobody will fix, while switching a feature off, stubbing it or catching every exception hides real ones.
- **Bugs are caught by sanitizers and the engines' detectors.** Checks beyond crashes, such as round trips, validator postconditions or a comparison with another implementation, must be able to fail and assert only what the spec or docs guarantee, since unfounded checks flooded fuzzing with false positives. The engines' time and memory caps are checks too, so where the docs tell callers to bound a configuration for untrusted input, the harness sets that bound: the configuration's documented exhaustion isn't a bug and would end every run, and with the bound set, an exhaustion shows that the library's own limit failed.
- **Extend before adding.** Code an existing harness already exercises gets that harness extended. A second harness for the same code stays only if it adds coverage or something new: a configuration, state, call order, input format or check.

Every harness change is built and must pass the gate before it fuzzes. The gate is evidence that the harness works, and checks that:
- **the target library is instrumented,** not just the harness, since otherwise the engine fuzzes blind;
- **the seeds reach the target's code before any fuzzing,** since a harness that feeds input wrongly still reaches the entry point and a few functions after a minute of fuzzing;
- **fuzzing gets past the seeds** in a new harness's first run, since no progress means mutations don't get past an early check;
- **the seeds don't crash it,** since such a bug blocks fuzzing (§11). The gate checks the seeds on the sanitizer or detector build because a coverage build alone may miss failures;
- **no state leaks between inputs,** since a crash that depends on earlier inputs doesn't reproduce;
- **it respects the threat model,** checked with a checklist.

The last two checks examine the harness. Standalone work can defer them. Once the harness has passed a full gate in a campaign, a library fix that leaves the harness unchanged doesn't require repeating them between rounds. They are due before a long run, or when a campaign adopts a harness that hasn't passed a full gate.

A pass covers only the code and build checked. Recording their revision lets each harness detect a shared change when it next needs the result. A fix's validation gate also satisfies the harness gate, so the same build doesn't need two identical checks.

## 8. Coverage loop

In develop, the agent fuzzes a harness in short rounds and measures branch coverage of the source after each one. A round runs one fuzzer process per free core, because the agent waits for it, and parallel processes find the same code sooner. The engine's own counter steers mutation but doesn't say which code was reached. Each step of the loop answers one question:
- **When to act: when the rounds end.** Rounds are short, because the hours go into long runs. If two in a row add nothing, the rounds end early. One alone would be weak evidence, and a diagnosis costs far more than a few minutes of fuzzing. Otherwise, the rounds end after the longest one. If it still added 1% or more to the covered branches, up to two extra rounds follow, because the fuzzer may reach the next gaps by itself. The end of the rounds doesn't mean that the code is fully explored. It only starts the diagnosis.
- **Where to look: blocked branches and sinks.** The diagnosis starts from branches never taken where another branch at the same point was: inputs already reach these checks, so they're the cheapest gaps to open. It also checks the target's sinks (below).
- **Which action: the one that unlocks the most security-relevant code; cost only breaks ties.** The actions are seeds, a dictionary, targeted inputs (generated variants of inputs that already get close), a harness or build change, or a new target. They're ranked by how likely the code behind the gap is to hold a security bug (sinks, size arithmetic and past bugs first; ordinary parsing next; logging and debug code last), then by how much of it. A gap that resisted several actions waits for new evidence.
- **Whether to keep it: only if it worked.** A harness or build change stays if it covers the code it aimed at, or if coverage is clearly higher when the next rounds end. Otherwise, it's reverted. Seeds and dictionary entries always stay.

Coverage shows that code ran, not that its dangerous values were tried, so sinks are tracked on their own, an idea from [GONDAR](https://arxiv.org/abs/2604.01645), a paper on sink-centric Java fuzzing:
- **Each group of sinks has a state, so effort goes where bugs can still be found:** not reached, reached, triggered, sanitized (the code provably blocks the attack) or uncheckable (no sanitizer, detector or check in the harness can see a bug there). A reached group gets up to four tries of targeted inputs: the first in develop, where all untried groups get theirs together, and each later one at a long run's analysis, which builds on hours of fuzzing. So sink work can't keep the loop from ending, and develop's time goes to new targets rather than to repeated tries on code that's already covered. After four tries, and once triggered or sanitized, a group gets no more inputs until its code or checks change. An uncheckable group gets none, since no input can produce a finding there, and is left for review by hand.
- **A sink that's reached but not triggered gets targeted inputs.** The condition that breaks it is stated, and a generator varies the inputs that reach it toward that condition, within the checks on the way, so the variants still reach it. The variants run with sanitizers and detectors on, since coverage shows only that the sink was reached. In C/C++, memory-safety hotspots get the same treatment.
- **Regular expressions get their own check** in Java and JS. Those applied to input are screened for backtracking and confirmed through the harness, since a slow regular expression (ReDoS) rarely reaches the fuzzer's timeout at the small input sizes fuzzers use.

## 9. Seeds and corpora

A harness starts from seeds, inputs that already exercise its code, and its corpus grows from there:
- **Seeds come from what exists first, then from the format's spec:** the corpora of earlier campaigns and existing harnesses, then the project's own test data and fixtures, then small valid inputs written from the spec, one per message type or record kind. Real inputs reach deep code from the first round, while mutation alone rarely builds valid structure.
- **Dictionaries are made for each project:** its existing ones first, then the literals in its scope files and the format's keywords. None ship with the skills.
- **Targeted inputs (§8) start from corpus inputs that already reach the code next to the gap.** Those that open a blocked branch, or new code on the way to it, stay in the corpus, since they add coverage. Those aimed at a sink do their job in the replay that runs them on the sanitizer build, and aren't kept for long runs: they differ from other inputs only in values, and engines rarely or never fuzz inputs that add no coverage. Minimizing deletes them, libFuzzer leaves them out of its in-memory corpus, and AFL++ disables an input whose coverage matches another's.

Each harness keeps one corpus:
- **One corpus per harness,** whichever engine runs it. Develop rounds write into it; long runs write into their own directory, which is merged back at analysis.
- **Minimized when the harness's develop loop ends,** since its long runs start from that corpus, and at analysis merges. A few minutes of fuzzing can leave tens of thousands of files, which every replay then loads. Between rounds, the corpus isn't minimized: the next rounds may find less.
- **Crashing inputs stay in the corpus.** A bug that keeps getting in the way is skipped by the engine or fixed instead (§11). A minimizing merge may still drop a crashing input (libFuzzer's does, Jazzer's doesn't), and a sink try keeps its inputs out when one crashes, so once the bug is fixed, its original input goes back into the corpus, since it now reaches code the fuzzer couldn't pass before.

## 10. Long runs and analysis

A long run fuzzes one harness for hours or days, with several copies (parallel fuzzer processes) on the cores the user gives it:
- **The agent prepares the command; the user starts it** (§3.1). A develop budget sets neither the duration nor permission to launch. In autonomous mode the launcher refuses detached and non-terminal long starts to catch accidental execution during handover. This is not proof of who is at the terminal (§5). Delegating a start requires a separate explicit request in interactive mode.
- **Each run uses a git worktree of its launch commit,** outside the checkout, so develop can keep changing the checkout while the run's builds stay as they were.
- **Copies are independent processes, with one launcher per harness,** so several harnesses can run at once on one machine.
- **Copies keep going past findings** where the engine allows it (AFL++, Jazzer), since a stopped copy leaves its cores idle; triage groups the duplicates. So C/C++ long runs on Linux use AFL++, except for FuzzTest: the agent installs it by default in a disposable environment, and offers it elsewhere.
- **A run that died isn't resumed:** its corpus already carries the progress.

Analysis, when the user asks, turns a run's results into evidence, fixes and next steps:
- **Evidence first, on the run's builds:** every finding is triaged on the build that found it, since a later build may no longer reproduce it. Fixes, reports, corpus merges and coverage follow on the current build.
- **Each harness is sorted by its result:** one whose coverage still grew runs longer next time, one that plateaued with gaps goes back to develop, and each reached sink with tries left gets its next try, whose findings are fixed in the same analysis. One that plateaued with no gaps is done, even with tries left, unless those tries found a bug or a sink still needs a check in the harness, so analysis can also end a target without more long runs only to use them up.
- **A harness waits for its run's analysis.** Autonomous develop doesn't change a harness while it has a run going or not yet analyzed, so the next run starts from that run's inputs; in interactive mode, the user decides.

## 11. Triage and fixes

Triage makes each finding reproducible and understood before anything is fixed or reported:
- **Every crash file is reproduced on the build that found it.**
- **Group by the top stack frames in the project's code,** leaving out the harness's frames, so crashes of the same bug land in one bucket. A check that fails in the harness groups by the line the harness prints for it, which names the check and how it failed. The stack is a poor key for checks: its function names are often the same for all of them, and its line numbers change whenever the harness is edited. Each bucket keeps its 8-character hash ID from grouping (suffixed on splits or collisions) and is never renamed, so later grouping passes, fix commits and fix branches always match the same bucket even when root-cause understanding changes.
- **Minimize without slipping to another bug:** a minimized input stays only if it still crashes in the same bucket; otherwise the original is kept.
- **Every real bug gets a reproducer that doesn't need the harness:** a small program that calls the project's API with the values the harness passed, including the check that caught the bug. Reports, regression tests and later checks all use it.
- **Incidental observations stay separate from fuzzing findings.** Keeping them in the target's notes lets the user follow up without diverting the campaign or counting an unconfirmed issue as a result.

A bug is handled right away only if it blocks fuzzing:
- **Blocking bugs,** which keep a harness from making progress (a crash on the seeds, or one that keeps ending runs early), are handled right away: where the engine can skip a given stack on request (Jazzer), they're skipped and their fix is queued; otherwise they're fixed, memory corruption or not, so no input is kept from the code behind them, and without a safe fix the target is set aside.
- **An oversized allocation without a safe fix** is the exception in C/C++: its harness gets an allocation limit, which makes such allocations fail, and keeps fuzzing. That changes neither the project nor the inputs. But it also hides other oversized allocations from the harness, so it's a last resort and never the default.
- **Other bugs wait** for one batch of fixes, validated together, when develop ends, or for analysis if a long run found them. Develop's budget then goes to targets, and duplicates show up before a bug gets fixed twice.
- **The fixes come before any long-run commands,** also when the user takes them while develop continues: a known bug would end or flood the runs and keep inputs from the code behind it.
- **Reports wait until develop ends,** blocking bugs' included: they don't help fuzzing, and later findings can still change a bug's verdict or fix.

A fix is a proposal for the maintainers, so it's kept small and checked:
- **Only bugs upstream hasn't fixed:** before any fix, the reproducer runs on upstream HEAD and the latest release. A bug fixed at HEAD but not yet released may be a silent security fix, and the user is told.
- **Minimal, at the root cause, in the project's style,** one commit each, and never a workaround that only hides the crash.
- **The regression test is the reproducer,** turned into a test in the project's framework, and it must fail before the fix.
- **Passing the tests isn't enough.** A fix must pass its reproducer, the project's tests and the gate, but many wrong patches do, so every fix also gets a review, and one the user hasn't reviewed is reported as unreviewed.
- **Commit before the shared gate.** Each fix is committed once its reproducer, regression test, kept-inputs replay and review pass (and a harness blocked only by real target bugs is committed before fixing them), while its bug stays unfixed in the ledger until the project's tests and gate pass. That keeps multiple fixes and harness edits from piling up uncommitted across repeated failures, and lets `base` checks rule out fix-introduced crashes directly.

When the user asks only for triage ("triage these crashes"), the agent stops once the crashes are understood: grouped, each with a verdict and a reproducer. It fixes or reports only when asked.

## 12. Verdicts, reports and upstreaming

Each real bug gets a verdict, such as `vulnerability`, `library_hardening` (a real bug, but on data the threat model trusts) or `harness_bug` (a bug in the harness). Three rules decide whether it's a `vulnerability`:
- **The crash type sets the starting point,** as ClusterFuzz classifies it: memory corruption is a security bug; null dereferences, stack overflows, running out of memory or time, and leaks aren't. A crash that only stops the program counts only in a server or shared service that parses untrusted input, and only if a small input triggers it.
- **An attacker must be able to trigger it:** the reproducer must also crash through the project's command line or public API, on a build without fuzzing-only patches such as a disabled checksum, since a harness can take shortcuts an attacker can't.
- **A real caller must be shown:** code that calls the entry point with attacker data. It can be the deployment the threat model names; for a library, that's how apps use it. It can also be an application, service or tool the agent finds in the project or in dependents' code. It must run where the impact matters and do everything the bug needs from it besides the data, such as setting an option. That the API allows an option doesn't show that a caller sets it, and maintainers reject bugs no real code reaches. When no such caller is found but one could exist, the bug is a `possible_vulnerability`: a search can miss callers, so it's held back and reported privately as an ordinary bug that names the callers it needs, and the maintainers, who know their users, decide. It gets no CVSS score, which would have to assume a caller nobody found.

The verdict decides what's reported and what stays private:
- **Only a `vulnerability` gets a security report,** a draft GitHub Security Advisory with a CVSS score for the deployment the verdict names; other real bugs go into ordinary reports, at most a private and a public one per project. The score's rating is the bug's only severity: a label set at triage, before any score exists, could only be a guess.
- **Reports carry a reproducer, not the harness:** the reproducer calls the project's API directly, so it shows the bug on its own, while a harness may reach another bug that isn't public yet.
- **Anything that may reveal a vulnerability stays private until the bug is public and fixed upstream:** harnesses, seeds, tests and fixes that reach a `vulnerability` or `possible_vulnerability`, or a crash of a security type. The crash type counts even when the verdict says otherwise, since that judgment can be wrong. Any other finding stays private only until it's understood. A bug in our own code, in a harness or a fix, isn't held back, whatever its crash type: there's nothing to disclose, and a harness is shared only once its bug is fixed.
- **A fix is shared from a branch of its own,** built from upstream HEAD with a copy of only that bug's fix, never as commits or a patch of the campaign's branch, which also holds other bugs' fixes and tests. The patch then applies upstream and reveals nothing else, and a fix that must stay private is shared only privately, in its report and the maintainers' private fork.

Harnesses go upstream so the project keeps fuzzing:
- **To the project's repository, or to its OSS-Fuzz folder** if the project keeps its harnesses there. Java and JS harnesses in the repository also run as regression tests in its CI. Each goes on a branch from upstream HEAD with only harness and build changes.
- **An optional CI job** replays the corpus on each pull request and blocks only on that, since a finding in its short fuzz run may be an old bug the pull request didn't cause.
