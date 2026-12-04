# Autonomous mode

For an unattended campaign, the agent needs full permissions, which a
skill can't grant. Before going on, tell the user:
- how to grant them for their agent (table below). Where the agent
  restarts, `--continue` keeps the conversation;
- that the skills tell the agent never to push, open issues or pull
  requests, or post anything, but an agent can ignore an instruction:
  only an environment without push credentials makes sure. Recommend a
  codespace or VM, never a machine with credentials that matter;
- that the fuzzed code, its build scripts and its tests will run without
  further confirmation.

Then go on without waiting.

| Agent | Grant full permissions | Notes |
|---|---|---|
| GitHub Copilot CLI | `/allow-all`, then `/autopilot` | Allows all tools, paths and URLs. When the agent stops early, autopilot continues on its own, at most 5 times; for more, restart with `copilot --continue --yolo --autopilot --max-autopilot-continues 1000`. |
| Claude Code | Restart with `claude --continue --dangerously-skip-permissions` | Skips permission prompts. Auto mode isn't enough: its classifier blocks some of the skills' commands, such as `curl \| bash` and `rm -rf "$F/..."`, and stalls an unattended run after repeated blocks. |
| OpenAI Codex | `/permissions`, then Full Access | Skips approvals and the sandbox, as starting with `codex --dangerously-bypass-approvals-and-sandbox` (alias `--yolo`) does. It doesn't trust the plugin's hooks: trust them in `/hooks` first (README). |

## Behaviour

- Take the top candidate at every choice and log it in `decisions.md`.
- The stopping rule comes from the request: "autonomously, 3 targets"
  means the top 3, and "for 4 hours" means 4 hours of develop. If the
  request gives none, develop gets the default 8 hours (`SKILL.md`, the
  stopping rule). Record the rule in Settings (`stop_rule`).
- At the start, the first-build notice becomes a warning that also
  states the stopping rule.
- Before stopping, check every picked target against the Done when
  sections of `fuzz-harness` and `fuzz-coverage`, and the target's
  findings against `fuzz-triage`'s Done when. For a missing item, do the
  step behind it, or record why it can't be done. Then take
  fuzz-campaign's line off `CAMPAIGN.md`'s In progress stack.
- The safety rules (`SKILL.md`) still apply.
- Never wait for input. When a decision truly needs the user (for example,
  no safe fix exists), record it as `needs-decision` and move on.
- Long runs: when develop is done, do `SKILL.md`'s "Fix and report",
  then give the long-run commands and stop. The status stays `running`:
  only the user ends a campaign. Never poll or sleep for the runs; the
  user runs them and asks for the analysis.
- Record in `decisions.md` the UTC time (`date -u +'%Y-%m-%d %H:%M'`)
  when each develop pass starts and ends, and when "Fix and report"
  ends. The handover message (below) says how long each took, since
  "Fix and report" runs past develop's budget.
- The message that hands over the long-run commands starts with the
  base and what it means for the results:
  - the base, how far it's behind and the latest release, as recorded in
    `decisions.md` at Setup;
  - how many findings upstream had already fixed (Fixed upstream in
    their bucket files);
  - the targets set aside because upstream's fix couldn't be adapted to
    the base;
  - if the base isn't the latest release, how to fuzz that instead: a new
    campaign on it, which only the user starts (new-release.md).
- The handover message also lists what waits for the user:
  - each report draft that waits at its checkpoint (`fuzz-triage`'s
    report.md, "Report checkpoint"), with its open points, such as
    severity choices or a fix upstream but unreleased;
  - how to review them: ask to review the report drafts;
  - the findings in Progress `needs-decision` or State
    `needs investigation`.
- Keep tool output short (tails, summaries) to save context, except
  `init.py`'s, which is read in full.
