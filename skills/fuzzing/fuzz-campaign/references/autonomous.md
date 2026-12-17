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
  request gives none, develop gets the default 8 hours (`SKILL.md`, "The
  stopping rule"). Record the rule in Settings (`stop_rule`).
- At the start, the first-build notice becomes a warning that also
  states the stopping rule.
- Record in `decisions.md` the UTC time (`date -u +'%Y-%m-%d %H:%M'`)
  when each develop pass starts and ends, and when "Fix and report"
  ends, before preparing the long-run commands.
- The safety rules (`SKILL.md`) still apply.
- Never wait for input. When a decision truly needs the user (for example,
  no safe fix exists), record it as `needs-decision` and move on.
- Keep tool output short (tails, summaries) to save context, except
  `init.py`'s, which is read in full.

## Pre-stop audit

Before handing over, check the ledger against the files:

- **Targets:** each picked target's Status matches `CAMPAIGN.md` and
  is no longer `develop`. Check the Done when sections of `fuzz-harness`
  and `fuzz-coverage`, or the recorded reason for a `set-aside` target.
- **Findings:** check `fuzz-triage`, "Done when", for every finding.
  Follow `fuzz-triage`, "Route", to check the applicable Done when
  sections of `fuzz-triage`'s fix.md and `fuzz-triage`'s report.md for
  each bucket, not just those with drafts. None stays `queued`.
- **Long runs:** check the gate record and prepared command for each
  ready harness (long-runs.md, "Long-run commands"). If repairs changed
  the launch commit, prepare and record fresh commands in `CAMPAIGN.md`
  before handing them over.

Do the step behind any missing item. If blocked, record why and tell
the user what remains. Log the result in one line in `decisions.md`.

## Handover message

Start with the base and what it means for the results:

- **Base:** give the exact commit SHA, branch or tag, lag behind the
  default branch and latest release from Setup. Count the findings
  already fixed upstream and name any targets set aside because the
  fix couldn't be adapted to the base. If the base isn't the latest
  release, tell the user to ask for a new campaign on that release
  (new-release.md) to try it instead.
- **Time:** give separate durations for develop and "Fix and report"
  from `decisions.md`.
- **Review:** list each draft waiting at its checkpoint with its open
  points, such as an unreleased fix or a missing reporting channel.
  Tell the user to ask to review the report drafts. List findings in
  Progress `needs-decision` or State `needs investigation`.
- **Commands:** include each prepared command and the operating notes
  in long-runs.md, "Hand over".

Stop after handover. The status stays `running`: only the user ends
the campaign. Don't wait for the runs; the user asks for the analysis.
