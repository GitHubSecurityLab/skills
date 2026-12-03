"""Tests for fuzz-campaign's scripts/hook.py: the recovery gate after a compaction.

Each test drives the hook as the agents do, one event at a time, with Claude Code's
input names and each agent's own shape of a tool's output.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOOK = os.path.join(ROOT, "skills", "fuzzing", "fuzz-campaign", "scripts", "hook.py")
INIT = os.path.join(ROOT, "skills", "fuzzing", "fuzz-campaign", "scripts", "init.py")
SKILL = os.path.join(ROOT, "skills", "fuzzing", "%s", "SKILL.md")

sys.path.insert(0, os.path.dirname(HOOK))
import hook  # noqa: E402

LEDGER = """# Fuzzing campaign: demo

- **Status:** running

## In progress
The skills working now, outermost first (`fuzz-campaign`'s ledger.md,
"The In progress stack"):
%s

## Settings
| Setting | Value |
|---|---|
| autonomy | interactive |
| memory_mb | 2048 |

## Next actions
1. fuzz-coverage: rounds — parse-emit
"""


def read(path):
    with open(path, encoding="utf-8") as handle:
        return handle.read()


class HookTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.data = os.path.join(self.tmp, "data")
        self.repo = os.path.realpath(os.path.join(self.tmp, "repo"))
        os.makedirs(os.path.join(self.repo, ".seclab", "fuzz"))
        self.ledger = os.path.join(self.repo, ".seclab", "fuzz", "CAMPAIGN.md")
        self.set_stack("- fuzz-campaign: develop — target parse-emit\n- fuzz-coverage: rounds — parse-emit")
        self.session = "session-1"

    def set_stack(self, lines):
        with open(self.ledger, "w", encoding="utf-8") as handle:
            handle.write(LEDGER % lines)

    def hook(self, event, payload=None, **extra):
        payload = dict(payload or {}, session_id=extra.pop("session", self.session), **extra)
        env = dict(os.environ, CLAUDE_PLUGIN_DATA=self.data)
        env.pop("COPILOT_PLUGIN_DATA", None)
        env.pop("PLUGIN_DATA", None)
        result = subprocess.run([sys.executable, HOOK, event], input=json.dumps(payload), capture_output=True,
                                text=True, env=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        return json.loads(result.stdout) if result.stdout.strip() else None

    def state(self):
        return hook.load(hook.state_path(os.path.join(self.data, "recovery"), self.session))

    # The agents' calls: Copilot CLI's output shape, Claude Code's, Codex's.
    def copilot(self, tool, args, text=None, result_type="success"):
        result = {"result_type": result_type, "text_result_for_llm": text} if text is not None else None
        return {"tool_name": tool, "tool_input": args, "tool_result": result}

    def claude(self, tool, args, response=None):
        return {"tool_name": tool, "tool_input": args, "tool_response": response}

    def codex(self, command, response=None):
        return {"tool_name": "Bash", "tool_input": {"command": command}, "tool_response": response}

    def init_output(self, root=None, ledger_line="ledger: .seclab/fuzz/CAMPAIGN.md (status running)"):
        return ("repository: %s\nscripts: up to date (seclab-skills 0.2.0) in .seclab/fuzz/bin/\n%s\n\n"
                "SAFETY RULES (every step):\n- Never push.\n<shellId: 3 completed with exit code 0>"
                % (root or self.repo, ledger_line))

    def ran_init(self, **extra):
        command = "python3 %s" % INIT
        self.hook("PostToolUse", self.copilot("Bash", {"command": command}, self.init_output()), **extra)

    def armed(self):
        self.ran_init()
        self.assertIsNone(self.hook("PreCompact", {"trigger": "auto"}))
        self.assertTrue(self.state()["armed"])

    def denied(self, payload):
        out = self.hook("PreToolUse", payload)
        self.assertIsNotNone(out, "the call went through")
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")
        return out["hookSpecificOutput"]["permissionDecisionReason"]

    def allowed(self, payload):
        self.assertIsNone(self.hook("PreToolUse", payload))

    def load_skills(self, *names):
        for name in names:
            call = self.copilot("skill", {"skill": name}, 'Skill "%s" loaded successfully.' % name)
            self.allowed(call)
            self.hook("PostToolUse", call)

    def read_ledger(self):
        call = self.copilot("Read", {"path": self.ledger}, read(self.ledger))
        self.allowed(call)
        self.hook("PostToolUse", call)


class ArmingTest(HookTest):
    def test_a_session_that_never_ran_init_is_left_alone(self):
        self.assertIsNone(self.hook("PreCompact", {"trigger": "auto"}))
        self.assertIsNone(self.hook("PreToolUse", self.copilot("Bash", {"command": "make"})))
        self.assertFalse(os.path.exists(os.path.join(self.data, "recovery")))

    def test_init_output_records_the_campaign_root(self):
        self.ran_init()
        self.assertEqual(self.state()["root"], self.repo)
        self.assertFalse(self.state()["armed"])

    def test_the_real_init_output_is_recognized(self):
        repo = os.path.join(self.tmp, "real")
        os.makedirs(repo)
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t", GIT_COMMITTER_NAME="t",
                   GIT_COMMITTER_EMAIL="t@t")
        for command in (["git", "init", "-q", "-b", "main"], ["git", "commit", "-q", "--allow-empty", "-m", "x"]):
            subprocess.run(command, cwd=repo, check=True, env=env)
        first = subprocess.run([sys.executable, INIT], cwd=repo, capture_output=True, text=True, env=env)
        self.assertEqual(first.returncode, 2)
        self.hook("PostToolUse", self.claude("Bash", {"command": "python3 " + INIT}, {"stdout": first.stdout}))
        self.assertIsNone(self.state(), "a run that found no ledger doesn't count")
        written = subprocess.run([sys.executable, INIT, "--branch", "current"], cwd=repo, capture_output=True,
                                 text=True, env=env)
        self.assertEqual(written.returncode, 0, written.stderr)
        self.hook("PostToolUse", self.claude("Bash", {"command": "python3 %s --branch current" % INIT},
                                             {"stdout": written.stdout, "stderr": ""}))
        self.assertEqual(self.state()["root"], os.path.realpath(repo))

    def test_output_that_looks_like_init_counts_only_from_init(self):
        self.hook("PostToolUse", self.copilot("Bash", {"command": "cat log.txt", "description": "init.py output"},
                                              self.init_output()))
        self.hook("PostToolUse", self.copilot("Bash", {"command": "python3 tests/test_init.py"},
                                              self.init_output()))
        self.assertIsNone(self.state())

    def test_no_arming_without_a_skill_on_the_stack(self):
        self.set_stack("")
        self.ran_init()
        self.hook("PreCompact", {"trigger": "auto"})
        self.assertFalse(self.state()["armed"])
        self.set_stack("- (none)")
        self.hook("PreCompact", {"trigger": "auto"})
        self.assertFalse(self.state()["armed"])

    def test_stack_lines_in_the_forms_agents_write(self):
        skills = hook.plugin_skills()
        text = LEDGER % "\n".join([
            "- **fuzz-campaign:** develop", "  * `seclab-skills:fuzz-coverage`: rounds", "2. **`fuzz-triage`**",
            "- security-threat-model", "- fuzz-campaign: again", "- fuzz-c-cpp-ish: not a skill"])
        self.assertEqual(hook.stack(text, skills),
                         ["fuzz-campaign", "fuzz-coverage", "fuzz-triage", "security-threat-model"])
        self.assertEqual(hook.stack(text.replace("## In progress", "## Notes"), skills), [])

    def test_subagents_are_ignored(self):
        self.armed()
        self.assertIsNone(self.hook("PreToolUse", self.copilot("Bash", {"command": "make"}), agent_id="sub-1"))
        self.hook("PostToolUse", self.copilot("Read", {"path": self.ledger}, read(self.ledger)), agent_id="sub-1")
        self.assertFalse(self.state()["ledger_read"], "a subagent's read doesn't count")

    def test_init_on_the_same_root_keeps_the_gate_another_root_starts_over(self):
        self.armed()
        self.ran_init()
        self.assertTrue(self.state()["armed"])
        other = os.path.join(self.tmp, "other")
        os.makedirs(os.path.join(other, ".seclab", "fuzz"))
        shutil.copy(self.ledger, os.path.join(other, ".seclab", "fuzz", "CAMPAIGN.md"))
        self.hook("PostToolUse", self.copilot("Bash", {"command": "python3 " + INIT},
                                              self.init_output(os.path.realpath(other))))
        self.assertEqual(self.state()["root"], os.path.realpath(other))
        self.assertFalse(self.state()["armed"])

    def test_init_and_a_read_in_one_command(self):
        self.armed()
        self.load_skills("fuzz-campaign", "fuzz-coverage")
        call = self.codex("python3 %s && cat %s" % (INIT, self.ledger), self.init_output() + "\n" + read(self.ledger))
        self.allowed(call)
        self.hook("PostToolUse", call)
        self.assertEqual(self.state()["root"], self.repo)
        self.assertFalse(self.state()["armed"])

    def test_old_files_of_sessions_not_armed_are_pruned(self):
        self.ran_init()
        directory = os.path.join(self.data, "recovery")
        old = time.time() - 31 * 86400
        paths = {}
        for session, armed, mtime in (("old", False, old), ("old-armed", True, old), ("recent", False, None)):
            paths[session] = hook.state_path(directory, session)
            state = hook.new_state(self.repo)
            state["armed"] = armed
            hook.save(paths[session], state)
            if mtime:
                os.utime(paths[session], (mtime, mtime))
        self.hook("PreCompact", {"trigger": "auto"})
        self.assertEqual({session: os.path.exists(path) for session, path in paths.items()},
                         {"old": False, "old-armed": True, "recent": True})


class GateTest(HookTest):
    def test_denies_other_calls_and_names_the_steps(self):
        self.armed()
        reason = self.denied(self.copilot("Bash", {"command": "make -j8"}))
        self.assertIn("just compacted", reason)
        self.assertIn(self.ledger, reason)
        self.assertIn("fuzz-campaign", reason)
        self.assertIn("fuzz-coverage", reason)
        self.assertIn("Never push", reason)  # the safety rules
        again = self.denied(self.copilot("Bash", {"command": "make"}))
        self.assertNotIn("Never push", again, "the safety rules come once per compaction")

    def test_recovery_with_the_skill_tool_and_a_read(self):
        self.armed()
        self.load_skills("fuzz-campaign")
        self.assertTrue(self.state()["armed"])
        self.read_ledger()
        self.load_skills("seclab-skills:fuzz-coverage")
        self.assertFalse(self.state()["armed"])
        self.allowed(self.copilot("Bash", {"command": "make"}))

    def test_claude_code_formats(self):
        self.armed()
        call = self.claude("Skill", {"skill": "/seclab-skills:fuzz-campaign"}, {"success": True})
        self.allowed(call)
        self.hook("PostToolUse", call)
        lines = read(self.ledger).splitlines()
        numbered = "\n".join("%6d\u2192%s" % (i, line) for i, line in enumerate(lines, 1))
        call = self.claude("Read", {"file_path": self.ledger}, {"type": "text", "file": {"content": numbered}})
        self.allowed(call)
        self.hook("PostToolUse", call)
        self.assertTrue(self.state()["ledger_read"])
        self.assertEqual(self.state()["loaded"], ["fuzz-campaign"])

    def test_codex_reads_a_skill_in_chunks(self):
        self.armed()
        self.load_skills("fuzz-campaign")
        self.read_ledger()
        path = SKILL % "fuzz-coverage"
        lines = read(path).splitlines()
        half = len(lines) // 2
        first = self.codex("sed -n '1,%dp' %s" % (half, path), "\n".join(lines[:half]))
        self.allowed(first)
        self.hook("PostToolUse", first)
        self.assertTrue(self.state()["armed"], "half a skill isn't a load")
        reason = self.denied(self.codex("make"))
        self.assertIn("still unread", reason)
        first = int(re.search(r"\(lines (\d+)", reason).group(1))
        self.assertGreater(first, half, "only the unread half is named")
        rest = "\n".join("%6d\t%s" % (i, line) for i, line in enumerate(lines[half - 5:], half - 4))
        second = self.codex("nl -ba %s | sed -n '%d,$p'" % (path, half - 4), rest)
        self.hook("PostToolUse", second)
        self.assertFalse(self.state()["armed"])

    def test_a_failed_or_partial_read_leaves_the_step(self):
        self.armed()
        self.hook("PostToolUse", self.copilot("Bash", {"command": "cat " + self.ledger},
                                              "cat: %s: No such file or directory" % self.ledger))
        self.hook("PostToolUse", self.copilot("Bash", {"command": "head -3 " + self.ledger},
                                              "\n".join(read(self.ledger).splitlines()[:3])))
        self.assertFalse(self.state()["ledger_read"])

    def test_no_lines_named_when_the_ledger_shrank_to_what_was_read(self):
        self.armed()
        self.hook("PostToolUse", self.copilot("Bash", {"command": "head -1 " + self.ledger},
                                              "# Fuzzing campaign: demo"))
        with open(self.ledger, "w", encoding="utf-8") as handle:
            handle.write("# Fuzzing campaign: demo\n\n## In progress\n- fuzz-coverage\n")
        reason = self.denied(self.codex("make"))
        self.assertIn("- read %s in full;" % self.ledger, reason)
        self.assertNotIn("still unread", reason)

    def test_one_command_reading_several_files(self):
        self.armed()
        paths = [self.ledger, SKILL % "fuzz-campaign", SKILL % "fuzz-coverage"]
        call = self.codex("cat " + " ".join(paths), "\n".join(read(p) for p in paths))
        self.allowed(call)
        self.hook("PostToolUse", call)
        self.assertFalse(self.state()["armed"])

    def test_edits_pass_only_for_the_ledger_and_never_count_as_reads(self):
        self.armed()
        self.allowed(self.claude("Edit", {"file_path": self.ledger, "old_string": "x", "new_string": "y"}))
        self.hook("PostToolUse", self.claude("Write", {"file_path": self.ledger, "content": read(self.ledger)},
                                             {"filePath": self.ledger, "content": read(self.ledger)}))
        self.assertFalse(self.state()["ledger_read"])
        self.denied(self.claude("Edit", {"file_path": "/x/targets/t.md", "new_string": "see CAMPAIGN.md"}))
        patch = ("*** Begin Patch\n*** Update File: .seclab/fuzz/CAMPAIGN.md\n@@\n-a\n+b\n"
                 "*** Update File: src/parser.c\n@@\n-a\n+b\n*** End Patch")
        self.denied({"tool_name": "apply_patch", "tool_input": {"command": patch}})
        only = "*** Begin Patch\n*** Update File: .seclab/fuzz/CAMPAIGN.md\n@@\n-a\n+b\n*** End Patch"
        self.allowed({"tool_name": "apply_patch", "tool_input": {"command": only}})
        self.allowed(self.copilot("Edit", {"input": only}))
        self.allowed(self.copilot("str_replace_editor", {"command": "str_replace", "path": self.ledger}))
        self.denied(self.copilot("str_replace_editor", {"command": "str_replace", "path": "/x/targets/t.md"}))

    def test_names_count_only_at_path_boundaries_and_in_target_fields(self):
        self.armed()
        self.denied(self.codex("cat .seclab/fuzz/CAMPAIGN.md.bak"))
        self.denied(self.codex("python3 tests/test_init.py"))
        self.denied(self.copilot("Bash", {"command": "make", "description": "then read CAMPAIGN.md"}))
        self.denied(self.codex("cat my-fuzz-campaign/SKILL.md"))
        self.allowed(self.codex("python3 ../fuzz-campaign/scripts/init.py"))
        self.allowed(self.codex("sed -n '1,80p' \".seclab/fuzz/CAMPAIGN.md\""))
        self.allowed(self.copilot("Read", {"path": SKILL % "fuzz-coverage"}))
        self.denied(self.copilot("Read", {"path": SKILL % "fuzz-triage"}))  # not on the stack


class LimitsTest(HookTest):
    def test_stop_is_blocked_once_per_compaction(self):
        self.armed()
        out = self.hook("Stop", {"stop_hook_active": False})
        self.assertEqual(out["decision"], "block")
        self.assertIn("fuzz-coverage", out["reason"])
        self.assertIn("Never push", out["reason"], "the first message carries the safety rules")
        self.assertIsNone(self.hook("Stop", {"stop_hook_active": True}))
        self.hook("PreCompact", {"trigger": "auto"})
        self.assertEqual(self.hook("Stop", {})["decision"], "block")

    def test_a_parallel_batch_is_one_burst(self):
        self.armed()
        for _ in range(6):
            self.denied(self.codex("make"))
        self.assertEqual(len(self.state()["bursts"]), 1)

    def test_the_gate_opens_after_five_bursts_over_a_minute(self):
        self.armed()
        path = hook.state_path(os.path.join(self.data, "recovery"), self.session)
        state = self.state()
        now = time.time()
        state["bursts"] = [now - 100, now - 90, now - 80]
        hook.save(path, state)
        self.denied(self.codex("make"))  # the fourth burst
        state = self.state()
        state["bursts"][-1] = now - 70
        hook.save(path, state)
        self.allowed(self.codex("make"))  # the fifth, a minute after the first, goes through
        self.assertFalse(self.state()["armed"])
        self.assertIn("no progress", self.state()["log"][-1][2])

    def test_a_step_done_restarts_the_count(self):
        self.armed()
        self.denied(self.codex("make"))
        self.load_skills("fuzz-campaign")
        self.assertEqual(self.state()["bursts"], [])

    def test_already_loaded_requires_reading_the_file(self):
        self.armed()
        call = self.claude("Skill", {"skill": "fuzz-campaign"}, "Skill fuzz-campaign is already loaded.")
        self.hook("PostToolUse", call)
        self.assertNotIn("fuzz-campaign", self.state()["loaded"])
        reason = self.denied(call)
        self.assertIn("already loaded", reason)
        path = SKILL % "fuzz-campaign"
        read_call = self.claude("Read", {"file_path": path}, {"file": {"content": read(path)}})
        self.allowed(read_call)
        self.hook("PostToolUse", read_call)
        self.assertIn("fuzz-campaign", self.state()["loaded"])

    def test_a_skill_call_without_a_name_is_denied(self):
        self.armed()
        self.denied(self.copilot("skill", {"skill": "/"}))

    def test_a_failed_skill_load_leaves_the_step(self):
        self.armed()
        self.hook("PostToolUse", self.copilot("skill", {"skill": "fuzz-campaign"}, "No such skill", "failure"))
        self.assertEqual(self.state()["loaded"], [])

    def test_an_emptied_stack_or_a_missing_ledger_opens_the_gate(self):
        self.armed()
        self.set_stack("")
        self.allowed(self.codex("make"))
        self.assertFalse(self.state()["armed"])
        self.set_stack("- fuzz-coverage: rounds — parse-emit")
        self.hook("PreCompact", {"trigger": "auto"})
        os.remove(self.ledger)
        self.assertIsNone(self.hook("Stop", {}))
        self.assertFalse(self.state()["armed"])

    def test_a_skill_added_after_recovery_waits_for_the_next_compaction(self):
        self.armed()
        self.load_skills("fuzz-campaign", "fuzz-coverage")
        self.read_ledger()
        self.assertFalse(self.state()["armed"])
        self.set_stack("- fuzz-campaign: develop\n- fuzz-coverage: rounds\n- fuzz-triage: fix — bucket b1")
        self.allowed(self.codex("make"))
        self.assertIsNone(self.hook("Stop", {}))

    def test_a_skill_removed_from_the_stack_drops_out(self):
        self.armed()
        self.read_ledger()
        self.load_skills("fuzz-campaign")
        self.set_stack("- fuzz-campaign: develop — target parse-emit")
        self.allowed(self.codex("make"))
        self.assertFalse(self.state()["armed"])

    def test_parallel_reads_are_all_recorded(self):
        self.armed()
        calls = [self.copilot("Read", {"path": self.ledger}, read(self.ledger))]
        calls += [self.copilot("skill", {"skill": name}, "loaded") for name in ("fuzz-campaign", "fuzz-coverage")]
        threads = [threading.Thread(target=self.hook, args=("PostToolUse", call)) for call in calls]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertFalse(self.state()["armed"], self.state())


class FailureTest(HookTest):
    def test_bad_input_lets_the_call_through(self):
        for raw in ("", "not json", "[1, 2]", '{"session_id": 3, "tool_input": "x"}'):
            result = subprocess.run([sys.executable, HOOK, "PreToolUse"], input=raw, capture_output=True, text=True,
                                    env=dict(os.environ, CLAUDE_PLUGIN_DATA=self.data))
            self.assertEqual((result.returncode, result.stdout, result.stderr), (0, "", ""))

    def test_a_hook_that_cant_start_lets_the_call_through(self):
        with open(os.path.join(ROOT, "hooks", "hooks.json"), encoding="utf-8") as handle:
            config = json.load(handle)
        for event, groups in config["hooks"].items():
            self.assertNotIn("matcher", groups[0], "Copilot CLI skips a PostToolUse hook whose matcher is *")
            command = groups[0]["hooks"][0]["command"]
            self.assertTrue(command.endswith("; exit 0"), command)
            result = subprocess.run(["sh", "-c", command], input="{}", capture_output=True, text=True,
                                    env=dict(os.environ, CLAUDE_PLUGIN_ROOT=os.path.join(self.tmp, "missing")))
            self.assertEqual((result.returncode, result.stdout), (0, ""), event)

    def test_windows_returns_at_once(self):
        platform = sys.platform
        sys.platform = "win32"
        try:
            self.assertEqual(hook.main(["hook.py", "PreToolUse"]), 0)
        finally:
            sys.platform = platform

    def test_no_data_directory_does_nothing(self):
        env = {k: v for k, v in os.environ.items() if not k.endswith("PLUGIN_DATA")}
        result = subprocess.run([sys.executable, HOOK, "PostToolUse"], capture_output=True, text=True, env=env,
                                input=json.dumps(dict(self.copilot("Bash", {"command": "python3 " + INIT},
                                                                   self.init_output()), session_id="s")))
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, "", ""))


if __name__ == "__main__":
    unittest.main()
