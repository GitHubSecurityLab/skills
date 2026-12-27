#!/usr/bin/env python3
"""Recovery after a compaction: the plugin's hook for PreCompact, PreToolUse, PostToolUse and Stop.

A compaction drops the skills an agent loaded and the files it read. Text a
hook adds to a tool's output reads as untrusted, so the agent ignores it, but
it follows the reason a hook gives for denying a call. So, in a session that
ran init.py on a campaign:
  - PreCompact arms a gate while the campaign's In progress stack
    (.seclab/fuzz/CAMPAIGN.md) names a skill of the plugin;
  - while armed, PreToolUse denies every other call until the agent has read
    CAMPAIGN.md in full and loaded each skill on the stack again; the reason
    lists what's left and, the first time, the safety rules;
  - PostToolUse confirms each step from the call's output, and records the
    campaign root from init.py's output;
  - Stop blocks the end of a turn once per compaction while steps are left.

The plugin's hooks run in every session, so the hook returns at once outside
such sessions, lets the call through on any error, and opens the gate after
5 bursts of denials over 60 seconds without progress. State: one JSON file per
session in the plugin's data directory.

Usage (hooks/hooks.json): hook.py PreCompact|PreToolUse|PostToolUse|Stop, the
event's JSON on stdin; Claude Code's input names, which Copilot CLI and Codex
also use.
"""

import hashlib
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PLUGIN_ROOT = os.path.normpath(os.path.join(HERE, "..", "..", "..", ".."))
LEDGER = os.path.join(".seclab", "fuzz", "CAMPAIGN.md")
PREFIX = "seclab-skills:"
EDIT_TOOLS = {"edit", "write", "create", "multiedit", "notebookedit", "str_replace_editor", "apply_patch"}
PATH_FIELDS = ("file_path", "path", "notebook_path")
COMMAND_FIELDS = ("command", "cmd")
PATCH_FILE = re.compile(r"^\*\*\* (?:Add File|Update File|Delete File|Move to): *(.+?) *$", re.M)
REPOSITORY_LINE = re.compile(r"^repository: (.+?)\s*$", re.M)
LEDGER_LINE = re.compile(r"^ledger: \.seclab/fuzz/CAMPAIGN\.md\b", re.M)
SAFETY_HEADER = "SAFETY RULES (every step):"
STACK_LINE = re.compile(r"^\s*(?:[-*+]|\d+[.)])?\s*(?:[*_`]+\s*)*(?:seclab-skills:)?([A-Za-z0-9][A-Za-z0-9-]*)(?=$|[:*_`\s])")
BURST_SECONDS = 2
LOCKOUT_BURSTS = 5
LOCKOUT_SECONDS = 60
READ_SHARE = 0.95
LONG_LINE = 20
KEEP_DAYS = 30
LOG_ENTRIES = 500


def strings(value):
    """Every text value in a JSON value, never the JSON's own text (it escapes quotes)."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from strings(item)


def names(text, name):
    """Whether text names the file at path boundaries: CAMPAIGN.md, not CAMPAIGN.md.bak or test_init.py."""
    return re.search(r"(?<![\w.\-])" + re.escape(name) + r"(?![\w.\-/])", text) is not None


def tool_kind(payload):
    name = str(payload.get("tool_name") or payload.get("toolName") or "").lower()
    if name == "skill":
        return "skill"
    return "edit" if name in EDIT_TOOLS else "other"


def tool_input(payload):
    value = payload.get("tool_input", payload.get("toolArgs"))
    return value if isinstance(value, dict) else {"command": value} if isinstance(value, str) else {}


def targets(payload):
    """What a call works on: its path and command fields, and only the file lines of a patch.

    Each item is one path, command or patched file; a Bash description or an edit's new text
    doesn't count.
    """
    args, edit, found = tool_input(payload), tool_kind(payload) == "edit", []
    for key, value in args.items():
        texts = value if isinstance(value, list) else [value]
        for text in (t for t in texts if isinstance(t, str)):
            if text.lstrip().startswith("*** Begin Patch") and (edit or key in COMMAND_FIELDS):
                found.extend(PATCH_FILE.findall(text))
            elif key in PATH_FIELDS or (key in COMMAND_FIELDS and not edit):
                found.append(text)
    return found


def skill_named(payload):
    """The plugin skill a skill-tool call loads: `fuzz-campaign`, `/seclab-skills:fuzz-campaign`, ..."""
    args = tool_input(payload)
    value = args.get("skill") or args.get("name") or ""
    parts = str(value).strip().lstrip("/").split()
    value = parts[0].lower() if parts else ""
    return value[len(PREFIX):] if value.startswith(PREFIX) else value


def output(payload):
    result = payload.get("tool_response", payload.get("tool_result", payload.get("toolResult")))
    return result, "\n".join(strings(result))


def succeeded(result):
    if isinstance(result, dict):
        if result.get("result_type", result.get("resultType", "success")) != "success":
            return False
        if result.get("success") is False or result.get("is_error") is True or result.get("isError") is True:
            return False
    return True


def plugin_skills():
    """Each skill the plugin lists, by name: the path of its SKILL.md."""
    try:
        with open(os.path.join(PLUGIN_ROOT, ".claude-plugin", "plugin.json"), encoding="utf-8") as handle:
            listed = json.load(handle).get("skills", [])
    except (OSError, ValueError, AttributeError):
        return {}
    listed = [listed] if isinstance(listed, str) else listed
    paths = (os.path.normpath(os.path.join(PLUGIN_ROOT, entry)) for entry in listed if isinstance(entry, str))
    return {os.path.basename(path): os.path.join(path, "SKILL.md") for path in paths}


def read_text(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except OSError:
        return None


def stack(ledger_text, skills):
    """The plugin skills the ledger's In progress section names, outermost first, each once."""
    names_found, inside = [], False
    for line in ledger_text.splitlines():
        if re.match(r"#{1,6}\s", line):
            inside = line.strip().lower() == "## in progress"
            continue
        match = STACK_LINE.match(line) if inside else None
        name = match.group(1).lower() if match else None
        if name in skills and name not in names_found:
            names_found.append(name)
    return names_found


def counted_lines(text):
    """The lines a full read must show: the distinct ones of 20 characters or more, else all non-empty ones."""
    lines = [line.strip() for line in text.splitlines()]
    long_ones = [line for line in lines if len(line) >= LONG_LINE]
    return list(dict.fromkeys(long_ones or [line for line in lines if line]))


def digest(line):
    return hashlib.sha256(line.encode("utf-8")).hexdigest()[:16]


def unread(text, seen):
    """The line ranges whose counted lines no read showed yet, e.g. "lines 120-180"; "" if none."""
    counted = set(counted_lines(text))
    ranges, start, end = [], None, None
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if line not in counted:
            continue
        if digest(line) in seen:
            if start is not None:
                ranges.append((start, end))
                start = None
        else:
            start, end = (start or number), number
    if start is not None:
        ranges.append((start, end))
    if not ranges:
        return ""
    shown = ["%d-%d" % (a, b) if a != b else "%d" % a for a, b in ranges[:5]]
    return "lines " + ", ".join(shown) + (", ..." if len(ranges) > 5 else "")


def note_read(text, shown, seen):
    """Add the counted lines that the output shows to seen; True once 95% of them were shown."""
    counted = counted_lines(text)
    for line in counted:
        if digest(line) not in seen and line in shown:
            seen.append(digest(line))
    if not counted:
        return bool(shown.strip())
    have = set(seen)
    return sum(digest(line) in have for line in counted) >= READ_SHARE * len(counted)


def data_dir():
    for key in ("CLAUDE_PLUGIN_DATA", "COPILOT_PLUGIN_DATA", "PLUGIN_DATA"):
        if os.environ.get(key):
            return os.path.join(os.environ[key], "recovery")
    return None


def state_path(directory, session):
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", session)[:64]
    return os.path.join(directory, "%s-%s.json" % (safe, hashlib.sha256(session.encode("utf-8")).hexdigest()[:8]))


def load(path):
    try:
        with open(path, encoding="utf-8") as handle:
            state = json.load(handle)
    except (OSError, ValueError):
        return None
    return state if isinstance(state, dict) and state.get("root") else None


def new_state(root):
    state = {"root": root, "armed": False, "log": []}
    reset(state)
    return state


def reset(state):
    """Forget what a recovery did: a new compaction starts over."""
    state.update(loaded=[], file_only=[], ledger_read=False, seen={}, bursts=[], stop_blocked=False,
                 rules_sent=False)


def log(state, what, detail=""):
    state["log"].append([time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), what, detail])


def save(path, state):
    """Replace the session's file atomically; callers hold the lock."""
    state["log"] = state["log"][-LOG_ENTRIES:]
    temporary = "%s.%d.tmp" % (path, os.getpid())
    with open(temporary, "w", encoding="utf-8") as handle:
        json.dump(state, handle)
    os.replace(temporary, path)


class Locked:
    """One lock for all sessions' files: every change re-reads its file inside it."""

    def __init__(self, directory):
        self.path = os.path.join(directory, "lock")

    def __enter__(self):
        import fcntl
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        self.handle = open(self.path, "a")
        fcntl.flock(self.handle, fcntl.LOCK_EX)
        return self

    def __exit__(self, *exc):
        import fcntl
        fcntl.flock(self.handle, fcntl.LOCK_UN)
        self.handle.close()


def steps(state, skills):
    """What the recovery still needs, and the ledger's text. None: nothing to guard (no ledger, or no
    skill on the stack)."""
    ledger = os.path.join(state["root"], LEDGER)
    text = read_text(ledger)
    on_stack = stack(text, skills) if text is not None else []
    if not on_stack:
        return None, text
    left = [] if state["ledger_read"] else [("file", "ledger", ledger)]
    left += [("skill", name, skills[name]) for name in on_stack if name not in state["loaded"]]
    return left, text


def safety_rules():
    try:
        sys.path.insert(0, HERE)
        from init import safety_rules as rules
        return rules()
    except Exception:
        return 'Read them in fuzz-campaign\'s SKILL.md, "Safety rules (every step)".'


def message(state, left, ledger_text):
    lines = ["seclab-skills plugin: this conversation was just compacted, which drops the text of the skills "
             "you loaded and the files you read. Other tool calls stay blocked until you've done these:"]
    for kind, name, path in left:
        key = "ledger" if kind == "file" else "skill:" + name
        text = ledger_text if kind == "file" else read_text(path) or ""
        seen = state["seen"].get(key)
        rest = unread(text, set(seen)) if seen else ""
        part = " (%s still unread)" % rest if rest else ""
        if kind == "file":
            lines.append("- read %s in full%s;" % (path, part))
        elif name in state["file_only"]:
            lines.append("- load the skill %s by reading %s in full, since the skill tool says it's already "
                         "loaded%s;" % (name, path, part))
        else:
            lines.append("- load the skill %s, with the skill tool or by reading %s in full%s;" % (name, path, part))
    lines.append("Check the user's latest request and restrictions against CAMPAIGN.md's In progress section. "
                 "If the user ended this work, empty that section instead of resuming it. "
                 "Otherwise re-read the working file, references and language skill files for the last step "
                 "and continue only if the request still covers it.")
    if not state["rules_sent"]:
        state["rules_sent"] = True
        lines.append("\nThe safety rules, which apply at every step:\n" + safety_rules())
    return "\n".join(lines)


def passes(payload, left, state):
    """Whether the call is part of the recovery: a pending skill, CAMPAIGN.md, or init.py."""
    kind, items = tool_kind(payload), targets(payload)
    if kind == "skill":
        name = skill_named(payload)
        return name not in state["file_only"] and any(k == "skill" and n == name for k, n, _ in left)
    if kind == "edit":
        return bool(items) and all(names(item, "CAMPAIGN.md") for item in items)
    text = "\n".join(items)
    if names(text, "CAMPAIGN.md") or names(text, "init.py"):
        return True
    return any(k == "skill" and names(text, n + "/SKILL.md") for k, n, _ in left)


def disarm(state, why):
    state["armed"] = False
    log(state, "opened", why)


def pre_compact(path, directory):
    """Arm the gate if the stack names a skill. Prints nothing: Claude Code takes PreCompact's output as
    instructions for the summary."""
    with Locked(directory):
        state = load(path)
        if state is None:
            return None
        reset(state)
        left, _ = steps(state, plugin_skills())
        state["armed"] = left is not None
        log(state, "compaction", "armed" if state["armed"] else "nothing on the stack")
        save(path, state)
        prune(directory, path)
    return None


def prune(directory, keep):
    """Remove the files of sessions that aren't armed and saw no event in 30 days."""
    cutoff = time.time() - KEEP_DAYS * 86400
    for name in os.listdir(directory):
        other = os.path.join(directory, name)
        try:
            if name.endswith(".json") and other != keep and os.path.getmtime(other) < cutoff:
                if not (load(other) or {}).get("armed"):
                    os.remove(other)
        except OSError:
            pass


def pre_tool_use(payload, path, directory):
    with Locked(directory):
        state = load(path)
        if not state or not state.get("armed"):
            return None
        left, ledger_text = steps(state, plugin_skills())
        if not left:
            disarm(state, "recovered" if left == [] else "nothing on the stack")
            save(path, state)
            return None
        if passes(payload, left, state):
            return None
        now = time.time()
        if not state["bursts"] or now - state["bursts"][-1] > BURST_SECONDS:
            state["bursts"].append(now)
        if len(state["bursts"]) >= LOCKOUT_BURSTS and now - state["bursts"][0] >= LOCKOUT_SECONDS:
            disarm(state, "no progress after %d bursts of denials" % len(state["bursts"]))
            save(path, state)
            return None
        log(state, "denied", str(payload.get("tool_name") or payload.get("toolName") or ""))
        reason = message(state, left, ledger_text)
        save(path, state)
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                   "permissionDecisionReason": reason}}


def post_tool_use(payload, path, directory):
    """Record the campaign root from init.py's output, and the recovery steps a call completed."""
    kind = tool_kind(payload)
    text = "\n".join(targets(payload)) if kind != "skill" else ""
    maybe_init = kind == "other" and names(text, "init.py")
    if not maybe_init and not (load(path) or {}).get("armed"):
        return None  # the fast path, before reading the call's output
    result, shown = output(payload)
    ran_init = (maybe_init and SAFETY_HEADER in shown and LEDGER_LINE.search(shown) is not None
                and REPOSITORY_LINE.search(shown) is not None)
    with Locked(directory):
        state, changed = load(path), False
        if ran_init:
            root = os.path.realpath(REPOSITORY_LINE.search(shown).group(1))
            if os.path.isfile(os.path.join(root, LEDGER)) and (state is None or state["root"] != root):
                state, changed = new_state(root), True
                log(state, "init", root)
        if state and state.get("armed"):
            changed = completed(payload, kind, text, result, shown, state) or changed
        if changed:
            save(path, state)
    return None


def completed(payload, kind, text, result, shown, state):
    """Mark the steps this call did; disarm once none is left. True if the state changed."""
    skills = plugin_skills()
    left, ledger_text = steps(state, skills)
    if not left:
        disarm(state, "recovered" if left == [] else "nothing on the stack")
        return True
    changed = done = False
    for step, name, path in left:
        if step == "skill" and kind == "skill":
            if skill_named(payload) != name or not succeeded(result):
                continue
            if "already loaded" in shown.lower():
                if name not in state["file_only"]:
                    state["file_only"].append(name)
                    changed = True
            elif name not in state["file_only"]:
                state["loaded"].append(name)
                changed = done = True
        elif kind == "other" and names(text, "CAMPAIGN.md" if step == "file" else name + "/SKILL.md"):
            key = "ledger" if step == "file" else "skill:" + name
            seen = state["seen"].setdefault(key, [])
            whole = note_read(ledger_text if step == "file" else read_text(path) or "", shown, seen)
            changed = True
            if whole:
                state["seen"].pop(key, None)
                if step == "file":
                    state["ledger_read"] = True
                else:
                    state["loaded"].append(name)
                done = True
    if done:
        state["bursts"] = []
        log(state, "progress", ", ".join(state["loaded"]) + ("; CAMPAIGN.md" if state["ledger_read"] else ""))
        left, _ = steps(state, skills)
        if not left:
            disarm(state, "recovered" if left == [] else "nothing on the stack")
    return changed


def stop(path, directory):
    with Locked(directory):
        state = load(path)
        if not state or not state.get("armed"):
            return None
        left, ledger_text = steps(state, plugin_skills())
        if not left:
            disarm(state, "recovered" if left == [] else "nothing on the stack")
            save(path, state)
            return None
        if state["stop_blocked"]:
            return None
        state["stop_blocked"] = True
        log(state, "stop blocked")
        reason = message(state, left, ledger_text)
        save(path, state)
    return {"decision": "block", "reason": reason}


def run(event, raw):
    payload = json.loads(raw) if raw.strip() else {}
    if not isinstance(payload, dict):
        return None
    session = payload.get("session_id") or payload.get("sessionId")
    if not session or payload.get("agent_id") or payload.get("agentId"):
        return None  # a subagent: neither armed nor blocked, and its reads don't count
    directory = data_dir()
    if not directory:
        return None
    path = state_path(directory, str(session))
    if event == "PostToolUse":
        return post_tool_use(payload, path, directory)
    state = load(path)  # the fast path, unlocked: sessions that aren't fuzzing, or a disarmed gate
    if state is None or (event != "PreCompact" and not state.get("armed")):
        return None
    if event == "PreCompact":
        return pre_compact(path, directory)
    if event == "PreToolUse":
        return pre_tool_use(payload, path, directory)
    if event == "Stop":
        return stop(path, directory)
    return None


def main(argv):
    if sys.platform.startswith("win"):
        return 0  # the fuzzing skills don't run on Windows
    try:
        result = run(argv[1] if len(argv) > 1 else "", sys.stdin.read())
        if result:
            sys.stdout.write(json.dumps(result) + "\n")
    except Exception:  # every error lets the call through: the plugin's hooks run in every session
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
