"""Tests for skills/pvr-triage/scripts/pvr.py and the skill files it reads.

GitHub is never contacted: tests patch the helper's `gh api` call
(subprocess.run) or its github_get functions with canned responses, and the
workflow tests put a fake `gh` first on PATH.
"""

import base64
import contextlib
import importlib.util
import io
import itertools
import json
import os
import random
import re
import select
import shlex
import subprocess
import sys
import tempfile
import tracemalloc
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock, call, patch

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKILL = os.path.join(ROOT, "skills", "pvr-triage")
SCRIPT = os.path.join(SKILL, "scripts", "pvr.py")


def load_module():
    spec = importlib.util.spec_from_file_location("pvr", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


pvr = load_module()

REPO = "acme/widget"
SOURCE_REPO = "upstream/widget"
GHSA = "GHSA-2345-6789-cfgh"
OTHER_GHSA = "GHSA-jmpq-rvwx-2345"
SHA = "a" * 40


def advisory(ghsa=GHSA, package="widget", cwe="CWE-22", description="Bug in src/upload.py"):
    return {
        "ghsa_id": ghsa,
        "summary": ghsa,
        "description": description,
        "severity": "high",
        "state": "triage",
        "created_at": "2026-09-01T00:00:00Z",
        "updated_at": "2026-09-01T00:00:00Z",
        "vulnerabilities": [{"package": {"ecosystem": "pip", "name": package}}],
        "cwes": [{"cwe_id": cwe}] if cwe else [],
        "comments": 0,
        # A private report alice submitted, for which GitHub credits her as the reporter.
        "submission": {"accepted": False},
        "author": {"login": "alice", "id": 101},
        "credits_detailed": [{"type": "reporter", "state": "accepted", "user": {"login": "alice", "id": 101}}],
    }


def comment(created, updated=None, login="alice"):
    """A comment on an advisory, as GitHub lists it."""
    return {"user": {"login": login}, "body": "Steps to reproduce.", "created_at": created, "updated_at": updated or created}


def saved_comments(*comments, count=None, complete=True):
    """What `fetch` saves for an advisory's comments."""
    warning = None if complete else "Not every comment could be read."
    return {"comments": list(comments), "count": len(comments) if count is None else count, "complete": complete, "warning": warning}


def ranged_report(ghsa, cwe=None, path=None, package="widget"):
    """An npm advisory for `package` <= 2.4.1, naming a CWE and a file only when given."""
    return {
        **advisory(ghsa, package=package, cwe=cwe, description=f"Bug in {path}" if path else "No details."),
        "vulnerabilities": [{"package": {"ecosystem": "npm", "name": package}, "vulnerable_version_range": "<= 2.4.1"}],
    }


def versioned_report(ghsa, cwe, *ranges):
    """A pip advisory for widget giving each version range in its own entry, and no file."""
    return {
        **advisory(ghsa, cwe=cwe, description="No details."),
        "vulnerabilities": [{"package": {"ecosystem": "pip", "name": "widget"}, "vulnerable_version_range": rng} for rng in ranges],
    }


def ambiguous_ids(result):
    return [entry["ghsa_id"] for entry in result["ambiguous"]]


def assessment(repo=REPO, ghsa=GHSA, source_repo=None):
    """A confirmed finding; with `source_repo`, about code in that repository rather than the advisory's."""
    value = {
        "repo": repo,
        "ghsa_id": ghsa,
        "source_selection": {"method": "explicit", "reason": "The maintainer named the source repository.", "evidence": []},
        "reporter": "alice",
        "verdict": "CONFIRMED",
        "quality": "High",
        "vuln_type": "path traversal",
        "affected_component": "upload",
        "quality_signals": dict.fromkeys(pvr.SIGNALS, True),
        "ref_sha": SHA,
        "head_sha": SHA,
        "patch_status": "still_vulnerable",
        # The affected revision is also HEAD, so the one citation supports the patch status too.
        "evidence": [f"{source_repo or repo}@{SHA}:src/upload.py:2"],
        "source_updated_at": "2026-09-01T00:00:00Z",
    }
    if source_repo is not None:
        value["source_repo"] = source_repo
    return value


def saved(store, ghsa=GHSA, outcome=None, report="# Triage\nCode evidence.", response="Thank you for the report.", **options):
    """Save an assessment as an agent does: written from the advisory's latest fetch."""
    outcome = assessment(ghsa=ghsa) if outcome is None else outcome
    return store.record(REPO, ghsa, {"snapshot_id": store.snapshot_id(REPO, ghsa), **outcome}, report, response, **options)


def github_response(value):
    headers = "HTTP/2.0 200 OK\r\nContent-Type: application/json\r\n"
    return subprocess.CompletedProcess([], 0, headers + "\r\n" + json.dumps(value), "")


def inbox_reads(advisories, admin=True, headers=None):
    """A stand-in for `gh_api`: the advisory list, and the repository with the user's role and token headers.

    With `admin` None, the repository response has no permissions; with an exception, reading it fails.
    """
    headers = {"x-oauth-scopes": "repo"} if headers is None else headers

    def read(path, *options, timeout=60):
        if path == f"/repos/{REPO}":
            if isinstance(admin, Exception):
                raise admin
            lines = ["HTTP/2.0 200 OK", *(f"{name}: {value}" for name, value in headers.items())]
            repository = {"full_name": REPO} if admin is None else {"full_name": REPO, "permissions": {"admin": admin}}
            return "\r\n".join(lines) + "\r\n\r\n" + json.dumps(repository)
        return json.dumps(advisories)
    return read


def without_agent_variables(**variables):
    """This environment without AI agents' markers, so tests run alike inside and outside an agent."""
    return {**{name: value for name, value in os.environ.items() if name not in pvr.AGENT_VARIABLES}, **variables}


def run_in_terminal(arguments, typed, environment):
    """Run a command on a new pseudo-terminal, type a line into it, and return its status and output."""
    controller, terminal = os.openpty()
    try:
        process = subprocess.Popen(arguments, stdin=terminal, stdout=terminal, stderr=terminal, env=environment)
    finally:
        os.close(terminal)
    output = b""
    try:
        os.write(controller, typed.encode() + b"\n")
        while select.select([controller], [], [], 60)[0]:
            try:
                chunk = os.read(controller, 4096)
            except OSError:
                break
            if not chunk:
                break
            output += chunk
    finally:
        os.close(controller)
        if process.poll() is None:
            process.kill()
    return process.wait(timeout=60), output.decode(errors="replace")


class ScoringTests(unittest.TestCase):
    def setUp(self):
        self.absent = {
            "has_file_references": False,
            "has_poc": False,
            "has_line_numbers": False,
        }

    def test_priority_uses_severity_and_three_evidence_signals(self):
        for severity, weight in [("critical", 4), ("high", 3), ("medium", 2), ("low", 1), ("unknown", 1)]:
            with self.subTest(severity=severity):
                self.assertEqual(pvr.priority_score(severity, self.absent), weight)
                self.assertEqual(pvr.priority_score(severity, dict.fromkeys(self.absent, True)), weight + 3)

    def test_incomplete_or_non_boolean_signals_are_not_assumed_absent(self):
        for signals in [{}, {**self.absent, "has_poc": "false"}, {**self.absent, "has_poc": 0}]:
            with self.subTest(signals=signals), self.assertRaises(ValueError):
                pvr.priority_score("high", signals)


class IdentifierTests(unittest.TestCase):
    def test_valid_identifiers_are_normalised(self):
        self.assertEqual(pvr.validate_repo("Kwstubbs/PVRTools"), "kwstubbs/pvrtools")
        self.assertEqual(pvr.validate_repo("github/.github"), "github/.github")
        self.assertEqual(pvr.validate_ghsa("ghsa-2345-6789-CFGH"), "GHSA-2345-6789-cfgh")

    def test_invalid_identifiers_are_rejected(self):
        for value in ["../repo", "owner/..", "owner/repo/extra", "owner/repo?state=closed", "--help", "owner/repo;id"]:
            with self.subTest(repo=value), self.assertRaises(ValueError):
                pvr.validate_repo(value)
        for value in ["../../../tmp", "GHSA-test", "GHSA-0000-0000-0000", "GHSA-2345-6789-cfgh/.."]:
            with self.subTest(ghsa=value), self.assertRaises(ValueError):
                pvr.validate_ghsa(value)


class GitHubReadTests(unittest.TestCase):
    def test_utf8_stdout_and_stderr_are_decoded_under_a_non_utf8_locale(self):
        description = "caf\u00e9 \u2014 \u6f22\u5b57"
        response = ("HTTP/2.0 200 OK\r\n\r\n" + json.dumps({"description": description}, ensure_ascii=False)).encode("utf-8")
        success = f"import sys; sys.stdout.buffer.write({response!r})"
        failure = f"import sys; sys.stderr.buffer.write({(description + ' secret-token (HTTP 403)').encode('utf-8')!r}); sys.exit(1)"
        driver = f"""import subprocess
import sys
sys.path.insert(0, {str(Path(pvr.__file__).parent)!r})
import pvr
original_run = subprocess.run
emitter = {success!r}
def fixture(command, **kwargs):
    return original_run([sys.executable, "-c", emitter], **kwargs)
pvr.subprocess.run = fixture
assert pvr.github_get("/repos/acme/widget")["description"] == {ascii(description)}
emitter = {failure!r}
try:
    pvr.github_get("/repos/acme/widget")
except pvr.GitHubError as error:
    assert error.status == 403
    assert "secret-token" not in str(error)
else:
    raise AssertionError("Expected the sanitized GitHub error")
"""
        environment = {**os.environ, "LC_ALL": "C", "LANG": "C", "PYTHONUTF8": "0", "PYTHONCOERCECLOCALE": "0"}
        result = subprocess.run(
            [sys.executable, "-c", driver], capture_output=True, text=True,
            encoding="utf-8", env=environment, timeout=30, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_transport_is_get_only(self):
        result = github_response(advisory())
        with patch.object(pvr.subprocess, "run", return_value=result) as process:
            self.assertEqual(pvr.github_get("/repos/acme/widget/security-advisories/" + GHSA)["ghsa_id"], GHSA)
        command = process.call_args.args[0]
        self.assertEqual(command[command.index("--method") + 1], "GET")
        self.assertEqual(command[command.index("--hostname") + 1], "github.com")
        self.assertIn("--include", command)
        self.assertEqual(process.call_args.kwargs["encoding"], "utf-8")
        self.assertFalse(process.call_args.kwargs.get("shell", False))

    def test_invalid_http_and_json_responses_fail_explicitly(self):
        for output in ("{}", "HTTP/2.0 200 OK\nMalformed header\n\n{}", "HTTP/2.0 200 OK\n\n{"):
            with self.subTest(output=output):
                result = subprocess.CompletedProcess([], 0, output, "")
                with patch.object(pvr.subprocess, "run", return_value=result), self.assertRaises(ValueError):
                    pvr.github_get("/repos/acme/widget")

    def test_api_errors_do_not_echo_credentials_or_response_bodies(self):
        result = subprocess.CompletedProcess([], 1, "", "secret-token (HTTP 403)")
        with patch.object(pvr.subprocess, "run", return_value=result), self.assertRaises(pvr.GitHubError) as caught:
            pvr.github_get("/repos/acme/widget")
        self.assertEqual(caught.exception.status, 403)
        self.assertNotIn("secret-token", str(caught.exception))

    def test_inbox_paginates_and_preserves_descriptions_for_semantic_review(self):
        pages = [[advisory()] * 100, [advisory(OTHER_GHSA)]]
        # gh 2.31 and later print the pages as one array; older versions print an array per page.
        for name, output in (("one array", json.dumps(pages[0] + pages[1])), ("array per page", "".join(map(json.dumps, pages)))):
            with self.subTest(output=name):
                with patch.object(pvr.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, output, "")) as process:
                    result = pvr.list_advisories(REPO, "triage")
                self.assertEqual(len(result), 101)
                self.assertEqual(result[-1]["ghsa_id"], OTHER_GHSA)
                self.assertEqual(result[-1]["description"], "Bug in src/upload.py")
                command = process.call_args.args[0]
                self.assertEqual(command[command.index("--method") + 1], "GET")
                self.assertEqual(command[-2:], ["--paginate", f"/repos/{REPO}/security-advisories?state=triage&per_page=100"])

    def test_later_inbox_access_error_is_not_a_partial_success(self):
        # gh prints the pages it read before the failing one, then exits non-zero.
        failed = subprocess.CompletedProcess([], 1, json.dumps([advisory()]), "gh: Forbidden (HTTP 403)")
        with patch.object(pvr.subprocess, "run", return_value=failed), self.assertRaises(pvr.GitHubError) as caught:
            pvr.list_advisories(REPO)
        self.assertEqual(caught.exception.status, 403)

    def test_inbox_requires_a_list_response(self):
        for output, message in (("{}", "Expected an advisory list"), ("[] {}", "Expected an advisory list"),
                                ("", "Expected an advisory list"), ("[{", "invalid JSON")):
            with self.subTest(output=output):
                with patch.object(pvr.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, output, "")):
                    with self.assertRaisesRegex(ValueError, message):
                        pvr.list_advisories(REPO)

    def test_comments_are_read_whole_or_with_a_warning_saying_some_were_not(self):
        first, second = comment("2026-09-02T00:00:00Z"), comment("2026-09-03T00:00:00Z", "2026-09-04T00:00:00Z")
        refused = subprocess.CompletedProcess([], 1, "", "gh: Resource not accessible by integration (HTTP 403)")
        for name, output, count, read, complete, warning in (
            ("all", json.dumps([first, second]), 2, 2, True, None),
            # GitHub gives readers without write access to an unpublished advisory none of its comments.
            ("withheld", "[]", 2, 0, False, "GitHub returned 0 of the advisory's 2 comments"),
            ("refused", refused, 2, 0, False, "GitHub refused to list the advisory's comments (HTTP 403)"),
            # Without a total, neither a short list nor an empty one shows that every comment was read.
            ("uncounted", json.dumps([first]), None, 1, None, "GitHub didn't say how many comments the advisory has"),
            ("uncounted and empty", "[]", None, 0, None, "GitHub didn't say how many comments the advisory has"),
        ):
            with self.subTest(name):
                result = output if isinstance(output, subprocess.CompletedProcess) else subprocess.CompletedProcess([], 0, output, "")
                with patch.object(pvr.subprocess, "run", return_value=result) as process:
                    comments = pvr.advisory_comments(REPO, GHSA, {**advisory(), "comments": count})
                command = process.call_args.args[0]
                self.assertEqual(command[-2:], ["--paginate", f"/repos/{REPO}/security-advisories/{GHSA}/comments?per_page=100"])
                self.assertEqual(len(comments["comments"]), read)
                self.assertIs(comments["complete"], complete)
                if warning:
                    self.assertIn(warning, comments["warning"])
                else:
                    self.assertIsNone(comments["warning"])
        # The total GitHub gave and the comments listed are recorded apart; the latest time is the latest post or edit.
        state = pvr.comment_state({"comments": [first, second], "count": 3, "complete": False})
        self.assertEqual({key: state[key] for key in ("count", "visible", "complete", "latest")},
                         {"count": 3, "visible": 2, "complete": False, "latest": "2026-09-04T00:00:00Z"})

    def test_permission_error_is_not_an_empty_security_policy(self):
        with patch.object(pvr, "github_get", side_effect=pvr.GitHubError(403)), self.assertRaises(pvr.GitHubError):
            pvr.security_policy(REPO)

    def test_policy_fallback_decodes_content(self):
        content = base64.b64encode(b"# Security policy").decode()
        with patch.object(pvr, "github_get", side_effect=[pvr.GitHubError(404), {"encoding": "base64", "content": content}]):
            result = pvr.security_policy(REPO)
        self.assertEqual(result["content"], "# Security policy")
        self.assertEqual(result["path"], f"/repos/{REPO}/contents/SECURITY.md")

    def test_github_policy_takes_precedence_when_root_policy_also_exists(self):
        policies = {
            f"/repos/{REPO}/contents/.github/SECURITY.md": {"encoding": "base64", "content": base64.b64encode(b"GitHub policy").decode()},
            f"/repos/{REPO}/contents/SECURITY.md": {"encoding": "base64", "content": base64.b64encode(b"Root policy").decode()},
        }
        with patch.object(pvr, "github_get", side_effect=policies.__getitem__) as api:
            result = pvr.security_policy(REPO)
        self.assertEqual(result["content"], "GitHub policy")
        api.assert_called_once_with(f"/repos/{REPO}/contents/.github/SECURITY.md")

    def test_inherited_policy_is_checked_after_all_repository_locations(self):
        content = {"encoding": "base64", "content": base64.b64encode(b"Inherited policy").decode()}
        own = [f"/repos/{REPO}/contents/{location}" for location in (".github/SECURITY.md", "SECURITY.md", "docs/SECURITY.md")]
        inherited = [f"/repos/acme/.github/contents/{location}" for location in (".github/SECURITY.md", "SECURITY.md", "docs/SECURITY.md")]
        public = {"private": False, "visibility": "public"}
        for index in range(3):
            with self.subTest(location=inherited[index]):
                responses = [pvr.GitHubError(404)] * 3 + [public] + [pvr.GitHubError(404)] * index + [content]
                with patch.object(pvr, "github_get", side_effect=responses) as api:
                    result = pvr.security_policy(REPO)
                # The owner's .github repository is checked to be public before its policy is read.
                self.assertEqual(api.call_args_list, [call(path) for path in [*own, "/repos/acme/.github", *inherited[:index + 1]]])
                self.assertEqual(result["path"], inherited[index])
                self.assertEqual(result["content"], "Inherited policy")

    def test_a_private_default_policy_repository_isnt_the_projects_policy(self):
        # GitHub applies an owner's default community health files only from a public .github repository.
        content = {"encoding": "base64", "content": base64.b64encode(b"Private default").decode()}
        for label, info in (("private", {"private": True, "visibility": "private"}),
                            ("internal", {"private": True, "visibility": "internal"}),
                            # A response that doesn't show the repository is public isn't evidence that it is.
                            ("malformed", [])):
            with self.subTest(label):
                responses = {"/repos/acme/.github": info, "/repos/acme/.github/contents/.github/SECURITY.md": content}

                def read(path):
                    if path in responses:
                        return responses[path]
                    raise pvr.GitHubError(404)

                with patch.object(pvr, "github_get", side_effect=read) as api:
                    result = pvr.security_policy(REPO)
                self.assertIsNone(result["path"])
                self.assertIn("acme/.github isn't shown to be public", result["note"])
                self.assertNotIn(call("/repos/acme/.github/contents/.github/SECURITY.md"), api.call_args_list)

    def test_missing_policy_checks_the_repository_and_the_owners_defaults(self):
        with patch.object(pvr, "github_get", side_effect=pvr.GitHubError(404)) as api:
            result = pvr.security_policy(REPO)
        # Three locations in the repository, then the owner's .github repository, which doesn't exist.
        self.assertEqual(api.call_count, 4)
        self.assertIsNone(result["path"])
        self.assertIn("No accessible policy", result["note"])

    def test_inherited_policy_permission_error_is_not_a_missing_policy(self):
        with patch.object(pvr, "github_get", side_effect=[pvr.GitHubError(404)] * 3 + [pvr.GitHubError(403)]):
            with self.assertRaises(pvr.GitHubError):
                pvr.security_policy(REPO)

    def test_version_dereferences_annotated_tag(self):
        with patch.object(pvr, "github_get", side_effect=[
            pvr.GitHubError(404),
            {"object": {"type": "tag", "sha": "b" * 40}},
            {"object": {"type": "commit", "sha": SHA}},
        ]):
            self.assertEqual(pvr.resolve_version(REPO, "1.2.3"), {"tag": "v1.2.3", "sha": SHA})

    def test_version_ranges_are_not_treated_as_affected_revisions(self):
        with self.assertRaises(ValueError):
            pvr.resolve_version(REPO, "< 1.2.3")

    def test_unresolved_version_never_falls_back_to_head(self):
        with patch.object(pvr, "github_get", side_effect=pvr.GitHubError(404)), self.assertRaises(ValueError):
            pvr.resolve_version(REPO, "1.2.3")

    def test_file_reads_are_numbered_and_pinned(self):
        content = base64.b64encode(b"first\nsecond\nthird\n").decode()
        with patch.object(pvr, "github_get", return_value={"encoding": "base64", "content": content}):
            result = pvr.read_source(REPO, "src/upload.py", SHA, 2, 2)
        self.assertEqual(result["ref"], SHA)
        self.assertEqual(result["content"], "2: second\n3: third")
        with self.assertRaises(ValueError):
            pvr.read_source(REPO, "../outside", SHA, 1, 10)
        with self.assertRaises(ValueError):
            pvr.read_source(REPO, "src/upload.py", "HEAD", 1, 10)

    def test_source_citations_ignore_non_newline_separators(self):
        first_line = "first\f\v\x1c\x1d\x1e\x85\u2028\u2029\rtail"
        content = base64.b64encode(f"{first_line}\nsecond\n".encode()).decode()
        with patch.object(pvr, "github_get", return_value={"encoding": "base64", "content": content}):
            result = pvr.read_source(REPO, "src/upload.py", SHA, 1, 2)
            selected = pvr.read_source(REPO, "src/upload.py", SHA, 2, 1)
        self.assertEqual(result["total_lines"], 2)
        self.assertEqual(result["content"], f"1: {first_line}\n2: second")
        self.assertEqual(selected["content"], "2: second")

    def test_source_handles_crlf_and_final_newlines_without_extra_lines(self):
        for source, lines in (
            ("first\nsecond", ["first", "second"]),
            ("first\nsecond\n", ["first", "second"]),
            ("first\r\nsecond\r\n", ["first", "second"]),
            ("first\n\n", ["first", ""]),
            ("\n", [""]),
        ):
            with self.subTest(source=source):
                content = base64.b64encode(source.encode()).decode()
                with patch.object(pvr, "github_get", return_value={"encoding": "base64", "content": content}):
                    result = pvr.read_source(REPO, "src/upload.py", SHA)
                self.assertEqual(result["total_lines"], len(lines))
                self.assertEqual(result["content"], "\n".join(f"{number}: {line}" for number, line in enumerate(lines, 1)))

    def test_empty_source_has_no_line_one(self):
        with patch.object(pvr, "github_get", return_value={"encoding": "base64", "content": ""}):
            with self.assertRaisesRegex(ValueError, "file length \\(0\\)"):
                pvr.read_source(REPO, "src/upload.py", SHA)

    def test_directory_source_returns_a_clear_cli_error(self):
        errors = io.StringIO()
        output = io.StringIO()
        with patch.object(pvr, "github_get", return_value=[{"type": "file", "path": "src/upload.py"}]):
            with contextlib.redirect_stderr(errors), contextlib.redirect_stdout(output):
                status = pvr.main(["--repo", REPO, "--source-repo", REPO, "source", "--ref", SHA, "--path", "src"])
        self.assertEqual(status, 1)
        self.assertIn("PVR error:", errors.getvalue())
        self.assertIn("not a directory", errors.getvalue())
        self.assertIn("Use tree", errors.getvalue())
        self.assertNotIn("Traceback", errors.getvalue())
        self.assertEqual(output.getvalue(), "")


class DuplicateTests(unittest.TestCase):
    def test_pair_evidence_is_bounded_without_skipping_cluster_edges(self):
        third = "GHSA-2345-6789-jmpq"
        with patch.object(pvr, "MAX_RETAINED_MATCHES", 1):
            result = pvr.compare_advisories([advisory(identifier) for identifier in (GHSA, OTHER_GHSA, third)])
        self.assertEqual(result["clusters"], [sorted([GHSA, OTHER_GHSA, third])])
        self.assertEqual(len(result["matches"]), 1)
        self.assertEqual(result["total_matches"], 3)
        self.assertEqual(result["match_counts"], {"strong": 3, "moderate": 0, "weak": 0})
        self.assertEqual(result["omitted_matches"], 2)
        self.assertTrue(result["matches_truncated"])
        self.assertIn("omitted 2", result["note"])

    def test_same_package_pair_evidence_stays_within_memory_bound(self):
        alphabet = "23456789cfghjmpqrvwx"
        reports = [
            advisory(
                f"GHSA-2345-6789-{alphabet[index // len(alphabet)]}{alphabet[index % len(alphabet)]}cf",
                cwe="", description=f"Report {index}",
            )
            for index in range(256)
        ]
        tracemalloc.start()
        try:
            result = pvr.compare_advisories(reports)
            _current, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(len(result["matches"]), pvr.MAX_RETAINED_MATCHES)
        self.assertEqual(result["total_matches"], 32640)
        self.assertEqual(result["omitted_matches"], 32640 - pvr.MAX_RETAINED_MATCHES)
        self.assertEqual(result["match_counts"]["moderate"], 32640)
        self.assertEqual(result["clusters"], [])
        self.assertEqual(len(result["singles"]), 256)
        self.assertLess(peak, 8 * 1024 * 1024)

    def test_dense_clusters_do_not_repeatedly_reassign_existing_components(self):
        class CountedIdentifier(str):
            hashes = 0

            def __hash__(self):
                type(self).hashes += 1
                return super().__hash__()

        alphabet = "23456789cfghjmpqrvwx"
        for size in (32, 64):
            identifiers = [
                f"GHSA-2345-6789-{alphabet[index // len(alphabet)]}{alphabet[index % len(alphabet)]}cf"
                for index in range(size)
            ]
            validate = pvr.validate_ghsa
            CountedIdentifier.hashes = 0
            with self.subTest(size=size), patch.object(pvr, "validate_ghsa", side_effect=lambda value: CountedIdentifier(validate(value))):
                result = pvr.compare_advisories([advisory(identifier) for identifier in identifiers])
            self.assertEqual(result["clusters"], [sorted(identifiers)])
            total = size * (size - 1) // 2
            self.assertEqual(len(result["matches"]), min(total, pvr.MAX_RETAINED_MATCHES))
            self.assertEqual(result["total_matches"], total)
            self.assertTrue(all(match["level"] == "strong" for match in result["matches"]))
            self.assertEqual(result["singles"], [])
            self.assertLess(CountedIdentifier.hashes, 8 * size * size)

    def test_strong_matches_form_clusters(self):
        result = pvr.compare_advisories([advisory(), advisory(OTHER_GHSA)])
        self.assertEqual(result["clusters"], [[GHSA, OTHER_GHSA]])
        self.assertEqual(result["matches"][0]["level"], "strong")
        self.assertFalse(result["matches_truncated"])
        self.assertEqual(result["omitted_matches"], 0)

    def test_moderate_matches_are_visible_but_not_clustered(self):
        result = pvr.compare_advisories([
            advisory(cwe="", description="First"),
            advisory(OTHER_GHSA, cwe="", description="Second"),
        ])
        self.assertEqual(result["clusters"], [])
        self.assertEqual(result["matches"][0]["level"], "moderate")

    def test_different_packages_bug_classes_or_files_count_against_a_match(self):
        xss = ranged_report(GHSA, "CWE-79", "src/render.js")
        signals = {identifier: dict.fromkeys(pvr.SIGNALS, True) for identifier in (GHSA, OTHER_GHSA)}
        for other, differences in [
            (ranged_report(OTHER_GHSA, "CWE-89", "src/db.js"), ["cwes", "files"]),
            (ranged_report(OTHER_GHSA, "CWE-79", "src/db.js"), ["files"]),
            (ranged_report(OTHER_GHSA, "CWE-89", "src/render.js"), ["cwes"]),
            (ranged_report(OTHER_GHSA, "CWE-79", "src/render.js", package="gadget"), ["packages"]),
        ]:
            with self.subTest(differences=differences):
                result = pvr.compare_advisories([xss, other])
                self.assertEqual(result["clusters"], [])
                self.assertEqual(result["matches"][0]["level"], "weak")
                self.assertEqual(result["matches"][0]["differences"], differences)
                queue = pvr.rank_inbox([xss, other], signals, [])["queue"]
                self.assertNotIn("Likely Duplicate -- Triage Best", [entry["suggested_action"] for entry in queue])

    def test_a_report_that_fits_two_different_bugs_does_not_group_them(self):
        bridge = "GHSA-2345-6789-jmpq"
        signals = {identifier: dict.fromkeys(pvr.SIGNALS, True) for identifier in (GHSA, OTHER_GHSA, bridge)}
        cwes = {"cwes": {"CWE-79": [GHSA], "CWE-89": [OTHER_GHSA]}}
        for sqli_path, bridge_path, differ_on in (
            ("src/db.js", None, {**cwes, "files": {"src/db.js": [OTHER_GHSA], "src/render.js": [GHSA]}}),
            ("src/render.js", "src/render.js", cwes),
        ):
            inbox = [
                ranged_report(GHSA, "CWE-79", "src/render.js"),
                ranged_report(OTHER_GHSA, "CWE-89", sqli_path),
                ranged_report(bridge, path=bridge_path),
            ]
            with self.subTest(sqli_path=sqli_path, bridge_path=bridge_path):
                result = pvr.compare_advisories(inbox)
                self.assertEqual(result["clusters"], [])
                self.assertEqual(result["ambiguous"], [{"ghsa_id": bridge, "candidates": [GHSA, OTHER_GHSA], "differ_on": differ_on}])
                self.assertEqual(result["singles"], [GHSA, OTHER_GHSA])
                actions = [entry["suggested_action"] for entry in pvr.rank_inbox(inbox, signals, [])["queue"]]
                self.assertNotIn("Likely Duplicate -- Triage Best", actions)

    def test_an_ambiguous_report_names_every_report_it_could_duplicate_not_only_its_strong_matches(self):
        vague, other_vague = "GHSA-2345-6789-jmpq", "GHSA-2345-6789-rvwx"
        result = pvr.compare_advisories([
            versioned_report(vague, None, "v1"),
            versioned_report(GHSA, "CWE-79", "v1", "v2"),
            versioned_report(OTHER_GHSA, "CWE-89", "v3"),
            versioned_report(other_vague, None, "v2", "v3"),
        ])
        strong = [match["advisories"] for match in result["matches"] if match["level"] == "strong"]
        # The SQL injection report matches the first vague report only moderately: they share just the package.
        self.assertEqual([pair for pair in strong if vague in pair], [[vague, GHSA]])
        expected = {"candidates": [GHSA, OTHER_GHSA], "differ_on": {"cwes": {"CWE-79": [GHSA], "CWE-89": [OTHER_GHSA]}}}
        self.assertEqual(result["ambiguous"], [{"ghsa_id": vague, **expected}, {"ghsa_id": other_vague, **expected}])
        self.assertEqual(result["clusters"], [])

    def test_strong_pairs_keep_their_detail_first_and_ambiguous_reports_do_not_depend_on_it(self):
        vague, xss, sqli = "GHSA-2345-6789-jmpq", "GHSA-2345-6789-rvwx", "GHSA-2345-6789-mpqr"
        # Pairs of reports that share only the package come first in input order.
        inbox = [advisory(f"GHSA-2222-3333-{digit * 4}", cwe="", description="No details.") for digit in "4567"]
        inbox += [versioned_report(vague, None, "v9"), versioned_report(xss, "CWE-79", "v9"), versioned_report(sqli, "CWE-89", "v9")]
        for limit, levels in ((3, ["strong", "strong", "moderate"]), (1, ["strong"])):
            with self.subTest(limit=limit), patch.object(pvr, "MAX_RETAINED_MATCHES", limit):
                result = pvr.compare_advisories(inbox)
                self.assertEqual(result["match_counts"], {"strong": 2, "moderate": 18, "weak": 1})
                self.assertEqual([match["level"] for match in result["matches"]], levels)
                self.assertEqual(result["matches"][0]["advisories"], [vague, xss])
                self.assertEqual(result["omitted_matches"], 21 - limit)
                self.assertEqual([(entry["ghsa_id"], entry["candidates"]) for entry in result["ambiguous"]], [(vague, sorted([xss, sqli]))])

    def test_reports_that_fit_only_one_bug_still_group(self):
        no_cwe, sqli, vague = "GHSA-2345-6789-jmpq", "GHSA-2345-6789-rvwx", "GHSA-2345-6789-2345"
        result = pvr.compare_advisories([
            ranged_report(GHSA, "CWE-79", "src/render.js"),
            ranged_report(OTHER_GHSA, "CWE-79", "src/render.js and src/app.js"),
            ranged_report(no_cwe, path="src/render.js"),
            ranged_report(sqli, "CWE-89", "src/db.js"),
            ranged_report(vague),
        ])
        self.assertEqual(result["clusters"], [sorted([GHSA, OTHER_GHSA, no_cwe])])
        self.assertEqual(ambiguous_ids(result), [vague])
        self.assertEqual(result["singles"], [sqli])

    def test_the_same_file_or_package_written_differently_is_not_a_difference(self):
        link = "https://github.com/acme/widget/blob/9f1c2e7/src/upload.py#L40-L52"
        unknown_ecosystem = {**advisory(GHSA), "vulnerabilities": [{"package": {"ecosystem": "other", "name": "widget"}}]}
        for label, left, right, level, shared_files in (
            ("basename", advisory(GHSA, description="Bug in upload.py"), advisory(OTHER_GHSA), "strong", None),
            ("./ prefix", advisory(GHSA, description="See ./src/upload.py"), advisory(OTHER_GHSA), "strong", ["src/upload.py"]),
            ("GitHub link", advisory(GHSA, description=f"See {link}."), advisory(OTHER_GHSA), "strong", ["src/upload.py"]),
            ("PoC payloads", advisory(GHSA, description="Reads ../config.yaml"),
             advisory(OTHER_GHSA, description="Reads ../../secret.yml"), "strong", None),
            ("PEP 503 name", advisory(GHSA, package="Flask_Login"), advisory(OTHER_GHSA, package="flask-login"), "strong", ["src/upload.py"]),
            ("unknown ecosystem", unknown_ecosystem, advisory(OTHER_GHSA), "moderate", ["src/upload.py"]),
        ):
            with self.subTest(label):
                match = pvr.compare_advisories([left, right])["matches"][0]
                self.assertEqual((match["level"], match["differences"]), (level, []))
                self.assertEqual(match["overlap"].get("files"), shared_files)
        for left, right, field in (
            (ranged_report(GHSA, "CWE-79", "src/admin/index.js"), ranged_report(OTHER_GHSA, "CWE-79", "src/public/index.js"), "files"),
            (ranged_report(GHSA, "CWE-1321", package="lodash.merge"), ranged_report(OTHER_GHSA, "CWE-1321", package="lodash-merge"), "packages"),
        ):
            with self.subTest(field=field):
                self.assertEqual(pvr.compare_advisories([left, right])["matches"][0]["differences"], [field])

    def test_a_file_named_two_ways_does_not_split_a_group(self):
        no_file, xss, vague = "GHSA-2345-6789-jmpq", "GHSA-2345-6789-rvwx", "GHSA-2345-6789-2345"
        result = pvr.compare_advisories([
            ranged_report(GHSA, "CWE-22", "upload.py"),
            ranged_report(OTHER_GHSA, "CWE-22", "src/upload.py"),
            ranged_report(no_file, "CWE-22"),
            ranged_report(xss, "CWE-79", "src/render.js"),
            ranged_report(vague),
        ])
        self.assertEqual(result["clusters"], [sorted([GHSA, OTHER_GHSA, no_file])])
        self.assertEqual(ambiguous_ids(result), [vague])
        self.assertEqual(result["singles"], [xss])

    def test_system_headers_in_poc_code_are_not_project_files(self):
        poc = (
            "```c\r\n#include <stdio.h>\r\n#include<sys/socket.h>\r\n# include <stdlib.h>\r\n"
            '#import <Foundation/Foundation.h>\r\n#include "lib/ws.h"\r\nint main(void) { return 0; }\r\n```'
        )
        self.assertEqual(pvr.fingerprint(advisory(description=poc))["files"], {"lib/ws.h"})
        match = pvr.compare_advisories([
            advisory(GHSA, cwe="", description="```c\n#include <stdio.h>\n#include <stdlib.h>\n```"),
            advisory(OTHER_GHSA, cwe="", description="```c\n#include <stdio.h>\nint main(void) {}\n```"),
        ])["matches"][0]
        self.assertEqual((match["level"], match["overlap"].get("files")), ("moderate", None))

    def test_a_version_range_is_evidence_about_its_own_package_only(self):
        def report(ghsa, *ranges):
            vulnerabilities = [{"package": {"ecosystem": "pip", "name": name}, "vulnerable_version_range": versions}
                               for name, versions in ranges]
            return {**advisory(ghsa, cwe="", description="No details."), "vulnerabilities": vulnerabilities}

        def level(left, right):
            return pvr.compare_advisories([left, right])["matches"][0]["level"]

        # Another package's range in the same report isn't shared with this one's.
        self.assertEqual(level(report(GHSA, ("x", "< 1.0"), ("y", "< 2.0")), report(OTHER_GHSA, ("x", "< 2.0"))), "moderate")
        self.assertEqual(level(report(GHSA, ("x", "< 2.0"), ("y", "< 1.0")), report(OTHER_GHSA, ("x", "< 2.0"))), "strong")
        # Nor is a range for a package the report doesn't name.
        self.assertEqual(level(report(GHSA, ("x", "< 1.0"), ("", "< 9.0")), report(OTHER_GHSA, ("x", "< 2.0"), ("", "< 9.0"))),
                         "moderate")

    def test_cwes_given_only_as_ids_still_count(self):
        def report(ghsa, cwe):
            return {**advisory(ghsa, cwe=""), "cwes": None, "cwe_ids": [cwe]}

        # Both in src/upload.py of widget, but cross-site scripting and SQL injection are different bugs.
        match = pvr.compare_advisories([report(GHSA, "CWE-79"), report(OTHER_GHSA, "CWE-89")])["matches"][0]
        self.assertEqual((match["level"], match["differences"]), ("weak", ["cwes"]))
        self.assertEqual(pvr.fingerprint(report(GHSA, "CWE-79"))["cwes"], {"CWE-79"})

    def test_names_that_run_on_and_implausibly_long_paths_are_not_project_files(self):
        # A source map isn't the script it maps; a sentence's full stop doesn't make one.
        self.assertEqual(pvr.file_paths("See dist/tool.js.map, tool.py.orig and src/a.py."), {"src/a.py"})
        # Nor is a file in a directory whose name ends like a script's.
        self.assertEqual(pvr.file_paths("See src/worker.js/README.md and src/worker.js/index.js"), {"src/worker.js/index.js"})
        deep, long = "a/" * pvr.MAX_PATH_SEGMENTS + "x.py", "a" * pvr.MAX_PATH_LENGTH + ".py"
        self.assertEqual(pvr.file_paths(f"Bug in {deep}, {long} and src/b.py"), {"src/b.py"})

    def test_a_report_of_one_long_path_stays_cheap(self):
        # Each of a path's suffixes is kept, so a deep one would cost memory in proportion to its length squared.
        description = "Bug in " + "a/" * 8000 + "x.py"
        pvr.generalizations.cache_clear()
        tracemalloc.start()
        try:
            files = pvr.fingerprint(advisory(description=description))["files"]
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(files, set())
        self.assertLess(peak, 4 * 2**20)

    def test_no_group_holds_reports_that_differ(self):
        rng = random.Random(7)
        identifiers = [f"GHSA-2345-6789-{first}{second}cf" for first in "234" for second in "789"]
        for _ in range(300):
            inbox = [
                {
                    "ghsa_id": identifier,
                    "description": " ".join(rng.sample(["src/a.js", "a.js", "lib/a.js", "src/b.js"], rng.randint(0, 2))),
                    "cwes": [{"cwe_id": cwe} for cwe in rng.sample(["CWE-79", "CWE-89", "CWE-22"], rng.randint(0, 2))],
                    "vulnerabilities": [
                        {
                            "package": {"ecosystem": rng.choice(["npm", "npm", "other"]), "name": name},
                            "vulnerable_version_range": rng.choice(["", "v1", "v2"]),
                        }
                        for name in rng.sample(["widget", "gadget"], rng.choice([0, 1, 1, 1, 2]))
                    ],
                }
                for identifier in identifiers[:rng.randint(2, 9)]
            ]
            result = pvr.compare_advisories(inbox)
            prints = {entry["ghsa_id"]: pvr.fingerprint(entry) for entry in inbox}
            group_of = {identifier: index for index, group in enumerate(result["clusters"]) for identifier in group}
            ambiguous = {entry["ghsa_id"]: entry for entry in result["ambiguous"]}
            self.assertEqual(sorted([*group_of, *ambiguous, *result["singles"]]), sorted(prints))
            for identifier, entry in ambiguous.items():
                # It could duplicate each candidate, and the candidates naming each field can't all name one value.
                self.assertTrue(entry["candidates"], inbox)
                for candidate in entry["candidates"]:
                    self.assertEqual(pvr.differences(prints[identifier], prints[candidate]), [], inbox)
                for field, named in entry["differ_on"].items():
                    holders = sorted({holder for found in named.values() for holder in found})
                    self.assertTrue(all(value in prints[holder][field] for value, found in named.items() for holder in found), inbox)
                    common = set(prints[holders[0]][field])
                    for holder in holders[1:]:
                        common = pvr.common_values(field, common, prints[holder][field])
                    self.assertEqual(common, set(), inbox)
            for left, right in itertools.combinations(prints, 2):
                if left in group_of and group_of.get(left) == group_of.get(right):
                    self.assertEqual(pvr.differences(prints[left], prints[right]), [], inbox)
                elif pvr.match_level(prints[left], prints[right])[0] == "strong":
                    self.assertTrue({left, right} & set(ambiguous), inbox)

    def test_empty_metadata_does_not_imply_duplicate(self):
        result = pvr.compare_advisories([
            {"ghsa_id": GHSA, "summary": "First", "cwes": None, "vulnerabilities": None},
            {"ghsa_id": OTHER_GHSA, "summary": "Second"},
        ])
        self.assertEqual(result["matches"], [])
        self.assertEqual(result["singles"], [GHSA, OTHER_GHSA])


class ReportStoreTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.store = pvr.ReportStore(Path(self.temporary.name) / "reports")
        self.store.snapshot(REPO, advisory(), {"content": ""})

    def save(self, outcome=None, **options):
        return saved(self.store, outcome=outcome, **options)

    def similar_ids(self, vuln_type, component):
        return [match["ghsa_id"] for match in self.store.similar(REPO, OTHER_GHSA, vuln_type, component)]

    def test_refuted_security_scenario_preserves_supported_code_behavior(self):
        directory = self.save({**assessment(), "verdict": "UNCONFIRMED", "code_finding": "CONFIRMED"})
        stored = self.store.read_json(directory, "assessment.json")
        self.assertEqual(stored["verdict"], "UNCONFIRMED")
        self.assertEqual(stored["code_finding"], "CONFIRMED")
        self.assertEqual(self.store.pending(REPO)[0]["verdict"], "UNCONFIRMED")
        matches = self.store.similar(REPO, OTHER_GHSA, "path traversal", "upload")
        self.assertEqual(matches[0]["verdict"], "UNCONFIRMED")

    def test_similar_normalizes_null_optional_metadata_without_inventing_matches(self):
        for changes, expected in (
            ({"vuln_type": None}, 1),
            ({"affected_component": None}, 1),
            ({"vuln_type": None, "affected_component": None}, 0),
        ):
            with self.subTest(changes=changes):
                self.save({**assessment(), **changes})
                matches = self.store.similar(REPO, OTHER_GHSA, "path traversal", "upload")
                self.assertEqual(len(matches), expected)
                self.assertEqual(self.store.similar(REPO, OTHER_GHSA, "null", "None"), [])
                stored = self.store.read_json(self.store.directory(REPO, GHSA), "assessment.json")
                for field in changes:
                    self.assertIsNone(stored[field])

    def test_similar_still_searches_report_text_when_optional_metadata_is_null(self):
        saved(self.store, outcome={**assessment(), "vuln_type": None, "affected_component": None},
              report="# Triage\nUpload path traversal confirmed by source.", response="Reply draft.")
        matches = self.store.similar(REPO, OTHER_GHSA, "path traversal", "upload")
        self.assertEqual([match["ghsa_id"] for match in matches], [GHSA])

    def test_similar_ignores_unknown_values_and_the_report_templates_wording(self):
        self.save({**assessment(), "affected_component": "unknown"})
        self.assertEqual(self.similar_ids("remote code execution", "Unknown"), [])
        self.assertEqual(self.similar_ids("unclassified", "unspecified"), [])
        self.assertEqual(self.similar_ids("Path  Traversal", "unknown"), [GHSA])
        self.save()
        for vuln_type, component in (("", "load"), ("upload", "")):
            with self.subTest(vuln_type=vuln_type, component=component):
                self.assertEqual(self.similar_ids(vuln_type, component), [])
        saved(self.store, outcome={**assessment(), "vuln_type": "unclassified", "affected_component": None},
              report="# Triage\n## Patch Status\nPatched in 1.2.3.\n**Verdict:** UNCONFIRMED", response="Reply draft.")
        for component in ("status", "patch", "verdict"):
            with self.subTest(component=component):
                self.assertEqual(self.similar_ids("", component), [])

    def test_similar_matches_a_shared_cwe_id_or_either_value_containing_the_other(self):
        self.save({**assessment(), "vuln_type": "path traversal (CWE-22)", "affected_component": "StaticFiles"})
        for vuln_type, component, expected in (
            ("CWE-22", "", [GHSA]),
            ("directory traversal (cwe 22)", "", [GHSA]),
            ("path traversal", "", [GHSA]),
            ("", "StaticFiles.lookup_path", [GHSA]),
            ("CWE-220", "", []),
            ("cross-site scripting (CWE-79)", "templates", []),
        ):
            with self.subTest(vuln_type=vuln_type, component=component):
                self.assertEqual(self.similar_ids(vuln_type, component), expected)

    def test_failed_bundle_publication_preserves_existing_outputs_and_review(self):
        directory = self.save()
        self.store.review(REPO, GHSA)
        originals = {name: (directory / name).read_bytes() for name in ("triage.md", "response.md", "assessment.json", "review.json")}
        replace = pvr.os.replace
        for failed_name in ("triage.md", "response.md", "assessment.json"):
            def fail_publication(source, destination):
                if Path(source).name == failed_name and Path(destination) == directory / failed_name:
                    raise OSError("Publication failed")
                return replace(source, destination)

            with self.subTest(failed_name=failed_name), patch.object(pvr.os, "replace", side_effect=fail_publication):
                with self.assertRaisesRegex(OSError, "Publication failed"):
                    saved(self.store, outcome={**assessment(), "verdict": "UNCONFIRMED"}, report="Refuting evidence.", response="Rejection draft.")
            self.assertEqual({name: (directory / name).read_bytes() for name in originals}, originals)
            self.assertTrue(self.store.records(REPO)[0]["reviewed"])
            self.assertEqual(list(directory.glob(".record-*")), [])

    def test_staging_failure_preserves_existing_bundle(self):
        directory = self.save()
        original_hash = self.store.bundle_hash(directory)
        with patch.object(pvr.shutil, "copy2", side_effect=OSError("Backup failed")):
            with self.assertRaisesRegex(OSError, "Backup failed"):
                saved(self.store, report="New triage.", response="New reply.")
        self.assertEqual(self.store.bundle_hash(directory), original_hash)
        self.assertEqual(list(directory.glob(".record-*")), [])

    def test_incomplete_rollback_reports_and_preserves_recovery_files(self):
        directory = self.save()
        old_response = (directory / "response.md").read_bytes()
        replace = pvr.os.replace

        def fail_publication_and_one_restore(source, destination):
            if Path(destination) == directory / "assessment.json" or Path(source).name == "response.md.previous":
                raise OSError("Filesystem failure")
            return replace(source, destination)

        with patch.object(pvr.os, "replace", side_effect=fail_publication_and_one_restore):
            with self.assertRaisesRegex(OSError, "rollback was incomplete for response.md.*Recovery files remain"):
                saved(self.store, report="New triage.", response="New reply.")
        recovery = list(directory.glob(".record-*"))
        self.assertEqual(len(recovery), 1)
        self.assertEqual((recovery[0] / "response.md.previous").read_bytes(), old_response)
        self.assertEqual((directory / "triage.md").read_text(encoding="utf-8"), "# Triage\nCode evidence.")

    def test_a_draft_written_before_the_latest_fetch_is_refused(self):
        draft = {**assessment(), "snapshot_id": self.store.snapshot_id(REPO, GHSA)}
        # Fetching the same advisory again changes nothing the draft was written from.
        self.store.snapshot(REPO, advisory(), {"content": ""})
        self.assertEqual(self.store.snapshot_id(REPO, GHSA), draft["snapshot_id"])
        # A reply arrives, and a fetch saves it, while the draft is open.
        self.store.snapshot(REPO, {**advisory(), "comments": 1}, {"content": ""}, comments=saved_comments(comment("2026-09-02T00:00:00Z")))
        for outcome in (draft, assessment()):
            with self.subTest(snapshot_id=outcome.get("snapshot_id")), \
                    self.assertRaisesRegex(ValueError, "isn't based on the advisory's latest fetch"):
                self.store.record(REPO, GHSA, outcome, "# Triage", "Reply.")
        self.assertFalse((self.store.directory(REPO, GHSA) / "assessment.json").exists())

    def test_a_refresh_during_a_save_leaves_the_assessment_out_of_date_rather_than_current(self):
        request = comment("2026-09-02T00:00:00Z", login="maintainer")
        self.store.snapshot(REPO, {**advisory(), "comments": 1}, {"content": ""}, comments=saved_comments(request))
        draft = {**assessment(), "snapshot_id": self.store.snapshot_id(REPO, GHSA)}
        read = pvr.ReportStore.snapshot_files

        def read_then_refresh(store, directory):
            files = read(store, directory)
            # A fetch saves a reply just after `record` has read the snapshot.
            store.snapshot(REPO, {**advisory(), "comments": 2}, {"content": ""},
                           comments=saved_comments(request, comment("2026-09-03T00:00:00Z")))
            return files

        with patch.object(pvr.ReportStore, "snapshot_files", read_then_refresh):
            directory = self.store.record(REPO, GHSA, draft, "# Triage", "Reply.")
        # Saved against the snapshot it checked, which had no reply.
        self.assertEqual(self.store.read_json(directory, "assessment.json")["source_comments"]["visible"], 1)
        self.assertTrue(self.store.pending(REPO)[0]["stale"])
        with self.assertRaisesRegex(ValueError, "don't match the ones this assessment recorded"):
            self.store.review(REPO, GHSA)

    def test_a_saved_record_of_the_comments_must_be_what_the_snapshot_shows(self):
        # GitHub gave no total, so whether every comment was read isn't known.
        self.store.snapshot(REPO, advisory(), {"content": ""}, comments={"comments": [], "count": None, "complete": None, "warning": "No total."})
        directory = self.save()
        honest = self.store.read_json(directory, "assessment.json")
        self.store.write_json(directory, "assessment.json", {**honest, "source_comments": {
            **honest["source_comments"], "count": 0, "complete": True}})
        self.assertTrue(self.store.pending(REPO)[0]["stale"])
        with self.assertRaisesRegex(ValueError, "don't match the ones this assessment recorded"):
            self.store.review(REPO, GHSA)
        # A refetch that only learns the total, with the discussion unchanged, isn't a change.
        self.store.write_json(directory, "assessment.json", honest)
        self.store.snapshot(REPO, advisory(), {"content": ""}, comments=saved_comments())
        self.assertFalse(self.store.pending(REPO)[0]["stale"])

    def test_a_failed_refresh_leaves_the_previous_snapshot_whole(self):
        self.store.snapshot(REPO, advisory(), {"content": "Old policy"}, source_repo=SOURCE_REPO, comments=saved_comments())
        directory = self.store.directory(REPO, GHSA)
        before = {name: (directory / name).read_bytes() for name in pvr.SNAPSHOT_FILES}
        replace = pvr.os.replace

        def fail_last_publication(source, destination):
            if Path(destination) == directory / "comments.json":
                raise OSError("Disk full")
            return replace(source, destination)

        with patch.object(pvr.os, "replace", side_effect=fail_last_publication), self.assertRaisesRegex(OSError, "Disk full"):
            self.store.snapshot(REPO, {**advisory(), "updated_at": "2026-10-01T00:00:00Z"}, {"content": "New policy"},
                                source_repo=REPO, comments=saved_comments(comment("2026-09-02T00:00:00Z")))
        self.assertEqual({name: (directory / name).read_bytes() for name in pvr.SNAPSHOT_FILES}, before)
        self.assertEqual(list(directory.glob(".record-*")), [])

    def test_saving_again_over_the_maintainers_edits_needs_their_agreement(self):
        directory = self.save()
        # Its own output, and a review, which changes none of it, can be saved over.
        self.store.review(REPO, GHSA)
        self.save()
        (directory / "response.md").write_text("The maintainer's wording.", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "response.md changed since `record` saved it"):
            self.save()
        self.assertEqual((directory / "response.md").read_text(encoding="utf-8"), "The maintainer's wording.")
        self.save(replace_edits=True)
        self.assertEqual((directory / "response.md").read_text(encoding="utf-8"), "Thank you for the report.")
        # An older helper noted nothing, so its files can't be told from the maintainer's edits either.
        (directory / "recorded.json").unlink()
        (directory / "response.md").write_text("The maintainer's wording.", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "saved by an older helper"):
            self.save()
        self.assertEqual((directory / "response.md").read_text(encoding="utf-8"), "The maintainer's wording.")

    @unittest.skipUnless(hasattr(os, "getuid"), "needs POSIX permissions")
    def test_reports_are_only_written_where_other_users_cant_reach_them(self):
        with tempfile.TemporaryDirectory() as shared:
            if pvr.privacy_problem(Path(shared).parent) is None:
                self.skipTest("temporary files live in a private directory here")
            root = Path(shared) / "store"
            bundle = root / "acme" / "widget" / GHSA
            bundle.mkdir(parents=True)
            # A tree other users can traverse, down to a bundle directory they can read.
            for directory in (Path(shared), root, root / "acme", root / "acme" / "widget", bundle):
                directory.chmod(0o755)
            store = pvr.ReportStore(root)
            with self.assertRaisesRegex(ValueError, "no directory on its path is yours and closed to everyone else"):
                store.snapshot(REPO, advisory(), {"content": ""})
            self.assertEqual(list(bundle.iterdir()), [])
            self.assertEqual(bundle.stat().st_mode & 0o777, 0o755)
            # Private, but in a directory anyone can write, where another user could swap it for their own.
            root.chmod(0o700)
            Path(shared).chmod(0o777)
            with self.assertRaisesRegex(ValueError, f"other users can write to {re.escape(shared)}, so they could replace store"):
                store.snapshot(REPO, advisory(), {"content": ""})
            # The sticky bit, as on /tmp, keeps others from moving what's yours.
            Path(shared).chmod(0o1777)
            store.snapshot(REPO, advisory(), {"content": ""})
            self.assertTrue((bundle / "advisory.json").exists())

    def test_without_posix_permissions_reports_are_only_written_in_the_user_profile(self):
        with tempfile.TemporaryDirectory() as temporary:
            profile = Path(temporary).resolve() / "profile"
            inside = profile / ".local" / "state" / "pvr-triage"
            inside.mkdir(parents=True)
            # As on Windows, which has no os.getuid.
            with patch.dict(pvr.os.__dict__), patch.dict(pvr.os.environ, {"USERPROFILE": str(profile)}):
                pvr.os.__dict__.pop("getuid", None)
                self.assertIsNone(pvr.privacy_problem(inside))
                self.assertIn("writes only inside your user profile", pvr.privacy_problem(Path(temporary).resolve()))

    def test_confirmed_code_finding_does_not_promote_security_verdict(self):
        directory = self.save({**assessment(), "verdict": "INCONCLUSIVE", "code_finding": "CONFIRMED"})
        stored = self.store.read_json(directory, "assessment.json")
        self.assertEqual(stored["verdict"], "INCONCLUSIVE")
        self.assertEqual(stored["code_finding"], "CONFIRMED")
        self.assertEqual(self.store.pending(REPO)[0]["verdict"], "INCONCLUSIVE")
        self.assertEqual(self.store.similar(REPO, OTHER_GHSA, "path traversal", "upload")[0]["verdict"], "INCONCLUSIVE")

    def test_invalid_code_finding_statuses_are_rejected(self):
        for status in ("SUPPORTED", "confirmed", None, True, 1, [], {}):
            with self.subTest(status=status), self.assertRaisesRegex(ValueError, "code-finding status"):
                self.save({**assessment(), "code_finding": status})

    def test_conclusive_code_findings_require_pinned_evidence_even_when_security_is_inconclusive(self):
        for status in ("CONFIRMED", "UNCONFIRMED"):
            for missing in ({"ref_sha": None}, {"evidence": []}):
                with self.subTest(status=status, missing=missing), self.assertRaisesRegex(ValueError, "pinned source evidence"):
                    self.save({**assessment(), "verdict": "INCONCLUSIVE", "code_finding": status, **missing})

    def test_a_conclusive_finding_needs_a_citation_at_the_affected_revision(self):
        head = "b" * 40
        for finding in ({}, {"verdict": "INCONCLUSIVE", "code_finding": "UNCONFIRMED"}):
            for evidence in (
                ["TODO"], [SHA], ["src/upload.py:2"], [f"src/upload.py:2 at {SHA}"],
                # Another repository, one whose name only starts like the source's, no line, another revision.
                [f"other/widget@{SHA}:src/upload.py:2"], [f"{REPO}-fork@{SHA}:src/upload.py:2"],
                [f"{REPO}@{SHA}:src/upload.py"], [f"{REPO}@{head}:src/upload.py:2"],
                # No line 0, nothing running on from the line number, and only paths inside the repository.
                [f"{REPO}@{SHA}:src/upload.py:0"], [f"{REPO}@{SHA}:src/upload.py:12abc"],
                [f"https://github.com/{REPO}/blob/{SHA}/src/upload.py#L12unknown"],
                [f"{REPO}@{SHA}:/etc/passwd:12"], [f"{REPO}@{SHA}:src/../../etc/passwd:12"],
            ):
                with self.subTest(finding=finding, evidence=evidence), self.assertRaisesRegex(ValueError, "pinned source evidence"):
                    self.save({**assessment(), **finding, "head_sha": head, "evidence": evidence})
        # Notes can go with the citation, its SHA can be in either case, and a link to the line, or lines, works too.
        self.save({**assessment(), "evidence": ["The handler opens the path unchecked.", f"{REPO}@{SHA.upper()}:src/upload.py:2"]})
        for citation in (f"{REPO}@{SHA}:src/upload.py:2-9,", f"https://github.com/{REPO}/blob/{SHA}/src/upload.py#L2",
                         f"https://github.com/{REPO}/blob/{SHA}/src/upload.py#L2C5-L9C1"):
            with self.subTest(citation=citation):
                self.save({**assessment(), "evidence": [citation]})

    def test_a_definite_patch_status_needs_evidence_at_head(self):
        head = "b" * 40
        unverified = {**assessment(), "verdict": "INCONCLUSIVE", "ref_sha": None, "head_sha": head, "evidence": []}
        for status in ("patched", "still_vulnerable"):
            with self.subTest(status), self.assertRaisesRegex(ValueError, f"A {status} patch status requires evidence at HEAD"):
                self.save({**unverified, "patch_status": status})
        self.save({**unverified, "patch_status": "patched", "evidence": [f"{REPO}@{head}:src/upload.py:2"]})
        # Without that evidence, the assessment can still be saved with the patch status undetermined.
        self.save({**unverified, "patch_status": "could_not_determine"})

    def test_the_source_selection_must_be_settled_and_say_why(self):
        example = json.loads((Path(SKILL) / "assets" / "assessment.example.json").read_text(encoding="utf-8"))
        chosen = assessment()["source_selection"]
        for name, outcome in (
            ("none", {key: value for key, value in assessment().items() if key != "source_selection"}),
            ("the example's unresolved one", {**assessment(), "source_selection": example["source_selection"]}),
            ("an unknown method", {**assessment(), "source_selection": {**chosen, "method": "guessed"}}),
            ("the example's placeholder reason", {**assessment(), "source_selection": {**chosen, "reason": example["source_selection"]["reason"]}}),
            ("an empty evidence entry", {**assessment(), "source_selection": {**chosen, "evidence": [" "]}}),
            ("automatic without evidence", {**assessment(), "source_selection": {**chosen, "method": "automatic"}}),
        ):
            with self.subTest(name), self.assertRaisesRegex(ValueError, "source.selection"):
                self.save(outcome)

    def test_unverified_code_and_security_findings_can_remain_inconclusive(self):
        directory = self.save({
            **assessment(), "verdict": "INCONCLUSIVE", "code_finding": "INCONCLUSIVE",
            "ref_sha": None, "head_sha": None, "evidence": [], "patch_status": "could_not_determine",
        })
        stored = self.store.read_json(directory, "assessment.json")
        self.assertEqual(stored["verdict"], "INCONCLUSIVE")
        self.assertEqual(stored["code_finding"], "INCONCLUSIVE")

    def test_comments_posted_edited_or_deleted_after_an_assessment_make_it_out_of_date(self):
        reply = comment("2026-09-02T00:00:00Z")
        self.store.snapshot(REPO, advisory(), {"content": ""}, comments=saved_comments(reply))
        self.save()
        self.assertFalse(self.store.pending(REPO)[0]["stale"])
        for name, later in (("new comment", saved_comments(reply, comment("2026-09-03T00:00:00Z"))),
                            ("edited comment", saved_comments(comment("2026-09-02T00:00:00Z", "2026-09-03T00:00:00Z"))),
                            # Within the same second, so the timestamps alone don't show it.
                            ("edited comment, same timestamp", saved_comments({**reply, "body": "A new PoC."})),
                            ("deleted comment", saved_comments())):
            with self.subTest(name):
                # Comments don't change updated_at: the advisory itself is unchanged.
                self.store.snapshot(REPO, advisory(), {"content": ""}, comments=later)
                self.assertTrue(self.store.pending(REPO)[0]["stale"])
                with self.assertRaisesRegex(ValueError, "don't match the ones this assessment recorded"):
                    self.store.review(REPO, GHSA)
        self.store.snapshot(REPO, advisory(), {"content": ""}, comments=saved_comments(reply))
        self.store.review(REPO, GHSA)
        self.assertTrue(self.store.records(REPO)[0]["reviewed"])
        # Nor does a record of the comments that the snapshot doesn't bear out, such as a hand-edited one.
        directory = self.store.directory(REPO, GHSA)
        edited = self.store.read_json(directory, "assessment.json")
        self.store.write_json(directory, "assessment.json", {**edited, "source_comments": {
            **edited["source_comments"], "count": 99, "latest": "2099-01-01T00:00:00Z"}})
        self.assertTrue(self.store.pending(REPO)[0]["stale"])
        with self.assertRaisesRegex(ValueError, "don't match the ones this assessment recorded"):
            self.store.review(REPO, GHSA)
        # An assessment saved before comments were read was based on none.
        self.assertTrue(pvr.comments_changed(pvr.comment_state(saved_comments(reply)), None))
        self.assertFalse(pvr.comments_changed(pvr.comment_state(None), None))
        # One saved by an older helper, which didn't record how many were listed, stays current while nothing changes.
        self.assertFalse(pvr.comments_changed(pvr.comment_state(saved_comments(reply)), {"count": 1, "latest": reply["created_at"]}))

    def test_automatic_source_selection_evidence_is_saved_and_reviewed_with_bundle(self):
        self.store.snapshot(REPO, advisory(), {"content": ""}, source_repo=SOURCE_REPO)
        selection = {
            "method": "automatic",
            "reason": "Reporting policy identifies the upstream and the source path matches.",
            "evidence": [f"{REPO}/SECURITY.md links to {SOURCE_REPO}", f"{SOURCE_REPO}@{SHA}:src/upload.py:2"],
            "candidates": [{"repo": SOURCE_REPO, "result": "selected", "reason": "Identity and code match"}],
        }
        directory = self.save({**assessment(source_repo=SOURCE_REPO), "source_selection": selection})
        stored = self.store.read_json(directory, "assessment.json")
        self.assertEqual(stored["source_selection"], selection)
        self.assertEqual(stored["repo"], REPO)
        self.assertEqual(stored["source_repo"], SOURCE_REPO)
        self.store.review(REPO, GHSA)
        self.assertTrue(self.store.records(REPO)[0]["reviewed"])
        stored["source_selection"]["reason"] = "Revised source explanation"
        self.store.write_json(directory, "assessment.json", stored)
        self.assertFalse(self.store.records(REPO)[0]["reviewed"])

    def test_cross_repo_assessment_must_match_fetched_source(self):
        self.store.snapshot(REPO, advisory(), {"content": ""}, source_repo=SOURCE_REPO)
        for source_fields in [{}, {"source_repo": "different/widget"}, {"source_repo": None}]:
            with self.subTest(source_fields=source_fields), self.assertRaises(ValueError):
                self.save({**assessment(), **source_fields})
        directory = self.save(assessment(source_repo="Upstream/Widget"))
        outcome = json.loads((directory / "assessment.json").read_text(encoding="utf-8"))
        self.assertEqual(outcome["repo"], REPO)
        self.assertEqual(outcome["source_repo"], SOURCE_REPO)
        self.assertEqual(directory, self.store.root / "acme" / "widget" / GHSA)
        with self.assertRaises(ValueError):
            self.store.record(REPO, GHSA, outcome, "Report", "Reply", source_repo="different/widget")

    def test_source_change_invalidates_review_and_marks_pending_stale(self):
        self.save()
        self.store.review(REPO, GHSA)
        self.store.snapshot(REPO, advisory(), {"content": ""}, source_repo=SOURCE_REPO)
        self.assertFalse(self.store.records(REPO)[0]["reviewed"])
        self.assertTrue(self.store.pending(REPO)[0]["stale"])
        with self.assertRaises(ValueError):
            self.store.review(REPO, GHSA)
        self.save(assessment(source_repo=SOURCE_REPO))
        self.store.review(REPO, GHSA)
        self.assertTrue(self.store.records(REPO)[0]["reviewed"])
        self.assertEqual(self.store.pending(REPO)[0]["source_repo"], SOURCE_REPO)

    def test_legacy_reports_default_to_advisory_repository_without_rewriting(self):
        directory = self.save()
        (directory / "context.json").unlink(missing_ok=True)
        outcome_path = directory / "assessment.json"
        outcome = json.loads(outcome_path.read_text(encoding="utf-8"))
        outcome.pop("source_repo", None)
        outcome_path.write_text(json.dumps(outcome), encoding="utf-8")
        before = outcome_path.read_bytes()
        self.store.review(REPO, GHSA)
        record = self.store.records(REPO)[0]
        self.assertEqual(record["source_repo"], REPO)
        self.assertNotIn("code_finding", record)
        self.assertTrue(record["reviewed"])
        self.assertEqual(outcome_path.read_bytes(), before)
        self.assertFalse((directory / "context.json").exists())

    def test_similar_reports_do_not_cross_source_repositories(self):
        self.store.snapshot(REPO, advisory(), {"content": ""}, source_repo=SOURCE_REPO)
        self.save(assessment(source_repo=SOURCE_REPO))
        self.assertEqual(self.store.similar(REPO, OTHER_GHSA, "path traversal", "upload"), [])
        matches = self.store.similar(REPO, OTHER_GHSA, "path traversal", "upload", source_repo=SOURCE_REPO)
        self.assertEqual(matches[0]["ghsa_id"], GHSA)
        self.assertEqual(matches[0]["source_repo"], SOURCE_REPO)

    def test_private_reports_and_pending_items_are_repository_scoped(self):
        directory = self.save()
        self.assertEqual(directory, self.store.root / "acme" / "widget" / GHSA)
        self.assertEqual((directory / "triage.md").stat().st_mode & 0o777, 0o600)
        self.assertEqual(len(self.store.pending(REPO)), 1)
        self.assertEqual(self.store.pending("another/widget"), [])
        self.store.snapshot(REPO, {**advisory(), "state": "closed"}, {"content": ""})
        self.assertEqual(self.store.pending(REPO), [])

    def test_only_a_review_marks_a_bundle_reviewed_and_edits_invalidate_it(self):
        directory = self.save()
        self.assertFalse(self.store.records(REPO)[0]["reviewed"])
        self.store.review(REPO, GHSA)
        self.assertTrue(self.store.records(REPO)[0]["reviewed"])
        (directory / "response.md").write_text("Edited response", encoding="utf-8")
        self.assertFalse(self.store.records(REPO)[0]["reviewed"])

    def test_review_refuses_a_bundle_that_record_would_not_save(self):
        directory = self.save()
        saved = self.store.read_json(directory, "assessment.json")

        def edit(**changes):
            self.store.write_json(directory, "assessment.json", {**saved, **changes})

        for name, damage, message in (
            ("an unsupported verdict", lambda: edit(verdict="confirmed"), "supported verdict"),
            ("a conclusive verdict without a citation", lambda: edit(evidence=["TODO"]), "pinned source evidence"),
            ("an unsettled source", lambda: edit(source_selection={"method": "unresolved"}), "source_selection"),
            ("an empty reply", lambda: (directory / "response.md").write_text(" \n", encoding="utf-8"), "response draft"),
        ):
            with self.subTest(name):
                self.save(replace_edits=True)
                damage()
                with self.assertRaisesRegex(ValueError, message):
                    self.store.review(REPO, GHSA)
                self.assertFalse((directory / "review.json").exists())

    def test_a_saved_triage_that_cant_be_used_is_left_out_and_named(self):
        self.store.snapshot(REPO, advisory(OTHER_GHSA), {"content": ""})
        saved(self.store, OTHER_GHSA, response="Reply.")
        self.store.review(REPO, OTHER_GHSA)
        directory = self.store.directory(REPO, GHSA)
        damages = {
            # Never reviewed, so no review hash needs the reply.
            "response.md is missing": lambda: (directory / "response.md").unlink(),
            "assessment.json is not valid JSON": lambda: (directory / "assessment.json").write_text("{", encoding="utf-8"),
            "assessment.json has no quality": lambda: self.store.write_json(
                directory, "assessment.json", {key: value for key, value in assessment().items() if key != "quality"}),
            "context.json is not a JSON object": lambda: (directory / "context.json").write_text("[]", encoding="utf-8"),
            # A hand edit that `review` would now refuse, or one approved before it checked.
            "assessment.json's verdict is 'confirmed', not one of": lambda: self.store.write_json(
                directory, "assessment.json", {**assessment(), "verdict": "confirmed"}),
            # Every command reads it to tell whether the assessment is out of date.
            "'list' object has no attribute 'get'": lambda: self.store.write_json(
                directory, "assessment.json", {**assessment(), "source_comments": ["mangled"]}),
            # Last: a directory where a file belongs can't be saved over.
            "triage.md is missing or not a file": lambda: ((directory / "triage.md").unlink(), (directory / "triage.md").mkdir()),
        }
        for reason, damage in damages.items():
            with self.subTest(reason):
                self.store.snapshot(REPO, advisory(), {"content": ""})
                # Restoring the bundle replaces the previous case's hand edit.
                self.save(replace_edits=True)
                damage()
                warnings = []
                kept = self.store.records(REPO, warnings)
                self.assertEqual([(record["ghsa_id"], record["reviewed"]) for record in kept], [(OTHER_GHSA, True)])
                self.assertEqual(len(warnings), 1)
                self.assertIn(f"The saved triage of {GHSA} was left out because it can't be used: {reason}", warnings[0])

    def test_the_reporter_is_taken_from_the_advisory_whatever_the_assessment_says(self):
        def credit(login, kind="reporter"):
            return {"type": kind, "state": "accepted", "user": {"login": login}}

        for name, changes, expected in (
            # The reporter can edit the credits as a collaborator: this one credited bob instead of themselves.
            ("submitted report", {"author": {"login": "Alice"}, "credits_detailed": [credit("bob")]}, "alice"),
            ("created by a maintainer", {"submission": None, "author": {"login": "carol"},
                                         "credits_detailed": [credit("carol", "finder"), credit("bob")]}, "bob"),
            ("no reporter", {"submission": None, "author": {"login": "carol"}, "credits_detailed": []}, None),
            ("managed user", {"author": {"login": "mona_octocorp"}}, "mona_octocorp"),
            # The reporter can edit the credits, so they can't name a submitted report's missing author.
            ("submitted without an author", {"author": None, "credits_detailed": [credit("bob")]}, None),
        ):
            with self.subTest(name):
                self.store.snapshot(REPO, {**advisory(), **changes}, {"content": ""})
                message = f"reporter is {expected}" if expected else "names no reporter"
                for claimed in ("alice" if expected == "bob" else "bob", None if expected else "alice"):
                    with self.assertRaisesRegex(ValueError, message):
                        self.save({**assessment(), "reporter": claimed})
                directory = self.save({**assessment(), "reporter": expected.upper() if expected else None})
                self.assertEqual(self.store.read_json(directory, "assessment.json")["reporter"], expected)

    def test_invalid_or_stale_assessments_are_rejected(self):
        for changes in [
            {"repo": "another/widget"}, {"ghsa_id": OTHER_GHSA},
            {"source_updated_at": "2026-08-01T00:00:00Z"},
            {"ref_sha": None}, {"evidence": []}, {"verdict": "PROBABLY"},
        ]:
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.save({**assessment(), **changes})

    def test_similar_reports_exclude_self_and_other_repositories(self):
        self.save()
        self.assertEqual(self.store.similar(REPO, GHSA, "path traversal", "upload"), [])
        self.assertEqual(self.store.similar("another/widget", OTHER_GHSA, "path traversal", "upload"), [])
        self.assertEqual(self.store.similar(REPO, OTHER_GHSA, "path traversal", "upload")[0]["ghsa_id"], GHSA)

    @unittest.skipUnless(hasattr(os, "geteuid") and os.geteuid() != 0, "needs a user that file permissions apply to")
    def test_similar_names_a_report_it_cant_read_and_still_searches_the_others(self):
        for ghsa in (GHSA, OTHER_GHSA):
            self.store.snapshot(REPO, advisory(ghsa), {"content": ""})
            # Nothing identified was saved, so `similar` searches the report's text.
            saved(self.store, ghsa, outcome={**assessment(ghsa=ghsa), "vuln_type": None, "affected_component": None},
                  report="# Triage\nUpload path traversal.")
        (self.store.directory(REPO, GHSA) / "triage.md").chmod(0)
        warnings = []
        matches = self.store.similar(REPO, "GHSA-2345-6789-mpqr", "path traversal", "upload", warnings=warnings)
        self.assertEqual([match["ghsa_id"] for match in matches], [OTHER_GHSA])
        self.assertEqual(len(warnings), 1)
        self.assertIn(f"The saved triage of {GHSA} was left out because it can't be used", warnings[0])

    def test_similar_names_a_report_swapped_for_a_symlink_after_it_was_listed(self):
        for ghsa in (GHSA, OTHER_GHSA):
            self.store.snapshot(REPO, advisory(ghsa), {"content": ""})
            saved(self.store, ghsa, outcome={**assessment(ghsa=ghsa), "vuln_type": None, "affected_component": None},
                  report="# Triage\nUpload path traversal.")
        listed = self.store.records(REPO)
        swapped = self.store.directory(REPO, GHSA) / "triage.md"
        swapped.unlink()
        swapped.symlink_to(self.store.directory(REPO, OTHER_GHSA) / "triage.md")
        warnings = []
        with patch.object(self.store, "records", return_value=listed):
            matches = self.store.similar(REPO, "GHSA-2345-6789-mpqr", "path traversal", "upload", warnings=warnings)
        self.assertEqual([match["ghsa_id"] for match in matches], [OTHER_GHSA])
        self.assertEqual(len(warnings), 1)
        self.assertIn(f"The saved triage of {GHSA} was left out because it can't be used: Refusing a symlink", warnings[0])

    def test_similar_keeps_a_matchs_review_but_marks_it_stale_once_its_report_changed(self):
        self.save()
        self.store.review(REPO, GHSA)

        def flags():
            return [(match["reviewed"], match["stale"]) for match in self.store.similar(REPO, OTHER_GHSA, "path traversal", "upload")]

        self.assertEqual(flags(), [(True, False)])
        # A later fetch finds the report edited since its assessment.
        self.store.snapshot(REPO, {**advisory(), "updated_at": "2026-10-01T00:00:00Z"}, {"content": ""})
        self.assertEqual(flags(), [(True, True)])
        self.assertEqual([(entry["reviewed"], entry["stale"]) for entry in self.store.pending(REPO)], [(True, True)])

    def test_symlinked_repository_directory_is_rejected(self):
        outside = Path(self.temporary.name) / "outside"
        outside.mkdir()
        (self.store.root / "different").symlink_to(outside, target_is_directory=True)
        with self.assertRaises(ValueError):
            self.store.snapshot("different/widget", advisory(), {"content": ""})
        self.assertEqual(list(outside.iterdir()), [])


class RankingTests(unittest.TestCase):
    def test_rank_retains_complete_clusters_and_reports_omitted_pair_evidence(self):
        third = "GHSA-2345-6789-jmpq"
        identifiers = (GHSA, OTHER_GHSA, third)
        signals = {identifier: dict.fromkeys(pvr.SIGNALS, True) for identifier in identifiers}
        with patch.object(pvr, "MAX_RETAINED_MATCHES", 1):
            result = pvr.rank_inbox([advisory(identifier) for identifier in identifiers], signals, [])
        self.assertEqual(len(result["queue"]), 3)
        self.assertEqual(result["duplicates"]["clusters"], [sorted(identifiers)])
        self.assertEqual(result["duplicates"]["total_matches"], 3)
        self.assertEqual(result["duplicates"]["omitted_matches"], 2)

    def test_priority_age_and_staleness(self):
        first = advisory()
        second = {**advisory(OTHER_GHSA), "created_at": "2026-08-01T00:00:00Z"}
        signals = {identifier: dict.fromkeys(pvr.SIGNALS, False) for identifier in (GHSA, OTHER_GHSA)}
        now = datetime(2026, 9, 9, tzinfo=timezone.utc)
        result = pvr.rank_inbox([first, second], signals, [], now)
        self.assertEqual([entry["ghsa_id"] for entry in result["queue"]], [OTHER_GHSA, GHSA])
        self.assertEqual(result["queue"][0]["age_days"], 39)
        self.assertEqual(pvr.rank_inbox([first, second], signals, [{**assessment(), "comments_complete": True}], now)["skipped"], 1)
        stale = {**assessment(), "source_updated_at": "2026-08-01T00:00:00Z"}
        self.assertEqual(pvr.rank_inbox([first, second], signals, [stale], now)["skipped"], 0)

    def test_a_low_quality_report_with_a_discussion_is_read_before_asking_for_details(self):
        signals = {GHSA: dict.fromkeys(pvr.SIGNALS, False)}
        # Its signals come from the description alone; the reporter may have sent details in a comment.
        for comments, action in ((0, "Likely Low Quality -- Request Details"), (1, "Likely Low Quality -- Read Discussion First"),
                                 (None, "Likely Low Quality -- Read Discussion First")):
            with self.subTest(comments=comments):
                listed = {**advisory(), "severity": "low", "comments": comments}
                self.assertEqual(pvr.rank_inbox([listed], signals, [])["queue"][0]["suggested_action"], action)


class RecordCommandTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.store = pvr.ReportStore(Path(self.temporary.name) / "reports")
        self.directory = self.store.snapshot(REPO, advisory(), {"content": ""})
        outcome = self.store.write_json(self.directory, "draft-assessment.json", self.draft())
        report = self.store.write(self.directory, "draft-triage.md", "# Triage\nCode evidence.")
        response = self.store.write(self.directory, "draft-response.md", "Thank you for the report.")
        self.drafts = (outcome, report, response)
        self.options = ["--repo", REPO, "--data-dir", str(self.store.root),
                        "record", GHSA, "--assessment", str(outcome),
                        "--report", str(report), "--response", str(response)]
        self.args = pvr.command_parser().parse_args(self.options)

    def draft(self, **changes):
        """A draft assessment written from the advisory's latest fetch."""
        return {**assessment(), "snapshot_id": self.store.snapshot_id(REPO, GHSA), **changes}

    def test_record_removes_drafts_after_saving_all_outputs(self):
        result = pvr.run_command(self.args)
        self.assertEqual(result, {"directory": str(self.directory), "reviewed": False})
        for draft in self.drafts:
            self.assertFalse(draft.exists())
        saved = self.store.read_json(self.directory, "assessment.json")
        self.assertEqual(saved, {
            **self.draft(), "source_repo": REPO, "generated_at": saved["generated_at"],
            # No comments were saved for this advisory, so the assessment was based on none.
            "source_comments": pvr.comment_state(None),
        })
        self.assertIsInstance(saved["generated_at"], str)
        self.assertEqual((self.directory / "triage.md").read_text(encoding="utf-8"), "# Triage\nCode evidence.")
        self.assertEqual((self.directory / "response.md").read_text(encoding="utf-8"), "Thank you for the report.")
        self.assertFalse(self.store.records(REPO)[0]["reviewed"])
        self.assertEqual(len(self.store.pending(REPO)), 1)

    def test_record_retains_drafts_and_existing_bundle_on_validation_failure(self):
        saved(self.store, report="Existing triage.", response="Existing reply.")
        previous_hash = self.store.bundle_hash(self.directory)
        self.store.write_json(self.directory, "draft-assessment.json", self.draft(source_updated_at="2026-08-01T00:00:00Z"))
        with self.assertRaisesRegex(ValueError, "stale"):
            pvr.run_command(self.args)
        self.assertTrue(all(draft.exists() for draft in self.drafts))
        self.assertEqual(self.store.bundle_hash(self.directory), previous_hash)

    def test_record_keeps_the_maintainers_edits_unless_told_to_replace_them(self):
        saved(self.store, report="Existing triage.", response="Existing reply.")
        (self.directory / "triage.md").write_text("The maintainer's triage.", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "--replace-edits"):
            pvr.run_command(self.args)
        self.assertTrue(all(draft.exists() for draft in self.drafts))
        pvr.run_command(pvr.command_parser().parse_args([*self.options, "--replace-edits"]))
        self.assertEqual((self.directory / "triage.md").read_text(encoding="utf-8"), "# Triage\nCode evidence.")

    def test_record_retains_drafts_on_invalid_json(self):
        self.args.assessment.write_text("{", encoding="utf-8")
        with self.assertRaises(json.JSONDecodeError):
            pvr.run_command(self.args)
        self.assertTrue(all(draft.exists() for draft in self.drafts))
        self.assertFalse((self.directory / "assessment.json").exists())

    def test_record_retains_all_drafts_if_saving_the_assessment_fails(self):
        replace = pvr.os.replace

        def fail_assessment_publication(source, destination):
            if Path(destination) == self.directory / "assessment.json":
                raise OSError("Disk full")
            return replace(source, destination)

        with patch.object(pvr.os, "replace", side_effect=fail_assessment_publication):
            with self.assertRaisesRegex(OSError, "Disk full"):
                pvr.run_command(self.args)
        self.assertTrue(all(draft.exists() for draft in self.drafts))
        self.assertFalse((self.directory / "triage.md").exists())
        self.assertFalse((self.directory / "response.md").exists())
        self.assertFalse((self.directory / "assessment.json").exists())

    def test_record_retains_drafts_and_prior_bundle_if_replacement_fails(self):
        saved(self.store, report="Original triage.", response="Original reply.")
        previous_hash = self.store.bundle_hash(self.directory)
        replace = pvr.os.replace

        def fail_assessment_publication(source, destination):
            if Path(source).name == "assessment.json" and Path(destination) == self.directory / "assessment.json":
                raise OSError("Replacement failed")
            return replace(source, destination)

        with patch.object(pvr.os, "replace", side_effect=fail_assessment_publication):
            with self.assertRaisesRegex(OSError, "Replacement failed"):
                pvr.run_command(self.args)
        self.assertTrue(all(draft.exists() for draft in self.drafts))
        self.assertEqual(self.store.bundle_hash(self.directory), previous_hash)

    def test_record_preserves_external_inputs_and_unused_bundle_drafts(self):
        external = Path(self.temporary.name) / "inputs"
        external.mkdir()
        for field in ("assessment", "report", "response"):
            source = getattr(self.args, field)
            target = external / source.name
            target.write_bytes(source.read_bytes())
            setattr(self.args, field, target)
        pvr.run_command(self.args)
        for field in ("assessment", "report", "response"):
            self.assertTrue(getattr(self.args, field).exists())
        self.assertTrue(all(draft.exists() for draft in self.drafts))

    def test_record_preserves_canonical_inputs(self):
        pvr.run_command(self.args)
        self.args.assessment = self.directory / "assessment.json"
        self.args.report = self.directory / "triage.md"
        self.args.response = self.directory / "response.md"
        pvr.run_command(self.args)
        self.assertTrue(self.args.assessment.exists())
        self.assertTrue(self.args.report.exists())
        self.assertTrue(self.args.response.exists())

    def test_record_rejects_symlinked_drafts_before_saving(self):
        external = Path(self.temporary.name) / "external-response.md"
        external.write_text("External reply.", encoding="utf-8")
        self.args.response.unlink()
        self.args.response.symlink_to(external)
        with self.assertRaisesRegex(ValueError, "symlinked report file"):
            pvr.run_command(self.args)
        self.assertTrue(self.args.response.is_symlink())
        self.assertEqual(external.read_text(encoding="utf-8"), "External reply.")
        self.assertFalse((self.directory / "assessment.json").exists())

    def test_record_reports_cleanup_errors_instead_of_returning_success(self):
        unlink = Path.unlink

        def deny_draft_cleanup(path, *args, **kwargs):
            if path == self.args.assessment:
                raise PermissionError("Draft cleanup denied.")
            return unlink(path, *args, **kwargs)

        errors = io.StringIO()
        with patch.object(Path, "unlink", autospec=True, side_effect=deny_draft_cleanup):
            with contextlib.redirect_stderr(errors):
                self.assertEqual(pvr.main(self.options), 1)
        self.assertIn("PVR error:", errors.getvalue())
        self.assertIn("Draft cleanup denied.", errors.getvalue())
        self.assertTrue(all(draft.exists() for draft in self.drafts))
        self.assertTrue((self.directory / "assessment.json").exists())


class CommandLineTests(unittest.TestCase):
    def test_output_root_precedence_is_explicit_option_then_environment_then_default(self):
        with patch.dict(pvr.os.environ, {"PVR_REPORT_DIR": "/tmp/pvr-env", "XDG_STATE_HOME": "/tmp/pvr-state"}):
            command = ["--repo", REPO, "pending"]
            self.assertEqual(pvr.command_parser().parse_args(command).data_dir, Path("/tmp/pvr-env"))
            explicit = ["--repo", REPO, "--data-dir", "./examples/pvr-triage", "pending"]
            self.assertEqual(pvr.command_parser().parse_args(explicit).data_dir, Path("./examples/pvr-triage"))
            with patch.dict(pvr.os.environ, {"PVR_REPORT_DIR": ""}):
                self.assertEqual(pvr.command_parser().parse_args(command).data_dir, Path("/tmp/pvr-state/pvr-triage"))

    def test_fetch_keeps_advisory_identity_and_both_policies(self):
        for source_options, source_repo in [([], REPO), (["--source-repo", SOURCE_REPO], SOURCE_REPO)]:
            payloads = {
                f"/repos/{REPO}/security-advisories/{GHSA}": advisory(),
                f"/repos/{REPO}/contents/.github/SECURITY.md": {"encoding": "base64", "content": base64.b64encode(b"Reporting policy").decode()},
                f"/repos/{SOURCE_REPO}/contents/.github/SECURITY.md": {"encoding": "base64", "content": base64.b64encode(b"Product policy").decode()},
            }
            with self.subTest(source_repo=source_repo), tempfile.TemporaryDirectory() as temporary:
                args = pvr.command_parser().parse_args(["--repo", REPO, *source_options, "--data-dir", temporary, "fetch", GHSA])
                reply = comment("2026-09-02T00:00:00Z")
                with patch.object(pvr, "github_get", side_effect=lambda path: payloads[path]), \
                        patch.object(pvr, "gh_api", return_value=json.dumps([reply])) as comments_api:
                    result = pvr.run_command(args)
                # Comments are read from the advisory repository, like the advisory.
                self.assertEqual(comments_api.call_args.args[0], f"/repos/{REPO}/security-advisories/{GHSA}/comments?per_page=100")
                directory = Path(result["directory"])
                self.assertEqual(json.loads(Path(result["comments"]).read_text(encoding="utf-8")),
                                 {"comments": [reply], "count": 0, "complete": True, "warning": None})
                self.assertEqual((result["comments_read"], result["warnings"]), (1, []))
                self.assertEqual(result["reporter"], "alice")
                context = json.loads((directory / "context.json").read_text(encoding="utf-8"))
                self.assertEqual(context, {"repo": REPO, "source_repo": source_repo})
                self.assertEqual(result["source_repo"], source_repo)
                self.assertNotIn("note", result)
                self.assertEqual(json.loads((directory / "advisory.json").read_text(encoding="utf-8")), advisory())
                policy = json.loads((directory / "policy.json").read_text(encoding="utf-8"))
                self.assertEqual(policy["content"], "Reporting policy")
                if source_repo != REPO:
                    self.assertEqual(policy["source_policy"]["repo"], SOURCE_REPO)
                    self.assertEqual(policy["source_policy"]["content"], "Product policy")
                else:
                    self.assertNotIn("source_policy", policy)

    def test_fetch_without_source_repo_keeps_the_saved_selection_and_its_review(self):
        payloads = {
            f"/repos/{REPO}/security-advisories/{GHSA}": advisory(),
            f"/repos/{REPO}/contents/.github/SECURITY.md": {"encoding": "base64", "content": base64.b64encode(b"Reporting policy").decode()},
            f"/repos/{SOURCE_REPO}/contents/.github/SECURITY.md": {"encoding": "base64", "content": base64.b64encode(b"Product policy").decode()},
        }
        with tempfile.TemporaryDirectory() as temporary:
            store = pvr.ReportStore(Path(temporary))
            store.snapshot(REPO, advisory(), {"content": ""}, source_repo=SOURCE_REPO)
            saved(store, outcome=assessment(source_repo=SOURCE_REPO), response="Reply.")
            store.review(REPO, GHSA)
            options = ["--repo", REPO, "--data-dir", temporary]
            with patch.object(pvr, "github_get", side_effect=lambda path: payloads[path]), patch.object(pvr, "gh_api", return_value="[]"):
                kept = pvr.run_command(pvr.command_parser().parse_args([*options, "fetch", GHSA]))
                self.assertEqual(kept["source_repo"], SOURCE_REPO)
                self.assertIn(f"Kept {SOURCE_REPO}", kept["note"])
                self.assertEqual(json.loads(Path(kept["policy"]).read_text(encoding="utf-8"))["source_policy"]["repo"], SOURCE_REPO)
                self.assertTrue(store.records(REPO)[0]["reviewed"])
                self.assertFalse(store.pending(REPO)[0]["stale"])
                # Switching, even back to the reporting repository, takes an explicit --source-repo.
                switched = pvr.run_command(pvr.command_parser().parse_args([*options, "--source-repo", REPO, "fetch", GHSA]))
            self.assertEqual(switched["source_repo"], REPO)
            self.assertNotIn("note", switched)
            self.assertFalse(store.records(REPO)[0]["reviewed"])

    def test_status_and_rank_find_a_reply_posted_after_the_assessment(self):
        request, reply = comment("2026-09-02T00:00:00Z", login="maintainer"), comment("2026-09-03T00:00:00Z")
        with tempfile.TemporaryDirectory() as temporary:
            store = pvr.ReportStore(Path(temporary))
            store.snapshot(REPO, {**advisory(), "comments": 1}, {"content": ""}, comments=saved_comments(request))
            saved(store, response="Reply.")
            options = ["--repo", REPO, "--data-dir", temporary]
            # A reply doesn't change the advisory's updated_at: only its comments show it.
            for listed, expected in (([request], False), ([request, reply], True)):
                with self.subTest(status_comments=len(listed)):
                    with patch.object(pvr, "github_get", return_value={**advisory(), "comments": len(listed)}), \
                            patch.object(pvr, "gh_api", return_value=json.dumps(listed)):
                        status = pvr.run_command(pvr.command_parser().parse_args([*options, "status", GHSA]))
                    self.assertEqual(status["comments_changed_since_assessment"], expected)
                    self.assertEqual({key: status["comments"][key] for key in ("count", "visible", "complete", "latest")},
                                     {"count": len(listed), "visible": len(listed), "complete": True,
                                      "latest": listed[-1]["created_at"]})
                    self.assertEqual(status["warnings"], [])
            signals = store.write_json(store.directory(REPO), "signals.json", {GHSA: dict.fromkeys(pvr.SIGNALS, True)})
            rank = pvr.command_parser().parse_args([*options, "rank", "--signals", str(signals)])
            uncounted = {key: value for key, value in advisory().items() if key != "comments"}
            for listed, skipped, unconfirmed, queued in (({**advisory(), "comments": 1}, 1, [], []),
                                                         ({**advisory(), "comments": 2}, 0, [], [2]),
                                                         # Without a count, a reply can't be ruled out.
                                                         (uncounted, 0, [{"ghsa_id": GHSA, "reason": pvr.UNCOUNTED}], [])):
                with self.subTest(rank_comments=listed.get("comments")):
                    store.write_json(store.directory(REPO), "inbox.json", {"repo": REPO, "state": "triage", "advisories": [listed], "warnings": []})
                    result = pvr.run_command(rank)
                    self.assertEqual((result["skipped"], result["unconfirmed"], bool(result["warnings"])),
                                     (skipped, unconfirmed, bool(unconfirmed)))
                    queue = json.loads(Path(result["path"]).read_text(encoding="utf-8"))["queue"]
                    self.assertEqual([entry["comments"] for entry in queue], queued)

    def test_status_doesnt_claim_to_know_whether_comments_it_couldnt_read_changed(self):
        def timed_out(*arguments, **options):
            raise subprocess.TimeoutExpired(["gh"], 60)

        def none_listed(*arguments, **options):
            return []

        cases = (
            # Listing the one comment the assessment read timed out: it may or may not have changed.
            ("timed out", saved_comments(comment("2026-09-02T00:00:00Z")), 1, timed_out, None),
            # Read access lists none of three comments, when assessed and now.
            ("none of three", saved_comments(count=3, complete=False), 3, none_listed, None),
            # GitHub's count shows a fourth, whatever could be read.
            ("count changed", saved_comments(count=3, complete=False), 4, none_listed, True),
        )
        for label, assessed, count, listing, expected in cases:
            with self.subTest(label), tempfile.TemporaryDirectory() as temporary:
                store = pvr.ReportStore(Path(temporary))
                store.snapshot(REPO, {**advisory(), "comments": assessed["count"]}, {"content": ""}, comments=assessed)
                saved(store)
                with patch.object(pvr, "github_get", return_value={**advisory(), "comments": count}), \
                        patch.object(pvr, "github_list", side_effect=listing):
                    status = pvr.run_command(pvr.command_parser().parse_args(["--repo", REPO, "--data-dir", temporary, "status", GHSA]))
                self.assertIs(status["comments_changed_since_assessment"], expected)
                self.assertEqual(len(status["warnings"]), 1)

    def test_rank_queues_reports_a_later_fetch_found_changed_or_whose_assessment_skipped_the_code_check(self):
        listed = {**advisory(), "comments": 1}
        request = comment("2026-09-02T00:00:00Z", login="maintainer")
        with tempfile.TemporaryDirectory() as temporary:
            store = pvr.ReportStore(Path(temporary))
            store.snapshot(REPO, listed, {"content": ""}, comments=saved_comments(request))
            directory = saved(store)
            store.write_json(store.directory(REPO), "inbox.json", {"repo": REPO, "state": "triage", "advisories": [listed], "warnings": []})
            signals = store.write_json(store.directory(REPO), "signals.json", {GHSA: dict.fromkeys(pvr.SIGNALS, True)})
            rank = pvr.command_parser().parse_args(["--repo", REPO, "--data-dir", temporary, "rank", "--signals", str(signals)])
            self.assertEqual(pvr.run_command(rank)["skipped"], 1)
            # A later fetch sees the comment edited, which leaves GitHub's count alone.
            edited = comment("2026-09-02T00:00:00Z", "2026-09-03T00:00:00Z", login="maintainer")
            store.snapshot(REPO, listed, {"content": ""}, comments=saved_comments(edited))
            self.assertTrue(store.pending(REPO)[0]["stale"])
            result = pvr.run_command(rank)
            self.assertEqual((result["count"], result["skipped"]), (1, 0))
            # An earlier version's fast-close shortcut saved assessments without checking the code.
            store.snapshot(REPO, listed, {"content": ""}, comments=saved_comments(request))
            store.write_json(directory, "assessment.json", {**store.read_json(directory, "assessment.json"), "fast_close": True})
            self.assertFalse(store.pending(REPO)[0]["stale"])
            result = pvr.run_command(rank)
            self.assertEqual((result["count"], result["skipped"]), (1, 0))
            # A full triage copied from that assessment doesn't keep the retired flag, so the report is done again.
            legacy = store.read_json(directory, "assessment.json")
            saved(store, outcome={**legacy, "snapshot_id": store.snapshot_id(REPO, GHSA)}, replace_edits=True)
            self.assertNotIn("fast_close", store.read_json(directory, "assessment.json"))
            self.assertEqual(pvr.run_command(rank)["skipped"], 1)

    def test_rank_doesnt_count_an_assessment_done_until_every_comment_was_read(self):
        listed = {**advisory(), "comments": 3}
        with tempfile.TemporaryDirectory() as temporary:
            store = pvr.ReportStore(Path(temporary))
            # GitHub listed none of the three: read access shows none of an unpublished advisory's comments.
            store.snapshot(REPO, listed, {"content": ""}, comments={"comments": [], "count": 3, "complete": False, "warning": "0 of 3."})
            saved(store)
            store.write_json(store.directory(REPO), "inbox.json", {"repo": REPO, "state": "triage", "advisories": [listed], "warnings": []})
            signals = store.write_json(store.directory(REPO), "signals.json", {GHSA: dict.fromkeys(pvr.SIGNALS, True)})
            rank = pvr.command_parser().parse_args(["--repo", REPO, "--data-dir", temporary, "rank", "--signals", str(signals)])
            result = pvr.run_command(rank)
            self.assertEqual((result["count"], result["skipped"], result["unconfirmed"]),
                             (0, 0, [{"ghsa_id": GHSA, "reason": pvr.UNREAD}]))
            self.assertIn("didn't confirm that every comment was read", result["warnings"][0])
            # A fetch that can read all three finds the assessment out of date.
            store.snapshot(REPO, listed, {"content": ""},
                           comments=saved_comments(*(comment(f"2026-09-0{day}T00:00:00Z") for day in (2, 3, 4))))
            self.assertEqual(pvr.run_command(rank)["count"], 1)

    def test_record_command_checks_source_override_against_snapshot(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = pvr.ReportStore(Path(temporary))
            directory = store.snapshot(REPO, advisory(), {"content": ""}, source_repo=SOURCE_REPO)
            outcome = store.write_json(directory, "draft.json", {
                **assessment(source_repo=SOURCE_REPO), "snapshot_id": store.snapshot_id(REPO, GHSA)})
            report = store.write(directory, "draft.md", "Code evidence")
            response = store.write(directory, "reply.md", "Reply")
            options = ["--repo", REPO, "--source-repo", REPO, "--data-dir", temporary,
                       "record", GHSA, "--assessment", str(outcome), "--report", str(report), "--response", str(response)]
            with self.assertRaises(ValueError):
                pvr.run_command(pvr.command_parser().parse_args(options))
            self.assertFalse((directory / "assessment.json").exists())
            options[options.index("--source-repo") + 1] = SOURCE_REPO
            pvr.run_command(pvr.command_parser().parse_args(options))
            saved = store.read_json(directory, "assessment.json")
            self.assertEqual(saved["repo"], REPO)
            self.assertEqual(saved["source_repo"], SOURCE_REPO)
            self.assertTrue(all(path.exists() for path in (outcome, report, response)))

    def test_source_permission_error_does_not_fall_back_to_advisory_repo(self):
        args = pvr.command_parser().parse_args(["--repo", REPO, "--source-repo", SOURCE_REPO, "resolve", "--ref", "HEAD"])
        with patch.object(pvr, "github_get", side_effect=pvr.GitHubError(403)) as api:
            with self.assertRaises(pvr.GitHubError):
                pvr.run_command(args)
        api.assert_called_once_with(f"/repos/{SOURCE_REPO}/commits/HEAD")

    def test_rank_skips_reports_assessed_against_their_selected_source_repo(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = pvr.ReportStore(Path(temporary))
            store.snapshot(REPO, advisory(), {"content": ""}, source_repo=SOURCE_REPO, comments=saved_comments())
            saved(store, outcome=assessment(source_repo=SOURCE_REPO), report="Report", response="Reply")
            signals = store.write_json(store.directory(REPO), "signals.json", {GHSA: dict.fromkeys(pvr.SIGNALS, False)})
            options = ["--repo", REPO, "--data-dir", temporary]
            with patch.object(pvr, "gh_api", side_effect=inbox_reads([advisory()])):
                pvr.run_command(pvr.command_parser().parse_args([*options, "inbox"]))
            rank = [*options, "rank", "--signals", str(signals)]
            result = pvr.run_command(pvr.command_parser().parse_args(rank))
            self.assertEqual(result["skipped"], 1)
            self.assertEqual(json.loads(Path(result["path"]).read_text(encoding="utf-8"))["queue"], [])
            store.snapshot(REPO, advisory(), {"content": ""}, source_repo="different/widget")
            result = pvr.run_command(pvr.command_parser().parse_args(rank))
            self.assertEqual(result["skipped"], 0)
            queue = json.loads(Path(result["path"]).read_text(encoding="utf-8"))["queue"]
            self.assertEqual([entry["ghsa_id"] for entry in queue], [GHSA])

    def test_rank_pending_and_similar_name_a_saved_triage_they_cant_use(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = pvr.ReportStore(Path(temporary))
            for ghsa in (GHSA, OTHER_GHSA):
                store.snapshot(REPO, advisory(ghsa), {"content": ""}, comments=saved_comments())
                saved(store, ghsa, response="Reply.")
            (store.directory(REPO, GHSA) / "response.md").unlink()
            signals = store.write_json(store.directory(REPO), "signals.json", {GHSA: dict.fromkeys(pvr.SIGNALS, True)})

            def run(*command):
                return pvr.run_command(pvr.command_parser().parse_args(["--repo", REPO, "--data-dir", temporary, *command]))

            with patch.object(pvr, "gh_api", side_effect=inbox_reads([advisory(), advisory(OTHER_GHSA)])):
                run("inbox")
            ranked = run("rank", "--signals", str(signals))
            pending = run("pending")
            similar = run("similar", "GHSA-2345-6789-mpqr", "--vuln-type", "path traversal")
            # Its saved triage can't be used, so the report is queued again.
            queue = json.loads(Path(ranked["path"]).read_text(encoding="utf-8"))["queue"]
            self.assertEqual(([entry["ghsa_id"] for entry in queue], ranked["skipped"]), ([GHSA], 1))
            self.assertEqual([entry["ghsa_id"] for entry in pending["pending"]], [OTHER_GHSA])
            self.assertEqual([match["ghsa_id"] for match in similar["matches"]], [OTHER_GHSA])
            for result in (ranked, pending, similar):
                self.assertEqual(len(result["warnings"]), 1)
                self.assertIn(f"{GHSA} was left out because it can't be used: response.md is missing", result["warnings"][0])

    def test_source_commands_require_an_explicit_source_repo(self):
        content = base64.b64encode(b"source evidence\n").decode()
        cases = [
            (["resolve", "--ref", "HEAD"], {"sha": SHA}, "/commits/HEAD"),
            (["resolve", "--version", "1.2.3"], {"object": {"type": "commit", "sha": SHA}}, "/git/ref/tags/1.2.3"),
            (["source", "--ref", SHA, "--path", "src/widget.py"], {"encoding": "base64", "content": content}, f"/contents/src/widget.py?ref={SHA}"),
            (["tree", "--ref", SHA], {"tree": [{"type": "blob", "path": "src/widget.py"}]}, f"/git/trees/{SHA}?recursive=1"),
        ]
        for command, payload, endpoint in cases:
            with self.subTest(command=command):
                with patch.object(pvr, "github_get") as api, self.assertRaisesRegex(ValueError, f"{command[0]} reads code, so it needs --source-repo"):
                    pvr.run_command(pvr.command_parser().parse_args(["--repo", REPO, *command]))
                api.assert_not_called()
                for source_repo, expected_repo in [(REPO, REPO), ("Upstream/Widget", SOURCE_REPO)]:
                    args = pvr.command_parser().parse_args(["--repo", REPO, "--source-repo", source_repo, *command])
                    with patch.object(pvr, "github_get", return_value=payload) as api:
                        result = pvr.run_command(args)
                    api.assert_called_once_with(f"/repos/{expected_repo}{endpoint}")
                    self.assertEqual(result["repo"], expected_repo)
                    if command[0] == "source":
                        self.assertEqual(result["content"], "1: source evidence")

    def test_source_override_does_not_redirect_advisory_status_or_inbox(self):
        with tempfile.TemporaryDirectory() as temporary:
            options = ["--repo", REPO, "--source-repo", SOURCE_REPO, "--data-dir", temporary]
            with patch.object(pvr, "github_get", return_value=advisory()) as api, \
                    patch.object(pvr, "gh_api", return_value="[]") as comments_api:
                result = pvr.run_command(pvr.command_parser().parse_args([*options, "status", GHSA]))
            api.assert_called_once_with(f"/repos/{REPO}/security-advisories/{GHSA}")
            self.assertEqual(comments_api.call_args.args[0], f"/repos/{REPO}/security-advisories/{GHSA}/comments?per_page=100")
            self.assertEqual(result["ghsa_id"], GHSA)
            with patch.object(pvr, "gh_api", side_effect=inbox_reads([advisory()])) as api:
                result = pvr.run_command(pvr.command_parser().parse_args([*options, "inbox"]))
            self.assertEqual([entry.args[0] for entry in api.call_args_list], [
                f"/repos/{REPO}/security-advisories?state=triage&per_page=100", f"/repos/{REPO}",
            ])
            inbox = json.loads(Path(result["path"]).read_text(encoding="utf-8"))
            self.assertEqual(inbox["repo"], REPO)
            self.assertEqual(inbox["advisories"][0]["ghsa_id"], GHSA)

    def test_a_timed_out_optional_read_keeps_what_was_read(self):
        def timed_out(*arguments, **options):
            raise subprocess.TimeoutExpired(["gh"], 60)

        def listing_only(path, *options, timeout=60):
            if path == f"/repos/{REPO}":
                timed_out()
            return json.dumps([advisory()])

        with tempfile.TemporaryDirectory() as temporary:
            options = ["--repo", REPO, "--data-dir", temporary]
            # The listing succeeded; only the check of who can see what timed out.
            with patch.object(pvr, "gh_api", side_effect=listing_only):
                inbox = pvr.run_command(pvr.command_parser().parse_args([*options, "inbox"]))
            self.assertEqual(inbox["count"], 1)
            self.assertIn(f"Reading {REPO} failed (it timed out)", inbox["warnings"][0])
            # The advisory was read; only its comments timed out.
            with patch.object(pvr, "github_get", return_value=advisory()), patch.object(pvr, "github_list", side_effect=timed_out):
                status = pvr.run_command(pvr.command_parser().parse_args([*options, "status", GHSA]))
            self.assertEqual((status["state"], status["comments"]["complete"]), ("triage", False))
            self.assertIn("timed out", status["warnings"][0])
            # A listing that itself times out still fails.
            with patch.object(pvr, "gh_api", side_effect=timed_out), self.assertRaises(subprocess.TimeoutExpired):
                pvr.run_command(pvr.command_parser().parse_args([*options, "inbox"]))

    def test_inbox_warns_when_github_may_have_left_out_reports_the_user_or_token_cant_see(self):
        classic = {"x-oauth-scopes": "gist, read:org, repo"}
        app = {"x-oauth-scopes": "", "x-accepted-github-permissions": "metadata=read"}
        cases = [
            # Listed advisories, admin, response headers, token variables, and a phrase from each warning.
            ([], True, classic, {}, []),
            ([], True, {"x-oauth-scopes": "repository_advisories:read"}, {}, []),
            ([advisory()], True, app, {"GITHUB_TOKEN": "token"}, []),
            ([advisory()], False, classic, {}, ["You aren't an admin of acme/widget."]),
            ([], True, {"x-oauth-scopes": "gist, public_repo"}, {}, ["gh's token lacks the `repo` scope"]),
            ([], True, {}, {}, ["gh's token is a fine-grained or app token."]),
            ([], False, app, {"GH_TOKEN": "token", "GITHUB_TOKEN": "token"}, [
                "You aren't an admin of acme/widget.",
                "The token in GH_TOKEN, which gh uses instead of a stored login, is a fine-grained or app token.",
            ]),
            # When the role can't be checked, the listed reports are kept and the list may be incomplete.
            ([advisory()], None, classic, {}, ["GitHub didn't say whether you're an admin of acme/widget"]),
            ([advisory()], pvr.GitHubError(403), classic, {}, ["Reading acme/widget failed (HTTP 403)"]),
            ([], pvr.GitHubError(404), classic, {}, ["Reading acme/widget failed (HTTP 404)"]),
        ]
        environment = {name: value for name, value in os.environ.items() if name not in {"GH_TOKEN", "GITHUB_TOKEN"}}
        for advisories, admin, headers, variables, expected in cases:
            with self.subTest(count=len(advisories), admin=admin, headers=headers, variables=sorted(variables)):
                with tempfile.TemporaryDirectory() as temporary, patch.dict(pvr.os.environ, {**environment, **variables}, clear=True):
                    options = ["--repo", REPO, "--data-dir", temporary]
                    with patch.object(pvr, "gh_api", side_effect=inbox_reads(advisories, admin, headers)):
                        result = pvr.run_command(pvr.command_parser().parse_args([*options, "inbox"]))
                    self.assertEqual(result["count"], len(advisories))
                    warnings = result["warnings"]
                    self.assertEqual(len(warnings), len(expected), warnings)
                    for warning, phrase in zip(warnings, expected):
                        self.assertIn(phrase, warning)
                    self.assertEqual(json.loads(Path(result["path"]).read_text(encoding="utf-8"))["warnings"], warnings)
                    self.assertEqual(pvr.run_command(pvr.command_parser().parse_args([*options, "compare"]))["warnings"], warnings)
                    signals = Path(temporary) / "signals.json"
                    signals.write_text(json.dumps({entry["ghsa_id"]: dict.fromkeys(pvr.SIGNALS, False) for entry in advisories}))
                    ranked = pvr.run_command(pvr.command_parser().parse_args([*options, "rank", "--signals", str(signals)]))
                    self.assertEqual(ranked["warnings"], warnings)
                    self.assertEqual(json.loads(Path(ranked["path"]).read_text(encoding="utf-8"))["warnings"], warnings)

    def test_rank_and_compare_warn_about_an_inbox_cached_without_the_visibility_check(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = pvr.ReportStore(Path(temporary))
            # What older helpers saved, such as an empty list for a repository whose reports you can't see.
            store.write_json(store.directory(REPO), "inbox.json", {"repo": REPO, "state": "triage", "advisories": []})
            signals = store.write_json(store.directory(REPO), "signals.json", {})
            options = ["--repo", REPO, "--data-dir", temporary]
            for command in (["compare"], ["rank", "--signals", str(signals)]):
                with self.subTest(command[0]):
                    warnings = pvr.run_command(pvr.command_parser().parse_args([*options, *command]))["warnings"]
                    self.assertEqual(len(warnings), 1)
                    self.assertIn("saved without checking whether GitHub left out reports", warnings[0])

    def test_rank_and_compare_dont_take_drafts_for_incoming_reports(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = pvr.ReportStore(Path(temporary))
            # `inbox --state draft`, run for testing, replaced the cached triage inbox.
            store.write_json(store.directory(REPO), "inbox.json",
                             {"repo": REPO, "state": "draft", "advisories": [{**advisory(), "state": "draft"}], "warnings": []})
            signals = store.write_json(store.directory(REPO), "signals.json", {GHSA: dict.fromkeys(pvr.SIGNALS, True)})
            options = ["--repo", REPO, "--data-dir", temporary]
            for command in (["compare"], ["rank", "--signals", str(signals)]):
                with self.subTest(command[0]):
                    with self.assertRaisesRegex(ValueError, "lists draft advisories, not triage ones"):
                        pvr.run_command(pvr.command_parser().parse_args([*options, *command]))
                    asked = pvr.run_command(pvr.command_parser().parse_args([*options, *command, "--state", "draft"]))
                    self.assertEqual(asked["state"], "draft")
            self.assertEqual(store.read_json(store.directory(REPO), "ranked.json")["state"], "draft")

    def test_compare_includes_the_report_being_triaged_when_the_inbox_doesnt_list_it(self):
        third = "GHSA-2345-6789-mpqr"
        with tempfile.TemporaryDirectory() as temporary:
            store = pvr.ReportStore(Path(temporary))
            store.write_json(store.directory(REPO), "inbox.json",
                             {"repo": REPO, "state": "triage", "advisories": [advisory()], "warnings": []})
            options = ["--repo", REPO, "--data-dir", temporary, "compare"]
            with self.assertRaisesRegex(ValueError, "fetch it"):
                pvr.run_command(pvr.command_parser().parse_args([*options, third]))
            # A draft, triaged at the maintainer's request, isn't in the triage inbox.
            store.snapshot(REPO, {**advisory(third), "state": "draft"}, {"content": ""})
            result = pvr.run_command(pvr.command_parser().parse_args([*options, third]))
            self.assertEqual(result["clusters"], [[GHSA, third]])
            self.assertEqual(result["warnings"], [f"{third} isn't in the cached triage inbox, so its latest fetch was compared with it."])
            listed = pvr.run_command(pvr.command_parser().parse_args([*options, GHSA]))
            self.assertEqual((listed["singles"], listed["warnings"]), ([GHSA], []))

    def test_reports_about_different_code_arent_duplicates_however_alike(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = pvr.ReportStore(Path(temporary))
            # Alike in every other way, but each report's latest fetch selected a different code repository.
            store.snapshot(REPO, advisory(), {"content": ""}, source_repo="acme/widget-cli")
            store.snapshot(REPO, advisory(OTHER_GHSA), {"content": ""}, source_repo="acme/widget-server")
            store.write_json(store.directory(REPO), "inbox.json",
                             {"repo": REPO, "state": "triage", "advisories": [advisory(), advisory(OTHER_GHSA)], "warnings": []})
            signals = store.write_json(store.directory(REPO), "signals.json",
                                       {ghsa: dict.fromkeys(pvr.SIGNALS, True) for ghsa in (GHSA, OTHER_GHSA)})
            options = ["--repo", REPO, "--data-dir", temporary]
            compared = pvr.run_command(pvr.command_parser().parse_args([*options, "compare"]))
            self.assertEqual(compared["clusters"], [])
            # Still a lead, but the difference keeps it weak.
            self.assertEqual([(match["level"], match["differences"]) for match in compared["matches"]], [("weak", ["source_repos"])])
            pvr.run_command(pvr.command_parser().parse_args([*options, "rank", "--signals", str(signals)]))
            queue = store.read_json(store.directory(REPO), "ranked.json")["queue"]
            self.assertEqual([entry["suggested_action"] for entry in queue], ["Triage Immediately"] * 2)
            store.snapshot(REPO, advisory(OTHER_GHSA), {"content": ""}, source_repo="acme/widget-cli")
            self.assertEqual(pvr.run_command(pvr.command_parser().parse_args([*options, "compare"]))["clusters"], [[GHSA, OTHER_GHSA]])

    def test_invalid_source_repository_is_rejected_before_api_access(self):
        with contextlib.redirect_stderr(io.StringIO()), patch.object(pvr, "github_get") as api:
            with self.assertRaises(SystemExit) as caught:
                pvr.main(["--repo", REPO, "--source-repo", "owner/../other", "resolve", "--ref", "HEAD"])
        self.assertEqual(caught.exception.code, 2)
        api.assert_not_called()

    def test_help_is_runnable_without_authentication(self):
        script = Path(pvr.__file__)
        result = subprocess.run([sys.executable, str(script), "--help"], capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0)
        self.assertIn("inbox", result.stdout)
        self.assertIn("Read-only", result.stdout)

    def test_cached_comparison_preserves_moderate_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = pvr.ReportStore(Path(temporary))
            raw = [
                {"ghsa_id": GHSA, "summary": "First", "vulnerabilities": [{"package": {"name": "widget"}}]},
                {"ghsa_id": OTHER_GHSA, "summary": "Second", "vulnerabilities": [{"package": {"name": "widget"}}]},
            ]
            store.write_json(store.directory(REPO), "inbox.json", {"repo": REPO, "state": "triage", "advisories": raw})
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                status = pvr.main(["--repo", REPO, "--data-dir", temporary, "compare"])
            self.assertEqual(status, 0)
            result = json.loads(output.getvalue())
            self.assertEqual(result["clusters"], [])
            self.assertEqual(result["matches"][0]["level"], "moderate")

    def test_review_refuses_noninteractive_approval(self):
        with tempfile.TemporaryDirectory() as temporary, patch.object(pvr.sys, "stdin", io.StringIO("review")):
            output = io.StringIO()
            with contextlib.redirect_stderr(output), patch.dict(pvr.os.environ, without_agent_variables(), clear=True):
                result = pvr.main(["--repo", REPO, "--data-dir", temporary, "review", GHSA])
            self.assertEqual(result, 1)
            self.assertIn("interactive", output.getvalue())
            self.assertEqual(list(Path(temporary).iterdir()), [])

    def test_review_approves_the_files_as_they_were_when_it_asked(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = pvr.ReportStore(Path(temporary))
            store.snapshot(REPO, advisory(), {"content": ""})
            directory = saved(store, response="The reply the maintainer read.")
            confirmation = f"review {REPO} {GHSA}"

            def review(answer):
                errors = io.StringIO()
                with patch.dict(pvr.os.environ, without_agent_variables(), clear=True), \
                        patch.object(pvr.sys, "stdin", Mock(isatty=Mock(return_value=True))), \
                        patch("builtins.input", side_effect=answer) as asked, \
                        contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(errors):
                    status = pvr.main(["--repo", REPO, "--data-dir", temporary, "review", GHSA])
                return status, errors.getvalue(), asked

            def save_while_asking(prompt):
                saved(store, response="A reply saved while it asked.")
                return confirmation

            status, errors, _ = review(save_while_asking)
            self.assertEqual(status, 1)
            self.assertIn("changed while you were reviewing them", errors)
            self.assertFalse((directory / "review.json").exists())
            # A bundle that can't be approved is refused before the maintainer is asked.
            store.write_json(directory, "assessment.json", {**store.read_json(directory, "assessment.json"), "verdict": "confirmed"})
            status, errors, asked = review(lambda prompt: confirmation)
            self.assertEqual(status, 1)
            self.assertIn("supported verdict", errors)
            asked.assert_not_called()
            self.assertFalse((directory / "review.json").exists())

    @unittest.skipUnless(hasattr(os, "openpty"), "needs pseudo-terminals")
    def test_review_typed_into_a_pseudo_terminal_is_refused_in_an_agent_session(self):
        # Codex, for one, runs commands on a pseudo-terminal it can type into, and sets CODEX_CI.
        with tempfile.TemporaryDirectory() as temporary:
            store = pvr.ReportStore(Path(temporary))
            store.snapshot(REPO, advisory(), {"content": ""})
            directory = saved(store)
            command = [sys.executable, SCRIPT, "--repo", REPO, "--data-dir", temporary, "review", GHSA]
            status, output = run_in_terminal(command, f"review {REPO} {GHSA}", without_agent_variables(CODEX_CI="1"))
            self.assertEqual(status, 1, output)
            self.assertIn("not from an AI agent's session (found CODEX_CI)", output)
            self.assertNotIn("After reviewing them", output)
            self.assertFalse((directory / "review.json").exists())
            status, output = run_in_terminal(command, f"review {REPO} {GHSA}", without_agent_variables(AI_AGENT=""))
            self.assertEqual(status, 0, output)
            self.assertTrue((directory / "review.json").exists())


class SkillFileTests(unittest.TestCase):
    def test_all_workflow_helper_examples_retain_the_selected_output_root(self):
        for name in ("SKILL.md", "references/source-discovery.md", "references/responses.md"):
            document = (Path(SKILL) / name).read_text(encoding="utf-8")
            commands = re.findall(r'^\s*python3 "\$PVR_HELPER".*$', document, re.MULTILINE)
            self.assertTrue(commands, name)
            for command in commands:
                with self.subTest(document=name, command=command):
                    self.assertIn('--data-dir "$DATA_DIR"', command)

    def test_assessment_template_starts_inconclusive(self):
        example = json.loads((Path(SKILL) / "assets" / "assessment.example.json").read_text(encoding="utf-8"))
        self.assertEqual(example["source_repo"], example["repo"])
        pvr.validate_repo(example["source_repo"])
        self.assertEqual(example["source_selection"]["method"], "unresolved")
        self.assertEqual(example["source_selection"]["evidence"], [])
        self.assertEqual(example["verdict"], "INCONCLUSIVE")
        self.assertEqual(example["code_finding"], "INCONCLUSIVE")
        self.assertIsNone(example["ref_sha"])
        self.assertEqual(example["evidence"], [])
        pvr.validate_signals(example["quality_signals"])
        self.assertEqual((pvr.known_value(example["vuln_type"]), pvr.known_value(example["affected_component"])), ("", ""))

    def test_report_template_separates_security_verdict_and_code_finding(self):
        document = (Path(SKILL) / "assets" / "report-template.md").read_text(encoding="utf-8")
        self.assertIn("**Verdict:**", document)
        self.assertIn("reported security vulnerability", document)
        self.assertIn("**Code finding:**", document)


FAKE_GH = """\
import json, os, sys
args = sys.argv[1:]
with open(os.environ["FAKE_GH_LOG"], "a", encoding="utf-8") as log:
    log.write(json.dumps(args) + "\\n")
endpoint = next((arg for arg in args if arg.startswith("/")), "")
with open(os.environ["FAKE_GH_RESPONSES"], encoding="utf-8") as handle:
    responses = json.load(handle)
if args[:1] != ["api"] or endpoint not in responses:
    sys.exit("gh: Not Found (HTTP 404)")
if "--include" in args:
    sys.stdout.write("HTTP/2.0 200 OK\\r\\nContent-Type: application/json\\r\\n\\r\\n")
sys.stdout.write(json.dumps(responses[endpoint]))
"""


def documented_helper_commands():
    """Every helper command in the skill's documents, in the order an agent meets them."""
    commands = []
    for name in ("references/source-discovery.md", "SKILL.md", "references/responses.md"):
        lines = (Path(SKILL) / name).read_text(encoding="utf-8").splitlines()
        for index, line in enumerate(lines):
            if line.lstrip().startswith('python3 "$PVR_HELPER"'):
                command = line.strip()
                while command.endswith("\\"):
                    index += 1
                    command = command[:-1] + " " + lines[index].strip()
                commands.append((name, command))
    return commands


def encoded(text):
    return {"encoding": "base64", "content": base64.b64encode(text.encode()).decode()}


class SkillWorkflowTests(unittest.TestCase):
    """The helper commands as the skill tells an agent to run them, through bash and a fake `gh`."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        for name in ("bin", "data", "cwd", "home"):
            (self.work / name).mkdir()
        gh = self.work / "bin" / "gh"
        gh.write_text(f"#!{sys.executable}\n{FAKE_GH}", encoding="utf-8")
        gh.chmod(0o755)
        self.env = {
            **without_agent_variables(AI_AGENT="test-agent"), "PATH": f"{self.work / 'bin'}{os.pathsep}{os.environ['PATH']}",
            "HOME": str(self.work / "home"), "XDG_STATE_HOME": "", "PVR_REPORT_DIR": "",
            "FAKE_GH_LOG": str(self.work / "gh-calls.jsonl"), "FAKE_GH_RESPONSES": str(self.work / "gh.json"),
            "PVR_HELPER": SCRIPT, "DATA_DIR": str(self.work / "data"), "REPO": REPO, "GHSA": GHSA,
            # Apple's python3, which CI runs on macOS, otherwise caches bytecode under ~/Library/Caches/com.apple.python:
            # the interpreter's writes to the home, not the helper's.
            "PYTHONDONTWRITEBYTECODE": "1",
        }

    def serve(self, responses):
        (self.work / "gh.json").write_text(json.dumps(responses), encoding="utf-8")

    def shell(self, command, **variables):
        self.env.update(variables)
        return subprocess.run(
            ["bash", "-c", command], cwd=self.work / "cwd", env=self.env, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, encoding="utf-8", timeout=60, check=False,
        )

    def helper(self, *arguments, **variables):
        command = 'python3 "$PVR_HELPER" --data-dir "$DATA_DIR" --repo "$REPO" ' + " ".join(arguments)
        result = self.shell(command, **variables)
        self.assertEqual(result.returncode, 0, f"{command}\n{result.stderr}")
        return json.loads(result.stdout)

    def write_drafts(self, bundle, assessment_values):
        example = json.loads((Path(SKILL) / "assets" / "assessment.example.json").read_text(encoding="utf-8"))
        (bundle / "draft-assessment.json").write_text(json.dumps({**example, **assessment_values}), encoding="utf-8")
        (bundle / "draft-triage.md").write_text("# Triage\nEvidence.", encoding="utf-8")
        (bundle / "draft-response.md").write_text("Thank you for the report.", encoding="utf-8")

    def test_documented_commands_run_in_order_read_only_and_inside_the_output_root(self):
        reported = {**advisory(), "credits_detailed": [{"type": "reporter", "user": {"login": "alice"}}]}
        head = "b" * 40
        self.serve({
            f"/repos/{REPO}": {"permissions": {"admin": True}},
            f"/repos/{REPO}/security-advisories/{GHSA}": reported,
            f"/repos/{REPO}/security-advisories/{GHSA}/comments?per_page=100": [],
            f"/repos/{REPO}/security-advisories?state=triage&per_page=100": [reported, advisory(OTHER_GHSA, cwe="CWE-79")],
            f"/repos/{REPO}/contents/.github/SECURITY.md": encoded("Report privately."),
            f"/repos/{SOURCE_REPO}/contents/SECURITY.md": encoded("Supported: 1.x"),
            f"/repos/{SOURCE_REPO}/commits/HEAD": {"sha": head},
            f"/repos/{SOURCE_REPO}/git/ref/tags/v1.2.2": {"object": {"type": "commit", "sha": SHA}},
            f"/repos/{SOURCE_REPO}/contents/src/example.py?ref={SHA}": encoded("def upload(path):\n    open(path)\n"),
        })
        variables = {"SOURCE_REPO": SOURCE_REPO, "CANDIDATE": SOURCE_REPO, "AFFECTED_SHA": SHA}
        outputs = {}
        bundle = None
        for document, command in documented_helper_commands():
            words = shlex.split(command)[2:]
            while words[0] in {"--data-dir", "--repo", "--source-repo"}:
                words = words[2:]
            subcommand = words[0]
            result = self.shell(command, **variables)
            with self.subTest(document=document, command=command):
                if subcommand == "review":
                    self.assertEqual(result.returncode, 1)
                    self.assertIn("not from an AI agent's session (found AI_AGENT)", result.stderr)
                    continue
                self.assertEqual(result.returncode, 0, result.stderr)
                outputs.setdefault(subcommand, []).append(json.loads(result.stdout))
            if subcommand == "fetch":
                fetched = outputs["fetch"][-1]
                bundle = Path(fetched["directory"])
                variables["BUNDLE"] = str(bundle)
                self.write_drafts(bundle, {
                    "repo": fetched["repo"], "source_repo": fetched["source_repo"], "ghsa_id": GHSA,
                    "snapshot_id": fetched["snapshot_id"],
                    "source_selection": {
                        "method": "automatic", "reason": "The upstream repository holds the reported code.",
                        "evidence": [f"{SOURCE_REPO}@{SHA}:src/example.py:2 has the reported upload handler"],
                        "candidates": [{"repo": SOURCE_REPO, "result": "selected", "reason": "Identity and code match."}],
                    },
                    "source_updated_at": reported["updated_at"], "reporter": "alice", "verdict": "CONFIRMED",
                    "code_finding": "CONFIRMED", "quality": "High", "quality_signals": dict.fromkeys(pvr.SIGNALS, True),
                    "ref_sha": SHA, "head_sha": head, "patch_status": "still_vulnerable",
                    # The vulnerable line is unchanged at HEAD, which supports the patch status.
                    "evidence": [f"{SOURCE_REPO}@{SHA}:src/example.py:2", f"{SOURCE_REPO}@{head}:src/example.py:2"],
                })

        self.assertEqual(outputs["fetch"][0]["source_repo"], SOURCE_REPO)
        self.assertEqual((outputs["inbox"][0]["count"], outputs["inbox"][0]["warnings"]), (2, []))
        self.assertIn({"repo": SOURCE_REPO, "tag": "v1.2.2", "sha": SHA}, outputs["resolve"])
        self.assertEqual(outputs["source"][0]["content"], "1: def upload(path):\n2:     open(path)")
        self.assertEqual(sorted(path.name for path in bundle.glob("draft-*")), [])
        saved = json.loads((bundle / "assessment.json").read_text(encoding="utf-8"))
        self.assertEqual((saved["repo"], saved["source_repo"], saved["verdict"]), (REPO, SOURCE_REPO, "CONFIRMED"))
        calls = [json.loads(line) for line in (self.work / "gh-calls.jsonl").read_text(encoding="utf-8").splitlines()]
        self.assertTrue(calls)
        for arguments in calls:
            with self.subTest(gh=arguments):
                self.assertEqual(arguments[arguments.index("--method") + 1], "GET")
                self.assertEqual(arguments[arguments.index("--hostname") + 1], "github.com")
        self.assertEqual(list((self.work / "cwd").iterdir()), [])
        self.assertEqual(list((self.work / "home").iterdir()), [])

    def test_batch_ranking_and_a_selected_triage_as_the_skill_describes(self):
        old, new = OTHER_GHSA, GHSA
        evidence_free = advisory(new, cwe="", description="Your app has RCE.")
        self.serve({
            f"/repos/{REPO}": {"permissions": {"admin": True}},
            f"/repos/{REPO}/security-advisories?state=triage&per_page=100": [evidence_free, advisory(old)],
            f"/repos/{REPO}/security-advisories/{new}": evidence_free,
            f"/repos/{REPO}/security-advisories/{new}/comments?per_page=100": [],
        })
        # The maintainer reviewed an earlier triage of the old report.
        store = pvr.ReportStore(self.work / "data")
        store.snapshot(REPO, advisory(old), {"content": ""}, comments=saved_comments())
        saved(store, old, report="# Triage\nConfirmed.", response="Reply.")
        store.review(REPO, old)

        self.helper("inbox")
        queue_signals = self.work / "data" / "queue-signals.json"
        queue_signals.write_text(json.dumps({new: dict.fromkeys(pvr.SIGNALS, False)}), encoding="utf-8")
        ranked = self.helper("rank", "--signals", str(queue_signals))
        self.assertEqual((ranked["count"], ranked["skipped"]), (1, 1))
        queue = json.loads(Path(ranked["path"]).read_text(encoding="utf-8"))["queue"]
        self.assertEqual([(entry["ghsa_id"], entry["suggested_action"], entry["comments"]) for entry in queue],
                         [(new, "Triage Soon", 0)])

        # The maintainer picks the new report, whose claim its triage couldn't verify.
        fetched = self.helper("fetch", '"$GHSA"', GHSA=new)
        bundle = Path(fetched["directory"])
        self.write_drafts(bundle, {
            "repo": REPO, "source_repo": REPO, "ghsa_id": new, "source_updated_at": evidence_free["updated_at"],
            "snapshot_id": fetched["snapshot_id"],
            "source_selection": {"method": "automatic", "reason": "The reported package is built from this repository.",
                                 "evidence": [f"{REPO} is the source of the pip package widget"], "candidates": []},
            "reporter": "alice", "quality": "Low",
        })
        self.helper("record", '"$GHSA"', *(f'--{name} "{bundle}/draft-{file}"' for name, file in (
            ("assessment", "assessment.json"), ("report", "triage.md"), ("response", "response.md"))))
        recorded = json.loads((bundle / "assessment.json").read_text(encoding="utf-8"))
        self.assertEqual((recorded["verdict"], recorded["ref_sha"], recorded["reporter"]), ("INCONCLUSIVE", None, "alice"))
        self.assertEqual(self.helper("rank", "--signals", str(queue_signals))["skipped"], 2)
        pending = {entry["ghsa_id"]: entry for entry in self.helper("pending")["pending"]}
        self.assertEqual({ghsa: entry["reviewed"] for ghsa, entry in pending.items()}, {old: True, new: False})
        self.assertFalse(any(entry["stale"] for entry in pending.values()))


if __name__ == "__main__":
    unittest.main()