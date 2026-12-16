"""Dependency-free support tools for the PVR triage skill."""

from __future__ import annotations

import argparse
import base64
import functools
import hashlib
import itertools
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from urllib.parse import quote, urlencode

SIGNALS = ("has_file_references", "has_poc", "has_line_numbers")
VERDICTS = {"CONFIRMED", "UNCONFIRMED", "INCONCLUSIVE"}
QUALITIES = {"High", "Medium", "Low"}
# The files a review approves, in the order they're hashed.
BUNDLE_FILES = ("assessment.json", "triage.md", "response.md")
# The files a fetch saves, which an assessment is based on.
SNAPSHOT_FILES = ("advisory.json", "comments.json", "policy.json", "context.json")
# Why `rank` can't confirm that an assessed report is done.
UNCOUNTED = "GitHub's list didn't count its comments, so a reply since its assessment can't be ruled out"
UNREAD = "its latest fetch didn't confirm that every comment was read"
MAX_RETAINED_MATCHES = 1000
# Values that mean the bug class or component wasn't identified. Older copies of the
# assessment example used "unclassified" and "unspecified", and share the same data folder.
UNKNOWN_VALUES = {"unknown", "unclassified", "unspecified"}
# The report template's headings and bold labels, which every saved triage.md shares.
TEMPLATE_WORDING = re.compile(r"^#.*$|\*\*[^*\n]+:\*\*", re.MULTILINE)
CWE_ID = re.compile(r"[(\[]?\bcwe[-\s]?(\d+)[)\]]?")
# Fields on which two reports naming no value that could be the same describe different bugs.
DIFFERENCE_FIELDS = ("packages", "cwes", "files", "source_repos")
FINGERPRINT_FIELDS = ("cwes", "packages", "versions", "files", "summary")
INBOX_STATES = ("triage", "draft")
FILE_PATH = re.compile(
    # Not followed by more of a name or path: `tool.js.map` is a source map, not `tool.js`, and
    # `src/worker.js/README.md` is in a directory named `src/worker.js`.
    r"(?<![\w./])((?:[\w.-]+/)*[\w.-]+\.(?:py|js|ts|jsx|tsx|go|rs|rb|java|c|cpp|cc|h|hpp|cs|php|swift|kt|sh|yaml|yml|html|sql))"
    r"(?![\w/-]|\.[\w-])"
)
# Longer paths aren't plausible project files, and each costs work and memory in proportion to its
# length times its depth: a report could otherwise make a comparison exhaust memory.
MAX_PATH_LENGTH = 1024
MAX_PATH_SEGMENTS = 64
# A system header in C, C++ or Objective-C code, such as `#include <stdio.h>` in a PoC. Unlike
# `#include "lib/ws.h"`, it doesn't name a file in the project, and unrelated PoCs share it.
SYSTEM_INCLUDE = re.compile(r"#\s*(?:include|import)\s*<[^>\n]*>")
# A link to a file in a GitHub repository; the path follows the branch, tag or commit.
GITHUB_FILE_LINK = re.compile(
    r"https?://(?:github\.com/[\w.-]+/[\w.-]+/(?:blob|tree|raw|blame|edit)|raw\.githubusercontent\.com/[\w.-]+/[\w.-]+)"
    r"/[^/\s]+/([^\s#?)\]>\"'`]+)"
)
# Advisory ecosystems that don't say which registry a package is from.
UNKNOWN_ECOSYSTEMS = {"", "other"}
# Classic token scopes that GitHub's API description says can list unpublished advisories.
ADVISORY_SCOPES = {"repo", "repository_advisories:read"}
# Variables that AI coding agents set for the commands they run: AI_AGENT is the cross-agent
# convention, and the others come from Copilot CLI, VS Code, Claude Code, Codex, Gemini CLI and
# Cursor. Settings people export in their own shells, such as COPILOT_MODEL, are left out.
AGENT_VARIABLES = (
    "AI_AGENT", "COPILOT_AGENT", "COPILOT_AGENT_SESSION_ID", "COPILOT_CLI", "CLAUDECODE", "CODEX_CI",
    "CODEX_SANDBOX", "CODEX_SANDBOX_NETWORK_DISABLED", "CODEX_THREAD_ID", "CURSOR_AGENT", "GEMINI_CLI",
)


def validate_repo(value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+", value):
        raise ValueError("Repository must be an owner/repo name on github.com.")
    if value.split("/")[1] in {".", ".."}:
        raise ValueError("Invalid repository name.")
    return value.lower()


def validate_ghsa(value: str) -> str:
    if not re.fullmatch(r"GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}", value, re.IGNORECASE):
        raise ValueError("Expected a valid GHSA identifier, such as GHSA-2345-6789-cfgh.")
    return "GHSA" + value[4:].lower()


def validate_signals(signals: dict) -> None:
    if not isinstance(signals, dict) or any(type(signals.get(name)) is not bool for name in SIGNALS):
        raise ValueError("All three quality signals must be explicit JSON booleans.")


def priority_score(severity: str, signals: dict) -> int:
    validate_signals(signals)
    severity_weight = {"critical": 4, "high": 3, "medium": 2, "low": 1}.get(severity.lower(), 1)
    return severity_weight + sum(signals[name] for name in SIGNALS)


class GitHubError(RuntimeError):
    def __init__(self, status: int | None):
        self.status = status
        super().__init__(f"GitHub read failed (HTTP {status or 'unknown'}). Check gh authentication and repository access.")


def gh_api(path: str, *options: str, timeout: int = 60) -> str:
    if not path.startswith("/repos/"):
        raise ValueError("Only repository API reads are supported.")
    result = subprocess.run(
        ["gh", "api", "--hostname", "github.com", "--method", "GET", *options, path],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=timeout,
        check=False,
    )
    if result.returncode:
        status = re.search(r"HTTP (\d{3})", result.stderr)
        raise GitHubError(int(status.group(1)) if status else None)
    return result.stdout


def github_get_with_headers(path: str) -> tuple[dict | list, dict[str, str]]:
    header_text, separator, body = gh_api(path, "--include").replace("\r\n", "\n").partition("\n\n")
    if not separator or not header_text.startswith("HTTP/"):
        raise ValueError("GitHub returned an invalid HTTP response.")
    headers = {}
    for line in header_text.split("\n")[1:]:
        name, separator, value = line.partition(":")
        if not separator:
            raise ValueError("GitHub returned an invalid HTTP response header.")
        headers[name.lower()] = value.strip()
    try:
        return json.loads(body), headers
    except json.JSONDecodeError as error:
        raise ValueError("GitHub returned an invalid JSON response.") from error


def github_get(path: str) -> dict | list:
    return github_get_with_headers(path)[0]


def json_values(text: str) -> list:
    """Each JSON value in `text`, in order."""
    decoder, values, space = json.JSONDecoder(), [], re.compile(r"\s*")
    index = space.match(text).end()
    while index < len(text):
        value, index = decoder.raw_decode(text, index)
        values.append(value)
        index = space.match(text, index).end()
    return values


def github_list(path: str, noun: str, *, timeout: int) -> list:
    """Every item of a paginated list, or an error: never part of the list."""
    # gh follows the next-page links and exits non-zero if any page fails.
    # gh 2.31 and later print the pages as one array; older versions print an array per page.
    try:
        pages = json_values(gh_api(path, "--paginate", timeout=timeout))
    except json.JSONDecodeError as error:
        raise ValueError("GitHub returned an invalid JSON response.") from error
    if not pages or not all(isinstance(page, list) for page in pages):
        raise ValueError(f"Expected {noun}; no partial list will be used.")
    return [item for page in pages for item in page]


def list_advisories(repo: str, state: str = "triage") -> list[dict]:
    repo = validate_repo(repo)
    if state not in {"triage", "draft", "published", "closed", "withdrawn"}:
        raise ValueError("Unsupported advisory state.")
    path = f"/repos/{repo}/security-advisories?{urlencode({'state': state, 'per_page': 100})}"
    return github_list(path, "an advisory list", timeout=300)


def advisory_comments(repo: str, ghsa: str, advisory: dict) -> dict:
    """The advisory's discussion, where a reporter may have sent the details asked for, and whether it's all there."""
    # GitHub's advisories count their comments, although its API description doesn't document the field.
    count = advisory.get("comments") if type(advisory.get("comments")) is int else None
    path = f"/repos/{validate_repo(repo)}/security-advisories/{validate_ghsa(ghsa)}/comments?per_page=100"
    try:
        comments = github_list(path, "a comment list", timeout=120)
    except GitHubError as error:
        warning = f"GitHub refused to list the advisory's comments (HTTP {error.status or 'unknown'}), so none were read."
        return {"comments": [], "count": count, "complete": False, "warning": warning}
    except subprocess.TimeoutExpired:
        # The advisory itself was read, so keep it and say the discussion wasn't.
        warning = "Listing the advisory's comments timed out, so none were read."
        return {"comments": [], "count": count, "complete": False, "warning": warning}
    if count is None:
        # Without a total, an empty list can't be told from a hidden one.
        warning = (f"GitHub didn't say how many comments the advisory has, so it isn't known whether all of them were "
                   f"read ({len(comments)} listed). With only read access, GitHub lists none of an unpublished "
                   "advisory's comments.")
        return {"comments": comments, "count": None, "complete": None, "warning": warning}
    if len(comments) < count:
        warning = (f"GitHub returned {len(comments)} of the advisory's {count} comments; listing the rest needs write "
                   "access to the advisory, so they weren't read.")
        return {"comments": comments, "count": count, "complete": False, "warning": warning}
    return {"comments": comments, "count": count, "complete": True, "warning": None}


def comment_state(saved: dict | None) -> dict:
    """What a fetch saw of the discussion, from `advisory_comments`: the total GitHub gave (None if it gave none),
    how many comments were listed, whether that's all of them (None if unknown), the latest post or edit, and a
    fingerprint of the listed comments, which changes with any of them even when their timestamps don't."""
    saved = saved or {}
    comments = saved.get("comments") or []
    count = saved.get("count")
    stamps = [stamp for comment in comments for stamp in (comment.get("created_at"), comment.get("updated_at")) if stamp]
    listed = sorted(([comment.get(key) for key in ("id", "body", "created_at", "updated_at")] for comment in comments), key=json.dumps)
    return {
        "count": count if type(count) is int else None, "visible": len(comments),
        "complete": saved.get("complete") if type(saved.get("complete")) is bool else None,
        "latest": max(stamps, default=None),
        "fingerprint": hashlib.sha256(json.dumps(listed).encode()).hexdigest()[:16],
    }


def comment_total(state: dict | None) -> int:
    """How many comments a recorded discussion had: GitHub's total, or the number listed when it gave none."""
    state = state if isinstance(state, dict) else {}
    count = state.get("count")
    return count if type(count) is int else state.get("visible") or 0


def comments_changed(current: dict, assessed: dict | None) -> bool:
    """Whether comments were posted, edited or deleted since an assessment, or its record of them doesn't match.

    One saved before comments were read saw none; one saved by an older helper didn't record how many were listed.
    """
    assessed = {"visible": 0, "latest": None} if assessed is None else assessed
    if (comment_total(assessed), assessed.get("latest")) != (comment_total(current), current["latest"]):
        return True
    # The same total can hide a change in what was readable, such as comments listed now that weren't then,
    # and the same timestamps an edit made within the second.
    return any(key in assessed and assessed[key] != current[key] for key in ("visible", "fingerprint"))


def comments_changed_since(current: dict, assessed: dict | None) -> bool | None:
    """For `status`: whether comments changed since an assessment, or None when the latest read can't tell.

    Comments a read missed, such as all of them when listing them timed out, may or may not have changed: then only
    a change in GitHub's count shows one.
    """
    if current["complete"] is True:
        return comments_changed(current, assessed)
    before = assessed.get("count") if isinstance(assessed, dict) else None
    return True if type(before) is int and type(current["count"]) is int and before != current["count"] else None


def discussion_outdated(assessment: dict, current: dict, same_snapshot: bool) -> bool:
    """Whether an assessment's record of the comments no longer holds, given the latest fetch's `current` state.

    Saved from that very snapshot, everything it records must be what `record` wrote, so an edited record, such as
    a total that was unknown claimed as zero, shows. After a refetch, only a change in the discussion counts.
    """
    assessed = assessment.get("source_comments")
    if same_snapshot and isinstance(assessed, dict):
        # Records saved by an older helper lack its newer fields, which can't be checked.
        return any(current.get(key) != value for key, value in assessed.items())
    return comments_changed(current, assessed)


def advisory_reporter(advisory: dict) -> str | None:
    """The login, lowercased, of who reported the vulnerability; None if the advisory doesn't say."""
    # A private report's submitter is its author. Credits don't decide, even when no author is given: its
    # collaborators, the reporter among them, can edit them. An advisory a maintainer created has no
    # submission, so its first reporter credit names the reporter.
    if advisory.get("submission") is not None:
        login = (advisory.get("author") or {}).get("login")
    else:
        reporters = [credit for credit in advisory.get("credits_detailed") or [] if credit.get("type") == "reporter"]
        login = (reporters[0].get("user") or {}).get("login") if reporters else None
    return login.lower() if isinstance(login, str) and login.strip() else None


def inbox_warnings(repo: str, count: int) -> list[str]:
    """Why GitHub may have left reports out of an advisory list: it omits those the user or token can't see."""
    repo = validate_repo(repo)
    # The listing already succeeded, so a failed check keeps it and says completeness is unknown.
    try:
        repository, headers = github_get_with_headers(f"/repos/{repo}")
    except (GitHubError, subprocess.TimeoutExpired) as error:
        reason = f"HTTP {error.status or 'unknown'}" if isinstance(error, GitHubError) else "it timed out"
        return [
            f"Reading {repo} failed ({reason}), so it couldn't be checked whether GitHub left "
            "reports you or your token can't see out of this list."
        ]
    permissions = repository.get("permissions") if isinstance(repository, dict) else None
    warnings = []
    if not isinstance(permissions, dict):
        warnings.append(
            f"GitHub didn't say whether you're an admin of {repo}, so this list may leave out private reports and "
            "draft advisories you can't see."
        )
    elif permissions.get("admin") is not True:
        warnings.append(
            f"You aren't an admin of {repo}. GitHub shows its private reports and draft advisories only to admins, "
            "security managers and each one's collaborators, and leaves the rest out of this list without an error."
        )
    if count == 0:
        variable = next((name for name in ("GH_TOKEN", "GITHUB_TOKEN") if os.environ.get(name)), None)
        token = f"The token in {variable}, which gh uses instead of a stored login," if variable else "gh's token"
        # GitHub lists a classic token's scopes, and the permissions an endpoint needs only to other tokens.
        if "x-accepted-github-permissions" in headers or "x-oauth-scopes" not in headers:
            warnings.append(
                f"{token} is a fine-grained or app token. Unless it has \"Repository security advisories\" read "
                "permission, which can't be checked, GitHub leaves every private report and draft advisory out of "
                "this list without an error."
            )
        elif not {scope.strip() for scope in headers["x-oauth-scopes"].split(",")} & ADVISORY_SCOPES:
            warnings.append(
                f"{token} lacks the `repo` scope, so GitHub left every private report and draft advisory out of "
                "this list without an error."
            )
    return warnings


def decode_content(result: dict | list) -> str:
    if not isinstance(result, dict):
        raise ValueError("Expected a file response, not a directory. Use tree to locate a repository file.")
    if result.get("encoding") != "base64":
        raise ValueError("File is not available as inline base64 content; inspect it separately.")
    return base64.b64decode(result["content"]).decode("utf-8")


def policy_at(path: str) -> dict | None:
    """The SECURITY.md at a contents path, or None if there's none; other errors aren't taken as absence."""
    try:
        return {"path": path, "content": decode_content(github_get(path))}
    except GitHubError as error:
        if error.status != 404:
            raise
        return None


def security_policy(repo: str) -> dict:
    repo = validate_repo(repo)
    defaults = f"{repo.split('/')[0]}/.github"
    for location in (".github/SECURITY.md", "SECURITY.md", "docs/SECURITY.md"):
        policy = policy_at(f"/repos/{repo}/contents/{location}")
        if policy:
            return policy
    if repo != defaults:
        # GitHub applies an owner's default policy only from a public .github repository: a private one,
        # however readable, isn't the project's policy, nor is one whose metadata doesn't show it's public.
        try:
            info = github_get(f"/repos/{defaults}")
        except GitHubError as error:
            if error.status != 404:
                raise
            info = None
        public = isinstance(info, dict) and info.get(
            "visibility", "private" if info.get("private", True) else "public") == "public"
        if info is not None and not public:
            return {"path": None, "content": "", "note": f"{defaults} isn't shown to be public, and GitHub applies its "
                                                          f"SECURITY.md to {repo} only if it is; no other policy was found."}
        if public:
            for location in (".github/SECURITY.md", "SECURITY.md", "docs/SECURITY.md"):
                policy = policy_at(f"/repos/{defaults}/contents/{location}")
                if policy:
                    return policy
    return {"path": None, "content": "", "note": "No accessible policy found; a 404 can also mean insufficient access."}


def validate_sha(value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[a-fA-F0-9]{40}", value):
        raise ValueError("Use a full 40-character commit SHA. Resolve branches or tags first.")
    return value.lower()


def resolve_ref(repo: str, ref: str) -> dict:
    result = github_get(f"/repos/{validate_repo(repo)}/commits/{quote(ref, safe='')}")
    return {"ref": ref, "sha": validate_sha(result["sha"])}


def resolve_version(repo: str, version: str) -> dict:
    repo = validate_repo(repo)
    if not version or re.search(r"[\s<>=*,|]", version):
        raise ValueError("Choose one concrete affected version, not a version range or an exclusive upper bound.")
    tags = [version, version[1:] if version.startswith("v") else f"v{version}"]
    for tag in tags:
        try:
            result = github_get(f"/repos/{repo}/git/ref/tags/{quote(tag, safe='')}")
        except GitHubError as error:
            if error.status == 404:
                continue
            raise
        target = result["object"]
        for _depth in range(8):
            if target["type"] == "commit":
                return {"tag": tag, "sha": validate_sha(target["sha"])}
            if target["type"] != "tag":
                break
            target = github_get(f"/repos/{repo}/git/tags/{validate_sha(target['sha'])}")["object"]
        raise ValueError("Tag does not resolve to a commit within eight dereferences.")
    raise ValueError(
        f"No tag {version!r} or its v-prefixed form. List the repository's tags and pass the one for this "
        "version to resolve --ref. Do not substitute HEAD for the affected version."
    )


def read_source(repo: str, path: str, ref: str, start: int = 1, length: int = 150) -> dict:
    repo = validate_repo(repo)
    ref = validate_sha(ref)
    if not path or PurePosixPath(path).is_absolute() or ".." in path.split("/") or "\\" in path:
        raise ValueError("Source path must be a relative repository path without traversal.")
    if start < 1 or not 1 <= length <= 500:
        raise ValueError("Start must be positive and length must be between 1 and 500.")
    result = github_get(f"/repos/{repo}/contents/{quote(path, safe='/')}?{urlencode({'ref': ref})}")
    lines = decode_content(result).replace("\r\n", "\n").split("\n")
    if lines[-1] == "":
        lines.pop()
    if start > len(lines):
        raise ValueError(f"Start line exceeds file length ({len(lines)}).")
    return {
        "repo": repo,
        "path": path,
        "ref": ref,
        "total_lines": len(lines),
        "content": "\n".join(f"{number}: {line}" for number, line in enumerate(lines[start - 1:start - 1 + length], start)),
    }


def loose_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name)


def package_key(ecosystem: str, name: str) -> str:
    """`ecosystem:name`, with the name normalized as its registry compares names; `:name` for an unknown ecosystem.

    Case is ignored even where a registry keeps it: names that differ only in case almost always name the same
    project, such as the Go modules `github.com/Sirupsen/logrus` and `github.com/sirupsen/logrus`, one repository
    on GitHub, which ignores case.
    """
    ecosystem, name = ecosystem.strip().lower(), name.strip().lower()
    if ecosystem in UNKNOWN_ECOSYSTEMS:
        return ":" + loose_name(name)
    if ecosystem == "pip":  # PEP 503: runs of "-", "_" and "." are equivalent
        name = loose_name(name)
    elif ecosystem == "rust":  # crates.io treats "-" and "_" as the same
        name = name.replace("_", "-")
    return f"{ecosystem}:{name}"


def file_paths(text: str) -> set[str]:
    """Repository file paths written in the text or linked on GitHub, without "./" and "#L10" line anchors."""
    text = SYSTEM_INCLUDE.sub(" ", text)
    found = FILE_PATH.findall(text)
    for link in GITHUB_FILE_LINK.findall(text):
        path = FILE_PATH.match(link)
        if path:
            found.append(path.group(1))
    paths = set()
    for path in found:
        parts = [part for part in path.split("/") if part != "."]
        # A path with ".." is a traversal payload, such as ../config.yaml in a PoC, not a file in the project.
        if ".." not in parts and len(path) <= MAX_PATH_LENGTH and len(parts) <= MAX_PATH_SEGMENTS:
            paths.add("/".join(parts))
    return paths


@functools.lru_cache(maxsize=4096)
def generalizations(field: str, value: str) -> frozenset[str]:
    """`value` and the less precise values that could name the same thing.

    `upload.py` could name the same file as `src/upload.py`, and a package of unknown ecosystem the same
    package as one of any ecosystem with that name.
    """
    if field == "files":
        parts = value.split("/")
        return frozenset("/".join(parts[index:]) for index in range(len(parts)))
    if field == "packages" and not value.startswith(":"):
        return frozenset((value, ":" + loose_name(value.partition(":")[2])))
    return frozenset((value,))


def fingerprint(advisory: dict, source_repo: str | None = None) -> dict:
    """What `compare` matches reports on; `source_repo` is the code repository the report's latest fetch selected."""
    vulnerabilities = advisory.get("vulnerabilities") or []
    packages = set()
    versions = set()
    for vulnerability in vulnerabilities:
        package = vulnerability.get("package") or {}
        name = package.get("name") or ""
        if not name.strip():
            # A range is evidence about its own package only, so one for a package the report doesn't name isn't.
            continue
        key = package_key(package.get("ecosystem") or "", name)
        packages.add(key)
        version = (vulnerability.get("vulnerable_version_range") or "").strip()
        if version:
            # The same range for another package isn't shared.
            versions.add(f"{key} {version}")
    summary = re.sub(r"[^a-z0-9 ]", "", (advisory.get("summary") or "").lower()).strip()
    # GitHub gives CWEs expanded in `cwes`, as plain IDs in `cwe_ids`, or both.
    cwes = {entry["cwe_id"] for entry in advisory.get("cwes") or [] if isinstance(entry, dict) and entry.get("cwe_id")}
    cwes |= {value.strip() for value in advisory.get("cwe_ids") or [] if isinstance(value, str) and value.strip()}
    result = {
        "cwes": cwes,
        "packages": packages,
        "versions": versions,
        "files": file_paths(advisory.get("description") or ""),
        "summary": {summary} if summary else set(),
        # Reports about different code are about different bugs, however alike they read.
        "source_repos": {source_repo} if source_repo else set(),
    }
    result["general"] = {
        field: {general for value in result[field] for general in generalizations(field, value)}
        for field in DIFFERENCE_FIELDS
    }
    return result


def differences(left: dict, right: dict) -> list[str]:
    """Fields that both reports name without a value that could be the same."""
    return [
        field for field in DIFFERENCE_FIELDS
        if left[field] and right[field]
        and not (left[field] & right["general"][field] or right[field] & left["general"][field])
    ]


def common_values(field: str, values: set[str], others: set[str]) -> set[str]:
    """The most precise values that both sets could name: each one is, or is more precise than, one in each set."""
    if field == "cwes" or values == others:
        return values & others
    return (
        {value for value in values if generalizations(field, value) & others}
        | {other for other in others if generalizations(field, other) & values}
    )


def match_level(left: dict, right: dict) -> tuple[str | None, dict, list[str]]:
    overlap = {field: sorted(left[field] & right[field]) for field in FINGERPRINT_FIELDS if left[field] & right[field]}
    if not overlap:
        return None, overlap, []
    different = differences(left, right)
    # Different packages, bug classes, files or code repositories point to different bugs, whatever else the pair shares.
    if different:
        level = "weak"
    elif "packages" in overlap and any(field in overlap for field in ("cwes", "files", "versions")):
        level = "strong"
    elif "packages" in overlap or ("cwes" in overlap and "files" in overlap):
        level = "moderate"
    else:
        level = "weak"
    return level, overlap, different


def split_group(members: list[str], fingerprints: dict) -> tuple[list[list[str]], list[dict]]:
    """Regroup reports joined by strong matches so that no two reports in a group differ.

    Returns the groups and the reports left out because they could belong to either side. Each of those lists
    the reports it could duplicate (`candidates`), and, by field, which of them name each value (`differ_on`).
    """
    prints = [fingerprints[member] for member in members]
    if not any(differences(prints[i], prints[j]) for i, j in itertools.combinations(range(len(members)), 2)):
        return [members], []
    # For each report and field: the values that every report consistent with it, and naming the field, could share.
    shared = [{} for _ in members]
    partners = [[] for _ in members]
    for i, j in itertools.combinations(range(len(members)), 2):
        if differences(prints[i], prints[j]):
            continue
        partners[i].append(j)
        partners[j].append(i)
        for values, other in ((shared[i], prints[j]), (shared[j], prints[i])):
            for field in DIFFERENCE_FIELDS:
                if other[field]:
                    values[field] = common_values(field, values[field], other[field]) if field in values else set(other[field])
    # Without a value they could all name, the reports consistent with this one differ from each other, such as
    # an XSS and an SQL injection both consistent with a report that names no CWE: it could duplicate either.
    conflicts = [[field for field in DIFFERENCE_FIELDS if field in values and not values[field]] for values in shared]
    kept = [i for i in range(len(members)) if not conflicts[i]]
    root = list(range(len(members)))

    def find(i: int) -> int:
        while root[i] != i:
            root[i] = root[root[i]]
            i = root[i]
        return i

    for i, j in itertools.combinations(kept, 2):
        if match_level(prints[i], prints[j])[0] == "strong":
            root[find(i)] = find(j)
    groups = {}
    for i in kept:
        groups.setdefault(find(i), []).append(members[i])
    left_out = []
    for i, fields in enumerate(conflicts):
        if not fields:
            continue
        differ_on = {}
        for field in fields:
            named = differ_on.setdefault(field, {})
            for j in partners[i]:
                for value in prints[j][field]:
                    named.setdefault(value, []).append(members[j])
            differ_on[field] = {value: sorted(named[value]) for value in sorted(named)}
        candidates = sorted({candidate for named in differ_on.values() for found in named.values() for candidate in found})
        left_out.append({"ghsa_id": members[i], "candidates": candidates, "differ_on": differ_on})
    return [group for group in groups.values() if len(group) > 1], left_out


def compare_advisories(advisories: list[dict], sources: dict | None = None) -> dict:
    """Structural duplicates among `advisories`; `sources` maps each one fetched to the code repository selected."""
    fingerprints = {}
    for entry in advisories:
        identifier = validate_ghsa(entry["ghsa_id"])
        fingerprints[identifier] = fingerprint(entry, (sources or {}).get(identifier))
    components = {identifier: {identifier} for identifier in fingerprints}
    retained = {"strong": [], "moderate": [], "weak": []}
    match_counts = {"strong": 0, "moderate": 0, "weak": 0}
    for left_id, right_id in itertools.combinations(fingerprints, 2):
        level, overlap, different = match_level(fingerprints[left_id], fingerprints[right_id])
        if level is None:
            continue
        match_counts[level] += 1
        if len(retained[level]) < MAX_RETAINED_MATCHES:
            retained[level].append({"advisories": [left_id, right_id], "level": level, "overlap": overlap, "differences": different})
        if level == "strong" and components[left_id] is not components[right_id]:
            merged = components[left_id] | components[right_id]
            for identifier in merged:
                components[identifier] = merged
    # The strongest pairs keep their detail first: they form the clusters and make reports ambiguous.
    matches = (retained["strong"] + retained["moderate"] + retained["weak"])[:MAX_RETAINED_MATCHES]
    clusters, ambiguous = [], []
    for group in {id(group): group for group in components.values() if len(group) > 1}.values():
        regrouped, left_out = split_group(sorted(group), fingerprints)
        clusters.extend(regrouped)
        ambiguous.extend(left_out)
    clusters.sort()
    ambiguous.sort(key=lambda entry: entry["ghsa_id"])
    placed = {identifier for group in clusters for identifier in group} | {entry["ghsa_id"] for entry in ambiguous}
    total_matches = sum(match_counts.values())
    omitted_matches = total_matches - len(matches)
    return {
        "clusters": clusters,
        "ambiguous": ambiguous,
        "matches": matches,
        "match_counts": match_counts,
        "total_matches": total_matches,
        "omitted_matches": omitted_matches,
        "matches_truncated": omitted_matches > 0,
        "singles": sorted(identifier for identifier in fingerprints if identifier not in placed),
        "note": (
            "Structural heuristics only. Different packages, CWEs, files or selected code repositories make a pair weak, "
            "and no cluster holds two such reports: a report that could belong to either is listed as ambiguous, "
            "with the reports it could duplicate. "
            "Version strings are compared literally, not as overlapping ranges. "
            "No match does not prove reports are distinct. "
            f"Retained {len(matches)} of {total_matches} detailed matches, strongest first; omitted {omitted_matches}. "
            "Clusters, ambiguous reports and match counts include all examined pairs."
        ),
    }


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def normalized(value: object) -> str:
    return " ".join(value.split()).casefold() if isinstance(value, str) else ""


def known_value(value: object) -> str:
    value = normalized(value)
    return "" if value in UNKNOWN_VALUES else value


def mentions(text: str, term: str) -> bool:
    # Whole words only: no letter or digit directly before or after the term.
    return bool(term) and re.search(rf"(?<![^\W_]){re.escape(term)}(?![^\W_])", text) is not None


def agrees(saved: str, wanted: str, *, either_way: bool = True) -> bool:
    """Whether two normalized values share a CWE ID or, CWE IDs aside, one contains the other's words."""
    if {int(number) for number in CWE_ID.findall(saved)} & {int(number) for number in CWE_ID.findall(wanted)}:
        return True
    saved, wanted = (" ".join(CWE_ID.sub(" ", value).split()) for value in (saved, wanted))
    return mentions(saved, wanted) or (either_way and mentions(wanted, saved))


def json_object(name: str, data: bytes) -> dict:
    """The content of a saved JSON file, which is always an object."""
    try:
        value = json.loads(data)
    except ValueError as error:
        raise ValueError(f"{name} is not valid JSON ({error}).") from error
    if not isinstance(value, dict):
        raise ValueError(f"{name} is not a JSON object.")
    return value


def bundle_digest(contents: dict[str, bytes]) -> str:
    digest = hashlib.sha256()
    for name in BUNDLE_FILES:
        digest.update(name.encode() + b"\0" + str(len(contents[name])).encode() + b"\0" + contents[name])
    return digest.hexdigest()


def snapshot_digest(files: dict[str, bytes]) -> str:
    """Identifies a fetch's saved files, as `snapshot_files` read them."""
    digest = hashlib.sha256()
    for name in SNAPSHOT_FILES:
        digest.update(name.encode() + b"\0" + str(len(files[name])).encode() + b"\0" + files[name])
    return digest.hexdigest()[:16]


def saved_discussion(files: dict[str, bytes]) -> dict | None:
    """The comments a fetch saved, from `snapshot_files`; None if it saved none, as fetches did before reading them."""
    return json_object("comments.json", files["comments.json"]) if files["comments.json"] else None


def unusable(ghsa: str, error: Exception) -> str:
    """The warning for a saved triage that a command left out because it can't be read."""
    return (f"The saved triage of {ghsa} was left out because it can't be used: {str(error).rstrip('.')}. "
            "Restore or fix it, or triage the report again.")


def cites(evidence: list[str], repo: str, sha: str | None) -> bool:
    """Whether an evidence entry cites a line of a file in `repo` at `sha`: owner/repo@SHA:path:line or a GitHub link."""
    if not sha:
        return False
    repo, sha = re.escape(repo), re.escape(sha)
    # Nothing may run on from the line number: `#L12C5-L14C9` and `:12-20` are line references, `#L12x` isn't.
    citation = re.compile(
        rf"(?<![\w./-]){repo}@{sha}:(?P<path>[^\s:]+):(?P<line>\d+)(?:-\d+)?(?!\w)"
        rf"|https://github\.com/{repo}/blob/{sha}/(?P<link>[^\s#?]+)#L(?P<anchor>\d+)(?:C\d+)?(?:-L\d+(?:C\d+)?)?(?!\w)",
        re.IGNORECASE,
    )
    for item in evidence:
        for match in citation.finditer(item):
            path, line = match["path"] or match["link"], int(match["line"] or match["anchor"])
            if line >= 1 and not path.startswith("/") and ".." not in path.split("/"):
                return True
    return False


def privacy_problem(directory: Path) -> str | None:
    """Why other users could read drafts saved in the directory, or None if only the current user can.

    It, or one above it, must be theirs and closed to everyone else. Every directory above the topmost such one must
    be theirs or root's and closed to writes by others, who could otherwise swap it for their own, unless it's
    sticky, like /tmp, which keeps others from moving what the user owns. Drafts an editor creates inside then stay
    private, whatever their own permissions.
    """
    if not hasattr(os, "getuid"):
        # Windows permissions can't be checked this way, but a user profile is private to its user by default.
        profile = Path(os.environ.get("USERPROFILE") or Path.home()).resolve()
        if directory == profile or profile in directory.parents:
            return None
        return f"the helper can't check who can read it on this platform, so it writes only inside your user profile ({profile})"
    uid = os.getuid()
    path = [*reversed(directory.parents), directory]
    for index, candidate in enumerate(path):
        status = candidate.stat()
        if status.st_uid == uid and not status.st_mode & 0o077:
            # The topmost such directory: nobody else can reach anything below it.
            break
    else:
        return "no directory on its path is yours and closed to everyone else"
    for parent, child in zip(path[:index], path[1:index + 1]):
        status = parent.stat()
        if status.st_uid not in (uid, 0):
            return f"another user owns {parent}, so they could replace {child.name} inside it"
        if status.st_mode & 0o022 and not (status.st_mode & stat.S_ISVTX and child.stat().st_uid in (uid, 0)):
            return f"other users can write to {parent}, so they could replace {child.name} inside it"
    return None


class ReportStore:
    def __init__(self, root: Path):
        self.root = root.expanduser().resolve()

    def directory(self, repo: str, ghsa: str | None = None) -> Path:
        parts = validate_repo(repo).split("/")
        if ghsa is not None:
            parts.append(validate_ghsa(ghsa))
        directory = self.root
        for part in parts:
            if directory.is_symlink():
                raise ValueError("Refusing a symlink inside the report store.")
            directory = directory / part
        if directory.is_symlink():
            raise ValueError("Refusing a symlink inside the report store.")
        return directory

    def file(self, directory: Path, name: str) -> Path:
        path = directory / name
        if path.is_symlink():
            raise ValueError("Refusing a symlinked report file.")
        return path

    def ensure_directory(self, directory: Path) -> None:
        """Create the directory, privately, unless it exists; refuse one that other users can reach."""
        current = self.root
        current.mkdir(mode=0o700, parents=True, exist_ok=True)
        for part in directory.relative_to(self.root).parts:
            current = current / part
            if current.is_symlink():
                raise ValueError("Refusing a symlink inside the report store.")
            current.mkdir(mode=0o700, exist_ok=True)
        problem = privacy_problem(directory)
        if problem:
            raise ValueError(
                f"Refusing to write private reports to {directory}: {problem}. Drafts an editor saves there could "
                f"be read by others. Make the output directory private yourself, for example with "
                f"`chmod 700 \"{self.root}\"` and `chmod go-w` on any directory above it that others can write, or "
                "choose a private --data-dir. The helper doesn't change existing permissions."
            )

    def write(self, directory: Path, name: str, content: str) -> Path:
        path = self.file(directory, name)
        self.ensure_directory(directory)
        temporary = None
        try:
            # No newline translation, so the saved bytes are the content's own on every platform.
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", newline="", dir=directory, delete=False) as output:
                temporary = Path(output.name)
                output.write(content)
            os.replace(temporary, path)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
        return path

    def write_json(self, directory: Path, name: str, value: dict | list) -> Path:
        return self.write(directory, name, json.dumps(value, indent=2) + "\n")

    def write_bundle(self, directory: Path, contents: dict[str, str]) -> None:
        """Save related files together: if one can't be replaced, those already replaced are restored."""
        paths = {name: self.file(directory, name) for name in contents}
        self.ensure_directory(directory)
        staging = Path(tempfile.mkdtemp(prefix=".record-", dir=directory))
        published = []
        retain_backups = False
        try:
            for name, content in contents.items():
                self.write(staging, name, content)
                if paths[name].exists():
                    shutil.copy2(paths[name], staging / f"{name}.previous")
            try:
                for name, path in paths.items():
                    os.replace(staging / name, path)
                    published.append(name)
            except OSError as error:
                rollback_errors = []
                for name in reversed(published):
                    previous = staging / f"{name}.previous"
                    try:
                        if previous.exists():
                            os.replace(previous, paths[name])
                        else:
                            paths[name].unlink()
                    except OSError:
                        rollback_errors.append(name)
                if rollback_errors:
                    retain_backups = True
                    raise OSError(
                        f"Saving failed and rollback was incomplete for {', '.join(rollback_errors)}. "
                        f"Recovery files remain at {staging}."
                    ) from error
                raise
        finally:
            if not retain_backups:
                shutil.rmtree(staging)

    def read_json(self, directory: Path, name: str) -> dict:
        return json_object(name, self.file(directory, name).read_bytes())

    def selected_source(self, repo: str, context: bytes) -> str:
        """The source repository a fetch's context.json selected, or the advisory's own if it saved none."""
        if not context:
            return repo
        value = json_object("context.json", context)
        if value.get("repo") != repo:
            raise ValueError("Stored source context belongs to a different advisory repository.")
        return validate_repo(value.get("source_repo"))

    def source_repository(self, repo: str, ghsa: str) -> str:
        repo = validate_repo(repo)
        path = self.file(self.directory(repo, ghsa), "context.json")
        return self.selected_source(repo, path.read_bytes() if path.exists() else b"")

    def fetched_sources(self, repo: str, ghsas: list[str], warnings: list[str]) -> dict:
        """The code repository each advisory's latest fetch selected, for those fetched; unknown for the others."""
        repo = validate_repo(repo)
        sources = {}
        for ghsa in ghsas:
            try:
                path = self.file(self.directory(repo, ghsa), "context.json")
                if path.exists():
                    sources[validate_ghsa(ghsa)] = self.selected_source(repo, path.read_bytes())
            except (OSError, ValueError) as error:
                warnings.append(f"The code repository {ghsa}'s latest fetch selected can't be read, so it wasn't "
                                f"used to tell that report from others: {error}")
        return sources

    def snapshot(self, repo: str, advisory: dict, policy: dict, *, source_repo: str | None = None,
                 comments: dict | None = None) -> Path:
        repo = validate_repo(repo)
        source_repo = validate_repo(source_repo if source_repo is not None else repo)
        directory = self.directory(repo, advisory["ghsa_id"])
        files = {"advisory.json": advisory, "policy.json": policy, "context.json": {"repo": repo, "source_repo": source_repo}}
        if comments is not None:
            files["comments.json"] = comments
        # Together, so a failed refresh leaves the previous advisory, comments, policy and source mapping in place.
        self.write_bundle(directory, {name: json.dumps(value, indent=2) + "\n" for name, value in files.items()})
        return directory

    def snapshot_files(self, directory: Path) -> dict[str, bytes]:
        """What the latest fetch saved, read once so that what's checked is what's used; empty if a file is missing."""
        files = {}
        for name in SNAPSHOT_FILES:
            path = self.file(directory, name)
            files[name] = path.read_bytes() if path.exists() else b""
        return files

    def snapshot_id(self, repo: str, ghsa: str) -> str:
        """Identifies what the advisory's latest fetch saved, which a new assessment must be based on."""
        return snapshot_digest(self.snapshot_files(self.directory(repo, ghsa)))

    def refuse_edited(self, directory: Path) -> None:
        """Refuse to save over files changed since `record` saved them, as the maintainer's edits would be."""
        existing = [name for name in BUNDLE_FILES if self.file(directory, name).exists()]
        if not existing:
            return
        if not self.file(directory, "recorded.json").exists():
            raise ValueError(
                f"{' and '.join(existing)} {'was' if len(existing) == 1 else 'were'} saved by an older helper, which "
                "noted nothing to tell the maintainer's edits from its own output. Ask before replacing them; with "
                "their agreement, rerun record with --replace-edits."
            )
        saved = self.read_json(directory, "recorded.json").get("sha256")
        saved = saved if isinstance(saved, dict) else {}
        edited = [name for name in existing if hashlib.sha256(self.file(directory, name).read_bytes()).hexdigest() != saved.get(name)]
        if edited:
            raise ValueError(
                f"{' and '.join(edited)} changed since `record` saved {'it' if len(edited) == 1 else 'them'}, perhaps "
                "edited by the maintainer. Ask before replacing their edits; with their agreement, rerun record with "
                "--replace-edits."
            )

    def check_assessment(self, repo: str, ghsa: str, assessment: dict, report: str, response: str,
                         files: dict[str, bytes], *, source_repo: str | None = None) -> tuple[str, str | None]:
        """Apply the rules every saved assessment meets, for `record` and `review`, against the fetch's saved `files`.

        Returns its source repository and reporter.
        """
        if not files["advisory.json"]:
            raise ValueError("No advisory was saved for this report: fetch it first.")
        snapshot = json_object("advisory.json", files["advisory.json"])
        if validate_repo(assessment["repo"]) != repo or validate_ghsa(assessment["ghsa_id"]) != ghsa:
            raise ValueError("Assessment identity does not match the report directory.")
        expected_source = self.selected_source(repo, files["context.json"])
        if validate_repo(assessment.get("source_repo", repo)) != expected_source:
            raise ValueError("Assessment source_repo does not match the fetched source context.")
        if source_repo is not None and validate_repo(source_repo) != expected_source:
            raise ValueError("--source-repo does not match the fetched source context. Fetch and assess the intended source first.")
        selection = assessment.get("source_selection")
        if not isinstance(selection, dict) or selection.get("method") not in {"explicit", "automatic"}:
            raise ValueError(
                "source_selection must record how the source repository was selected, with method explicit or "
                "automatic. While the source is unresolved, ask the maintainer instead of saving an assessment."
            )
        reason = selection.get("reason")
        if not isinstance(reason, str) or not reason.strip() or reason.startswith("REPLACE_WITH_"):
            raise ValueError("source_selection.reason must say why this source repository was selected.")
        found = selection.get("evidence", [])
        if not isinstance(found, list) or any(not isinstance(item, str) or not item.strip() for item in found):
            raise ValueError("source_selection.evidence must be a list of nonempty strings.")
        if selection["method"] == "automatic" and not found:
            raise ValueError("An automatic source selection needs the evidence that identified the repository.")
        if not assessment.get("source_updated_at") or assessment["source_updated_at"] != snapshot.get("updated_at"):
            raise ValueError("Assessment is stale or lacks the advisory's updated_at timestamp.")
        if assessment.get("verdict") not in VERDICTS or assessment.get("quality") not in QUALITIES:
            raise ValueError("Use a supported verdict and quality rating.")
        code_finding = assessment.get("code_finding")
        if "code_finding" in assessment and (not isinstance(code_finding, str) or code_finding not in VERDICTS):
            raise ValueError("Use a supported code-finding status.")
        validate_signals(assessment.get("quality_signals"))
        for field in ("ref_sha", "head_sha"):
            if assessment.get(field) is not None:
                validate_sha(assessment[field])
        evidence = assessment.get("evidence")
        if not isinstance(evidence, list) or any(not isinstance(item, str) or not item.strip() for item in evidence):
            raise ValueError("Evidence must be a list of nonempty citation strings.")
        conclusive = assessment["verdict"] != "INCONCLUSIVE" or code_finding in {"CONFIRMED", "UNCONFIRMED"}
        if conclusive and not cites(evidence, expected_source, assessment.get("ref_sha")):
            raise ValueError(
                "A conclusive verdict or code finding requires pinned source evidence: an evidence entry citing a "
                f"line of {expected_source} at ref_sha, as {expected_source}@REF_SHA:path/to/file:42 or a GitHub link "
                "to that line."
            )
        if assessment.get("patch_status") not in {"patched", "still_vulnerable", "could_not_determine"}:
            raise ValueError("Invalid patch status.")
        if assessment["patch_status"] != "could_not_determine" and not assessment.get("head_sha"):
            raise ValueError("Patch status requires a pinned HEAD revision.")
        if assessment["patch_status"] != "could_not_determine" and not cites(evidence, expected_source, assessment["head_sha"]):
            raise ValueError(
                f"A {assessment['patch_status']} patch status requires evidence at HEAD: an evidence entry citing a "
                f"line of {expected_source} at head_sha, as {expected_source}@HEAD_SHA:path/to/file:42. Without it, "
                "use could_not_determine."
            )
        reporter = assessment.get("reporter")
        expected_reporter = advisory_reporter(snapshot)
        # Taken from GitHub, never from the report's text, which can name anyone.
        if (reporter.lower() if isinstance(reporter, str) else reporter) != expected_reporter:
            raise ValueError(
                f"The advisory's reporter is {expected_reporter}, as `fetch` reports: set `reporter` to that login."
                if expected_reporter else "The advisory names no reporter: set `reporter` to null."
            )
        if not report.strip() or not response.strip():
            raise ValueError("Both the triage report and response draft are required.")
        return expected_source, expected_reporter

    def record(self, repo: str, ghsa: str, assessment: dict, report: str, response: str, *,
               source_repo: str | None = None, replace_edits: bool = False) -> Path:
        repo, ghsa = validate_repo(repo), validate_ghsa(ghsa)
        directory = self.directory(repo, ghsa)
        # Read once: the snapshot matched against the draft is the one checked and stamped, even if a refresh
        # lands meanwhile. A fetch since the draft was written may have brought a reply it never read.
        snapshot = self.snapshot_files(directory)
        if assessment.get("snapshot_id") != snapshot_digest(snapshot):
            raise ValueError(
                "This draft isn't based on the advisory's latest fetch. Set snapshot_id to the value `fetch` returned; "
                "if it was fetched again since, read its advisory.json and comments.json again and update the draft."
            )
        if not replace_edits:
            self.refuse_edited(directory)
        expected_source, expected_reporter = self.check_assessment(
            repo, ghsa, assessment, report, response, snapshot, source_repo=source_repo,
        )
        outcome = {**assessment, "repo": repo, "source_repo": expected_source, "ghsa_id": ghsa, "reporter": expected_reporter}
        outcome.pop("reviewed", None)
        # The fast-close shortcut is gone, so a new assessment isn't one, even if copied from one.
        outcome.pop("fast_close", None)
        outcome["generated_at"] = utc_now()
        # Comments don't change the advisory's updated_at, so the assessment notes the ones it was based on.
        outcome["source_comments"] = comment_state(saved_discussion(snapshot))
        files = {"triage.md": report, "response.md": response, "assessment.json": json.dumps(outcome, indent=2) + "\n"}
        # What was saved, so the next save can tell the maintainer's edits from this output.
        digests = {name: hashlib.sha256(content.encode("utf-8")).hexdigest() for name, content in files.items()}
        files["recorded.json"] = json.dumps({"sha256": digests}, indent=2) + "\n"
        self.write_bundle(directory, files)
        return directory

    def bundle_contents(self, directory: Path) -> dict[str, bytes]:
        return {name: self.file(directory, name).read_bytes() for name in BUNDLE_FILES}

    def bundle_hash(self, directory: Path) -> str:
        return bundle_digest(self.bundle_contents(directory))

    def reviewable(self, repo: str, ghsa: str, expected: str | None = None) -> str:
        """Check that a saved bundle can be approved, and return the hash of the files checked.

        `expected` is the hash taken when the maintainer was asked to confirm: files changed since are refused.
        """
        repo, ghsa = validate_repo(repo), validate_ghsa(ghsa)
        directory = self.directory(repo, ghsa)
        # Read once, so the files checked are the files hashed.
        contents = self.bundle_contents(directory)
        digest = bundle_digest(contents)
        if expected is not None and digest != expected:
            raise ValueError("The report files changed while you were reviewing them. Inspect them again, then rerun review.")
        assessment = json_object("assessment.json", contents["assessment.json"])
        files = self.snapshot_files(directory)
        if not files["advisory.json"]:
            raise ValueError("No advisory was saved for this report: fetch it first.")
        snapshot = json_object("advisory.json", files["advisory.json"])
        if validate_repo(assessment.get("source_repo", repo)) != self.selected_source(repo, files["context.json"]):
            raise ValueError("Source repository changed. Regenerate the assessment before reviewing it.")
        if assessment.get("source_updated_at") != snapshot.get("updated_at"):
            raise ValueError("Refresh the assessment before reviewing a changed advisory.")
        current = comment_state(saved_discussion(files))
        if discussion_outdated(assessment, current, assessment.get("snapshot_id") == snapshot_digest(files)):
            raise ValueError(
                "The comments the latest fetch saved don't match the ones this assessment recorded: some were posted, "
                "edited or deleted since, or its record of them was changed. Refresh the assessment before reviewing it."
            )
        report, response = (contents[name].decode("utf-8") for name in ("triage.md", "response.md"))
        self.check_assessment(repo, ghsa, assessment, report, response, files)
        return digest

    def review(self, repo: str, ghsa: str, *, expected: str | None = None) -> Path:
        digest = self.reviewable(repo, ghsa, expected)
        return self.write_json(self.directory(repo, ghsa), "review.json", {"sha256": digest, "reviewed_at": utc_now()})

    def records(self, repo: str, warnings: list[str] | None = None) -> list[dict]:
        """Every saved assessment for the repository. One that can't be used is left out and named in `warnings`."""
        records = []
        for candidate in sorted(self.directory(repo).glob("GHSA-*")):
            try:
                record = self.saved_record(repo, candidate.name)
            except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
                if warnings is not None:
                    warnings.append(unusable(candidate.name, error))
                continue
            if record is not None:
                records.append(record)
        return records

    def saved_record(self, repo: str, ghsa: str) -> dict | None:
        """An advisory's saved assessment with its source and review status; None if it was fetched but not assessed."""
        directory = self.directory(repo, ghsa)
        if not self.file(directory, "assessment.json").exists():
            return None
        missing = [name for name in ("advisory.json", "triage.md", "response.md") if not self.file(directory, name).is_file()]
        if missing:
            raise ValueError(f"{' and '.join(missing)} {'is' if len(missing) == 1 else 'are'} missing or not a file.")
        record = self.read_json(directory, "assessment.json")
        absent = [key for key in ("repo", "ghsa_id", "verdict", "quality", "source_updated_at") if key not in record]
        if absent:
            raise ValueError(f"assessment.json has no {', '.join(absent)}.")
        for field, allowed in (("verdict", VERDICTS), ("code_finding", VERDICTS), ("quality", QUALITIES)):
            if field in record and not (isinstance(record[field], str) and record[field] in allowed):
                raise ValueError(f"assessment.json's {field} is {record[field]!r}, not one of {', '.join(sorted(allowed))}.")
        if record["repo"] != validate_repo(repo) or record["ghsa_id"] != ghsa:
            raise ValueError("Stored assessment has a mismatched repository or advisory ID.")
        files = self.snapshot_files(directory)
        snapshot = json_object("advisory.json", files["advisory.json"])
        current = comment_state(saved_discussion(files))
        review = self.read_json(directory, "review.json") if self.file(directory, "review.json").exists() else {}
        record["source_repo"] = validate_repo(record.get("source_repo", repo))
        source_matches = record["source_repo"] == self.selected_source(repo, files["context.json"])
        record["reviewed"] = source_matches and "sha256" in review and review["sha256"] == self.bundle_hash(directory)
        # Out of date once a later fetch finds the advisory, its discussion or its selected source changed.
        record["stale"] = (
            record["source_updated_at"] != snapshot.get("updated_at") or not source_matches
            or discussion_outdated(record, current, record.get("snapshot_id") == snapshot_digest(files))
        )
        # Whether the latest fetch read every comment: if not, or if it couldn't tell, the work isn't confirmed done.
        record["comments_complete"] = current["complete"]
        return record

    def similar(self, repo: str, ghsa: str, vuln_type: str, component: str, *, source_repo: str | None = None,
                warnings: list[str] | None = None) -> list[dict]:
        source_repo = self.source_repository(repo, ghsa) if source_repo is None else validate_repo(source_repo)
        wanted = (known_value(vuln_type), known_value(component))
        results = []
        for record in self.records(repo, warnings):
            if record["ghsa_id"] == validate_ghsa(ghsa) or record["source_repo"] != source_repo:
                continue
            saved = (known_value(record.get("vuln_type")), known_value(record.get("affected_component")))
            if any(saved):
                matched = any(agrees(value, term) for value, term in zip(saved, wanted) if value and term)
            else:
                # Nothing identified was saved, so search the report itself, minus the template's shared wording.
                directory = self.directory(repo, record["ghsa_id"])
                try:
                    report = self.file(directory, "triage.md").read_text(encoding="utf-8", errors="replace")
                except (OSError, ValueError) as error:
                    # One unreadable report, or one the store refuses, such as a symlink, mustn't stop the search.
                    if warnings is not None:
                        warnings.append(unusable(record["ghsa_id"], error))
                    continue
                text = normalized(TEMPLATE_WORDING.sub(" ", report))
                matched = any(agrees(text, term, either_way=False) for term in wanted if term)
            if matched:
                results.append({key: record[key] for key in ("ghsa_id", "source_repo", "verdict", "quality", "reviewed", "stale")})
        return results

    def pending(self, repo: str, warnings: list[str] | None = None) -> list[dict]:
        results = []
        for record in self.records(repo, warnings):
            directory = self.directory(repo, record["ghsa_id"])
            snapshot = self.read_json(directory, "advisory.json")
            if snapshot.get("state") != "triage":
                continue
            results.append({
                "ghsa_id": record["ghsa_id"], "verdict": record["verdict"],
                "source_repo": record["source_repo"],
                "reviewed": record["reviewed"],
                "stale": record["stale"],
                "directory": str(directory),
            })
        return results


def rank_inbox(advisories: list[dict], signals: dict, records: list[dict], now: datetime | None = None, *,
               sources: dict | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    previous = {record["ghsa_id"]: record for record in records}
    duplicates = compare_advisories(advisories, sources)
    queue = []
    skipped = 0
    unconfirmed = []
    for advisory in advisories:
        ghsa = validate_ghsa(advisory["ghsa_id"])
        prior = previous.get(ghsa, {})
        listed = advisory.get("comments") if type(advisory.get("comments")) is int else None
        # Comments don't change updated_at: GitHub's count shows one posted or deleted since the assessment, and
        # `stale` an edit a later fetch saw. A fast-close assessment, from an earlier version, skipped the code check.
        assessed = (
            advisory.get("updated_at") and prior.get("source_updated_at") == advisory["updated_at"]
            and not prior.get("stale") and prior.get("fast_close") is not True
            and (listed is None or listed == comment_total(prior.get("source_comments")))
        )
        if assessed:
            if listed is None:
                unconfirmed.append({"ghsa_id": ghsa, "reason": UNCOUNTED})
            elif prior.get("comments_complete") is not True:
                # The reporter may have sent details there that the assessment never saw.
                unconfirmed.append({"ghsa_id": ghsa, "reason": UNREAD})
            else:
                skipped += 1
            continue
        quality_signals = signals.get(ghsa)
        priority = priority_score(advisory.get("severity") or "unknown", quality_signals)
        try:
            created = datetime.fromisoformat(advisory["created_at"].replace("Z", "+00:00"))
            if created.tzinfo is None:
                created = created.replace(tzinfo=timezone.utc)
            age = max(0, (now.date() - created.astimezone(timezone.utc).date()).days)
        except (KeyError, ValueError, AttributeError):
            created, age = datetime.max.replace(tzinfo=timezone.utc), None
        action = "Triage Immediately" if priority >= 5 else "Triage Soon" if priority >= 3 else "Triage"
        if priority <= 1:
            # Its signals come from the description alone; the reporter may have sent details in the discussion.
            action = "Likely Low Quality -- Request Details" if listed == 0 else "Likely Low Quality -- Read Discussion First"
        if any(ghsa in group for group in duplicates["clusters"]):
            action = "Likely Duplicate -- Triage Best"
        queue.append({
            "ghsa_id": ghsa, "summary": advisory.get("summary", ""),
            "severity": advisory.get("severity"), "priority": priority,
            "quality_signals": quality_signals, "comments": listed, "age_days": age,
            "created_at": advisory.get("created_at"), "suggested_action": action,
            "_sort_created": created,
        })
    queue.sort(key=lambda entry: (-entry["priority"], entry["_sort_created"], entry["ghsa_id"]))
    for entry in queue:
        del entry["_sort_created"]
    warnings = []
    uncounted_ids = [entry["ghsa_id"] for entry in unconfirmed if entry["reason"] == UNCOUNTED]
    unread_ids = [entry["ghsa_id"] for entry in unconfirmed if entry["reason"] == UNREAD]
    if uncounted_ids:
        warnings.append(
            f"GitHub's list didn't count the comments of {len(uncounted_ids)} assessed report(s), so replies posted "
            f"since their assessments can't be ruled out: {', '.join(uncounted_ids)}. They're listed in "
            "`unconfirmed`, not the queue; check each with `status`."
        )
    if unread_ids:
        warnings.append(
            f"The latest fetch of {len(unread_ids)} assessed report(s) didn't confirm that every comment was read, so "
            f"their reporters may have sent details the assessments never saw: {', '.join(unread_ids)}. They're "
            "listed in `unconfirmed`, not the queue; read those discussions on GitHub, or fetch them with access to "
            "every comment, before treating them as done."
        )
    uncounted = sum(entry["comments"] is None for entry in queue)
    if uncounted:
        warnings.append(f"GitHub's list didn't count the comments of {uncounted} queued report(s); their `comments` is null.")
    return {"generated_at": now.isoformat(), "queue": queue, "skipped": skipped, "unconfirmed": unconfirmed,
            "duplicates": duplicates, "warnings": warnings}


def command_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Read-only GitHub access and local records for the PVR triage skill.")
    parser.add_argument("--repo", type=validate_repo, required=True, help="Advisory owner/repo on github.com; also scopes local reports")
    parser.add_argument(
        "--source-repo", type=validate_repo,
        help="Source owner/repo for code and revision reads, required by resolve, source and tree; "
             "fetch, record and similar default to the one the advisory's last fetch selected",
    )
    default_root = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local" / "state") / "pvr-triage"
    parser.add_argument("--data-dir", type=Path, default=Path(os.environ.get("PVR_REPORT_DIR") or default_root))
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("fetch", "status", "review"):
        commands.add_parser(name).add_argument("ghsa", type=validate_ghsa)
    commands.add_parser("policy")
    commands.add_parser("pending")
    compare = commands.add_parser("compare")
    compare.add_argument("ghsa", nargs="?", type=validate_ghsa,
                         help="The report being triaged; compared from its latest fetch if the inbox doesn't list it")
    commands.add_parser("inbox").add_argument("--state", choices=INBOX_STATES, default="triage")
    resolve = commands.add_parser("resolve").add_mutually_exclusive_group(required=True)
    resolve.add_argument("--version")
    resolve.add_argument("--ref")
    source = commands.add_parser("source")
    source.add_argument("--path", required=True)
    source.add_argument("--ref", type=validate_sha, required=True)
    source.add_argument("--start", type=int, default=1)
    source.add_argument("--length", type=int, default=150)
    tree = commands.add_parser("tree")
    tree.add_argument("--ref", type=validate_sha, required=True)
    tree.add_argument("--contains", default="")
    rank = commands.add_parser("rank")
    rank.add_argument("--signals", type=Path, required=True)
    for command in (compare, rank):
        command.add_argument("--state", choices=INBOX_STATES, default="triage",
                             help="The state of the advisories the cached inbox must list")
    similar = commands.add_parser("similar")
    similar.add_argument("ghsa", type=validate_ghsa)
    similar.add_argument("--vuln-type", default="")
    similar.add_argument("--component", default="")
    record = commands.add_parser("record")
    record.add_argument("ghsa", type=validate_ghsa)
    for name in ("assessment", "report", "response"):
        record.add_argument(f"--{name}", type=Path, required=True)
    record.add_argument("--replace-edits", action="store_true",
                        help="Replace saved files edited since they were saved; only with the maintainer's agreement")
    return parser


def run_command(args: argparse.Namespace) -> dict | list:
    if args.command in {"resolve", "source", "tree"} and args.source_repo is None:
        raise ValueError(
            f"{args.command} reads code, so it needs --source-repo: the advisory's code repository, "
            "the same as --repo when the code lives there."
        )
    store = ReportStore(args.data_dir)
    if args.command in {"fetch", "status"}:
        advisory = github_get(f"/repos/{args.repo}/security-advisories/{args.ghsa}")
        if advisory.get("ghsa_id") != args.ghsa:
            raise ValueError("GitHub response did not match the requested advisory.")
        comments = advisory_comments(args.repo, args.ghsa, advisory)
        warnings = [comments["warning"]] if comments["warning"] else []
        if args.command == "status":
            result = {key: advisory.get(key) for key in ("ghsa_id", "state", "updated_at", "html_url")}
            result["comments"] = comment_state(comments)
            directory = store.directory(args.repo, args.ghsa)
            if store.file(directory, "assessment.json").exists():
                assessed = store.read_json(directory, "assessment.json").get("source_comments")
                result["comments_changed_since_assessment"] = comments_changed_since(comment_state(comments), assessed)
            return {**result, "warnings": warnings}
        # Like `record` and `similar`, keep the code repository this advisory's last fetch selected.
        source_repo = args.source_repo or store.source_repository(args.repo, args.ghsa)
        policy = security_policy(args.repo)
        if source_repo != args.repo:
            policy["source_policy"] = {"repo": source_repo, **security_policy(source_repo)}
        directory = store.snapshot(args.repo, advisory, policy, source_repo=source_repo, comments=comments)
        result = {"repo": args.repo, "source_repo": source_repo, "directory": str(directory),
                  "advisory": str(directory / "advisory.json"), "reporter": advisory_reporter(advisory),
                  "comments": str(directory / "comments.json"),
                  "comments_read": len(comments["comments"]), "policy": str(directory / "policy.json"),
                  "context": str(directory / "context.json"), "snapshot_id": store.snapshot_id(args.repo, args.ghsa),
                  "warnings": warnings}
        if args.source_repo is None and source_repo != args.repo:
            result["note"] = f"Kept {source_repo}, the code repository this advisory's last fetch selected. Pass --source-repo to change it."
        return result
    if args.command == "inbox":
        advisories = list_advisories(args.repo, args.state)
        warnings = inbox_warnings(args.repo, len(advisories))
        result = {"repo": args.repo, "state": args.state, "fetched_at": utc_now(), "advisories": advisories, "warnings": warnings}
        path = store.write_json(store.directory(args.repo), "inbox.json", result)
        return {"path": str(path), "count": len(advisories), "warnings": warnings}
    if args.command == "policy":
        return security_policy(args.repo)
    if args.command == "resolve":
        result = resolve_version(args.source_repo, args.version) if args.version else resolve_ref(args.source_repo, args.ref)
        return {"repo": args.source_repo, **result}
    if args.command == "source":
        return read_source(args.source_repo, args.path, args.ref, args.start, args.length)
    if args.command == "tree":
        result = github_get(f"/repos/{args.source_repo}/git/trees/{args.ref}?recursive=1")
        return {
            "repo": args.source_repo, "ref": args.ref, "truncated": result.get("truncated", False),
            "paths": [entry["path"] for entry in result["tree"] if entry["type"] == "blob" and args.contains.casefold() in entry["path"].casefold()],
        }
    if args.command in {"rank", "compare"}:
        directory = store.directory(args.repo)
        inbox = store.read_json(directory, "inbox.json")
        if inbox["repo"] != args.repo:
            raise ValueError("Inbox belongs to another repository.")
        if inbox.get("state") != args.state:
            # `inbox --state draft`, for testing, replaces the cached triage inbox: drafts mustn't pass for incoming reports.
            raise ValueError(f"The cached inbox lists {inbox.get('state') or 'unlabelled'} advisories, not {args.state} "
                             f"ones. Run `inbox --state {args.state}` first.")
        # Older helpers, and the skill's older copies, cached the inbox without checking what GitHub left out.
        warnings = list(inbox["warnings"]) if "warnings" in inbox else [
            "This inbox was saved without checking whether GitHub left out reports you or your token can't see. "
            "Run `inbox` again."
        ]
        advisories = list(inbox["advisories"])
        if args.command == "compare" and args.ghsa and args.ghsa not in {
                validate_ghsa(entry["ghsa_id"]) for entry in advisories}:
            # Such as a draft, or a report GitHub left out of the list: it mustn't be missing from its own comparison.
            fetched = store.directory(args.repo, args.ghsa)
            if not store.file(fetched, "advisory.json").is_file():
                raise ValueError(f"{args.ghsa} isn't in the cached inbox: fetch it to compare it with the inbox.")
            snapshot = store.read_json(fetched, "advisory.json")
            if snapshot.get("ghsa_id") != args.ghsa:
                raise ValueError(f"The saved advisory.json of {args.ghsa} is another advisory's.")
            advisories.append(snapshot)
            warnings.append(f"{args.ghsa} isn't in the cached {args.state} inbox, so its latest fetch was compared with it.")
        sources = store.fetched_sources(args.repo, [entry["ghsa_id"] for entry in advisories], warnings)
        if args.command == "compare":
            return {"state": args.state, **compare_advisories(advisories, sources), "warnings": warnings}
        signals = json.loads(args.signals.read_text(encoding="utf-8"))
        if not isinstance(signals, dict):
            raise ValueError("Queue signals must be a JSON object keyed by GHSA ID.")
        unusable = []
        # A record is `stale` when its selected source changed too, so rank_inbox queues it again.
        ranked = rank_inbox(advisories, signals, store.records(args.repo, unusable), sources=sources)
        result = {"state": args.state, **ranked, "warnings": warnings + unusable + ranked["warnings"]}
        path = store.write_json(directory, "ranked.json", result)
        return {"path": str(path), "state": args.state, "count": len(result["queue"]), "skipped": result["skipped"],
                "unconfirmed": result["unconfirmed"], "warnings": result["warnings"]}
    if args.command == "record":
        directory = store.directory(args.repo, args.ghsa)
        drafts = [
            store.file(directory, name)
            for source, name in (
                (args.assessment, "draft-assessment.json"),
                (args.report, "draft-triage.md"),
                (args.response, "draft-response.md"),
            )
            if source.name == name and source.parent.resolve() == directory
        ]
        directory = store.record(
            args.repo, args.ghsa,
            json.loads(args.assessment.read_text(encoding="utf-8")),
            args.report.read_text(encoding="utf-8"),
            args.response.read_text(encoding="utf-8"),
            source_repo=args.source_repo, replace_edits=args.replace_edits,
        )
        for draft in drafts:
            draft.unlink()
        return {"directory": str(directory), "reviewed": False}
    if args.command == "similar":
        warnings = []
        matches = store.similar(args.repo, args.ghsa, args.vuln_type, args.component, source_repo=args.source_repo, warnings=warnings)
        return {"matches": matches, "warnings": warnings}
    if args.command == "pending":
        warnings = []
        pending = store.pending(args.repo, warnings)
        return {"pending": pending, "note": "Cached triage state only. Recheck live status for every advisory before preparing an action.",
                "warnings": warnings}
    if args.command == "review":
        agents = [name for name in AGENT_VARIABLES if os.environ.get(name, "").strip()]
        if agents:
            raise ValueError(
                "Review must be approved by the maintainer in a terminal they opened themselves, "
                f"not from an AI agent's session (found {', '.join(agents)})."
            )
        if not sys.stdin.isatty():
            raise ValueError("Review requires an interactive maintainer terminal; no piped or automatic approval is accepted.")
        directory = store.directory(args.repo, args.ghsa)
        # Checked and hashed before asking, so a bundle that can't be approved is refused first,
        # and one saved again while the maintainer reads it isn't approved unseen.
        digest = store.reviewable(args.repo, args.ghsa)
        phrase = f"review {args.repo} {args.ghsa}"
        print(
            f"Inspect assessment.json, triage.md, and response.md in {directory}. The review covers them as they "
            "are now: if they change before you confirm, it's refused.", file=sys.stderr,
        )
        if input(f"After reviewing them, type '{phrase}': ") != phrase:
            raise ValueError("Review was not approved.")
        return {"review": str(store.review(args.repo, args.ghsa, expected=digest))}
    raise ValueError("Unknown command.")


def main(argv: list[str] | None = None) -> int:
    args = command_parser().parse_args(argv)
    try:
        print(json.dumps(run_command(args), indent=2))
        return 0
    except (GitHubError, OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as error:
        print(f"PVR error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())