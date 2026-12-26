#!/usr/bin/env python3
"""Group fuzzer crash reports into buckets by crash type and top frames.

Input: log files (or directories of log files) captured while reproducing
crash inputs, one log per input. Recognized reports:
  - AddressSanitizer, UndefinedBehaviorSanitizer, MemorySanitizer (which
    reports as a WARNING), LeakSanitizer, and libFuzzer errors (timeout,
    out-of-memory, ...), including FuzzTest crashes, which use the same
    sanitizer reports; a SEGV's kind adds the access type, and "near null"
    for an address below 4096; a C/C++ assertion failure adds its expression
    to an ABRT or deadly signal kind so distinct asserts in one function don't
    collide; UBSan's texts for a bad shift, which depend on the number's sign,
    become "invalid shift exponent" or "invalid left shift"
  - Jazzer (Java): "== Java Exception: ..." with "at pkg.Class.method(...)",
    and in JUnit mode "FuzzTestFindingException" followed by "Caused by: ...";
    the kind is the exception's class, or "Java exception" if it prints none
  - FuzzTest: "=== BUG FOUND!", then the report of a signal (an abort) if
    any; a watchdog message before it ("[!] Per-input timeout exceeded",
    "[!] RSS limit exceeded"); else a property failure's check
  - Jazzer (Java) timeouts: the thread dump's thread that ran the input
  - stack overflows (Node's "RangeError: Maximum call stack size exceeded"
    too): grouped by the project functions that recur in the stack (or else
    the harness's, or the runtime's if the stack shows no others), not by
    where it ran out; stacks that share such a function are one recursion. A
    stack that shows the fuzz entry point isn't deep: a large frame filled it,
    and its top frames count
  - Jazzer.js: "==PID== Uncaught Exception: ..." or a bug detector title,
    with "at fn (file:line:col)" frames (file:// URLs for ES modules), or
    without a stack (thrown strings and other non-Error values; prototype
    pollution, whose detail follows on an indented line; "Segmentation
    Fault", a crash in native code); V8's "FATAL ERROR: ... JavaScript heap
    out of memory", also without a stack

Frames from sanitizer runtimes, the fuzzing engine, the language runtime
and system libraries are skipped, and so are harness frames (fuzz entry
points, main() in native code, files named like harnesses, and files right
in a fuzz/ or fuzzing/ directory), unless nothing else is left; native
frames below the entry point belong to the engine's driver or libc. C++
names are compared without parameters, qualifiers and return types;
unsymbolized native frames are named by module
and offset (`binary+0x1a2b`), and a jump to an invalid address is the
frame `<invalid pc>`. A leak counts as the fuzzing engine's only when its
stacks show engine frames. JS dependency frames (node_modules) are skipped
unless the stack has no other project frames, so a fuzzed dependency keeps
its own frames.

The signature is the crash type plus the top N remaining function names
(default 3); a timeout uses only the frame closest to the harness, since
where the alarm fired varies, and a report without a stack uses its
location. Each bucket also lists its crash locations (the first frame with
one, without column, relative to the --root trees; for a timeout, the
innermost function and its file; for a stack overflow, the recurring
functions and their files), a second fingerprint: a bucket with several
locations may hold distinct bugs. A report with neither a stack nor
a location (a Jazzer.js timeout) groups by its kind alone.

The harness's function names don't tell which of its checks failed, and its
line numbers change whenever it's edited. So if a failed check's message starts
with "PROPERTY: <check>: <how it failed>" (fuzz-harness's properties.md), the
signature has that text and the file the check failed in instead of those
frames, whatever the file is named. The text is normalized as kinds are:
numbers, addresses and quoted text don't count. Other frames, such as those of
a library that called the harness back, still count.

Java and JS put the text in the reported exception's message: its first line
counts, without the values that assertions append. If a Java check keeps the
library's exception as its cause, that exception's kind and frames count next
to the text, as in any other crash. Native harnesses print the text on a line
before they abort, trap or exit, and FuzzTest before its own failure report.
Other reports, such as a memory error, a stack overflow or a timeout, ignore
it.

Logs without a recognized report are listed as "no crash detected" (useful for
State non-reproducible).

Standard library only, Python 3.9+. Reads files; never runs target code.
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import os
import re
import sys
import urllib.parse

# --------------------------------------------------------------------------
# Frame filters

NATIVE_SKIP_FUNCS = re.compile(
    r"^(__asan|__ubsan|__msan|__lsan|__sanitizer|_?__interceptor_|__interception|"
    r"_sigtramp|__sigtramp|_start$|__libc_start|__GI_|abort$|raise$|"
    r"pthread_kill|__pthread_kill|__assert_rtn|__assert_fail|__cxa_|"
    r"std::|__cxxabi|fuzzer::|fuzztest::|centipede::|absl::|testing::|RUN_ALL_TESTS$|"
    r"operator new|operator delete|malloc$|calloc$|realloc$|free$|"
    r"posix_memalign$|memalign$|aligned_alloc$|valloc$|reallocarray$|"
    r"_Znwm|_Znam|_ZdlPv|_ZdaPv|__memcpy|__memmove|__memset|__strlen|afl_|__afl|"
    # libc functions the sanitizers intercept, and the runtime's helpers; named
    # in a frame when the runtime has no debug info.
    r"mem(cpy|move|set|cmp|chr|rchr|mem)$|bcmp$|"
    r"str(len|nlen|cpy|ncpy|cat|ncat|cmp|ncmp|casecmp|ncasecmp|chr|rchr|str|casestr|dup|ndup|spn|cspn|pbrk|tok)$|"
    r"wcs(len|nlen|cpy|ncpy|cat|cmp)$|v?(f|s|sn)?printf$|v?[fs]?scanf$|"
    r"\w+InterceptorCommon$|printf_common$|scanf_common$)"
)
NATIVE_SKIP_FILES = re.compile(
    r"(^|/)(Fuzzer[A-Za-z]*\.cpp|FuzzerMain\.cpp|afl-[^/]*\.c|aflpp_driver\.c|"
    r"sanitizer_[^/]*|asan_[^/]*|ubsan_[^/]*|msan_[^/]*|lsan_[^/]*)(:|$)"
)
NATIVE_SKIP_MODULES = re.compile(
    r"(libclang_rt|libsystem_|libc\.so|libc\+\+|libc\+\+abi|libstdc\+\+|"
    r"libpthread|ld-linux|dyld|libdyld|libgcc_s|libobjc|libunwind|linux-vdso|linux-gate|"
    r"^/usr/lib/|^/lib/|^/System/)"
)
ENGINE_FRAME = re.compile(r"^(fuzzer::|fuzztest::|centipede::)|(^|/)Fuzzer[A-Za-z]*\.cpp(:|$)")
UNSYMBOLIZED = re.compile(r"\+0x[0-9a-fA-F]+$")
JAVA_SKIP = re.compile(
    r"^(com\.code_intelligence\.jazzer\.|java\.|javax\.|jdk\.|sun\.|kotlin\.|"
    # Scala's standard library, but not the parsers that share its package, such as scala-xml.
    r"scala\.(?!(?:xml|util\.parsing|meta|tools)\.)|"
    r"org\.junit\.|junit\.|org\.opentest4j\.|org\.apache\.maven\.surefire\.|"
    r"org\.gradle\.|worker\.org\.gradle\.)"
)
JS_SKIP = re.compile(
    r"(node:internal|^internal/|@jazzer\.js|/jazzer\.js/packages/|<anonymous>$|^node:)"
)
JS_DEPENDENCY = re.compile(r"/node_modules/")
HARNESS_FUNCS = re.compile(
    r"^(LLVMFuzzerTestOneInput|LLVMFuzzerInitialize|LLVMFuzzerCustomMutator|"
    r"LLVMFuzzerCustomCrossOver|(?:[\w$.]+\.)?fuzzerTestOneInput|"
    # Jazzer.js CommonJS CLI targets; an ESM target's frame is a bare "fuzz",
    # too common a name, so only its file's name or directory marks it.
    r"module\.exports\.fuzz|exports\.fuzz|Object\.fuzz)$"
)
HARNESS_FILES = re.compile(r"(?i)(fuzzer|fuzz_?test|_fuzz|fuzz_|\.fuzz\.)")
HARNESS_DIRS = re.compile(r"(^|/)fuzz(ing)?/")
# A file right in such a directory: the harness and its helpers (a check
# in fuzz-js's fuzz/<target>.js). Not one further down: a checkout in
# ~/fuzzing/, the workspace's .seclab/fuzz/build/.
HARNESS_DIR_FILES = re.compile(r"(^|/)fuzz(ing)?/[^/]+$")

# --------------------------------------------------------------------------
# Line patterns

NATIVE_FRAME = re.compile(r"^\s*#(\d+)\s+0x[0-9a-fA-F]+\s+(?:in\s+)?(.*)$")
# A module prefix: "java.base/", or in thread dumps "java.base@21.0.1/" and "app//".
# Kotlin has functions like "read-OFDN734" (value classes) and tests like "it loads (twice)".
JAVA_FRAME = re.compile(r"^\s*at\s+((?:[\w.\-@]*/)*)([\w$]+\.[^/]*[^\s(/])\(([^()]*)\)\s*$")
JDK_MODULE = re.compile(r"(^|/)(java|jdk)\.")
JAVA_THREAD = re.compile(r'^(Thread\[|")')
# "at fn (path:line:col)", whose path may have spaces (CommonJS paths aren't
# encoded), or "at path:line:col", whose path has spaces only if absolute.
JS_FRAME = re.compile(r"^\s*at\s+(?:async\s+)?(.+?)\s+\((.+):(\d+):(\d+)\)\s*$")
JS_BARE_FRAME = re.compile(r"^\s*at\s+(?:async\s+)?(/[^()]*?|[^()\s]+?):(\d+):(\d+)\s*$")
JS_STACK_OVERFLOW = "RangeError: Maximum call stack size exceeded"
V8_OOM = re.compile(r"^FATAL ERROR: .*JavaScript heap out of memory")

SAN_ERROR = re.compile(r"==\d+==\s*ERROR:\s*(\w+Sanitizer):\s*(.*)$")
UBSAN_ERROR = re.compile(r"^(.+?:\d+(?::\d+)?):\s*runtime error:\s*(.*)$")
SAN_WARNING = re.compile(r"==\d+==\s*WARNING:\s*(MemorySanitizer|ThreadSanitizer):\s*(.*)$")
BUILD_ID = re.compile(r"\s*\(BuildId: [0-9a-fA-F]+\)$")
LIBFUZZER_ERROR = re.compile(r"==\d+==\s*ERROR:\s*libFuzzer:\s*(.*)$")
# How an exception prints itself: "<class>: <message>", "<class>", "<class>; ..."
# (the JDK's XML parser), or only a text (SnakeYAML; Google Truth for a failed check).
JAVA_THROWABLE = r"\s*(?:(?!PROPERTY:)([\w$.]+)(?:[:;]\s*|\s*$))?(.*)"
JAVA_EXCEPTION = re.compile(r"^==\s*Java Exception:" + JAVA_THROWABLE)
JAVA_ASSERT = re.compile(r"^==\s*Java Assertion Error")
JUNIT_FINDING = re.compile(r"com\.code_intelligence\.jazzer\.junit\.FuzzTestFindingException:")
# Surefire's line before a test's report, or Maven's after the last one.
JUNIT_NEXT = re.compile(r" <<< (ERROR|FAILURE)!$|^\[INFO\]")
CAUSED_BY = re.compile(r"^Caused by:(?! \[CIRCULAR REFERENCE)" + JAVA_THROWABLE)
FUZZTEST_BUG = re.compile(r"^=== BUG FOUND!")
FUZZTEST_COUNTEREXAMPLE = re.compile(r"^(.+?:\d+): Counterexample found for (\S+?)\.?$")
GTEST_FAILURE = re.compile(r"^(.+:\d+): Failure$")
JS_FINDING = re.compile(r"^==\d+==\s+(Uncaught Exception:\s*)?(.+)$")
FUZZTEST_WATCHDOG = re.compile(r"^\[!\] (Per-input timeout|RSS limit) exceeded")
ACCESS = re.compile(r"^(READ|WRITE) of size \d+")
SIGNAL_ACCESS = re.compile(r"The signal is caused by a (READ|WRITE) memory access")
# A SEGV's address. A BUS has none (or a wrong one, from old LLVM versions), but after a
# jump to a misaligned address on ARM, its pc is that address.
FAULT_ADDRESS = re.compile(r"^(?:SEGV on unknown address |BUS on .*\(pc )(0x[0-9a-fA-F]+)")
# How a failed check in the harness starts its message (fuzz-harness's properties.md).
PROPERTY = "PROPERTY: "
# How a native check stops the run after that.
CHECK_STOP = re.compile(r"(ABRT|ILL|TRAP|deadly signal|fuzz target exited)$")
# Standard C/C++ assertion failure messages printed before SIGABRT:
# glibc/libstdc++, macOS/FreeBSD, musl, OpenBSD/NetBSD/Cygwin, and libc++ hardening.
ASSERT_PATTERNS = (
    re.compile(r":\s*Assertion\s+[`'](.+)'\s+failed\.$"),
    re.compile(r"\bAssertion failed:\s*\((.+?)\),\s*(?:function\s+.+,\s*)?file\s+.+,\s*line\s+\d+\.$"),
    re.compile(r"\bAssertion failed:\s*(.+)\s+\([^():]+:\s*.+?:\s*\d+\)$"),
    re.compile(r'\bassertion\s+"(.+)"\s+failed:\s*file\s+"[^"]+",\s*line\s+\d+'),
    re.compile(r":\d+:\s*(?:libc\+\+\s+Hardening\s+)?assertion\s+(.+?)\s+failed(?::|$)"),
)

ADDRESS = re.compile(r"0x[0-9a-fA-F]+")
NUMBER = re.compile(r"(?<!\w)-?\d+\b")  # with its sign, but not the hyphen of "UTF-8" or "1-5"
QUOTED = re.compile(r"'[^']*'|\"[^\"]*\"")


def _normalize(text: str) -> str:
    text = QUOTED.sub("_", text)
    text = ADDRESS.sub("_", text)
    text = NUMBER.sub("N", text)
    return re.sub(r"\s+", " ", text).strip()


# --------------------------------------------------------------------------
# Frame parsing


def java_frame(line: str):
    """(function, location, module) of a Java stack frame, or None. A name's spaces and
    parentheses become "·": _strip_params would take them for parts of a C++ name."""
    match = JAVA_FRAME.match(line)
    return match and (re.sub(r"[ ()]", "·", match.group(2)), match.group(3), match.group(1))


def js_frame(line: str):
    """(function, `path:line`, "") of a Node stack frame, or None. ES
    modules' frames name the file by URL (file:///p/my%20pkg/x.js)."""
    match = JS_FRAME.match(line)
    if match:
        function, path, number = match.group(1), match.group(2), match.group(3)
    else:
        match = JS_BARE_FRAME.match(line)
        if not match:
            return None
        function, path, number = "<anonymous>", match.group(1), match.group(2)
    if path.startswith("file://"):
        path = urllib.parse.unquote(path[len("file://") :])
    return function, "%s:%s" % (path, number), ""


def parse_native_frame(rest: str):
    """Return (function, location, module) from the text after '#N 0x... in '."""
    rest = BUILD_ID.sub("", rest.strip())
    if rest == "(<unknown module>)":
        # A jump to an invalid address, e.g. through a null function pointer.
        return "<invalid pc>", "", ""
    module = ""
    location = ""
    match = re.search(r"(?:^|\s)\(([^()]*\+0x[0-9a-fA-F]+)\)$", rest)
    if match:
        module = match.group(1)
        rest = rest[: match.start()].strip()
    else:
        # An absolute path may have spaces; it starts at the first " /".
        match = re.search(r"\s(/.*:\d+(?::\d+)?)$", rest) or re.search(r"\s(\S+:\d+(?::\d+)?)$", rest)
        if match:
            location = match.group(1)
            rest = rest[: match.start()].strip()
        else:
            match = re.search(r"\s(\S+)$", rest)
            if match and ("/" in match.group(1) or match.group(1).endswith((".c", ".cc", ".cpp", ".h"))):
                location = match.group(1)
                rest = rest[: match.start()].strip()
    function = re.sub(r"\+0x[0-9a-fA-F]+$", "", rest).strip()
    if not function and module:
        # Unsymbolized: the module and offset identify the frame within a build.
        function = os.path.basename(module)
    return function, location, module


def native_skipped(function: str, location: str, module: str, extra) -> bool:
    if not function or function.startswith("<unknown"):
        return True
    if NATIVE_SKIP_FUNCS.search(_strip_params(function)):
        return True
    if location and NATIVE_SKIP_FILES.search(location):
        return True
    if module and NATIVE_SKIP_MODULES.search(module):
        return True
    return bool(extra and any(r.search(function) or r.search(location) for r in extra))


def collect_native_stack(lines: list, start: int) -> list:
    """Frames of the first stack at or after `start`: [(func, loc, module)]."""
    frames = []
    seen_frame = False
    for line in lines[start:]:
        match = NATIVE_FRAME.match(line)
        if match:
            if seen_frame and match.group(1) == "0":
                break
            seen_frame = True
            frames.append(parse_native_frame(match.group(2)))
        elif seen_frame and not line.strip():
            break
        elif seen_frame and line.strip().startswith(("SUMMARY", "==", "Shadow", "0x", "Indirect", "Direct")):
            break
    return frames


def native_stacks(lines: list, start: int) -> list:
    """All stacks (lists of frames) at or after `start`, in order."""
    stacks = []
    current: list = []
    for line in lines[start:]:
        match = NATIVE_FRAME.match(line)
        if match:
            if match.group(1) == "0" and current:
                stacks.append(current)
                current = []
            current.append(parse_native_frame(match.group(2)))
        elif current and not line.strip():
            stacks.append(current)
            current = []
    if current:
        stacks.append(current)
    return stacks


# --------------------------------------------------------------------------
# Report recognition


def analyze(text: str, extra_skip=None, roots=()) -> dict:
    """Return {'kind', 'frames' (all), 'top' (filtered), 'location', 'engine',
    'recursion', 'property'}."""
    # Printing a Java exception can load classes, which Jazzer logs in the middle of the report.
    lines = re.sub(r"INFO: (Instrumented|New number of) .*\n", "", text).splitlines()
    result, start = _first_report(lines, extra_skip)
    before = lines[:start]
    result["recursion"] = _recursion(result, roots)
    result["property"] = _property(result, before)
    if not result["property"]:
        expr = _assertion(result, before)
        if expr:
            result["kind"] = "%s: assert(%s)" % (result["kind"], expr)
    return result


def _first_report(lines: list, extra_skip) -> tuple:
    """The first report in `lines`, and the index of its first line."""
    for index, line in enumerate(lines):
        stripped = line.strip()

        match = JAVA_EXCEPTION.match(stripped)
        if match or JAVA_ASSERT.match(stripped):
            cls, message = (match.group(1), match.group(2)) if match else ("Java assertion error", None)
            return _java_result(_java_chain(lines, index, cls, message), extra_skip), index

        if JUNIT_FINDING.search(stripped):
            return _junit_result(lines, index, extra_skip), index

        match = SAN_ERROR.search(stripped) or SAN_WARNING.search(stripped)
        if match:
            tool, detail = match.group(1), match.group(2)
            if tool == "LeakSanitizer" and detail.startswith("detected memory leaks"):
                return _leak_result(lines, index, extra_skip), index
            kind = detail.split(" on ")[0].split(" (")[0].strip()
            for follow in lines[index + 1 : index + 4]:
                access = ACCESS.match(follow.strip())
                if access:
                    kind += " " + access.group(1)
                    break
            # Signals (SEGV, BUS): the access type, and whether it's a null dereference.
            # ASan's own hint goes by the page size, which is 16 KiB on Apple silicon.
            access = SIGNAL_ACCESS.search("\n".join(lines[index + 1 : index + 5]))
            if access:
                kind += " " + access.group(1)
            address = FAULT_ADDRESS.match(detail)
            if address and int(address.group(1), 16) < 4096:
                kind += " near null"
            prefix = {"MemorySanitizer": "msan: ", "ThreadSanitizer": "tsan: "}.get(tool, "")
            frames = collect_native_stack(lines, index + 1)
            return _result(prefix + _normalize(kind), frames, "sanitizer", extra_skip), index

        match = UBSAN_ERROR.match(stripped)
        if match:
            # Both shift checks have another text for a negative number. They stay
            # apart, since one line can have a bug of each.
            detail = re.sub(r"^(shift exponent|left shift) .*", r"invalid \1", match.group(2))
            # Quoted types and C++ names have "::"; the description ends at ": ".
            kind = "ubsan: " + _normalize(detail).split(": ")[0]
            frames = collect_native_stack(lines, index + 1)
            result = _result(kind, frames, "sanitizer", extra_skip)
            if not result["location"]:
                result["location"] = match.group(1)
            return result, index

        if V8_OOM.match(stripped):
            # V8 aborts the process itself, without a JS stack.
            return _result("out-of-memory (JS heap)", [], "jazzer.js", extra_skip), index

        match = LIBFUZZER_ERROR.search(stripped)
        if match:
            detail = match.group(1)
            if detail.startswith("timeout"):
                kind = "timeout"
            elif detail.startswith("out-of-memory (malloc"):
                kind = "out-of-memory (malloc)"
            elif detail.startswith("out-of-memory"):
                kind = "out-of-memory (rss)"
            else:
                kind = _normalize(detail.split(":")[0])
            frames = collect_native_stack(lines, index + 1)
            if not frames:
                # Jazzer and Jazzer.js print managed stacks after libFuzzer errors.
                frames = _java_fuzzing_thread(lines[index + 1 :])
                engine = "jazzer" if frames else "libfuzzer"
                if not frames:
                    frames = [f for f in (js_frame(l) for l in lines[index + 1 :]) if f]
                    engine = "jazzer.js" if frames else "libfuzzer"
                return _result(kind, frames, engine, extra_skip), index
            return _result(kind, frames, "libfuzzer", extra_skip), index

        match = JS_FINDING.match(stripped)
        if match:
            title = match.group(2).strip()
            if title.startswith(("ERROR:", "WARNING:")):
                continue
            uncaught = bool(match.group(1))
            kind = title.split(":")[0].strip() if uncaught else title
            if uncaught and title == JS_STACK_OVERFLOW:
                kind = "stack-overflow"
            frames = []
            for follow in lines[index + 1 :]:
                frame = js_frame(follow)
                if frame:
                    frames.append(frame)
                elif frames and not follow.strip():
                    break
            if frames:
                message = title.partition(": ")[2] if uncaught else ""
                return _result(kind if uncaught else _normalize(kind), frames, "jazzer.js", extra_skip, message), index
            if not uncaught and title == "Segmentation Fault":
                # A crash in native code (an addon, Node itself): Jazzer.js
                # prints only this line.
                return _result(title, [], "jazzer.js", extra_skip), index
            detail = lines[index + 1] if index + 1 < len(lines) else ""
            if uncaught or detail.startswith((" ", "\t")) and detail.strip():
                # Stackless findings: thrown strings and other non-Error values,
                # and detector reports such as prototype pollution, whose detail
                # follows on an indented line. Other "==pid== text" lines aren't.
                if uncaught:
                    kind = "Uncaught Exception: " + _normalize(title)
                else:
                    kind = title + ": " + _normalize(detail.strip().split(".")[0])
                return _result(kind, [], "jazzer.js", extra_skip), index

        if FUZZTEST_BUG.match(stripped):
            return _fuzztest_result(lines, index, extra_skip), index

    return {"kind": "no crash detected", "frames": [], "top": [], "location": "", "engine": ""}, len(lines)


def _java_fuzzing_thread(lines: list) -> list:
    """Frames of the thread that ran the input, from a dump of all threads
    (a Jazzer timeout); all frames if no thread runs Jazzer's driver."""
    threads, current = [], []
    for line in lines:
        if JAVA_THREAD.match(line) and current:
            threads.append(current)
            current = []
        frame = java_frame(line)
        if frame:
            current.append(frame)
    if current:
        threads.append(current)
    # The thread that ran the input has frames of Jazzer's driver. The one that prints the
    # dump has one, too. If that's another thread, it's the only frame there.
    driver = [frames for frames in threads if any(".jazzer.driver.FuzzTargetRunner." in f[0] for f in frames)]
    return max(driver, key=lambda frames: len(frames) > 1, default=[f for frames in threads for f in frames])


def _java_kind(cls: str, message: str) -> str:
    message = (message or "").strip().split('"')[0].strip()
    if "FuzzerSecurityIssue" in cls and message:
        first = message.splitlines()[0]
        # Jazzer's own issues for JVM errors: "Stack overflow (use '-Xss...' to reproduce)".
        if first.startswith("Stack overflow"):
            return "stack-overflow"
        if first.startswith("Out of memory"):
            return "out-of-memory"
        return first
    return "stack-overflow" if cls == "java.lang.StackOverflowError" else cls


def _java_chain(lines: list, index: int, cls: str, message) -> list:
    """The throwable at `index` and its causes: [[class, message, frames], ...],
    outermost first. Suppressed exceptions and their causes are left out."""
    chain = [[cls or "Java exception", message, []]]
    ended = False
    for line in lines[index + 1 :]:
        cause = CAUSED_BY.match(line)
        if cause and (cause.group(1) or chain[-1][2] or ended):  # or else a line of the message
            chain.append([cause.group(1) or "Java exception", cause.group(2), []])
            ended = False
            continue
        if re.match(r"^\s+(Suppressed:|\.\.\. \d+ more\s*$)", line):
            ended = True  # only suppressed exceptions and the next cause may follow
            continue
        if ended and line[:1] in (" ", "\t"):
            continue
        frame = java_frame(line)
        if frame:
            chain[-1][2].append(frame)
            continue
        if chain[-1][2] or ended or JAVA_EXCEPTION.match(line) or JUNIT_NEXT.search(line):
            break  # the trace ended, or the next report starts
        # Otherwise the message continues (a detector's description, a cause's text).
    return chain


def _java_result(chain: list, extra_skip) -> dict:
    """Bucket on the deepest cause, as Jazzer's DEDUP_TOKEN does, so distinct
    bugs behind one wrapper exception stay apart; a FuzzerSecurityIssue in the
    chain (a detector finding, Jazzer's stack overflow) wins."""
    issue = next((c for c in chain if "FuzzerSecurityIssue" in c[0]), None)
    reported = issue or chain[-1]
    cls, message, frames = reported
    kind = _java_kind(cls, message)
    if issue and kind == "stack-overflow":
        # Jazzer's trace is one turn of the recursion, so its functions recur. The
        # JVM's has more turns, or none if the stack ran out in Jazzer's own code.
        frames = 2 * frames + chain[-1][2]
    if not _project_frames(frames, "jazzer", extra_skip):
        # The cause has no stack, or only the JDK's frames and then "... 2 more":
        # the exception around it shows the project's.
        frames = next((c[2] for c in reversed(chain) if _project_frames(c[2], "jazzer", extra_skip)), frames)
    result = _result(kind, frames, "jazzer", extra_skip, message or "")
    check = next((c for c in reversed(chain) if (c[1] or "").startswith(PROPERTY)), reported)
    if check is not reported and kind != "stack-overflow":
        # A failed check that keeps the library's exception as its cause: both count.
        result.update(message=check[1], check=check[2])
    return result


def _junit_result(lines: list, index: int, extra_skip) -> dict:
    """Jazzer in JUnit mode wraps the finding in a FuzzTestFindingException."""
    chain = _java_chain(lines, index, "FuzzTestFindingException", None)
    if len(chain) == 1:
        return _result("FuzzTestFindingException", [], "jazzer", extra_skip)
    return _java_result(chain[1:], extra_skip)


def _fuzztest_result(lines: list, index: int, extra_skip) -> dict:
    """FuzzTest prints its report before the stack of a signal (an abort, a
    failed assert) and after the message of its watchdog, which aborts from
    its own thread, so the stack that follows a watchdog message isn't the
    input's."""
    for line in lines[max(0, index - 40) : index]:
        watchdog = FUZZTEST_WATCHDOG.match(line.strip())
        if watchdog:
            result = _fuzztest_bug_result(lines, index)
            result["kind"] = "timeout" if watchdog.group(1) == "Per-input timeout" else "out-of-memory (rss)"
            return result
    after, _start = _first_report(lines[index + 1 :], extra_skip)
    if after["kind"] not in ("no crash detected", "fuzztest failure"):
        return after
    return _fuzztest_bug_result(lines, index)


def _fuzztest_bug_result(lines: list, index: int) -> dict:
    """A FuzzTest property failure: no stack, so use the failing check's location."""
    test, location = "", ""
    for line in lines[max(0, index - 40) : index]:
        failure = GTEST_FAILURE.match(line.strip())
        if failure:
            location = failure.group(1)
    for line in lines[index + 1 : index + 6]:
        found = FUZZTEST_COUNTEREXAMPLE.match(line.strip())
        if found:
            test = found.group(2)
            location = location or found.group(1)
            break
    # The file name alone: checkouts differ between runs. No line: as frames
    # elsewhere name functions, a line shift or a second failing check without
    # a PROPERTY line stays in the bucket; the location keeps it.
    path = re.sub(r":\d+$", "", location)
    top = [("%s@%s" % (test or "<fuzz test>", os.path.basename(path)), location, "")]
    return {"kind": "fuzztest failure", "frames": top, "top": top, "location": location, "engine": "fuzztest"}


def _keep(frame: tuple, engine: str, extra_skip, dependencies: bool = False) -> bool:
    function, location, module = frame
    if engine == "jazzer":
        if JAVA_SKIP.search(function) or JDK_MODULE.search(module):
            return False
        return not (extra_skip and any(r.search(function) for r in extra_skip))
    if engine == "jazzer.js":
        if not location or JS_SKIP.search(location):
            return False
        if not dependencies and JS_DEPENDENCY.search(location):
            return False
        return not (extra_skip and any(r.search(function) or r.search(location) for r in extra_skip))
    return not native_skipped(function, location, module, extra_skip)


def _entry_point(function: str, engine: str) -> bool:
    """A fuzz entry point; for native code also main(), the entry point of an
    AFL++ native harness (or of the engine's driver, whose frames are skipped)."""
    name = _strip_params(function)
    return bool(HARNESS_FUNCS.match(name)) or name == "main" and engine not in ("jazzer", "jazzer.js")


def is_harness_frame(frame: tuple, engine: str = "") -> bool:
    function, location, _module = frame
    # Kotlin's conventions allow spaces ("·", see java_frame) only in the names of tests.
    if _entry_point(function, engine) or engine == "jazzer" and "·" in function:
        return True
    path = location.rsplit(":", 2)[0] if location else ""
    if HARNESS_DIR_FILES.search(path) or function == "fuzz" and HARNESS_DIRS.search(path):
        return True
    if not path and "." in function:
        # Java frames: the class's simple name stands in for the file.
        path = function.rsplit(".", 1)[0].rsplit(".", 1)[-1]
    return bool(path) and bool(HARNESS_FILES.search(os.path.basename(path)))


def _project_frames(frames: list, engine: str, extra_skip) -> list:
    if engine not in ("jazzer", "jazzer.js"):
        # Frames below the fuzz entry point are the engine's driver (libFuzzer,
        # AFL++'s libAFLDriver, libc); stacks list the innermost frame first.
        for index, frame in enumerate(frames):
            if _entry_point(frame[0], engine):
                frames = frames[: index + 1]
                break
    kept = [f for f in frames if _keep(f, engine, extra_skip)]
    if engine == "jazzer.js" and not [f for f in kept if not is_harness_frame(f, engine)]:
        # Nothing outside the harness: the fuzzed code is a dependency.
        kept = [f for f in frames if _keep(f, engine, extra_skip, dependencies=True)]
    project = [f for f in kept if not is_harness_frame(f, engine)]
    return project or kept


def _result(kind: str, frames: list, engine: str, extra_skip, message: str = "") -> dict:
    kept = _project_frames(frames, engine, extra_skip)
    return {"kind": kind, "frames": frames, "top": kept, "location": _first_location(kept), "engine": engine,
            "message": message}


def _first_location(frames: list) -> str:
    return next((frame[1] for frame in frames if frame[1]), "")


def _assertion(result: dict, before: list) -> str:
    """A C/C++ assertion expression printed before an ABRT/deadly signal,
    kept unnormalized because assert() prints the compile-time expression."""
    if result["engine"] not in ("sanitizer", "libfuzzer") or result["kind"] not in ("ABRT", "deadly signal"):
        return ""
    for line in reversed(before[-120:]):
        stripped = line.strip()
        for pattern in ASSERT_PATTERNS:
            match = pattern.search(stripped)
            if match:
                expr = re.sub(r"\s+", " ", match.group(1)).strip()
                if expr:
                    return expr
    return ""


def _property(result: dict, before: list) -> tuple:
    """The signature's names for a failed check in the harness: its PROPERTY text
    with the file it failed in, then the functions of its cause or of other code,
    such as a library that called the harness back. () for another crash."""
    kind, engine, text = result["kind"], result["engine"], ""
    if engine in ("jazzer", "jazzer.js"):
        text = result["message"]
    elif kind == "fuzztest failure" or CHECK_STOP.search(kind) and not any(map(GTEST_FAILURE.match, before)):
        # A failed EXPECT_* doesn't stop a FuzzTest: a crash after it is another bug.
        # The engine's lines after the report's first may echo the input.
        text = next((line for line in before if line.startswith(PROPERTY)), "")
    # Assertions append their values: " ==> expected: <a> but was: <b>" (JUnit 5),
    # " expected:<a> but was:<b>" (JUnit 4), " expected [a] but found [b]" (TestNG).
    text = _normalize(re.split(r" ==> | expected(?::| \[)", text)[0])
    if not text.startswith(PROPERTY):
        return ()
    # The innermost frame's file, even if --ignore skips the harness.
    frames = result.get("check", result["frames"])
    path = next((_call(f)[1] for f in frames if _keep(f, engine, None)), "")
    if "." in path:  # not Java's "Unknown Source"
        text += " (%s)" % os.path.basename(path)
    if "check" in result:  # its cause's functions count as in any other crash
        return (text, *(_call(f)[0] for f in result["top"]))
    others = [_call(f) for f in result["top"] if not is_harness_frame(f, engine)]
    # Unsymbolized frames have no file, so none of them counts.
    return (text, *(function for function, file in others if file != path))


def _leak_result(lines: list, index: int, extra_skip) -> dict:
    stacks = native_stacks(lines, index + 1)
    for stack in stacks:
        kept = _project_frames(stack, "sanitizer", extra_skip)
        if kept:
            return {
                "kind": "leak",
                "frames": stack,
                "top": kept,
                "location": _first_location(kept),
                "engine": "sanitizer",
            }
    frames = stacks[0] if stacks else []
    engine = any(ENGINE_FRAME.search(f[0]) or ENGINE_FRAME.search(f[1]) for stack in stacks for f in stack)
    return {
        "kind": "leak in fuzzer runtime (not a target bug)" if engine else "leak (origin unknown)",
        "frames": frames,
        "top": [],
        "location": "",
        "engine": "sanitizer",
    }


# --------------------------------------------------------------------------
# Bucketing


CXX_QUALIFIERS = re.compile(r"(\s+(const|volatile|noexcept|&&?))+$")


def _strip_return_type(name: str) -> str:
    """`std::__1::optional<int> parse_items<int>` -> `parse_items<int>`: the
    last word outside brackets, unless the name is an operator."""
    depth, start = 0, 0
    for index, char in enumerate(name):
        if char in "<([":
            depth += 1
        elif char in ">)]":
            depth -= 1
        elif char == " " and depth == 0 and not name[:index].endswith("operator"):
            start = index + 1
    return name[start:]


def _strip_params(function: str) -> str:
    """Drop a trailing parameter list, qualifiers and a leading return type,
    keeping names like `(anonymous namespace)::f` and `operator()` intact."""
    name = CXX_QUALIFIERS.sub("", function.strip())
    if not name.endswith(")"):
        return _strip_return_type(name)
    depth = 0
    for index in range(len(name) - 1, -1, -1):
        if name[index] == ")":
            depth += 1
        elif name[index] == "(":
            depth -= 1
            if depth == 0:
                head = name[:index].rstrip()
                if not head or head.endswith(("operator", "::")):
                    return _strip_return_type(name)
                return _strip_return_type(head)
    return _strip_return_type(name)


def _call(frame: tuple, roots=()) -> tuple:
    """(function, file) of a frame, without the line."""
    function, location, _module = frame
    return _strip_params(function) or function, re.sub(r":\d+$", "", normalize_location(location, roots))


def _recursion(result: dict, roots=()) -> set:
    """The functions that recur in a stack overflow's stack, each with its file:
    where the stack runs out varies with the input, the recursion doesn't."""
    engine = result["engine"]
    if "stack-overflow" not in result["kind"]:
        return set()
    if engine != "jazzer" and any(_entry_point(frame[0], engine) for frame in result["frames"]):
        # The stack isn't deep: a large frame filled it, such as an array sized
        # by the input. Java has no such frames.
        return set()
    harness = [frame for frame in result["frames"] if is_harness_frame(frame, engine)]
    for frames in (result["top"] or result["frames"], harness):
        # Whole frames, with the line: an overload that calls another isn't a recursion.
        counts = collections.Counter(frames)
        recurring = {_call(frame, roots) for frame in frames if counts[frame] > 1}
        if recurring:
            return recurring
    return set()


def join_recursions(results: list) -> None:
    """A parser recurs through parse_array for nested arrays and through
    parse_object for nested objects, but both stacks have its parse_value:
    stacks that share a recurring function are one recursion. Give each stack
    overflow the functions of its whole recursion."""
    whole: dict = {}  # each function's recursion
    for result in results:
        calls = result["recursion"].union(*(whole.get(call, ()) for call in result["recursion"]))
        whole.update(dict.fromkeys(calls, calls))
    for result in results:
        result["recursion"] = set().union(*(whole[call] for call in result["recursion"]))


def normalize_location(location: str, roots=()) -> str:
    """`path:line` without the column, relative to the first matching root."""
    if not location:
        return ""
    match = re.match(r"^(.*?):(\d+)(?::\d+)?$", location)
    path, line = (match.group(1), match.group(2)) if match else (location, "")
    path = path.replace("\\", "/")
    for root in roots:
        root = root.rstrip("/")
        if root and path.startswith(root + "/"):
            path = path[len(root) + 1 :]
            break
    return "%s:%s" % (path, line) if line else path


def signature(result: dict, depth: int, roots=()) -> tuple:
    if result["property"]:
        return (result["kind"],) + result["property"][: depth + 1]
    if result["recursion"]:
        return (result["kind"],) + tuple(sorted({function for function, _file in result["recursion"]}))
    top = result["top"]
    if result["kind"] == "timeout" and top:
        # Where the alarm fired varies; the frame next to the harness doesn't.
        top = top[-1:]
    names = [_strip_params(function) or function for function, _loc, _mod in top[:depth]]
    if not names and result["location"]:
        names = [normalize_location(result["location"], roots)]
    return (result["kind"],) + tuple(names)


def fingerprint(result: dict, roots=()) -> str:
    """The second fingerprint: the crash location. For a timeout the innermost
    function, and for a stack overflow the recurring ones, with their files:
    the line varies with the alarm and with the depth."""
    calls = result["recursion"]
    if result["kind"] == "timeout" and result["engine"] != "fuzztest":
        calls = [_call(frame, roots) for frame in result["top"][:1]]
    if not calls:
        return normalize_location(result["location"], roots)
    functions = " > ".join(sorted({function for function, _file in calls}))
    files = ", ".join(sorted({file for _function, file in calls if file}))
    return "%s in %s" % (functions, files) if files else functions


def bucket_id(sig: tuple) -> str:
    return hashlib.sha1("|".join(sig).encode("utf-8")).hexdigest()[:8]


def iter_logs(paths: list):
    for path in paths:
        if os.path.isdir(path):
            for dirpath, dirnames, filenames in os.walk(path):
                dirnames.sort()
                for filename in sorted(filenames):
                    if filename.startswith("."):
                        continue
                    yield os.path.join(dirpath, filename)
        else:
            yield path


def read_text(path: str):
    with open(path, "rb") as handle:
        data = handle.read()
    name = os.path.basename(path)
    if name != "log" and not name.endswith((".log", ".txt")) and b"\x00" in data[:4096]:
        return None  # binary file, e.g. a crash input
    # Targets print NUL bytes anywhere in their output.
    return data.replace(b"\x00", b"").decode("utf-8", errors="replace")


def build_buckets(paths: list, depth: int, extra_skip, roots=()) -> tuple:
    buckets: dict = {}
    skipped = []
    results = []
    for path in iter_logs(paths):
        text = read_text(path)
        if text is None:
            skipped.append(path)
            continue
        result = analyze(text, extra_skip, roots)
        results.append((path, result, fingerprint(result, roots)))
    join_recursions([result for _path, result, _location in results])
    for path, result, location in results:
        sig = signature(result, depth, roots)
        key = bucket_id(sig)
        entry = buckets.setdefault(
            key,
            {
                "bucket": key,
                "kind": result["kind"],
                "frames": list(sig[1:]),
                "location": location,
                "locations": {},
                "engine": result["engine"],
                "logs": [],
            },
        )
        entry["logs"].append(path)
        if result["recursion"]:
            entry["recursion"] = True
        if location:
            entry["locations"][location] = entry["locations"].get(location, 0) + 1
        if any(UNSYMBOLIZED.search(f) for f in sig[1:]) or (
            result["property"] and any(UNSYMBOLIZED.search(f[0]) for f in result["top"])
        ):
            entry["unsymbolized"] = True
    ordered = sorted(
        buckets.values(),
        key=lambda b: (b["kind"] == "no crash detected", "fuzzer runtime" in b["kind"], -len(b["logs"]), b["kind"]),
    )
    return ordered, skipped


def example_name(path: str) -> str:
    """A log's file name, or its run id for launcher logs (runs/<id>/copy-<i>/log)."""
    name = os.path.basename(path)
    if name != "log":
        return name
    copy_dir = os.path.dirname(path)
    run_id = os.path.basename(os.path.dirname(copy_dir))
    copy = os.path.basename(copy_dir)
    if not run_id:
        return name
    return run_id if copy in ("copy-0", "") else "%s/%s" % (run_id, copy)


def _locations_text(entry: dict) -> str:
    locations = entry["locations"]
    if not locations:
        return "-"
    if len(locations) == 1:
        return next(iter(locations))
    ordered = sorted(locations.items(), key=lambda item: (-item[1], item[0]))
    return "; ".join("%s (%d)" % item for item in ordered)


def print_markdown(buckets: list, skipped: list, show: int) -> None:
    total = sum(len(b["logs"]) for b in buckets)
    print("## Crash buckets: %d logs in %d buckets" % (total, len(buckets)))
    print()
    print("| Bucket | Kind | Top frames | Crash locations | Logs | Examples |")
    print("|---|---|---|---|---|---|")
    for entry in buckets:
        frames = " > ".join(entry["frames"]) or "-"
        examples = ", ".join(example_name(p) for p in entry["logs"][:show])
        if len(entry["logs"]) > show:
            examples += ", ..."
        print(
            "| %s | %s | %s | %s | %d | %s |"
            % (
                entry["bucket"],
                entry["kind"].replace("|", "\\|"),
                frames.replace("|", "\\|"),
                _locations_text(entry).replace("|", "\\|"),
                len(entry["logs"]),
                examples,
            )
        )
    notes = []
    if any(len(b["locations"]) > 1 and b["kind"] != "timeout" for b in buckets):
        notes.append(
            "A bucket with several crash locations may hold distinct bugs, or one bug "
            "seen in builds whose lines shifted: compare the locations in triage."
        )
    if any(len(b["locations"]) > 1 and b["kind"] == "timeout" for b in buckets):
        notes.append(
            "A timeout bucket groups hangs by the frame next to the harness and lists the "
            "innermost function of each: several functions may be distinct hangs; check each one's loop."
        )
    if any(b.get("recursion") for b in buckets):
        notes.append(
            "Stack overflows that share a recurring function are one bucket, named by all functions that "
            "recur. A known stack-overflow bucket with one of these functions is likely the same bug, even "
            "if its ID differs. If all they share is a general function, such as forEach, they may be distinct bugs."
        )
    if any(not b["frames"] and not b["locations"] and len(b["logs"]) > 1 and b["kind"] != "no crash detected"
           and "fuzzer runtime" not in b["kind"] for b in buckets):
        notes.append(
            "A bucket without frames or locations groups by kind alone (Jazzer.js prints no stack "
            "for a timeout, a V8 heap OOM or a crash in native code): its logs may be distinct bugs; "
            "fuzz-js's triage.md names a hang's loop."
        )
    if any(b["kind"] == "no crash detected" for b in buckets):
        notes.append(
            "'no crash detected': the log has no recognized report; the input may not "
            "reproduce (State non-reproducible), or the log was cut off."
        )
    if any("fuzzer runtime" in b["kind"] for b in buckets):
        notes.append(
            "'leak in fuzzer runtime': every leaked allocation comes from the fuzzing engine "
            "(e.g. libFuzzer's RSS thread on macOS). Not a target bug; replay with "
            "-rss_limit_mb=0 to avoid it."
        )
    if any(b.get("unsymbolized") or any(UNSYMBOLIZED.search(f) for f in b["frames"]) for b in buckets):
        notes.append(
            "Frames like `binary+0x1a2b` are unsymbolized (module and offset; stable only within one "
            "build): replay with llvm-symbolizer on PATH and symbolize=1 for names and locations."
        )
    if skipped:
        notes.append("Skipped %d binary files (crash inputs, not logs)." % len(skipped))
    if notes:
        print()
        for note in notes:
            print("- " + note)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="crash_buckets.py",
        description="Group crash logs by crash type and top frames.",
    )
    parser.add_argument("paths", nargs="+", help="log files or directories of logs")
    parser.add_argument("--frames", type=int, default=3, help="frames in the signature (default 3)")
    parser.add_argument(
        "--ignore",
        action="append",
        default=[],
        metavar="REGEX",
        help="also skip frames whose function or location matches (repeatable)",
    )
    parser.add_argument(
        "--root",
        action="append",
        default=[],
        metavar="DIR",
        help="tree root to strip from crash locations, e.g. the checkout and its worktrees (repeatable)",
    )
    parser.add_argument("--json", action="store_true", help="print JSON instead of Markdown")
    parser.add_argument("--examples", type=int, default=3, help="example logs listed per bucket")
    args = parser.parse_args(argv)
    try:
        extra = [re.compile(pattern) for pattern in args.ignore]
    except re.error as error:
        print("error: invalid --ignore pattern: %s" % error, file=sys.stderr)
        return 2
    missing = [p for p in args.paths if not os.path.exists(p)]
    if missing:
        print("error: not found: %s" % ", ".join(missing), file=sys.stderr)
        return 1
    roots = {os.path.abspath(r) for r in args.root} | {os.path.realpath(r) for r in args.root} | set(args.root)
    roots = sorted(roots, key=len, reverse=True)
    buckets, skipped = build_buckets(args.paths, args.frames, extra, roots)
    if args.json:
        json.dump({"buckets": buckets, "skipped": skipped}, sys.stdout, indent=2)
        print()
    else:
        print_markdown(buckets, skipped, args.examples)
    return 0


if __name__ == "__main__":
    sys.exit(main())
