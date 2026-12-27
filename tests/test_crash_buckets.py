"""Tests for skills/fuzzing/fuzz-campaign/scripts/crash_buckets.py.

Fixtures in tests/fixtures/crashes/native are real libFuzzer + ASan/UBSan
logs captured on macOS with Homebrew LLVM, and java/ holds real Jazzer 0.30.0
JUnit-mode logs from Maven, plus java/standalone-chain, a standalone Jazzer
0.30.0 run (JDK 21, macOS, 2026-10-30) of a target that wraps an
ArrayIndexOutOfBoundsException in an IllegalStateException. The linux/
fixtures not named as captured below (abort-buildid, msan, oom, segv, uaf)
are reconstructed from OSS-Fuzz reports on x86_64, including the
"(BuildId: ...)" suffix and module-only frames that glibc without debug
info gives there, which the aarch64 CI image doesn't reproduce; real logs
of these kinds parsed the same in the release review; js/
follows the format printed by Jazzer.js; fuzztest/ is
reconstructed from FuzzTest's report format strings (runtime.cc), except
fuzztest/abort.log (a failed assert), timeout.log and rss-limit.log (its
watchdog), real output of FuzzTest 2026-06-29 with ASan and clang-20 on
Ubuntu 24.04, from the c-fuzztest scenario's toy. stack-overflow/ is real
libFuzzer + ASan output (Homebrew LLVM, macOS arm64) of a recursive
descent parser (parse_value -> parse_array or parse_object -> parse_value)
on deeply nested inputs; array-1..3 run out of stack in different frames.
Real output captured on 2026-10-27 (macOS arm64): js/prototype-pollution,
js/throw-string, js/throw-object and js/cjs-harness from Jazzer.js 4.0.0
CLI targets;
js/esm-file-url from a Jazzer.js 4.0.0 ES module target on Node 26, in a
directory with a space (captured 2026-10-28; the directory's prefix is
replaced with /work);
js/segfault from a Jazzer.js 4.0.0 CLI target on Node 26 that sends itself
SIGSEGV, as a crash in native code does (captured 2026-10-28; Jazzer.js
prints one line, without a stack, and exits 139); js/space-path-1 and -2
(two functions throwing the same TypeError) and js/overflow-array and
-object (a recursive descent parser on deeply nested input) from a
Jazzer.js 4.0.0 CommonJS CLI target on Node 26 in a directory with a space
(captured 2026-10-28; the directory's prefix is replaced with /work/my pkg);
java/timeout-jdk21 from Jazzer 0.30.0 on JDK 21.0.12 (a thread dump with
"app//" and "java.base@..." frames); cxx/ from a libFuzzer + ASan harness
built with Homebrew LLVM (demangled template names with return types).
Real output captured on 2026-10-29 from a toy library (lib.c, a libFuzzer
harness and a main() harness) in a directory with a space: linux/*.log
named below with clang 20 in the CI image (Ubuntu 24.04, aarch64; the
directory is "/work/my lab"), native/ ones with Homebrew LLVM 23 and
llvm-symbolizer on macOS (the directory's prefix is replaced with
"/Users/me/src/my lab"): linux/ and native/spaced-path, linux/main-harness
(the main() harness), linux/memcmp (an intercepted memcmp; Ubuntu's ASan
runtime has no debug info). native/uncaught-exception: an uncaught C++
exception, Homebrew LLVM 23 on macOS (2026-10-29). linux/unsymbolized-*:
the same toy with symbolize=0. linux/null-call: a call through a null
function pointer, built without UBSan (its function check reads before the
pointer); linux/wild-read; native/null-write; cxx/ubsan-function and
-vptr (Linux, the UBSan checks of fuzz-c-cpp's build.md). js/heap-oom: a
Jazzer.js 4.0.0 CLI target on Node 26 with --max-old-space-size=64
(macOS, 2026-10-29; the directory's prefix is replaced with /work/toy);
js/esm-dependency the same way, an ES module target in fuzz/ whose
dependency throws; js/timeout and js/timeout-jest, a hang (the ReDoS toy
fuzz/trim.js) as a CLI target and as a Jest fuzz test in fuzzing mode;
linux/timeout-1 and -2, two loops under one caller.
Real output captured on 2026-12-04 (macOS arm64) of toys whose two checks
fail through one helper, each starting its message with a PROPERTY line:
native/property-1 and -2 (libFuzzer, Homebrew LLVM 23; ASan leaves abort()
to libFuzzer's "deadly signal" on macOS) and native/property-abrt-1 (the
same with ASan's handle_abort=1: "ABRT", as on Linux); js/property-1 and -2
(a Jazzer.js 4.0.0 CLI target on Node 26) and js/property-jest-1 and -2 (a
Jest 29.7 fuzz test in regression mode), the directory's prefix replaced
with /work/toy; java/property-1 and -2 (an AssertionError) and
java/property-junit-assert (JUnit 5's assertEquals with a message), each one
finding's excerpt of a Jazzer 0.30.0 JUnit run under Maven on Zulu JDK 21.
Real output captured on 2026-12-26 (macOS arm64, Jazzer 0.30.0, Zulu JDK 21)
of a recursive descent parser (value -> array or object -> value) on one
random nesting of both: java/overflow-1 and -2 (standalone) and
java/overflow-junit (the finding's excerpt of a JUnit run under Maven).
-XX:MaxJavaStackTraceDepth=40, or 43 for -2, instead of 1024, keeps them short
and cuts the stack at different functions. linux/property-callback, the same
day in the CI image (Ubuntu 24.04, aarch64, clang 20): expat 2.11.0 calls the
harness's handler, whose check fails; clang merged its two checks' abort()
calls, so the frame has no line. java/property-cause, the same day (macOS
arm64, Jazzer 0.30.0, Zulu JDK 21): the finding's excerpt of a JUnit run under
Maven whose check, JUnit 5's assertDoesNotThrow, keeps org.json's exception as
its cause. java/no-class (MVEL 2.6.0, standalone) and java/no-class-junit
(SnakeYAML 2.2, JUnit under Maven), made the same way: one finding's excerpt.
"""

import contextlib
import importlib.util
import io
import json
import os
import re
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "skills", "fuzzing", "fuzz-campaign", "scripts", "crash_buckets.py")
FIX = os.path.join(ROOT, "tests", "fixtures", "crashes")


def load_module():
    spec = importlib.util.spec_from_file_location("crash_buckets", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


cb = load_module()


def analyze_fixture(*parts):
    with open(os.path.join(FIX, *parts), encoding="utf-8") as handle:
        return cb.analyze(handle.read())


def names(result):
    return [frame[0] for frame in result["top"]]


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cb.main(list(argv))
    return code, out.getvalue(), err.getvalue()


class NativeTests(unittest.TestCase):
    def test_stack_overflow_skips_interceptor(self):
        result = analyze_fixture("native", "stack.log")
        self.assertEqual(result["kind"], "stack-buffer-overflow WRITE")
        self.assertEqual(names(result), ["copy_field", "parse_record"])
        self.assertEqual(result["location"], "lib.c:7")

    def test_heap_overflow(self):
        result = analyze_fixture("native", "heap.log")
        self.assertEqual(result["kind"], "heap-buffer-overflow READ")
        self.assertEqual(names(result)[0], "parse_record")

    def test_ubsan(self):
        result = analyze_fixture("native", "ubsan.log")
        self.assertEqual(result["kind"], "ubsan: signed integer overflow")
        self.assertEqual(names(result)[0], "parse_record")

    def test_ubsan_kinds_dont_depend_on_the_sign(self):
        for kind, details in {
            "ubsan: index N out of bounds for type _": (
                "index -1 out of bounds for type 'int[4]'",
                "index 7 out of bounds for type 'int[4]'",
            ),
            "ubsan: invalid shift exponent": (
                "shift exponent -1 is negative",
                "shift exponent 40 is too large for 32-bit type 'int'",
            ),
            "ubsan: invalid left shift": (
                "left shift of negative value -5",
                "left shift of 512 by 22 places cannot be represented in type 'int'",
            ),
        }.items():
            for detail in details:
                self.assertEqual(cb.analyze("/p/a.c:10:7: runtime error: %s\n" % detail)["kind"], kind)

    def test_timeout_skips_alarm_frames(self):
        result = analyze_fixture("native", "timeout.log")
        self.assertEqual(result["kind"], "timeout")
        self.assertEqual(names(result)[0], "parse_record")

    def test_leak_from_fuzzer_runtime(self):
        result = analyze_fixture("native", "leak.log")
        self.assertEqual(result["kind"], "leak in fuzzer runtime (not a target bug)")
        self.assertEqual(result["top"], [])

    def test_real_leak(self):
        text = (
            "==1==ERROR: LeakSanitizer: detected memory leaks\n\n"
            "Direct leak of 32 byte(s) in 1 object(s) allocated from:\n"
            "    #0 0x1 in malloc /src/llvm-project/compiler-rt/lib/asan/asan_malloc_linux.cpp:69:3\n"
            "    #1 0x2 in make_node /src/proj/tree.c:10:12\n"
            "    #2 0x3 in LLVMFuzzerTestOneInput /src/proj/fuzz.c:5:3\n\n"
            "SUMMARY: AddressSanitizer: 32 byte(s) leaked in 1 allocation(s).\n"
        )
        result = cb.analyze(text)
        self.assertEqual(result["kind"], "leak")
        self.assertEqual(names(result), ["make_node"])

    def test_no_crash(self):
        result = analyze_fixture("native", "none.log")
        self.assertEqual(result["kind"], "no crash detected")


class LinuxFormatTests(unittest.TestCase):
    def test_line_and_column_locations(self):
        result = analyze_fixture("linux", "uaf-1.log")
        self.assertEqual(result["kind"], "heap-use-after-free READ")
        self.assertEqual(names(result), ["png_read_chunk", "png_read_info"])
        self.assertEqual(result["location"], "/src/libpng/pngread.c:120:7")

    def test_unsymbolized_module_frame(self):
        result = analyze_fixture("linux", "segv.log")
        self.assertEqual(result["kind"], "SEGV READ near null")
        self.assertEqual(names(result)[0], "tiff_dir_entry")
        # The location comes from the first frame that has one.
        self.assertEqual(result["location"], "/src/libtiff/libtiff/tif_dirread.c:4100:12")

    def test_a_call_through_a_null_pointer(self):
        # pc 0: "(<unknown module>)"; the unwinder lost the callers.
        result = analyze_fixture("linux", "null-call.log")
        self.assertEqual(result["kind"], "SEGV READ near null")
        self.assertEqual(names(result), ["<invalid pc>"])
        self.assertEqual(result["location"], "")

    def test_segv_access_type_and_address(self):
        self.assertEqual(analyze_fixture("linux", "wild-read.log")["kind"], "SEGV READ")
        with open(os.path.join(FIX, "native", "null-write.log"), encoding="utf-8") as handle:
            text = handle.read()
        # ASan's hint in it covers 16 KiB on Apple silicon.
        for address, kind in (("0x000000000008", "SEGV WRITE near null"), ("0x000000000fff", "SEGV WRITE near null"),
                              ("0x000000001000", "SEGV WRITE")):
            self.assertEqual(cb.analyze(text.replace("0x000000000008", address))["kind"], kind)
        # A jump to a misaligned address on ARM, and a wild access on x86-64, for which LLVM 11 prints 0.
        for address, kind in (("(pc 0x000000000003", "BUS near null"), ("(pc 0x000000001001", "BUS"), ("0x000000000000 (pc 0x55d0c8a14e3d", "BUS")):
            text = "==9==ERROR: AddressSanitizer: BUS on unknown address %s bp 0x7ffd8d5e1c30 sp 0x7ffd8d5e1c10 T0)\n" % address
            self.assertEqual(cb.analyze(text)["kind"], kind)

    def test_a_signal_in_a_build_without_asan(self):
        # Every sanitizer's runtime reports it in the same form. libFuzzer brings UBSan's.
        with open(os.path.join(FIX, "linux", "wild-read.log"), encoding="utf-8") as handle:
            text = handle.read()
        for tool in ("UndefinedBehaviorSanitizer", "LeakSanitizer"):
            self.assertEqual(cb.analyze(text.replace("AddressSanitizer", tool)), cb.analyze(text))

    def test_oom_skips_engine_and_malloc(self):
        result = analyze_fixture("linux", "oom.log")
        self.assertEqual(result["kind"], "out-of-memory (malloc)")
        self.assertEqual(names(result)[0], "xmlBufCreateSize")


class LinuxBuildIdTests(unittest.TestCase):
    def test_build_id_and_module_only_frames_are_skipped(self):
        result = analyze_fixture("linux", "abort-buildid-1.log")
        self.assertEqual(result["kind"], "ABRT")
        self.assertEqual(names(result), ["parse_record", "parse"])
        self.assertEqual(result["location"], "/src/proj/parse.c:12:3")

    def test_different_assertions_get_different_buckets(self):
        first = cb.signature(analyze_fixture("linux", "abort-buildid-1.log"), 3)
        second = cb.signature(analyze_fixture("linux", "abort-buildid-2.log"), 3)
        self.assertNotEqual(first, second)

    def test_memory_sanitizer_warning(self):
        result = analyze_fixture("linux", "msan.log")
        self.assertEqual(result["kind"], "msan: use-of-uninitialized-value")
        self.assertEqual(names(result), ["parse_header"])


class SpacedPathTests(unittest.TestCase):
    def test_native_frames(self):
        for platform, root in (("linux", "/work/my lab"), ("native", "/Users/me/src/my lab")):
            result = analyze_fixture(platform, "spaced-path.log")
            self.assertEqual(names(result), ["read_first", "dispatch"])
            self.assertEqual(cb.normalize_location(result["location"], [root]), "src/lib.c:18")

    def test_ubsan_and_fuzztest_lines(self):
        result = cb.analyze("/p/my lab/src/a.c:10:7: runtime error: signed integer overflow: 1 + 2147483647\n")
        self.assertEqual(result["kind"], "ubsan: signed integer overflow")
        self.assertEqual(result["location"], "/p/my lab/src/a.c:10:7")
        text = "=== BUG FOUND!\n\n/p/my lab/parser_fuzz_test.cc:31: Counterexample found for ParserTest.RoundTrips.\n"
        self.assertEqual(names(cb.analyze(text)), ["ParserTest.RoundTrips@parser_fuzz_test.cc"])


class FrameFilterTests(unittest.TestCase):
    def test_a_main_harness_buckets_like_libfuzzer(self):
        # The same bug through main() (an AFL++ native harness) and through LLVMFuzzerTestOneInput.
        main = cb.signature(analyze_fixture("linux", "main-harness.log"), 3)
        self.assertEqual(main, ("heap-buffer-overflow READ", "read_first", "dispatch"))
        self.assertEqual(main, cb.signature(analyze_fixture("linux", "spaced-path.log"), 3))

    def test_interceptors_without_debug_info(self):
        result = analyze_fixture("linux", "memcmp.log")
        self.assertEqual(names(result), ["compare_tag", "dispatch"])

    def test_system_libraries(self):
        # macOS: an uncaught C++ exception goes through libobjc's terminate handler.
        result = analyze_fixture("native", "uncaught-exception.log")
        self.assertEqual(cb.signature(result, 3), ("ABRT", "config::parse_value"))
        self.assertEqual(result["location"], "config.cc:7")
        self.assertTrue(cb.native_skipped("f", "", "/usr/lib/x86_64-linux-gnu/libz.so.1+0x1234", None))
        self.assertTrue(cb.native_skipped("f", "", "/System/Library/Frameworks/CoreFoundation+0x10", None))
        self.assertTrue(cb.native_skipped("start", "", "dyld:arm64e+0x31d78", None))


class UnsymbolizedTests(unittest.TestCase):
    def test_frames_are_module_and_offset(self):
        first = analyze_fixture("linux", "unsymbolized-heap-1.log")
        second = analyze_fixture("linux", "unsymbolized-heap-2.log")
        self.assertEqual(names(first)[:2], ["fuzz_lib+0x156c48", "fuzz_lib+0x156d78"])
        self.assertNotEqual(cb.signature(first, 3), cb.signature(second, 3))
        self.assertTrue(cb.native_skipped("linux-vdso.so.1+0x7fc", "", "linux-vdso.so.1+0x7fc", None))

    def test_a_leak_is_the_runtimes_only_with_engine_frames(self):
        result = analyze_fixture("linux", "unsymbolized-leak.log")
        self.assertEqual(result["kind"], "leak")
        self.assertEqual(names(result)[0], "fuzz_lib+0x1135b4")
        text = (
            "==1==ERROR: LeakSanitizer: detected memory leaks\n\n"
            "Direct leak of 8 byte(s) in 1 object(s) allocated from:\n"
            "    #0 0x1 in malloc (/lib/x86_64-linux-gnu/libc.so.6+0x1)\n"
            "    #1 0x2 in strdup (/lib/x86_64-linux-gnu/libc.so.6+0x2)\n\n"
        )
        self.assertEqual(cb.analyze(text)["kind"], "leak (origin unknown)")

    def test_the_output_says_to_symbolize(self):
        _, out, _ = run(os.path.join(FIX, "linux", "unsymbolized-leak.log"))
        self.assertIn("llvm-symbolizer", out)
        _, out, _ = run(os.path.join(FIX, "linux", "uaf-1.log"))
        self.assertNotIn("llvm-symbolizer", out)


class SignatureTests(unittest.TestCase):
    def test_harness_frames_are_kept_when_nothing_else_is_left(self):
        text = (
            "==1==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x1\n"
            "WRITE of size 1 at 0x1 thread T0\n"
            "    #0 0x1 in LLVMFuzzerTestOneInput /p/fuzz/x_fuzzer.c:9:3\n"
        )
        self.assertEqual(names(cb.analyze(text)), ["LLVMFuzzerTestOneInput"])

    def test_fuzzed_js_dependency_keeps_its_frames(self):
        text = (
            "==7== Uncaught Exception: RangeError: bad\n"
            "    at decode (/p/node_modules/fast-thing/index.js:10:5)\n"
            "    at Object.fuzz (/p/fuzz/thing.fuzz.js:4:3)\n"
        )
        self.assertEqual(names(cb.analyze(text)), ["decode"])
        caller = (
            "==7== Uncaught Exception: RangeError: bad\n"
            "    at decode (/p/node_modules/fast-thing/index.js:10:5)\n"
            "    at readConfig (/p/lib/config.js:22:9)\n"
            "    at Object.fuzz (/p/fuzz/thing.fuzz.js:4:3)\n"
        )
        self.assertEqual(names(cb.analyze(caller)), ["readConfig"])

    def test_timeout_signature_uses_the_frame_next_to_the_harness(self):
        def timeout(top):
            return (
                "==1== ERROR: libFuzzer: timeout after 25 seconds\n"
                "    #0 0x1 in %s /p/src/scan.c:40:5\n"
                "    #1 0x2 in scan_body /p/src/scan.c:80:3\n"
                "    #2 0x3 in parse /p/src/parse.c:12:3\n"
                "    #3 0x4 in LLVMFuzzerTestOneInput /p/fuzz/p_fuzzer.c:5:3\n" % top
            )
        first = cb.signature(cb.analyze(timeout("next_token")), 3)
        second = cb.signature(cb.analyze(timeout("skip_space")), 3)
        self.assertEqual(first, ("timeout", "parse"))
        self.assertEqual(first, second)

    def test_stackless_ubsan_uses_its_location(self):
        def ubsan(line):
            return "/p/src/a.c:%d:7: runtime error: signed integer overflow: 1 + 2147483647\n" % line
        first = cb.signature(cb.analyze(ubsan(10)), 3, ["/p"])
        second = cb.signature(cb.analyze(ubsan(90)), 3, ["/p"])
        self.assertEqual(first, ("ubsan: signed integer overflow", "src/a.c:10"))
        self.assertNotEqual(first, second)

    def test_text_after_pid_marker_without_stack_is_not_a_js_finding(self):
        text = "==4242== some engine message\nINFO: Done 10 runs in 1 second(s)\n"
        self.assertEqual(cb.analyze(text)["kind"], "no crash detected")

    def test_strip_params(self):
        self.assertEqual(cb._strip_params("(anonymous namespace)::f(int, char*)"), "(anonymous namespace)::f")
        self.assertEqual(cb._strip_params("ns::Foo::operator()(int)"), "ns::Foo::operator()")
        self.assertEqual(cb._strip_params("parse"), "parse")


class TimeoutTests(unittest.TestCase):
    def test_hangs_under_one_caller_list_their_innermost_functions(self):
        # Two loops under dispatch(): one bucket, both functions shown, and the note.
        logs = [os.path.join(FIX, "linux", name) for name in ("timeout-1.log", "timeout-2.log")]
        _, out, _ = run("--root", "/work/my lab", *logs)
        self.assertIn("| timeout | dispatch | spin_spaces in src/lib.c (1); spin_tokens in src/lib.c (1) | 2 |", out)
        self.assertIn("A timeout bucket", out)
        _, out, _ = run(os.path.join(FIX, "native", "timeout.log"))
        self.assertIn("| timeout | parse_record | parse_record in lib.c | 1 |", out)

    def test_js_timeouts_have_no_stack(self):
        # Jazzer.js (CLI and Jest) ends a timeout's report at the libFuzzer line.
        logs = [os.path.join(FIX, "js", name) for name in ("timeout.log", "timeout-jest.log")]
        _, out, _ = run(*logs)
        self.assertIn("| timeout | - | - | 2 |", out)
        self.assertIn("groups by kind alone", out)
        _, out, _ = run(logs[0])
        self.assertNotIn("groups by kind alone", out)


class StackOverflowTests(unittest.TestCase):
    def test_grouped_by_the_recursion_not_where_it_ran_out(self):
        sigs = {name: cb.signature(analyze_fixture("stack-overflow", name), 3)
                for name in ("array-1.log", "array-2.log", "array-3.log", "object.log")}
        self.assertEqual(sigs["array-1.log"], ("stack-overflow", "parse_array", "parse_value"))
        self.assertEqual(sigs["array-1.log"], sigs["array-2.log"])
        self.assertEqual(sigs["array-1.log"], sigs["array-3.log"])
        self.assertEqual(sigs["object.log"], ("stack-overflow", "parse_object", "parse_value"))

    ARRAY = ["parse_array /p/toml.c:20:9"] * 9
    TABLE = ["parse_table /p/toml.c:40:9", "parse_keyval /p/toml.c:60:9"] * 9

    def report(self, *args, stacks):
        """The script's output; a stack is a list of "function /file:line"."""
        with tempfile.TemporaryDirectory() as tmp:
            for index, stack in enumerate(stacks):
                with open(os.path.join(tmp, "%d.log" % index), "w") as handle:
                    handle.write("==1==ERROR: AddressSanitizer: stack-overflow on address 0x1\n")
                    handle.writelines("    #%d 0x1 in %s\n" % frame for frame in enumerate(stack))
            return run(*args, "--root", "/p", tmp)[1]

    def buckets(self, *stacks, args=()):
        """(functions, locations) of each bucket."""
        buckets = json.loads(self.report("--json", *args, stacks=stacks))["buckets"]
        return sorted((" > ".join(bucket["frames"]), sorted(bucket["locations"])) for bucket in buckets)

    def test_one_recursion_is_one_bucket_however_the_input_nests(self):
        _, out, _ = run(os.path.join(FIX, "stack-overflow"))
        self.assertIn("| stack-overflow | parse_array > parse_object > parse_value | parse_array > parse_value in rec.c (3); "
                      "parse_object > parse_value in rec.c (1) | 4 |", out)
        self.assertIn("likely the same bug", out)

    def test_another_stack_can_show_that_two_belong_together(self):
        array = ("parse_array", ["parse_array in toml.c"])
        table = ("parse_keyval > parse_table", ["parse_keyval > parse_table in toml.c"])
        self.assertEqual(self.buckets(self.ARRAY, self.TABLE), [array, table])
        both = self.ARRAY + self.TABLE[1::2]
        for stacks in ((self.ARRAY, self.TABLE, both), (both, self.TABLE, self.ARRAY)):
            self.assertEqual([functions for functions, _ in self.buckets(*stacks)], ["parse_array > parse_keyval > parse_table"])

    def test_a_function_is_its_name_and_file(self):
        value = ["parse_array /p/json.c:5:9", "parse_value /p/json.c:9:9"] * 9
        self.assertEqual(len(self.buckets(self.ARRAY, value)), 2)
        # The same function in two checkouts, each with other stacks.
        elsewhere = [frame.replace("/p/", "/w/") for frame in self.ARRAY + self.TABLE]
        self.assertEqual(len(self.buckets(self.ARRAY, elsewhere)), 2)
        self.assertEqual(len(self.buckets(self.ARRAY, elsewhere, args=("--root", "/w"))), 1)

    def test_an_overload_that_calls_another_is_not_a_recursion(self):
        self.assertEqual(self.buckets(["skip /p/toml.c:3:9", "skip /p/toml.c:7:9", *self.ARRAY]),
                         [("parse_array", ["parse_array in toml.c"])])

    def test_a_large_frame_is_not_a_recursion(self):
        # The stack shows the entry point: an array filled it, not the two levels.
        stack = ["read_text /p/toml.c:99:9", *self.ARRAY[:2], "LLVMFuzzerTestOneInput /p/fuzz/toml.c:5:3"]
        self.assertEqual(self.buckets(self.ARRAY, stack),
                         [("parse_array", ["parse_array in toml.c"]), ("read_text > parse_array > parse_array", ["toml.c:99"])])
        self.assertNotIn("likely the same bug", self.report(stacks=[stack]))

    def test_a_recursion_in_the_harness(self):
        # A recursive compare: the project's function on top varies.
        compare = ["equal /p/fuzz/toml_fuzzer.c:30:9"] * 9
        self.assertEqual(self.buckets(["toml_type /p/toml.c:7:3", *compare], ["toml_size /p/toml.c:8:3", *compare]),
                         [("equal", ["equal in fuzz/toml_fuzzer.c"])])

    def test_without_recursion_the_top_frames_count(self):
        text = (
            "==1==ERROR: AddressSanitizer: stack-overflow on address 0x1\n"
            "    #0 0x1 in big_frame /src/a.c:3\n"
            "    #1 0x2 in parse /src/a.c:9\n"
            "    #2 0x3 in LLVMFuzzerTestOneInput /src/fuzz/f.c:5\n"
        )
        self.assertEqual(cb.signature(cb.analyze(text), 3), ("stack-overflow", "big_frame", "parse"))


class CxxTests(unittest.TestCase):
    def test_template_with_a_std_return_type_is_a_project_frame(self):
        result = analyze_fixture("cxx", "template-return-type.log")
        self.assertEqual(result["kind"], "heap-buffer-overflow WRITE")
        sig = cb.signature(result, 3)
        self.assertEqual(sig, ("heap-buffer-overflow WRITE", "parse_items<int>"))

    def test_std_algorithm_frames_returning_void_are_skipped(self):
        sig = cb.signature(analyze_fixture("cxx", "std-algorithm.log"), 3)
        self.assertEqual(
            sig, ("heap-buffer-overflow READ", "Table::at", "sort_rows(Table&, unsigned long)::$_0::operator()", "sort_rows")
        )

    def test_ubsan_kinds_with_qualified_names(self):
        result = analyze_fixture("cxx", "ubsan-function.log")
        self.assertEqual(result["kind"], "ubsan: call to function shapes::scale(int*) through pointer to "
                                         "incorrect function type _")
        self.assertEqual(cb.signature(result, 3)[1:], ("shapes::convert",))
        result = analyze_fixture("cxx", "ubsan-vptr.log")
        self.assertEqual(result["kind"], "ubsan: downcast of address _ which does not point to an object of type _")
        self.assertEqual(cb.signature(result, 3)[1:], ("shapes::square_area", "shapes::measure"))

    def test_names(self):
        self.assertEqual(cb._strip_params("std::__1::optional<int> parse_items<int>(char const*, unsigned long)"),
                         "parse_items<int>")
        self.assertEqual(cb._strip_params("Table::at(unsigned long) const"), "Table::at")
        self.assertEqual(cb._strip_params("unsigned long count(char const*) noexcept"), "count")
        self.assertEqual(cb._strip_params("operator new(unsigned long)"), "operator new")
        self.assertEqual(cb._strip_params("void std::__1::__sort<int*>(int*, int*)"), "std::__1::__sort<int*>")

    def test_driver_frames_below_the_harness_are_dropped(self):
        text = (
            "==1==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000\n"
            "    #0 0x1 in LLVMFuzzerTestOneInput /src/fuzz/f.c:5\n"
            "    #1 0x2 in ExecuteFilesOnyByOne (/out/fuzz_record+0x1a2b)\n"
            "    #2 0x3 in LLVMFuzzerRunDriver (/out/fuzz_record+0x1c3d)\n"
            "    #3 0x4 in main (/out/fuzz_record+0x1e4f)\n"
        )
        self.assertEqual(names(cb.analyze(text)), ["LLVMFuzzerTestOneInput"])


class JsTests(unittest.TestCase):
    def test_prototype_pollution_without_a_stack(self):
        result = analyze_fixture("js", "prototype-pollution.log")
        self.assertEqual(result["kind"], "Prototype Pollution: Prototype of Object changed")
        self.assertEqual(result["engine"], "jazzer.js")

    def test_harness_entry_points_outside_harness_named_files(self):
        # An ES module's bare "fuzz" in fuzz/thing.mjs; the fuzzed code is a dependency.
        result = analyze_fixture("js", "esm-dependency.log")
        self.assertEqual(names(result), ["decode"])
        self.assertEqual(result["location"], "/work/toy/node_modules/fast-thing/index.js:2")
        # module.exports = { fuzz(data) {...} } in any file.
        text = (
            "==7== Uncaught Exception: RangeError: bad\n"
            "    at decode (/p/node_modules/fast-thing/index.js:10:5)\n"
            "    at Object.fuzz (/p/test/thing.js:4:3)\n"
        )
        self.assertEqual(names(cb.analyze(text)), ["decode"])
        self.assertEqual(names(cb.analyze(text.replace("Object.fuzz", "fuzz"))), ["fuzz"])

    def test_helpers_in_a_fuzz_directory_are_harness_frames(self):
        # A hooks file in fuzz/: the hook, not the project code that ran the command.
        text = (
            "==7== Uncaught Exception: Error: Command injection\n"
            "    at Object.<anonymous> (/work/toy/fuzz/hooks.js:20:9)\n"
            "    at run (/work/toy/src/tools.js:8:3)\n"
            "    at module.exports.fuzz (/work/toy/fuzz/tools.js:4:3)\n"
        )
        result = cb.analyze(text)
        self.assertEqual(names(result), ["run"])
        self.assertEqual(result["location"], "/work/toy/src/tools.js:8")
        # A file below such a directory isn't the harness's: a checkout in ~/fuzzing/, a TypeScript
        # project's build in .seclab/fuzz/build/ts/.
        for path in ("/home/me/fuzzing/toy/src/tools.js", "/work/toy/.seclab/fuzz/build/ts/src/tools.js"):
            self.assertEqual(names(cb.analyze(text.replace("/work/toy/fuzz/hooks.js", path))),
                             ["Object.<anonymous>", "run"])

    def test_a_commonjs_cli_target_is_a_harness_frame(self):
        result = analyze_fixture("js", "cjs-harness.log")
        self.assertEqual(names(result), ["parseRecord"])

    def test_thrown_values_without_a_stack(self):
        self.assertEqual(analyze_fixture("js", "throw-string.log")["kind"], "Uncaught Exception: boom N")
        self.assertEqual(analyze_fixture("js", "throw-object.log")["kind"], "Uncaught Exception: unknown")

    def test_a_v8_heap_out_of_memory(self):
        # V8 aborts the process: no libFuzzer report and no JS stack.
        result = analyze_fixture("js", "heap-oom.log")
        self.assertEqual(result["kind"], "out-of-memory (JS heap)")
        self.assertEqual(result["engine"], "jazzer.js")

    def test_a_segmentation_fault_without_a_stack(self):
        result = analyze_fixture("js", "segfault.log")
        self.assertEqual(result["kind"], "Segmentation Fault")
        self.assertEqual(result["engine"], "jazzer.js")

    def test_commonjs_paths_with_a_space(self):
        # CommonJS frames name the file by its path, not encoded.
        self.assertEqual(names(analyze_fixture("js", "space-path-1.log")), ["parseName"])
        self.assertEqual(names(analyze_fixture("js", "space-path-2.log")), ["parseSize"])
        logs = [os.path.join(FIX, "js", name) for name in ("space-path-1.log", "space-path-2.log")]
        _, out, _ = run("--json", "--root", "/work/my pkg", *logs)
        locations = sorted(list(b["locations"]) for b in json.loads(out)["buckets"])
        self.assertEqual(locations, [["src/record.js:2"], ["src/record.js:6"]])

    def test_a_stack_overflow_is_grouped_by_its_recursion(self):
        array = analyze_fixture("js", "overflow-array.log")
        self.assertEqual(array["kind"], "stack-overflow")
        self.assertEqual(cb.signature(array, 3), ("stack-overflow", "parseArray", "parseValue"))
        self.assertEqual(cb.signature(analyze_fixture("js", "overflow-object.log"), 3),
                         ("stack-overflow", "parseArray", "parseObject", "parseValue"))

    def test_uncaught_exception(self):
        result = analyze_fixture("js", "uncaught.log")
        self.assertEqual(result["kind"], "TypeError")
        self.assertEqual(names(result), ["parseHeader", "parse"])
        self.assertEqual(result["engine"], "jazzer.js")

    def test_bug_detector_finding_skips_jazzer_frames(self):
        result = analyze_fixture("js", "command-injection.log")
        self.assertEqual(result["kind"], "Command Injection")
        self.assertEqual(names(result), ["runTool"])

    def test_es_module_file_urls_become_paths(self):
        # Node names ES modules' files by URL, percent-encoded.
        result = analyze_fixture("js", "esm-file-url.log")
        self.assertEqual(names(result), ["parse"])  # without the harness's fuzz
        _, out, _ = run("--json", "--root", "/work/my pkg", os.path.join(FIX, "js", "esm-file-url.log"))
        bucket = json.loads(out)["buckets"][0]
        self.assertEqual(bucket["locations"], {"src/parse.js:12": 1})


class JavaTests(unittest.TestCase):
    def test_jdk21_timeout_uses_the_fuzzing_thread(self):
        result = analyze_fixture("java", "timeout-jdk21.log")
        self.assertEqual(result["kind"], "timeout")
        self.assertEqual(names(result), ["toy.SlowParser.spin", "toy.SlowParser.parse"])
        self.assertEqual(cb.signature(result, 3), ("timeout", "toy.SlowParser.parse"))
        # A hang in the JDK, whose frames have their module's name.
        with open(os.path.join(FIX, "java", "timeout-jdk21.log"), encoding="utf-8") as handle:
            text = handle.read().replace("at app//toy.SlowParser.spin(", "at java.xml@21.0.12.1/com.sun.org.apache.xerces.internal.impl."
                                         "XMLEntityScanner.load(XMLEntityScanner.java:1720)\n\tat app//toy.SlowParser.spin(")
        self.assertEqual(names(cb.analyze(text)), names(result))
        # The thread that prints the dump may come first, and the project may have threads of its own.
        others = ("Thread[#668,Thread-3,5,main]\n\tat app//com.code_intelligence.jazzer.driver.FuzzTargetRunner.dumpAllStackTraces(FuzzTargetRunner.java:547)\n\n"
                  "Thread[#31,worker,5,main]\n\tat app//toy.Worker.poll(Worker.java:9)\n\n")
        self.assertEqual(names(cb.analyze(text.replace("Thread[#1,", others + "Thread[#1,"))), names(result))
        # With Jazzer's native launcher, the fuzzing thread prints the dump, and its own stack may be cut off.
        self.assertEqual(names(cb.analyze("==7== ERROR: libFuzzer: timeout after 2 seconds\n\n" + others)), [])
        self.assertEqual(cb.analyze("  at app//a.B.c(B.java:1)\n"), cb.analyze("  at app//a.B.c(B.java:1)\n"))
        self.assertTrue(cb.JAVA_FRAME.match("\tat java.base@21.0.12.1/java.lang.Thread.run(Thread.java:1583)"))

    def test_security_issue(self):
        text = (
            "== Java Exception: com.code_intelligence.jazzer.api.FuzzerSecurityIssueCritical: OS Command Injection\n"
            "Executing OS commands with attacker-controlled data can lead to remote code execution.\n"
            "\tat com.code_intelligence.jazzer.sanitizers.OsCommandInjection.processImplStartHook(OsCommandInjection.kt:51)\n"
            "\tat java.base/java.lang.ProcessImpl.start(ProcessImpl.java)\n"
            "\tat java.base/java.lang.ProcessBuilder.start(ProcessBuilder.java:1110)\n"
            "\tat com.example.Tools.run(Tools.java:12)\n"
            "\tat com.example.ToolsFuzzTest.fuzz(ToolsFuzzTest.java:8)\n"
        )
        result = cb.analyze(text)
        self.assertEqual(result["kind"], "OS Command Injection")
        self.assertEqual(names(result), ["com.example.Tools.run"])
        self.assertEqual(result["location"], "Tools.java:12")

    def test_plain_exception(self):
        text = (
            "== Java Exception: java.lang.ArrayIndexOutOfBoundsException: Index 5 out of bounds for length 4\n"
            "\tat com.example.Parser.read(Parser.java:40)\n"
            "\tat com.example.ParserFuzzTest.fuzz(ParserFuzzTest.java:9)\n"
        )
        result = cb.analyze(text)
        self.assertEqual(result["kind"], "java.lang.ArrayIndexOutOfBoundsException")
        self.assertEqual(names(result)[0], "com.example.Parser.read")


def _chain(cause: str, frame: str, junit: bool = False) -> str:
    """A library wrapping a low-level failure in its own exception at one site."""
    body = (
        "com.example.CodecException: decode failed\n"
        "\tat com.example.Codec.decode(Codec.java:30)\n"
        "\tat com.example.CodecFuzzTest.fuzz(CodecFuzzTest.java:9)\n"
        "\tSuppressed: java.io.IOException: close failed\n"
        "\t\tat com.example.Stream.close(Stream.java:5)\n"
        "\t\t... 2 more\n"
        "\tCaused by: java.io.EOFException\n"
        "\t\tat com.example.Stream.flush(Stream.java:9)\n"
        "\t\t... 3 more\n"
        "Caused by: %s\n"
        "\tat %s\n"
        "\tat com.example.Codec.decode(Codec.java:28)\n"
        "\t... 1 more\n" % (cause, frame)
    )
    if junit:
        return ("com.code_intelligence.jazzer.junit.FuzzTestFindingException: com.example.CodecException: decode failed\n"
                "\tat com.code_intelligence.jazzer.junit.FuzzTestExecutor.execute(FuzzTestExecutor.java:1)\n"
                "Caused by: " + body)
    return "== Java Exception: " + body


class JavaChainTests(unittest.TestCase):
    def test_a_real_standalone_chain(self):
        result = analyze_fixture("java", "standalone-chain.log")
        self.assertEqual(result["kind"], "java.lang.ArrayIndexOutOfBoundsException")
        self.assertEqual(names(result)[:2], ["toy.Codec.field", "toy.Codec.decode"])
        self.assertEqual(result["location"], "Codec.java:6")

    def test_the_deepest_cause_decides(self):
        a = cb.analyze(_chain("java.lang.ArrayIndexOutOfBoundsException: Index 5 out of bounds for length 3",
                              "com.example.Fields.get(Fields.java:12)"))
        b = cb.analyze(_chain("java.lang.NegativeArraySizeException: -1", "com.example.Table.alloc(Table.java:44)"))
        self.assertEqual(a["kind"], "java.lang.ArrayIndexOutOfBoundsException")
        self.assertEqual(names(a)[0], "com.example.Fields.get")
        self.assertEqual(a["location"], "Fields.java:12")
        self.assertNotEqual(cb.signature(a, 3), cb.signature(b, 3))
        # Also if the exception around it has no stack.
        c = cb.analyze("== Java Exception: com.example.Failed: x\nCaused by: java.io.IOException: y\n\tat com.example.Fields.get(Fields.java:12)\n")
        self.assertEqual(cb.signature(c, 3), ("java.io.IOException", "com.example.Fields.get"))

    def test_an_exception_from_the_jdk_is_named_by_the_projects_function(self):
        # The JVM names the module of the JDK's frames, whatever their package.
        result = cb.analyze(
            "== Java Exception: javax.crypto.BadPaddingException: Given final block not properly padded.\n"
            "\tat java.base/com.sun.crypto.provider.CipherCore.unpad(CipherCore.java:861)\n"
            "\tat java.base/javax.crypto.Cipher.doFinal(Cipher.java:2265)\n"
            "\tat lib.Cookies.decrypt(Cookies.java:14)\n")
        self.assertEqual(cb.signature(result, 3), ("javax.crypto.BadPaddingException", "lib.Cookies.decrypt"))
        # URI.create() wraps the parser's exception, which shows only the JDK's frames.
        text = (
            "== Java Exception: lib.ApiException: bad link\n"
            "\tat lib.Api.open(Api.java:20)\n"
            "\tat toy.ApiTest.fuzzerTestOneInput(ApiTest.java:7)\n"
            "Caused by: java.lang.IllegalArgumentException: Illegal character in path at index 1: a b\n"
            "\tat java.base/java.net.URI.create(URI.java:932)\n"
            "\tat lib.Links.host(Links.java:8)\n"
            "\tat lib.Api.open(Api.java:18)\n"
            "\t... 1 more\n"
            "Caused by: java.net.URISyntaxException: Illegal character in path at index 1: a b\n"
            "\tat java.base/java.net.URI$Parser.fail(URI.java:2995)\n"
            "\tat java.base/java.net.URI.create(URI.java:930)\n"
            "\t... 3 more\n")
        result = cb.analyze(text)
        self.assertEqual(cb.signature(result, 3), ("java.net.URISyntaxException", "lib.Links.host", "lib.Api.open"))
        self.assertEqual(result["location"], "Links.java:8")
        self.assertEqual(names(cb.analyze(text, [re.compile(r"^lib\.")])), ["toy.ApiTest.fuzzerTestOneInput"])

    def test_a_recursion_within_the_jdk_is_named_by_its_functions(self):
        # It fills the stack, so none of the project's functions shows.
        result = cb.analyze(
            "== Java Exception: com.code_intelligence.jazzer.api.FuzzerSecurityIssueLow: Stack overflow (use '-Xss1843k' to reproduce)\n"
            "\tat java.base/java.util.ArrayList.hashCodeRange(ArrayList.java:627)\n"
            "\tat java.base/java.util.ArrayList.hashCode(ArrayList.java:614)\n"
            "Caused by: java.lang.StackOverflowError\n"
            "\tat java.base/java.util.ArrayList.hashCodeRange(ArrayList.java:627)\n")
        self.assertEqual(cb.signature(result, 3), ("stack-overflow", "java.util.ArrayList.hashCode", "java.util.ArrayList.hashCodeRange"))
        # If they show, a helper that they call twice isn't the recursion.
        result = cb.analyze(
            "== Java Exception: java.lang.IllegalStateException: too deep\n"
            "\tat lib.Rules.match(Rules.java:16)\n"
            "\tat java.base/java.util.ArrayList.forEach(ArrayList.java:1596)\n"
            "\tat lib.Rules.matchAll(Rules.java:12)\n"
            "\tat java.base/java.util.ArrayList.forEach(ArrayList.java:1596)\n"
            "\tat lib.Rules.load(Rules.java:8)\n"
            "Caused by: java.lang.StackOverflowError\n"
            "\tat java.base/java.util.regex.Pattern$Loop.match(Pattern.java:5078)\n")
        self.assertEqual(cb.signature(result, 3), ("stack-overflow", "lib.Rules.match", "lib.Rules.matchAll", "lib.Rules.load"))

    def test_an_exception_may_print_no_class_name(self):
        # MVEL's. Jazzer logs a class that the exception loads to print itself, within the first line.
        result = analyze_fixture("java", "no-class.log")
        self.assertEqual(result["kind"], "Java exception")
        self.assertEqual(names(result)[0], "org.mvel2.util.ParseTools.balancedCaptureWithLineAccounting")
        self.assertEqual(result["location"], "ParseTools.java:1498")
        # SnakeYAML's, as a cause. Its text ends with a blank line.
        result = analyze_fixture("java", "no-class-junit.log")
        self.assertEqual(result["kind"], "Java exception")
        self.assertEqual(names(result)[0], "org.yaml.snakeyaml.parser.ParserImpl.parseNode")
        self.assertEqual(result["location"], "ParserImpl.java:515")
        # The JDK's XML parser prints a class, but no colon after it.
        result = cb.analyze("== Java Exception: org.xml.sax.SAXParseException; lineNumber: 1; columnNumber: 3; Premature end of file.\n"
                            "\tat lib.Xml.readConfig(Xml.java:14)\n")
        self.assertEqual(cb.signature(result, 3), ("org.xml.sax.SAXParseException", "lib.Xml.readConfig"))

    def test_kotlin_function_names(self):
        # A function that takes a value class, and a test whose name is a sentence.
        result = cb.analyze(
            "== Java Exception: lib.ConfigException: bad config\n"
            "\tat lib.Config.load(Config.kt:19)\n"
            "\tat toy.ConfigTest.it's loaded, too (with a wrapper)(ConfigTest.kt:7)\n"
            "Caused by: java.lang.NumberFormatException: For input string: \"x\"\n"
            "\tat java.base/java.lang.Integer.parseInt(Integer.java:662)\n"
            "\tat lib.Config.port-BD0na0E(Config.kt:14)\n"
            "\tat lib.Config.load$lambda$1(Config.kt:21)\n"
            "\t... 2 more\n")
        self.assertEqual(cb.signature(result, 3), ("java.lang.NumberFormatException", "lib.Config.port-BD0na0E", "lib.Config.load$lambda$1"))
        self.assertEqual(result["location"], "Config.kt:14")

    def test_a_kotlin_test_named_by_a_sentence_is_the_harness(self):
        # The message's second line isn't a frame.
        report = "== Java Exception: java.lang.IllegalStateException: bad\nat config.yaml (line 3)\n%s\tat toy.ListTest.%s(ListTest.kt:5)\n"
        for name, whole in (("parses (strict)", "toy.ListTest.parses··strict·"), ("parses (lenient)", "toy.ListTest.parses··lenient·")):
            result = cb.analyze(report % ("\tat lib.Json.parse(Json.kt:3)\n", name))
            self.assertEqual(cb.signature(result, 3)[1:], ("lib.Json.parse",))
            # Its whole name counts if nothing else is left.
            self.assertEqual(cb.signature(cb.analyze(report % ("", name)), 3)[1:], (whole,))
        # A name in JS or C++ can have a "·" of its own.
        self.assertFalse(cb.is_harness_frame(("col·lecció", "src/a.js:1", ""), "jazzer.js"))

    def test_scalas_standard_library_is_skipped(self):
        # But not the parsers that share its package: a campaign may fuzz them.
        for library, expected in (("scala.collection.immutable.List.apply", ["lib.Store$.second"]),
                                  ("scala.util.Either.get", ["lib.Store$.second"]),
                                  ("scala.util.parsing.combinator.Parsers$NoSuccess.get", ["scala.util.parsing.combinator.Parsers$NoSuccess.get", "lib.Store$.second"]),
                                  ("scala.xml.parsing.FactoryAdapter.loadDocument", ["scala.xml.parsing.FactoryAdapter.loadDocument", "lib.Store$.second"])):
            result = cb.analyze("== Java Exception: java.lang.IndexOutOfBoundsException: 7\n\tat %s(X.scala:79)\n\tat lib.Store$.second(Store.scala:12)\n" % library)
            self.assertEqual(names(result), expected)

    def test_what_only_looks_like_a_cause_without_a_class_name(self):
        frame = "\tat com.example.State.check(State.java:3)\n"
        for rest in ("Caused by: a missing key\n" + frame,  # a line of the message
                     frame + "Caused by: [CIRCULAR REFERENCE: java.lang.IllegalStateException: bad]\n"):
            result = cb.analyze("== Java Exception: java.lang.IllegalStateException: bad\n" + rest)
            self.assertEqual(cb.signature(result, 3), ("java.lang.IllegalStateException", "com.example.State.check"))

    def test_jazzers_log_lines_dont_cut_off_the_cause(self):
        text = _chain("java.lang.IllegalStateException: bad", "com.example.State.check(State.java:3)")
        logged = text.replace("\nCaused by: ", "\nINFO: Instrumented com.example.Text (took 1 ms, size +20%)\n"
                                              "INFO: New number of coverage counters: 1024\nCaused by: ")
        self.assertEqual(cb.analyze(logged), cb.analyze(text))

    def test_a_trace_ends_before_the_next_one(self):
        other = ("java.lang.AssertionError: 1 != 2\n\tat com.example.OtherTest.test(OtherTest.java:5)\n"
                 "Caused by: java.io.IOException: closed\n\tat com.example.Other.read(Other.java:9)\n")
        frame = "\tat com.example.State.check(State.java:3)\n"
        result = cb.analyze("== Java Exception: java.lang.IllegalStateException: bad\n" + frame + "DEDUP_TOKEN: 1\n" + other)
        self.assertEqual(names(result), ["com.example.State.check"])
        # Also after a cause that has no stack, or only "... 2 more".
        text = _chain("java.lang.IllegalStateException: bad", "com.example.State.check(State.java:3)")
        head, _, _ = text.partition(frame)
        for rest in (text,
                     "\ncom.example.OtherTest.test -- Time elapsed: 0 s <<< FAILURE!\n" + other,
                     "\n[INFO] Results:\n[ERROR] Failed to execute goal\n" + other,  # mvn -e
                     "\t... 2 more\n\n" + other):
            self.assertEqual(names(cb.analyze(head + rest)), ["com.example.Codec.decode"], rest)
        # A message may have lines like Maven's, such as those of its own exceptions.
        result = cb.analyze("== Java Exception: java.lang.IllegalStateException: 1 problem\n[ERROR] 'version' is missing.\n" + frame)
        self.assertEqual(names(result), ["com.example.State.check"])

    def test_standalone_and_junit_agree(self):
        cause, frame = "java.lang.ArrayIndexOutOfBoundsException: Index 5", "com.example.Fields.get(Fields.java:12)"
        self.assertEqual(cb.signature(cb.analyze(_chain(cause, frame)), 3),
                         cb.signature(cb.analyze(_chain(cause, frame, junit=True)), 3))

    def test_suppressed_exceptions_are_not_the_cause(self):
        text = _chain("java.lang.IllegalStateException: bad", "com.example.State.check(State.java:3)")
        self.assertNotIn("com.example.Stream.close", names(cb.analyze(text)))
        # Nor is a suppressed exception's own cause.
        head, _, _ = text.partition("\nCaused by: ")
        self.assertEqual(cb.analyze(head)["kind"], "com.example.CodecException")

    def test_jazzer_stack_overflow_and_out_of_memory(self):
        overflow = (
            "== Java Exception: com.code_intelligence.jazzer.api.FuzzerSecurityIssueLow: Stack overflow (use '-Xss921k' to reproduce)\n"
            "\tat com.example.Json.value(Json.java:20)\n"
            "\tat com.example.Json.parse(Json.java:8)\n"
            "\tat com.example.JsonFuzzTest.fuzz(JsonFuzzTest.java:9)\n"
            "Caused by: java.lang.StackOverflowError\n"
            "\tat com.example.Json.array(Json.java:31)\n"
            "\tat com.example.Json.value(Json.java:22)\n"
        )
        result = cb.analyze(overflow)
        self.assertEqual(result["kind"], "stack-overflow")
        self.assertEqual(names(result)[:2], ["com.example.Json.value", "com.example.Json.parse"])
        oom = (
            "== Java Exception: com.code_intelligence.jazzer.api.FuzzerSecurityIssueLow: Out of memory (use '-Xmx1g' to reproduce)\n"
            "Caused by: java.lang.OutOfMemoryError: Java heap space\n"
            "\tat com.example.Table.alloc(Table.java:44)\n"
        )
        result = cb.analyze(oom)
        self.assertEqual(result["kind"], "out-of-memory")
        self.assertEqual(names(result), ["com.example.Table.alloc"])

    def test_a_recursion_is_the_same_wherever_the_jvm_cut_the_stack(self):
        expected = ("stack-overflow", "toy.Nested.array", "toy.Nested.object", "toy.Nested.value")
        for name in ("overflow-1.log", "overflow-2.log", "overflow-junit.log"):
            self.assertEqual(cb.signature(analyze_fixture("java", name), 3), expected, name)
        # If the stack ran out in Jazzer's own code, the cause has no frames of the project.
        with open(os.path.join(FIX, "java", "overflow-1.log"), encoding="utf-8") as handle:
            text = handle.read()
        head, _, _ = text.partition("Caused by: java.lang.StackOverflowError\n")
        self.assertEqual(cb.signature(cb.analyze(head + "Caused by: java.lang.StackOverflowError\nDEDUP_TOKEN: 1\n"), 3), expected)


class JUnitModeTests(unittest.TestCase):
    def test_wrapped_exception_uses_caused_by_stack(self):
        result = analyze_fixture("java", "junit-index.log")
        self.assertEqual(result["kind"], "java.lang.ArrayIndexOutOfBoundsException")
        self.assertEqual(names(result), ["com.example.Parser.parse"])
        self.assertEqual(result["location"], "Parser.java:7")
        self.assertEqual(result["engine"], "jazzer")

    def test_detector_finding_message_on_next_line(self):
        result = analyze_fixture("java", "junit-command-injection.log")
        self.assertEqual(result["kind"], "OS Command Injection")
        self.assertEqual(names(result), ["com.example.Tools.run"])


class FuzzTestTests(unittest.TestCase):
    def test_property_failure_uses_failing_check(self):
        result = analyze_fixture("fuzztest", "property.log")
        self.assertEqual(result["kind"], "fuzztest failure")
        self.assertEqual(result["location"], "parser_fuzz_test.cc:31")
        self.assertEqual(names(result), ["ParserTest.ParseSerializeRoundTrips@parser_fuzz_test.cc"])

    def test_two_failing_checks_in_one_test_share_a_bucket(self):
        # The location names the check; the frame doesn't, as frames elsewhere name functions.
        with open(os.path.join(FIX, "fuzztest", "property.log")) as handle:
            text = handle.read()
        other = cb.analyze(text.replace("parser_fuzz_test.cc:31: Failure", "parser_fuzz_test.cc:33: Failure"))
        self.assertEqual(cb.signature(other, 3), cb.signature(cb.analyze(text), 3))
        self.assertEqual(other["location"], "parser_fuzz_test.cc:33")

    def test_the_test_file_is_named_without_its_directory(self):
        text = (
            "=== BUG FOUND!\n\n"
            "/work/a/repo/parser_fuzz_test.cc:31: Counterexample found for ParserTest.RoundTrips.\n"
        )
        other = text.replace("/work/a/repo", "/home/b/checkout")
        self.assertEqual(cb.signature(cb.analyze(text), 3), cb.signature(cb.analyze(other), 3))
        self.assertEqual(names(cb.analyze(text)), ["ParserTest.RoundTrips@parser_fuzz_test.cc"])

    def test_an_abort_uses_the_report_after_the_banner(self):
        result = analyze_fixture("fuzztest", "abort.log")
        self.assertEqual(result["kind"], "ABRT: assert(len <= data.size() - 5)")
        self.assertEqual(cb.signature(result, 3)[1:], ("ParseRecord",))
        self.assertTrue(result["location"].endswith("src/record.cc:10:3"))

    def test_only_the_bug_banner_starts_a_report(self):
        # FuzzTest prints none of these; a target may.
        for line in ("[*] Fuzz test failed", "=== Fuzz test failure", "==== Fuzzing stopped"):
            self.assertEqual(cb.analyze(line + "\nINFO: done\n")["kind"], "no crash detected")

    def test_a_watchdog_abort_is_a_timeout_or_an_oom(self):
        result = analyze_fixture("fuzztest", "timeout.log")
        self.assertEqual(result["kind"], "timeout")
        self.assertEqual(names(result), ["RecordTest.SpinsOnS@record_fuzz_test.cc"])
        result = analyze_fixture("fuzztest", "rss-limit.log")
        self.assertEqual(result["kind"], "out-of-memory (rss)")
        self.assertEqual(names(result), ["RecordTest.HoardsOnH@record_fuzz_test.cc"])


class PropertyTests(unittest.TestCase):
    """A check that fails in the harness groups by its PROPERTY line, not by the
    harness's functions, which are often the same for all checks."""

    def text(self, *parts):
        with open(os.path.join(FIX, *parts), encoding="utf-8") as handle:
            return handle.read()

    def sig(self, text):
        return cb.signature(cb.analyze(text), 3)

    def test_each_engine_puts_two_checks_behind_one_helper_into_two_buckets(self):
        json_differs = "PROPERTY: round-trip: json output differs (%s)"
        yaml_fails = "PROPERTY: round-trip: yaml output does not parse (%s)"
        for parts, kind, expected in (
            (("native", "property-1.log"), "deadly signal", json_differs % "prop_fuzzer.c"),
            (("native", "property-2.log"), "deadly signal", yaml_fails % "prop_fuzzer.c"),
            (("native", "property-abrt-1.log"), "ABRT", json_differs % "prop_fuzzer.c"),
            (("js", "property-1.log"), "Error", json_differs % "prop.js"),
            (("js", "property-2.log"), "Error", yaml_fails % "prop.js"),
            (("js", "property-jest-1.log"), "Error", json_differs % "prop.fuzz.js"),
            (("js", "property-jest-2.log"), "Error", yaml_fails % "prop.fuzz.js"),
            (("java", "property-1.log"), "java.lang.AssertionError", json_differs % "PropFuzzTest.java"),
            (("java", "property-2.log"), "java.lang.AssertionError", yaml_fails % "PropFuzzTest.java"),
        ):
            self.assertEqual(self.sig(self.text(*parts)), (kind, expected), parts)

    def test_a_harness_can_have_any_file_name(self):
        native = self.text("native", "property-1.log")
        for name in ("fuzz-date.c", "async_target.c"):  # as in git and libcoap
            self.assertEqual(self.sig(native.replace("prop_fuzzer.c", name)),
                             ("deadly signal", "PROPERTY: round-trip: json output differs (%s)" % name))
        jest = self.text("js", "property-jest-1.log").replace("src/prop.fuzz.js", "test/parser.test.js")
        self.assertEqual(self.sig(jest), ("Error", "PROPERTY: round-trip: json output differs (parser.test.js)"))
        java = self.text("java", "property-1.log").replace("PropFuzzTest", "ParserTest")
        self.assertEqual(self.sig(java),
                         ("java.lang.AssertionError", "PROPERTY: round-trip: json output differs (ParserTest.java)"))

    def test_a_library_that_called_the_harness_back_counts_too(self):
        # The handler is named start, as in expat's examples and as dyld's own frame.
        self.assertEqual(self.sig(self.text("linux", "property-callback.log")),
                         ("deadly signal", "PROPERTY: events: element ends outside the input (fuzz-xml.c)",
                          "doContent", "contentProcessor", "doProlog"))
        text = (
            "==1== Uncaught Exception: Error: PROPERTY: events: name is not UTF-8\n"
            "    at check (/p/test/check.js:4:28)\n"
            "    at parser.onopentag (/p/test/xml.js:9:29)\n"
            "    at emit (/p/src/sax.js:631:35)\n"
        )
        for rest in ("    at module.exports.fuzz (/p/test/xml.js:16:10)\n", ""):  # Jazzer.js cuts a deep stack
            self.assertEqual(self.sig(text + rest),
                             ("Error", "PROPERTY: events: name is not UTF-N (check.js)", "parser.onopentag", "emit"))

    def test_standalone_jazzer_reports_the_message(self):
        text = (
            "== Java Exception: java.lang.AssertionError: PROPERTY: round-trip: json output differs\n"
            "length 2\n"
            "\tat toy.PropFuzzer.fail(PropFuzzer.java:10)\n"
            "\tat toy.PropFuzzer.fuzzerTestOneInput(PropFuzzer.java:16)\n"
            "DEDUP_TOKEN: 0123456789abcdef\n"
        )
        self.assertEqual(self.sig(text),
                         ("java.lang.AssertionError", "PROPERTY: round-trip: json output differs (PropFuzzer.java)"))
        # A frame without a line number names no file.
        bare = text.replace("\tat toy.PropFuzzer.fail(PropFuzzer.java:10)\n", "").replace("PropFuzzer.java:16", "Unknown Source")
        self.assertEqual(self.sig(bare), ("java.lang.AssertionError", "PROPERTY: round-trip: json output differs"))

    def test_java_and_js_read_only_the_exception_message(self):
        for parts in (("js", "property-1.log"), ("java", "property-1.log")):
            text = self.text(*parts).replace("PROPERTY: round-trip: json output differs", "round-trip failed")
            result = cb.analyze("PROPERTY: round-trip: json output differs\n" + text)
            self.assertEqual(result["property"], (), parts)

    def test_without_the_line_the_harness_frames_decide(self):
        text = self.text("native", "property-1.log").replace("PROPERTY: ", "")
        self.assertEqual(self.sig(text), ("deadly signal", "fail", "check", "LLVMFuzzerTestOneInput"))

    def test_junit_assertion_values_dont_count(self):
        text = self.text("java", "property-junit-assert.log")
        expected = ("org.opentest4j.AssertionFailedError", "PROPERTY: round-trip: length differs (PropFuzzTest.java)")
        self.assertEqual(self.sig(text), expected)
        self.assertEqual(self.sig(text.replace("expected: <1> but was: <4>", "expected: <7> but was: <9>")), expected)
        for values in (" expected:<[y]abc> but was:<[x]abc>", " expected: java.lang.Long<1> but was: java.lang.Integer<1>",
                       " expected [yabc] but found [xabc]"):  # JUnit 4 (twice) and TestNG
            self.assertEqual(self.sig(text.replace(" ==> expected: <1> but was: <4>", values)), expected)

    def test_a_java_check_can_keep_the_librarys_exception_as_its_cause(self):
        result = analyze_fixture("java", "property-cause.log")
        self.assertEqual(cb.signature(result, 3), (
            "org.json.JSONException", "PROPERTY: round-trip: compact output does not parse (WriterTest.java)",
            "org.json.JSONTokener.syntaxError", "org.json.JSONTokener.nextValue", "org.json.JSONObject.<init>"))
        self.assertEqual(result["location"], "JSONTokener.java:507")

        def sig(cause, *frames):
            return self.sig("== Java Exception: java.lang.AssertionError: PROPERTY: round-trip: output does not parse\n"
                            "\tat toy.PageTest.check(PageTest.java:9)\n"
                            "Caused by: %s\n%s" % (cause, "".join("\tat %s\n" % frame for frame in frames)))
        # An exception from the JDK leaves only the harness's functions, and those count.
        self.assertNotEqual(*(sig("java.lang.NullPointerException", "toy.PageTest.%s(PageTest.java:5)" % part)
                              for part in ("header", "body")))
        # If the cause is a failed check too, in a callback, that one names the bucket.
        reader = "lib.Reader.next(Reader.java:3)"
        self.assertIn("PROPERTY: events: ", sig("java.lang.AssertionError: PROPERTY: events: key is empty", reader)[1])
        # A recursion in the library is the same one, whichever check runs into it.
        self.assertEqual(sig("java.lang.StackOverflowError", reader, reader), ("stack-overflow", "lib.Reader.next"))

    def test_a_java_check_may_print_no_class_name(self):
        # Google Truth's assertWithMessage().
        self.assertEqual(self.sig("== Java Exception: PROPERTY: round-trip: compact output differs\nexpected: b\nbut was : c\n"
                                  "\tat toy.PageTest.check(PageTest.java:4)\n"),
                         ("Java exception", "PROPERTY: round-trip: compact output differs (PageTest.java)"))

    def test_numbers_and_quoted_text_dont_count(self):
        text = self.text("native", "property-1.log")
        def check(line):
            return self.sig(text.replace("PROPERTY: round-trip: json output differs", "PROPERTY: " + line))
        first = check("re-parse: cbor output does not parse: 4 elements claimed, 3 bytes remain, key 'a'")
        self.assertEqual(first, check("re-parse: cbor output does not parse: -9 elements claimed, 1 bytes remain, key 'b'"))
        self.assertNotEqual(first, check("re-parse: msgpack output does not parse: 4 elements claimed, 3 bytes remain, key 'a'"))

    def test_the_same_text_in_another_harness_file_is_another_bucket(self):
        text = self.text("native", "property-1.log")
        self.assertNotEqual(self.sig(text), self.sig(text.replace("prop_fuzzer.c", "other_fuzzer.c")))
        self.assertEqual(self.sig(text.replace("fail prop_fuzzer.c:10", "fail fuzz_util.h:10")),
                         ("deadly signal", "PROPERTY: round-trip: json output differs (fuzz_util.h)"))
        # A frame has no line where clang merged several checks' abort() calls.
        self.assertEqual(self.sig(text), self.sig(text.replace("fail prop_fuzzer.c:10", "fail prop_fuzzer.c")))

    def test_a_check_can_trap_or_exit(self):
        text = self.text("native", "property-1.log")
        for report in ("AddressSanitizer: ILL on unknown address 0x1", "AddressSanitizer: TRAP on unknown address 0x1",
                       "MemorySanitizer: ABRT on unknown address 0x1", "libFuzzer: fuzz target exited"):
            self.assertEqual(self.sig(text.replace("libFuzzer: deadly signal", report, 1))[1:], self.sig(text)[1:])

    def test_only_a_line_before_the_report_counts(self):
        # After the report's first line come the engine's lines, which may echo the input.
        text = self.text("native", "property-1.log").replace("PROPERTY: round-trip: json output differs\n", "")
        self.assertEqual(self.sig(text + "PROPERTY: round-trip: json output differs\n")[1:],
                         ("fail", "check", "LLVMFuzzerTestOneInput"))
        abort = (
            "%s=== BUG FOUND!\n\n%sargument 0: \"x\"\n"
            "==1==ERROR: AddressSanitizer: ABRT on unknown address 0x1\n"
            "    #0 0x1 in abort\n"
            "    #1 0x2 in check /p/fuzz/x_fuzz_test.cc:9:3\n"
        )
        line = "PROPERTY: round-trip: output differs\n"
        self.assertEqual(self.sig(abort % (line, "")), ("ABRT", "PROPERTY: round-trip: output differs (x_fuzz_test.cc)"))
        self.assertEqual(self.sig(abort % ("", line)), ("ABRT", "check"))

    def test_a_crash_after_a_failed_expect_is_another_bug(self):
        text = self.text("fuzztest", "abort.log")
        expect = "/p/x_fuzz_test.cc:12: Failure\nExpected: (a) == (b)\nPROPERTY: round-trip: output differs\n"
        self.assertEqual(self.sig(expect + text), self.sig(text))

    def test_fuzztest_streams_the_line_into_the_failing_check(self):
        text = self.text("fuzztest", "property.log").replace(
            "    Which is: Document(1 node)\n", "    Which is: Document(1 node)\nPROPERTY: round-trip: re-parsed document differs\n")
        self.assertEqual(self.sig(text),
                         ("fuzztest failure", "PROPERTY: round-trip: re-parsed document differs (parser_fuzz_test.cc)"))

    def test_other_findings_and_logs_without_a_crash_ignore_it(self):
        line = "PROPERTY: round-trip: output differs\n"
        allocation = (
            "==1==ERROR: AddressSanitizer: requested allocation size 0x80000000 (0x80001000 after adjustments "
            "for alignment, red zones etc.) exceeds maximum supported size of 0x10000000 (thread T0)\n"
            "    #0 0x1 in malloc\n"
            "    #1 0x2 in check /p/fuzz/x_fuzzer.c:9:3\n"
        )
        for report in (self.text("fuzztest", "timeout.log"), self.text("fuzztest", "rss-limit.log"), allocation,
                       self.text("linux", "unsymbolized-heap-1.log")):
            self.assertEqual(self.sig(line + report), self.sig(report))
        self.assertEqual(cb.analyze(line + "INFO: Done 1 runs\n")["kind"], "no crash detected")
        self.assertEqual(cb.analyze(line + "INFO: Done 1 runs\n")["property"], ())
        empty = self.text("native", "property-1.log").replace("round-trip: json output differs", "")
        self.assertEqual(self.sig(empty)[1:], ("fail", "check", "LLVMFuzzerTestOneInput"))

    def test_unsymbolized_native_property_splits_buckets_and_warns(self):
        template = (
            "PROPERTY: %s\n"
            "==42==ERROR: AddressSanitizer: ABRT on unknown address 0x1 (pc 0x1 bp 0x2 sp 0x3 T0)\n"
            "    #0 0x1  (/lib/x86_64-linux-gnu/libc.so.6+0x969fc) (BuildId: 1234)\n"
            "    #1 0x2  (/work/%s+0x17f20e) (BuildId: abcd)\n"
            "    #2 0x3  (/work/%s+0x17f100) (BuildId: abcd)\n"
        )
        first = template % ("round-trip: msgpack empty root", "ucl_emitter_fuzzer", "ucl_emitter_fuzzer")
        second = template % ("round-trip: msgpack empty tail", "ucl_emitter_fuzzer", "ucl_emitter_fuzzer")
        dotted = template % ("round-trip: json output differs", "json.sort_fuzzer", "json.sort_fuzzer")
        self.assertEqual(self.sig(first), ("ABRT", "PROPERTY: round-trip: msgpack empty root"))
        self.assertEqual(self.sig(second), ("ABRT", "PROPERTY: round-trip: msgpack empty tail"))
        self.assertEqual(self.sig(dotted), ("ABRT", "PROPERTY: round-trip: json output differs"))
        self.assertNotEqual(cb.bucket_id(self.sig(first)), cb.bucket_id(self.sig(second)))
        # Even though PROPERTY replaces frames, Markdown output still warns to symbolize.
        with tempfile.TemporaryDirectory() as tmp:
            p1, p2 = os.path.join(tmp, "a.log"), os.path.join(tmp, "b.log")
            with open(p1, "w") as handle:
                handle.write(first)
            with open(p2, "w") as handle:
                handle.write(second)
            _, out, _ = run(p1, p2)
            self.assertIn("2 logs in 2 buckets", out)
            self.assertIn("llvm-symbolizer", out)
            # A second unsymbolized log joining a no-location PROPERTY bucket still triggers the warning.
            sym_no_loc = (
                "PROPERTY: round-trip: msgpack empty root\n"
                "==42==ERROR: AddressSanitizer: ABRT on unknown address 0x1\n"
                "    #0 0x1 in LLVMFuzzerTestOneInput\n"
            )
            p_sym = os.path.join(tmp, "0-sym.log")
            with open(p_sym, "w") as handle:
                handle.write(sym_no_loc)
            _, out, _ = run(p_sym, p1)
            self.assertIn("2 logs in 1 buckets", out)
            self.assertIn("llvm-symbolizer", out)
            # A symbolized crash with an unsymbolized frame below --frames does not warn.
            deep = (
                "==42==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1\n"
                "READ of size 1 at 0x1 thread T0\n"
                "    #0 0x1 in f0 /src/a.c:1:1\n"
                "    #1 0x2 in f1 /src/a.c:2:1\n"
                "    #2 0x3 in f2 /src/a.c:3:1\n"
                "    #3 0x4  (/work/app+0x9999)\n"
            )
            p_deep = os.path.join(tmp, "deep.log")
            with open(p_deep, "w") as handle:
                handle.write(deep)
            _, out, _ = run(p_deep)
            self.assertNotIn("llvm-symbolizer", out)


class AssertionTests(unittest.TestCase):
    def abrt(self, before: str, func: str = "TranslateHetTable", line: int = 1495, kind: str = "ABRT") -> str:
        header = (
            "==10==ERROR: AddressSanitizer: ABRT on unknown address 0x1\n"
            if kind == "ABRT"
            else "==10== ERROR: libFuzzer: deadly signal\n"
        )
        return (
            before + "\n" + header
            + "    #0 0x1 in __assert_fail (/lib/x86_64-linux-gnu/libc.so.6+0x39e95)\n"
            + "    #1 0x2 in %s /src/SBaseFileTable.cpp:%d:5\n" % (func, line)
            + "    #2 0x3 in LoadHetTable /src/SBaseFileTable.cpp:1600:9\n"
            + "    #3 0x4 in LLVMFuzzerTestOneInput /src/fuzz/archive_fuzzer.cpp:20:5\n"
        )

    def test_distinct_asserts_in_one_function_get_different_buckets(self):
        first = self.abrt(
            "storm_archive_fuzzer: /src/SBaseFileTable.cpp:1495: TMPQHetTable *TranslateHetTable(TMPQExtHeader *): "
            "Assertion `pHetHeader->dwVersion == 1' failed.",
            line=1495,
        )
        second = self.abrt(
            "storm_archive_fuzzer: /src/SBaseFileTable.cpp:1515: TMPQHetTable *TranslateHetTable(TMPQExtHeader *): "
            "Assertion `pHetHeader->dwVersion == 2' failed.",
            line=1515,
        )
        shifted = self.abrt(
            "storm_archive_fuzzer: /src/SBaseFileTable.cpp:1503: TMPQHetTable *TranslateHetTable(TMPQExtHeader *): "
            "Assertion `pHetHeader->dwVersion == 1' failed.",
            line=1503,
        )
        s1 = cb.signature(cb.analyze(first), 3)
        s2 = cb.signature(cb.analyze(second), 3)
        s_shifted = cb.signature(cb.analyze(shifted), 3)
        self.assertEqual(s1, ("ABRT: assert(pHetHeader->dwVersion == 1)", "TranslateHetTable", "LoadHetTable"))
        self.assertEqual(s2, ("ABRT: assert(pHetHeader->dwVersion == 2)", "TranslateHetTable", "LoadHetTable"))
        self.assertNotEqual(cb.bucket_id(s1), cb.bucket_id(s2))
        self.assertEqual(s1, s_shifted)

    def test_assertion_formats_across_toolchains(self):
        cases = [
            # glibc / libstdc++
            ("prog: src/a.c:10: void f(): Assertion `x != 0' failed.", "x != 0", "ABRT"),
            ("/usr/include/c++/13/bits/stl_vector.h:1125: std::vector<int>::reference "
             "std::vector<int>::operator[](size_type): Assertion '__n < this->size()' failed.",
             "__n < this->size()", "ABRT"),
            # macOS / FreeBSD (with and without function)
            ("Assertion failed: ((x & 1) == 0), function parse, file src/a.c, line 2.",
             "(x & 1) == 0", "deadly signal"),
            ("Assertion failed: (x > 0), file src/a.c, line 2.", "x > 0", "ABRT"),
            # musl (including C++ operator() and parenthesized subexpressions)
            ("Assertion failed: (a && (b ? 1 : 0)) (src/foo.cc: Foo::operator(): 42)",
             "(a && (b ? 1 : 0))", "ABRT"),
            # OpenBSD / NetBSD / Cygwin
            ('assertion "len <= cap" failed: file "src/buf.c", line 99, function "grow"',
             "len <= cap", "ABRT"),
            # libc++ hardening (LLVM 18+ and legacy)
            ("/opt/llvm/include/c++/v1/vector:414: libc++ Hardening assertion __n < size() failed: "
             "vector[] index out of bounds", "__n < size()", "ABRT"),
            ("/opt/llvm/include/c++/v1/vector:414: assertion __n < size() failed: out of bounds",
             "__n < size()", "ABRT"),
        ]
        for line, expected, kind in cases:
            result = cb.analyze(self.abrt(line, kind=kind))
            self.assertEqual(result["kind"], "%s: assert(%s)" % (kind, expected), line)
        # Assertion separated from ASan banner by a 60-line custom signal-handler backtrace.
        backtrace = "\n".join("    @ 0x%x frame_%d()" % (i, i) for i in range(60))
        far = self.abrt("prog: src/a.c:10: void f(): Assertion `n > 0' failed.\n" + backtrace)
        self.assertEqual(cb.analyze(far)["kind"], "ABRT: assert(n > 0)")

    def test_property_wins_over_assert_in_harness(self):
        log = (
            "PROPERTY: round-trip: json output differs\n"
            "prop_fuzzer: prop_fuzzer.c:10: void fail(): Assertion `0' failed.\n"
            "==10==ERROR: AddressSanitizer: ABRT on unknown address 0x1\n"
            "    #0 0x1 in __assert_fail (/lib/x86_64-linux-gnu/libc.so.6+0x39e95)\n"
            "    #1 0x2 in fail /src/fuzz/prop_fuzzer.c:10:3\n"
            "    #2 0x3 in LLVMFuzzerTestOneInput /src/fuzz/prop_fuzzer.c:28:3\n"
        )
        self.assertEqual(cb.signature(cb.analyze(log), 3),
                         ("ABRT", "PROPERTY: round-trip: json output differs (prop_fuzzer.c)"))


class BucketTests(unittest.TestCase):
    def test_same_bug_different_lines_share_bucket(self):
        code, out, _ = run("--json", os.path.join(FIX, "linux"))
        self.assertEqual(code, 0)
        data = json.loads(out)
        uaf = [b for b in data["buckets"] if b["kind"] == "heap-use-after-free READ"]
        self.assertEqual(len(uaf), 1)
        self.assertEqual(len(uaf[0]["logs"]), 2)

    def test_logs_with_nul_bytes_are_read(self):
        with open(os.path.join(FIX, "native", "heap.log"), "rb") as handle:
            text = handle.read()
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "copy-0"))
            with open(os.path.join(tmp, "copy-0", "log"), "wb") as handle:
                handle.write(b"target output\x00\x01\x00\n" + text)
            with open(os.path.join(tmp, "crash-1"), "wb") as handle:
                handle.write(b"\x00\x01binary input")
            code, out, _ = run("--json", tmp)
        data = json.loads(out)
        self.assertEqual([b["kind"] for b in data["buckets"]], ["heap-buffer-overflow READ"])
        self.assertEqual(len(data["skipped"]), 1)

    def test_nul_bytes_after_the_first_4k_are_dropped(self):
        with open(os.path.join(FIX, "js", "throw-string.log"), "rb") as handle:
            text = handle.read()
        text = b"ordinary output\n" * 400 + text.replace(b"==32705== Uncaught", b"\x00==32705== Uncaught")
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "late-nul.log")
            with open(path, "wb") as handle:
                handle.write(text)
            self.assertEqual(cb.analyze(cb.read_text(path))["kind"], "Uncaught Exception: boom N")

    def test_markdown_and_binary_skipping(self):
        code, out, _ = run(os.path.join(FIX, "native"))
        self.assertEqual(code, 0)
        self.assertIn("## Crash buckets: 13 logs in 12 buckets", out)
        self.assertIn("| stack-buffer-overflow WRITE | copy_field > parse_record | lib.c:7 |", out)
        self.assertIn("Skipped 1 binary files", out)
        last_rows = [line for line in out.splitlines() if line.startswith("| ")][-2:]
        self.assertTrue(any("no crash detected" in row for row in last_rows))

    def test_ignore_pattern_and_depth(self):
        _, out, _ = run("--json", "--frames", "1", "--ignore", "^copy_field$", os.path.join(FIX, "native", "stack.log"))
        data = json.loads(out)
        self.assertEqual(data["buckets"][0]["frames"], ["parse_record"])

    def test_missing_path(self):
        code, _, err = run("does-not-exist")
        self.assertEqual(code, 1)
        self.assertIn("not found", err)

    def test_several_locations_are_listed_and_flagged(self):
        # The same function crashing at two lines: one bucket, two locations.
        code, out, _ = run(os.path.join(FIX, "linux", "uaf-1.log"), os.path.join(FIX, "linux", "uaf-2.log"))
        self.assertEqual(code, 0)
        self.assertIn("/src/libpng/pngread.c:120 (1); /src/libpng/pngread.c:123 (1)", out)
        self.assertIn("may hold distinct bugs", out)

    def test_roots_are_stripped_from_locations(self):
        text = (
            "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1\n"
            "READ of size 1 at 0x1 thread T0\n"
            "    #0 0x1 in parse %s/src/p.c:10:3\n"
            "    #1 0x2 in LLVMFuzzerTestOneInput %s/fuzz/p_fuzzer.c:5:3\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            for name, root in (("a.log", "/ckout"), ("b.log", "/ckout.seclab-worktrees/abc")):
                with open(os.path.join(tmp, name), "w") as handle:
                    handle.write(text % (root, root))
            _, out, _ = run("--json", "--root", "/ckout", "--root", "/ckout.seclab-worktrees/abc", tmp)
        bucket = json.loads(out)["buckets"][0]
        self.assertEqual(bucket["locations"], {"src/p.c:10": 2})
        self.assertEqual(bucket["frames"], ["parse"])

    def test_a_root_through_a_symlink_matches_real_paths(self):
        # Runtimes and symbolizers print real paths (macOS: /private/tmp for /tmp).
        with tempfile.TemporaryDirectory() as tmp:
            real = os.path.join(os.path.realpath(tmp), "repo")
            os.makedirs(real)
            link = os.path.join(tmp, "link")
            os.symlink(real, link)
            log = os.path.join(tmp, "a.log")
            with open(log, "w") as handle:
                handle.write("==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1\n"
                             "    #0 0x1 in parse %s/src/p.c:10:3\n" % real)
            _, out, _ = run("--json", "--root", link, log)
        self.assertEqual(json.loads(out)["buckets"][0]["locations"], {"src/p.c:10": 1})

    def test_launcher_logs_are_named_by_run(self):
        self.assertEqual(cb.example_name("/x/runs/repro-h-3/copy-0/log"), "repro-h-3")
        self.assertEqual(cb.example_name("/x/runs/h-long1/copy-2/log"), "h-long1/copy-2")
        self.assertEqual(cb.example_name("/x/logs/crash-1.log"), "crash-1.log")

    def test_bad_regex(self):
        code, _, err = run("--ignore", "(", os.path.join(FIX, "native"))
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
