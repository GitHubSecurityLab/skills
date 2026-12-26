# Verdicts

Assign exactly one verdict per bucket, with a confidence (high, medium,
low) and the evidence behind it. The verdict says what the bug is, and
the confidence how sure it is; neither is a severity. A `vulnerability`
gets its severity from its report's CVSS score (report.md, "Severity").
The State (below) says where the finding stands, and the Fixed upstream
field says whether upstream fixed it.

| Verdict | Meaning | Evidence needed |
|---|---|---|
| `vulnerability` | Reachable by an attacker under the threat model, with security impact | the real entry point; the caller and its deployment (step 5 of "Deciding"); the impact (memory corruption, injection, DoS from a small input, ...) |
| `possible_vulnerability` | Would be a `vulnerability`, but no caller that meets step 5 of "Deciding" was found, though one could exist | what the bug needs from its caller and its deployment; where you looked; the impact it would have |
| `library_hardening` | A real bug with no realistic attacker path; the library should still defend itself | why no attacker path exists (e.g. only reachable with trusted configuration) |
| `harness_bug` | The bug is in our harness | the harness line at fault, or the API contract it violates |
| `oom` | Out of memory | input size vs. allocation size; a vulnerability only if the attacker controls an unbounded size from a small input |
| `timeout` | Hang or algorithmic blow-up (DoS); exponential ReDoS shows up here (quadratic: `fuzz-coverage`'s regex check) | input size vs. run time; the loop or pattern responsible |
| `assertion_failure` | An `assert()` or `abort()` in the target fired | what it guards; whether production builds keep it (a crash in production is DoS; a removed assert may hide memory corruption behind it) |
| `unexpected_exception` | An exception the API doesn't document (C++: uncaught, libFuzzer's `deadly signal`) | the exception and where; a robustness finding, not a vulnerability unless it causes DoS or corrupted state |
| `property_violation` | A property checked by the harness failed | the property, the input and the outputs; a vulnerability only when it shows security impact (e.g. a parser differential that enables a bypass) |

## State and Fixed upstream

| State | When | Evidence needed |
|---|---|---|
| `open` | the default | |
| `duplicate of <bucket>` | same root cause as another bucket; it takes that bucket's verdict | the shared root cause |
| `introduced by our fix for <bucket>` | the bug is in our fix for that bucket: the reproducer passes without our fixes and on upstream's HEAD (`SKILL.md`, "Rule out our own fixes") | the `base` run, the fix commit after which the reproducer fails, and the run on upstream's HEAD |
| `non-reproducible` | the inputs don't crash in `SKILL.md`'s "Reproduce" attempts | the suspected cause (threads, time, state) |
| `needs investigation` | unresolved: needs a human | what was tried and what is unclear |

A State doesn't change a bucket's Kind (its crash type) or its verdict,
except that a duplicate takes the verdict of the bucket it duplicates. A
bucket that isn't triaged yet, or is `non-reproducible`, has no verdict
(`-`).

For the hold-back rule (`fuzz-campaign`, safety rules), the bucket file
also keeps:
- the crash types that a `non-reproducible` bucket's inputs had in the
  runs that found them, e.g. `no crash detected` (was
  `heap-use-after-free READ`);
- an earlier verdict of `vulnerability` or `possible_vulnerability`, e.g.
  `timeout` (was `possible_vulnerability`).

**Fixed upstream** records the fixing commit, from the reproducer passing
on upstream HEAD, and whether the latest release is still affected. If
the release is still affected, raise "fixed upstream, not yet released"
with the user. Being fixed isn't being public, so nothing else changes.

Our own local fixes (fix.md) go in the bucket's Fix section.

## Impact by crash type

The table below is the starting point for step 5 of "Deciding" and for
the report's severity. It follows ClusterFuzz's default classification.
ASan's `SCARINESS` line gives a similar first hint. Read the report, not
only its title: a `SEGV` on a wild address can be a write.

| Crash type | Default impact | Questions |
|---|---|---|
| Out-of-bounds or use-after-free **write**, double free, variable-length array with a negative length (UBSan) | memory corruption, potentially code execution | the write's size and distance; does the attacker control offset and value? |
| Out-of-bounds or use-after-free **read** | information disclosure, or a crash | does the read data reach the attacker? how far, how much? |
| Object (bad cast) or function pointer used as the wrong type (UBSan), call through a null function pointer (the report's `pc` is 0) | from none (a harmless cast) or a crash to code execution | does the attacker control the object or the pointer, or is it only cast or unset? |
| Other `SEGV` near address 0 (below 4096), stack overflow from recursion, OOM, timeout, `assert`/`abort`, leak | availability only | a long-lived process that serves others? from a small input? |
| Other UBSan without a memory error (shift, signed overflow) | usually none by itself | is the value used as a size, an index, an allocation? |
| Java/JS detector finding (injection, path traversal, SSRF, deserialization, prototype pollution) | the detector's class | does the input reach the sink as syntax, through a real entry point? For prototype pollution: does the input choose the key (`fuzz-js`)? |
| Uncaught exception, property violation | robustness | does it corrupt state or bypass a check (a parser differential)? |

## Deciding

1. **Is it our harness?** The crash is in harness code, or the harness
   breaks a documented precondition (wrong length, non-terminated string,
   freed object, call order) → `harness_bug`. Whether the data is trusted
   is step 5's question, not this one. For example, a harness that passes
   3 bytes to `parse_header(buf, len)`, documented to need at least 4, has
   a `harness_bug`. A harness that fuzzes the configuration file parser,
   while the threat model says only administrators write that file, has
   no `harness_bug`: it respects the API. A crash there is a real bug
   without an attacker path (`library_hardening`, or the type-specific
   verdict).
2. **Does it reproduce?** No after `SKILL.md`'s "Reproduce" attempts →
   State `non-reproducible`.
3. **Same root cause as a known bucket?** → State `duplicate of <bucket>`
   (which bucket keeps its State: `SKILL.md`, "Find the root cause").
4. **Type of failure:** memory error, detector finding, property, exception,
   resource exhaustion, assertion.
5. **Attacker path:** using the threat model, name the real entry point.
   - The threat model lets attacker data reach it, and the impact (table
     above) matters under the threat model → `vulnerability` if it
     passes "Before `vulnerability`" below, whatever the crash type; the
     bucket's Kind keeps the crash type. That covers memory corruption,
     injection findings and confirmed impact. An availability-only bug
     is a `vulnerability` only where a DoS matters: a small input
     triggers it in a server or shared service that parses untrusted
     input.
   - Otherwise → `library_hardening` for memory errors, or the
     type-specific verdict.

   **Before `vulnerability`:** the bug's reproducer (`SKILL.md`, "Write
   the reproducer") calls the project's CLI or public API, and still
   fails on a build without fuzzing-only code. For C/C++, that's a build
   without the fuzzing-mode macro, like the project's regression tests:
   the macro turns on our fuzzing-only patches and the project's own
   `FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION` blocks. Then ask three
   devil's-advocate questions, and write down the answers:
   - Which caller passes attacker data here? Name it. A caller is code
     that calls this entry point. It can be the deployment the threat
     model names. For a library, that's how apps use it, e.g. "web
     servers decode uploaded images with it". A caller can also be an
     application, service or tool you found in the project or in
     dependents' code. The threat model's assumptions don't count, and
     neither does a binding on its own. The caller must run where the
     impact matters, e.g. a server for a DoS. It must also do everything
     the bug needs from it besides the data, such as options, other
     arguments, a call order or what it does with the result. That the
     API or the threat model's scope allows a choice doesn't show that a
     caller makes it.
   - Does a check before this entry point already reject these values?
   - Is the impact more than a crash of a process the attacker already
     controls?

   If the reproducer check, or the second or third answer, goes against
   `vulnerability`, take the "Otherwise" bullet above. If only the first
   answer does, the verdict is `possible_vulnerability` when such a
   caller could exist, e.g. one of a library's users or a deployer who
   sets an option, and the "Otherwise" bullet when none can.
6. **Unsure after this?** → State `needs investigation`, with the open
   question; the verdict says what's known so far. A caller nobody found
   isn't such a question: that's `possible_vulnerability`, with State
   `open`.

## Special cases

- **Fuzzing-only code** (a checksum or signature bypassed by our patch or
  the project's own `FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION` block): a
  crash behind the bypass gets the check in `SKILL.md`, "Find the root
  cause", before a verdict.
- **Leaks:** `library_hardening` by default; `vulnerability` only when an
  attacker can grow memory without bound in a long-lived process. Leaks
  from the fuzzing engine only: `SKILL.md`, "Group".
- **C/C++ reports that change the verdict** (a C++ standard-library
  check's abort, MSan, UBSan integer checks): `fuzz-c-cpp`'s triage.md,
  "Reading reports".
- **Dependencies:** if the root cause is in a dependency, vendored or
  not, the verdict stands, but the report goes to that project
  (report.md).
