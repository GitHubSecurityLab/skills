# Build

Fuzzing builds should come from the project's own build system, so
harnesses can be contributed upstream and maintainers can rebuild them.

## Reads

What the steps in this file read. Paths are relative to `.seclab/fuzz/`
unless they start with `.seclab/`:
- `CAMPAIGN.md`: Settings, Disposable environment, Harnesses.
- The language skill for exact flags and commands: `fuzz-c-cpp`,
  `fuzz-java` or `fuzz-js`.

## Build variants

| Language | Variants |
|---|---|
| C/C++, `LLVMFuzzerTestOneInput` | `libfuzzer` (fuzzer + ASan + UBSan), `coverage` (source-based coverage, no sanitizers); for AFL++ long runs `aflpp-plain` (AFL++ compiler, no sanitizer), `aflpp` (+ ASan + UBSan) and `cmplog` (CmpLog); optional `msan` (Linux) and `ubsan-int` (integer checks) |
| C/C++, FuzzTest | `fuzztest` (fuzzing mode + ASan + UBSan), `coverage` |
| Java | the project's test build with `jazzer-junit`, plus a classpath file for Jazzer's standalone driver, which every run uses; coverage through the JaCoCo agent |
| JS/TS | the project's install (`npm ci` or equivalent) with Jazzer.js; coverage through Istanbul |

## Steps

1. **First-build notice.** If `CAMPAIGN.md` says it wasn't shown yet,
   show it before running any project command (see `fuzz-campaign`,
   "Setup card").
2. **Toolchain.** Check what the language skill requires (compilers,
   engine versions, build tools) with the check in its `install.md`, which
   runs no project code. Record the versions in the target file, in the
   block of the harness being built. At campaign setup, no target file
   exists yet: the check then only makes the install plan.
   - **Install plan** from the language skill's `install.md`: only what's
     missing for this project, each item with the command for this OS and
     the expected time. Record what was installed in `decisions.md`.
   - Installs go to user level where possible: Homebrew, `~/.local`, fnm,
     SDKMAN, or project-local Maven and npm dependencies. The agent runs
     these itself, in interactive mode only after the user approves the
     plan at the build changes checkpoint (below).
   - **Build changes checkpoint** in interactive mode: show the install
     plan and ask before installing; a campaign asks first in its setup
     card (`fuzz-campaign`, "Setup card"). Changes to build files are
     asked about after step 4 chooses them.
   - `sudo` and system settings changes (system package installs such as
     `apt-get`, installing Homebrew itself, `afl-system-config`) only when
     the environment is disposable. On the user's own machine, print the
     command for the user to run, or use the engine's documented
     environment workaround.
3. **Understand the project's build.** Find the build system, existing
   fuzzing or sanitizer options (e.g. a CMake `*_FUZZ*` or `*_SANITIZE*`
   option, an existing `fuzz/` target, OSS-Fuzz's `build.sh`), and how the
   project builds its own tests.
4. **Choose the integration, in this order:**
   1. an existing fuzzing or sanitizer option of the project;
   2. a minimal addition in the project's style, e.g. a CMake option that
      adds the fuzz targets, or a test-scoped dependency;
   3. a standalone script `.seclab/fuzz/build/<variant>.sh` when changing the
      build isn't practical.

   In interactive mode, before changing a project build file, show which
   files change and how, and ask: the build changes checkpoint comes
   again for every such change.
5. **Build each variant in its own directory** under
   `.seclab/fuzz/build/<variant>/`: CMake `-B`, a Meson build directory, an
   autotools build directory (`../configure` from there), or the build tool's
   output option. Use the same compiler and flags for the library in
   every variant, and build libraries static where possible. Don't build
   the project's CLI tools or tests with fuzzer flags.
   - **Before the first build,** fill in the block from the language
     skill's run.md, "Environment (`--env`)", and add it to
     `.seclab/fuzz/env.sh`, below `F` and `L`. Every command from here on
     starts with `. .seclab/fuzz/env.sh;`: an agent's commands don't keep
     shell variables.
   - If the project can only build in-tree: build each variant in its own
     git worktree outside the checkout, synced to the checkout's working
     tree before each rebuild (`fuzz-c-cpp`'s build.md, "In-tree builds").
   - If the build is for another worktree `<tree>` (for a long run,
     `base` or the freshness check), its builds go into that worktree's
     own `.seclab/fuzz/build/` (`<tree_build>`). The checkout's builds stay
     as they are. Start each build command with this line instead of
     `. .seclab/fuzz/env.sh;`, and in JS also set `P` to the package
     directory in that worktree. The line also writes the worktree's
     `.seclab/.gitignore`, which keeps its `.seclab/` out of git, as
     `init.py` does in the checkout:
     <!-- ci: worktree-build -->
     ```sh
     . .seclab/fuzz/env.sh && cd "<tree>" && F="$PWD/.seclab/fuzz" && mkdir -p "$F/build" && printf '*\n' > .seclab/.gitignore || exit 1;
     ```
     If the project builds only in-tree: `fuzz-c-cpp`'s build.md, "In-tree
     builds".
6. **Verify each variant.** The fuzz binary or test class exists, and the
   target library itself is instrumented: C/C++ by its object files'
   symbols, Java by plain `INFO: Instrumented <class>` lines (not
   `with custom hooks only`), JS by the target's files in the lcov (the
   language skill's build.md, "Instrumentation checks").
7. **Fuzzing-only patches,** when coverage analysis finds a blocker that
   fuzzing can't pass (checksums, signatures, random seeds, time checks):
   - C/C++: guard the change with
     `#ifdef FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION`, and define that macro
     in every fuzzing and coverage variant;
   - Java/JS: prefer a replace hook (`fuzz-java`, `fuzz-js`) or harness setup
     over editing sources;
   - commit it separately as `fuzz(fuzzing-mode): <what>`;
   - note in the target file that crashes past this point must be checked
     with a valid checksum or signature during triage.
8. **Commit and record.** Build changes become `fuzz(build): <what>`
   commits on the campaign branch. Record the variants and their build
   commands in the target file (Harness, Build variants).

   `built-from` applies to the whole `<variant>` directory, so build every
   harness that uses `<variant>` (e.g. list every harness in `--target`)
   before recording it; don't record `built-from` after rebuilding only a
   subset of the variant's harnesses. Then record the commit it came from,
   and whether the checkout had uncommitted changes:
   <!-- ci: build-record -->
   ```sh
   c=$(git rev-parse HEAD); [ -z "$(git status --porcelain)" ] || c="$c+uncommitted"
   echo "$c" > .seclab/fuzz/build/<variant>/built-from
   ```
   `<variant>` is the build's directory under `.seclab/fuzz/build/`:
   - C/C++: the variant's directory;
   - Java: `jazzer/`; write it after the project's build and its classpath
     file;
   - TypeScript: `ts/`;
   - plain JS builds nothing there.

   A build of uncommitted changes, such as a new harness, records
   `<sha>+uncommitted`, which step 9 always calls stale: by then the
   changes may have been reverted or deleted. Once they're committed, and
   nothing changed since the build, record it again (`SKILL.md`,
   "Commit") — only if every harness in `<variant>` was built from that
   code; otherwise rebuild the remaining harnesses in `<variant>` first.

   After a build change, including a fuzzing-only patch (step 7), each
   harness built with it goes through the gate before any other run
   (gate.md next to this file). Rebuilding untouched sibling harnesses in
   the coverage build (`coverage/`, `jazzer/`, or `ts/`) after a library
   fix solely to measure combined coverage isn't a build change and needs
   no gate for those harnesses: their corpora are replayed, not fuzzed.
9. **Before reusing builds** (Resume, combined-coverage replays, or after
   code changes or anything that switched or reset the checkout), rebuild
   every harness in every variant this check calls stale. A build is
   current only if it was recorded at the current commit with no
   uncommitted changes, and the checkout still has none. A directory
   without `built-from`, from a build that failed or wasn't recorded, is
   stale too. `bin/` and `jacoco/` hold tools, not builds:
   <!-- ci: build-stale -->
   ```sh
   find -L .seclab/fuzz/build -mindepth 1 -maxdepth 1 -type d ! -name bin ! -name jacoco | while IFS= read -r d; do
     [ "$(cat "$d/built-from" 2>/dev/null)" = "$(git rev-parse HEAD)" ] &&
       [ -z "$(git status --porcelain)" ] || echo "stale: $d/"
   done
   ```
   While the checkout has uncommitted changes, such as a harness not yet
   committed, the check calls every build stale, including the ones just
   rebuilt: rebuild each variant once. Rebuilding is cheap: C/C++ and Java
   builds are incremental, and the TypeScript build compiles only what the
   target imports.

## When the build fails

Diagnose before changing flags at random: missing dependencies, `-Werror`
with sanitizer warnings, a `main()` in the library clashing with the
fuzzer's, uninstrumented shared libraries, incompatible compiler versions.
The language skill lists the common cases. If the target can't be built
after 3 distinct approaches: interactive mode asks the user; autonomous
mode sets it aside (status `set-aside`, the reason in its file) and moves
to the next target.

## Done when

- Every variant the next steps need builds from a recorded command and passes
  its instrumentation check, and the commit it was built from is recorded
  (step 8).
- Build changes are committed separately; tool versions are recorded.

## Pitfalls and shortcuts to reject

- A coverage build without the fuzzing-mode macro or the same fuzzing-only
  patches as the fuzzing build. Coverage then measures different code.
- Mixing compilers or LLVM versions between variants (coverage data from
  another LLVM version can't be merged).
- Instrumenting only the harness and not the library. The fuzzer then sees
  almost no coverage feedback.
- Disabling sanitizer checks to make the build pass.
- Editing `.gitignore` or committing build output.

## Writes

What the steps in this file write or change. Paths are relative to
`.seclab/fuzz/` unless they start with `.seclab/`:
- `targets/<id>.md`: Harness (build variants, commands and tool versions).
- `CAMPAIGN.md`: Targets status (`set-aside` when it applies).
- `decisions.md`: integration choice, installs.
