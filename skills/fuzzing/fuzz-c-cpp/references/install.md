# C/C++ toolchain and install plan

## Check without running project code

clang, `lld`, the sanitizer and libFuzzer runtimes, `llvm-profdata`,
`llvm-cov` and `llvm-symbolizer` must all be the same LLVM version: 17 or
later, for FuzzTest 20 or later (`fuzztest.md`). If an installed version
fits, use it. `<llvm_bin>` is its directory:
- Debian and Ubuntu: `/usr/lib/llvm-<v>/bin` for version `<v>`;
- Fedora: `/usr/bin`;
- macOS: `$(brew --prefix llvm)/bin`, i.e. `/opt/homebrew/opt/llvm/bin`
  on Apple silicon and `/usr/local/opt/llvm/bin` on Intel Macs. Apple's
  own clang has no libFuzzer runtime.

Check their versions, and check that a libFuzzer binary links:

<!-- ci: c-toolchain-check -->
```sh
<llvm_bin>/clang --version; <llvm_bin>/llvm-cov --version; <llvm_bin>/llvm-profdata --version
printf 'extern "C" int LLVMFuzzerTestOneInput(const unsigned char*, unsigned long){return 0;}' \
  | <llvm_bin>/clang++ -x c++ -fsanitize=fuzzer,address - -o .seclab/fuzz/build/toolchain-check && echo libFuzzer ok
rm -f .seclab/fuzz/build/toolchain-check
PATH="$HOME/.local/bin:$PATH" afl-fuzz --version   # AFL++, for long runs on Linux
```

## Install plan

List only what's missing, for the project's build system. Who runs each
command, and when `sudo` is allowed: `fuzz-harness`'s build.md,
"Toolchain". With `apt-get`, `sudo apt-get update` goes before the first
`apt-get install`, in the same command: fresh images, including the
devcontainer, ship without package lists.

| What | When | Debian, Ubuntu | macOS (Homebrew) | Time |
|---|---|---|---|---|
| LLVM: clang, `lld`, runtimes, tools | no installed version fits | `sudo apt-get install -y clang-<v> lld-<v> llvm-<v> libclang-rt-<v>-dev` | `brew install llvm` (needs the Xcode Command Line Tools) | under a minute |
| CMake | `CMakeLists.txt` | `sudo apt-get install -y cmake ninja-build` | `brew install cmake ninja` | seconds |
| Meson | `meson.build` | `sudo apt-get install -y meson ninja-build` | `brew install meson` | seconds |
| autotools | `configure.ac` | `sudo apt-get install -y autoconf automake libtool pkg-config make` | `brew install autoconf automake libtool pkg-config` | seconds |
| Bazel | `MODULE.bazel`, `WORKSPACE` | Bazelisk as `~/.local/bin/bazel` (below) | `brew install bazelisk` | seconds; the first build downloads Bazel |
| AFL++ | Linux, for long runs, unless the engine is FuzzTest (`SKILL.md`, "Choose the harness format and engine") | `sudo apt-get install -y build-essential lld-<v> llvm-<v>-dev`, then build a release (`aflpp.md`) | optional: `brew install afl++` | 1–3 minutes |
| The project's own dependencies | its README, CI files, OSS-Fuzz `Dockerfile` | as they say | as they say | varies |

Times were measured on a clean Ubuntu 24.04 with a fast network; slower
machines take a few times longer.

- **`<v>`** is the installed LLVM version that fits. Without one, it's the
  newest version that the system's packages offer. After
  `sudo apt-get update`, this command shows it:
  `apt-cache search --names-only '^clang-[0-9]+$' | sort -V | tail -n 1`.
  One version serves every engine.
  - If that's too old, as on Ubuntu 22.04: add LLVM's own repository
    (https://apt.llvm.org), and install its stable version.
- **Other Linux systems:** install the same tools with the system's
  package manager. Fedora: `sudo dnf install -y clang lld llvm
  compiler-rt`; AFL++ also needs `gcc-c++ make llvm-devel`.
- **AFL++ on Linux** keeps going past crashes, while a libFuzzer copy stops
  at its first finding. Plan it at a campaign's setup, although only the
  long runs need it:
  - If the environment is disposable, install it with the rest.
  - Otherwise, offer it in the plan, and install it only after a yes.
    Without AFL++, long runs use libFuzzer copies.

Bazelisk on Linux:

<!-- ci-skip: installs Bazelisk into ~/.local/bin; there's no Bazel toy -->
```sh
mkdir -p ~/.local/bin
curl -fsSL -o ~/.local/bin/bazel \
  "https://github.com/bazelbuild/bazelisk/releases/download/v1.30.0/bazelisk-linux-$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')"
chmod +x ~/.local/bin/bazel
```
