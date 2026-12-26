# Jazzer.js setup

Jest `it.fuzz` tests: install as below, then follow `jest.md`, "Setup",
instead of the CLI targets section.

## Install (dev dependencies only)

Installing runs package scripts: the first-build notice applies.

<!-- ci-skip: the toys' package.json files pin the same version -->
```sh
npm install --save-dev --save-exact @jazzer.js/core@4.0.0
```

Use the project's package manager, and save exact versions
(`pnpm add -D -E`, `yarn add -D -E`). Pin every `@jazzer.js/*` package to
the same version. Commit the manifest and lockfile changes as
`fuzz(build): ...`.

## CLI targets

Add CLI targets under the directory the project uses for tests or tools
(e.g. `fuzz/<thing>.fuzz.js`), plus:
- an npm script:
  `"fuzz:<thing>": "mkdir -p fuzz/corpus/<thing> && jazzer fuzz/<thing>.fuzz.js fuzz/corpus/<thing> -- -max_total_time=60"`;
- a replay test in the project's runner (`regression.md`).

**TypeScript:** compile the sources to CommonJS, one-to-one and
unminified, into `.seclab/fuzz/build/ts/`. The target loads them from
there (`F` and `P` as in `run.md`). A compiled file's path there is its
source's path from the repository root.
- Not a bundle or a minified build: its lcov no longer matches the source
  files.
- Why CommonJS: it loads whatever the project's own module settings are.
  ESM output with `bundler` resolution keeps extensionless imports, which
  Node can't load. `--moduleResolution null` drops the project's setting:
  with `nodenext`, `tsc` would write ES modules.
- A config of ours extends the project's. Its `files` lists the modules
  the target imports, and tsc adds what they import. It compiles nothing
  else, since test runners also search `.seclab/` and would run compiled
  copies of the project's tests.
- Nothing may land in the project. `tsc` writes files from outside
  `--rootDir` next to their sources, so that's the repository root.
  `--declarationDir null` drops the project's own place for declarations.

<!-- ci: js-ts-build -->
```sh
rm -rf "$F/build/ts" && mkdir "$F/build/ts"; R=$(cd "$F/../.." && pwd); C="$R/<tsconfig>"
if [ -f "$C" ]; then
  printf '{"extends": "%s", "include": [], "files": ["%s"]}\n' "$C" "$R/<entry>" > "$F/build/tsconfig.json"
  "$P/node_modules/.bin/tsc" -p "$F/build/tsconfig.json" --noEmit false --emitDeclarationOnly false \
    --noEmitOnError false --incremental --tsBuildInfoFile "$F/build/ts/tsbuildinfo" --rootDir "$R" \
    --outDir "$F/build/ts" --declarationDir null --sourceMap --module commonjs --moduleResolution null ||
    echo "tsc exited $?: check the .js files"
  echo '{"type": "commonjs"}' > "$F/build/ts/package.json"
else
  echo "no $C: give the config that compiles the target's sources"; false
fi
```

- `<tsconfig>` is the path from the repository root of the config that
  compiles the target's sources: the one the project's build passes to
  `tsc` (`-p` or `-b`), else `tsconfig.json`. If that config only lists
  `references`, take the referenced one that includes the sources. A
  config without the project's `compilerOptions` still builds, with
  `tsc`'s defaults, which differ from the project's.
- `<entry>` is the path from the repository root of the module the target
  imports. For several modules, also in other packages, give `files` one
  `"%s"` per module, as in `["%s", "%s"]`, and pass one `"$R/<module>"`
  argument per module: the next build deletes this one's files.

`tsc` exits 2 on a type error, or on a project option that only fits ESM
(such as `verbatimModuleSyntax`). It still writes the files: the command
overrides the project's `noEmitOnError`. The build starts from an empty
`$F/build/ts` and keeps its build info there: a project's own build info
could make `tsc` skip files, and would be overwritten. So every file there
comes from this build. Check that the target's `.js` files are there: a
wrong `<entry>` also makes `tsc` exit 2, and leaves its `.js` file missing.

The `package.json` keeps an ESM package's `"type": "module"` from
applying to the compiled files. The source maps give stack traces the
`.ts` lines.

- If the sources import `.ts` paths: add
  `--rewriteRelativeImportExtensions`.
- If the code needs ESM (top-level `await`, `import.meta`): compile it,
  and only it, without `--module commonjs`, with `{"type": "module"}` and
  imports that name their `.js` files.
- When upstreaming: the target loads the project's own build output
  instead.

## Options

Give options as `jazzer` arguments (`npx jazzer --help`), or as
environment variables with a JSON value, such as `JAZZER_CUSTOM_HOOKS` and
`JAZZER_INCLUDES`. Full list: `docs/fuzz-settings.md`.

## Instrumentation checks

- **Files:** the gate's lcov, replayed with the fuzzing runs' `includes`
  and `excludes`, has `SF:` lines for the target's files. If it doesn't,
  those settings miss the files (`harness.md`, "What gets instrumented").
- **Feedback:** the gate run's status lines show `cov:`. If they don't,
  `dryRun` is on, as an option or in Jest's `.jazzerjsrc.json`
  (`jest.md`). `dryRun` turns off the fuzzing instrumentation but not
  Istanbul's, so the `SF:` lines still appear.
  <!-- ci: js-feedback-check -->
  ```sh
  grep -q '^#[0-9].* cov: ' "$F/runs/<run_id>/copy-0/log" || { echo "no coverage feedback: dryRun is on"; false; }
  ```
  Beyond that, a flat `cov:` counter proves nothing: a saturated corpus
  doesn't grow it either.
- **Detectors and hooks:** `JAZZER_VERBOSE=true` lists the loaded bug
  detectors and applied hooks.

## Common failures

| Symptom | Cause and fix |
|---|---|
| `Invalid type for Jazzer.js option` | An environment value isn't JSON of the right type (`true`, not `1`) |
| `` version `GLIBC_2.38' not found `` when Jazzer.js loads | Linux with glibc below 2.38: no prebuilt addon works, and there's no source build (`install.md`) |
