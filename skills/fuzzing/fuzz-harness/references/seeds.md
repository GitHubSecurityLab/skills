# Seeds and dictionaries

## Reads

What the steps in this file read. Paths are relative to `.seclab/fuzz/`
unless they start with `.seclab/`:
- `targets/<id>.md`: Harness (format, corpus and dictionary paths), Scope
  files, Sinks. `sinks/<id>.tsv` for boundary-value seeds.
- The language skill for seed and dictionary mechanics of the engine.

## Steps

1. **Collect seeds,** in this order. Put them in `corpus/<harness>/`
   (Jest: the test's directory in `.cifuzz-corpus/`; see the language
   skill), each in the harness's input layout (step 2). As each source's
   seeds go in, note the source, and the generator if one wrote them, in
   the target file's Notes.
   1. The previous campaign's corpus for this harness (`archive/`, or a
      merged corpus carried into a new campaign).
   2. Inputs committed by existing harnesses (seed directories, regression
      inputs, `*_seed_corpus.zip` or what an OSS-Fuzz `build.sh` zips).
   3. ClusterFuzzLite or CI corpus artifacts, when the project has them.
   4. The project's own test data, examples and fixtures (`tests/`,
      `testdata/`, `examples/`, `fixtures/`, `corpus/`), and the values its
      tests pass where the harness takes input (step 2), such as the
      document, the options the input selects, or, for a call-sequence
      harness, each test's calls in order. Setup that the harness holds
      fixed isn't a seed.
      - Values written inline, such as strings and byte arrays: copy them.
      - Values the tests build in code: add a line to the entry point (for
        a call sequence, to each call the harness picks) that writes its
        arguments to a new numbered file under `.seclab/fuzz/`, and run the
        tests. Then remove the line, and check with `git status` that no
        project file is left changed.

      Such values also seed harnesses that take no files, such as typed
      ones (step 2).
   5. For a project on OSS-Fuzz, its harness's public corpus, for local
      use only (minimize it after the import): `https://storage.googleapis.com/<project>-backup.clusterfuzz-external.appspot.com/corpus/libFuzzer/<fuzzer>/public.zip`,
      where `<fuzzer>` is the harness's name with a `<project>_` prefix
      unless it already starts with one (`cjson_read_fuzzer`,
      `md4c_fuzz-mdhtml`). The project's OSS-Fuzz `Dockerfile` and
      `build.sh` name its seed archives and dictionaries.
   6. Well-licensed test suites for the format.
   7. Small valid inputs written from the format's specification: one per
      message type, opcode, record kind or `case` of the parser's dispatch
      code. For complex formats where mutation rarely produces valid
      structure, a generator script in
      `.seclab/fuzz/generators/<harness>.py` that writes many well-formed
      variants, deterministically (fixed seed).

   Add deliberately broken variants too (truncated, wrong magic, fields out
   of range, nested one level too deep): error-handling code that still
   processes attacker data is attack surface. Sources from outside the
   project (5 and 6) stay local and are never proposed upstream.
   - If the corpus passes about 10,000 files after an import: minimize it
     before the gate (`fuzz-coverage`'s corpus.md).
   - After an import, list the files above the harness's input cap
     (`find <dir> -type f -size +<cap>c`). They slow every execution: keep
     them only if the format needs that size, and then raise the cap.
   - For each construct that nests, such as arrays or objects: run the
     harness once on an input nested a million levels deep (the language
     skill's triage.md, "Reproduce"). If the parser has no depth limit, its
     stack overflows. Normal runs miss that, because the input cap keeps
     their inputs too short.
     - If the harness has a size limit of its own: lift it for this run.
     - If the run crashes: triage it like an external crash
       (`fuzz-triage`, "Collect"), with the limit still lifted.
     - Keep these inputs out of the corpus, where they would slow down
       every run.
2. **Write seeds in the harness's input layout,** so each one means what
   it says:
   - raw-bytes harnesses (a format parser taking `bytes`, `byte[]`,
     `Buffer`, or one Java `String` with a length above the largest seed)
     take the format's files as they are;
   - a harness designed with an options prefix (`SKILL.md`, "Design the
     harness"): put the prefix's bytes in front of each format file as it
     goes into the corpus, valid or broken. Zeros will do; the fuzzer
     varies them. Inputs this harness saved since it got its prefix go in
     as they are;
   - any other project's harness with options, whatever its layout: seed
     it from its own inputs (sources 1–3 and 5), which are in its layout
     already. Add a format file only where its layout is simple to write:
     the bytes its prefix accepts in front (`cjson_read_fuzzer`: four
     ASCII `0` or `1` characters, and a NUL at the end), or one zero byte
     appended per option it reads from the end, if each reads one byte
     (`ConsumeBool`, a range of up to 256 values);
   - typed harnesses (FuzzTest domains, Jazzer typed parameters) don't map
     files to arguments: use the engine's seed mechanism (`.WithSeeds`,
     Jazzer's `@ValuePool`; the language skill).

   The gate's seeds-only replay (gate.md, "Reaches the target") shows a
   mismatch between the seeds and the layout.
3. **Dictionary** in `dict/<harness>.dict`, existing ones first:
   - the project's own (`*.dict` next to its fuzzers or in its OSS-Fuzz
     project); for C/C++, the tokens the compiler extracts
     (`AFL_LLVM_DICT2FILE`, `fuzz-c-cpp`) and libFuzzer's "Recommended
     dictionary" at the end of a round's log (without `# Uses:`);
   - string literals in the scope files, every quote style, without
     format strings, messages, includes and module paths; keep those the
     code compares:
     <!-- ci: dict-literals -->
     ```sh
     echo '# literals from the scope files' >> .seclab/fuzz/dict/<harness>.dict
     grep -h -v -E -e '^[[:space:]]*(import[[:space:]]|#[[:space:]]*include|export[[:space:]].*[[:space:]]from[[:space:]])' \
       -e '(require|import)\(' <scope_files> \
       | grep -o -E -e '"([^"\\]|\\.){2,32}"' -e "'([^'\\\\]|\\\\.){2,32}'" -e '`[^`$\\]{2,32}`' \
       | LC_ALL=C grep -v -e '%' -e ' ' -e '[^ -~]' | sed -E 's/^.(.*).$/"\1"/' \
       | LC_ALL=C grep -x -E '"([^"\\]|\\["\\]|\\x[0-9A-Fa-f]{2})*"' | sort -u >> .seclab/fuzz/dict/<harness>.dict || :
     ```
   - keywords and tag names from the format spec, field separators;
   - for a common format, the matching dictionary from AFL++, such as
     `xml.dict` (https://github.com/AFLplusplus/AFLplusplus/tree/stable/dictionaries);
   - keep it focused: dozens to a few hundred entries from this format.

   File syntax (libFuzzer, AFL++, Jazzer, Jazzer.js): one entry per line,
   `name="value"` or `"value"`, `#` comments, printable ASCII, escapes
   `\\`, `\"`, `\xAB`; any other line, or an empty file, stops libFuzzer.
   Once it's written, record its path in the target file's Harness
   section.

## Seeds proposed upstream

Only the project's own files or files the generator produced, with a clear
license. Never an input that reaches a held-back bug.

## Done when

- The corpus has valid and broken seeds for the main variants of the format
  (or the engine's structured equivalent), and the dictionary covers the
  format's keywords and the magic values in scope.
- Sources and paths are recorded.

## Pitfalls and shortcuts to reject

- Large seeds. They slow every execution; trim to the smallest input that
  shows the feature.
- Removing a seed that crashes. A crash on the seeds is a blocking bug:
  triage it now (`fuzz-triage`) and keep the seed, which checks the fix.
- Copying sample files of unknown origin into the project's repository.
- Huge generic dictionaries. Tokens from other formats dilute mutation.

## Writes

What the steps in this file write or change. Paths are relative to
`.seclab/fuzz/` unless they start with `.seclab/`:
- `corpus/<harness>/`, `dict/<harness>.dict`, `generators/`.
- `targets/<id>.md`: Harness (corpus, dictionary), Notes (seed sources).
