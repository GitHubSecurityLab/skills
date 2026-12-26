# Regular expressions applied to input (Java/JS)

A reached regex isn't cleared just because fuzzing hit no timeout: fuzzing
finds only the exponential kind of backtracking, as a timeout. Most ReDoS
is quadratic and takes seconds only past about 50,000 characters, far
beyond the fuzzer's inputs. A regex backtracks when one part can match the
same text in more than one way:
- nested or adjacent quantifiers over overlapping characters: `(a+)+`, or
  `\s*,\s*$` on a run of spaces;
- a repeated class before something that fails: `[\r\n]+$` on newlines
  that end in another character.

1. **List** the regexes in the regular-expression sink groups whose state
   is reached, with tries left, and keep only those whose subject (the
   text matched) comes from input. Write them one per line in
   `.seclab/fuzz/sinks/<id>.regex`, with three tab-separated fields:
   - the site, as `file:line`;
   - the flags, in JavaScript's letters, which `recheck` takes. For Java,
     `CASE_INSENSITIVE`, `MULTILINE` and `DOTALL` are `i`, `m` and `s`,
     whether set in `Pattern.compile` or inline at the pattern's start,
     such as `(?i)`. Take inline flags out of the pattern, since `recheck`
     can't parse them, and leave out Java's other flags;
   - the pattern as the engine sees it, with a string literal's escapes
     resolved. Write a tab, line break or other control character in it
     as a regex escape, such as `\t`, `\n` or `\x0b`: a raw one breaks
     the file's tab-separated lines.
2. **Screen and time** them with `recheck`. It tells which ones backtrack
   and, for most of those, writes an attack that should time out. It's
   optional and needs Node.js. Without `recheck`, read each regex for the
   shapes above and write the attack yourself: a prefix, a repeated part,
   and a suffix that makes the match fail. Your attack takes the place of
   `repro` below. In interactive mode, ask before installing `recheck`, as
   for the install plan. `recheck` installs under `.seclab/fuzz/tools/`,
   outside the project:
   <!-- ci: redos-check -->
   ```sh
   npm install --prefix "$F/tools/recheck" --ignore-scripts --no-audit --no-fund --loglevel=error recheck@4.5.0
   NODE_PATH="$F/tools/recheck/node_modules" SYNCKIT_TIMEOUT=30000 node -e '
   const fs = require("fs"), path = require("path"), vm = require("vm"), { checkSync } = require("recheck");
   const [list, out, limit] = process.argv.slice(1), goal = 2000 * limit, maxLength = 2 ** 22;
   fs.mkdirSync(out, { recursive: true });
   for (const [i, line] of fs.readFileSync(list, "utf8").split("\n").filter(Boolean).entries()) {
     const [site, flags, source] = line.split("\t");
     try {
       const r = checkSync(source, flags); // recheck itself can hang: SYNCKIT_TIMEOUT ends it
       if (r.status !== "vulnerable") { console.log(`${site}\t${r.status}`); continue; }
       const { pumps, suffix } = r.attack, re = new RegExp(source, flags.replace(/[gy]/g, ""));
       const attack = (n) => pumps.map((p) => p.prefix + p.pump.repeat(Math.max(n + p.bias, 0))).join("") + suffix;
       // Double the attack until a match takes 100 ms. From how the last times grew, estimate when it takes the goal.
       let n = 1, ms = 0, runs = [];
       while (runs.length < 3 || (ms < 100 && attack(n).length < maxLength)) {
         const text = attack(n *= 2), start = performance.now();
         try { vm.runInNewContext("re.test(text)", { re, text }, { timeout: goal }); }
         catch (e) { if (e.code !== "ERR_SCRIPT_EXECUTION_TIMEOUT") throw e; }
         ms = performance.now() - start;
         runs.push([text.length, ms]);
       }
       runs = runs.slice(-3);
       const growth = Math.sqrt(ms / runs[0][1]);
       while (ms < goal && attack(n).length < maxLength) { n *= 2; ms *= growth; }
       const file = path.join(out, String(i + 1));
       if (ms >= goal) fs.writeFileSync(file, attack(n));
       console.log(`${site}\t${r.complexity.type} ${r.complexity.degree || ""}\t` +
         runs.map(([chars, t]) => `${chars} chars ${Math.round(t)} ms`).join(", ") +
         (ms >= goal ? `\trepro: ${file} (${attack(n).length} chars)` : ""));
     } catch (e) { console.log(`${site}\tunknown\t${e.message}`); }
   }
   ' "$F/sinks/<id>.regex" "$F/sinks/<id>.redos" <input_timeout_s>
   ```
   Each regex prints one line, in the order of the list:
   - `safe`;
   - `unknown`: `recheck` couldn't parse or analyze it. Read the regex
     yourself;
   - its complexity and its match times at three attack sizes. The
     complexity is `exponential` or `polynomial` with its degree
     (`polynomial 2` is quadratic).
     - With `repro`: a file with an attack that should take twice the
       input timeout.
     - Without: this attack is fast in Node, but another one may be slow.
       Read the regex yourself.

   If the project is Java, `recheck` and the times follow JavaScript's
   engine, so for Java they're a lead.
3. **Confirm through the harness:** a harness can cut or reject long
   input, e.g. through Java `String` parameters and fields,
   `consumeString(maxLength)` or a size check. Such a bound stops the
   attack before it reaches the regex. If the harness has one, raise it
   first (`fuzz-harness`) to fit `repro`, and raise it again before each
   doubled replay if needed. Then put `repro` into the harness's input
   format (as is, if the harness passes its bytes on as text). Replay it as a
   reproduction (`fuzz-triage`, "Reproduce"), with the command in the
   language skill's triage.md, "Reproduce".
   - If this replay, or a doubled one below, times out: triage it like an
     external crash (`fuzz-triage`, "Collect"), with the verdict
     `timeout`. The attack is confirmed if triage puts the hang in the
     regex: its bucket's location or root cause is the regex's site. A
     hang elsewhere is a finding of its own that hides the regex: stop
     checking this regex, and name the hang's bucket in the group's Note,
     to check the regex again once that bug is fixed.
   - If the replay finishes, double the repeated part until a replay times
     out or the time stops growing: Java's engine, for one, may be faster
     than the one `recheck` timed.
     - If the time stops growing, a length limit or a filter stops the
       attack before the regex. For Java, the cause can also be that
       Java's engine doesn't backtrack on this pattern. If you find that
       limit or filter in the project's code, record the group as
       sanitized, with the limit's or filter's `file:line`.

A group still in state reached when this check ends has used its tries:
record "4 of 4 tries" in its Note, and why no attack was confirmed, e.g.
its regexes are `safe`, or their subject isn't from input.
