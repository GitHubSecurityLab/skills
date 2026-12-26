// An ES module (the package's "type"), fuzzing the compiled TypeScript.
import { parseRecord } from "../../../.seclab/fuzz/build/ts/packages/record/src/record.js";

export function fuzz(data) {
  parseRecord(data);
}
