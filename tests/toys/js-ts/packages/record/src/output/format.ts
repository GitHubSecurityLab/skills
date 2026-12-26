// No target imports this module: the fuzz build compiles it all the same, and it counts as uncovered.
export function format(fields: string[]): string {
  return fields.join(",");
}
