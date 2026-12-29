/** "52 lines added, 12 removed" for a diff written by `diffLines`. */
export function changeCount(diff: string) {
  const rows = diff.split("\n");
  const [added, removed] = ["+", "-"].map((mark) => rows.filter((row) => row.startsWith(mark)).length);
  return `${added} line${added === 1 ? "" : "s"} added, ${removed} removed`;
}
