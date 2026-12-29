/** Machines come from the image's copy when the mounted config folder lacks the file. */
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const { loadMachines } = await import("../lib/machines.ts");
const root = mkdtempSync(join(tmpdir(), "config-"));
for (const name of ["engine", "config", "config-default"]) mkdirSync(join(root, name));
process.chdir(join(root, "engine"));
assert.deepEqual(loadMachines(), []);
writeFileSync(join(root, "config-default", "machines.json"), JSON.stringify({ machines: [{ id: "shipped" }] }));
assert.equal(loadMachines()[0].id, "shipped");
writeFileSync(join(root, "config", "machines.json"), JSON.stringify({ machines: [{ id: "own" }] }));
assert.equal(loadMachines()[0].id, "own");
console.log("3 checks passed");
