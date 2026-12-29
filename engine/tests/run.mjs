/** Runs every test that needs neither the API nor a real service. The four e2e tests are started by ../scripts/e2e_*.py. */
import { spawn } from "node:child_process";
import { readdirSync } from "node:fs";

// These need the API (scripts/e2e_*.py), or are only reports about the planner.
const OTHERS = new Set(["run.mjs", "agentic.mjs", "deploy-api-e2e.mjs", "ops-engine.mjs", "release-e2e.mjs", "decide-path.mjs", "run-scenarios-150.mjs", "scenarios-150.mjs"]);
const run = (file) =>
  new Promise((done) => {
    let out = "";
    const child = spawn(process.execPath, ["--no-warnings", "--import", "./tests/support/resolve-ts.mjs", `tests/${file}`], { env: { ...process.env, OPS_ENV_FILE: "" } });
    child.stdout.on("data", (data) => (out += data));
    child.stderr.on("data", (data) => (out += data));
    child.on("close", (code) => done({ file, code, out }));
  });
const results = await Promise.all(readdirSync("tests").filter((file) => file.endsWith(".mjs") && !OTHERS.has(file)).map(run));
for (const { file, code, out } of results) console.log(code ? `FAIL ${file}\n${out}` : `ok   ${file}`);
process.exit(results.some((item) => item.code) ? 1 : 0);
