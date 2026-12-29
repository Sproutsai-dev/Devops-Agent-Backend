/** "Why is sptsbackend slow since 3 pm?": no reading is taken twice, the metrics cover that time, and the report answers. Run: node --import ./tests/support/resolve-ts.mjs tests/investigation-repeats.mjs */
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const registry = join(mkdtempSync(join(tmpdir(), "repeats-")), "services.yaml");
writeFileSync(registry, `services:
  sptsbackend:
    aliases: [sprouts backend, backend]
    containers: [sproutsbackend, sproutsbackend-consumers]
    logs:
      loki: {app: sprouts-prod, container: sproutsbackend}
`);
Object.assign(process.env, { OPS_REGISTRY_PATH: registry, PROMETHEUS_URL: "http://prom.test", AWS_BEARER_TOKEN_BEDROCK: "", FOLLOWUP_MODE: "auto" });

const HOSTS = ["metantz-prod-vm", "sprouts-prod-vm", "sprouts-test-vm"];
const asked = [];
let hot = false;
let history = true;
globalThis.fetch = async (input) => {
  const url = new URL(String(input?.url || input));
  if (url.host !== "prom.test") throw new Error(`no network in this test: ${url.host}`);
  const query = url.searchParams.get("query") || "";
  const time = Number(url.searchParams.get("time") || 0);
  asked.push({ query, time });
  if (!history && /_over_time/.test(query)) return new Response("too slow", { status: 503 });
  const peak = /^max_over_time/.test(query);
  const value = /last_seen/.test(query) ? Date.now() / 1000
    : /container_cpu/.test(query) ? (peak ? 3 : 1.4)
    : /container_memory/.test(query) ? 651 * 1024 * 1024
    : /network/.test(query) ? 300_000
    : /node_cpu/.test(query) ? (hot && peak ? 97 : 18.3)
    : /MemAvailable/.test(query) ? 38.9 : 62.6;
  return new Response(JSON.stringify({ data: { result: HOSTS.map((instance) => ({ metric: { name: "sproutsbackend", instance }, value: [time, String(value)] })) } }), { headers: { "content-type": "application/json" } });
};

const { newReads, answerFromReads } = await import("../lib/engine/followup.ts");
const QUESTION = "Why is sptsbackend slow since 3 pm?";
const done = (tool, args, status = "succeeded", summary = "read") => ({ tool, args, status, summary });
const prom = done("prom.query", { service: "sptsbackend", container: "sproutsbackend", datasource_uid: "P", datasource: "prometheus", question: QUESTION });

// The run the person reported: every way the model wrote the same read again.
for (const args of [{ service: "sproutsbackend" }, { service: "sptsbackend" }, { service: "backend", container: "sproutsbackend" }, { service: "sproutsbackend", instances: "sprouts-prod-vm" }])
  assert.deepEqual(newReads([{ tool: "prom.query", args }], [prom], QUESTION), [], JSON.stringify(args));
assert.deepEqual(newReads([{ tool: "grafana.query", args: { service: "sproutsbackend" } }], [prom], QUESTION), []);
// Another container, a wider set of servers, and another source after a failure are new.
assert.equal(newReads([{ tool: "prom.query", args: { service: "sproutsbackend-consumers" } }], [prom], QUESTION).length, 1);
assert.equal(newReads([{ tool: "prom.query", args: { service: "sproutsbackend" } }], [{ ...prom, args: { ...prom.args, instances: "sprouts-prod-vm" } }], QUESTION).length, 1);
assert.equal(newReads([{ tool: "grafana.query", args: { service: "sproutsbackend" } }], [{ ...prom, status: "failed" }], QUESTION).length, 1);
assert.equal(newReads([{ tool: "prom.query", args: { service: "sproutsbackend" } }], [{ ...prom, status: "failed" }], QUESTION).length, 0);

const logs = (args) => ({ tool: "logs.search", args: { service: "sproutsbackend", container: "sproutsbackend", ...args } });
// In one round: the same read once, and several filters as one read.
let next = newReads([logs({}), logs({ question: "what is slow" }), logs({ query: "timeout" }), logs({ query: "slow OR timeout" })], [prom], QUESTION);
assert.deepEqual(next.map((step) => step.args.query || ""), ["", "timeout OR slow"]);
const read = next.map((step) => ({ ...step, status: "succeeded", summary: "read" }));
assert.deepEqual(newReads([logs({}), logs({ query: "Timeout" }), logs({ service: "sptsbackend", container: "" })], read, QUESTION), []);
assert.deepEqual(newReads([logs({ query: "timeout OR deadlock" })], read, QUESTION).map((step) => step.args.query), ["deadlock"]);
// The API count is its own read, once.
assert.equal(newReads([logs({ find: "slowest API" }), logs({ find: "which endpoint" })], read, QUESTION).length, 1);
// Without a time in the question, a longer time is new.
assert.equal(newReads([logs({ question: "last 5 hours" })], [{ ...logs({}), status: "succeeded" }], "Why is sptsbackend slow?").length, 1);
const health = { tool: "obs.service_health", args: { service: "sproutsbackend" } };
assert.equal(newReads([health, health], [], QUESTION).length, 1);
assert.equal(newReads([health], [{ ...health, status: "succeeded" }], QUESTION).length, 0);
const ssh = (command) => ({ tool: "vm.ssh", args: { machine: "sprouts-prod-app", command } });
assert.equal(newReads([ssh("docker ps"), ssh("uptime")], [{ ...ssh("docker ps"), status: "succeeded" }], QUESTION).length, 1);

const { executeStep } = await import("../lib/connectors/live.ts");
const step = { tool: "prom.query", tier: "T0", args: { service: "sproutsbackend", question: "Why is sptsbackend slow in the last 2 hours?" } };
let result = await executeStep(step, false);
// One table for the container, one for the VM. Each server is in each of them once.
const tables = (text) => text.split("#### ").slice(1).map((part) => ({ title: part.split("\n")[0], rows: part.split("\n").filter((line) => line.startsWith("|")).slice(2) }));
let [container, vm, ...more] = tables(result.summary);
assert.equal(more.length, 0);
assert.equal(container.title, "Container: sproutsbackend only");
assert.equal(vm.title, "Whole VM: everything running on it");
assert.deepEqual(container.rows, HOSTS.map((host) => `| ${host} | 1.4% | 3.0% | 1.4% | 651 MB | 651 MB | 651 MB | 293.0 KB/s |`));
assert.deepEqual(vm.rows, HOSTS.map((host) => `| ${host} | 18.3% | 18.3% | 18.3% | 38.9% | 38.9% | 38.9% | 62.6% |`));
assert.match(result.summary, /during the last 2 hours .*"Before" is the same length of time/);
assert.match(result.summary, /No sign of overload in CPU, memory or disk during that time\.$/);
const ranges = asked.filter((item) => /avg_over_time\(\(sum by \(instance\) \(rate\(container_cpu/.test(item.query));
assert.equal(ranges.length, 2);
assert.match(ranges[0].query, /\[7200s:60s\]\)$/);
assert.equal(Math.abs(ranges[0].time - ranges[1].time), 7200);
console.log(result.summary);

hot = true;
result = await executeStep(step, false);
assert.match(result.summary, /Signs of overload: the VM metantz-prod-vm reached 97\.0% CPU/);
hot = false;
// History that cannot be read never fails the step, and is never called a comparison.
history = false;
result = await executeStep(step, false);
assert.ok(result.ok);
assert.match(result.summary, /Part of the history of that time could not be read/);
assert.equal(tables(result.summary)[0].rows[0], "| metantz-prod-vm | 1.4% (latest) | n/a | n/a | 651 MB (latest) | n/a | n/a | 293.0 KB/s |");
history = true;
// No time named: the numbers of the moment, without a history query.
asked.length = 0;
result = await executeStep({ ...step, args: { service: "sproutsbackend", question: "sproutsbackend cpu" } }, false);
assert.match(result.summary, /right now\./);
[container, vm] = tables(result.summary);
assert.equal(container.rows[0], "| metantz-prod-vm | 1.4% | 651 MB | 293.0 KB/s |");
assert.equal(vm.rows[0], "| metantz-prod-vm | 18.3% | 38.9% | 62.6% |");
assert.ok(!asked.some((item) => /_over_time/.test(item.query) || item.time));

// Only a "why" question is answered by the model, and no answer is no failure.
assert.equal(await answerFromReads("show cpu of sproutsbackend", [{ id: 1, ...prom }], {}), "");
assert.equal(await answerFromReads(QUESTION, [{ id: 1, ...prom }], {}), "");
const { investigationWriteup, parseApiFinding } = await import("../lib/report-text.ts");
const report = investigationWriteup({ service: "sproutsbackend", prompt: QUESTION, answer: "Nothing shows it is slow.", steps: [prom, { ...logs({ query: "timeout OR slow" }), status: "succeeded", summary: "x" }] });
assert.ok(report.text.indexOf("Nothing shows it is slow.") < report.text.indexOf("### 1."));
assert.match(report.text, /Look in the logs of sproutsbackend for timeout, slow/);
assert.equal(parseApiFinding("Most: GET /a/b\nCount: 3\nLines: 16332\nOthers:\n\nNote: Counted every API line during 3:00 PM to now (6:49 PM IST).").lead, "From 16332 log lines of 3:00 PM to now (6:49 PM IST), this API appears most often.");
console.log("investigation-repeats ok");
process.exit(0);
