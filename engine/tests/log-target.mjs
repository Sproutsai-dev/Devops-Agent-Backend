/** Which container, environment and time a log read really asks Loki for, and what the report calls it. Run: node --import ./tests/support/resolve-ts.mjs tests/log-target.mjs */
import assert from "node:assert/strict";

process.env.GRAFANA_LOGS_URL = "http://loki.test";
process.env.GRAFANA_LOGS_USER = "u";
process.env.GRAFANA_LOGS_PASSWORD = "p";
process.env.PROMETHEUS_URL = "http://prom.test";

const NAME = "profile-enrichment-agent-consumer-1";
const QUESTION = `Why is ${NAME} degraded on sprouts-prod in the last hour?`;
const asked = [];
const json = (body) => new Response(JSON.stringify(body), { headers: { "content-type": "application/json" } });
globalThis.fetch = async (input) => {
  const url = new URL(String(input?.url || input));
  if (url.host === "prom.test") {
    const now = Date.now() / 1000;
    const value = /last_seen/.test(url.search) ? now : /start_time/.test(url.search) ? now - 86400 : null;
    return json({ data: { result: value === null ? [] : [{ metric: { name: NAME, instance: "sprouts-prod-vm" }, value: [now, String(value)] }] } });
  }
  if (url.host !== "loki.test") throw new Error(`no network in this test: ${url.host}`);
  if (url.pathname === "/api/datasources") return json([{ name: "loki", type: "loki", uid: "L" }]);
  if (url.pathname.endsWith("/label/container/values")) return json({ data: [NAME, "enrichment-service"] });
  const query = url.searchParams.get("query") || "";
  if (/count_over_time/.test(query)) {
    const count = /\[1h\]/.test(query) ? 120 : /\[24h\]/.test(query) ? 143 : null;
    return json({ data: { result: count === null ? [] : [{ metric: { container: NAME }, value: [0, String(count)] }] } });
  }
  asked.push({ query, start: Number(url.searchParams.get("start")) / 1e6, end: Number(url.searchParams.get("end")) / 1e6 });
  return json({ data: { result: [{ stream: { container: NAME, service_name: "sprouts-prod" }, values: [[String(Date.now() * 1e6), "ERROR The read operation timed out"]] }] } });
};

const { logWindow, logWindowOrDefault, logEnvNamed, logStageNamed, logNeedles, dockerSince } = await import("../lib/log-window.ts");
const now = new Date("2026-12-22T11:00:00Z"); // 4:30 PM IST
const minutes = (text) => { const w = logWindow(text, now); return w && (w.end - w.start) / 60000; };
for (const [text, expected] of [
  [QUESTION, 60],
  ["errors in the last 30 minutes", 30],
  ["check the last 2 hours logs", 120],
  ["last 24-hour logs", 1440],
  ["errors for the last couple hours", 120],
  ["logs of last month", 43200],
  ["what failed last night", 720],
  ["show 5 hours logs of email", 300],
  ["logs for 5 hours", 300],
  ["last 12h", 720],
  ["past 24h", 1440],
  ["last two hours", 120],
  ["last couple of hours", 120],
  ["last half an hour", 30],
  ["last 1.5 hours", 90],
  ["what broke 2 hours ago", 120],
  ["last 10 days", 14400],
  ["last 90 days", 43200],
  ["logs from 11:42am to 12:20pm", 38],
  ["logs from 1pm to 3pm", 120],
  ["logs between 1 and 3 pm", 120],
  ["logs 11 to 1 pm", 120],
  ["logs from 14:00 to 16:00", 120],
  ["logs from 08:00 to 09:30 UTC", 90],
  ["logs since 3 pm", 90],
  ["logs yesterday", 1440],
  ["errors today", 990],
  // The person's own line wins over a plan's wording.
  ["last 5 hours\nlast 30 minutes", 300],
  ["show the last error", null],
  ["show logs", null],
  ["it restarts every 5 minutes, show logs", null],
  ["it fails 3 times a day", null],
  ["logs of resume-match-2", null],
  ["deploy tag 0.01.28.06", null],
]) assert.equal(minutes(text), expected, text);
assert.match(logWindow(QUESTION, now).label, /^the last hour \(3:30 PM to 4:30 PM IST, 10:00 to 11:00 UTC\)$/);
assert.equal(new Date(logWindow("logs from 11pm to 11:30pm", now).start).toISOString(), "2026-12-21T17:30:00.000Z");
assert.equal(new Date(logWindow("logs from 08:00 to 09:30 UTC", now).start).toISOString(), "2026-12-22T08:00:00.000Z");
assert.match(logWindowOrDefault("show logs", now).label, /^the last 30 minutes/);
assert.equal(dockerSince("last 5 hours", now), "--since 300m");
assert.equal(dockerSince("show logs", now), "--since 30m");
assert.equal(dockerSince("from 1pm to 3pm", now), "--since 2026-12-22T07:30:00Z --until 2026-12-22T09:30:00Z");
assert.equal(logEnvNamed(QUESTION), "sprouts-prod");
assert.equal(logEnvNamed("on the sprouts test app server"), "sprouts-test");
assert.equal(logEnvNamed("on sprouts-prod-vm"), "sprouts-prod");
assert.equal(logEnvNamed("on sprouts-prod-db"), "");
assert.equal(logEnvNamed("compare sprouts-prod and sprouts-test"), "");
assert.equal(logEnvNamed("logs for metantz-consumer"), "");

for (const [text, expected] of [
  ["show errors in sproutsbackend on production today", "production"],
  ["logs of sproutsbackend in prod", "production"],
  ["logs of sproutsbackend on staging", "test"],
  ["sproutsbackend test server logs", "test"],
  ["logs of qwen36-prod", ""],
  ["did the test fail, show logs", ""],
  ["compare logs in prod and on staging", ""],
]) assert.equal(logStageNamed(text), expected, text);
assert.deepEqual(logNeedles("error OR crash OR out of memory"), ["error", "crash", "out of memory"]);
assert.deepEqual(logNeedles("error|timeout"), ["error", "timeout"]);
assert.deepEqual(logNeedles('" } {'), []);

const { executeStep } = await import("../lib/connectors/live.ts");
const args = { service: NAME, container: NAME, question: QUESTION };
const logs = await executeStep({ tool: "logs.search", tier: "T0", args }, false);
assert.equal(asked.length, 1);
assert.equal(asked[0].query, `{container="${NAME}", service_name="sprouts-prod"}`);
assert.equal(Math.round((asked[0].end - asked[0].start) / 60000), 60);
assert.match(logs.summary, new RegExp(`^Read 1 log lines from ${NAME} on sprouts-prod during the last hour`));

for (const [words, expected] of [["in the last 5 hours", 300], ["", 30]]) {
  const read = await executeStep({ tool: "logs.search", tier: "T0", args: { ...args, question: `show logs for ${NAME} ${words}` } }, false);
  const sent = asked.at(-1);
  assert.equal(Math.round((sent.end - sent.start) / 60000), expected);
  assert.ok(read.ok);
}
// "on production" leaves the test server out; several texts are alternatives; a dot is a plain dot inside the LogQL string.
await executeStep({ tool: "logs.search", tier: "T0", args: { service: NAME, container: NAME, question: `errors in ${NAME} on production today`, query: "error OR db.timeout" } }, false);
assert.equal(asked.at(-1).query, `{container="${NAME}", service_name!="sprouts-test"} |~ "(?i)(error|db\\\\.timeout)"`);

const health = await executeStep({ tool: "obs.service_health", tier: "T0", args }, false);
assert.match(health.summary, new RegExp(`^Health endpoint: ${NAME} matches ${NAME} and is degraded\\. Reason: 2\\.0 errors/min`));

const { investigationWriteup } = await import("../lib/report-text.ts");
const report = investigationWriteup({
  service: "sprouts-enrichment", // an old run stored with the wrong label
  prompt: QUESTION,
  steps: [
    { tool: "obs.service_health", status: "succeeded", summary: health.summary, args },
    { tool: "prom.query", status: "succeeded", summary: "CPU 2.5%", args },
    { tool: "logs.search", status: "succeeded", summary: logs.summary, args },
  ],
});
assert.ok(!report.text.includes("sprouts-enrichment"), report.text);
assert.ok(report.text.includes(`Read the logs for ${NAME}`));
console.log(report.text);

// A very busy container: 40 full pages, then only error lines for the rest of the five hours.
const oldFetch = globalThis.fetch;
const pages = [];
globalThis.fetch = async (input) => {
  const url = new URL(String(input?.url || input));
  const query = url.searchParams.get("query") || "";
  if (!url.pathname.endsWith("/query_range") || /count_over_time/.test(query)) return oldFetch(input);
  pages.push(query);
  const end = BigInt(url.searchParams.get("end"));
  const only = /traceback/.test(query);
  const values = Array.from({ length: only ? 3 : 1000 }, (_, i) => [String(end - BigInt(i) * 1000000n), only ? "ERROR old failure" : "INFO ok"]);
  return json({ data: { result: [{ stream: { container: NAME, service_name: "sprouts-prod" }, values }] } });
};
const busy = await executeStep({ tool: "logs.search", tier: "T0", args: { ...args, question: `logs for ${NAME} in the last 5 hours` } }, false);
assert.equal(pages.length, 41);
assert.match(busy.summary, /every line was read back to .* UTC, and before that 3 lines that look like errors\./);
console.log("log-target ok");
process.exit(0);
