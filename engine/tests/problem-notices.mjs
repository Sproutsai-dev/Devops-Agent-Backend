/**
 * Who is told about a problem, and how often: the real check against a fake Prometheus and a fake API that keeps the
 * settings and takes the mails. Also the approval mail of a change that a running fix wants to make.
 */
import assert from "node:assert/strict";
import http from "node:http";
import { alertWords, OVER_AFTER_MS, trackProblems } from "../lib/problems.ts";

const listen = (answer) =>
  new Promise((done) => {
    const server = http.createServer(async (req, res) => {
      let body = "";
      for await (const part of req) body += part;
      const out = await answer(new URL(req.url, "http://x"), body, req.method);
      res.writeHead(out ? 200 : 503, { "content-type": "application/json" }).end(JSON.stringify(out || {}));
    }).listen(0, "127.0.0.1", () => done(`http://127.0.0.1:${server.address().port}`));
  });

// What runs, and what fires.
const world = { up: true, services: {}, alerts: [] };
const reset = () => {
  world.up = true;
  world.services = { api: {}, web: {}, worker: {} };
  world.alerts = [];
};
reset();
const prometheus = await listen((url) => {
  if (!world.up) return null;
  if (url.pathname.endsWith("/label/instance/values")) return { data: ["vm-a"] };
  if (url.pathname.endsWith("/alerts")) return { data: { alerts: world.alerts } };
  const query = url.searchParams.get("query") || "";
  const now = Date.now() / 1000;
  const rows = Object.entries(world.services).flatMap(([name, is]) => {
    const value = /resets\(/.test(query) ? is.restarts || 0
      : /count by/.test(query) ? 0
      : /min_over_time/.test(query) ? now - 86000
      : /last_seen/.test(query) ? now - (is.gone || 5)
      : /start_time/.test(query) ? now - (is.uptime || 90000)
      : /working_set/.test(query) ? (is.memory || 10)
      : /memory_limit/.test(query) ? 100
      : null;
    return value === null ? [] : [{ metric: { name, instance: "vm-a" }, value: [now, String(value)] }];
  });
  return { data: { result: rows } };
});
const settings = new Map();
const mails = [];
const tokens = [];
const loops = {};
const api = await listen((url, body, method) => {
  if (url.pathname.endsWith("/internal/mail")) return mails.push(JSON.parse(body)) && { ok: true };
  if (url.pathname.endsWith("/approvals/peek")) return { ok: false };
  const loop = url.pathname.match(/internal\/remediations\/([^/]+)(\/approval)?/);
  if (loop) {
    if (loop[2]) loops[loop[1]] = { ...loops[loop[1]], status: "running" };
    return loops[loop[1]];
  }
  if (!url.pathname.endsWith("/internal/data")) return url.pathname.includes("/store/") && method === "GET" ? { docs: [] } : { ok: true };
  const { op, collection, filter = {}, fields, doc } = JSON.parse(body);
  if (collection === "settings") {
    if (op === "find") return { docs: typeof filter.key === "string" && settings.has(filter.key) ? [settings.get(filter.key)] : [] };
    if (op === "patch" && settings.has(filter.key)) return settings.set(filter.key, { ...settings.get(filter.key), ...fields }) && { matched: 1 };
    if (op === "insert") settings.set(doc.key, doc);
  }
  if (collection === "approval_tokens") {
    const hits = tokens.filter((row) => Object.entries(filter).every(([key, value]) => row[key] === value));
    if (op === "insert") tokens.push(doc);
    if (op === "patch") hits.forEach((row) => Object.assign(row, fields));
    return { docs: hits, matched: hits.length };
  }
  if (collection === "operators") return { docs: [{ id: "u", name: "U", email: "admin@x.dev", role: "admin" }] };
  return { docs: [], matched: 0 };
});
Object.assign(process.env, { OPS_AGENT_API_URL: api, PROMETHEUS_URL: prometheus, GRAFANA_METRICS_URL: prometheus, GRAFANA_LOGS_URL: "", OPS_INTERNAL_TOKEN: "t", TEAM_ALERT_EMAIL: "team@x.dev", APP_PUBLIC_URL: "https://console.x.dev" });

const { checkProblems, alertsReceived } = await import("../lib/health-watch.ts");
const { globalStore, approveByToken, agentEvent } = await import("../lib/engine/runtime.ts");
// The clock moves between checks, past the one minute the board is kept.
let shift = 0;
const realNow = Date.now;
Date.now = () => realNow() + shift;
const pass = async (minutes = 3) => {
  shift += minutes * 60_000;
  mails.length = 0;
  const before = globalStore.notifications.length;
  await checkProblems();
  const team = mails.filter((mail) => mail.to === "team@x.dev");
  return { mails: team, notices: globalStore.notifications.slice(0, globalStore.notifications.length - before).map((note) => note.title) };
};
const quiet = async (minutes) => assert.deepEqual(await pass(minutes), { mails: [], notices: [] });

await quiet();

// Stopped: a notice. A short stop is never mailed.
world.services.worker = { gone: 200 };
let told = await pass();
assert.deepEqual([told.notices, told.mails], [["worker stopped on vm-a"], []]);
world.services.worker = {};
await quiet();
// Stopped, and not back after five minutes: that is down. Now it is mailed, without a second notice.
world.services.worker = { gone: 200 };
await quiet();
world.services.worker = { gone: 380 };
told = await pass();
assert.deepEqual([told.notices, told.mails.map((mail) => mail.subject)], [[], ["[Down] worker is down on vm-a"]]);
await quiet();
world.services.worker = {};

// Down: one notice and one mail, however long it lasts.
world.services.api = { gone: 600 };
told = await pass();
assert.deepEqual(told.notices, ["api is down on vm-a"]);
assert.equal(told.mails.length, 1);
assert.equal(told.mails[0].subject, "[Down] api is down on vm-a");
assert.deepEqual(mails.map((mail) => mail.to), ["team@x.dev"], "the group only, so an admin in it gets one copy");
assert.match(told.mails[0].html, /<table[\s\S]*Not seen by cAdvisor for 10 min[\s\S]*https:\/\/console\.x\.dev\/health\?service=api/);
assert.match(told.mails[0].text, /Server: vm-a/);
for (let i = 0; i < 12; i += 1) await quiet();
// Prometheus away is neither the end of the problem nor a new one.
world.up = false;
await quiet();
await quiet(60);
world.up = true;
await quiet();
// The console restarts: the saved list is read again.
delete globalThis.__opsHealthWatch;
await quiet();
// Up for a moment and down again is the same problem. Up for half an hour ends it.
world.services.api = {};
await quiet();
world.services.api = { gone: 600 };
await quiet();
world.services.api = {};
await quiet();
await quiet(31);
world.services.api = { gone: 600 };
assert.deepEqual((await pass()).notices, ["api is down on vm-a"]);

// A single restart is not a problem; a restart loop is. Degraded is told at the second check, and again only when it gets worse.
world.services.web = { uptime: 120, restarts: 1 };
await quiet();
await quiet();
world.services.web = { memory: 95 };
await quiet();
told = await pass();
assert.deepEqual([told.notices, told.mails], [["web is degraded on vm-a"], []]);
// An error rate or memory that crosses its limit again and again stays one problem.
for (let i = 0; i < 4; i += 1) {
  world.services.web = {};
  await quiet(40);
  await quiet(40);
  world.services.web = { memory: 95 };
  await quiet();
  await quiet();
}
await quiet();
world.services.web = { uptime: 20, restarts: 6 };
told = await pass();
assert.deepEqual([told.notices, told.mails], [["web keeps restarting on vm-a"], []]);
assert.match(globalStore.notifications[0].body, /keeps restarting: 6 restarts in the last 30 min/);
await quiet();

// Every type of alert is told once, and never mailed. Two disks of one server are one notice, and the heartbeat is none.
const disk = (mountpoint) => ({ state: "firing", labels: { alertname: "HostDiskSpaceLow", instance: "vm-a:9100", job: "node-exporter", mountpoint, severity: "warning" }, annotations: { description: `Disk ${mountpoint} is at 91%` } });
world.alerts = [disk("/"), disk("/data"), { state: "firing", labels: { alertname: "HostHighMemoryUsage", instance: "vm-a:9100", severity: "info" }, annotations: { summary: "Memory is at <93%>" } }, { state: "firing", labels: { alertname: "Watchdog" } }, { state: "pending", labels: { alertname: "Later" } }, { state: "firing", labels: { alertname: "ContainerDown", name: "api", instance: "vm-a" } }];
told = await pass();
assert.deepEqual(told.notices.sort(), ["Host disk space low on vm-a", "Host high memory usage on vm-a"]);
assert.deepEqual(told.mails, []);
assert.match(globalStore.notifications.find((note) => /disk/.test(note.title)).body, /Disk \/ is at 91%\nDisk \/data is at 91%/);
await quiet();
// The same alert through the webhook is not told again; a new one is, until it is resolved.
const hook = async (...alerts) => {
  mails.length = 0;
  const before = globalStore.notifications.length;
  await alertsReceived(alerts);
  assert.deepEqual(mails, []);
  return globalStore.notifications.slice(0, globalStore.notifications.length - before).map((note) => note.title);
};
assert.deepEqual(await hook({ status: "firing", ...disk("/") }), []);
const other = { labels: { alertname: "CertificateExpiresSoon", instance: "vm-a", severity: "critical" } };
assert.deepEqual(await hook({ status: "firing", ...other }), ["Certificate expires soon on vm-a"]);
await quiet();
assert.deepEqual(await hook({ status: "firing", ...other }), []);
assert.deepEqual(Object.values(globalStore.runs), [], "no investigation was started");

// Muted email: the outage is a notice only, and unmuting does not send it later. The next outage is mailed again.
const { appMute, emailMute, setAppMute, setEmailMute } = await import("../lib/mutes.ts");
await setEmailMute(true, "U");
world.services.worker = { gone: 600 };
told = await pass();
assert.deepEqual([told.notices, mails], [["worker is down on vm-a"], []]);
// A restart of the console keeps it muted.
delete globalThis.__opsMutes;
assert.equal(Boolean((await emailMute()).muted_at), true);
await setEmailMute(false, "U");
await quiet();
world.services.cron = { gone: 600 };
told = await pass();
assert.deepEqual([told.notices, told.mails.map((mail) => mail.subject)], [["cron is down on vm-a"], ["[Down] cron is down on vm-a"]]);
// In app is one person's switch. What came while it was muted does not ring afterwards.
await setAppMute("u", true);
assert.deepEqual([Boolean((await appMute("u")).muted_at), Boolean((await appMute("other")).muted_at)], [true, false]);

assert.equal(alertWords("KubePodOOMKilled"), "Kube pod OOM killed");
// Saved by the version that mailed everything: a service that was down then is not mailed again.
const saved = [{ key: "k", source: "health", rank: 2, told: true, since: 0, seen: 0 }];
const down = { key: "k", group: "k", rank: 2, mail: true, sure: true, source: "health", title: "", status: "Down", name: "", server: "", reason: "", href: "" };
assert.deepEqual(trackProblems(saved, [down], () => true, 1).news, []);
const open = [{ key: "k", source: "health", rank: 2, told: true, since: 0, seen: 0, quiet_since: 1 }];
assert.equal(trackProblems(open, [], () => true, 1 + OVER_AFTER_MS).open.length, 0);

// A change needs an admin: a notice and a mail with the exact steps, and a link that is good for these steps only.
const change = (target) => ({ id: "FX-1", mode: "watch", status: "awaiting_approval", title: "Fix api", service: "api", stop_reason: "", round: 1, commands: 0, pending_steps: [{ tool: "vm.containers", tier: "T1", args: { machine: "vm-a", action: "restart", targets: target } }], rounds: [{ round: 1, cause: "api ran out of memory", confidence: 95, outcome: "", results: [], rejected: [], steps: [] }] });
const until = async (ready) => {
  for (let i = 0; i < 200 && !ready(); i += 1) await new Promise((resolve) => setTimeout(resolve, 50));
  assert.ok(ready(), "waited too long");
};
mails.length = 0;
loops["FX-1"] = change("api");
await agentEvent({ kind: "watch", mode: "watch", remediation_id: "FX-1", title: "Fix api", service: "api" });
await until(() => mails.some((mail) => mail.to === "admin@x.dev"));
const first = mails.find((mail) => mail.to === "admin@x.dev");
assert.ok(!mails.some((mail) => mail.to === "team@x.dev"), "approvals go to admins only");
assert.match(first.subject, /^Approval needed: api$/);
assert.match(first.html, /api ran out of memory/);
assert.match(first.text, /Will run: .*api/);
const link = (mail) => mail.text.match(/approvals\/([0-9a-f]{48})/)[1];
const run = Object.values(globalStore.runs).find((item) => item.remediation_id === "FX-1");
assert.ok(globalStore.notifications.some((note) => note.run_id === run.run_id && note.audience === "admin"));
// Another change is asked about: the first link no longer approves anything.
mails.length = 0;
loops["FX-1"] = change("redis");
await until(() => mails.some((mail) => mail.to === "admin@x.dev"));
const second = mails.find((mail) => mail.to === "admin@x.dev");
const admin = { userId: "u", role: "admin", name: "U", email: "admin@x.dev" };
assert.equal((await approveByToken(link(first), admin, "approve")).already, true);
assert.equal(run.state, "awaiting_approval");
assert.equal((await approveByToken(link(second), admin, "approve")).already, false);
assert.equal(loops["FX-1"].status, "running");
// Muted email: an approval is a notice for the admins, without a mail.
await setEmailMute(true, "U");
mails.length = 0;
const asked = globalStore.notifications.length;
loops["FX-1"] = change("nginx");
await until(() => globalStore.notifications.length > asked);
await new Promise((resolve) => setTimeout(resolve, 300));
assert.deepEqual(mails, []);
const { listInbox, markReadSince } = await import("../lib/engine/runtime.ts");
assert.ok(listInbox(admin).unread > 0);
markReadSince(0, admin);
assert.equal(listInbox(admin).unread, 0);
if (process.env.MAIL_OUT) (await import("node:fs")).writeFileSync(process.env.MAIL_OUT, second.html.replace("</body>", "") + second.html);
console.log("problem notices: ok");
process.exit(0);
