/** The Health page through the real route: each server gets its own containers, not the API's list of scrape jobs. Fake API, Prometheus and Loki. */
import assert from "node:assert/strict";
import http from "node:http";

const now = Date.now() / 1000;
const HOSTS = {
  "sprouts-test-vm": ["sproutsbackend", "resume_match", "autosourcing", "cadvisor", "node-exporter"],
  "sprouts-prod-vm": ["sproutsbackend", "questionGen", "resume-match-deepseek", "cadvisor"],
  "sprouts-prod-db-vm": ["mongodb-exporter", "cadvisor"],
  "sprouts-test-db-vm": ["qdrant-qdrant-1", "mongodb-exporter"],
  "metantz-prod-vm": ["metantz-nlp-backend"],
  "spark-dd23": ["qwen36-prod"],
};
// Gone for ten minutes: a build container Docker named itself, and a service that really stopped.
const gone = { "sprouts-test-db-vm": [["pensive_payne", 300], ["old_service", 80000]] };

const listen = (answer) =>
  new Promise((done) => {
    const server = http.createServer(async (req, res) => {
      let body = "";
      for await (const part of req) body += part;
      const out = answer(new URL(req.url, "http://x"), body);
      res.writeHead(out ? 200 : 404, { "content-type": "application/json" }).end(JSON.stringify(out || {}));
    }).listen(0, "127.0.0.1", () => done({ url: `http://127.0.0.1:${server.address().port}`, close: () => server.close() }));
  });

const asked = [];
const api = await listen((url, body) => {
  asked.push(url.pathname);
  if (url.pathname.endsWith("/health/services")) return { services: ["cAdvisor", "cAdvisor-test", "node-exporter", "prometheus"].map((name) => ({ name, status: "healthy", tag: "live" })), source: "prometheus" };
  if (!url.pathname.endsWith("/internal/data")) return null;
  const { collection } = JSON.parse(body);
  if (collection === "sessions") return { docs: [{ id: "j" }] };
  if (collection === "operators") return { docs: [{ id: "u", username: "u", name: "U", email: "u@x.dev", role: "admin" }] };
  return { docs: [], matched: 0 };
});
const prometheus = await listen((url) => {
  if (url.pathname.endsWith("/label/instance/values")) return { data: Object.keys(HOSTS) };
  const query = url.searchParams.get("query") || "";
  const like = query.match(/instance=~?"([^"]*)"/)?.[1];
  const result = [];
  for (const [instance, names] of Object.entries(HOSTS)) {
    if (like && !new RegExp(`^(?:${like})$`).test(instance)) continue;
    const add = (name, value) => result.push({ metric: { name, instance }, value: [now, String(value)] });
    if (/rate\(container_cpu/.test(query) && !query.includes("[1h:5m]")) names.forEach((name) => add(name, 0.5));
    // A deploy gives a container a new id once. A crash loop resets the CPU counter of the same id.
    if (/count by/.test(query)) { names.forEach((name) => add(name, name === "autosourcing" ? 1 : 0)); continue; }
    if (/resets\(/.test(query)) { names.forEach((name) => add(name, name === "resume_match" ? 4 : 0)); continue; }
    if (/last_seen/.test(query)) names.forEach((name) => add(name, query.includes("min_over_time") ? now - 86000 : now));
    if (/last_seen/.test(query)) for (const [name, lived] of gone[instance] || []) add(name, query.includes("min_over_time") ? now - 600 - lived : now - 600);
  }
  return { data: { result } };
});
const grafana = await listen(() => null);

Object.assign(process.env, { OPS_AGENT_API_URL: api.url, PROMETHEUS_URL: prometheus.url, GRAFANA_METRICS_URL: grafana.url, GRAFANA_LOGS_URL: grafana.url, GRAFANA_LOGS_USER: "u", GRAFANA_LOGS_PASSWORD: "p", OPS_JWT_SECRET: "test-secret", OPS_INTERNAL_TOKEN: "t" });
const { handle } = await import("../route.ts");
const { signSessionJwt } = await import("../lib/jwt.ts");
const token = signSessionJwt({ sub: "u", role: "admin", name: "U", email: "u@x.dev", jti: "j" });
const board = async (instance) => {
  const request = new Request(`http://127.0.0.1/api/v1/health/services?instance=${instance}`, { headers: { authorization: `Bearer ${token}` } });
  const res = await handle(request, { params: Promise.resolve({ path: ["health", "services"] }) });
  assert.equal(res.status, 200);
  return (await res.json()).services;
};
const names = async (instance) => (await board(instance)).map((item) => item.name);

assert.deepEqual(await names("sprouts-test"), ["autosourcing", "resume_match", "sproutsbackend"]);
assert.deepEqual(await names("sprouts-prod"), ["questionGen", "resume-match-deepseek", "sproutsbackend"]);
assert.deepEqual(await names("sprouts-prod-db"), ["mongodb-exporter"]);
assert.deepEqual(await names("metantz"), ["metantz-nlp-backend"]);
assert.deepEqual(await names("spark-dd23"), ["qwen36-prod"]);
const test = Object.fromEntries((await board("sprouts-test")).map((item) => [item.name, [item.status, item.reason]]));
assert.deepEqual(test.autosourcing, ["healthy", ""], "one restart, by a deploy");
assert.deepEqual(test.resume_match, ["degraded", "keeps restarting: 4 restarts in the last 30 min"]);
const [service] = await board("spark-dd23");
assert.equal(service.status, "healthy");
assert.equal(service.cpu_pct, 50);
// The finished build container is left out. The service that stopped is shown as down.
const db = Object.fromEntries((await board("sprouts-test-db")).map((item) => [item.name, item.status]));
assert.deepEqual(db, { "mongodb-exporter": "healthy", old_service: "down", "qdrant-qdrant-1": "healthy" });
assert.ok(!asked.some((path) => path.endsWith("/health/services")), "the API's list of scrape jobs is never used");

// The dots of the Health menu: the servers with a stopped or a looping service, not one restart, counted from the same board.
const dots = await handle(new Request("http://127.0.0.1/api/v1/health/servers", { headers: { authorization: `Bearer ${token}` } }), { params: Promise.resolve({ path: ["health", "servers"] }) });
assert.deepEqual((await dots.json()).servers, [{ id: "sprouts-test", down: 0, degraded: 1 }, { id: "sprouts-test-db", down: 1, degraded: 0 }]);
const noToken = await handle(new Request("http://127.0.0.1/api/v1/health/servers"), { params: Promise.resolve({ path: ["health", "servers"] }) });
assert.equal(noToken.status, 401);

console.log("health board: ok");
process.exit(0);
