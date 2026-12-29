/**
 * The deploy API end to end: the console's own route and run engine, the real backend decision and gate, and a fake
 * Jenkins. Started by scripts/e2e_deploy_api.py.
 */
import assert from "node:assert/strict";
import { FAILED_CONSOLE, fakeJenkins } from "./support/fake-jenkins.mjs";

// Jenkins is asked every few seconds; the test does not wait that long.
const realTimeout = globalThis.setTimeout;
globalThis.setTimeout = (fn, ms, ...rest) => realTimeout(fn, (ms || 0) / 20, ...rest);

const broken = new Set();
const slow = new Map();
const jenkins = await fakeJenkins({ console: (leaf) => (broken.has(leaf) ? FAILED_CONSOLE : ""), takes: (leaf) => slow.get(leaf) || 0 });
const TOKEN = "test-token-for-the-deploy-api-0001";
Object.assign(process.env, { JENKINS_URL: jenkins.url, JENKINS_USER: "ci", JENKINS_ADMIN_TOKEN: "test-only", PROMETHEUS_URL: jenkins.url, APP_PUBLIC_URL: "http://console.test:3847" });

const { handle } = await import("../route.ts");
const rt = await import("../lib/engine/runtime.ts");
const { stackTraces } = await import("../lib/deploy-api.ts");
const admin = { userId: "admin-1", role: "admin", name: "Admin One", email: "a@example.com" };
const STACK = "software-stack-pipelines";

async function call(method, path, body, { token = TOKEN, headers = {} } = {}) {
  const [name, search = ""] = path.split("?");
  const request = new Request(`http://console.test:3847/api/v1/${path}`, {
    method, headers: { "content-type": "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}), ...headers },
    ...(body === undefined ? {} : { body: typeof body === "string" ? body : JSON.stringify(body) }),
  });
  void search;
  const res = await handle(request, { params: Promise.resolve({ path: name.split("/") }) });
  return { status: res.status, body: await res.json() };
}
const deploy = (body, opts) => call("POST", "deployments", body, opts);

let n = 0;
let failures = 0;
async function check(name, fn) {
  n += 1;
  jenkins.builds.length = 0;
  broken.clear();
  slow.clear();
  try {
    await fn();
    console.log(`ok   ${name}`);
  } catch (err) {
    failures += 1;
    console.log(`FAIL ${name}\n     ${String(err?.stack || err).split("\n").slice(0, 14).join("\n     ")}`);
  }
}

await check("without a configured token the API is off, and a wrong token is refused", async () => {
  assert.equal((await deploy({ query: "deploy sproutsbackend to staging" })).status, 503);
  process.env.SDLC_AGENT_TOKEN = TOKEN;
  for (const token of ["", "wrong", `${TOKEN}x`]) assert.equal((await deploy({ query: "deploy sproutsbackend to staging" }, { token })).status, 401);
  assert.equal((await call("GET", "deployments/dep-00000000000000000000")).status, 404);
  assert.deepEqual(jenkins.builds, []);
});

await check("a bad body is refused", async () => {
  for (const body of ["not json", "[]", {}, { query: " " }, { query: "x".repeat(2001) }, { query: "deploy a", request_id: "a b" }, { query: "deploy a", wait_seconds: "soon" }]) assert.equal((await deploy(body)).status, 400, JSON.stringify(body).slice(0, 60));
  assert.deepEqual(jenkins.builds, []);
});

await check("a container name deploys its pipeline and answers success when the build has ended", async () => {
  slow.set("SproutsBackend-Dev-Deploy", 300);
  const { status, body } = await deploy({ query: "deploy sproutsbackend-consumers to staging", request_id: "sdlc-1" });
  assert.equal(status, 200, JSON.stringify(body, null, 1));
  assert.deepEqual([body.success, body.status, body.environment, body.request_id], [true, "success", "staging", "sdlc-1"]);
  assert.deepEqual(jenkins.builds, [`${STACK}/SproutsBackend-Dev-Deploy`]);
  assert.deepEqual(body.pipelines.map((p) => [p.job, p.status, p.build_number]), [[`${STACK}/SproutsBackend-Dev-Deploy`, "success", 41]]);
  assert.ok(body.finished_at && body.duration_seconds >= 0 && body.console_url.startsWith("http://console.test:3847/chats/"));
  // A retry of the same request never deploys again; the same id for something else is refused.
  const again = await deploy({ query: "deploy sproutsbackend-consumers to staging", request_id: "sdlc-1" });
  assert.deepEqual([again.status, again.body.deployment_id], [200, body.deployment_id]);
  assert.equal((await deploy({ query: "deploy sprouts-frontend to staging", request_id: "sdlc-1" })).status, 409);
  assert.equal(jenkins.builds.length, 1);
  const read = await call("GET", `deployments/${body.deployment_id}`);
  assert.deepEqual([read.status, read.body], [200, body]);
});

await check("a failed build answers with its error, stage, log and stack trace, and without secrets", async () => {
  broken.add("Enrichment-Dev-Deploy");
  const { status, body } = await deploy({ query: "deploy enrichment-temporal-worker to staging" });
  assert.equal(status, 424, JSON.stringify(body, null, 1));
  assert.deepEqual([body.success, body.status, body.error.type, body.error.stage], [false, "failed", "deploy_failed", "Build"]);
  assert.match(body.error.message, /No module named 'redis'/);
  const [failed] = body.failures;
  assert.equal(failed.job, `${STACK}/Enrichment-Dev-Deploy`);
  assert.ok(failed.build_number >= 41 && failed.build_url.includes("/console"));
  assert.match(failed.logs, /docker build -t sprouts-enrichment/);
  assert.match(failed.stack_traces[0], /^Traceback[\s\S]*check\.py", line 12[\s\S]*ModuleNotFoundError: No module named 'redis'$/);
  assert.ok(!JSON.stringify(body).includes("hunter2secret"));
  assert.equal(body.pipelines[0].status, "failed");
});

await check("one of two pipelines fails: the other is still deployed and both are reported", async () => {
  broken.add("Waterfall-Dev-Deploy");
  const { status, body } = await deploy({ query: "deploy waterfall-service and sprouts-frontend to staging" });
  assert.equal(status, 424, JSON.stringify(body, null, 1));
  assert.deepEqual(body.pipelines.map((p) => p.status).sort(), ["failed", "success"]);
  assert.equal(body.failures.filter((f) => f.job).length, 1);
});

await check("a caller that does not wait gets 202 and reads the result later; the same order is not started twice", async () => {
  slow.set("SproutsFrontend-Dev-Deploy", 1500);
  const first = await deploy({ query: "deploy sprouts-frontend to staging", wait_seconds: 0 });
  assert.deepEqual([first.status, first.body.status, first.body.success], [202, "running", false]);
  const same = await deploy({ query: "Deploy  sprouts-frontend to staging", wait_seconds: 0 });
  assert.equal(same.body.deployment_id, first.body.deployment_id);
  const end = await call("GET", `deployments/${first.body.deployment_id}?wait_seconds=600`);
  assert.deepEqual([end.status, end.body.status], [200, "success"]);
  assert.equal(jenkins.builds.length, 1);
});

await check("an order that fits several pipelines starts nothing and returns the options", async () => {
  const { status, body } = await deploy({ query: "deploy sprouts to staging" });
  assert.equal(status, 409, JSON.stringify(body, null, 1));
  assert.equal(body.status, "needs_input");
  assert.deepEqual(jenkins.builds, []);
});

await check("a rough name that is unsure returns options, and the query of an option deploys it", async () => {
  const { status, body } = await deploy({ query: "deploy sprouts backnd thing to staging" });
  assert.equal(status, 409, JSON.stringify(body, null, 1));
  assert.ok(body.options.length, JSON.stringify(body));
  const done = await deploy({ query: body.options[0].query });
  assert.equal(done.status, 200, JSON.stringify(done.body, null, 1));
  assert.deepEqual(jenkins.builds, [body.options[0].name]);
});

await check("anything but a deploy is refused and runs nothing", async () => {
  for (const query of ["check disk on dgx-1", "restart the sproutsbackend container", "patch release for sprouts backend", "why is sproutsbackend crashing? fix it", "delete the pipeline SproutsBackend-Dev-Deploy"]) {
    const before = Object.keys(rt.globalStore.runs).length;
    const { status, body } = await deploy({ query });
    assert.ok([409, 422].includes(status), `${query}: ${status} ${JSON.stringify(body).slice(0, 300)}`);
    assert.equal(Object.keys(rt.globalStore.runs).length, before, query);
  }
  assert.deepEqual(jenkins.builds, []);
});

await check("a production deploy waits for an admin, then runs; a rejected one says so", async () => {
  const query = "deploy sproutsbackend to production with tag 0.01.29.01";
  const { status, body } = await deploy({ query });
  assert.deepEqual([status, body.status], [202, "awaiting_approval"], JSON.stringify(body, null, 1));
  assert.deepEqual(jenkins.builds, []);
  const run = rt.globalStore.runs[body.run_id];
  await rt.reject(run.run_id, admin);
  const refused = await call("GET", `deployments/${body.deployment_id}`);
  assert.deepEqual([refused.status, refused.body.error.type], [424, "rejected_by_admin"]);
  assert.deepEqual(jenkins.builds, []);
});

await check("with SDLC_PROD_DEPLOYS=direct a production deploy is not held for approval", async () => {
  process.env.SDLC_PROD_DEPLOYS = "direct";
  const { body } = await deploy({ query: "deploy sproutsbackend to production with tag 0.01.28.06", wait_seconds: 0 });
  for (let i = 0; i < 100 && !rt.globalStore.runs[body.run_id || ""]; i += 1) {
    await new Promise((done) => realTimeout(done, 50));
    body.run_id = (await call("GET", `deployments/${body.deployment_id}`)).body.run_id;
  }
  assert.notEqual(rt.globalStore.runs[body.run_id].state, "awaiting_approval");
  delete process.env.SDLC_PROD_DEPLOYS;
});

await check("stack traces of Python, Node and Java are found", async () => {
  assert.deepEqual(stackTraces("x\nTypeError: a is not a function\n    at run (/srv/a.js:1:2)\n    at main (/srv/b.js:3:4)\nnext"), ["TypeError: a is not a function\n    at run (/srv/a.js:1:2)\n    at main (/srv/b.js:3:4)"]);
  assert.equal(stackTraces("java.lang.IllegalStateException: no\n\tat a.B.c(B.java:1)\nCaused by: java.io.IOException\n\tat d.E.f(E.java:2)\ndone").length, 1);
  assert.deepEqual(stackTraces("all fine\nmeet at noon"), []);
});

console.log(`\n${n - failures} of ${n} passed`);
process.exit(failures ? 1 : 0);
