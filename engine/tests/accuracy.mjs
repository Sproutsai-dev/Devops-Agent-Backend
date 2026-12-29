/**
 * What the console does with a planned step, against a simulated Jenkins: it reads the planned job, stops only a build
 * that runs, never restarts a stopped one, refuses what it cannot do, and never reports a step that did not run as done.
 * Run: node --import ./tests/support/resolve-ts.mjs --experimental-strip-types tests/accuracy.mjs
 */
import assert from "node:assert/strict";
import http from "node:http";

const posts = [];
const jobs = {
  "stack/Back-Dev-Deploy": { builds: [{ number: 7, building: false, result: "SUCCESS" }, { number: 6, building: false, result: "FAILURE" }], params: ["ACTION"] },
  "stack/Front-Dev-Deploy": { builds: [{ number: 3, building: true, result: null }], params: ["GIT_BRANCH"] },
  "production/Front-Prod-Deploy": { builds: [{ number: 9, building: false, result: "SUCCESS" }], params: [] },
  "production/Both-Prod-Deploy": { builds: [{ number: 2, building: true, result: null }], params: [] },
  "stack/Queued-Dev-Deploy": { builds: [], params: [], queue: 55 },
  "stack/Aborted-Dev-Deploy": { builds: [{ number: 1, building: false, result: "SUCCESS" }], params: [], next: "ABORTED" },
};
const server = http.createServer((req, res) => {
  const url = new URL(req.url, "http://x");
  const send = (body, code = 200) => {
    res.writeHead(code, { "content-type": "application/json" });
    res.end(typeof body === "string" ? body : JSON.stringify(body));
  };
  if (url.pathname === "/whoAmI/api/json" || url.pathname === "/api/json") return send({ mode: "NORMAL", jobs: [] });
  if (url.pathname === "/crumbIssuer/api/json") return send({}, 404);
  if (url.pathname === "/queue/cancelItem") {
    posts.push(`cancel ${url.searchParams.get("id")}`);
    return send("", 204);
  }
  const parts = [...url.pathname.matchAll(/job\/([^/]+)/g)].map((m) => decodeURIComponent(m[1]));
  const job = jobs[parts.join("/")];
  if (!job) return send({}, 404);
  const rest = url.pathname.slice(url.pathname.lastIndexOf("job/") + 4).split("/").slice(1);
  if (req.method === "POST") {
    posts.push(`${parts.join("/")} ${rest.join("/")}`);
    if (rest[1] === "stop") Object.assign(job.builds.find((b) => String(b.number) === rest[0]), { building: false, result: "ABORTED" });
    else job.builds.unshift({ number: (job.builds[0]?.number || 0) + 1, building: false, result: job.next || "SUCCESS" });
    let body = "";
    req.on("data", (chunk) => (body += chunk));
    req.on("end", () => {
      if (body) posts.push(body);
      send("", 201);
    });
    return;
  }
  if (rest[0] === "api") {
    return send({
      name: parts.at(-1),
      lastBuild: job.builds[0] || null,
      builds: job.builds,
      queueItem: job.queue ? { id: job.queue } : null,
      property: [{ parameterDefinitions: job.params.map((name) => ({ name, defaultParameterValue: { value: "x" } })) }],
    });
  }
  const build = rest[0] === "lastBuild" ? job.builds[0] : rest[0] === "lastFailedBuild" ? job.builds.find((b) => b.result === "FAILURE") : job.builds.find((b) => String(b.number) === rest[0]);
  if (!build) return send({}, 404);
  if (rest[1] === "consoleText") return send(`[Pipeline] { (Build)\nERROR: npm test failed in ${parts.at(-1)} ${build.number}\nFinished: ${build.result}`);
  return send({ ...build, timestamp: 1766400000000, duration: 120000 });
});
await new Promise((done) => server.listen(0, "127.0.0.1", done));
process.env.JENKINS_URL = `http://127.0.0.1:${server.address().port}`;
process.env.JENKINS_USER = "test";
process.env.JENKINS_ADMIN_TOKEN = "test";

const { executeStep } = await import("../lib/connectors/live.ts");
const { isReadSshCommand } = await import("../lib/engine/runtime.ts");
const { matchContainer } = await import("../lib/container-request.ts");
const { classifyDeployFailure } = await import("../lib/deploy-repair.ts");

let failures = 0;
let count = 0;
async function check(name, fn) {
  count += 1;
  posts.length = 0;
  try {
    await fn();
    console.log(`ok   ${name}`);
  } catch (err) {
    failures += 1;
    console.log(`FAIL ${name}\n     ${String(err?.stack || err).split("\n").slice(0, 12).join("\n     ")}`);
  }
}
const run = (tool, job, args = {}, tier = "T1") => executeStep({ id: 1, tool, job, tier, args }, true);

await check("a Jenkins read is about the planned job, and says which build it read", async () => {
  const plain = await run("jenkins.query", "stack/Back-Dev-Deploy", { question: "how was the last build" }, "T0");
  assert.match(plain.summary, /Back-Dev-Deploy build #7 finished SUCCESS/);
  const failed = await run("jenkins.query", "stack/Back-Dev-Deploy", { question: "why did the deploy fail" }, "T0");
  assert.match(failed.summary, /#7, finished SUCCESS\. The last one that failed is #6/);
  assert.match(failed.summary, /npm test failed in Back-Dev-Deploy 6/);
  assert.match((await run("jenkins.query", "stack/Front-Dev-Deploy", {}, "T0")).summary, /#3 is still running/);
  const missing = await run("jenkins.query", "stack/Back-Dev-Deploy", { build: "99" }, "T0");
  assert.equal(missing.ok, false);
  assert.equal((await run("jenkins.query", "stack/Nope", {}, "T0")).ok, false);
  assert.deepEqual(posts, []);
});

await check("stop: nothing runs, so nothing is stopped", async () => {
  const done = await run("jenkins.stop_build", "stack/Back-Dev-Deploy", { job: "stack/Back-Dev-Deploy", running: "yes" });
  assert.match(done.summary, /No build is running, so nothing was stopped/);
  assert.deepEqual(posts, []);
});

await check("stop: two environments run, so the person is asked", async () => {
  const done = await run("jenkins.stop_build", "", { job: "stack/Front-Dev-Deploy", also: "production/Both-Prod-Deploy", running: "yes" });
  assert.equal(done.ok, false);
  assert.match(done.summary, /More than one pipeline is running/);
  assert.deepEqual(posts, []);
});

await check("stop: only the environment that runs is stopped, and the end is confirmed", async () => {
  const done = await run("jenkins.stop_build", "", { job: "stack/Front-Dev-Deploy", also: "production/Front-Prod-Deploy", running: "yes" });
  assert.equal(done.ok, true);
  assert.match(done.summary, /Stopped stack\/Front-Dev-Deploy build #3 \(ABORTED\)/);
  assert.deepEqual(posts, ["stack/Front-Dev-Deploy 3/stop"]);
});

await check("stop: a build that waits is taken out of the queue", async () => {
  const done = await run("jenkins.stop_build", "", { job: "stack/Queued-Dev-Deploy", running: "yes" });
  assert.match(done.summary, /out of the Jenkins queue/);
  assert.deepEqual(posts, ["cancel 55"]);
});

await check("a build that somebody stopped is not started again", async () => {
  const done = await run("jenkins.build", "stack/Aborted-Dev-Deploy");
  assert.equal(done.ok, false);
  assert.match(done.summary, /not started again/);
  assert.equal(posts.filter((line) => /build/i.test(line)).length, 1);
});

await check("a branch goes to the pipeline's own parameter, and a pipeline without one is not started", async () => {
  const refused = await run("jenkins.build", "stack/Back-Dev-Deploy", { BRANCH: "feature-x", branch_asked: "yes" });
  assert.equal(refused.ok, false);
  assert.match(refused.summary, /no branch parameter/);
  assert.deepEqual(posts, []);
  await run("jenkins.build", "stack/Front-Dev-Deploy", { BRANCH: "feature-x", branch_asked: "yes" });
  assert.ok(posts.includes("GIT_BRANCH=feature-x"), posts.join("|"));
});

await check("a step the console cannot run is never reported as done", async () => {
  assert.equal((await run("made.up", "")).ok, false);
  assert.equal((await run("git.push", "")).ok, false);
  const container = await run("vm.containers", "", { machine: "sprouts-test-app", targets: "redis" });
  assert.equal(container.ok, false);
  assert.match(container.summary, /start, stop or restart/);
  assert.match((await run("vm.containers", "", { action: "restart", targets: "redis" })).summary, /does not name a server/);
});

await check("a longer container name is offered, never changed in place of the one that was named", () => {
  assert.equal(matchContainer("redis", ["redis", "redis-exporter"]).name, "redis");
  assert.deepEqual(matchContainer("redis", ["redis-exporter"]), { name: "", options: ["redis-exporter"] });
  assert.equal(matchContainer("sproutsbackend", ["sproutsbackend-consumers"]).name, "");
  assert.equal(matchContainer("profile enrichment agent consumer", ["profile-enrichment-agent-consumer-1"]).name, "profile-enrichment-agent-consumer-1");
});

await check("running containers are removed only when Docker says that an old one is in the way", () => {
  const script = 'CONTAINER_NAME = "back"\nsh "docker run --name back img"';
  assert.equal(classifyDeployFailure("docker build .\nnpm ERR! test\nscript returned exit code 1", script), null);
  assert.equal(classifyDeployFailure("Error response from daemon: manifest for img:1 not found", script), null);
  assert.equal(classifyDeployFailure("Error response from daemon: removal of container back is already in progress", script)?.action, "clear-containers");
});

await check("reads and changes on a server are told apart as the backend does", () => {
  for (const read of ["docker ps -a", "docker system df", "systemctl --failed --no-pager", "df -h", "free -m", "ip a", "curl -s http://localhost:80/health", "free -m && uptime", "find /var/log -size +100M"]) assert.equal(isReadSshCommand(read), true, read);
  for (const change of ["journalctl --vacuum-size=1G", "hostname newbox", "date -s 2020-01-01", "find /var/log -name x -delete", "curl -X POST http://localhost/x", "curl http://example.com", "ip link set eth0 down", "docker system prune -af", "df -h && docker restart x"]) assert.equal(isReadSshCommand(change), false, change);
});

server.close();
console.log(`${count - failures} of ${count} passed`);
process.exit(failures ? 1 : 0);
