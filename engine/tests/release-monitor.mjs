/**
 * The release monitor without any server: what counts as crashing, which version a rollback picks, what the console
 * readers find, and whole releases against a simulated registry, Jenkins and server on a simulated clock.
 * Run: node --import ./tests/support/resolve-ts.mjs --experimental-strip-types tests/release-monitor.mjs
 */
import assert from "node:assert/strict";

const { errorKinds, focusLog, linesSince, findRootCause, diagnoseJenkins } = await import("../lib/error-cause.ts");
const { judgeContainer, pickPreviousVersion, imageRepo, isFixedTag, releaseReport, releaseLead } = await import("../lib/release-monitor.ts");
const { healthNews } = await import("../lib/health-classify.ts");
const { default: http } = await import("node:http");
const { callFixAgent, fixRequest, handOffReport, needsFix } = await import("../lib/fix-agent.ts");
const { prepareWatch, runWatch, watchSeconds } = await import("../lib/engine/release-watch.ts");

let failures = 0;
let count = 0;
async function check(name, fn) {
  count += 1;
  try {
    await fn();
    console.log(`ok   ${name}`);
  } catch (err) {
    failures += 1;
    console.log(`FAIL ${name}\n     ${String(err?.stack || err).split("\n").slice(0, 12).join("\n     ")}`);
  }
}
const d = (c) => `sha256:${c.repeat(64)}`;
const up = (over = {}) => ({ name: "api", id: "new", status: "running", restarts: 0, exitCode: 0, oomKilled: false, startedAt: new Date(1000).toISOString(), health: "", image: "reg.azurecr.io/api:GOLD", digest: d("c"), error: "", ...over });
const samples = (...states) => states.map((state, i) => ({ at: i * 10_000, state }));

await check("a container is failed only when it stays bad", () => {
  const down = up({ status: "exited", exitCode: 1 });
  assert.equal(judgeContainer(undefined, samples(up(), down), false, 20_000).state, "pending");
  assert.equal(judgeContainer(undefined, samples(down, down, up()), false, 30_000).state, "pending");
  assert.equal(judgeContainer(undefined, samples(down, down, down), false, 30_000).state, "failing");
  assert.equal(judgeContainer(undefined, samples(up(), up({ restarts: 3 })), false, 20_000).state, "failing");
  // A slow crash loop: up at every reading, but restarted twice by the end.
  assert.equal(judgeContainer(undefined, samples(up(), up({ restarts: 2 })), true, 120_000).state, "failing");
  assert.equal(judgeContainer(undefined, samples(up({ restarts: 1 })), true, 120_000).state, "ok");
  assert.equal(judgeContainer(undefined, samples(up({ restarts: 1, startedAt: new Date(110_000).toISOString() })), true, 120_000).state, "pending");
  // Restarts from before the release belong to the old container.
  assert.equal(judgeContainer(up({ id: "new", restarts: 7 }), samples(up({ restarts: 7 })), true, 120_000).state, "ok");
  const sick = up({ health: "unhealthy" });
  assert.equal(judgeContainer(undefined, samples(sick, sick, sick), false, 30_000).state, "failing");
  assert.equal(judgeContainer(sick, samples(sick, sick, sick), true, 120_000).state, "failing");
  assert.equal(judgeContainer(undefined, [], true, 120_000).state, "unknown");
  const gone = up({ status: "missing" });
  assert.equal(judgeContainer(gone, samples(gone, gone, gone), false, 0).state, "ignored");
  assert.equal(judgeContainer(up(), samples(gone, gone, gone), false, 0).state, "failing");
  const task = up({ status: "exited", exitCode: 0 });
  assert.equal(judgeContainer(undefined, samples(task, task, task), false, 0).state, "ignored");
  assert.equal(judgeContainer(up(), samples(task, task, task), false, 0).state, "failing");
});

await check("the version to go back to is the one before, also when that is GOLD, and never the failing image", () => {
  const images = [
    { digest: d("c"), tags: ["GOLD", "latest", "0.01.29.01"], created: "2026-12-20T10:00:00Z" },
    { digest: d("b"), tags: ["release-0.01.28", "0.01.28.03"], created: "2026-12-15T10:00:00Z" },
    { digest: d("9"), tags: ["9189029"], created: "2026-12-14T10:00:00Z" },
    { digest: d("a"), tags: ["0.01.27.01"], created: "2026-12-10T10:00:00Z" },
  ];
  assert.equal(pickPreviousVersion({ images, gold: d("c"), failing: [d("c")], beforeDigest: d("b") }).tag, "release-0.01.28");
  // What ran before is what GOLD points to now (a patch release over a stable GOLD): it goes back to that GOLD.
  const patch = [{ digest: d("e"), tags: ["0.01.29.02"], created: "2026-12-21T10:00:00Z" }, ...images];
  assert.equal(pickPreviousVersion({ images: patch, gold: d("c"), failing: [d("e")], beforeDigest: d("c") }).tag, "0.01.29.01");
  assert.equal(pickPreviousVersion({ images: patch, gold: d("c"), failing: [d("e")], beforeDigest: d("c") }).gold, true);
  // GOLD that could not be read by name is still seen on the image itself. A GOLD that fails too is never used.
  assert.equal(pickPreviousVersion({ images: patch, gold: "", failing: [d("e")], beforeDigest: d("c") }).gold, true);
  assert.equal(pickPreviousVersion({ images: patch, gold: d("c"), failing: [d("e"), d("c")], beforeDigest: d("c") }).tag, "release-0.01.28");
  // The image that ran before has no fixed tag left: the newest earlier version, not the commit-tagged one.
  assert.equal(pickPreviousVersion({ images, gold: d("c"), failing: [d("c")], beforeDigest: d("f") }).tag, "release-0.01.28");
  assert.match(pickPreviousVersion({ images: images.slice(0, 1), gold: d("c"), failing: [d("c")] }).reason, /no earlier version/);
  assert.match(pickPreviousVersion({ images, gold: d("c"), failing: [] }).reason, /could not be identified/);
  assert.ok(!isFixedTag("GOLD") && !isFixedTag("Latest") && isFixedTag("0.01.28.03"));
  assert.equal(imageRepo(`reg.azurecr.io/team/api:1.2@${d("a")}`), "team/api");
});

await check("container logs: the real error, not the noise around it", () => {
  const python = findRootCause(`2026-12-22T10:00:00.1Z INFO starting\nTraceback (most recent call last):\n  File "/app/main.py", line 3, in <module>\n    import redis\nModuleNotFoundError: No module named 'redis'`);
  assert.equal(python.error, "ModuleNotFoundError: No module named 'redis'");
  assert.match(python.cause, /missing from the image/);
  const node = findRootCause("listening soon\nMongoServerSelectionError: connect ECONNREFUSED 10.0.0.4:27017\n    at Timeout._onTimeout (/app/node_modules/mongodb/x.js:1:2)\n0 errors found\nprocess exited with code 1");
  assert.match(node.error, /^MongoServerSelectionError/);
  assert.match(findRootCause("KeyError: 'OPENAI_BASE_URL'").cause, /environment variable/);
  assert.equal(findRootCause("KeyError: 'user'").cause, "");
  assert.equal(findRootCause("all good\nready").error, "");
});

const CONSOLE = `[Pipeline] stage
[Pipeline] { (Checkout)
+ git checkout release/0.01.29
[Pipeline] { (Deploy)
+ ssh azureuser@1.2.3.4 'docker rm -f assessment || true; docker run -d --name assessment'
Error response from daemon: No such container: assessment
docker: Error response from daemon: driver failed programming external connectivity: Bind for 0.0.0.0:8080 failed: port is already allocated.
[Pipeline] }
[Pipeline] { (Verify)
Stage "Verify" skipped due to earlier failure(s)
[Pipeline] { (Declarative: Post Actions)
mail step failed: relay error
[Pipeline] }
ERROR: script returned exit code 125
Finished: FAILURE`;
await check("a Jenkins console: the stage and the real error, not 'exit code 125'", () => {
  const read = diagnoseJenkins({ job: "NLP-prod/X", build: 12, result: "FAILURE", url: "https://j/12/console", console: CONSOLE });
  assert.equal(read.stage, "Deploy");
  assert.match(read.error, /port is already allocated/);
  assert.match(read.cause, /port/);
  assert.deepEqual(read.skipped, ["Verify"]);
});

// Whole releases ---------------------------------------------------------------------------------------------------

/** A server, a registry and Jenkins in memory. run(tag) says which containers a deploy of that tag creates. */
function world(options) {
  let clock = Date.parse("2026-12-22T10:00:00Z");
  let ids = 0;
  const w = {
    now: clock, containers: new Map(), calls: [], tags: { ...options.tags }, notes: [], abort: false,
    start(name, digest, tag, over = {}) {
      ids += 1;
      w.containers.set(name, { name, id: `id-${ids}`, status: "running", restarts: 0, exitCode: 0, oomKilled: false, startedAt: new Date(clock).toISOString(), health: "", image: `reg.azurecr.io/${name}:${tag}`, digest, error: "", ...over });
    },
  };
  const target = (job) => ({ ok: true, reason: "", key: "u@h", host: "h", user: "u", pem: "k", machine: "sprouts-prod-app", containers: [], tag: "GOLD", branch: "release/0.01.28", ...(options.target?.(job) || {}) });
  w.io = {
    target: async (job) => target(job),
    list: async () => [...w.containers.values()].map(({ name, image, id }) => ({ name, image, id })),
    states: async (_t, names) => {
      if (options.unreadable) throw new Error("NOT_CONNECTED connect ETIMEDOUT");
      options.tick?.(w, clock);
      return names.map((name) => ({ ...(w.containers.get(name) || { name, id: "", status: "missing", restarts: 0, exitCode: 0, oomKilled: false, startedAt: "", health: "", image: "", digest: "", error: "" }) }));
    },
    logs: async (_t, name) => options.logs?.[name] || "",
    images: async () => options.images,
    digest: async (_repo, tag) => w.tags[tag] || "",
    authorize: async (request) => {
      w.calls.push(["authorize", request.job, request.tag]);
      return options.refuse ? { ok: false, reason: options.refuse } : { ok: true, reason: "" };
    },
    tagImage: async (repo, digest, tag) => (w.calls.push(["tag_image", repo, tag]), (w.tags[tag] = digest), { ok: true, summary: "" }),
    setTag: async (job, args) => (w.calls.push(["set_tag", job, args.TAG, args.BRANCH || ""]), { ok: true, summary: "" }),
    build: async (job, args) => {
      w.calls.push(["build", job, args.TAG]);
      clock += 60_000;
      return options.rebuild?.(w, job, args) || { ok: true, summary: "" };
    },
    explain: async () => ({ error: "", cause: "", fix: "" }),
    aborted: () => w.abort,
    save: async (note) => void w.notes.push(note),
    now: () => clock,
    sleep: async (ms) => void (clock += ms),
  };
  w.elapsed = () => Math.round((clock - Date.parse("2026-12-22T10:00:00Z")) / 1000);
  return w;
}
const images = [
  { digest: d("c"), tags: ["GOLD", "latest"], created: "2026-12-20T10:00:00Z" },
  { digest: d("b"), tags: ["0.01.28.03"], created: "2026-12-15T10:00:00Z" },
];
const tags = { GOLD: d("c"), latest: d("c"), "0.01.28.03": d("b") };
const job = (name, args = {}) => ({ job: `NLP-prod/${name}-Prod-Deploy`, services: [name], repos: [name], tag: "GOLD", args: { TAG: "GOLD", repo: name, expect_digest: d("c"), ...args } });
const ok = (units) => new Map(units.map((unit) => [unit.job, { status: "succeeded" }]));
const crash = { status: "restarting", exitCode: 1, restarts: 4 };

await check("two services are stable: the report comes after at least two minutes, nothing is rolled back", async () => {
  const w = world({ tags, images });
  w.start("api", d("b"), "GOLD");
  w.start("web", d("b"), "GOLD");
  const units = [job("api"), job("web")];
  const watch = await prepareWatch(w.io, units);
  w.start("api", d("c"), "GOLD");
  w.start("web", d("c"), "GOLD");
  const outcomes = await runWatch(w.io, watch, ok(units));
  assert.deepEqual(outcomes.map((item) => item.state), ["running", "running"]);
  assert.ok(w.elapsed() >= 120, `${w.elapsed()}s`);
  assert.equal(w.calls.length, 0);
  assert.match(releaseReport(outcomes, 120), /2 services running successfully[\s\S]*monitored for 2 minutes[\s\S]*\| api \| GOLD \| api \|/);
  assert.ok(w.notes.some((note) => /Monitoring 2 containers: \d+ s left/.test(note)));
});

await check("no image repository in the registry: the container is found by the service's name, and can go back", async () => {
  const w = world({ tags, images, logs: { linkedin_parser: "Error: Cannot find module 'x'" }, rebuild: (at, _job, args) => (at.start("linkedin_parser", at.tags[args.TAG], args.TAG), { ok: true, summary: "" }) });
  w.start("linkedin_parser", d("b"), "GOLD");
  w.start("linkedin-parser-worker-of-someone-else", d("b"), "GOLD");
  const units = [{ ...job("linkedin-parser"), repos: [], args: { TAG: "GOLD" } }];
  const watch = await prepareWatch(w.io, units);
  assert.deepEqual(watch.units[0].containers, ["linkedin_parser"]);
  w.start("linkedin_parser", d("c"), "GOLD", crash);
  const [outcome] = await runWatch(w.io, watch, ok(units));
  assert.equal(outcome.state, "rolled_back", JSON.stringify(outcome));
  assert.equal(outcome.previous.tag, "0.01.28.03");
});

await check("a GOLD release crashes: it goes back to the earlier version, the other service is untouched", async () => {
  const w = world({ tags, images, logs: { api: "ModuleNotFoundError: No module named 'redis'" }, rebuild: (x, _job, args) => void x.start("api", d("b"), args.TAG) });
  w.start("api", d("b"), "GOLD");
  w.start("web", d("b"), "GOLD");
  const units = [job("api", { BRANCH: "release/0.01.29" }), job("web")];
  const watch = await prepareWatch(w.io, units);
  w.start("api", d("c"), "GOLD", crash);
  w.start("web", d("c"), "GOLD");
  const outcomes = await runWatch(w.io, watch, ok(units));
  assert.deepEqual(outcomes.map((item) => item.state), ["rolled_back", "running"]);
  assert.deepEqual(w.calls, [["authorize", units[0].job, "0.01.28.03"], ["set_tag", units[0].job, "0.01.28.03", "release/0.01.28"], ["build", units[0].job, "0.01.28.03"]]);
  assert.equal(outcomes[0].gold, true);
  const report = releaseReport(outcomes, 120);
  assert.match(report, /This service - \*\*api\*\* is crashing due to the error `ModuleNotFoundError: No module named 'redis'`, so we have rolled back to the previous version with tag \*\*0\.01\.28\.03\*\*/);
  assert.match(report, /GOLD still points to the crashing image/);
  assert.match(releaseLead(outcomes), /with problems: 1 service running successfully, 1 rolled back/);
});

await check("the image that ran before is the present GOLD and stable: the service goes back to it", async () => {
  const list = [{ digest: d("e"), tags: ["0.01.29.02"], created: "2026-12-21T10:00:00Z" }, ...images];
  const w = world({ tags: { ...tags, "0.01.29.02": d("e") }, images: list, logs: {}, rebuild: (x, _j, args) => void x.start("api", x.tags[args.TAG], args.TAG) });
  w.start("api", d("c"), "GOLD");
  const units = [{ ...job("api"), tag: "0.01.29.02", args: { TAG: "0.01.29.02" } }];
  const watch = await prepareWatch(w.io, units);
  w.start("api", d("e"), "0.01.29.02", crash);
  const [outcome] = await runWatch(w.io, watch, ok(units));
  assert.equal(outcome.state, "rolled_back");
  // GOLD has no version tag here, so its image gets a fixed one. GOLD itself is not moved.
  assert.equal(outcome.previous.digest, d("c"));
  assert.equal(outcome.previous.tag, `rollback-${"c".repeat(12)}`);
  assert.equal(w.tags.GOLD, d("c"));
  assert.equal(outcome.gold, false);
  assert.match(releaseReport([outcome], 120), /It is the present GOLD image, which was not the one crashing/);
});

await check("no safe version, or a refused rollback: nothing changes and the report says why", async () => {
  for (const [options, before, why] of [
    [{ images: images.slice(0, 1) }, {}, /no earlier version/],
    [{ images, refuse: "Writes are paused by the kill switch." }, {}, /refused \(Writes are paused/],
    [{ images }, crash, /no earlier version/], // the only other version was already failing
  ]) {
    const w = world({ tags, ...options });
    w.start("api", d("b"), "GOLD", before);
    const units = [job("api")];
    const watch = await prepareWatch(w.io, units);
    w.start("api", d("c"), "GOLD", crash);
    const [outcome] = await runWatch(w.io, watch, ok(units));
    assert.equal(outcome.state, "failing");
    assert.match(outcome.detail, why);
    assert.ok(!w.calls.some(([kind]) => kind === "build" || kind === "set_tag"));
    assert.match(releaseReport([outcome], 120), /a person needs to act[\s\S]*It was not rolled back/);
  }
});

await check("a service that was already failing goes back too, to the version before the one that was failing", async () => {
  const list = [...images, { digest: d("a"), tags: ["0.01.27.09"], created: "2026-12-10T10:00:00Z" }];
  for (const before of [crash, { health: "unhealthy" }]) {
    const w = world({ tags: { ...tags, "0.01.27.09": d("a") }, images: list, rebuild: (x, _j, args) => (x.start("api", d("a"), args.TAG), { ok: true, summary: "" }) });
    w.start("api", d("b"), "GOLD", before);
    const units = [job("api")];
    const watch = await prepareWatch(w.io, units);
    w.start("api", d("c"), "GOLD", before);
    const [outcome] = await runWatch(w.io, watch, ok(units));
    assert.equal(outcome.state, "rolled_back", JSON.stringify(outcome));
    assert.equal(outcome.previous.tag, "0.01.27.09");
    assert.match(releaseReport([outcome], 120), /already failing before this release/);
  }
});

await check("the running version was not readable: it goes back to what GOLD pointed to before the release", async () => {
  // A newer version was pushed but never released. The old GOLD wins over it.
  const list = [{ digest: d("f"), tags: ["0.01.28.09"], created: "2026-12-18T10:00:00Z" }, ...images];
  const w = world({ tags: { ...tags, GOLD: d("b") }, images: list, rebuild: (x, _j, args) => (x.start("api", d("b"), args.TAG), { ok: true, summary: "" }) });
  const units = [job("api")];
  const watch = await prepareWatch(w.io, units);
  w.tags.GOLD = d("c");
  w.start("api", d("c"), "GOLD", crash);
  const [outcome] = await runWatch(w.io, watch, ok(units));
  assert.equal(outcome.state, "rolled_back", JSON.stringify(outcome));
  assert.equal(outcome.previous.tag, "0.01.28.03");
  assert.match(outcome.previous.how, /GOLD pointed to before/);
});

await check("the previous GOLD image has no other tag: it is found by its digest, given a fixed tag, and deployed by it", async () => {
  const list = [images[0], { digest: d("b"), tags: [], created: "2026-12-15T10:00:00Z" }, { digest: d("a"), tags: ["0.01.27.09"], created: "2026-12-10T10:00:00Z" }];
  const tag = `rollback-${"b".repeat(12)}`;
  for (const repos of [["api"], ["api", "web"]]) {
    const w = world({ tags: { GOLD: d("b") }, images: list, rebuild: (x, _j, args) => (x.start("api", x.tags[args.TAG], args.TAG), { ok: true, summary: "" }) });
    w.start("api", d("b"), "GOLD");
    const units = [{ ...job("api"), repos }];
    const watch = await prepareWatch(w.io, units);
    w.tags.GOLD = d("c");
    w.start("api", d("c"), "GOLD", crash);
    if (repos.length > 1) w.io.digest = async (repo, name) => (repo === "web" && name === tag && !w.calls.some(([kind, at]) => kind === "tag_image" && at === "web") ? "" : w.tags[name] || "");
    const [outcome] = await runWatch(w.io, watch, ok(units));
    assert.equal(outcome.state, "rolled_back", JSON.stringify(outcome));
    assert.equal(outcome.previous.tag, tag);
    assert.deepEqual(w.calls.map(([kind]) => kind), ["authorize", ...repos.map(() => "tag_image"), "set_tag", "build"]);
    assert.match(releaseReport([outcome], 120), /had no version tag of its own, so this tag was added/);
  }
});

await check("a long Jenkins log: the early error is still in what is read and handed over", () => {
  const noise = Array.from({ length: 20_000 }, (_, i) => `#12 copying layer ${i} of the image to the cache directory`);
  const log = ["[Pipeline] { (Build)", ...noise.slice(0, 3000), "src/api/user.ts(41,7): error TS2322: Type 'string' is not assignable to type 'number'.", ...noise, "ERROR: script returned exit code 2", "Finished: FAILURE"].join("\n");
  const short = focusLog(log);
  assert.ok(short.length < 16_000, String(short.length));
  assert.match(short, /user\.ts\(41,7\): error TS2322/);
  assert.match(short, /Finished: FAILURE$/);
  assert.match(diagnoseJenkins({ job: "x", build: 1, result: "FAILURE", console: log }).error, /TS2322/);
});

await check("the fixing agent: a dummy call until its address is set, then one clean request for a failed service", async () => {
  const secret = "s3cr3tValue99";
  const log = [`DB_PASSWORD=${secret}`, `mongodb://admin:${secret}@db:27017/x`, `docker login -u ci -p ${secret} reg`, `"api_key": "${secret}"`, `Authorization: Bearer ${secret}`, "user jane.doe@example.com failed", "mkdir -p /app/data", "docker run -p 8080:80 api", "KeyError: 'REDIS_URL'"].join("\n");
  const outcome = { service: "api", job: "NLP-prod/api", tag: "GOLD", state: "rolled_back", containers: [], error: "KeyError: 'REDIS_URL'", cause: "A setting is missing.", log, previous: { tag: "0.01.28.03", digest: d("b"), how: "" } };
  const request = fixRequest({ run_id: "r1", workflow: "full_production_release" }, outcome, "https://github.com/acme/api");
  assert.ok(!JSON.stringify(request).includes(secret) && !JSON.stringify(request).includes("jane.doe"), request.error_logs);
  for (const kept of ["mkdir -p /app/data", "-p 8080:80", "KeyError: 'REDIS_URL'"]) assert.ok(request.error_logs.includes(kept), request.error_logs);
  assert.ok(needsFix(outcome) && !needsFix({ ...outcome, state: "running" }) && !needsFix({ ...outcome, state: "unverified" }));
  delete process.env.FIX_AGENT_URL;
  const dummy = await callFixAgent(request);
  assert.equal(dummy.state, "dummy");
  assert.match(handOffReport([dummy]), /dummy call[\s\S]*nothing was sent[\s\S]*https:\/\/github\.com\/acme\/api/);
  process.env.FIX_AGENT_URL = "http://agent.example.com/fix";
  assert.match((await callFixAgent(request)).detail, /must be an https address/);
  const got = [];
  const agent = http.createServer((req, res) => {
    let body = "";
    req.on("data", (chunk) => (body += chunk)).on("end", () => (got.push([req.headers.authorization, JSON.parse(body)]), res.writeHead(got.length === 1 ? 202 : 500).end()));
  });
  await new Promise((done) => agent.listen(0, "127.0.0.1", done));
  Object.assign(process.env, { FIX_AGENT_URL: `http://127.0.0.1:${agent.address().port}/fix`, FIX_AGENT_TOKEN: "test-only" });
  assert.equal((await callFixAgent(request)).state, "sent");
  assert.match((await callFixAgent(request)).detail, /HTTP 500/);
  assert.deepEqual(got[0], ["Bearer test-only", request]);
  agent.closeAllConnections();
  await new Promise((done) => agent.close(done));
  assert.equal((await callFixAgent(request)).state, "failed");
  delete process.env.FIX_AGENT_URL;
});

await check("live logs: errors of the last 30 minutes, those from before the release kept apart, and no rollback for them", async () => {
  const at = (time, line) => `2026-12-22T${time}.123456789Z ${line}`;
  const logs = { api: at("09:50:00", "ERROR qdrant timed out after 31 ms"), web: at("09:50:00", "started") };
  const w = world({ tags, images, logs });
  w.start("api", d("b"), "GOLD");
  w.start("web", d("b"), "GOLD");
  const units = [job("api"), job("web")];
  const watch = await prepareWatch(w.io, units);
  w.start("api", d("c"), "GOLD");
  w.start("web", d("c"), "GOLD");
  // The first line is from before the release, so it is not counted again.
  logs.api = [at("09:59:59", "ERROR qdrant timed out after 9 ms"), at("10:00:20", "ERROR qdrant timed out after 77 ms"), at("10:00:30", "TypeError: x is undefined"), "    at main.js:1", at("10:00:40", "TypeError: x is undefined")].join("\n");
  const outcomes = await runWatch(w.io, watch, ok(units));
  assert.deepEqual(outcomes.map((item) => item.state), ["running", "running"]);
  assert.deepEqual(outcomes[0].logErrors, [{ line: "TypeError: x is undefined", count: 2, before: false }, { line: "ERROR qdrant timed out after 77 ms", count: 1, before: true }]);
  const report = releaseReport(outcomes, 120);
  assert.match(report, /Live logs, last 30 minutes[\s\S]*No errors since this release in 1 service\.[\s\S]*New since this release[\s\S]*TypeError: x is undefined` \(2×\)[\s\S]*Also logged by the version before[\s\S]*qdrant/);
  assert.equal(w.calls.length, 0);
  assert.equal(linesSince(logs.api, Date.parse("2026-12-22T10:00:00Z")).split("\n").length, 4);
  assert.equal(errorKinds("ERROR id 5\nERROR id 6\n0 failed\nINFO ok").length, 1);
});

await check("a crash is not blamed on an error from before the release", async () => {
  const w = world({ tags, images, logs: { api: "2026-12-22T09:45:00Z ModuleNotFoundError: No module named 'old'\n2026-12-22T10:00:10Z KeyError: 'REDIS_URL'" }, rebuild: (x, _j, args) => (x.start("api", d("b"), args.TAG), { ok: true, summary: "" }) });
  w.start("api", d("b"), "GOLD");
  const units = [job("api")];
  const watch = await prepareWatch(w.io, units);
  w.start("api", d("c"), "GOLD", crash);
  const [outcome] = await runWatch(w.io, watch, ok(units));
  assert.match(outcome.error, /REDIS_URL/);
  assert.ok(!/old/.test(outcome.log));
});

await check("the previous version crashes too, or Jenkins fails during the rollback: reported as failing, tried once", async () => {
  for (const rebuild of [(x, _j, args) => void x.start("api", d("b"), args.TAG, crash), () => ({ ok: false, summary: "Build 9 stopped." })]) {
    const w = world({ tags, images, rebuild });
    w.start("api", d("b"), "GOLD");
    const units = [job("api")];
    const watch = await prepareWatch(w.io, units);
    w.start("api", d("c"), "GOLD", crash);
    const [outcome] = await runWatch(w.io, watch, ok(units));
    assert.equal(outcome.state, "rollback_failed");
    assert.equal(w.calls.filter(([kind]) => kind === "build").length, 1);
  }
});

const diagnosis = diagnoseJenkins({ job: "NLP-prod/api-Prod-Deploy", build: 12, result: "FAILURE", url: "https://j/12/console", console: CONSOLE });
await check("Jenkins failed and the old version still runs: real error, no waiting, no rollback", async () => {
  const w = world({ tags, images });
  w.start("api", d("b"), "GOLD");
  const units = [job("api"), job("web")];
  const watch = await prepareWatch(w.io, units);
  const outcomes = await runWatch(w.io, watch, new Map([[units[0].job, { status: "failed", diagnosis }]]));
  assert.deepEqual(outcomes.map((item) => item.state), ["deploy_failed", "not_deployed"]);
  assert.ok(w.elapsed() < 30);
  assert.equal(w.calls.length, 0);
  const report = releaseReport(outcomes, 120);
  assert.match(report, /build #12 failed in the stage \*\*Deploy\*\* due to the error `docker: Error response from daemon: .*port is already allocated/);
  assert.match(report, /still running, so nothing had to be rolled back/);
  assert.match(report, /Not started[\s\S]*web/);
});

await check("Jenkins failed after it removed the old container: the service is put back on the version it ran", async () => {
  const w = world({ tags, images, rebuild: (x, _j, args) => void x.start("api", d("b"), args.TAG) });
  w.start("api", d("b"), "GOLD");
  const units = [job("api")];
  const watch = await prepareWatch(w.io, units);
  w.containers.delete("api");
  const [outcome] = await runWatch(w.io, watch, new Map([[units[0].job, { status: "failed", diagnosis }]]));
  assert.equal(outcome.state, "rolled_back");
  assert.match(outcome.error, /port is already allocated/);
});

await check("a server that cannot be read is reported as not verified, never as healthy, and never rolled back", async () => {
  const w = world({ tags, images, unreadable: true });
  w.start("api", d("b"), "GOLD");
  const units = [job("api")];
  const watch = await prepareWatch(w.io, units);
  const [outcome] = await runWatch(w.io, watch, ok(units));
  assert.equal(outcome.state, "unverified");
  assert.equal(w.calls.length, 0);
});

await check("Jenkins says SUCCESS but the container was not replaced: not reported as running the new version", async () => {
  const w = world({ tags, images });
  w.start("api", d("b"), "GOLD");
  const units = [job("api")];
  const watch = await prepareWatch(w.io, units);
  const [outcome] = await runWatch(w.io, watch, ok(units));
  assert.equal(outcome.state, "unverified");
  assert.match(outcome.detail, /not replaced/);
});

await check("a crash late in the two minutes is still caught", async () => {
  let at = 0;
  const w = world({ tags, images, tick: (x, now) => { if (at && now - at > 95_000 && x.containers.get("api")?.digest === d("c")) Object.assign(x.containers.get("api"), { status: "exited", exitCode: 137, oomKilled: true }); }, rebuild: (x, _j, args) => void x.start("api", d("b"), args.TAG) });
  w.start("api", d("b"), "GOLD");
  const units = [job("api")];
  const watch = await prepareWatch(w.io, units);
  at = w.io.now();
  w.start("api", d("c"), "GOLD");
  const [outcome] = await runWatch(w.io, watch, ok(units));
  assert.equal(outcome.state, "rolled_back");
  assert.match(outcome.cause, /memory/);
});

await check("an abort stops the monitoring and starts no rollback", async () => {
  const w = world({ tags, images, tick: (x) => { x.abort = true; } });
  w.start("api", d("b"), "GOLD");
  const units = [job("api")];
  const watch = await prepareWatch(w.io, units);
  w.start("api", d("c"), "GOLD", crash);
  await runWatch(w.io, watch, ok(units));
  assert.equal(w.calls.length, 0);
});

await check("a restart of the console in the middle of a rollback finishes that rollback", async () => {
  const w = world({ tags, images, rebuild: (x, _j, args) => void x.start("api", d("b"), args.TAG) });
  w.start("api", d("b"), "GOLD");
  const units = [job("api")];
  const watch = await prepareWatch(w.io, units);
  w.start("api", d("c"), "GOLD", crash);
  Object.assign(watch.units[0], { rollback: { tag: "0.01.28.03", digest: d("b"), how: "the version that ran before this release", gold: true }, found: { error: "boom", cause: "", fix: "", excerpt: "", containers: [{ name: "api", note: "" }] } });
  const [outcome] = await runWatch(w.io, JSON.parse(JSON.stringify(watch)), ok(units));
  assert.equal(outcome.state, "rolled_back");
  assert.equal(outcome.error, "boom");
});

await check("health mail: once per problem, again after a recovery, and not for the restart a release causes", () => {
  const mailed = {};
  const pass = (status, reason = "", deployed = []) => healthNews([{ name: "api", status, reason }], mailed, new Set(deployed)).length;
  assert.equal(pass("degraded", "restarted 2 min ago", ["api"]), 0);
  assert.equal(pass("degraded", "restarted 5 min ago; killed for memory 1× in the last hour", ["api"]), 1);
  assert.equal(pass("degraded", "memory at 95% of its limit"), 0);
  assert.equal(pass("down"), 1);
  assert.equal(pass("healthy"), 0);
  assert.equal(pass("degraded", "restarted 2 min ago"), 1);
  assert.equal(pass("unmonitored"), 0);
});

await check("the monitoring time cannot be set below two minutes", () => {
  process.env.RELEASE_MONITOR_SECONDS = "10";
  assert.equal(watchSeconds(), 120);
  process.env.RELEASE_MONITOR_SECONDS = "300";
  assert.equal(watchSeconds(), 300);
});

console.log(`\n${count - failures} of ${count} passed`);
process.exit(failures ? 1 : 0);
