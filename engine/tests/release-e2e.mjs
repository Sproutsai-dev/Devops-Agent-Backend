/**
 * Releases end to end: the real console runtime and the real backend gate, against a fake Jenkins (HTTP), a fake
 * registry (az), and a fake server (a real SSH session onto a fake docker). Started by
 * scripts/e2e_release_monitor.py. Time runs 30 times faster, so two minutes take four seconds.
 */
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import ssh2 from "ssh2";

let speed = 30;
const real = { now: Date.now.bind(Date), timeout: globalThis.setTimeout };
let zero = { real: real.now(), shown: real.now() };
Date.now = () => zero.shown + (real.now() - zero.real) * speed;
/** Reading 17 services starts about 50 fake docker processes, more than fits in the 25 s limit at full speed. */
const setSpeed = (next) => {
  zero = { real: real.now(), shown: Date.now() };
  speed = next;
};
globalThis.setTimeout = (fn, ms, ...rest) => real.timeout(fn, (ms || 0) / speed, ...rest);

const d = (c) => `sha256:${c.repeat(64)}`;
const dir = mkdtempSync(join(tmpdir(), "release-"));
const file = (name) => join(dir, name);
const read = (name) => JSON.parse(readFileSync(file(name), "utf8"));
const write = (name, body) => writeFileSync(file(name), JSON.stringify(body));

// The server ------------------------------------------------------------------------------------------------------
writeFileSync(file("prod-app-server_key.pem"), generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey.export({ type: "pkcs1", format: "pem" }));
chmodSync(file("prod-app-server_key.pem"), 0o600);
// The release server has its own key and the team's two scripts. They only write to the fake registry and a log.
copyFileSync(file("prod-app-server_key.pem"), file("sprouts-test-db_key.pem"));
mkdirSync(join(dir, "release"));
const scriptRuns = () => (existsSync(file("scripts.log")) ? readFileSync(file("scripts.log"), "utf8").split("\n").filter(Boolean) : []);
/** What each script does after it wrote down that it was called. */
function scripts({ branch = "echo created $1", images = GOLD_FROM_LATEST } = {}) {
  for (const [name, body] of [["release_branch.sh", branch], ["azure-release.sh", images]]) {
    writeFileSync(join(dir, "release", name), `#!/bin/bash\necho "${name} $1" >> ${file("scripts.log")}\n${body}\n`);
    chmodSync(join(dir, "release", name), 0o755);
  }
}
const GOLD_FROM_LATEST = `${process.execPath} -e '
const fs = require("fs"), f = "${file("acr.json")}", s = JSON.parse(fs.readFileSync(f, "utf8"));
s.tags[process.argv[1].replace("/", "-")] = s.tags.GOLD = s.tags.latest;
fs.writeFileSync(f, JSON.stringify(s));' "$1"`;
const server = new ssh2.Server({ hostKeys: [readFileSync(file("prod-app-server_key.pem"))] }, (client) => {
  client.on("error", () => undefined);
  client.on("authentication", (ctx) => ctx.accept());
  client.on("ready", () => client.on("session", (accept) => accept().on("exec", (ok, _no, info) => {
    const stream = ok();
    const shell = spawn("bash", ["-c", info.command], { env: { HOME: dir, PATH: `${resolve("tests/support/fake-docker")}:${process.env.PATH}`, FAKE_DOCKER_STATE: file("docker.json") } });
    shell.stdout.on("data", (chunk) => stream.write(chunk));
    shell.stderr.on("data", (chunk) => stream.stderr.write(chunk));
    shell.on("close", (code) => { stream.exit(code || 0); stream.end(); });
  })));
});
await new Promise((done) => server.listen(0, "127.0.0.1", done));

// Jenkins ---------------------------------------------------------------------------------------------------------
/** What a build does: deploy(leaf, tag, containers) returns "" for success, or the console of a failure. */
let deploy = () => "";
/** One job whose builds take long, and when the last one is done. */
let slow = null;
let rolledAt = 0;
/** Jobs whose settings Jenkins refuses to save. */
let locked = /^$/;
const jobs = new Map();
const builds = [];
const leafOf = (job) => job.split("/").pop();
const jobFor = (path) => {
  const job = [...path.matchAll(/job\/([^/]+)/g)].map((m) => decodeURIComponent(m[1])).join("/");
  if (!/\//.test(job)) return null;
  if (!jobs.has(job)) {
    // Half of the pipelines name their container; the others are found by their image.
    const named = leafOf(job).length % 2 === 0;
    jobs.set(job, { last: 0, results: {}, script: `pipeline { agent any\n ${/Patch.*Autoscheduling/i.test(job) ? "git url: 'https://github.com/acme/autoscheduling.git'\n library 'github.com/acme/jenkins-shared-lib'" : ""}\n parameters { string(name: 'TAG', defaultValue: 'GOLD')\n string(name: 'BRANCH', defaultValue: 'release/0.01.28') }\n environment { ${/GKE/.test(job) ? "// kubectl set image, from before it moved to the app server" : 'SSH_HOST = "127.0.0.1"\n SSH_USER = "azureuser"'}\n ${named ? `CONTAINER_MAIN = '${containerOf(job)}'` : ""} } }` });
  }
  return { job, state: jobs.get(job) };
};
const { catalogServices } = await import("../lib/service-catalog.ts");
const serviceOf = (job) => catalogServices().find((service) => service.prodJobs.includes(job));
const containerOf = (job) => leafOf(job).toLowerCase().replace(/-(prod|deploy)/g, "");
const digestOf = (tag) => read("acr.json").tags[tag];
function put(job, tag, over = {}) {
  const docker = read("docker.json");
  const name = containerOf(job);
  docker.containers[name] = { name, id: `${name}-${builds.length}-${tag}`, image: `testacr.azurecr.io/${serviceOf(job)?.acrRepo || name}:${tag}`, digest: digestOf(tag), status: "running", startedAt: new Date(Date.now()).toISOString(), ...over };
  if (over.log) docker.logs[name] = over.log;
  write("docker.json", docker);
}
const jenkins = http.createServer((req, res) => {
  let body = "";
  req.on("data", (chunk) => (body += chunk));
  req.on("end", () => {
    const send = (code, value, headers = {}) => { res.writeHead(code, headers); res.end(typeof value === "string" ? value : JSON.stringify(value)); };
    const path = decodeURI(req.url.split("?")[0]);
    if (path.startsWith("/whoAmI")) return send(200, {});
    const found = jobFor(req.url.split("?")[0]);
    if (!found) return send(404, "");
    const { job, state } = found;
    if (path.endsWith("/config.xml")) {
      if (req.method === "POST" && locked.test(job)) return send(403, "no Job/Configure permission");
      if (req.method === "POST") state.script = body.match(/<script>([\s\S]*?)<\/script>/)[1].replace(/&apos;/g, "'").replace(/&quot;/g, '"').replace(/&amp;/g, "&");
      return send(200, `<flow><script>${state.script}</script></flow>`);
    }
    if (path.endsWith("/buildWithParameters")) {
      state.last += 1;
      const tag = new URLSearchParams(body).get("TAG");
      builds.push(`${leafOf(job)}:${tag}`);
      if (tag !== "GOLD") rolledAt = Date.now();
      if (slow?.job === job && !slow.until) slow.until = Date.now() + slow.takes;
      state.results[state.last] = deploy(job, tag) || "";
      return send(201, "");
    }
    const number = Number(path.match(/\/(\d+)\/(?:api|console)/)?.[1] || 0);
    if (path.endsWith("/consoleText")) return send(200, state.results[number] || "");
    if (number && slow?.job === job && Date.now() < slow.until) return send(200, { building: true, result: null, estimatedDuration: slow.takes, timestamp: Date.now() });
    if (number) return send(200, { building: false, result: state.results[number] ? "FAILURE" : "SUCCESS" });
    // This pipeline builds its address from a variable, so only its builds say what was checked out.
    if (/builds\[actions/.test(decodeURIComponent(req.url))) return send(200, { builds: /Patch.*Email/i.test(job) ? [{ actions: [{}, { remoteUrls: ["git@github.com:acme/Email_Service.git"] }] }] : [] });
    if (path.includes("/lastBuild/")) return send(200, { number: state.last, building: false });
    return send(200, { name: job, lastBuild: { number: state.last, result: "SUCCESS" }, property: [{ parameterDefinitions: [{ name: "TAG", defaultParameterValue: { value: "GOLD" } }] }] });
  });
});
await new Promise((done) => jenkins.listen(0, "127.0.0.1", done));

const github = http.createServer((req, res) => res.end(JSON.stringify([{ full_name: "someone/job-desc-gen" }, { full_name: "sproutsai-engg/Job_Desc_Gen" }, { full_name: "sproutsai-engg/other" }])));
await new Promise((done) => github.listen(0, "127.0.0.1", done));

Object.assign(process.env, {
  FAKE_ACR_STATE: file("acr.json"), AZURE_ACR_NAME: "testacr", PATH: `${resolve("tests/support/fake-az")}:${process.env.PATH}`,
  VM_HOST_SPROUTS_PROD_APP: "127.0.0.1", VM_TEST_HOST: "127.0.0.1", VM_PEM_DIR: dir, VM_TEST_PORT: String(server.address().port),
  GITHUB_API_URL: `http://127.0.0.1:${github.address().port}`, GITHUB_TOKEN: "test-only",
  JENKINS_URL: `http://127.0.0.1:${jenkins.address().port}`, JENKINS_USER: "ci", JENKINS_ADMIN_TOKEN: "test-only",
});

const rt = await import("../lib/engine/runtime.ts");
const { decide } = await import("../lib/decide.ts");
const { applyStandards } = await import("../lib/standards.ts");
applyStandards({ patchBranch: "release/0.01.29" });
rt.globalStore.liveWrites = true;
const admin = { userId: "admin-1", role: "admin", name: "Admin One", email: "a@example.com" };
const member = { userId: "member-9", role: "member", name: "Member", email: "m@example.com" };
const gate = async (id) => (await fetch(`${process.env.OPS_AGENT_API_URL}/api/v1/internal/runs/${id}/gate`)).json();
const CRASH = { status: "restarting", exitCode: 1, restarts: 5, log: "Traceback (most recent call last):\nModuleNotFoundError: No module named 'redis'" };

let n = 0;
let failures = 0;
/** ONLY="words|others" runs the checks whose name matches. */
const only = new RegExp(process.env.ONLY || ".");
async function check(name, fn) {
  if (!only.test(name)) return;
  n += 1;
  builds.length = 0;
  jobs.clear();
  writeFileSync(process.env.MAIL_LOG, "");
  for (const left of [".sprouts-ops", "scripts.log"]) rmSync(file(left), { recursive: true, force: true });
  scripts();
  for (const run of Object.values(rt.globalStore.runs)) if (run.workflow === "full_production_release") delete rt.globalStore.runs[run.run_id];
  deploy = (job, tag) => void put(job, tag);
  write("docker.json", { containers: {}, logs: {} });
  write("acr.json", {
    manifests: [{ digest: d("a"), created: "2026-12-10T10:00:00Z" }, { digest: d("b"), created: "2026-12-15T10:00:00Z" }, { digest: d("c"), created: "2026-12-20T10:00:00Z" }, { digest: d("e"), created: "2026-12-21T10:00:00Z" }],
    tags: { "0.01.27.09": d("a"), "0.01.28.03": d("b"), GOLD: d("b"), latest: d("c"), "0.01.29.01": d("e") },
  });
  try {
    await fn();
    console.log(`ok   ${name}`);
  } catch (err) {
    failures += 1;
    console.log(`FAIL ${name}\n     ${String(err?.stack || err).split("\n").slice(0, 14).join("\n     ")}`);
  }
}
const phases = [];
/** Wait for a run that was started without an approval. */
async function ended(id) {
  for (let i = 0; i < 1200 && rt.globalStore.runs[id].state === "running"; i += 1) await new Promise((done) => real.timeout(done, 50));
  await new Promise((done) => real.timeout(done, 100));
  return rt.globalStore.runs[id];
}
const mails = async (count) => {
  for (let i = 0; i < 100; i += 1) {
    const sent = readFileSync(process.env.MAIL_LOG, "utf8").split("\n").filter(Boolean).map((line) => JSON.parse(line));
    if (["team@example.dev", "admin-notify@example.dev"].every((to) => sent.filter((mail) => mail.to === to && /failed/.test(mail.subject)).length >= count)) return sent;
    await new Promise((done) => real.timeout(done, 50));
  }
  return readFileSync(process.env.MAIL_LOG, "utf8").split("\n").filter(Boolean).map((line) => JSON.parse(line));
};
/** One mail to the group about the problem, and no approval mail to the group. */
async function teamMail(words) {
  const sent = await mails(1);
  const group = sent.filter((mail) => mail.to === "team@example.dev");
  assert.equal(group.length, 1, JSON.stringify(sent));
  assert.match(group[0].text, words);
  assert.ok(sent.some((mail) => mail.to === "admin-notify@example.dev" && mail.subject === group[0].subject), "the admin is told as well");
  assert.ok(!sent.some((mail) => mail.to === "team@example.dev" && /approv/i.test(mail.subject)));
  return sent;
}
async function release(question, who = member) {
  const decision = await decide(who, `rel-${zero}-${n}`, question, `t-${zero}-${n}`);
  const packed = await rt.runFromDecision(decision, question, who, "");
  assert.equal(packed.run.state, "awaiting_approval", packed.run.report);
  assert.match(packed.run.release_notice, /monitored for 2 minutes.*Approving this release approves that rollback/);
  phases.length = 0;
  const timer = setInterval(() => phases.push(rt.globalStore.runs[packed.run.run_id].release?.phase), 40);
  const done = await rt.approve(packed.run.run_id, admin, packed.run.plan.hash);
  clearInterval(timer);
  return done.run;
}
const ASSESS = "NLP-prod/Assessment-Service-Prod-Deploy";

await check("two staging deploys: the first one fails in its own Jenkins script, the second is still deployed", async () => {
  const front = "software-stack-pipelines/SproutsFrontend-Dev-Deploy";
  deploy = (job) => (job === front ? "[SproutsFrontend-Dev-Deploy] $ /bin/sh -xe /tmp/jenkins16981201836062213510.sh\n+ cd /home/devopsuser\n/tmp/jenkins16981201836062213510.sh: 2: cd: can't cd to /home/devopsuser\nBuild step 'Execute shell' marked build as failure\nFinished: FAILURE" : "");
  const question = "deploy both sprouts frontend and sprouts backend staging pipelines";
  const decision = await decide(admin, `two-${zero}-${n}`, question, `two-${zero}-${n}`);
  const packed = await rt.runFromDecision(decision, question, admin, "");
  const run = await ended(packed.run.run_id);
  for (let i = 0; i < 200 && !run.report; i += 1) await new Promise((done) => real.timeout(done, 50));
  assert.deepEqual(builds.map((row) => row.split(":")[0]), ["SproutsFrontend-Dev-Deploy", "SproutsBackend-Dev-Deploy"]);
  const status = Object.fromEntries(run.plan.steps.map((step) => [`${step.tool} ${step.args.service}`, step.status]));
  assert.equal(status["jenkins.build sprouts-frontend"], "failed");
  assert.equal(status["obs.verify_release sprouts-frontend"], "skipped");
  assert.equal(status["jenkins.build sptsbackend"], "succeeded");
  assert.notEqual(status["obs.verify_release sptsbackend"], "skipped");
  assert.equal(run.state, "failed");
  const failed = run.plan.steps.find((step) => step.job === front);
  assert.equal(failed.error.class, "not_found", "the number in the script's name is not an HTTP 5xx");
  assert.match(run.report, /\*\*sprouts-frontend\*\* was not deployed[\s\S]*can't cd to \/home\/devopsuser/);
  assert.match(run.report, /\*\*sptsbackend\*\* was deployed with software-stack-pipelines\/SproutsBackend-Dev-Deploy/);
});

await check("single-service full release, stable", async () => {
  put(ASSESS, "GOLD");
  const run = await release("do a full release for assessment service");
  assert.equal(run.state, "succeeded", run.report);
  assert.ok(phases.includes("monitoring"));
  assert.match(run.report, /Release finished: 1 service running successfully[\s\S]*\| assessment-service \| GOLD \|/);
  await new Promise((done) => real.timeout(done, 300));
  assert.ok(!(await mails(0)).some((mail) => mail.to === "team@example.dev"));
});

await check("single-service full release crashes: rolled back to the version before it, not to the new GOLD", async () => {
  put(ASSESS, "GOLD");
  deploy = (job, tag) => void put(job, tag, digestOf(tag) === d("c") ? CRASH : {});
  const run = await release("do a full release for assessment service");
  assert.equal(run.state, "failed");
  assert.match(run.report, /This service - \*\*assessment-service\*\* is crashing due to the error `ModuleNotFoundError: No module named 'redis'`, so we have rolled back to the previous version with tag \*\*0\.01\.28\.03\*\*/);
  assert.match(run.report, /watched for 2 minutes and is stable/);
  assert.deepEqual(builds, ["Assessment-Service-Prod-Deploy:GOLD", "Assessment-Service-Prod-Deploy:0.01.28.03"]);
  assert.match(jobs.get(ASSESS).script, /defaultValue: '0\.01\.28\.03'/);
  assert.ok(phases.includes("rolling_back"));
  const saved = await gate(run.run_id);
  assert.deepEqual(saved.rollbacks.map((row) => [row.job, row.tag, row.approved_by]), [[ASSESS, "0.01.28.03", "admin-1"]]);
  await teamMail(/assessment-service was crashing due to: ModuleNotFoundError: No module named 'redis'\. It was rolled back to tag 0\.01\.28\.03/);
});

await check("the image GOLD pointed to has no other tag: it is deployed by a tag added to its digest, never by GOLD", async () => {
  const acr = read("acr.json");
  delete acr.tags["0.01.28.03"];
  write("acr.json", acr);
  put(ASSESS, "GOLD");
  deploy = (job, tag) => void put(job, tag, digestOf(tag) === d("c") ? CRASH : {});
  const run = await release("do a full release for assessment service");
  const tag = `rollback-${"b".repeat(12)}`;
  assert.match(run.report, new RegExp(`previous version with tag \\*\\*${tag}`), run.report);
  assert.equal(builds.at(-1), `Assessment-Service-Prod-Deploy:${tag}`);
  assert.ok(jobs.get(ASSESS).script.includes(`defaultValue: '${tag}'`));
  assert.deepEqual([digestOf(tag), digestOf("GOLD")], [d("b"), d("c")]);
  assert.equal((await gate(run.run_id)).rollbacks[0].adds_tag, true);
  await teamMail(/rolled back to tag rollback-/);
  assert.match(run.report, /### Fixing agent[\s\S]*dummy call[\s\S]*sproutsai-engg\/assessment-service/);
});

await check("patch release over a stable GOLD crashes: it goes back to that GOLD image", async () => {
  // Only GOLD and latest point to what runs now, besides its own version tag.
  put(ASSESS, "GOLD");
  deploy = (job, tag) => void (job === ASSESS && put(job, tag, digestOf(tag) === d("e") ? CRASH : {}));
  const run = await release("patch release for assessment service 0.01.29.01");
  assert.equal(run.state, "failed", run.report);
  assert.match(run.release_notice, /the image that ran before this release, also when that is GOLD/);
  assert.match(run.report, /previous version with tag \*\*0\.01\.28\.03\*\*[\s\S]*It is the present GOLD image/);
  assert.equal(builds.at(-1), "Assessment-Service-Prod-Deploy:0.01.28.03");
  assert.equal((await gate(run.run_id)).rollbacks[0].is_gold, true);
  await teamMail(/0\.01\.28\.03/);
});

const THREE = ["sprouts-frontend", "sptsbackend", "agentic-analytics"].map((name) => catalogServices().find((service) => service.name === name));
/** A patch build puts its image in the registry. */
const patched = (tag) => {
  const acr = read("acr.json");
  acr.tags[tag] = d("e");
  write("acr.json", acr);
};

await check("a patch release names three services: all are built and deployed, one crash goes back to GOLD, one failed build stops nobody else", async () => {
  const [front, back, agentic] = THREE;
  for (const service of THREE) put(service.prodJobs[0], "GOLD");
  deploy = (job, tag) => {
    if (job === agentic.patchBuild) return "[Pipeline] { (Build)\nnpm ERR! missing script: build\nERROR: script returned exit code 1\nFinished: FAILURE";
    if (/Patch/.test(job)) return patched(tag);
    return void put(job, tag, job === back.prodJobs[0] && digestOf(tag) === d("e") ? CRASH : {});
  };
  const run = await release("deploy patch release for sprouts frontend,sprouts backend,agenticanalytics service");
  assert.deepEqual(run.services, THREE.map((service) => service.name));
  assert.deepEqual(run.plan.steps.map((step) => [step.tool, step.job || step.args.service]), [
    ...THREE.flatMap((service) => [["jenkins.build", service.patchBuild], ["jenkins.set_tag", service.prodJobs[0]], ["jenkins.build", service.prodJobs[0]]]),
    ["obs.verify_release", "production"],
  ]);
  assert.ok(run.plan.steps.slice(0, -1).every((step) => step.args.TAG === "0.01.29.02"));
  assert.deepEqual(run.release.units.map((unit) => unit.outcome.state), ["running", "rolled_back", "deploy_failed"], run.report);
  assert.equal(run.release.units[1].outcome.previous.tag, "0.01.28.03");
  assert.ok(!builds.some((build) => build.startsWith(leafOf(agentic.prodJobs[0]))), builds.join());
  assert.match(jobs.get(front.prodJobs[0]).script, /defaultValue: '0\.01\.29\.02'/);
  assert.match(run.report, /\*\*agentic-analytics\*\* was not deployed\. Patch Release\/PatchRelease-Agentic-Analytics-Build build #\d+ failed.*missing script: build/);
  assert.doesNotMatch(run.report, /What stopped the release/);
  await teamMail(/sptsbackend was crashing[\s\S]*agentic-analytics was not deployed/);
});

await check("the last of three patch builds is fine when the first fails; and an unknown or unpatchable service is named, not dropped", async () => {
  for (const service of THREE) put(service.prodJobs[0], "GOLD");
  deploy = (job, tag) => (job === THREE[0].patchBuild ? "ERROR: script returned exit code 1\nFinished: FAILURE" : /Patch/.test(job) ? patched(tag) : void put(job, tag));
  const run = await release("patch release for sprouts frontend, sprouts backend and agentic analytics");
  assert.deepEqual(run.release.units.map((unit) => unit.outcome.state), ["deploy_failed", "running", "running"], run.report);
  builds.length = 0;
  const said = async (question) => (await rt.runFromDecision(await decide(admin, `no-${n}-${question}`, question, `t-${question}`), question, admin, "")).run;
  const unknown = await said("patch release for sprouts frontend, foo thing and sprouts backend");
  assert.equal(unknown.state, "awaiting_input");
  assert.match(unknown.report, /No service is called 'foo thing', so nothing was started/);
  assert.deepEqual(unknown.ask.suggestions, ["patch release for sprouts-frontend and sptsbackend"]);
  const linkedin = await said("patch release for sprouts frontend and linkedin parser");
  assert.match(linkedin.report, /No patch pipeline is registered for linkedin-parser[\s\S]*None of the 2 services was started/);
  assert.deepEqual(builds, []);
});

await check("a full release names two services: both become GOLD and are deployed; the one that crashes goes back to the version before GOLD", async () => {
  const two = [ASSESS, THREE[0].prodJobs[0]];
  for (const job of two) put(job, "0.01.28.03");
  deploy = (job, tag) => void put(job, tag, job === ASSESS && digestOf(tag) === d("c") ? CRASH : {});
  const run = await release("do a full release for assessment service and sprouts frontend");
  assert.equal(run.plan.steps.filter((step) => step.tool === "acr.promote_gold").length, 2);
  assert.deepEqual(run.release.units.map((unit) => [unit.job, unit.outcome.state, unit.outcome.previous?.tag]), [[ASSESS, "rolled_back", "0.01.28.03"], [two[1], "running", undefined]], run.report);
  assert.match(run.report, /GOLD still points to the crashing image/);
});

await check("Jenkins fails to deploy: the real error from the console, and the old version keeps running", async () => {
  put(ASSESS, "GOLD");
  deploy = () => "[Pipeline] { (Pull image)\n+ docker pull testacr.azurecr.io/assesment-service:GOLD\nError response from daemon: Head https://testacr.azurecr.io/v2/: unauthorized: authentication required\nERROR: script returned exit code 1\nFinished: FAILURE";
  const run = await release("do a full release for assessment service");
  assert.equal(run.state, "failed");
  assert.match(run.report, /failed in the stage \*\*Pull image\*\* due to the error `Error response from daemon: .*unauthorized: authentication required`/);
  assert.match(run.report, /still running, so nothing had to be rolled back/);
  assert.match(run.report, /\/console\)/);
  assert.match(run.failure.message, /unauthorized/);
  await teamMail(/assessment-service was not deployed/);
});

await check("an admin's own release starts without an approval step, and a crash is still rolled back", async () => {
  put(ASSESS, "GOLD");
  deploy = (job, tag) => void put(job, tag, digestOf(tag) === d("c") ? CRASH : {});
  const question = "do a full release for assessment service";
  const packed = await rt.runFromDecision(await decide(admin, `own-${n}`, question, `t-own-${n}`), question, admin, "");
  assert.equal(packed.run.state, "running", packed.run.report);
  assert.match(packed.run.release_notice, /Starting this release approves that rollback/);
  const run = await ended(packed.run.run_id);
  assert.match(run.report, /rolled back to the previous version with tag \*\*0\.01\.28\.03\*\*/);
  assert.deepEqual((await gate(run.run_id)).rollbacks.map((row) => [row.tag, row.approved_by]), [["0.01.28.03", "admin-1"]]);
});

await check("a patch image that could not be built is not deployed, also for a service with two pipelines", async () => {
  const two = catalogServices().find((service) => service.name === "resume_match");
  for (const job of two.prodJobs) put(job, "GOLD");
  deploy = (job, tag) => (job === two.patchBuild ? "[Pipeline] { (Build)\nnpm ERR! missing script: build\nERROR: script returned exit code 1\nFinished: FAILURE" : void put(job, tag, CRASH));
  const run = await release("patch release for resume match 0.01.29.07");
  assert.equal(run.state, "failed");
  // The console may try the image build again, but no production pipeline is started.
  assert.ok(builds.length && builds.every((build) => build.startsWith(leafOf(two.patchBuild))), builds.join());
  assert.match(run.report, /missing script: build/);
  assert.ok(two.prodJobs.every((job) => /defaultValue: 'GOLD'/.test(jobs.get(job)?.script || "defaultValue: 'GOLD'")));
});

await check("a release of two pipelines: the first is rolled back while the second is still being deployed", async () => {
  const two = catalogServices().find((service) => service.name === "resume_match");
  for (const job of two.prodJobs) put(job, "0.01.28.03");
  // The second build takes ten minutes.
  slow = { job: two.prodJobs[1], until: 0, takes: 600_000 };
  deploy = (job, tag) => void put(job, tag, job === two.prodJobs[0] && digestOf(tag) === d("c") ? CRASH : {});
  const run = await release("do a full release for resume match");
  const name = (job) => leafOf(job);
  assert.deepEqual(builds, [`${name(two.prodJobs[0])}:GOLD`, `${name(two.prodJobs[1])}:GOLD`, `${name(two.prodJobs[0])}:0.01.28.03`]);
  assert.ok(rolledAt && rolledAt < slow.until, "the rollback did not wait for the second build");
  assert.deepEqual(run.release.units.map((unit) => unit.outcome.state), ["rolled_back", "running"], run.report);
  assert.ok(phases.includes("deploying") && phases.includes("monitoring"));
  slow = null;
});

await check("the console restarts during a deploy: what was deployed is watched and rolled back, nothing new is deployed", async () => {
  const two = catalogServices().find((service) => service.name === "resume_match");
  for (const job of two.prodJobs) put(job, "0.01.28.03");
  slow = { job: two.prodJobs[1], until: 0, takes: 1e12 };
  deploy = (job, tag) => void put(job, tag, job === two.prodJobs[1] && tag === "GOLD" ? CRASH : {});
  const question = "do a full release for resume match";
  const packed = await rt.runFromDecision(await decide(admin, `cut-${n}`, question, `t-cut-${n}`), question, admin, "");
  const id = packed.run.run_id;
  const first = () => rt.globalStore.runs[id].release?.units?.[0]?.outcome;
  for (let i = 0; i < 400 && !(first() && builds.length === 2); i += 1) await new Promise((done) => real.timeout(done, 50));
  assert.equal(first()?.state, "running");
  // The new process knows only what was saved. The old one hangs on its build for good.
  const saved = structuredClone(rt.globalStore.runs[id]);
  slow = null;
  rt.globalStore.runs[id] = saved;
  await rt.resumeRelease(saved);
  assert.match(saved.report, /ResumeMatch|resume_match/);
  assert.equal(saved.state, "failed", saved.report);
  assert.deepEqual(saved.release.units.map((unit) => unit.outcome.state), ["running", "rolled_back"], saved.report);
  assert.equal(builds.filter((build) => build.endsWith(":GOLD")).length, 2);
});

/** Ask for a full production release as an admin, whose own release starts at once. */
async function fullRelease(question) {
  const packed = await rt.runFromDecision(await decide(admin, `full-${n}-${question}`, question, `t-full-${n}-${Math.random()}`), question, admin, "");
  return ended(packed.run.run_id);
}
/** The registry as the release before left it. */
const released = (extra = {}) => {
  const acr = read("acr.json");
  write("acr.json", { ...acr, tags: { ...acr.tags, "release-0.01.27": d("a"), "release-0.01.28": d("b") }, ...extra });
};

await check("full production release, scripts: no pipeline starts unless both finished, and a rerun keeps the release number", async () => {
  setSpeed(8);
  const all = [...new Set(catalogServices().filter((service) => service.fullRelease).flatMap((service) => service.prodJobs))];
  for (const job of all) put(job, "0.01.28.03");
  // No release tag to count from: nothing is guessed.
  assert.match((await fullRelease("full production release")).report, /next release number is not known/);
  released();
  // A git error in the middle, which the script itself does not notice.
  scripts({ branch: "echo 'fatal: could not read from remote repository'; echo done" });
  let run = await fullRelease("full production release");
  assert.equal(run.state, "failed");
  assert.match(run.report, /release_branch\.sh release\/0\.01\.29 ended, but not everything was done: fatal: could not read/);
  // The branches are there now. The image script stops half-way.
  scripts({ branch: "echo \"fatal: a branch named '$1' already exists\"", images: "echo pushing; echo 'denied: quota' >&2; exit 3" });
  run = await fullRelease("full production release");
  assert.match(run.report, /azure-release\.sh release\/0\.01\.29 failed with exit code 3/);
  assert.match(run.report, /denied: quota/);
  // It ends well, but one image did not get the new tag.
  scripts();
  released({ missing: ["email:release-0.01.29"] });
  run = await fullRelease("full production release");
  assert.match(run.report, /email has no release-0\.01\.29/);
  assert.deepEqual(builds, [], "no pipeline was started");
  assert.equal(new Set(run.plan.steps.filter((step) => step.tool === "jenkins.build").map((step) => step.status)).size, 1);
  assert.deepEqual(scriptRuns(), ["release_branch.sh", "release_branch.sh", "azure-release.sh", "azure-release.sh"].map((name) => `${name} release/0.01.29`));
  // Everything is right: the same release goes on, its branches are not made again, and it is deployed.
  released({ missing: [] });
  run = await fullRelease("full production release");
  assert.equal(run.state, "succeeded", run.report);
  assert.equal(scriptRuns().filter((line) => line.startsWith("release_branch")).length, 2);
  assert.ok(scriptRuns().every((line) => line.endsWith(" release/0.01.29")));
  assert.equal(builds.length, all.length);
  // The next one is a new release. It is stopped before its pipelines are done.
  scripts({ images: `${GOLD_FROM_LATEST}\nsleep 1` });
  const question = "full production release";
  const packed = await rt.runFromDecision(await decide(admin, `cut-full-${n}`, question, `t-cut-full-${n}`), question, admin, "");
  assert.equal(packed.run.plan.steps[0].args.tag, "release/0.01.30");
  assert.match((await fullRelease(question)).report, /still running/);
  await rt.abort(packed.run.run_id, admin);
  for (let i = 0; i < 400 && !["aborted", "abort_failed"].includes(rt.globalStore.runs[packed.run.run_id].state); i += 1) await new Promise((done) => real.timeout(done, 50));
  assert.equal(builds.length, all.length, "nothing was deployed after the stop");
  assert.match((await fullRelease("full production release 0.01.28")).report, /older than|not newer than/);
});

await check("full production release: the console loses the script and picks it up again; a finished release that was not deployed is not numbered anew", async () => {
  setSpeed(8);
  const all = [...new Set(catalogServices().filter((service) => service.fullRelease).flatMap((service) => service.prodJobs))];
  for (const job of all) put(job, "0.01.28.03");
  released();
  scripts({ branch: "sleep 3; echo created $1" });
  const question = "full production release";
  const packed = await rt.runFromDecision(await decide(admin, `lost-${n}`, question, `t-lost-${n}`), question, admin, "");
  for (let i = 0; i < 100 && !scriptRuns().length; i += 1) await new Promise((done) => real.timeout(done, 50));
  // The new console process knows only what was saved. The script goes on by itself.
  const saved = structuredClone(rt.globalStore.runs[packed.run.run_id]);
  rt.globalStore.runs[packed.run.run_id] = saved;
  await rt.resumeRelease(saved);
  assert.equal(saved.state, "failed");
  assert.deepEqual(builds, []);
  locked = /./;
  const run = await fullRelease(question);
  locked = /^$/;
  assert.deepEqual(scriptRuns().filter((line) => line.startsWith("release_branch")), ["release_branch.sh release/0.01.29"], "the running script was joined, not started twice");
  assert.equal(run.plan.steps[1].status, "succeeded", run.report);
  // As if the console had stopped between the scripts and the pipelines.
  for (const step of run.plan.steps.slice(2)) Object.assign(step, { status: "skipped" });
  assert.match((await fullRelease(question)).report, /23 of its 23 production pipelines were never started\. Ask for "full production release 0\.01\.29" to deploy it, or "full production release 0\.01\.30"/);
  const again = await fullRelease("full production release 0.01.29");
  assert.equal(again.state, "succeeded", again.report);
  assert.equal(scriptRuns().length, 2, "neither script ran again");
});

await check("one query changes both real release scripts, with a backup, and the next full release runs them", async () => {
  setSpeed(8);
  const from = (name) => readFileSync(resolve("tests/support/release-scripts", name), "utf8");
  const there = (name) => readFileSync(join(dir, "release", name), "utf8");
  const names = ["azure-release.sh", "release_branch.sh"];
  const all = [...new Set(catalogServices().filter((service) => service.fullRelease).flatMap((service) => service.prodJobs))];
  for (const job of all) put(job, "0.01.28.03");
  released();
  for (const name of names) {
    writeFileSync(join(dir, "release", name), from(name));
    chmodSync(join(dir, "release", name), 0o775);
  }
  const refused = await fullRelease("full production release");
  assert.match(refused.report, /always uses release\/0\.01\.28, which is written in the script[\s\S]*always uses release-0\.01\.28/);

  // The model that writes the edits. Its first answer for each file does not fit the file.
  const edits = JSON.parse(from("edits.json"));
  const prompts = [];
  const llm = http.createServer((req, res) => {
    let body = "";
    req.on("data", (chunk) => (body += chunk)).on("end", () => {
      const prompt = JSON.parse(body).messages[0].content;
      const name = names.find((item) => prompt.startsWith(`Change one file on the server sprouts-test-db: ${join(dir, "release", item)}`));
      const first = !prompts.some((item) => item.name === name);
      prompts.push({ name, prompt });
      const answer = { edits: first ? [{ find: "echo", replace: "printf" }] : edits[name], summary: "Takes the release from the command line.", problem: "" };
      res.end(JSON.stringify({ choices: [{ message: { content: JSON.stringify(answer) } }] }));
    });
  });
  await new Promise((done) => llm.listen(0, "127.0.0.1", done));
  process.env.LLM_HOSTED_BASE_URL = `http://127.0.0.1:${llm.address().port}`;
  const query = from("query.txt").trim();

  // A member's request waits, and shows the difference. The file changes meanwhile, so nothing is written.
  let packed = await rt.runFromDecision(await decide(member, `edit-m-${n}`, query, `t-edit-m-${n}`), query, member, "");
  assert.equal(packed.run.state, "awaiting_approval", packed.run.report);
  assert.match(packed.run.plan.steps[0].command, /-RELEASE_TAG="release-0\.01\.28"[\s\S]*\+RELEASE_TAG="release-\$\{1#release\/\}"/);
  assert.ok(prompts.some((item) => /Your last answer did not work: Edit 1: its "find" text is in the file \d+ times/.test(item.prompt)));
  assert.equal(there(names[0]), from(names[0]), "nothing is written before the approval");
  writeFileSync(join(dir, "release", names[0]), `${from(names[0])}# a colleague\n`);
  const late = (await rt.approve(packed.run.run_id, admin, packed.run.plan.hash)).run;
  assert.match(late.report, /was changed by someone after it was read/);
  assert.equal(there(names[1]), from(names[1]));
  writeFileSync(join(dir, "release", names[0]), from(names[0]));

  packed = await rt.runFromDecision(await decide(admin, `edit-${n}`, query, `t-edit-${n}`), query, admin, "");
  const run = await ended(packed.run.run_id);
  assert.equal(run.state, "succeeded", run.report);
  for (const name of names) {
    const backup = readdirSync(join(dir, "release")).filter((item) => item.startsWith(`${name}.bak-`));
    assert.equal(backup.length, 1);
    assert.equal(there(backup[0]), from(name));
    assert.equal(statSync(join(dir, "release", name)).mode & 0o777, 0o775);
    assert.ok(!there(name).includes("0.01.28"));
  }
  assert.match(run.report, /\.bak-\d{14}/);

  // The changed scripts on the release server, with git, docker and az that only write to files.
  const tools = join(dir, "tools");
  mkdirSync(tools);
  const tool = (name, body) => (writeFileSync(join(tools, name), `#!/bin/bash\n${body}\n`), chmodSync(join(tools, name), 0o755));
  tool("git", `echo "git $*" >> ${file("scripts.log")}
case "$1" in
  ls-remote) grep -qx "$4 $5" ${file("branches")} 2>/dev/null || exit 2;;
  clone) mkdir "$3"; echo "$2" > "$3/url";;
  push) if [ -f ${file("deny")} ] && grep -q email url; then echo "remote: error: denied" >&2; exit 1; fi; echo "$(cat url) $3" >> ${file("branches")};;
esac`);
  tool("docker", `echo "docker $*" >> ${file("scripts.log")}
if [ "$1" = pull ] && [ -f ${file("deny")} ]; then exit 1; fi
if [ "$1" = push ]; then tag="\${2##*:}"; ${process.execPath} -e 'const fs=require("fs"),f="${file("acr.json")}",s=JSON.parse(fs.readFileSync(f));s.tags[process.argv[1]]=s.tags.latest;fs.writeFileSync(f,JSON.stringify(s))' "$tag"; fi`);
  tool("az", "exit 0");
  if (spawnSync("jq", ["--version"]).error) tool("jq", "cat >/dev/null 2>&1 < /dev/null; echo '[]'");
  writeFileSync(file(".profile"), `export PATH=${tools}:$PATH\n`);
  writeFileSync(file("deny"), "");
  const stopped = await fullRelease("full production release");
  assert.match(stopped.report, /release_branch\.sh release\/0\.01\.29 failed with exit code 1[\s\S]*These repositories failed: git@github\.com:sproutsai-engg\/email\.git/);
  assert.ok(!scriptRuns().some((line) => line.startsWith("docker")));
  rmSync(file("deny"));
  const done = await fullRelease("full production release");
  assert.equal(done.state, "succeeded", done.report);
  assert.equal(readFileSync(file("branches"), "utf8").trim().split("\n").length, 22, "every repository has the branch once");
  assert.ok(readFileSync(file("branches"), "utf8").includes("git@github.com:sproutsai-engg/multi_source_candidate_enrichment.git release/0.01.29"));
  const pushed = scriptRuns().filter((line) => line.startsWith("docker push"));
  assert.equal(pushed.length, 50);
  assert.ok(pushed.every((line) => /:(GOLD|release-0\.01\.29)$/.test(line)));
  assert.match(done.plan.steps[1].summary, /25 images now carry release-0\.01\.29/);
  assert.equal(builds.length, all.length);
  rmSync(file(".profile"));
  llm.close();
});

await check("full production release: the scripts make GOLD, one crashes, two cannot be deployed, and all the others are still deployed and monitored", async () => {
  setSpeed(8);
  const all = [...new Set(catalogServices().filter((service) => service.fullRelease).flatMap((service) => service.prodJobs))];
  for (const job of all) put(job, "0.01.28.03");
  // Every pipeline of services.yaml, also the ones written as an indented list.
  assert.equal(all.length, 23);
  // One image was never part of a release.
  released({ missing: ["topicsimilarity:release-0.01.28", "topicsimilarity:release-0.01.27"] });
  locked = /JobDescGen/;
  const asked = [];
  const agent = http.createServer((req, res) => {
    let body = "";
    req.on("data", (chunk) => (body += chunk)).on("end", () => (asked.push(JSON.parse(body)), res.writeHead(202).end()));
  });
  await new Promise((done) => agent.listen(0, "127.0.0.1", done));
  process.env.FIX_AGENT_URL = `http://127.0.0.1:${agent.address().port}/fix`;
  deploy = (job, tag) => (/Autoscheduling/.test(job) ? "[Pipeline] { (Pull image)\nError response from daemon: unauthorized: authentication required\nERROR: script returned exit code 1\nFinished: FAILURE" : void put(job, tag, /Email/.test(job) && tag === "GOLD" ? CRASH : {}));
  const run = await release("full production release");
  assert.deepEqual(scriptRuns(), ["release_branch.sh release/0.01.29", "azure-release.sh release/0.01.29"]);
  assert.match(run.plan.steps[1].summary, /images now carry release-0\.01\.29 and are GOLD\. Not checked, because they had no release-0\.01\.28 image and azure-release\.sh does not list them: topicsimilarity\./);
  assert.ok(builds.every((build) => !build.startsWith("acr")) && run.plan.steps.slice(2, -1).every((step) => step.args.TAG === "GOLD" && step.args.BRANCH === "release/0.01.29"));
  assert.equal(run.release.units.length, all.length);
  const states = run.release.units.map((unit) => unit.outcome.state);
  assert.equal(states.filter((state) => state === "rolled_back").length, 1, run.report);
  assert.equal(states.filter((state) => state === "running").length, all.length - 3, run.report);
  assert.deepEqual(run.release.units.filter((unit) => unit.outcome.state === "deploy_failed").map((unit) => unit.services[0]).sort(), ["autoscheduling", "job-desc-gen"], run.report);
  assert.equal(digestOf("GOLD"), d("c"), "latest became GOLD");
  assert.match(run.report, /\*\*autoscheduling\*\* was not deployed.*unauthorized: authentication required/);
  assert.ok(!builds.some((build) => build.startsWith("JobDescGen")));
  assert.deepEqual(asked.map((item) => item.service).sort(), ["autoscheduling", "email", "job-desc-gen"]);
  const [jenkinsFailed, crashed] = ["autoscheduling", "email"].map((name) => asked.find((item) => item.service === name));
  assert.equal(jenkinsFailed.failure, "jenkins_failed");
  assert.match(jenkinsFailed.error_logs, /unauthorized: authentication required/);
  assert.equal(jenkinsFailed.repo_url, "https://github.com/acme/autoscheduling"); // from the script of its patch pipeline
  assert.equal(crashed.repo_url, "https://github.com/acme/Email_Service"); // from what its patch pipeline checked out
  assert.equal(asked.find((item) => item.service === "job-desc-gen").repo_url, "https://github.com/sproutsai-engg/Job_Desc_Gen"); // from GitHub
  assert.match(run.report, /### Live logs, last 30 minutes[\s\S]*No errors since this release/);
  assert.equal(crashed.rolled_back_to, "release-0.01.28");
  assert.match(crashed.error_logs, /ModuleNotFoundError/);
  assert.match(run.report, /### Fixing agent[\s\S]*\*\*email\*\*.*handed over/);
  assert.ok(!JSON.stringify(run.release).includes('"log"'));
  await teamMail(/email was crashing[\s\S]*Running successfully: /);
  assert.equal(run.release.units.find((unit) => unit.outcome.state === "rolled_back").job, "NLP-prod/Email-Prod-CloudRun-Deploy");
  assert.equal(builds.filter((build) => !build.endsWith(":GOLD")).join(), "Email-Prod-CloudRun-Deploy:release-0.01.28");
  console.log(`     ${run.report.split("\n")[0]}`);
});

console.log(`\n${n - failures} of ${n} passed`);
process.exit(failures ? 1 : 0);
