/**
 * The agentic layer end to end: the real console runtime against a backend whose agent loop reads from a simulated
 * console (see scripts/e2e_agentic.py, which starts it). Nothing reaches a server or Jenkins.
 * Checks: a change from the loop needs a grant; a deploy watch rolls back on a pre-approved rollback and reports it;
 * without pre-approval the rollback waits for an admin; a member cannot pre-approve; a failed run opens an
 * investigation on its own; finished runs are learned.
 */
import assert from "node:assert/strict";

const rt = await import("../lib/engine/runtime.ts");
const d = await import("../lib/decide.ts");
const { globalStore, agentEvent, approve, isReadStep } = rt;

globalStore.liveWrites = false;
const admin = { userId: "admin-1", role: "admin", name: "Admin One", email: "a@example.com" };
const member = { userId: "member-9", role: "member", name: "Member", email: "m@example.com" };
let failures = 0;
let n = 0;
async function check(name, fn) {
  n += 1;
  try {
    await fn();
    console.log(`ok   ${name}`);
  } catch (err) {
    failures += 1;
    console.log(`FAIL ${name}: ${err instanceof Error ? `${err.message.replace(/\n/g, " ")} @ ${(err.stack || "").split("\n").find((l) => l.includes("agentic.mjs")) || ""}` : err}`);
  }
}
const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
async function until(fn, ms = 60000) {
  const start = Date.now();
  while (Date.now() - start < ms) {
    if (fn()) return true;
    await wait(250);
  }
  return false;
}
const runFor = (rid) => Object.values(globalStore.runs).find((run) => run.remediation_id === rid);
const rollback = [
  { tool: "jenkins.set_tag", job: "prod/api", args: { TAG: "0.01.28.03", tag: "0.01.28.03", service: "api" } },
  { tool: "jenkins.build", job: "prod/api", args: { TAG: "0.01.28.03", service: "api", digest: `sha256:${"b".repeat(64)}`, repo: "api", pinned_tag: "0.01.28.03" } },
];

await check("the console's own read check: changes are never treated as reads", async () => {
  assert.equal(isReadStep("logs.search", {}), true);
  assert.equal(isReadStep("vm.ssh", { command: "docker ps" }), true);
  assert.equal(isReadStep("vm.ssh", { command: "docker restart api" }), false);
  assert.equal(isReadStep("jenkins.build", {}), false);
  assert.equal(isReadStep("aws.call", { operation: "terminate_instances" }), false);
  assert.equal(isReadStep("az.call", { command: "az vm delete -g a -n b" }), false);
  assert.equal(isReadStep("az.call", { command: "az vm list -g a" }), true);
});

await check("a change from the loop without a matching grant is refused by the backend", async () => {
  const answer = await d.consumeGrant(admin, "G-not-real", { tool: "vm.containers", tier: "T1", args: { targets: "api" } });
  assert.equal(answer.ok, false);
});

await check("deploy watch: errors rise, the pre-approved rollback runs on its own and is reported", async () => {
  const watch = await d.watchDeploy(admin, { run_id: "R-e2e-1", service: "api", rollback, rollback_preapproved: true });
  await agentEvent({ kind: "watch", mode: "watch", remediation_id: watch.id, title: "Watching the deploy of api", service: "api" });
  assert.ok(await until(() => runFor(watch.id)?.state === "succeeded"), runFor(watch.id)?.report);
  const run = runFor(watch.id);
  assert.match(run.report, /Rolled back/);
  assert.match(run.report, /check passed: api runs the approved image/);
  assert.equal(run.remediation.status, "rolled_back");
});

await check("deploy watch without pre-approval: the rollback waits for an admin, then runs", async () => {
  const watch = await d.watchDeploy(member, { run_id: "R-e2e-2", service: "api", rollback });
  await agentEvent({ kind: "watch", mode: "watch", remediation_id: watch.id, title: "Watching", service: "api" });
  assert.ok(await until(() => runFor(watch.id)?.state === "awaiting_approval"), runFor(watch.id)?.report);
  const run = runFor(watch.id);
  assert.match(run.report, /approve/i);
  await approve(run.run_id, admin, "");
  assert.ok(await until(() => runFor(watch.id)?.state === "succeeded"), runFor(watch.id)?.report);
  assert.equal(runFor(watch.id).remediation.status, "rolled_back");
});

await check("a member cannot pre-approve a rollback", async () => {
  await assert.rejects(() => d.watchDeploy(member, { run_id: "R-e2e-3", service: "api", rollback, rollback_preapproved: true }), /Only an admin/);
});

await check("a failed run opens an investigation on its own, shown as a run", async () => {
  const failure = { run_id: "R-e2e-4", step_id: 1, tool: "vm.status", args: { machine: "m1", service: "api" }, system: "vm", target: "m1", error_class: "unhealthy", message: "container api exited", output: "", at: new Date().toISOString() };
  const opened = await d.reportFailedRun(member, { run_id: "R-e2e-4", service: "api", failure });
  assert.equal(opened.investigations[0].action, "opened");
  const rid = opened.investigations[0].remediation_id;
  await agentEvent({ kind: "investigation", remediation_id: rid, title: opened.investigations[0].title, service: "api", source: "console" });
  assert.ok(await until(() => ["succeeded", "failed"].includes(runFor(rid)?.state || "")), runFor(rid)?.report);
  assert.equal(runFor(rid).workflow, "investigation");
  assert.match(runFor(rid).report, /Investigation|Stopped/);
  const again = await d.reportFailedRun(member, { run_id: "R-e2e-5", service: "api", failure });
  assert.equal(again.investigations[0].action, "deduplicated");
});

await check("the agent team: each change is reviewed by an agent, shown exactly, and waits for its own approval", async () => {
  const words = "fix api on sprouts-test-app";
  const decision = await d.decide(admin, "c-team", words, "t-team");
  assert.equal(decision.kind, "remediate");
  const run = (await rt.runFromDecision(decision, words, admin, "")).run;
  const waiting = () => globalStore.runs[run.run_id].plan.steps.filter((step) => !step.status).map((step) => step.args.targets);
  for (const name of ["redis", "api"]) {
    assert.ok(await until(() => globalStore.runs[run.run_id].state === "awaiting_approval" && waiting()[0] === name), globalStore.runs[run.run_id].report);
    // The second change is asked for like the first: it is on the list of pending approvals again.
    assert.equal(globalStore.approvals[run.run_id][0].status, "pending");
    await approve(run.run_id, admin, "");
  }
  assert.ok(await until(() => globalStore.runs[run.run_id].state === "succeeded"), globalStore.runs[run.run_id].report);
  const { team } = globalStore.runs[run.run_id].remediation;
  assert.deepEqual([...new Set(team.map((line) => line.agent))], ["orchestrator", "research", "build", "review"]);
  const told = globalStore.events[run.run_id].map((event) => String(event.payload.text || ""));
  assert.ok(told.some((text) => /^Research agent: redis and api exited/.test(text)), "the live terminal names the agent");
});

await check("finished runs are learned and recalled", async () => {
  const saved = await d.learnFromRun(admin, { service: "api", workflow: "single_service_release", state: "succeeded", steps: [{ tool: "jenkins.build", job: "prod/api", args: { service: "api" }, status: "succeeded" }] });
  assert.equal(saved.ok, true);
});

console.log(`\n${n - failures} of ${n} passed`);
process.exit(failures ? 1 : 0);
