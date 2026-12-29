/**
 * The operation engine end to end: the real console runtime against a backend with a fake planner (see
 * scripts/e2e_ops_engine.py, which starts it). Live writes are off: nothing reaches a server.
 * Checks: review below 90% before approval, abort before approval, abort while a step runs (waits, then undoes in
 * reverse), "cannot be undone" kept, abort idempotent and owner-only, and a plan that drifted after approval stops.
 */
import assert from "node:assert/strict";

const rt = await import("../lib/engine/runtime.ts");
const { decide } = await import("../lib/decide.ts");
const { globalStore, runFromDecision, reviewRun, approve, abort } = rt;

globalStore.liveWrites = false;
const admin = { userId: "admin-1", role: "admin", name: "Admin One", email: "a@example.com" };
const member = { userId: "member-9", role: "member", name: "Member", email: "m@example.com" };
const tag = Date.now().toString(36);
let failures = 0;
let n = 0;
async function check(name, fn) {
  n += 1;
  try {
    await fn();
    console.log(`ok   ${name}`);
  } catch (err) {
    failures += 1;
    console.log(`FAIL ${name}: ${err instanceof Error ? `${err.message.replace(/\n/g, " ")} @ ${(err.stack || "").split("\n").find((l) => l.includes("ops-engine.mjs")) || ""}` : err}`);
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
async function ask(question, who = admin) {
  const chat = `e2e-${tag}-${n}`;
  const decision = await decide(who, chat, question, `t-${tag}-${n}`);
  return runFromDecision(decision, question, who, "");
}
const gate = async (runId) => (await fetch(`${process.env.OPS_AGENT_API_URL}/api/v1/internal/runs/${runId}/gate`)).json();

await check("a change below 90% waits for a review; nothing can be approved before it", async () => {
  const packed = await ask("increase swap on sprouts-test-app to 4G");
  assert.equal(packed.run.state, "awaiting_review", packed.run.report);
  assert.equal(packed.run.review.confidence, 75);
  assert.match(packed.run.review.items[0].reason, /swapfile2/);
  await assert.rejects(() => approve(packed.run.run_id, admin, packed.run.plan.hash), /review it first/);
  const reviewed = await reviewRun(packed.run.run_id, admin, "confirm", "yes, a new file");
  assert.equal(reviewed.run.run_id, packed.run.run_id);
  assert.equal(reviewed.run.state, "awaiting_approval");
  assert.equal((await gate(packed.run.run_id)).reviewed_by, "admin-1");
  const done = await approve(packed.run.run_id, admin, reviewed.run.plan.hash);
  assert.equal(done.run.state, "succeeded", done.run.report);
  assert.match(done.run.plan.steps[0].summary, /Shadow|Would|not run|live writes/i);
});

await check("abort before approval: nothing ran, the gate is closed, a second abort changes nothing", async () => {
  const packed = await ask("restart nginx on sprouts-test-app");
  assert.equal(packed.run.state, "awaiting_approval", `${packed.run.state}: ${packed.run.report}`);
  await assert.rejects(() => abort(packed.run.run_id, member), /missing run/);
  await abort(packed.run.run_id, admin);
  assert.ok(await until(() => globalStore.runs[packed.run.run_id].state === "aborted"), globalStore.runs[packed.run.run_id].state);
  const run = globalStore.runs[packed.run.run_id];
  assert.match(run.report, /aborted successfully.*Nothing had been changed/s);
  assert.equal((await gate(run.run_id)).state, "aborted");
  const again = await abort(run.run_id, admin);
  assert.equal(again.run.state, "aborted");
  await assert.rejects(() => approve(run.run_id, admin, run.plan.hash), /aborted/);
});

await check("every change shows its undo and reversibility before approval", async () => {
  const packed = await ask("e2e dns: add ops-e2e-abort.example.com to nginx on sprouts-test-app at /etc/nginx/sites-available/default for port 8080, and install a cron job e2e-renew at 3am as ubuntu");
  assert.equal(packed.run.state, "awaiting_approval", packed.run.report);
  const [nginx, dns, cron] = packed.run.plan.steps;
  assert.equal(nginx.args._rev, "reversible");
  assert.equal(JSON.parse(nginx.args._undo).args.action, "remove");
  assert.equal(dns.args._rev, undefined);
  assert.equal(JSON.parse(cron.args._undo).args.action, "remove");
  assert.match(nginx.frozen, /ops-console:begin|base64/);
  globalThis.__dnsRun = packed.run.run_id;
});

await check("abort while a step runs: waits for it, undoes the finished change, never runs the rest", async () => {
  const runId = globalThis.__dnsRun;
  const run = globalStore.runs[runId];
  const approving = approve(runId, admin, run.plan.hash);
  assert.ok(await until(() => run.plan.steps[1].status === "running", 20000), `dns step never started: ${run.plan.steps.map((s) => s.status).join(",")}`);
  assert.equal(run.plan.steps[0].status, "succeeded");
  const asked = await abort(runId, admin);
  assert.equal(asked.run.state, "aborting");
  assert.match(asked.run.abort.detail, /waiting for step 2/);
  await approving;
  assert.ok(await until(() => ["aborted", "abort_failed"].includes(run.state), 60000), run.state);
  assert.equal(run.state, "aborted", run.report);
  assert.equal(run.plan.steps[0].undo_status, "undone");
  assert.match(run.plan.steps[0].undo_summary, /Would run|Live writes are off/);
  assert.equal(run.plan.steps[2].status, "skipped");
  assert.match(run.report, /Operation aborted successfully/);
  assert.match(run.report, /Never ran: step 3/);
  const g = await gate(runId);
  assert.equal(g.state, "aborted");
  assert.deepEqual(g.undone.map((u) => u.step), [1]);
});

await check("Azure VM create undoes by waiting and deleting; a sent email is reported as cannot be undone", async () => {
  const packed = await ask("e2e azure vm: create the vm e2e-vm in sprouts-e2e and send a notice email");
  assert.equal(packed.run.state, "awaiting_approval", packed.run.report);
  const [vm, mail] = packed.run.plan.steps;
  assert.ok(vm && mail, "two steps");
  assert.equal(vm.args._rev, "async");
  assert.match(vm.args.command, /--tags ops-op=[a-f0-9]{10}/);
  assert.match(vm.args._async, /Azure to finish creating vm e2e-vm/);
  assert.equal(mail.args._rev, "irreversible");
  const done = await approve(packed.run.run_id, admin, packed.run.plan.hash);
  assert.ok(["succeeded", "failed"].includes(done.run.state), done.run.state);
  const run = globalStore.runs[packed.run.run_id];
  // Shadow: the az step only shows what it would run; the abort of a run that changed something undoes it.
  if (run.state === "failed") {
    await abort(run.run_id, admin);
    assert.ok(await until(() => ["aborted", "abort_failed"].includes(run.state)), run.state);
    assert.match(run.report, /Would wait for Azure to finish vm e2e-vm/);
  }
});

await check("a step that no longer builds the approved command stops and asks", async () => {
  const packed = await ask("e2e drift: add ops-e2e-drift.example.com to nginx on sprouts-test-app at /etc/nginx/conf.d/drift.conf for port 9090");
  assert.equal(packed.run.state, "awaiting_approval", packed.run.report);
  const run = globalStore.runs[packed.run.run_id];
  run.plan.steps[0].args.upstream = "http://127.0.0.1:9999"; // drift after approval was asked
  const done = await approve(run.run_id, admin, run.plan.hash);
  assert.equal(done.run.state, "awaiting_input", done.run.report);
  assert.match(done.run.plan.steps[0].summary || done.run.ask.question, /MISMATCH|other than what was approved/);
  assert.match(done.run.ask.question, /abort/);
});

const { stopTurn, withTurn, unlessStopped } = await import("../lib/live.ts");
const { abortIfOpen, startPrompt } = rt;
const planning = (question, chat, turn, who = admin) => withTurn({ id: turn, chat_id: chat, user_id: who.userId }, async () => {
  const work = startPrompt(question, who, "", chat, `t-${turn}`);
  return { work: work.catch((err) => err), first: await unlessStopped(work) };
});

await check("stop while the question is planned: no run is made and no approval is asked", async () => {
  const before = Object.keys(globalStore.runs).length;
  const turn = `turn-stop-${tag}`;
  const asked = planning("restart nginx on sprouts-test-app", `e2e-${tag}-stop`, turn);
  assert.equal(stopTurn(turn, member), null, "somebody else cannot stop it");
  assert.deepEqual(stopTurn(turn, admin), { run_id: "" });
  const { work, first } = await asked;
  assert.equal(first, null);
  assert.match((await work).message, /Stopped before anything ran/);
  assert.equal(Object.keys(globalStore.runs).length, before);
});

await check("stop just after the plan was ready aborts its run", async () => {
  const { first } = await planning("restart nginx on sprouts-test-app", `e2e-${tag}-late`, `turn-late-${tag}`);
  assert.equal(first.run.state, "awaiting_approval", first.run.report);
  await abortIfOpen(first.run.run_id, admin);
  assert.ok(await until(() => globalStore.runs[first.run.run_id].state === "aborted"));
  await abortIfOpen(first.run.run_id, admin); // over: nothing happens
});

console.log(`\n${n - failures} of ${n} passed`);
process.exit(failures ? 1 : 0);
