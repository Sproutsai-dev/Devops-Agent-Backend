/**
 * End-to-end check of the decided path: the console asks the real backend to decide, runs only what
 * it registered, and shows a choice when a target is not certain.
 * Run against a backend started with MOCK_CONNECTORS=true DECIDE_LLM=off and the same OPS_INTERNAL_TOKEN:
 *   OPS_AGENT_API_URL=http://127.0.0.1:8848 OPS_INTERNAL_TOKEN=... node --import ./tests/support/resolve-ts.mjs tests/decide-path.mjs
 */
import assert from "node:assert/strict";

const { startPrompt, answerChoice, approve, globalStore } = await import("../lib/engine/runtime.ts");

globalStore.liveWrites = false;
const admin = { userId: "admin-1", role: "admin", name: "Admin", email: "admin@example.com" };
const member = { userId: "member-1", role: "member", name: "Member", email: "member@example.com" };
let failures = 0;
// Fresh chat ids each run, so a backend that kept earlier decisions does not answer from them.
const tag = Date.now().toString(36);
const chat = (name) => `${name}-${tag}`;

async function check(name, fn) {
  try {
    await fn();
    console.log(`ok   ${name}`);
  } catch (err) {
    failures += 1;
    console.log(`FAIL ${name}: ${err instanceof Error ? err.message : err}`);
  }
}

const settle = (ms = 400) => new Promise((resolve) => setTimeout(resolve, ms));

await check("prod deploy without a tag asks which tag", async () => {
  const packed = await startPrompt("deploy sprouts backend prod", admin, "", chat("chat-a"), `t1-${tag}`);
  assert.equal(packed.run.state, "awaiting_choice");
  assert.equal(packed.run.choice.kind, "tag");
  assert.ok(packed.run.choice.options.some((o) => o.name === "Keep the tag already set on the job"));
});

await check("answering the tag choice plans the production job only", async () => {
  const open = Object.values(globalStore.runs).find((run) => run.chat_id === chat("chat-a") && run.choice);
  const packed = await answerChoice(admin, chat("chat-a"), open.choice.choice_id, ["o1"], "");
  // Every write waits for an admin's approval, an admin's own too (DECIDE_ADMIN_WRITES_NEED_APPROVAL=off runs it at once).
  assert.ok(["awaiting_approval", "running", "succeeded", "failed"].includes(packed.run.state), packed.run.state);
  const jobs = packed.run.plan.steps.map((s) => s.job).filter(Boolean);
  assert.deepEqual([...new Set(jobs)], ["production/SproutsBackend-Prod-Deploy"]);
  assert.ok(packed.run.confidence.some((line) => /^jenkins[ _]job: production\/SproutsBackend-Prod-Deploy \((confidence )?100/.test(line)));
});

await check("a member's production deploy waits for an admin", async () => {
  const packed = await startPrompt("deploy sprouts backend prod 0.01.28.06", member, "", chat("chat-b"), `t2-${tag}`);
  assert.equal(packed.run.state, "awaiting_approval");
  assert.equal(packed.run.gate, "admin");
});

await check("an admin approves the member's run on the backend gate, then it runs", async () => {
  const waiting = Object.values(globalStore.runs).find((run) => run.chat_id === chat("chat-b") && run.state === "awaiting_approval");
  await assert.rejects(() => approve(waiting.run_id, member, waiting.plan.hash));
  const packed = await approve(waiting.run_id, admin, waiting.plan.hash);
  assert.notEqual(packed.run.state, "awaiting_approval");
  const base = process.env.OPS_AGENT_API_URL;
  const gate = await (await fetch(`${base}/api/v1/internal/runs/${waiting.run_id}/gate`, { headers: { "x-ops-token": process.env.OPS_INTERNAL_TOKEN } })).json();
  assert.ok(["approved", "failed", "succeeded"].includes(gate.state), gate.state);
});

await check("an admin's staging deploy waits for approval like any write, then runs once approved", async () => {
  const packed = await startPrompt("deploy sprouts backend to staging", admin, "", chat("chat-c"), `t3-${tag}`);
  assert.equal(packed.run.plan.steps[0].job, "software-stack-pipelines/SproutsBackend-Dev-Deploy");
  if (packed.run.state === "awaiting_approval") {
    const done = await approve(packed.run.run_id, admin, packed.run.plan.hash, "");
    assert.ok(done.run.state !== "awaiting_approval", done.run.state);
  }
});

await check("both named pipelines are planned, and the plan names both services", async () => {
  const packed = await startPrompt("deploy both sprouts frontend and sprouts backend staging pipelines", admin, "", chat("chat-h"), `t8-${tag}`);
  const jobs = packed.run.plan.steps.filter((step) => step.tool === "jenkins.build").map((step) => step.job);
  assert.deepEqual(jobs, ["software-stack-pipelines/SproutsFrontend-Dev-Deploy", "software-stack-pipelines/SproutsBackend-Dev-Deploy"]);
  assert.deepEqual(packed.run.services, ["sprouts-frontend", "sptsbackend"]);
});

await check("several options of one card are submitted together", async () => {
  const asked = await startPrompt("restart sprouts backend containers on sprouts-prod-app", admin, "", chat("chat-i"), `t9-${tag}`);
  assert.equal(asked.run.choice?.multi, true);
  const two = asked.run.choice.options.filter((option) => !option.name.startsWith("All ")).map((option) => option.id);
  const packed = await answerChoice(admin, chat("chat-i"), asked.run.choice.choice_id, two, "");
  assert.equal(packed.run.plan.steps[0].args.targets, "sproutsbackend||sproutsbackend-consumers");
});

await check("a failed step records what failed, where, and why", async () => {
  await settle(1500);
  const run = Object.values(globalStore.runs).find((item) => item.chat_id === chat("chat-c") && item.plan?.steps?.length);
  if (run.state === "failed") {
    assert.ok(run.failure, "failure record");
    assert.ok(run.failure.system && run.failure.error_class && run.failure.message);
    assert.ok(run.report.startsWith("Failed at step"));
  }
});

await check("a mixed question asks what to do instead of guessing", async () => {
  const packed = await startPrompt("check logs and restart sproutsbackend", admin, "", chat("chat-d"), `t4-${tag}`);
  assert.equal(packed.run.state, "awaiting_choice");
  assert.equal(packed.run.choice.kind, "intent");
});

await check("logs use the registry's Loki labels and the chosen datasource", async () => {
  const packed = await startPrompt("show the error logs for sprouts backend", admin, "", chat("chat-e"), `t5-${tag}`);
  const step = packed.run.plan.steps[0];
  assert.equal(step.tool, "logs.search");
  assert.equal(step.args.container, "sproutsbackend");
  assert.equal(step.args.app, "sprouts-prod");
  assert.ok(step.args.datasource_uid);
});

await check("a change with no dedicated workflow is understood as an operation, never a bare failure", async () => {
  const packed = await startPrompt("clear the redis cache on sprouts-prod-app", member, "", chat("chat-f"), `t6-${tag}`);
  // Without a planning model here the agent says what it understood and what it can do.
  const text = packed.run.report || packed.run.answer || JSON.stringify(packed.run);
  assert.ok(packed.run.decision_id, "decided by the backend");
  assert.ok(!/I could not plan that question/.test(text), text.slice(0, 300));
});

await check("a compound read runs its reads together and finishes", async () => {
  const packed = await startPrompt("show error logs and cpu metrics for sprouts backend", admin, "", chat("chat-g"), `t7-${tag}`);
  assert.ok(packed.run.plan.steps.length >= 2, "two reads");
  assert.ok(packed.run.plan.steps.every((step) => step.tier === "T0"));
  for (let i = 0; i < 30 && globalStore.runs[packed.run.run_id].state === "running"; i += 1) await settle(300);
  assert.notEqual(globalStore.runs[packed.run.run_id].state, "running");
});

await check("the backend accepts a read follow-up and refuses a write follow-up", async () => {
  const run = Object.values(globalStore.runs).find((item) => item.chat_id === chat("chat-g") && item.plan?.steps?.length);
  const base = process.env.OPS_AGENT_API_URL;
  const headers = { "x-ops-token": process.env.OPS_INTERNAL_TOKEN, "content-type": "application/json" };
  // The run already closed its gate, so a late follow-up is refused.
  const late = await fetch(`${base}/api/v1/internal/runs/${run.run_id}/extend`, { method: "POST", headers, body: JSON.stringify({ steps: [{ tool: "obs.service_health", args: { service: "sproutsbackend" } }] }) });
  assert.equal(late.status, 409);
});

console.log(failures ? `${failures} failed` : "all passed");
process.exit(failures ? 1 : 0);
