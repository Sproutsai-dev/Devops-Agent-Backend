/** Who may open a report file, and the run report saved as a document. Run: node --import ./tests/support/resolve-ts.mjs tests/report-files.mjs */
import assert from "node:assert/strict";

const db = {
  chats: [{ id: "c1", run_id: "R-0001", owner_id: "ann", share_token: null, share_upto: "m1" }],
  messages: [
    { id: "m1", chat_id: "c1", role: "assistant", created_at: "2026-12-30T01:00:00", payload: { run_id: "R-0001" } },
    { id: "m2", chat_id: "c1", role: "assistant", created_at: "2026-12-30T02:00:00", payload: { run_id: "R-0002" } },
  ],
  runs: [],
  reports: [],
};
const at = (row, path) => path.split(".").reduce((value, key) => value?.[key], row);
let refuse = 0;
globalThis.fetch = async (_url, init = {}) => {
  const body = JSON.parse(String(init.body || "{}"));
  const rows = (db[body.collection] || []).filter((row) => Object.entries(body.filter || {}).every(([key, value]) => at(row, key) === value));
  if (body.op === "find") return Response.json({ docs: rows });
  if (body.collection === "reports" && refuse) return Response.json({ detail: "the iDrive key is not in Key Vault" }, { status: refuse });
  if (body.op === "patch") { rows.forEach((row) => Object.assign(row, body.fields)); return Response.json({ matched: rows.length }); }
  if (body.op === "insert") { db[body.collection].push(body.doc); return Response.json({ ok: true }); }
  return Response.json({ ok: true });
};

const { globalStore } = await import("../lib/engine/runtime.ts");
const { canOpenReport } = await import("../lib/share.ts");
const { storeReportByRun } = await import("../lib/workspace.ts");
const { put } = await import("../lib/db.ts");
const run = (id) => ({ run_id: id, workflow: "investigation", prompt: "Why is api slow?", requested_by: "ann", state: "succeeded", services: [], report: "It waits on the database.\npassword=hunter2hunter2\nPDF report: /api/v1/reports/x.pdf\n<!--report:cost_review {}-->" });
globalStore.runs["R-0001"] = run("R-0001");
globalStore.runs["R-0002"] = run("R-0002");
const check = async (name, fn) => { await fn(); console.log(`ok   ${name}`); };
const admin = { userId: "root", role: "admin" }, ann = { userId: "ann", role: "member" }, bob = { userId: "bob", role: "member" };

await check("an admin and the person who asked can open the file, others cannot", async () => {
  assert.equal(await canOpenReport(admin, ""), true);
  assert.equal(await canOpenReport(ann, "R-0001"), true);
  assert.equal(await canOpenReport(bob, "R-0001"), false);
  assert.equal(await canOpenReport(bob, ""), false);
});
await check("a shared chat opens its files up to the shared message only", async () => {
  db.chats[0].share_token = "t";
  assert.equal(await canOpenReport(bob, "R-0001"), true);
  assert.equal(await canOpenReport(bob, "R-0002"), false);
  db.chats[0].share_token = null;
  assert.equal(await canOpenReport(bob, "R-0001"), false);
});
await check("a finished run's report is saved as a document, without secrets and card data", async () => {
  await storeReportByRun("R-0001", "text");
  for (let i = 0; i < 100 && !db.reports.length; i += 1) await new Promise((done) => setTimeout(done, 10));
  const [file] = db.reports;
  const text = Buffer.from(file.content_b64, "base64").toString();
  assert.equal(file.id, "R-0001-investigation.md");
  assert.equal(file.run_id, "R-0001");
  assert.match(text, /# Why is api slow\?[\s\S]*It waits on the database/);
  assert.doesNotMatch(text, /hunter2|<!--report|PDF report:/);
  assert.equal(db.chats[0].report, "text");
});
await check("a refused save tells why", async () => {
  refuse = 422;
  await assert.rejects(put("reports", { id: "z.pdf" }, { id: "z.pdf", content_b64: "eA==" }), /not in Key Vault/);
});
