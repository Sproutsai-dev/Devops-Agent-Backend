/**
 * Nothing is lost when the database is away: the real console runtime against a fake data API that can be switched off.
 * Run: node --import ./tests/support/resolve-ts.mjs tests/durable-save.mjs
 */
import assert from "node:assert/strict";

const db = {};
let up = true;
let calls = 0;
const matches = (row, filter) => Object.entries(filter || {}).every(([key, want]) => (want?.$in ? want.$in.includes(row[key]) : row[key] === want));
const json = (body, status = 200) => new Response(JSON.stringify(body), { status });
globalThis.fetch = async (url, init = {}) => {
  calls += 1;
  if (!up) throw new Error("fetch failed");
  const path = new URL(String(url)).pathname.replace("/api/v1/", "");
  const body = JSON.parse(String(init.body || "{}"));
  if (path === "internal/data") {
    const rows = (db[body.collection] ||= []);
    const found = rows.filter((row) => matches(row, body.filter));
    if (body.op === "find") return json({ docs: found });
    if (body.op === "insert") rows.push(body.doc);
    if (body.op === "patch") for (const row of found) Object.assign(row, body.fields);
    return json({ ok: true, matched: found.length });
  }
  const [, collection, id] = path.split("/");
  if (path.startsWith("store/")) {
    const rows = (db[collection] ||= []);
    if (!id) return json({ docs: rows });
    const at = rows.findIndex((row) => row.id === decodeURIComponent(id));
    if (init.method === "PUT") at < 0 ? rows.push(body.doc) : Object.assign(rows[at], body.doc);
    if (init.method === "DELETE" && at >= 0) rows.splice(at, 1);
    return json({ ok: true, doc: rows[at] || null });
  }
  return json({ detail: "not found" }, 404);
};
// The waits between tries are 2 seconds and more. The test does not sit through them.
const later = globalThis.setTimeout;
globalThis.setTimeout = (fn, ms, ...rest) => later(fn, Math.min(ms || 0, 20), ...rest);
const settle = (ms = 150) => new Promise((resolve) => later(resolve, ms));
console.warn = () => undefined;
console.info = () => undefined;

const { saveDurably, saveError, unsavedCount } = await import("../lib/durable-save.js");
const core = await import("../lib/core.js");
const rt = await import("../lib/engine/runtime.ts");
const admin = { userId: "admin-1", role: "admin", name: "Admin", email: "a@example.com" };

{
  const landed = [];
  let fail = 2;
  let state = "first";
  const save = () => saveDurably("k", async () => {
    if (fail-- > 0) throw new Error("away");
    landed.push(state);
  });
  assert.equal(await save(), false, "the caller learns that it is not stored yet");
  state = "second";
  await save();
  await settle();
  assert.deepEqual(landed, ["second"], "only the newest state is stored, once");
  assert.equal(unsavedCount(), 0);
}
{
  let tries = 0;
  console.error = () => undefined;
  assert.equal(await saveDurably("bad", async () => { tries += 1; throw saveError(400); }), false);
  await settle();
  assert.equal(tries, 1, "content the API refuses is not sent for ever");
}
{
  up = false;
  void core.storeUpsert("chats", "c-1", { id: "c-1" });
  await settle(5);
  const gone = core.storeRemove("chats", "c-1");
  up = true;
  await gone;
  await settle();
  assert.equal((db.chats || []).length, 0, "a waiting write does not bring a deleted chat back");
}
{
  // The console starts while the database is away. What is stored must not be replaced by defaults.
  db.settings = [
    { id: "ops", key: "ops", value: { llm: { mode: "api_key" } } },
    { id: "prompts", key: "prompts", value: [{ id: "P-0004", title: "Mine", prompt: "x", agent: "operations", enabled: true, adminOnly: false }] },
  ];
  db.notifications = [{ id: "N-0001", title: "stored notice", ts: Date.now() }];
  up = false;
  await rt.ensureReady();
  rt.recordAlert("while away", "body");
  rt.recordHistory({ kind: "key", title: "while away", detail: "" });
  await assert.rejects(rt.upsertPrompt(admin, { title: "New", prompt: "y" }), /database does not answer/);
  await assert.rejects(rt.updateLlmSettings({ mode: "hosted" }), /database does not answer/);
  up = true;
  await rt.ensureReady();
  await settle(300);
  assert.equal(db.settings.find((row) => row.key === "ops").value.llm.mode, "api_key");
  assert.deepEqual(rt.listPrompts(admin).map((prompt) => prompt.title), ["Mine"]);
  assert.equal(db.notifications.find((row) => row.id === "N-0001").title, "stored notice");
  assert.ok(db.notifications.some((row) => row.title === "while away"), "a notice made during the outage is stored");
  assert.ok(db.settings.find((row) => row.key === "activity").value.some((row) => row.title === "while away"));

  const made = await rt.upsertPrompt(admin, { title: "New", prompt: "y" });
  assert.equal(made.id, "P-0005");
  await rt.setPromptEnabled("P-0004", false, admin);
  const stored = db.settings.find((row) => row.key === "prompts").value;
  assert.deepEqual(stored.map((prompt) => [prompt.id, prompt.enabled]), [["P-0004", false], ["P-0005", true]]);
}
assert.ok(calls > 0);
console.log("durable-save ok");
process.exit(0);
