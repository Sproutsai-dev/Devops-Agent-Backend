/** Settings, Key Vault: admins only, the reason of a refusal reaches the page, and the value stays out of the history. */
import assert from "node:assert/strict";

Object.assign(process.env, { OPS_AGENT_API_URL: "http://api.test", OPS_INTERNAL_TOKEN: "internal", OPS_JWT_SECRET: "a-secret-for-this-test-only" });
const calls = [];
let answer;
globalThis.fetch = async (input, init = {}) => {
  const url = new URL(String(input));
  if (url.pathname === "/api/v1/internal/keyvault") {
    calls.push({ method: init.method || "GET", headers: init.headers, body: init.body && JSON.parse(init.body) });
    if (!answer) throw new Error("connection refused");
    return Response.json(answer.body, { status: answer.status });
  }
  if (url.pathname === "/api/v1/internal/data") {
    const { collection, op, filter } = JSON.parse(init.body);
    if (op === "find" && collection === "sessions") return Response.json({ docs: [{ id: filter.token, token: filter.token, operator_id: filter.operator_id }] });
    if (op === "find" && collection === "operators") return Response.json({ docs: [{ id: filter.id, role: filter.id, name: "Asha", email: "a@example.test", username: "admin" }] });
    return Response.json({ docs: [], count: 0 });
  }
  return Response.json({ docs: [] });
};
const { handle } = await import("../route.ts");
const { signSessionJwt } = await import("../lib/jwt.ts");
const { globalStore } = await import("../lib/engine/runtime.ts");
const VALUE = "s3cr3t-value";
const call = (role, body) => {
  const token = signSessionJwt({ sub: role, role, name: "Asha", email: "a@example.test", jti: "j" });
  const request = new Request("http://engine.test/api/v1/keyvault/secrets", { method: body ? "POST" : "GET", headers: { authorization: `Bearer ${token}` }, body: body && JSON.stringify(body) });
  return handle(request, { params: Promise.resolve({ path: ["keyvault", "secrets"] }) });
};
// The engine adds other events to the history in the background.
const told = () => globalStore.history.filter((event) => event.title.startsWith("Key Vault secret"));
let n = 0;
const check = async (name, fn) => { await fn(); n += 1; console.log(`ok   ${name}`); };

await check("a member can neither see the vault nor save", async () => {
  assert.equal((await call("member")).status, 403);
  assert.equal((await call("member", { name: "a", value: VALUE })).status, 403);
  assert.equal(calls.length, 0);
});
await check("an admin saves once, as themselves, and the history names the secret without its value", async () => {
  answer = { status: 200, body: { name: "partner-key", vault: "v", replaced: false } };
  const res = await call("admin", { name: "partner-key", value: VALUE });
  assert.deepEqual(await res.json(), answer.body);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].headers["x-ops-user"], "admin");
  assert.deepEqual(calls[0].body, { name: "partner-key", value: VALUE, replace: false });
  assert.match(told()[0].detail, /partner-key in v, by Asha/);
  assert.equal(JSON.stringify(globalStore.history).includes(VALUE), false);
});
await check("a refusal keeps its status and reason, and is not in the history", async () => {
  const before = told().length;
  answer = { status: 409, body: { detail: "partner-key already exists in v.", exists: true } };
  const res = await call("admin", { name: "partner-key", value: VALUE });
  assert.equal(res.status, 409);
  assert.deepEqual(await res.json(), answer.body);
  assert.equal(told().length, before);
});
await check("no answer is not told as saved, and the write is not sent again", async () => {
  answer = undefined;
  const before = calls.length;
  const res = await call("admin", { name: "partner-key", value: VALUE });
  assert.equal(res.status, 502);
  assert.match((await res.json()).detail, /did not confirm/);
  assert.equal(calls.length, before + 1);
});
console.log(`${n} passed`);
process.exit(0);
