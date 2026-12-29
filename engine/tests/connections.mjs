/** Connect with GitHub, Microsoft, Google, AWS: the browser always lands on a page, and tokens stay on this side. */
import assert from "node:assert/strict";

Object.assign(process.env, { OPS_AGENT_API_URL: "http://api.test", OPS_INTERNAL_TOKEN: "internal", OPS_JWT_SECRET: "a-secret-for-this-test-only", APP_PUBLIC_URL: "https://console.test", GITHUB_TOKEN: "from-env" });
const calls = [];
let answers = {};
let sentToGithub = "";
globalThis.fetch = async (input, init = {}) => {
  const url = new URL(String(input));
  if (url.host === "api.github.com") {
    sentToGithub = init.headers.authorization;
    return Response.json({ login: "asha" });
  }
  const path = url.pathname.replace("/api/v1/internal/connect", "");
  if (path !== url.pathname) {
    if (init.method === "POST") calls.push({ path, user: init.headers["x-ops-user"], role: init.headers["x-ops-role"], body: JSON.parse(init.body) });
    const [status, body] = answers[path] || [404, { detail: "none" }];
    return Response.json(body, { status });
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
const { probeConnector } = await import("../lib/connectors/live.ts");
const call = (role, path, body) => {
  const headers = role ? { authorization: `Bearer ${signSessionJwt({ sub: role, role, name: "Asha", email: "a@example.test", jti: "j" })}` } : {};
  return handle(new Request(`http://engine.test/api/v1/${path}`, { method: body ? "POST" : "GET", headers, body: body && JSON.stringify(body) }), { params: Promise.resolve({ path: path.split("?")[0].split("/") }) });
};
const goes = (res) => [res.status, res.headers.get("location")];
const back = (id, result) => [302, `https://console.test/settings?tab=integration&connect=${id}&result=${result}`];
let n = 0;
const check = async (name, fn) => { calls.length = 0; answers = {}; await fn(); n += 1; console.log(`ok   ${name}`); };

await check("a provider that is not set up leads back to its card, never to a JSON page", async () => {
  answers = { "/github/start": [400, { detail: "not set up" }] };
  assert.deepEqual(goes(await call("admin", "oauth/github/start")), back("github", "not-set-up"));
  assert.deepEqual(goes(await call(null, "oauth/github/start")), back("github", "signed-out"));
  assert.deepEqual(goes(await call("member", "oauth/github/start")), back("github", "admin-only"));
  assert.equal(calls.length, 1);
});
await check("the sign-in starts with the public callback address", async () => {
  answers = { "/azure/start": [200, { url: "https://login.microsoftonline.com/x" }] };
  assert.deepEqual(goes(await call("admin", "oauth/azure/start")), [302, "https://login.microsoftonline.com/x"]);
  assert.deepEqual(calls[0], { path: "/azure/start", user: "admin", role: "admin", body: { redirect_uri: "https://console.test/api/v1/oauth/azure/callback" } });
});
await check("the answer of the provider is handed on as this person's", async () => {
  answers = { "/github/finish": [200, { ok: true }] };
  assert.deepEqual(goes(await call("admin", "oauth/github/callback?code=c&state=s&x=1")), back("github", "connected"));
  assert.deepEqual([calls[0].user, calls[0].body], ["admin", { state: "s", code: "c", error: "", error_description: "" }]);
  answers = { "/github/finish": [400, { detail: "why" }] };
  assert.deepEqual(goes(await call("admin", "oauth/github/callback?error=access_denied&state=s")), back("github", "failed"));
});
await check("cards carry the address to register, and only admins see them", async () => {
  answers = { "": [200, { accounts: [{ id: "github" }, { id: "aws" }] }] };
  assert.equal((await call("member", "connections")).status, 403);
  assert.deepEqual((await (await call("admin", "connections")).json()).accounts, [{ id: "github", callback_url: "https://console.test/api/v1/oauth/github/callback" }, { id: "aws" }]);
});
await check("no token can be asked for from a browser", async () => {
  answers = { "/github/token": [200, { token: "secret" }] };
  for (const path of ["connections/github/token", "internal/connect/github/token"]) {
    const res = await call("admin", path);
    assert.equal(res.status, 404);
    assert.doesNotMatch(await res.text(), /secret/);
  }
});
await check("GitHub is read with the connected account, else with the token in the environment", async () => {
  await call("admin", "connections/github/disconnect", {});
  answers = { "/github/token": [200, { token: "" }] };
  assert.equal((await probeConnector("github")).ok, true);
  assert.equal(sentToGithub, "Bearer from-env");
  await call("admin", "connections/github/disconnect", {});
  answers = { "/github/token": [200, { token: "connected" }] };
  await probeConnector("github");
  assert.equal(sentToGithub, "Bearer connected");
});
console.log(`${n} passed`);
process.exit(0);
