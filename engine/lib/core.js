/**
 * Every call the engine makes to the operations API (the FastAPI process beside it). Mongo, Key Vault and SES are reached
 * only through it, with the shared internal token.
 */
import { saveDurably, saveError } from "./durable-save.js";

export function backendApi(path, init = {}) {
  const base = (process.env.OPS_AGENT_API_URL || "http://127.0.0.1:8847").replace(/\/$/, "");
  const headers = {
    "content-type": "application/json",
    "x-ops-role": "admin",
    "x-ops-user": "console",
    "x-ops-email": "console@sproutsai.dev",
    "x-ops-name": "Console",
    ...(process.env.OPS_INTERNAL_TOKEN ? { "x-ops-token": process.env.OPS_INTERNAL_TOKEN } : {}),
    ...(init.headers || {}),
  };
  return fetch(`${base}/api/v1/${String(path).replace(/^\//, "")}`, { ...init, headers });
}

/**
 * Server-side call made on behalf of a signed-in person. The backend uses this id and role
 * for decisions, choices and approvals, so a member is never presented as an admin.
 */
export function backendAs(principal, path, init = {}) {
  return backendApi(path, {
    ...init,
    headers: {
      "x-ops-role": principal && principal.role === "admin" ? "admin" : "member",
      "x-ops-user": (principal && principal.userId) || "anonymous",
      "x-ops-email": (principal && principal.email) || "",
      "x-ops-name": (principal && principal.name) || "",
      ...(init.headers || {}),
    },
  });
}

/** Mongo document write. A stopped backend must not fail the chat that triggered it: the write is tried again until it lands. */
export function storeUpsert(collection, id, doc) {
  const body = JSON.stringify({ doc });
  return saveDurably(`store:${collection}:${id}`, async () => {
    const res = await backendApi(`store/${collection}/${encodeURIComponent(id)}`, { method: "PUT", body });
    if (!res.ok) throw saveError(res.status);
  });
}

export async function storeGet(collection, id) {
  const res = await backendApi(`store/${collection}/${encodeURIComponent(id)}`).catch(() => null);
  if (!res || !res.ok) return null;
  const data = await res.json();
  return data.doc || null;
}

export async function storeList(collection) {
  const res = await backendApi(`store/${collection}`).catch(() => null);
  if (!res || !res.ok) return [];
  const data = await res.json();
  return data.docs || [];
}

/** Every document, or null when the database did not answer. An empty list then really means that nothing is stored. */
export async function storeListOrNull(collection) {
  const res = await backendApi(`store/${collection}`).catch(() => null);
  if (!res || !res.ok) return null;
  const data = await res.json();
  return data.docs || [];
}

export function storeRemove(collection, id) {
  // The same key as a write, so a waiting write cannot bring a deleted document back.
  return saveDurably(`store:${collection}:${id}`, async () => {
    const res = await backendApi(`store/${collection}/${encodeURIComponent(id)}`, { method: "DELETE" });
    if (!res.ok) throw saveError(res.status);
  });
}

/** True when Key Vault has this logical key. The value is not returned. */
export async function secretPresent(name) {
  const res = await backendApi(`internal/secrets/present?name=${encodeURIComponent(name)}`).catch(() => null);
  if (!res || !res.ok) return false;
  const data = await res.json();
  return Boolean(data.present);
}

/** Store a secret on the backend. The value is not logged here. */
export async function putSecret(name, value) {
  const res = await backendApi("internal/secrets", {
    method: "POST",
    body: JSON.stringify({ name, value }),
  });
  return res.ok;
}

/** Ask the backend to send mail. SMTP credentials never enter this process. */
export async function sendMail(to, subject, text, html = "") {
  const res = await backendApi("internal/mail", {
    method: "POST",
    body: JSON.stringify({ to, subject, text, ...(html ? { html } : {}) }),
  });
  if (!res.ok) throw new Error("Amazon SES is not configured");
}
