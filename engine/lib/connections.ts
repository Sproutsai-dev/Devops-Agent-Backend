/**
 * Accounts connected by signing in (Settings, Integrations). The backend keeps the tokens and talks to the providers
 * (app/connect/accounts.py). This side lets admins through, sends the browser to the provider and takes it back.
 */
import { backendAs, backendApi } from "./core.js";
import type { Principal } from "./engine/runtime";

const NO_STORE = { "cache-control": "private, no-store" };
const NAMES: Record<string, string> = { github: "GitHub", azure: "Azure", aws: "AWS", gcp: "Google Cloud" };

const kept = new Map<string, { at: number; token: string }>();

/** The connected account's token for this process's own calls, or empty. Kept for a minute; the backend renews it. */
export async function connectedToken(id: "github" | "azure"): Promise<string> {
  const known = kept.get(id);
  if (known && Date.now() - known.at < 60_000) return known.token;
  const res = await backendApi(`internal/connect/${id}/token`, { signal: AbortSignal.timeout(25_000) }).catch(() => null);
  const data = res?.ok ? ((await res.json().catch(() => null)) as { token?: string } | null) : null;
  // No answer is not "not connected": the last token stays in use, and the next call asks again.
  if (!data) return known?.token || "";
  const token = data.token || "";
  kept.set(id, { at: Date.now(), token });
  return token;
}

export async function connectionCheck(id: "gcp") {
  const res = await backendApi(`internal/connect/${id}/check`, { signal: AbortSignal.timeout(45_000) }).catch(() => null);
  if (!res?.ok) return { ok: false, status: "offline" as const, detail: "The backend did not answer." };
  return (await res.json()) as { ok: boolean; status: "ok" | "offline" | "disconnected"; detail: string };
}

async function ask(principal: Principal, path: string, body?: unknown): Promise<{ status: number; data: Record<string, unknown> }> {
  const res = await backendAs(principal, `internal/connect${path}`, {
    signal: AbortSignal.timeout(90_000),
    ...(body === undefined ? {} : { method: "POST", body: JSON.stringify(body) }),
  }).catch(() => null);
  const data = res ? ((await res.json().catch(() => null)) as Record<string, unknown> | null) : null;
  if (!res || !data) return { status: 502, data: { detail: "The backend did not answer. Try again in a moment." } };
  return { status: res.status, data: res.ok || typeof data.detail === "string" ? data : { detail: "The backend refused the request." } };
}

const refused = (detail: string, status: number) => Response.json({ detail }, { status, headers: NO_STORE });

/** The page explains what happened. A browser that is on its way to or from a provider never gets JSON. */
function toSettings(origin: string, id: string, result: string) {
  const query = new URLSearchParams({ tab: "integration", connect: id, result });
  return new Response(null, { status: 302, headers: { location: `${origin}/settings?${query}`, ...NO_STORE } });
}

export const callbackUrl = (origin: string, id: string) => `${origin}/api/v1/oauth/${id}/callback`;

/** True for the two addresses a browser opens itself. */
export const isOauthPage = (joined: string) => /^oauth\/(github|azure|gcp)\/(start|callback)$/.test(joined);

export async function handleOauthPage(request: Request, joined: string, principal: Principal | null, origin: string) {
  const [, id, step] = joined.split("/");
  if (!principal) return toSettings(origin, id, "signed-out");
  if (principal.role !== "admin") return toSettings(origin, id, "admin-only");
  if (step === "start") {
    const { status, data } = await ask(principal, `/${id}/start`, { redirect_uri: callbackUrl(origin, id) });
    if (status !== 200 || typeof data.url !== "string") return toSettings(origin, id, status === 400 ? "not-set-up" : "failed");
    return new Response(null, { status: 302, headers: { location: data.url, ...NO_STORE } });
  }
  const given = new URL(request.url).searchParams;
  const answer = Object.fromEntries(["state", "code", "error", "error_description"].map((name) => [name, given.get(name) || ""]));
  const { status } = await ask(principal, `/${id}/finish`, answer);
  kept.delete(id);
  if (status !== 200) return toSettings(origin, id, "failed");
  await told(id, `${NAMES[id]} connected`, principal);
  return toSettings(origin, id, "connected");
}

async function told(id: string, title: string, principal: Principal) {
  const { recordHistory, testConnector } = await import("./engine/runtime");
  recordHistory({ kind: "key", title, detail: `By ${principal.name || principal.email || principal.userId}.`, href: "/settings?tab=integration" });
  // The header count and the card show the new state without waiting for the next probe.
  void testConnector(id).catch(() => undefined);
}

/** connections, connections/<id>/<step>. Admins only. */
export async function handleConnections(request: Request, joined: string, principal: Principal, origin: string) {
  if (principal.role !== "admin") return refused("admin only", 403);
  if (joined === "connections" && request.method === "GET") {
    const { status, data } = await ask(principal, "");
    const accounts = Array.isArray(data.accounts) ? (data.accounts as { id: string }[]) : null;
    if (!accounts) return Response.json(data, { status, headers: NO_STORE });
    return Response.json({ accounts: accounts.map((item) => (item.id === "aws" ? item : { ...item, callback_url: callbackUrl(origin, item.id) })) }, { headers: NO_STORE });
  }
  const step = joined.match(/^connections\/(github\/(?:app|paste|disconnect)|(?:azure|gcp)\/(?:app|disconnect)|aws\/(?:app|start|poll|role|disconnect))$/)?.[1];
  if (!step || request.method !== "POST") return refused("not found", 404);
  const body = await request.json().catch(() => ({}));
  const { status, data } = await ask(principal, `/${step}`, body && typeof body === "object" ? body : {});
  const [id, action] = step.split("/");
  kept.delete(id);
  if (status === 200) {
    if (action === "disconnect") await told(id, `${NAMES[id]} disconnected`, principal);
    if (action === "paste" || action === "role" || (action === "poll" && data.state === "connected")) await told(id, `${NAMES[id]} connected`, principal);
    if (action === "app") await told(id, `${NAMES[id]} sign-in set up`, principal);
  }
  return Response.json(data, { status, headers: NO_STORE });
}
