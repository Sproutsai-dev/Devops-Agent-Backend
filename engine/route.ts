import { refuseCrossSite, principalFrom, isPrincipal } from "./lib/auth";
import {
  approve,
  approveByToken,
  canAccessRun,
  capabilities,
  ensureReady,
  getLlmSettings,
  globalStore,
  healthServices,
  listConnectors,
  listInbox,
  listPrompts,
  listRuns,
  markAllNotificationsRead,
  markNotificationRead,
  packFor,
  persistKillSwitch,
  reject,
  reportDownload,
  setConnectorStatus,
  setLiveWrites,
  setPromptEnabled,
  testConnector,
  updateLlmSettings,
  upsertPrompt,
} from "./lib/engine/runtime";
import { llmComplete } from "./lib/llm/hosted";
import { backendAs, putSecret } from "./lib/core.js";
import {
  decideOperatorRequest,
  deleteOperator,
  listOperatorRequests,
  listOperators,
  requestOperatorChange,
  setPassword,
  upsertOperator,
} from "./lib/operators";
import { listDocuments, readDocument } from "./lib/documents";
import { listEmails, peekApprovalToken } from "./lib/mail";
import {
  createProject,
  deleteChat,
  deleteProject,
  getChat,
  getChatByRun,
  listChats,
  listProjects,
  renameProject,
  answerChatChoice,
  startChatTurn,
} from "./lib/workspace";

const NO_STORE = { "cache-control": "private, no-store" };
const PATH_SEGMENT = /^[a-zA-Z0-9._-]+$/;

/**
 * Build an upstream URL under {OPS_AGENT_API_URL}/api/v1/ from allow-listed
 * path segments. Rejects ".." and any character that could rewrite the URL.
 */
function safeUpstreamUrl(upstream: string, segments: string[], search: string): URL | null {
  if (!segments.length || segments.length > 16) return null;
  for (const segment of segments) {
    if (!PATH_SEGMENT.test(segment) || segment === "." || segment === "..") return null;
  }

  let root: URL;
  try {
    root = new URL(upstream);
  } catch {
    return null;
  }
  if (root.protocol !== "http:" && root.protocol !== "https:") return null;

  const prefix = root.pathname.endsWith("/") ? root.pathname : `${root.pathname}/`;
  const target = new URL(root.origin);
  target.pathname = `${prefix}api/v1/${segments.join("/")}`;

  if (search.startsWith("?")) {
    target.search = new URLSearchParams(search.slice(1)).toString();
  }

  const expectedPrefix = `${prefix}api/v1/`;
  if (!target.pathname.startsWith(expectedPrefix)) return null;
  return target;
}

function answeredHere(joined: string): boolean {
  // Logic block: the console owns the session, chats, and runs. The API's copies are empty or omit session.
  if (joined === "me" || joined === "grafana/servers" || joined === "conversations") return true;
  const head = joined.split("/")[0];
  return (
    head === "chats" ||
    head === "shared" ||
    head === "live" ||
    head === "projects" ||
    head === "runs" ||
    head === "operators" ||
    head === "operator-requests" ||
    head === "documents" ||
    head === "emails" ||
    head === "integrations" ||
    // The header's "N of M sources answering" must reflect this process's live probes, not the API's unprobed seed list.
    head === "connectors" ||
    // The API's board lists Prometheus scrape jobs and ignores the chosen server. This one lists that server's containers.
    head === "health" ||
    head === "files" ||
    head === "approvals" ||
    head === "fleet" ||
    head === "reports" ||
    // These are stored in Mongo by this process. The API's own copies live in its memory and are gone after a restart.
    head === "prompts" ||
    head === "notifications" ||
    head === "settings" ||
    // Azure can take longer than the forwarding below waits, and a write must not be tried twice.
    head === "keyvault" ||
    // Learning from past chats: ratings and accuracy, answered through the decision service with the console token.
    head === "learning" ||
    head === "records"
  );
}

function jsonError(detail: string, status: number) {
  return Response.json({ detail }, { status, headers: NO_STORE });
}

function adminOnly(principal: { role: string }) {
  if (principal.role !== "admin") return jsonError("admin only", 403);
  return null;
}

/** An investigation opens its chat. A service item opens that service. Everything else keeps its own link. */
function destinationFor<E extends { id: string; kind: string; title: string; detail: string; href?: string }>(
  event: E,
  chats: { id: string; title: string; run_id: string | null }[],
  mentionedService: (text: string) => string | null,
): E {
  if (event.kind !== "run") return event;
  const runId = event.id.replace(/^run-/, "");
  const detail = (event.detail || "").toLowerCase();
  const byRun = chats.find((chat) => chat.run_id === runId);
  const byTitle = chats.find((chat) => {
    const title = chat.title.trim().toLowerCase();
    return title.length > 8 && detail.includes(title.slice(0, 48));
  });
  const chat = byRun || byTitle;
  if (chat) return { ...event, href: `/chats/${chat.id}` };
  const service = mentionedService(event.detail || "");
  if (service) return { ...event, href: `/health?service=${encodeURIComponent(service)}` };
  return { ...event, href: event.href || "/inbox" };
}

/** Prefer the browser Origin (public app URL). Never use Host — proxies rewrite it. */
function publicOrigin(request: Request) {
  const origin = request.headers.get("origin") || "";
  if (/^https?:\/\//i.test(origin)) return origin.replace(/\/$/, "");
  const configured = (process.env.APP_PUBLIC_URL || "").replace(/\/$/, "");
  if (configured) return configured;
  try {
    return new URL(request.url).origin;
  } catch {
    return "";
  }
}

async function handle(request: Request, ctx: { params: Promise<{ path: string[] }> }) {
  const blocked = refuseCrossSite(request);
  if (blocked) return blocked;

  const { path } = await ctx.params;
  const joined = path.join("/");
  // A deployed sub-agent calls these two paths with its own token. It has no browser session.
  if (request.method === "POST" && (joined === "edge/poll" || joined === "edge/report")) {
    const { handleEdge } = await import("./lib/edge-agent");
    return handleEdge(request, joined);
  }

  // Another agent orders a deploy with its own token and gets the result back. It has no browser session either.
  if (joined === "deployments" || joined.startsWith("deployments/")) {
    const { handleDeployments } = await import("./lib/deploy-api");
    return handleDeployments(request, joined, publicOrigin(request), ensureReady);
  }

  // The backend fix loop runs one step through the console's connectors. Only the backend's token is accepted.
  if (joined === "internal/execute" && request.method === "POST") {
    const expected = process.env.OPS_INTERNAL_TOKEN || "";
    const given = request.headers.get("x-ops-token") || "";
    const { timingSafeEqual } = await import("node:crypto");
    const same = expected.length > 0 && given.length === expected.length && timingSafeEqual(Buffer.from(given), Buffer.from(expected));
    if (!same) return jsonError("not found", 404);
    const body = (await request.json().catch(() => ({}))) as {
      step?: { tool?: string; job?: string; tier?: string; args?: Record<string, string> };
      context?: { grant?: string; loop_id?: string };
    };
    const step = body.step || {};
    if (!step.tool) return jsonError("step.tool is required", 400);
    await ensureReady();
    const tier = (step.tier as "T0" | "T1" | "T2" | "T3") || "T0";
    const { executeForBackend, isReadStep } = await import("./lib/engine/runtime");
    if (tier !== "T0" || !isReadStep(step.tool, step.args || {})) {
      // A change from the agent loop runs only with an admin's single-use grant for exactly this step.
      const { consumeGrant } = await import("./lib/decide");
      const system = { userId: "console", role: "member" as const, name: "console", email: "" };
      const granted = await consumeGrant(system, body.context?.grant || "", { tool: step.tool, tier: tier === "T0" ? "T1" : tier, job: step.job || "", args: step.args || {} }).catch((err) => ({
        ok: false,
        reason: err instanceof Error ? err.message : "the backend did not answer",
      }));
      if (!granted.ok) {
        return Response.json({ ok: false, summary: `Not run: ${granted.reason}.`, error: { class: "refused", system: "console", message: granted.reason } });
      }
    }
    return Response.json(await executeForBackend({ id: 1, tool: step.tool, job: step.job, tier, args: step.args || {} }));
  }

  // The backend's agent loop: an investigation opened on its own, or a loop that finished. Only the backend's token.
  if (joined === "internal/agent-event" && request.method === "POST") {
    const expected = process.env.OPS_INTERNAL_TOKEN || "";
    const given = request.headers.get("x-ops-token") || "";
    const { timingSafeEqual } = await import("node:crypto");
    const same = expected.length > 0 && given.length === expected.length && timingSafeEqual(Buffer.from(given), Buffer.from(expected));
    if (!same) return jsonError("not found", 404);
    const event = (await request.json().catch(() => ({}))) as Record<string, string>;
    await ensureReady();
    const { agentEvent } = await import("./lib/engine/runtime");
    return Response.json(await agentEvent(event));
  }

  // The backend planner's view of what exists: Fleet (Azure, tailnet, config) and the servers Prometheus scrapes.
  // Read-only, compact, and only for the backend's token.
  if (joined === "internal/snapshot" && request.method === "GET") {
    const expected = process.env.OPS_INTERNAL_TOKEN || "";
    const given = request.headers.get("x-ops-token") || "";
    const { timingSafeEqual } = await import("node:crypto");
    const same = expected.length > 0 && given.length === expected.length && timingSafeEqual(Buffer.from(given), Buffer.from(expected));
    if (!same) return jsonError("not found", 404);
    const { fleetInventory } = await import("./lib/fleet-inventory");
    const { listGrafanaServers } = await import("./lib/connectors/live");
    const [inventory, servers] = await Promise.all([fleetInventory().catch(() => null), listGrafanaServers().catch(() => null)]);
    return Response.json({
      machines: (inventory?.machines || []).map((m) => ({
        id: m.id,
        env: m.env,
        role: m.role,
        configured: m.configured,
        keyless: m.keyState === "not_needed",
        key: m.keyState,
        azure: m.azure ? { name: m.azure.name, group: m.azure.group, size: m.azure.size, power: m.azure.power, ip: m.azure.privateIp, public_ip: m.azure.publicIp, os: m.azure.os } : null,
        tailnet: m.tailnet ? { name: m.tailnet.name, ip: m.tailnet.ip, online: m.tailnet.online, os: m.tailnet.os } : null,
      })),
      servers: servers?.entries || [],
      azure: inventory?.azure || null,
      tailscale: inventory?.tailscale || null,
    });
  }

  // Sign-in has no session yet. The JWT it returns is what later requests carry.
  if (request.method === "POST" && (joined === "login" || joined === "logout")) {
    const { closeSession, openSession, readSessionToken } = await import("./lib/operators");
    if (joined === "logout") {
      await closeSession(readSessionToken(request));
      return Response.json({ ok: true }, { headers: NO_STORE });
    }
    const body = (await request.json().catch(() => ({}))) as { username?: string; password?: string };
    // Eight sign-in attempts per address in ten minutes. A wrong password does not reveal which part failed.
    const loginHits = globalThis as unknown as { __loginHits?: Map<string, number[]> };
    loginHits.__loginHits ??= new Map();
    // x-real-ip is set by nginx itself; the first forwarded address can be made up by the caller.
    const ip = request.headers.get("x-real-ip")?.trim() || request.headers.get("x-forwarded-for")?.split(",")[0].trim() || "local";
    const now = Date.now();
    const recent = (loginHits.__loginHits.get(ip) || []).filter((stamp) => now - stamp < 10 * 60_000);
    if (recent.length >= 8) return jsonError("Too many sign-in attempts. Wait a few minutes.", 429);
    recent.push(now);
    loginHits.__loginHits.set(ip, recent);
    // A directory failure is not a wrong password. The password is checked only after the operator row loads.
    let opened: Awaited<ReturnType<typeof openSession>> = null;
    try {
      opened = await openSession(String(body.username || ""), String(body.password || ""));
    } catch {
      return jsonError("The operator directory is not reachable, so the password was not checked.", 503);
    }
    if (!opened) return jsonError("Username or password is wrong.", 401);
    const { SESSION_SECONDS } = await import("./lib/jwt");
    // The frontend puts the token in an HttpOnly cookie and does not pass it to the page.
    return Response.json({ operator: opened.operator, token: opened.token, expires_in: SESSION_SECONDS }, { headers: NO_STORE });
  }

  const principalOrError = await principalFrom(request);
  if (!isPrincipal(principalOrError)) return principalOrError;
  const principal = principalOrError;
  await ensureReady();

  const url = new URL(request.url);
  // Mongo, Key Vault, and SES stay on the FastAPI process. The browser cannot call those routes.
  if (joined.startsWith("internal/") || joined.startsWith("store/")) {
    return jsonError("not found", 404);
  }

  const upstream = process.env.OPS_AGENT_API_URL?.trim();
  const upstreamGate = globalThis as unknown as { __opsUpstreamDownUntil?: number };

  // Prefer the FastAPI process when it is actually listening. Docker was down in local
  // setup, so a refused connection must not turn into an empty 500 — the console runtime
  // below already implements chats, projects, operators, and inbox.
  // After one refusal, skip the dead port for 30s so every tile does not wait on it.
  // These routes are answered in this process. Forwarding them made the API log 404 for chats
  // and runs, and the API's /me has no session flag, so a path change after a prompt signed the operator out.
  const consoleOnly = answeredHere(joined);
  const upstreamSkipped = Boolean(upstreamGate.__opsUpstreamDownUntil && upstreamGate.__opsUpstreamDownUntil > Date.now());
  if (upstream && !upstreamSkipped && !consoleOnly) {
    const target = safeUpstreamUrl(upstream, path, url.search);
    if (!target) return jsonError("invalid path", 400);
    try {
      // Clone so a refused upstream does not consume the body the local handler still needs.
      const outbound =
        request.method === "GET" || request.method === "HEAD" ? undefined : await request.clone().text();
      const res = await fetch(target, {
        method: request.method,
        headers: {
          "content-type": request.headers.get("content-type") || "application/json",
          "x-ops-role": principal.role,
          "x-ops-user": principal.userId,
          "x-ops-email": principal.email,
          "x-ops-name": principal.name,
          ...(process.env.OPS_INTERNAL_TOKEN ? { "x-ops-token": process.env.OPS_INTERNAL_TOKEN } : {}),
        },
        body: outbound,
        signal: AbortSignal.timeout(2500),
      });
      const text = await res.text();
      // 404 means this build of the agents API does not own the route (chats, projects, operators).
      if (res.status !== 404) {
        return new Response(text || JSON.stringify({ detail: "upstream empty" }), {
          status: res.status,
          headers: { "content-type": res.headers.get("content-type") || "application/json" },
        });
      }
    } catch {
      // Connection refused or timeout: keep going with the in-process runtime.
      upstreamGate.__opsUpstreamDownUntil = Date.now() + 30_000;
    }
  }

  // Workspace rows (projects) are created once so Home and Projects are not blank.
  const { ensureWorkspace } = await import("./lib/workspace");
  await ensureWorkspace(principal).catch(() => undefined);

  if (joined === "me" && request.method === "GET") {
    const pending = listRuns(principal).filter((r) => r.state === "awaiting_approval").length;
    return Response.json({
      user: { id: principal.userId, role: principal.role, name: principal.name, email: principal.email },
      session: true,
      capabilities: capabilities(principal.role),
      kill_switch: globalStore.killSwitch,
      live_writes: globalStore.liveWrites,
      llm_mode: globalStore.llm.mode,
      vault: false,
      mongo: false,
      sample_data: false,
      pending_approvals: pending,
    });
  }

  if (joined === "conversations" && request.method === "POST") {
    const body = await request.json();
    const origin = publicOrigin(request);
    const content = String(body.content || "");
    // Every question is a chat turn, so the decision service has its chat memory.
    try {
      return Response.json(await startChatTurn(principal, content, { origin, chatId: body.chat_id, projectId: body.project_id, turnId: String(body.turn || "") }));
    } catch (err) {
      return jsonError(err instanceof Error ? err.message : "refused", 400);
    }
  }

  if (joined === "projects" && request.method === "GET") {
    return Response.json({ projects: await listProjects(principal) });
  }

  if (joined === "projects" && request.method === "POST") {
    const body = await request.json();
    return Response.json({ project: await createProject(principal, String(body.name || "")) });
  }

  const projectMatch = joined.match(/^projects\/([^/]+)$/);
  if (projectMatch && (request.method === "PATCH" || request.method === "POST")) {
    const body = await request.json().catch(() => ({}));
    try {
      const project = await renameProject(principal, projectMatch[1], String(body.name || ""));
      if (!project) return jsonError("not found", 404);
      return Response.json({ project });
    } catch (err) {
      return jsonError(err instanceof Error ? err.message : "refused", 400);
    }
  }

  if (projectMatch && request.method === "DELETE") {
    const removed = await deleteProject(principal, projectMatch[1]);
    if (!removed) return jsonError("not found", 404);
    return Response.json({ ok: true });
  }

  if (joined === "chats" && request.method === "GET") {
    const runId = url.searchParams.get("run_id") || "";
    if (runId) {
      const chat = await getChatByRun(principal, runId);
      return Response.json({ chat, chats: chat ? [chat] : [] });
    }
    return Response.json({ chats: await listChats(principal, url.searchParams.get("project_id") || undefined) });
  }

  if (joined === "files/text" && request.method === "POST") {
    const body = await request.json().catch(() => ({}));
    const data = String(body.data || "");
    if (!data) return jsonError("Attach a PDF.", 400);
    let bytes: Buffer;
    try {
      bytes = Buffer.from(data, "base64");
    } catch {
      return jsonError("That PDF could not be read.", 400);
    }
    if (!bytes.length || bytes.length > 1_000_000) return jsonError("That file is larger than 1 MB.", 400);
    try {
      const { pdfText } = await import("./lib/pdf-text");
      const text = await pdfText(new Uint8Array(bytes));
      if (!text) return jsonError("That PDF has no readable text. A scanned page needs a text layer.", 400);
      return Response.json({ name: String(body.name || "upload.pdf").slice(0, 180), text: text.slice(0, 12000) });
    } catch {
      return jsonError("That PDF could not be read.", 400);
    }
  }

  // What is being done for a message right now: polled by the chat until the answer is there.
  if (joined === "live" && request.method === "GET") {
    const { readTurn } = await import("./lib/live");
    const turn = readTurn({ id: url.searchParams.get("turn") || "", chat_id: url.searchParams.get("chat") || "" }, principal, Number(url.searchParams.get("after") || 0) || 0);
    return Response.json({ turn }, { headers: NO_STORE });
  }

  // Stop a message that is still being planned. When its run has started meanwhile, that run is aborted.
  const stopMatch = joined.match(/^live\/([^/]+)\/stop$/);
  if (stopMatch && request.method === "POST") {
    const { stopTurn } = await import("./lib/live");
    const stopped = stopTurn(stopMatch[1], principal);
    if (!stopped) return jsonError("This question is not being worked on.", 404);
    try {
      if (stopped.run_id) {
        const { abortIfOpen, loadRun } = await import("./lib/engine/runtime");
        await loadRun(stopped.run_id);
        await abortIfOpen(stopped.run_id, principal);
      }
      return Response.json({ ok: true }, { headers: NO_STORE });
    } catch (err) {
      return jsonError(err instanceof Error ? err.message : "refused", 409);
    }
  }

  const choiceMatch = joined.match(/^chats\/([^/]+)\/choices\/([^/]+)$/);
  if (choiceMatch && (request.method === "POST" || request.method === "DELETE")) {
    try {
      if (request.method === "DELETE") {
        const { cancelChoice } = await import("./lib/decide");
        return Response.json(await cancelChoice(principal, decodeURIComponent(choiceMatch[1]), decodeURIComponent(choiceMatch[2])));
      }
      const body = await request.json().catch(() => ({}));
      return Response.json(
        await answerChatChoice(principal, decodeURIComponent(choiceMatch[1]), decodeURIComponent(choiceMatch[2]), (Array.isArray(body.option_ids) ? body.option_ids : [body.option_id]).filter(Boolean).map(String), publicOrigin(request), String(body.turn || "")),
      );
    } catch (err) {
      const status = (err as { status?: number }).status;
      return jsonError(err instanceof Error ? err.message : "refused", status && status >= 400 && status < 500 ? status : 400);
    }
  }

  if (joined === "chats" && request.method === "POST") {
    const body = await request.json();
    try {
      const attachment = body.attachment && typeof body.attachment.text === "string"
        ? { name: String(body.attachment.name || "upload.txt").slice(0, 180), text: String(body.attachment.text).slice(0, 12000) }
        : undefined;
      return Response.json(
        await startChatTurn(principal, String(body.content || ""), {
          origin: publicOrigin(request),
          chatId: body.chat_id,
          projectId: body.project_id,
          turnId: String(body.turn || ""),
          attachment,
        }),
      );
    } catch (err) {
      return jsonError(err instanceof Error ? err.message : "refused", 400);
    }
  }

  const shareMatch = joined.match(/^chats\/([^/]+)\/share$/);
  if (shareMatch && (request.method === "POST" || request.method === "DELETE")) {
    const { shareChat, stopSharing } = await import("./lib/share");
    if (request.method === "DELETE") return (await stopSharing(principal, shareMatch[1])) ? Response.json({ ok: true }) : jsonError("not found", 404);
    try {
      const share = await shareChat(principal, shareMatch[1]);
      return share ? Response.json({ share }) : jsonError("not found", 404);
    } catch (err) {
      return jsonError(err instanceof Error ? err.message : "refused", 400);
    }
  }

  // A shared chat, for anyone who is signed in. Reading only.
  const sharedMatch = joined.match(/^shared\/([^/]+)$/);
  if (sharedMatch && request.method === "GET") {
    const { sharedChat } = await import("./lib/share");
    const found = await sharedChat(principal, sharedMatch[1]);
    return found ? Response.json(found, { headers: NO_STORE }) : jsonError("missing", 404);
  }

  const chatMatch = joined.match(/^chats\/([^/]+)$/);
  if (chatMatch && request.method === "DELETE") {
    const removed = await deleteChat(principal, chatMatch[1]);
    if (!removed) return jsonError("not found", 404);
    return Response.json({ ok: true });
  }

  if (chatMatch && request.method === "GET") {
    const { chatAccess } = await import("./lib/workspace");
    const access = await chatAccess(principal, chatMatch[1]);
    if (access === "missing") return jsonError("missing", 404);
    if (access === "forbidden") return jsonError("forbidden", 403);
    const found = await getChat(principal, chatMatch[1]);
    if (!found) return jsonError("missing", 404);
    return Response.json(found);
  }

  if (joined === "documents" && request.method === "GET") {
    return Response.json({ folders: await listDocuments() });
  }

  const docMatch = joined.match(/^documents\/([^/]+)\/([^/]+)$/);
  if (docMatch && request.method === "GET") {
    const content = await readDocument(docMatch[1], docMatch[2]);
    if (content === null) return jsonError("not found", 404);
    return Response.json({ folder: docMatch[1], name: docMatch[2], content });
  }

  if (joined === "operators" && request.method === "GET") {
    const ops = await listOperators();
    if (principal.role !== "admin") {
      return Response.json({ operators: ops.map((o) => ({ email: o.email, name: o.name, role: o.role })) });
    }
    return Response.json({ operators: ops });
  }

  if (joined === "operators" && request.method === "POST") {
    const body = await request.json();
    const email = String(body.email || "").trim().toLowerCase();
    const name = String(body.name || "").trim();
    const username = String(body.username || "").trim().toLowerCase();
    const role = body.role === "admin" ? "admin" : "member";
    if (!email || !name || !username) return jsonError("name, username, and email required", 400);
    // Admins apply immediately. Members queue a one-shot approval with email.
    if (principal.role !== "admin") {
      const req = await requestOperatorChange({ email, name, role, requested_by: principal.email || principal.userId });
      const { notifyAdminsOfUserChange } = await import("./lib/mail");
      await notifyAdminsOfUserChange(publicOrigin(request), {
        request_id: req.id,
        email,
        name,
        role,
        requester: principal.email || principal.name,
      }).catch(() => undefined);
      return Response.json({ request: req, pending: true });
    }
    try {
      const operator = await upsertOperator({
        id: body.id,
        email,
        name,
        username,
        role,
        password: body.password ? String(body.password) : undefined,
      });
      return Response.json({ operator });
    } catch (err) {
      return jsonError(err instanceof Error ? err.message : "Could not save user", 400);
    }
  }

  if (joined === "operators/password" && request.method === "POST") {
    const body = await request.json();
    const password = String(body.password || "");
    try {
      await setPassword(principal.userId, password);
      return Response.json({ ok: true });
    } catch (err) {
      return jsonError(err instanceof Error ? err.message : "refused", 400);
    }
  }

  const opMatch = joined.match(/^operators\/([^/]+)$/);
  if (opMatch && request.method === "POST") {
    const denied = adminOnly(principal);
    if (denied) return denied;
    const body = await request.json();
    const existing = (await listOperators()).find((o) => o.id === opMatch[1]);
    if (!existing) return jsonError("not found", 404);
    let operator;
    try {
      operator = await upsertOperator({
        id: existing.id,
        email: String(body.email || existing.email),
        name: String(body.name || existing.name),
        username: String(body.username || existing.username || ""),
        role: body.role === "admin" ? "admin" : body.role === "member" ? "member" : existing.role,
        password: body.password ? String(body.password) : undefined,
      });
    } catch (err) {
      return jsonError(err instanceof Error ? err.message : "Could not update user", 400);
    }
    return Response.json({ operator });
  }

  if (opMatch && request.method === "DELETE") {
    const denied = adminOnly(principal);
    if (denied) return denied;
    if (opMatch[1] === principal.userId) return jsonError("cannot delete yourself", 400);
    await deleteOperator(opMatch[1]);
    return Response.json({ ok: true });
  }

  if (joined === "operator-requests" && request.method === "GET") {
    const denied = adminOnly(principal);
    if (denied) return denied;
    return Response.json({ requests: await listOperatorRequests() });
  }

  const reqDecide = joined.match(/^operator-requests\/([^/]+)\/(approve|reject)$/);
  if (reqDecide && request.method === "POST") {
    const denied = adminOnly(principal);
    if (denied) return denied;
    try {
      const decided = await decideOperatorRequest(
        reqDecide[1],
        reqDecide[2] === "approve" ? "approved" : "rejected",
        principal.userId,
      );
      return Response.json({ request: decided });
    } catch (err) {
      const msg = err instanceof Error ? err.message : "refused";
      return jsonError(msg, msg === "already decided" ? 409 : 400);
    }
  }

  if (joined === "integrations" && request.method === "GET") {
    const denied = adminOnly(principal);
    if (denied) return denied;
    const { visibleIntegrations, integrationStatus } = await import("./lib/integrations");
    return Response.json({
      integrations: await visibleIntegrations(),
      status: await integrationStatus(),
      mongo: false,
    });
  }

  if (joined === "integrations" && request.method === "POST") {
    const denied = adminOnly(principal);
    if (denied) return denied;
    const body = await request.json();
    const { saveIntegrations, integrationStatus } = await import("./lib/integrations");
    const integrations = await saveIntegrations({
      jenkinsUrl: body.jenkinsUrl,
      prometheusUrl: body.prometheusUrl,
      grafanaMetricsUrl: body.grafanaMetricsUrl,
      grafanaLogsUrl: body.grafanaLogsUrl,
      vmHost: body.vmHost,
      acrName: body.acrName,
    });
    const { recordHistory } = await import("./lib/engine/runtime");
    recordHistory({ kind: "key", title: "Integration URLs updated", detail: "Jenkins, Prometheus, Grafana, VM, or registry URL was saved.", href: "/settings?tab=integration" });
    return Response.json({ integrations, status: await integrationStatus() });
  }

  if (joined === "emails" && request.method === "GET") {
    const denied = adminOnly(principal);
    if (denied) return denied;
    return Response.json({ emails: await listEmails() });
  }

  // Email and console share one token. GET is peek-only; POST consumes then starts the run.
  const emailTok = joined.match(/^approvals\/email\/([^/]+)$/);
  if (emailTok && request.method === "GET") {
    const denied = adminOnly(principal);
    if (denied) return denied;
    // Links mailed by the backend outbox are checked there; older links are still read here.
    const { peekToken } = await import("./lib/decide");
    const v2 = await peekToken(principal, emailTok[1]).catch(() => null);
    const legacy = v2?.run_id ? null : await peekApprovalToken(emailTok[1]);
    const peek = v2?.run_id ? { run_id: v2.run_id, used_at: v2.ok ? null : v2.reason || "used" } : legacy;
    if (!peek) return jsonError("not found", 404);
    const packed = packFor(peek.run_id, principal);
    const already = Boolean(peek.used_at) || packed?.run?.state !== "awaiting_approval";
    const chat = await getChatByRun(principal, peek.run_id);
    return Response.json({
      already,
      action: v2?.action || "",
      related: packed?.run
        ? {
            workflow: packed.run.workflow,
            service: packed.run.services[0],
            requester: packed.run.requested_by_name || packed.run.requested_by,
            jobs: (packed.run.plan?.steps || []).map((s) => s.job).filter(Boolean).join(", "),
            prompt: packed.run.prompt,
          }
        : {},
      chat_id: chat?.id,
      run: packed?.run,
    });
  }

  if (emailTok && request.method === "POST") {
    const denied = adminOnly(principal);
    if (denied) return denied;
    const body = await request.json().catch(() => ({}));
    try {
      const result = await approveByToken(emailTok[1], principal, body.decision === "reject" ? "reject" : "approve", false);
      const chat = await getChatByRun(principal, result.run?.run_id || "");
      return Response.json({ ...result, chat_id: chat?.id });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (msg === "missing token" || msg === "missing run") return jsonError(msg, 404);
      if (msg === "already decided") return jsonError(msg, 409);
      return jsonError(msg, 403);
    }
  }

  if (joined === "runs" && request.method === "GET") {
    return Response.json({ runs: listRuns(principal), capabilities: capabilities(principal.role) });
  }

  const runMatch = joined.match(/^runs\/([^/]+)$/);
  if (runMatch && request.method === "GET") {
    const { loadRun } = await import("./lib/engine/runtime");
    await loadRun(runMatch[1]);
    const packed = packFor(runMatch[1], principal);
    if (!packed) return jsonError("not found", 404);
    return Response.json({ ...packed, capabilities: capabilities(principal.role), kill_switch: globalStore.killSwitch });
  }

  const eventsMatch = joined.match(/^runs\/([^/]+)\/events$/);
  if (eventsMatch && request.method === "GET") {
    const { loadRun } = await import("./lib/engine/runtime");
    await loadRun(eventsMatch[1]);
    const run = globalStore.runs[eventsMatch[1]];
    if (!canAccessRun(run, principal)) return jsonError("not found", 404);
    const after = Number(url.searchParams.get("after") || 0);
    const events = (globalStore.events[eventsMatch[1]] || []).filter((e) => e.seq > after);
    return Response.json({ events });
  }

  const approveMatch = joined.match(/^runs\/([^/]+)\/approve$/);
  if (approveMatch && request.method === "POST") {
    const body = await request.json();
    try {
      return Response.json(await approve(approveMatch[1], principal, body.plan_hash, body.typed_name, false, body.auto_rollback === true, false));
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (msg === "missing run") return jsonError(msg, 404);
      if (msg === "already decided") return jsonError(msg, 409);
      return jsonError(msg, 403);
    }
  }

  const abortMatch = joined.match(/^runs\/([^/]+)\/abort$/);
  if (abortMatch && request.method === "POST") {
    const { abort, loadRun } = await import("./lib/engine/runtime");
    await loadRun(abortMatch[1]);
    try {
      return Response.json(await abort(abortMatch[1], principal));
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (msg === "missing run") return jsonError(msg, 404);
      return jsonError(msg, 409);
    }
  }

  const reviewMatch = joined.match(/^runs\/([^/]+)\/review$/);
  if (reviewMatch && request.method === "POST") {
    const { reviewRun, loadRun } = await import("./lib/engine/runtime");
    await loadRun(reviewMatch[1]);
    const body = (await request.json().catch(() => ({}))) as { action?: string; note?: string };
    try {
      return Response.json(await reviewRun(reviewMatch[1], principal, body.action === "change" ? "change" : "confirm", String(body.note || "").slice(0, 2000), publicOrigin(request)));
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (msg === "missing run") return jsonError(msg, 404);
      return jsonError(msg, 409);
    }
  }

  const cancelMatch = joined.match(/^runs\/([^/]+)\/cancel$/);
  if (cancelMatch && request.method === "POST") {
    try {
      return Response.json(await reject(cancelMatch[1], principal));
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (msg === "missing run") return jsonError(msg, 404);
      if (msg === "already decided") return jsonError(msg, 409);
      return jsonError(msg, 403);
    }
  }

  const feedbackMatch = joined.match(/^runs\/([^/]+)\/feedback$/);
  if (feedbackMatch && request.method === "POST") {
    // Thumbs up or down on an answer. Only someone who can see the run may rate it; the backend allows the asker or an admin.
    const { loadRun, setRunFeedback } = await import("./lib/engine/runtime");
    await loadRun(feedbackMatch[1]);
    const run = globalStore.runs[feedbackMatch[1]];
    if (!canAccessRun(run, principal)) return jsonError("not found", 404);
    if (!run.decision_id) return jsonError("This answer was not planned by the decision service, so it cannot be rated.", 409);
    const body = (await request.json().catch(() => ({}))) as { rating?: string; note?: string };
    if (body.rating !== "up" && body.rating !== "down") return jsonError("rating must be up or down", 400);
    const { rateDecision, BackendUnavailable } = await import("./lib/decide");
    try {
      const saved = await rateDecision(principal, run.decision_id, body.rating, String(body.note || ""));
      await setRunFeedback(run.run_id, principal.userId, body.rating, String(body.note || ""));
      return Response.json(saved, { headers: NO_STORE });
    } catch (err) {
      if (err instanceof BackendUnavailable) return jsonError("The decision service is not answering. Try again in a minute.", 503);
      const status = (err as { status?: number }).status || 400;
      return jsonError(err instanceof Error ? err.message : String(err), status);
    }
  }

  if (joined === "learning/stats" && request.method === "GET") {
    const { learningStats, BackendUnavailable } = await import("./lib/decide");
    try {
      return Response.json(await learningStats(principal, Number(url.searchParams.get("days") || 14)), { headers: NO_STORE });
    } catch (err) {
      return jsonError(err instanceof BackendUnavailable ? "The decision service is not answering." : err instanceof Error ? err.message : String(err), err instanceof BackendUnavailable ? 503 : 400);
    }
  }

  if (joined === "learning/attention" && request.method === "GET") {
    if (principal.role !== "admin") return jsonError("admins only", 403);
    const { learningAttention, BackendUnavailable } = await import("./lib/decide");
    try {
      return Response.json(await learningAttention(principal, Number(url.searchParams.get("limit") || 30)), { headers: NO_STORE });
    } catch (err) {
      return jsonError(err instanceof BackendUnavailable ? "The decision service is not answering." : err instanceof Error ? err.message : String(err), err instanceof BackendUnavailable ? 503 : 400);
    }
  }

  const reportMatch = joined.match(/^reports\/([^/]+)\/download$/);
  if (reportMatch && request.method === "GET") {
    const file = reportDownload(reportMatch[1], principal);
    if (!file) return jsonError("not found", 404);
    return Response.json(file);
  }

  if (joined === "suggestions" && request.method === "GET") {
    // Example questions from what is running now. No fixed service names.
    const { liveSuggestions } = await import("./lib/connectors/live");
    return Response.json({ suggestions: await liveSuggestions() });
  }

  if (joined === "health/services") {
    // instance is one Grafana host, or sprouts-test / sprouts-prod / metantz for that environment's logs.
    const instance = new URL(request.url).searchParams.get("instance") || "";
    return Response.json(await healthServices(instance));
  }

  if (joined === "health/servers" && request.method === "GET") {
    // Which servers have a problem, for the dots in the Health menu.
    const { unhealthyServers } = await import("./lib/connectors/live");
    return Response.json(await unhealthyServers(), { headers: NO_STORE });
  }

  if (joined === "aws/resources" && request.method === "GET") {
    const { awsInventory } = await import("./lib/decide");
    return Response.json(await awsInventory(principal));
  }

  if (joined === "azure/resources" && request.method === "GET") {
    const { listAzureInventory } = await import("./lib/azure/inventory");
    return Response.json(await listAzureInventory());
  }

  if (joined === "data/mongo" && request.method === "GET") {
    return Response.json({ connected: false, detail: "Mongo is connected by the backend.", database: "", collections: [] });
  }

  if (joined === "fleet" && request.method === "GET") {
    const { listMachines, pemFolder } = await import("./lib/fleet");
    const { readFileSync } = await import("node:fs");
    const { configFile } = await import("./lib/config-file");
    const fleet = await listMachines();
    const pem = pemFolder();
    // The same tag file the backend uses to choose a PEM. File names only.
    let tagged: { id: string; pem: string; product: string; env: string; role: string; tags: string[]; pemPresent?: boolean }[] = [];
    try {
      const file = configFile("machines.json");
      const data = JSON.parse(readFileSync(file, "utf8")) as { machines?: typeof tagged };
      tagged = (data.machines || []).map((machine) => ({
        id: machine.id,
        pem: machine.pem,
        product: machine.product,
        env: machine.env,
        role: machine.role,
        tags: machine.tags,
        pemPresent: pem.files.includes(machine.pem),
      }));
    } catch {
      tagged = [];
    }
    // Machines merged from live Azure VMs, the tailnet and the config overrides. Cached for a minute.
    const { fleetInventory } = await import("./lib/fleet-inventory");
    const inventory = await fleetInventory(new URL(request.url).searchParams.get("refresh") === "1");
    return Response.json({ ...fleet, pemCount: pem.files.length, pemDir: Boolean(pem.dir), user: process.env.VM_SSH_USER || "azureuser", tagged, inventory });
  }

  if (joined === "fleet/task" && request.method === "POST") {
    const body = await request.json();
    const { instructMachine } = await import("./lib/fleet");
    const result = await instructMachine(String(body.name || ""), String(body.action || "ping"), String(body.unit || ""));
    return Response.json(result, { status: result.ok ? 200 : 400 });
  }

  // Generated PDF reports (Azure cost review). Signed-in users only; the file name is checked, never a path.
  const reportFile = joined.match(/^reports\/([a-zA-Z0-9_.-]+\.pdf)$/);
  if (reportFile && request.method === "GET") {
    const { find } = await import("./lib/db");
    try {
      // Logic block: reports are stored in Mongo, not in a folder on the server.
      const rows = await find("reports", { id: reportFile[1] }, undefined, 1);
      const encoded = typeof rows[0]?.content_b64 === "string" ? rows[0].content_b64 : "";
      if (!encoded) return jsonError("missing", 404);
      const bytes = Buffer.from(encoded, "base64");
      return new Response(new Uint8Array(bytes), {
        headers: { "content-type": "application/pdf", "content-disposition": `attachment; filename="${reportFile[1]}"`, ...NO_STORE },
      });
    } catch {
      return jsonError("missing", 404);
    }
  }

  // One record by its id, with every record connected to it: chat, messages, runs, approvals, deployments, mails, reports.
  const recordMatch = joined.match(/^records\/([^/]+)$/);
  if (recordMatch && request.method === "GET") {
    const denied = adminOnly(principal);
    if (denied) return denied;
    const { relatedRecords } = await import("./lib/db");
    const res = await relatedRecords(recordMatch[1], url.searchParams.get("collection") || "", ["1", "true"].includes(url.searchParams.get("brief") || "")).catch(() => null);
    if (!res) return jsonError("The database did not answer. Try again in a moment.", 503);
    return new Response(await res.text(), { status: res.status, headers: { "content-type": "application/json", ...NO_STORE } });
  }

  if (joined === "grafana/servers" && request.method === "GET") {
    const { listGrafanaServers } = await import("./lib/connectors/live");
    return Response.json(await listGrafanaServers());
  }

  if (joined === "prompts" && request.method === "GET") {
    return Response.json({ prompts: listPrompts(principal) });
  }

  if (joined === "prompts" && request.method === "POST") {
    const denied = adminOnly(principal);
    if (denied) return denied;
    const body = await request.json();
    try {
      return Response.json({ prompt: await upsertPrompt(principal, body) });
    } catch (err) {
      return jsonError(err instanceof Error ? err.message : "refused", 403);
    }
  }

  const promptEnable = joined.match(/^prompts\/([^/]+)\/enabled$/);
  if (promptEnable && request.method === "POST") {
    const denied = adminOnly(principal);
    if (denied) return denied;
    const body = await request.json();
    try {
      return Response.json({ prompt: await setPromptEnabled(promptEnable[1], Boolean(body.enabled), principal) });
    } catch (err) {
      return jsonError(err instanceof Error ? err.message : "refused", 404);
    }
  }

  if (joined === "notifications" && request.method === "GET") {
    const inbox = listInbox(principal);
    const chats = await listChats(principal);
    const { mentionedService } = await import("./lib/connectors/live");
    // An investigation opens its chat. A service alert opens that service.
    inbox.history = inbox.history.map((event) => destinationFor(event, chats, mentionedService));
    inbox.notifications = inbox.notifications.map((note) => {
      if (note.run_id) {
        const chat = chats.find((item) => item.run_id === note.run_id);
        if (chat) return { ...note, href: `/chats/${chat.id}` };
      }
      const service = note.related?.service || mentionedService(`${note.title} ${note.body}`);
      if (service && note.kind !== "investigation" && /health|degraded|down|slow/i.test(`${note.title} ${note.kind || ""}`)) {
        return { ...note, href: `/health?service=${encodeURIComponent(service)}` };
      }
      return note;
    });
    return Response.json(inbox, { headers: NO_STORE });
  }

  if (joined === "oauth/github/start" && request.method === "GET") {
    const clientId = process.env.GITHUB_CLIENT_ID || "";
    if (!clientId) return jsonError("Set GITHUB_CLIENT_ID to connect with GitHub.", 400);
    const redirectUri = `${publicOrigin(request)}/api/v1/oauth/github/callback`;
    const target = new URL("https://github.com/login/oauth/authorize");
    target.searchParams.set("client_id", clientId);
    target.searchParams.set("redirect_uri", redirectUri);
    target.searchParams.set("scope", "read:user repo");
    return Response.redirect(target);
  }

  if (joined === "oauth/github/callback" && request.method === "GET") {
    const code = url.searchParams.get("code") || "";
    const clientId = process.env.GITHUB_CLIENT_ID || "";
    const clientSecret = process.env.GITHUB_CLIENT_SECRET || "";
    if (!code || !clientId || !clientSecret) return Response.redirect(`${publicOrigin(request)}/settings?tab=integration&oauth=github`);
    const exchanged = await fetch("https://github.com/login/oauth/access_token", {
      method: "POST",
      headers: { accept: "application/json", "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: clientId,
        client_secret: clientSecret,
        code,
        redirect_uri: `${publicOrigin(request)}/api/v1/oauth/github/callback`,
      }),
    });
    const token = (await exchanged.json().catch(() => ({}))) as { access_token?: string };
    if (!token.access_token) return Response.redirect(`${publicOrigin(request)}/settings?tab=integration&oauth=github`);
    await putSecret("GITHUB_TOKEN", token.access_token);
    const { recordHistory } = await import("./lib/engine/runtime");
    recordHistory({ kind: "key", title: "GitHub connected", detail: "Signed in with GitHub. The token stays in Key Vault.", href: "/settings?tab=integration" });
    return Response.redirect(`${publicOrigin(request)}/settings?tab=integration`);
  }

  if (joined === "oauth/azure/start" && request.method === "GET") {
    const tenant = process.env.AZURE_TENANT_ID || "";
    const clientId = process.env.AZURE_CLIENT_ID || "";
    if (!tenant || !clientId) return jsonError("Set AZURE_TENANT_ID and AZURE_CLIENT_ID to connect with Microsoft.", 400);
    const target = new URL(`https://login.microsoftonline.com/${tenant}/oauth2/v2.0/authorize`);
    target.searchParams.set("client_id", clientId);
    target.searchParams.set("response_type", "code");
    target.searchParams.set("redirect_uri", `${publicOrigin(request)}/api/v1/oauth/azure/callback`);
    target.searchParams.set("scope", "https://management.azure.com/user_impersonation offline_access");
    return Response.redirect(target);
  }

  if (joined === "oauth/azure/callback" && request.method === "GET") {
    const code = url.searchParams.get("code") || "";
    const tenant = process.env.AZURE_TENANT_ID || "";
    const clientId = process.env.AZURE_CLIENT_ID || "";
    const clientSecret = process.env.AZURE_CLIENT_SECRET || "";
    if (!code || !tenant || !clientId || !clientSecret) return Response.redirect(`${publicOrigin(request)}/settings?tab=integration&oauth=azure`);
    const exchanged = await fetch(`https://login.microsoftonline.com/${tenant}/oauth2/v2.0/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: clientId,
        client_secret: clientSecret,
        code,
        redirect_uri: `${publicOrigin(request)}/api/v1/oauth/azure/callback`,
        grant_type: "authorization_code",
        scope: "https://management.azure.com/user_impersonation offline_access",
      }),
    });
    const token = (await exchanged.json().catch(() => ({}))) as { access_token?: string };
    if (!token.access_token) return Response.redirect(`${publicOrigin(request)}/settings?tab=integration&oauth=azure`);
    await putSecret("AZURE_OAUTH_TOKEN", token.access_token);
    const { recordHistory } = await import("./lib/engine/runtime");
    recordHistory({ kind: "key", title: "Microsoft connected", detail: "Signed in with Microsoft. The token stays in Key Vault.", href: "/settings?tab=integration" });
    return Response.redirect(`${publicOrigin(request)}/settings?tab=integration`);
  }

  if (joined === "secrets/github" && request.method === "POST") {
    const denied = adminOnly(principal);
    if (denied) return denied;
    const body = await request.json();
    const token = String(body.token || "").trim();
    if (!token) return jsonError("token required", 400);
    await putSecret("GITHUB_TOKEN", token);
    return Response.json({ ok: true });
  }

  if (joined === "secrets/azure" && request.method === "POST") {
    const denied = adminOnly(principal);
    if (denied) return denied;
    const body = await request.json();
    const token = String(body.token || "").trim();
    if (!token) return jsonError("token required", 400);
    await putSecret("AZURE_OAUTH_TOKEN", token);
    return Response.json({ ok: true });
  }

  // A secret under a name of the admin's choice. The value goes to Key Vault only: no log, history or answer holds it.
  if (joined === "keyvault/secrets" && (request.method === "GET" || request.method === "POST")) {
    const denied = adminOnly(principal);
    if (denied) return denied;
    const write = request.method === "POST";
    const body = write ? await request.json().catch(() => null) : null;
    if (write && (typeof body?.name !== "string" || typeof body?.value !== "string")) return jsonError("Enter a name and a value.", 400);
    const res = await backendAs(principal, "internal/keyvault", {
      signal: AbortSignal.timeout(60_000),
      ...(write ? { method: "POST", body: JSON.stringify({ name: body.name, value: body.value, replace: body.replace === true }) } : {}),
    }).catch(() => null);
    const data = res ? await res.json().catch(() => null) : null;
    if (!res || !data) return jsonError(write ? "Key Vault did not confirm the save. Check the vault in Azure before you try again." : "The backend did not answer.", 502);
    if (write && res.ok) {
      const { recordHistory } = await import("./lib/engine/runtime");
      recordHistory({
        kind: "key",
        title: data.replaced ? "Key Vault secret replaced" : "Key Vault secret created",
        detail: `${data.name} in ${data.vault}, by ${principal.name || principal.email || principal.userId}. The value is not shown.`,
        href: "/settings?tab=keyvault",
      });
    }
    return Response.json(data, { status: res.status, headers: NO_STORE });
  }

  if (joined === "notifications/read-all" && request.method === "POST") {
    return Response.json(markAllNotificationsRead(principal));
  }

  const notifRead = joined.match(/^notifications\/([^/]+)\/read$/);
  if (notifRead && request.method === "POST") {
    const notification = markNotificationRead(notifRead[1], principal);
    if (!notification) return jsonError("not found", 404);
    return Response.json({ notification });
  }

  if (joined === "connectors") {
    const denied = adminOnly(principal);
    if (denied) return denied;
    const { countedSource, sourceIsConnected } = await import("./lib/integrations");
    // Statuses are only as fresh as the last probe. After a restart nothing has been probed, so the header said
    // "2 of 6 answering" until someone opened Integrations. Probe stale sources here: wait the first time, refresh in the background after.
    const tested = (item: { lastTest?: string }) => Number.isFinite(Date.parse(item.lastTest || ""));
    const stale = listConnectors().filter((item) => !tested(item) || Date.now() - Date.parse(item.lastTest || "") > 5 * 60_000);
    if (stale.length) {
      const probes = Promise.allSettled(stale.map((item) => testConnector(item.id)));
      if (stale.some((item) => !tested(item))) await Promise.race([probes, new Promise((done) => setTimeout(done, 10_000))]);
    }
    const connectors = listConnectors()
      .filter((item) => countedSource(item))
      .map((item) => ({ ...item, configured: sourceIsConnected(item) }));
    return Response.json({ connectors });
  }

  const connectorTest = joined.match(/^connectors\/([^/]+)\/test$/);
  if (connectorTest && request.method === "POST") {
    const denied = adminOnly(principal);
    if (denied) return denied;
    const result = await testConnector(connectorTest[1]);
    if (!result) return jsonError("not found", 404);
    return Response.json(result);
  }

  const connectorConnect = joined.match(/^connectors\/([^/]+)\/connect$/);
  if (connectorConnect && request.method === "POST") {
    const denied = adminOnly(principal);
    if (denied) return denied;
    const result = await testConnector(connectorConnect[1]);
    if (!result) return jsonError("not found", 404);
    return Response.json({ connector: listConnectors().find((c) => c.id === connectorConnect[1]), ...result });
  }

  const connectorDisc = joined.match(/^connectors\/([^/]+)\/disconnect$/);
  if (connectorDisc && request.method === "POST") {
    const denied = adminOnly(principal);
    if (denied) return denied;
    const updated = setConnectorStatus(connectorDisc[1], "disconnected");
    if (!updated) return jsonError("not found", 404);
    return Response.json({ connector: updated });
  }

  if (joined === "settings/aws" && request.method === "GET") {
    const denied = adminOnly(principal);
    if (denied) return denied;
    const { awsStatus } = await import("./lib/decide");
    return Response.json(await awsStatus(principal, url.searchParams.get("scan") === "1"));
  }

  if (joined === "settings/standards" && request.method === "GET") {
    const denied = adminOnly(principal);
    if (denied) return denied;
    const { getStandards } = await import("./lib/standards");
    return Response.json({ standards: getStandards() });
  }

  if (joined === "settings/standards" && request.method === "POST") {
    const denied = adminOnly(principal);
    if (denied) return denied;
    const body = await request.json();
    const { saveStandards, recordHistory } = await import("./lib/engine/runtime");
    const saved = await saveStandards({ patchBranch: body.patchBranch, extras: body.extras, imagePolicy: body.imagePolicy, secondAdminForProd: body.secondAdminForProd });
    if ("error" in saved) return jsonError(saved.error, 400);
    recordHistory({ kind: "key", title: "Standard values updated", detail: "The patch release branch was saved.", href: "/settings?tab=standards" });
    return Response.json(saved);
  }

  if (joined === "settings/llm" && request.method === "GET") {
    const denied = adminOnly(principal);
    if (denied) return denied;
    const llm = getLlmSettings();
    // Model names and region only. The Bedrock token is reported as set or not, never sent.
    const { bedrockTarget, configuredModel } = await import("./lib/llm/hosted");
    const bedrock = bedrockTarget();
    const hosted = configuredModel();
    const active = bedrock.token
      ? { provider: "Amazon Bedrock", model: bedrock.model, where: bedrock.region, fallback: hosted.model !== "hosted" && !hosted.model.startsWith("/") ? hosted.model : "" }
      : { provider: "Hosted endpoint", model: hosted.model, where: hosted.host, fallback: "" };
    return Response.json({ llm: { ...llm, apiKeySet: llm.apiKeySet }, vault: false, active });
  }

  if (joined === "settings/llm" && request.method === "POST") {
    const denied = adminOnly(principal);
    if (denied) return denied;
    const body = await request.json();
    const llm = await updateLlmSettings(body);
    return Response.json({ llm });
  }

  if (joined === "settings/llm/test" && request.method === "POST") {
    const denied = adminOnly(principal);
    if (denied) return denied;
    const result = await llmComplete(getLlmSettings(), "Reply with the single word pong.");
    if ("error" in result) return jsonError(result.error, 502);
    return Response.json({ ok: true, preview: result.content.slice(0, 200) });
  }

  if (joined === "settings/llm/detect" && request.method === "POST") {
    const denied = adminOnly(principal);
    if (denied) return denied;
    if (getLlmSettings().mode === "hosted") {
      return jsonError("Hosted LLM is on. Direct API keys are disabled. Switch to Direct API key to store a vendor key.", 409);
    }
    const body = await request.json();
    const key = String(body.key || "");
    if (!key) return jsonError("key required", 400);
    await putSecret("llm-primary", key);
    const { recordHistory } = await import("./lib/engine/runtime");
    recordHistory({ kind: "key", title: "Model key updated", detail: "A direct model key was stored. The value is not shown.", href: "/settings?tab=control" });
    await updateLlmSettings({ apiKeySet: true, apiBaseUrl: String(body.base_url || "") });
    let provider = "unknown";
    if (key.startsWith("sk-ant-")) provider = "anthropic";
    else if (key.startsWith("sk-")) provider = "openai";
    else if (key.startsWith("xai-")) provider = "xai";
    else if (key.startsWith("AIza")) provider = "gemini";
    else if (body.base_url) provider = "openai_compatible";
    return Response.json({ detection: { provider, adapter: provider === "unknown" ? "openai_compatible" : provider }, key: "••••" });
  }

  if (joined === "system/pause-writes" && request.method === "POST") {
    const denied = adminOnly(principal);
    if (denied) return denied;
    globalStore.killSwitch = !globalStore.killSwitch;
    await persistKillSwitch();
    return Response.json({ kill_switch: globalStore.killSwitch });
  }

  if (joined === "system/live-writes" && request.method === "POST") {
    const denied = adminOnly(principal);
    if (denied) return denied;
    const body = await request.json().catch(() => ({}));
    const on = typeof body.enabled === "boolean" ? body.enabled : !globalStore.liveWrites;
    return Response.json({ live_writes: await setLiveWrites(on) });
  }

  if (joined === "services") {
    const denied = adminOnly(principal);
    if (denied) return denied;
    const board = await healthServices();
    return Response.json({
      services: board.services.map((s) => ({ name: s.name, full_release: s.full_release, confirm: "confirm" in s })),
      source: board.source,
    });
  }

  return jsonError("not found", 404);
}

export { handle };
