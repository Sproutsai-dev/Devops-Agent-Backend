/**
 * A link to one chat, for reading only. Anyone who can sign in to the console can open it; without a session it answers 401.
 * It shows the chat up to the message it was shared at. A later message stays private until the link is updated.
 */
import { randomBytes } from "node:crypto";
import { find, patch, type Row } from "./db";
import { canAccessRun, globalStore, loadRun, type Principal, type Run } from "./engine/runtime";
import { redactSecrets } from "./redact";
import { getChat, type ChatMessage } from "./workspace";

const TOKEN = /^[A-Za-z0-9_-]{24}$/;

export type Share = { token: string; upto: string; at: string };

/** Make the link, or move an existing one to the newest message. Only who can open the chat can share it. */
export async function shareChat(principal: Principal, chatId: string): Promise<Share | null> {
  const found = await getChat(principal, chatId);
  if (!found) return null;
  const last = found.messages[found.messages.length - 1];
  if (!last) throw new Error("There is nothing to share in this chat yet.");
  const current = String((found.chat as unknown as Row).share_token || "");
  const share = { token: TOKEN.test(current) ? current : randomBytes(18).toString("base64url"), upto: last.id, at: new Date().toISOString() };
  await patch("chats", { id: chatId }, { share_token: share.token, share_upto: share.upto, shared_at: share.at, shared_by: principal.name });
  return share;
}

/** The old link stops working at once. Sharing again makes a new one. */
export async function stopSharing(principal: Principal, chatId: string) {
  if (!(await getChat(principal, chatId))) return false;
  await patch("chats", { id: chatId }, { share_token: null, share_upto: null, shared_at: null, shared_by: null });
  return true;
}

const clean = (value: unknown) => redactSecrets(String(value ?? ""));

/** Only what the page shows. The plan hash, the approval, the live record and who may act on it stay out. */
function runForReading(run: Run) {
  return {
    run_id: run.run_id,
    workflow: run.workflow,
    state: run.state,
    prompt: clean(run.prompt.split("\nAttached file:")[0]),
    report: run.report ? clean(run.report) : undefined,
    services: run.services,
    release: run.release ? { phase: run.release.phase } : undefined,
    plan: run.plan
      ? {
          steps: run.plan.steps.map((step) => ({
            id: step.id,
            tool: step.tool,
            tier: step.tier,
            job: step.job,
            status: step.status,
            summary: step.summary ? clean(step.summary) : undefined,
            command: step.command ? clean(step.command) : undefined,
            args: Object.fromEntries(Object.entries(step.args || {}).map(([name, value]) => [name, clean(value)])),
            diagnosis: Boolean(step.diagnosis),
          })),
        }
      : undefined,
  };
}

function messageForReading(message: ChatMessage) {
  const payload = message.payload || {};
  const file = payload.file as { name?: unknown } | undefined;
  return {
    id: message.id,
    role: message.role,
    content: clean(message.content),
    // An uploaded file is named, not handed out.
    payload: { run_id: payload.run_id, workflow: payload.workflow, state: payload.state, file_name: typeof file?.name === "string" ? file.name : undefined },
  };
}

export async function sharedChat(principal: Principal, token: string) {
  if (!TOKEN.test(token)) return null;
  const chat = (await find("chats", { share_token: token }, undefined, 1))[0];
  if (!chat) return null;
  const all = ((await find("messages", { chat_id: chat.id }, { created_at: 1 })) as ChatMessage[]).map((item) => ({
    ...item,
    payload: typeof item.payload === "string" ? (JSON.parse(item.payload) as Record<string, unknown>) : item.payload,
  }));
  // Without its last message the cut is not known, so nothing is shown instead of too much.
  const messages = all.slice(0, all.findIndex((item) => item.id === chat.share_upto) + 1);
  const ids = [...new Set(messages.map((item) => String(item.payload?.run_id || "")).filter(Boolean))];
  await Promise.all(ids.map((id) => loadRun(id)));
  const own = principal.role === "admin" || chat.owner_id === principal.userId;
  return {
    title: clean(chat.title),
    shared_by: String(chat.shared_by || ""),
    shared_at: String(chat.shared_at || ""),
    // Only for a person who can open the chat itself.
    chat_id: own ? String(chat.id) : undefined,
    messages: messages.map(messageForReading),
    runs: ids.map((id) => globalStore.runs[id]).filter(Boolean).map(runForReading),
  };
}

/** Who may open the report file of a run: an admin, who asked for it, and anyone signed in once the chat is shared up to that answer. */
export async function canOpenReport(principal: Principal, runId: string) {
  if (principal.role === "admin") return true;
  if (!runId) return false;
  await loadRun(runId);
  if (canAccessRun(globalStore.runs[runId], principal)) return true;
  for (const message of await find("messages", { "payload.run_id": runId })) {
    const chat = (await find("chats", { id: message.chat_id }, undefined, 1))[0];
    if (!chat?.share_token) continue;
    const upto = (await find("messages", { id: chat.share_upto }, undefined, 1))[0];
    if (upto && String(message.created_at) <= String(upto.created_at)) return true;
  }
  return false;
}
