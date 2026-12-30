import { turnBecame, turnStopped, unlessStopped, withTurn } from "./live";
import { randomBytes } from "node:crypto";
import { consumerUseChip, machinePhrase, workflowTitle } from "./labels";
import { find, insert, patch, put, remove } from "./db";
import { saveDurably } from "./durable-save.js";
import type { Principal } from "./engine/runtime";

export type Project = { id: string; name: string; owner_id: string; created_at?: string };
export type Chat = {
  id: string;
  project_id: string;
  owner_id: string;
  title: string;
  report: string | null;
  run_id: string | null;
  created_at?: string;
};
export type ChatMessage = {
  id: string;
  chat_id: string;
  role: "user" | "assistant";
  content: string;
  payload: Record<string, unknown> | null;
};

function id(prefix: string) {
  return `${prefix}-${randomBytes(5).toString("hex")}`;
}

/** Admins see every project and chat. Every other role sees only rows they own. */
function canSee(principal: Principal, ownerId: string) {
  return principal.role === "admin" || ownerId === principal.userId;
}

export async function chatAccess(principal: Principal, chatId: string): Promise<"missing" | "forbidden" | "ok"> {
  const rows = await find("chats", { id: chatId });
  if (!rows[0]) return "missing";
  if (!canSee(principal, String(rows[0].owner_id || ""))) return "forbidden";
  return "ok";
}

/** Empty starter projects from the first boot. Real projects and any project that has a chat stay. */
const DUMMY_PROJECTS = ["Sprouts frontend", "NLP services", "Candidate platform"];
const seedLock = globalThis as unknown as { __workspaceSeed?: Promise<void> };

/** Keep the operator's projects. Drop empty starter rows that were inserted on first boot. */
export function ensureWorkspace(principal: Principal) {
  seedLock.__workspaceSeed ??= dropEmptyDummyProjects(principal).catch((error: unknown) => {
    seedLock.__workspaceSeed = undefined;
    throw error;
  });
  return seedLock.__workspaceSeed;
}

async function dropEmptyDummyProjects(principal: Principal) {
  const projects = await listProjects(principal);
  for (const project of projects) {
    if (!DUMMY_PROJECTS.includes(project.name)) continue;
    const chats = await find("chats", { project_id: project.id });
    if (chats.length) continue;
    await deleteProject(principal, project.id);
  }
}

export async function listProjects(principal: Principal): Promise<Project[]> {
  if (principal.role === "admin") {
    return (await find("projects", {}, { created_at: -1 })) as Project[];
  }
  return (await find("projects", { owner_id: principal.userId }, { created_at: -1 })) as Project[];
}

export async function createProject(principal: Principal, name: string): Promise<Project> {
  const row: Project = { id: id("prj"), name: name.trim() || "Untitled project", owner_id: principal.userId };
  await insert("projects", { id: row.id, name: row.name, owner_id: row.owner_id });
  const { storeUpsert } = await import("./core.js");
  await storeUpsert("projects", row.id, row).catch(() => undefined);
  return row;
}

export async function renameProject(principal: Principal, projectId: string, name: string) {
  const project = await getProject(principal, projectId);
  if (!project) return null;
  const next = name.trim();
  if (!next) throw new Error("name required");
  await patch("projects", { id: projectId }, { name: next });
  const saved = { ...project, name: next };
  const { storeUpsert } = await import("./core.js");
  await storeUpsert("projects", projectId, saved).catch(() => undefined);
  return saved;
}

/** Removes the project and every chat and message that belongs to it. */
export async function deleteProject(principal: Principal, projectId: string) {
  const project = await getProject(principal, projectId);
  if (!project) return false;
  const chats = await find("chats", { project_id: projectId });
  const chatIds = chats.map((chat) => String(chat.id));
  if (chatIds.length) {
    await remove("messages", { chat_id: { $in: chatIds } });
    await remove("chats", { project_id: projectId });
  }
  await remove("projects", { id: projectId });
  const { storeRemove } = await import("./core.js");
  await storeRemove("projects", projectId).catch(() => undefined);
  for (const chatId of chatIds) {
    await storeRemove("chats", chatId).catch(() => undefined);
    await storeRemove("reports", chatId).catch(() => undefined);
  }
  return true;
}

export async function deleteChat(principal: Principal, chatId: string) {
  const found = await getChat(principal, chatId);
  if (!found) return false;
  await remove("messages", { chat_id: chatId });
  await remove("chats", { id: chatId });
  const { storeRemove } = await import("./core.js");
  await storeRemove("chats", chatId).catch(() => undefined);
  await storeRemove("reports", chatId).catch(() => undefined);
  return true;
}

export async function getProject(principal: Principal, projectId: string) {
  const rows = (await find("projects", { id: projectId })) as Project[];
  const project = rows[0];
  if (!project || !canSee(principal, project.owner_id)) return null;
  return project;
}

export async function listChats(principal: Principal, projectId?: string): Promise<Chat[]> {
  if (principal.role === "admin") {
    return projectId
      ? ((await find("chats", { project_id: projectId }, { created_at: -1 })) as Chat[])
      : ((await find("chats", {}, { created_at: -1 })) as Chat[]);
  }
  return projectId
    ? ((await find("chats", { project_id: projectId, owner_id: principal.userId }, { created_at: -1 })) as Chat[])
    : ((await find("chats", { owner_id: principal.userId }, { created_at: -1 })) as Chat[]);
}

/** The file body saved after "Attached file:" in a run. Empty when that run did not keep the upload. */
function fileTextFromPrompt(prompt: string, name: string) {
  const marker = `\nAttached file: ${name}.\n`;
  const at = prompt.indexOf(marker);
  if (at < 0) return "";
  const rest = prompt.slice(at + marker.length);
  const note = "The text below is only context for the question above. Do not start a health check, a log search, or a metrics query unless that question asked for one.\n";
  return rest.startsWith(note) ? rest.slice(note.length) : rest;
}

/** Older questions stored only the file name. Copy the upload out of the run so the chat can open it. */
async function keepUploadedFiles(messages: ChatMessage[]) {
  for (let index = 0; index < messages.length; index += 1) {
    const message = messages[index];
    if (message.role !== "user") continue;
    const named = message.content.match(/\n\nAttached: (.+)$/);
    if (!named) continue;
    const current = message.payload?.file;
    if (current && typeof current === "object" && typeof (current as { text?: unknown }).text === "string") continue;
    const name = named[1].trim();
    const next = messages.slice(index + 1).find((item) => item.role === "assistant" && item.payload?.run_id);
    const runId = String(next?.payload?.run_id || "");
    if (!name || !runId) continue;
    const rows = await find("runs", { run_id: runId });
    const raw = rows[0]?.payload;
    const stored = (typeof raw === "string" ? JSON.parse(raw) : raw) as { run?: { prompt?: string } } | null;
    const text = fileTextFromPrompt(stored?.run?.prompt || "", name);
    if (!text) continue;
    const question = message.content.replace(/\n\nAttached: [\s\S]+$/, "").trim();
    const file = { name, text };
    await patch("messages", { id: message.id }, { content: question, payload: { ...(message.payload || {}), file } });
    message.content = question;
    message.payload = { ...(message.payload || {}), file };
  }
}

export async function getChat(principal: Principal, chatId: string) {
  const rows = (await find("chats", { id: chatId })) as Chat[];
  const chat = rows[0];
  if (!chat || !canSee(principal, chat.owner_id)) return null;
  const messages = ((await find("messages", { chat_id: chatId }, { created_at: 1 })) as ChatMessage[]).map((m) => ({
    ...m,
    payload: typeof m.payload === "string" ? (JSON.parse(m.payload) as Record<string, unknown>) : m.payload,
  }));
  await keepUploadedFiles(messages);
  return { chat, messages };
}

export async function ensureDefaultProject(principal: Principal) {
  const existing = await listProjects(principal);
  // Investigations without a project land on the backend workstream, not whichever row was inserted last.
  const preferred = existing.find((project) => project.name === "Sprouts backend");
  if (preferred) return preferred;
  if (existing[0]) return existing[0];
  return createProject(principal, "Sprouts backend");
}

/** The chat name is the question itself, cut at the first sentence. */
export function chatTitleFromQuestion(content: string) {
  const cleaned = content.replace(/\s+/g, " ").trim();
  if (!cleaned) return "New chat";
  const sentence = cleaned.split(/(?<=[?.!])\s/)[0] || cleaned;
  return sentence.slice(0, 72);
}

export async function createChat(principal: Principal, title: string, projectId?: string) {
  const project = projectId ? await getProject(principal, projectId) : await ensureDefaultProject(principal);
  if (!project) throw new Error("missing project");
  const chat: Chat = {
    id: id("chat"),
    project_id: project.id,
    owner_id: principal.userId,
    title: chatTitleFromQuestion(title),
    report: null,
    run_id: null,
  };
  await insert("chats", {
    id: chat.id,
    project_id: chat.project_id,
    owner_id: chat.owner_id,
    title: chat.title,
    report: null,
    run_id: null,
  });
  const { storeUpsert } = await import("./core.js");
  await storeUpsert("chats", chat.id, chat).catch(() => undefined);
  return chat;
}

export async function addMessage(
  chatId: string,
  role: "user" | "assistant",
  content: string,
  payload?: Record<string, unknown>,
) {
  const mid = id("msg");
  await insert("messages", { id: mid, chat_id: chatId, role, content, payload: payload || {} });
  const { storeUpsert } = await import("./core.js");
  await storeUpsert("messages", mid, { id: mid, chat_id: chatId, role, content, payload: payload || {} }).catch(() => undefined);
  if (role === "assistant") {
    await storeUpsert("responses", mid, { id: mid, chat_id: chatId, content, payload: payload || {} }).catch(() => undefined);
  } else {
    await storeUpsert("questions", mid, { id: mid, chat_id: chatId, content }).catch(() => undefined);
  }
  return mid;
}

export async function attachRun(chatId: string, runId: string, report?: string) {
  const current = (await find("chats", { id: chatId }))[0];
  await patch("chats", { id: chatId }, { run_id: runId, report: report || current?.report || null });
  // The health reading is taken from the health endpoint when the chat opens. It is not stored as a Mongo report.
}

export async function storeChatReport(chatId: string, report: string) {
  await patch("chats", { id: chatId }, { report });
}

/** Investigation reports stay on the chat that started the run. */
export async function storeReportByRun(runId: string, report: string) {
  // Not awaited: a slow iDrive must not hold back the answer in the chat.
  void saveReportDocument(runId).catch(() => undefined);
  await saveDurably(`chat-report:${runId}`, () => patch("chats", { run_id: runId }, { report }));
}

/** The finished run's report as a document in iDrive. The chat keeps its own text in Mongo. */
async function saveReportDocument(runId: string) {
  const { globalStore, reportDocument } = await import("./engine/runtime");
  const run = globalStore.runs[runId];
  if (!run?.report) return;
  const { redactSecrets } = await import("./redact");
  const { stripRichMarker } = await import("./report-text");
  const file = reportDocument(run);
  const doc = {
    id: file.filename,
    filename: file.filename,
    kind: "report",
    content_type: "text/markdown; charset=utf-8",
    content_b64: Buffer.from(redactSecrets(stripRichMarker(file.content)), "utf8").toString("base64"),
    run_id: runId,
  };
  await saveDurably(`report-file:${file.filename}`, () => put("reports", { id: doc.id }, doc));
}

/** Write this run's answer onto its own message, so a later question cannot replace it. */
export async function saveTurnAnswer(runId: string, content: string, report: string, state: string, steps = 0) {
  await saveDurably(`turn-answer:${runId}`, async () => {
    const rows = await find("messages", { role: "assistant", "payload.run_id": runId }, { created_at: -1 }, 1);
    const target = rows[0];
    if (!target) return;
    const payload: Record<string, unknown> = { ...((target.payload as Record<string, unknown>) || {}), report, state };
    // The plan may have grown while it ran.
    if (steps && Array.isArray(payload.chips)) payload.chips = payload.chips.map((chip) => (/^Plan: \d+ steps?$/.test(String(chip)) ? `Plan: ${steps} step${steps === 1 ? "" : "s"}` : chip));
    await patch("messages", { id: target.id }, { content, payload });
  });
}

export async function getChatByRun(principal: Principal, runId: string) {
  const rows = (await find("chats", { run_id: runId }, { created_at: -1 }, 1)) as Chat[];
  const chat = rows[0];
  if (!chat || !canSee(principal, chat.owner_id)) return null;
  return chat;
}

export type AttachedFile = { name: string; text: string };

/** Turn an uploaded file into the facts the planner is allowed to act on. The chat stores the file beside the question. */
export function promptFromAttachment(content: string, attachment?: AttachedFile) {
  const question = content.trim();
  if (!attachment?.text?.trim()) return { shown: question, prompt: question, note: "", file: undefined as AttachedFile | undefined };
  // Keep the run prompt bounded. The message keeps the same excerpt so the chat can open it later.
  const excerpt = attachment.text.replace(/\u0000/g, "").slice(0, 12000);
  const name = attachment.name.slice(0, 180) || "upload.txt";
  // The question stays first. The file is context and must not become its own operation.
  const lead = question || `Explain ${name}.`;
  const note = `I read ${name}.`;
  const prompt = [
    lead,
    `Attached file: ${name}.`,
    "The text below is only context for the question above. Do not start a health check, a log search, or a metrics query unless that question asked for one.",
    excerpt,
  ].join("\n");
  return { shown: lead, prompt, note, file: { name, text: excerpt } };
}

/** Create or continue a chat, start the run, and store the investigation report on that chat. */
export async function startChatTurn(
  principal: Principal,
  content: string,
  opts: { projectId?: string; chatId?: string; origin?: string; attachment?: AttachedFile; /** Made by the page, so it can follow this message while it is worked on. */ turnId?: string } = {},
) {
  const { startPrompt } = await import("./engine/runtime");
  const brief = promptFromAttachment(content, opts.attachment);
  let chat: Chat;
  if (opts.chatId) {
    const found = await getChat(principal, opts.chatId);
    if (!found) throw new Error("missing chat");
    chat = found.chat;
  } else {
    chat = await createChat(principal, brief.shown, opts.projectId);
  }
  // The question text stays the sentence. The file itself is stored on the message so the chat can open it.
  const questionId = await addMessage(chat.id, "user", brief.shown, brief.file ? { file: brief.file } : undefined);
  return withTurn({ id: opts.turnId, chat_id: chat.id, user_id: principal.userId }, () =>
    answerTurn(principal, chat, brief.note || "", brief.prompt, () => startPrompt(brief.prompt, principal, opts.origin || "", chat.id, `${chat.id}:${Date.now()}`), questionId),
  );
}

type Packed = Awaited<ReturnType<typeof import("./engine/runtime").startPrompt>>;

/** Plan one message and save its answer, unless the person stops it first. */
async function answerTurn(principal: Principal, chat: Chat, note: string, prompt: string, plan: () => Promise<Packed>, questionId = "") {
  const { abortIfOpen, pack, stoppedReply } = await import("./engine/runtime");
  const work = plan();
  const packed = await unlessStopped(work);
  if (!packed) {
    // The planning ends at its next check. A run it had already made by then is aborted.
    void work.then((late) => abortIfOpen(late.run.run_id, principal)).catch(() => undefined);
    return finishChatTurn(principal, chat, "", await stoppedReply(prompt, principal, chat.id), questionId);
  }
  turnBecame(packed.run.run_id);
  const done = await finishChatTurn(principal, chat, note, packed, questionId);
  if (!turnStopped()) return done;
  await abortIfOpen(packed.run.run_id, principal);
  return { ...done, ...pack(packed.run.run_id) };
}

/** The person answered a choice card. The next decision becomes the next assistant message. */
export async function answerChatChoice(principal: Principal, chatId: string, choiceId: string, optionIds: string[], origin = "", turnId = "") {
  const found = await getChat(principal, chatId);
  if (!found) throw new Error("missing chat");
  const { answerChoice } = await import("./engine/runtime");
  return withTurn({ id: turnId, chat_id: chatId, user_id: principal.userId }, () => answerTurn(principal, found.chat, "", found.chat.title, () => answerChoice(principal, chatId, choiceId, optionIds, origin)));
}

export async function finishChatTurn(
  principal: Principal,
  chat: Chat,
  note: string,
  packed: Awaited<ReturnType<typeof import("./engine/runtime").startPrompt>>,
  /** The message this answers. Not known when a choice card was answered. */
  questionId = "",
) {
  const brief = { note };
  const run = packed.run;
  // The running container is mentioned only when the plan actually reads it.
  const consumerSteps = run.plan?.steps || [];
  const consumerMachine = consumerSteps.find((step) => step.args?.machine)?.args?.machine || "";
  const usesContainer = consumerSteps.some((step) => step.tool === "vm.inspect" || step.tool === "vm.clone");
  const writeStep = consumerSteps.find((step) => step.tool === "vm.ssh" && step.tier === "T1");
  const writeCommand = writeStep?.args?.command || "";
  const writeWhere = writeStep?.args?.machine || "";
  const deploys = (run.plan?.steps || []).filter((step) => step.tool === "jenkins.build" && step.job);
  const deployJob = deploys[0]?.job || "";
  const deploying = deploys.map((step) => `${step.args?.service || run.services[0] || "the service"} with ${step.job!.split("/").pop()}`);
  const onServer = Boolean(run.services[0]) && consumerSteps.some((step) => step.args?.machine === run.services[0]);
  const steps = `${consumerSteps.length} step${consumerSteps.length === 1 ? "" : "s"}`;
  const changes = consumerSteps.some((step) => step.tier !== "T0");
  const conversational = (run.workflow === "reply" || run.workflow === "ssh" || run.workflow === "choice") && !writeCommand;
  const chips = conversational
    ? []
    : [
    `Company: SproutsAI`,
    `Title: ${workflowTitle(run.workflow, run.plan?.steps)}`,
    `${onServer ? "Server" : run.services.length > 1 ? "Services" : "Service"}: ${run.services.join(", ") || "not named"}`,
    run.workflow === "investigate"
      ? "Sources: only what the question asked for"
      : run.workflow === "container_control"
        ? consumerUseChip(consumerMachine, false)
      : run.workflow === "consumer_create"
        ? consumerUseChip(consumerMachine, usesContainer)
      : run.gate
        ? `Gate: ${run.gate}`
        : `State: ${run.state}`,
    run.plan ? `Plan: ${steps}` : "",
  ].filter(Boolean);
  const assistant = brief.note
    ? `${brief.note} ${
        run.state === "awaiting_approval"
          ? `Next step is ${run.workflow.replaceAll("_", " ")} on ${run.services.join(", ")}. Nothing runs until you approve it.`
          : `Next step is ${run.workflow.replaceAll("_", " ")} on ${run.services.join(", ")}. The report below is that check.`
      }`
    : run.workflow === "choice"
      ? run.report || "Which one do you mean?"
    : run.workflow === "fix"
      ? run.remediation?.title?.startsWith("Goal:")
        ? "The agent team is working toward this goal. The orchestrator assigns research, build and review; every change waits for an admin."
        : "Investigating the last failure. Each round, what it found, and each command it ran appear below."
    : run.workflow === "reply"
      ? run.report || "I need a little more to answer that. Tell me the service, server or time you mean."
    : run.plan?.steps.find((step) => step.tool === "plan.hold")
      ? run.plan.steps.find((step) => step.tool === "plan.hold")?.args?.message ||
        "That staging deploy did not start."
      : deployJob && run.state !== "awaiting_approval"
      ? `Deploying ${deploying.length > 1 ? `${deploying.slice(0, -1).join(", ")} and ${deploying.at(-1)}` : deploying[0]}.`
      : run.workflow === "consumer_create"
      ? usesContainer
        ? `A new consumer on the ${machinePhrase(consumerMachine)} uses the container already running there. Logs are not part of this plan.`
        : `A new consumer on the ${machinePhrase(consumerMachine)} uses the run commands from its Jenkins pipeline.`
      : writeCommand && run.state === "awaiting_approval"
      ? `The command on ${machinePhrase(writeWhere)} needs an admin. An email and a notification were sent. Nothing runs until an admin approves it.`
      : writeCommand && principal.role === "admin"
      ? `Running the command on ${machinePhrase(writeWhere)}.`
      : run.state === "awaiting_review"
      ? `I planned this, but I am not sure enough of every part to send it for approval. Review the parts I marked below.`
      : run.state === "awaiting_approval"
      ? `Here's a draft plan for ${run.workflow.replaceAll("_", " ")} on ${run.services.join(", ")}. Nothing runs until you approve it.`
      : run.workflow === "ssh"
        ? ""
      : run.workflow === "question"
        ? "Reading only what you asked. No deploy is included."
      : run.workflow === "container_control"
        ? `Changing the containers you named on the ${machinePhrase(consumerMachine)}. Health, logs, and metrics are not part of this.`
      : run.state === "running"
        ? changes
          ? `The plan has ${steps}${run.services[0] ? ` for ${run.services.join(", ")}` : ""} and is running now. Each step is shown live below, and the report follows when it is done.`
          : `Checking ${run.services[0] || "what you asked"} in ${steps}. Each step is shown live below, and the report follows when it is done.`
        : `I checked ${run.services[0] || "the service"}. The investigation report below walks through each step and what it found.`;
  await addMessage(chat.id, "assistant", assistant, {
    chips,
    run_id: run.run_id,
    ...(questionId ? { question_id: questionId } : {}),
    workflow: run.workflow,
    service: run.services[0],
    state: run.state,
    gate: run.gate,
    company: "SproutsAI",
    ...(run.choice ? { choice: run.choice } : {}),
    ...(run.confidence?.length ? { confidence: run.confidence } : {}),
  });
  await attachRun(chat.id, run.run_id, run.report);
  // The decision service keeps the chat's last turns, so "it" and "again" resolve against them.
  const { recordTurn } = await import("./decide");
  await recordTurn(principal, chat.id, "assistant", assistant.slice(0, 2000), run.run_id);
  const latest = await getChat(principal, chat.id);
  return { chat: latest?.chat || chat, messages: latest?.messages || [], ...packed };
}
