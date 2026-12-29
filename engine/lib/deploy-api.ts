/**
 * The deploy API for another agent (the SDLC agent): one question in plain words, one deployment, one answer.
 *
 * POST /api/v1/deployments starts a deployment and answers when it has ended. GET /api/v1/deployments/{id} answers the
 * same body later. The question goes the same way as a chat message: Claude settles the pipeline from the similar ones
 * and their scripts, the backend authorizes every step, and the run is shown in a chat of the console.
 *
 * Only a deploy is accepted. Any other question is refused and runs nothing. A pipeline that is not a staging one waits
 * for an admin's approval, unless SDLC_PROD_DEPLOYS=direct.
 */
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { find, insert, patch } from "./db";
import { BackendUnavailable, decide, decideMode, type Decision } from "./decide";
import { DEPLOY_API_USER, globalStore, loadRun, runFromDecision, type Principal, type Run, type Step } from "./engine/runtime";
import { withTurn } from "./live";
import { redactSecrets } from "./redact";
import { addMessage, createChat, finishChatTurn } from "./workspace";

const NO_STORE = { "cache-control": "private, no-store" };
const COLLECTION = "deployments";
const MAX_QUERY = 2000;
const MAX_BODY = 32_000;
const MAX_LOG = 14_000;
export const DEFAULT_WAIT_SECONDS = 1800;
const MAX_WAIT_SECONDS = 3600;
const MAX_RUNNING = 5;
const DEPLOY_STEPS = new Set(["jenkins.set_tag", "jenkins.build", "obs.verify_release"]);
const RUNNING = new Set(["running", "aborting"]);
const HELD = new Set(["awaiting_approval", "awaiting_review"]);

/** starting: the plan is made and the run is being created. */
type Phase = "planning" | "starting" | "run" | "ended";
type Outcome = { status: "needs_input" | "rejected" | "failed"; message: string; options?: Option[]; suggestions?: string[]; type?: string };
type Option = { name: string; why: string; query: string };
export type Deployment = {
  id: string;
  request_id: string;
  query: string;
  chat_id: string;
  run_id: string;
  phase: Phase;
  /** The console process that works on it. Another process means the console restarted in the middle. */
  process: string;
  started_at: number;
  finished_at: number;
  /** Set when it ended before any run: more than one pipeline fits, or it is not a deploy. */
  outcome?: Outcome;
};

const shared = globalThis as unknown as { __deployApi?: { process: string; rows: Map<string, Deployment>; starting: Map<string, Promise<Deployment>>; refused: Map<string, number[]> } };
const state = (shared.__deployApi ??= { process: randomBytes(6).toString("hex"), rows: new Map(), starting: new Map(), refused: new Map() });

const text = (value: unknown, most: number) => redactSecrets(String(value ?? "")).slice(0, most);
const sameText = (a: string, b: string) => a.replace(/\s+/g, " ").trim().toLowerCase() === b.replace(/\s+/g, " ").trim().toLowerCase();
const iso = (at: number) => (at ? new Date(at).toISOString() : null);
const pause = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

function answer(body: Record<string, unknown>, status: number) {
  return Response.json(body, { status, headers: { ...NO_STORE, ...(status === 429 ? { "retry-after": "60" } : {}) } });
}

/** An error of the call itself. Nothing was started. */
function refuse(status: number, type: string, message: string) {
  return answer({ success: false, status: "rejected", error: { type, message } }, status);
}

function authorized(request: Request) {
  const expected = Buffer.from(createHash("sha256").update(process.env.SDLC_AGENT_TOKEN || "").digest("hex"));
  const given = (request.headers.get("authorization") || "").match(/^Bearer\s+(\S+)$/i)?.[1] || "";
  return timingSafeEqual(Buffer.from(createHash("sha256").update(given).digest("hex")), expected);
}

function tooManyWrongTokens(request: Request, wrong: boolean) {
  const from = request.headers.get("x-forwarded-for")?.split(",")[0].trim() || "local";
  const recent = (state.refused.get(from) || []).filter((at: number) => Date.now() - at < 10 * 60_000);
  if (wrong) recent.push(Date.now());
  if (state.refused.size > 500) state.refused.clear();
  state.refused.set(from, recent);
  return recent.length > 20;
}

// Records ---------------------------------------------------------------------------------------------------------

async function save(row: Deployment) {
  state.rows.set(row.id, row);
  if (state.rows.size > 500) for (const [id, old] of state.rows) if (state.rows.size > 400 && id !== row.id && ended(old)) state.rows.delete(id);
  const doc = { ...row };
  if (!(await patch(COLLECTION, { id: row.id }, doc))) await insert(COLLECTION, doc);
}

async function read(id: string): Promise<Deployment | null> {
  const known = state.rows.get(id);
  if (known) return known;
  const found = (await find(COLLECTION, { id }, undefined, 1))[0] as unknown as Deployment | undefined;
  if (found?.id) state.rows.set(id, found);
  return found?.id ? found : null;
}

const runOf = (row: Deployment): Run | undefined => (row.run_id ? globalStore.runs[row.run_id] : undefined);

const finishedAt = (runId: string) => (globalStore.events[runId] || []).filter((event) => event.type === "run.finished").at(-1)?.ts || 0;

/** The report is written a moment after the state changes, and the answer waits for it. */
function ended(row: Deployment) {
  if (row.phase === "ended") return true;
  if (row.phase !== "run") return row.process !== state.process;
  const run = runOf(row);
  if (!run) return true;
  if (RUNNING.has(run.state)) return row.process !== state.process && !run.release;
  if (HELD.has(run.state)) return false;
  return Boolean(run.report || finishedAt(row.run_id));
}

const held = (row: Deployment) => HELD.has(runOf(row)?.state || "");

// Starting --------------------------------------------------------------------------------------------------------

/** Why this decision is not a deploy the API may start, or null when it is one. */
export function notADeploy(decision: Decision): Outcome | null {
  const says = (decision.reply || decision.ask?.question || "").trim();
  if (decision.kind === "choice" && decision.choice && decision.intent === "deploy") return null;
  if (decision.kind === "plan" && decision.intent === "deploy" && decision.steps.some((step) => step.tool === "jenkins.build") && decision.steps.every((step) => DEPLOY_STEPS.has(step.tool))) return null;
  if (decision.intent === "deploy" && decision.kind === "reply") {
    return { status: "needs_input", type: "needs_more_detail", message: [decision.reply, decision.ask?.question].filter(Boolean).join(" ") || "Name the service or container and the environment.", suggestions: decision.ask?.suggestions || [] };
  }
  if (decision.intent === "release") return { status: "rejected", type: "not_allowed", message: "Patch releases, full releases and rollbacks are started in the console. This API deploys pipelines only. Nothing was started." };
  if (decision.kind === "refused") return { status: "rejected", type: "not_allowed", message: says || "That pipeline may not be deployed by the agent." };
  return { status: "rejected", type: "not_a_deploy", message: "The query is not an order to deploy, so nothing was started. Name the service, pipeline or container, for example: deploy sproutsbackend to staging." };
}

/** The same order again with this option in it, so the caller only has to send it. */
function optionsFor(query: string, choice: NonNullable<Decision["choice"]>): Option[] {
  return choice.options.slice(0, 12).map((option) => {
    const jobs = ((option as { extra?: { jobs?: string[] } }).extra?.jobs || []) as string[];
    const next = choice.kind === "jenkins_job" ? `deploy ${(jobs.length ? jobs : [option.name]).join(" and ")}` : choice.kind === "tag" ? (/^\S+$/.test(option.name) ? `${query} with tag ${option.name}` : "") : `${query} (${option.name})`;
    return { name: option.name, why: text(option.why, 300), query: next };
  });
}

async function begin(row: Deployment, principal: Principal, origin: string) {
  const chat = await createChat(principal, row.query);
  row.chat_id = chat.id;
  const questionId = await addMessage(chat.id, "user", row.query);
  await withTurn({ chat_id: chat.id, user_id: principal.userId }, async () => {
    const decision = await decide(principal, chat.id, row.query, row.id, { deploy_only: true, approve_production: (process.env.SDLC_PROD_DEPLOYS || "approval").trim().toLowerCase() !== "direct" });
    const outcome = notADeploy(decision);
    if (outcome) {
      row.outcome = outcome;
      await addMessage(chat.id, "assistant", outcome.message, { question_id: questionId }).catch(() => undefined);
      return;
    }
    // Written down first, so that after a restart it is known whether something can have started.
    row.phase = "starting";
    await save(row);
    const packed = await runFromDecision(decision, row.query, principal, origin);
    row.run_id = packed.run.run_id;
    row.phase = "run";
    await save(row).catch(() => undefined);
    if (decision.choice) row.outcome = { status: "needs_input", type: "needs_choice", message: [decision.choice.question, decision.choice.reason].filter(Boolean).join(" "), options: optionsFor(row.query, decision.choice) };
    await finishChatTurn(principal, chat, "", packed, questionId).catch(() => undefined);
  });
  if (row.outcome) Object.assign(row, { phase: "ended", finished_at: Date.now() });
  await save(row);
}

async function start(query: string, requestId: string, origin: string): Promise<Deployment> {
  const row: Deployment = {
    id: requestId ? `dep-${createHash("sha256").update(requestId).digest("hex").slice(0, 20)}` : `dep-${randomBytes(10).toString("hex")}`,
    request_id: requestId, query, chat_id: "", run_id: "", phase: "planning", process: state.process, started_at: Date.now(), finished_at: 0,
  };
  // Written down before anything runs: after a restart the same request_id must not deploy a second time.
  await insert(COLLECTION, { ...row });
  state.rows.set(row.id, row);
  const principal: Principal = { userId: DEPLOY_API_USER, role: "admin", name: "SDLC agent", email: "" };
  void begin(row, principal, origin).catch(async (err) => {
    if (row.run_id) {
      // The run is under way; only writing its chat or record failed.
      await save(row).catch(() => undefined);
      return;
    }
    const down = err instanceof BackendUnavailable;
    row.outcome = { status: "failed", type: down ? "backend_unavailable" : "not_started", message: `Nothing was started. ${text(err instanceof Error ? err.message : err, 300)}` };
    Object.assign(row, { phase: "ended", finished_at: Date.now() });
    await save(row).catch(() => undefined);
  });
  return row;
}

// Answers ---------------------------------------------------------------------------------------------------------

/** Every stack trace of a log: Python tracebacks, and "Error: ..." followed by "at ..." lines (Node, Java). */
export function stackTraces(log: string): string[] {
  const lines = log.split("\n");
  const found: string[] = [];
  for (let i = 0; i < lines.length && found.length < 5; i += 1) {
    let end = i;
    if (/Traceback \(most recent call last\)/.test(lines[i])) {
      end = i + 1;
      const lead = lines[i].slice(0, lines[i].indexOf("Traceback"));
      while (end < lines.length && end - i < 80 && (/^\s/.test(lines[end].slice(lead.length)) || !lines[end].trim())) end += 1;
      end += 1; // the line that names the error
    } else if (/^\s*at\s+\S/.test(lines[i + 1] || "") && lines[i].trim()) {
      end = i + 1;
      while (end < lines.length && end - i < 80 && /^\s*(?:at\s+\S|\.\.\. \d+ more|Caused by:)/.test(lines[end])) end += 1;
    }
    if (end > i) {
      found.push(lines.slice(i, end).join("\n").trim().slice(0, 6000));
      i = end - 1;
    }
  }
  return [...new Set(found)];
}

const STEP_NAMES: Record<string, string> = { "jenkins.set_tag": "set image tag", "jenkins.build": "deploy with Jenkins", "obs.verify_release": "check the service" };

function builtNumber(step: Step) {
  if (step.diagnosis) return step.diagnosis.build;
  const numbers = [...(step.summary || "").matchAll(/Build #?(\d+) (?:completed|failed|stopped|was)/g)];
  return numbers.length ? Number(numbers.at(-1)![1]) : null;
}

function pipelines(run: Run) {
  const steps = run.plan?.steps || [];
  return steps.filter((step) => step.tool === "jenkins.build").map((step) => ({
    job: step.job || "",
    service: step.args?.service || "",
    tag: step.args?.TAG || null,
    status: step.status === "succeeded" ? "success" : step.status === "failed" ? "failed" : step.status === "running" ? "running" : step.status === "skipped" ? "skipped" : "not_started",
    build_number: builtNumber(step),
    build_url: step.diagnosis?.url || null,
  }));
}

/** One entry for each thing that failed, with its log and stack traces. */
function failures(run: Run) {
  const steps = run.plan?.steps || [];
  const units = (run.release?.units || []).filter((unit) => unit.outcome && unit.outcome.state !== "running");
  const rows = steps.filter((step) => step.status === "failed" && !(step.tool === "obs.verify_release" && units.length)).map((step) => {
    const found = step.diagnosis;
    const log = text(step.console || step.error?.output || step.summary, MAX_LOG);
    return {
      step: STEP_NAMES[step.tool] || step.tool,
      job: step.job || null,
      service: step.args?.service || null,
      stage: found?.stage || null,
      build_number: found?.build ?? null,
      build_result: found?.result || null,
      build_url: found?.url || null,
      error: text(found?.error || step.error?.message || step.summary, 600),
      cause: text(found?.cause, 400) || null,
      fix: text(found?.fix, 400) || null,
      skipped_stages: found?.skipped || [],
      logs: log,
      stack_traces: stackTraces(log),
      rollback: null as null | { state: string; to_tag: string | null; detail: string | null },
    };
  });
  for (const { outcome } of units) {
    if (!outcome || outcome.state === "deploy_failed" || outcome.state === "not_deployed") continue;
    const log = text((run.kept_logs || {})[outcome.job] || outcome.excerpt, MAX_LOG);
    rows.push({
      step: "check the service",
      job: outcome.job,
      service: outcome.service,
      stage: null,
      build_number: null,
      build_result: null,
      build_url: null,
      error: text(outcome.error || outcome.detail || "The service is not running correctly after the deploy.", 600),
      cause: text(outcome.cause, 400) || null,
      fix: text(outcome.fix, 400) || null,
      skipped_stages: [],
      logs: log,
      stack_traces: stackTraces(log),
      rollback: { state: outcome.state, to_tag: outcome.previous?.tag || null, detail: text(outcome.detail, 400) || null },
    });
  }
  return rows;
}

function common(row: Deployment, run: Run | undefined, origin: string) {
  const jobs = (run?.plan?.steps || []).filter((step) => step.tool === "jenkins.build").map((step) => step.job || "");
  const finished = row.finished_at || 0;
  return {
    deployment_id: row.id,
    request_id: row.request_id || null,
    query: text(row.query, MAX_QUERY),
    environment: !jobs.length ? null : jobs.every((job) => /prod/i.test(job)) ? "production" : jobs.some((job) => /prod/i.test(job)) ? "mixed" : jobs.every((job) => /staging|dev/i.test(job)) ? "staging" : "other",
    services: run?.services || [],
    pipelines: run ? pipelines(run) : [],
    steps: (run?.plan?.steps || []).map((step) => ({ id: step.id, name: STEP_NAMES[step.tool] || step.tool, job: step.job || null, status: step.status || "not_started", summary: text((step.summary || "").split("\n")[0], 500) })),
    started_at: iso(row.started_at),
    finished_at: iso(finished),
    duration_seconds: finished ? Math.round((finished - row.started_at) / 1000) : null,
    run_id: row.run_id || null,
    console_url: row.chat_id && origin ? `${origin}/chats/${row.chat_id}` : null,
    // The API is served by the backend; its public address can differ from the console's.
    status_url: `${(process.env.API_PUBLIC_URL || origin).replace(/\/$/, "")}/api/v1/deployments/${row.id}`,
  };
}

/** The answer for a deployment as it is now, and its HTTP status. */
export function describe(row: Deployment, origin = ""): { status: number; body: Record<string, unknown> } {
  const run = runOf(row);
  const base = common(row, run, origin);
  const done = (status: number, name: string, message: string, more: Record<string, unknown> = {}) => ({ status, body: { success: name === "success", status: name, message, ...base, ...more } });

  if (row.outcome) {
    const { status, message, options = [], suggestions = [], type = "failed" } = row.outcome;
    const said = text(message, 2000);
    if (status === "needs_input") return done(409, "needs_input", said, { error: { type, message: said }, options, suggestions });
    if (status === "rejected") return done(422, "rejected", said, { error: { type, message: said } });
    return done(503, "failed", said, { error: { type, message: said } });
  }
  if (!ended(row)) {
    if (run?.state === "awaiting_approval") return done(202, "awaiting_approval", "An admin has to approve this deploy in the console. It starts after that.");
    if (run?.state === "awaiting_review") return done(202, "awaiting_review", "The plan needs a person's review in the console before it can start.");
    return done(202, "running", row.phase === "planning" ? "Working out which pipeline to run." : "The deployment is running.");
  }
  if (!run || RUNNING.has(run.state) || row.phase === "planning" || row.phase === "starting") {
    const lost = row.phase === "planning" ? "The console restarted before the deploy started, so nothing was started. Send it again with a new request_id." : "The console restarted while this deploy was running, so its result is not known. Check the build in Jenkins before deploying again.";
    return done(424, "failed", lost, { error: { type: "interrupted", message: lost }, failures: [] });
  }
  if (run.state === "succeeded" && run.shadow) return done(503, "failed", "Changes are switched off in the console, so nothing was deployed.", { error: { type: "writes_disabled", message: "Changes are switched off in the console." } });
  const names = pipelines(run).filter((item) => item.status === "success").map((item) => item.job);
  // "Succeeded" alone is not enough: an answer without a build (already handled, nothing to run) deployed nothing.
  if (run.state === "succeeded" && names.length) return done(200, "success", `Deployed with ${names.join(", ")}.`, { report: text(run.report, 8000) });
  if (run.state === "awaiting_input" || run.state === "awaiting_choice") {
    const said = text(run.ask?.question || run.report || "More detail is needed.", 2000);
    return done(409, "needs_input", said, { error: { type: "needs_more_detail", message: said }, options: [], suggestions: run.ask?.suggestions || [] });
  }
  const failed = failures(run);
  const first = failed[0];
  if (run.state === "cancelled") return done(424, "failed", "An admin rejected this deploy, so nothing was started.", { error: { type: "rejected_by_admin", message: "An admin rejected this deploy in the console." }, failures: [] });
  const type = run.state === "aborted" ? "aborted" : !run.plan?.steps.length || !run.plan.steps.some((step) => step.status) ? "not_started" : first?.rollback ? "service_failed" : first?.step === STEP_NAMES["obs.verify_release"] ? "check_failed" : "deploy_failed";
  const why = first ? `${first.job || first.service || first.step}: ${first.error}` : text((run.report || "The deployment did not finish.").split("\n")[0], 600);
  return done(424, "failed", why, {
    error: { type, message: first?.error || why, step: first?.step || null, job: first?.job || null, stage: first?.stage || null, cause: first?.cause || null, fix: first?.fix || null },
    failures: failed,
    report: text(run.report, 8000),
  });
}

async function wait(row: Deployment, seconds: number, signal: AbortSignal | undefined, throughApproval: boolean) {
  const until = Date.now() + seconds * 1000;
  while (Date.now() < until && !signal?.aborted) {
    if (ended(row) || (held(row) && !throughApproval)) break;
    await pause(500);
  }
  await close(row);
}

async function close(row: Deployment) {
  const run = runOf(row);
  if (row.phase !== "run" || !run || RUNNING.has(run.state) || !ended(row)) return;
  Object.assign(row, { phase: "ended", finished_at: finishedAt(row.run_id) || Date.now() });
  await save(row).catch(() => undefined);
}

function seconds(value: unknown, fallback: number) {
  if (value === undefined || value === null || value === "") return fallback;
  const wanted = Number(value);
  return Number.isFinite(wanted) && wanted >= 0 ? Math.min(MAX_WAIT_SECONDS, wanted) : null;
}

/** POST /deployments and GET /deployments/{id}. `ready` loads the settings and the stored runs. */
export async function handleDeployments(request: Request, joined: string, origin: string, ready: () => Promise<void>): Promise<Response> {
  if ((process.env.SDLC_AGENT_TOKEN || "").length < 24) return refuse(503, "not_configured", "The deploy API is off. Set SDLC_AGENT_TOKEN (at least 24 characters) for the console and start it again.");
  if (tooManyWrongTokens(request, false)) return refuse(429, "too_many_requests", "Too many calls with a wrong token. Wait ten minutes.");
  if (!authorized(request)) {
    tooManyWrongTokens(request, true);
    return refuse(401, "unauthorized", "Send the header Authorization: Bearer <SDLC_AGENT_TOKEN>.");
  }
  const id = joined.match(/^deployments\/(dep-[a-f0-9]{20})$/)?.[1] || "";

  if (id && request.method === "GET") {
    const limit = seconds(new URL(request.url).searchParams.get("wait_seconds"), 0);
    if (limit === null) return refuse(400, "bad_request", "wait_seconds must be a number of seconds, 0 to 3600.");
    await ready();
    let row: Deployment | null;
    try {
      row = await read(id);
    } catch {
      return refuse(503, "store_unavailable", "The database did not answer. Try again.");
    }
    if (!row) return refuse(404, "not_found", "No deployment has this id.");
    if (row.run_id && !runOf(row) && !(await loadRun(row.run_id))) return refuse(503, "store_unavailable", "The run of this deployment could not be read. Try again.");
    await wait(row, limit, request.signal, true);
    const shown = describe(row, origin);
    return answer(shown.body, shown.status);
  }
  if (joined !== "deployments" || request.method !== "POST") return refuse(joined === "deployments" || id ? 405 : 404, "not_found", "Use POST /api/v1/deployments or GET /api/v1/deployments/{deployment_id}.");

  const raw = await request.text().catch(() => "");
  if (raw.length > MAX_BODY) return refuse(413, "bad_request", "The body is too large.");
  let body: Record<string, unknown>;
  try {
    body = JSON.parse(raw) as Record<string, unknown>;
    if (!body || typeof body !== "object" || Array.isArray(body)) throw new Error("not an object");
  } catch {
    return refuse(400, "bad_request", 'The body must be JSON, for example {"query": "deploy sproutsbackend to staging"}.');
  }
  const query = typeof body.query === "string" ? body.query.trim() : "";
  if (!query) return refuse(400, "bad_request", "query is required: say what to deploy and where.");
  if (query.length > MAX_QUERY) return refuse(400, "bad_request", `query may have at most ${MAX_QUERY} characters.`);
  const requestId = body.request_id === undefined || body.request_id === null ? "" : String(body.request_id).trim();
  if (requestId && !/^[\w.:/-]{1,200}$/.test(requestId)) return refuse(400, "bad_request", "request_id may have letters, digits and . : / _ - (at most 200).");
  const limit = seconds(body.wait_seconds, DEFAULT_WAIT_SECONDS);
  if (limit === null) return refuse(400, "bad_request", "wait_seconds must be a number of seconds, 0 to 3600.");
  if (!decideMode()) return refuse(503, "not_configured", "The decision service is switched off (DECIDE_MODE=off), so nothing can be deployed.");

  await ready();
  if (globalStore.killSwitch || !globalStore.liveWrites) return refuse(503, "writes_disabled", "Changes are switched off in the console, so nothing was started.");

  let row: Deployment;
  try {
    // The same order twice: by its request_id, or, without one, while the first is still under way.
    const key = requestId ? `id:${requestId}` : `query:${query.replace(/\s+/g, " ").toLowerCase()}`;
    let starting = state.starting.get(key);
    if (!starting) {
      starting = (async (): Promise<Deployment> => {
        const again = requestId
          ? await read(`dep-${createHash("sha256").update(requestId).digest("hex").slice(0, 20)}`)
          : [...state.rows.values()].find((item) => !item.request_id && sameText(item.query, query) && !ended(item)) || null;
        if (again) return again;
        if ([...state.rows.values()].filter((item) => !ended(item) && !held(item)).length >= MAX_RUNNING) throw Object.assign(new Error("busy"), { busy: true });
        return start(query, requestId, origin);
      })();
      state.starting.set(key, starting);
      void starting.catch(() => undefined).finally(() => state.starting.delete(key));
    }
    row = await starting;
  } catch (err) {
    if ((err as { busy?: boolean }).busy) return refuse(429, "too_many_requests", `${MAX_RUNNING} deployments are running. Try again when one has ended.`);
    return refuse(503, "store_unavailable", "The database did not answer, so nothing was started. Try again.");
  }
  if (requestId && !sameText(row.query, query)) return refuse(409, "request_id_used", "This request_id was already used for another query. Nothing was started.");
  if (row.run_id && !runOf(row)) await loadRun(row.run_id);
  await wait(row, limit, request.signal, false);
  const shown = describe(row, origin);
  return answer(shown.body, shown.status);
}
