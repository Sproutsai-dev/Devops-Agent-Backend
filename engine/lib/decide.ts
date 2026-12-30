/**
 * Client for the backend decision service. The backend decides what a question means, scores
 * every target, and authorizes each step. The console asks it before planning and before each step.
 *
 * DECIDE_MODE=on (default) routes every chat question through the backend.
 * DECIDE_MODE=off keeps the older in-process planner, with writes removed.
 */
import type { CloudAnswer } from "./audit/backend-clouds";
import { backendAs } from "./core.js";
import type { Principal } from "./engine/runtime";

export type DecisionStep = {
  id: number;
  tool: string;
  tier: "T0" | "T1" | "T2" | "T3";
  job?: string;
  args?: Record<string, string>;
  confidence?: number;
};

export type ChoiceOption = { id: string; name: string; score: number; why: string; extra?: Record<string, unknown>; /** Ticked when the card opens. */ checked?: boolean };

export type Choice = {
  choice_id: string;
  kind: string;
  question: string;
  reason: string;
  options: ChoiceOption[];
  /** The person may pick several options and submit them together. */
  multi?: boolean;
};

export type Resolution = {
  kind: string;
  outcome: "pick" | "ask" | "none";
  confidence: number;
  rule: string;
  chosen: { name: string; score: number; why: string } | null;
  candidates: { name: string; score: number; why: string }[];
  filtered_out: { name: string; reason: string }[];
  reason: string;
};

export type Decision = {
  id: string;
  chat_id: string;
  kind: "plan" | "choice" | "reply" | "delegate" | "refused" | "remediate";
  status: string;
  intent: string;
  confidence: number;
  steps: DecisionStep[];
  plan_hash: string;
  needs_approval: boolean;
  choice: Choice | null;
  reply: string;
  constraints: Record<string, unknown> & { allowed_tools?: string[]; allowed_jobs?: string[]; machine?: string; writes?: boolean; service?: string; /** Every service of a release that names several, and the tag asked for each. */ services?: string[]; tags?: Record<string, string>; steps?: DecisionStep[] };
  workflow: string;
  resolutions: Resolution[];
  slots: Record<string, unknown>;
  /** Set when nothing matched or the question was too vague: one question back to the person, with clickable names. */
  ask?: { question: string; suggestions?: string[] } | null;
  /** "Explain X and then deploy Y": the order part, offered as its own plan. */
  next_order?: string;
  remediation_id?: string;
  remediation?: Remediation;
  /** Who planned it: Claude from the live snapshot, the exact-ask fast path, or the rules when Claude did not answer. */
  planner?: "claude" | "fast_path" | "rules" | "rules_fallback" | "claude+rules" | "";
  planner_note?: string;
  plan_ms?: number;
  /** Parts of a plan below the review threshold: the person reviews them before anyone can approve. */
  review?: ReviewItem[];
  review_threshold?: number;
  peer_review?: PeerReview;
};

/** What the review agent said about a plan that changes something, before any person saw it. */
export type PeerReview = {
  status?: "reviewed" | "unavailable";
  verdict?: "approve" | "revise" | "reject" | "";
  confidence?: number;
  concerns?: { step: number | null; problem: string }[];
  summary?: string;
  /** Claude planned again after the first objection; this is the verdict on the new plan. */
  replanned?: boolean;
};

export type AgentName = "orchestrator" | "research" | "build" | "review" | "person";

/** One line of the agent team's work, in order. */
export type TeamLine = {
  at: number;
  round: number;
  agent: AgentName;
  kind: "assign" | "report" | "change" | "approve" | "revise" | "reject" | "stop" | "fail";
  text: string;
  /** An assignment: who works next, and on what. */
  to?: "research" | "build" | "review";
  tasks?: string[];
  /** A research report: the question it answers. */
  question?: string;
  confidence?: number;
  reads?: { what: string; ok: boolean }[];
  concerns?: string[];
  /** The build agent's change, exactly as it would run. */
  step?: string;
};

export type ReviewItem = { step: number | null; tool: string; confidence: number; reason: string };

export type LoopCheck = { name: string; tool: string; required: boolean; ok: boolean | null; detail?: string; errors?: number | null; step?: number; round?: number };

export type Remediation = {
  id: string;
  chat_id: string;
  /** fix: asked in the chat; investigate: opened on its own by an alert or a failed build; watch: after a deploy. */
  mode?: "fix" | "investigate" | "watch";
  title?: string;
  service?: string;
  status:
    | "running"
    | "awaiting_approval"
    | "needs_review"
    | "watching"
    | "fixed"
    | "investigated"
    | "healthy"
    | "unverified"
    | "rolled_back"
    | "rollback_failed"
    | "regressed"
    | "aborted"
    | "stopped"
    | "stopping";
  round: number;
  commands: number;
  stop_reason: string;
  /** What opened an investigation. */
  incident?: { kind?: string };
  /** A restart of the backend cut the loop off. */
  interrupted?: boolean;
  pending_steps?: (DecisionStep & { confidence?: number; unsure?: string; why?: string })[];
  review?: { items?: ReviewItem[]; threshold?: number };
  /** The agent team: what each agent did, and the orchestrator's task list. Empty when one agent works alone. */
  team?: TeamLine[];
  plan?: { agent: "research" | "build" | "review"; task: string; status: "todo" | "doing" | "done" | "dropped" }[];
  checks?: LoopCheck[];
  watch?: { service?: string; baseline?: number | null; samples?: { errors: number | null; healthy: boolean | null }[]; verdict?: { regressed: boolean; verified: boolean; reason: string }; rollback_reason?: string };
  rollback?: DecisionStep[];
  rollback_preapproved_by?: string;
  lessons?: { key?: string; runs?: number; fixed?: number; worked?: unknown[]; avoid?: unknown[] };
  rounds: {
    round: number;
    cause: string;
    confidence: number;
    outcome: string;
    error: string;
    steps: DecisionStep[];
    rejected: { step: string; tool: string; reason: string }[];
    results: (DecisionStep & { ok: boolean; summary?: string; error?: { class?: string; message?: string }; checks?: LoopCheck[]; verified?: string })[];
  }[];
};

export type FailureRecord = {
  run_id: string;
  step_id: number;
  tool: string;
  job?: string;
  args?: Record<string, string>;
  system: "jenkins" | "vm" | "grafana" | "azure" | "acr" | "other";
  target: string;
  error_class: string;
  message: string;
  output: string;
  service?: string;
  machine?: string;
  at: string;
};

export function decideMode() {
  return (process.env.DECIDE_MODE || "on").toLowerCase() !== "off";
}

export class BackendUnavailable extends Error {}

async function call<T>(principal: Principal, path: string, init: RequestInit = {}): Promise<T> {
  let res: Response;
  try {
    res = await backendAs(principal, path, init);
  } catch (err) {
    throw new BackendUnavailable(err instanceof Error ? err.message : "The decision service did not answer.");
  }
  if (res.status >= 500 || res.status === 401) {
    throw new BackendUnavailable(`The decision service answered ${res.status}.`);
  }
  const body = await res.json().catch(() => ({}));
  if (!res.ok) {
    const detail = typeof body?.detail === "string" ? body.detail : `Request failed (${res.status}).`;
    const error = new Error(detail) as Error & { status?: number };
    error.status = res.status;
    throw error;
  }
  return body as T;
}

const post = (body: unknown): RequestInit => ({ method: "POST", body: JSON.stringify(body) });

/** deploy_only: the question came from another agent. Nothing but a deploy may start from it, and with approve_production a pipeline that is not a staging one waits for an admin. */
export function decide(principal: Principal, chatId: string, question: string, clientTurnId = "", limits: { deploy_only?: boolean; approve_production?: boolean } = {}) {
  return call<Decision>(principal, "internal/decide", post({ chat_id: chatId, question, client_turn_id: clientTurnId, ...limits }));
}

/** What the backend is doing while it plans this message. null when it does not answer or is an older version. */
export async function planningProgress(principal: Principal, chatId: string, key: string, after: number) {
  try {
    const seen = await call<{ key: string; notes: { seq: number; kind: string; text: string; percent: number }[] }>(principal, `internal/chats/${encodeURIComponent(chatId)}/progress?after=${after}`, { signal: AbortSignal.timeout(3000) });
    return Array.isArray(seen?.notes) ? { notes: seen.key === key ? seen.notes : [] } : null;
  } catch {
    return null;
  }
}

export function choose(principal: Principal, chatId: string, choiceId: string, optionIds: string[]) {
  return call<Decision>(principal, `internal/chats/${encodeURIComponent(chatId)}/choices/${encodeURIComponent(choiceId)}`, post({ option_id: optionIds[0] || "", option_ids: optionIds }));
}

export function cancelChoice(principal: Principal, chatId: string, choiceId: string) {
  return call<Decision>(principal, `internal/chats/${encodeURIComponent(chatId)}/choices/${encodeURIComponent(choiceId)}`, { method: "DELETE" });
}

export function submitSteps(principal: Principal, decisionId: string, steps: DecisionStep[]) {
  return call<{
    ok: boolean;
    rejected: { step: string; tool: string; reason: string }[];
    plan_hash: string;
    steps?: DecisionStep[];
    status?: string;
    review?: ReviewItem[];
    peer_review?: PeerReview;
    confidence?: number;
  }>(
    principal,
    `internal/decisions/${encodeURIComponent(decisionId)}/steps`,
    post({ steps }),
  );
}

/** Add read-only follow-up steps to a running plan. The backend checks them and renews the plan hash. */
export function extendRun(principal: Principal, runId: string, steps: DecisionStep[]) {
  return call<{ ok: boolean; rejected: { step: string; tool: string; reason: string }[]; plan_hash: string; steps: DecisionStep[]; added: DecisionStep[] }>(
    principal,
    `internal/runs/${encodeURIComponent(runId)}/extend`,
    post({ steps }),
  );
}

export function registerRun(principal: Principal, runId: string, decisionId: string) {
  return call<{ state: string; plan_hash: string }>(principal, "internal/runs/register", post({ run_id: runId, decision_id: decisionId }));
}

/** Ask before a step runs. A write that cannot be authorized does not run (fail closed). */
export async function authorizeStep(principal: Principal, runId: string, stepId: number, planHash: string, step: DecisionStep) {
  try {
    return await call<{ ok: boolean; reason: string; write?: boolean; live_writes?: boolean }>(
      principal,
      `internal/runs/${encodeURIComponent(runId)}/authorize`,
      post({ step_id: stepId, plan_hash: planHash, step: { tool: step.tool, job: step.job || "", args: step.args || {}, tier: step.tier } }),
    );
  } catch (err) {
    return { ok: false, unreachable: true, reason: err instanceof Error ? err.message : "The decision service did not answer." };
  }
}

/** Steps the backend runs itself (AWS). It takes the approved step from the decision, not from this console. */
export async function executeOnBackend(principal: Principal, runId: string, stepId: number, planHash: string, live: boolean) {
  try {
    return await call<{ ok: boolean; summary: string; data?: unknown }>(
      principal,
      `internal/runs/${encodeURIComponent(runId)}/steps/${stepId}/execute`,
      post({ plan_hash: planHash, live }),
    );
  } catch (err) {
    return { ok: false, summary: `The backend did not run it: ${err instanceof Error ? err.message : "no answer"}` };
  }
}

/** The person reviewed a plan below the threshold: confirm sends it on to approval; change drops it for a new plan. */
export function reviewDecision(principal: Principal, decisionId: string, action: "confirm" | "change", note = "") {
  return call<Decision>(principal, `internal/decisions/${encodeURIComponent(decisionId)}/review`, post({ action, note }));
}

/** May the release monitor roll this one job back? Covered by the release's approval, checked and recorded by the backend. */
export async function authorizeRollback(principal: Principal, runId: string, request: { job: string; tag: string; digest: string; gold_digest: string; failing_digest: string; reason: string; adds_tag?: boolean }) {
  for (let attempt = 1; ; attempt += 1) {
    try {
      return await call<{ ok: boolean; reason: string; live_writes?: boolean }>(principal, `internal/runs/${encodeURIComponent(runId)}/rollback/authorize`, post({ ...request, reason: request.reason.slice(0, 2000) }));
    } catch (err) {
      if (attempt === 3 || !(err instanceof BackendUnavailable)) return { ok: false, reason: err instanceof Error ? err.message : "The decision service did not answer." };
      await new Promise((resolve) => setTimeout(resolve, 2000 * attempt));
    }
  }
}

/** Stop a run in the backend gate: no further step is authorized, only the undo steps approved with the plan. */
export async function abortGate(principal: Principal, runId: string) {
  try {
    return await call<{ state: string; abort_from?: string }>(principal, `internal/runs/${encodeURIComponent(runId)}/abort`, post({}));
  } catch (err) {
    if (err instanceof BackendUnavailable) return { state: "unreachable", detail: err.message };
    throw err;
  }
}

/** One undo step, checked against the undo approved with the plan. */
export async function authorizeUndo(principal: Principal, runId: string, stepId: number, undo: Record<string, unknown>) {
  try {
    return await call<{ ok: boolean; reason: string; live_writes?: boolean }>(principal, `internal/runs/${encodeURIComponent(runId)}/steps/${stepId}/undo/authorize`, post({ undo }));
  } catch (err) {
    return { ok: false, reason: err instanceof Error ? err.message : "The decision service did not answer." };
  }
}

/** Undo an AWS step in the backend: it waits for AWS to finish the step, undoes it and checks it is gone. */
export async function undoOnBackend(principal: Principal, runId: string, stepId: number, live: boolean) {
  try {
    return await call<{ ok: boolean; summary: string }>(principal, `internal/runs/${encodeURIComponent(runId)}/steps/${stepId}/undo`, post({ live }));
  } catch (err) {
    return { ok: false, summary: `The backend did not undo it: ${err instanceof Error ? err.message : "no answer"}` };
  }
}

/** A run stopped for a missing value: the person's next message answers it and the rest is planned with the progress so far. */
export function openAsk(principal: Principal, chatId: string, body: { question: string; ask: string; progress: string; decision_id?: string; run_id?: string }) {
  return call<{ ok: boolean }>(principal, `internal/chats/${encodeURIComponent(chatId)}/open-ask`, post(body)).catch(() => ({ ok: false }));
}

export type AwsMatrixRow = { call: string; access: string; count: number; where: Record<string, number>; denied_regions: string[]; errors: Record<string, string> };
export type AwsStatus = {
  connected: boolean;
  error?: string;
  account?: string;
  identity?: string;
  root?: boolean;
  region?: string;
  source?: string;
  regions?: string[];
  region_error?: string;
  matrix?: AwsMatrixRow[];
  cost?: { status: string; total?: number; unit?: string; days?: number; code?: string; top?: { service: string; amount: number }[] };
  scan_seconds?: number;
};

export function awsStatus(principal: Principal, scan = false) {
  return call<AwsStatus>(principal, `internal/aws/status${scan ? "?scan=true" : ""}`).catch(
    (err): AwsStatus => ({ connected: false, error: err instanceof Error ? err.message : "The backend did not answer." }),
  );
}

export type AwsItem = { name?: string; id?: string; state?: string; type?: string; region: string; [key: string]: unknown };
export type AwsInventory = {
  connected: boolean;
  error?: string;
  scanned_at?: string;
  regions?: string[];
  instances?: AwsItem[];
  buckets?: string[];
  bucket_regions?: Record<string, string>;
  zone_list?: AwsItem[];
  ses_list?: AwsItem[];
  other?: Record<string, AwsItem[]>;
  denied?: string[];
  matrix?: AwsMatrixRow[];
};

export function awsInventory(principal: Principal) {
  return call<AwsInventory>(principal, "internal/aws/inventory").catch((err) => ({ connected: false, error: err instanceof Error ? err.message : "The backend did not answer." }) as AwsInventory);
}

/** The AWS or Google Cloud part of the security audit. The backend holds those logins. */
export function auditCloud(cloud: "aws" | "gcp") {
  return call<CloudAnswer>({ userId: "console", role: "admin", name: "Console", email: "" } as Principal, `internal/audit/${cloud}`);
}

export function gateAction(principal: Principal, runId: string, action: "approve" | "reject") {
  return call<{ state: string }>(principal, `internal/runs/${encodeURIComponent(runId)}/decision`, post({ action }));
}

export function closeGate(principal: Principal, runId: string, state: string) {
  return call<{ ok: boolean }>(principal, `internal/runs/${encodeURIComponent(runId)}/close`, post({ state })).catch(() => ({ ok: false }));
}

export function approvalMail(
  principal: Principal,
  runId: string,
  admins: { user_id: string; email: string }[],
  origin: string,
  summary: { title: string; requester: string; question: string; why?: string },
) {
  return call<{ queued: string[] }>(principal, `internal/runs/${encodeURIComponent(runId)}/approval-mail`, post({ admins, origin, ...summary }));
}

export function peekToken(principal: Principal, token: string) {
  return call<{ ok: boolean; reason?: string; run_id?: string; action?: string }>(principal, "internal/approvals/peek", post({ token }));
}

export function consumeToken(principal: Principal, token: string) {
  return call<{ state: string; run_id: string }>(principal, "internal/approvals/consume", post({ token }));
}

export function recordTurn(principal: Principal, chatId: string, role: "user" | "assistant", text: string, runId = "") {
  return call(principal, `internal/chats/${encodeURIComponent(chatId)}/turns`, post({ role, text, run_id: runId })).catch(() => undefined);
}

export function recordFailure(principal: Principal, chatId: string, failure: FailureRecord | null) {
  return call(principal, `internal/chats/${encodeURIComponent(chatId)}/failure`, { method: "PUT", body: JSON.stringify({ failure }) }).catch(() => undefined);
}

export function getRemediation(principal: Principal, id: string) {
  return call<Remediation>(principal, `internal/remediations/${encodeURIComponent(id)}`);
}

export function answerRemediation(principal: Principal, id: string, approved: boolean) {
  return call<Remediation>(principal, `internal/remediations/${encodeURIComponent(id)}/approval`, post({ approved }));
}

/** A loop change below the review threshold: the person who asked (or an admin) confirms it or sends it back. */
export function reviewLoop(principal: Principal, id: string, action: "confirm" | "change", note = "") {
  return call<Remediation>(principal, `internal/agent/loops/${encodeURIComponent(id)}/review`, post({ action, note }));
}

export function abortLoop(principal: Principal, id: string) {
  return call<Remediation>(principal, `internal/agent/loops/${encodeURIComponent(id)}/abort`, post({}));
}

/** The console asks the backend before it runs any change from the agent loop: the grant must match the step, once. */
export function consumeGrant(principal: Principal, grant: string, step: { tool: string; tier: string; job?: string; args?: Record<string, string> }) {
  return call<{ ok: boolean; reason: string }>(principal, "internal/agent/grants/consume", post({ grant, step }));
}

export type WatchRequest = {
  run_id: string;
  service: string;
  digest?: string;
  chat_id?: string;
  decision_id?: string;
  /** Error lines just before the deploy, read by the console; the watch compares against it. */
  baseline?: number;
  rollback?: { tool: string; job?: string; args?: Record<string, string>; why?: string }[];
  rollback_preapproved?: boolean;
};

/** After a deploy: the backend watches errors and health, and rolls back (pre-approved, or after approval) if they rise. */
export function watchDeploy(principal: Principal, body: WatchRequest) {
  return call<Remediation>(principal, "internal/agent/watch", post(body));
}

/** A finished console run, so the next plan can reuse what worked and avoid what failed. Best effort. */
export function learnFromRun(principal: Principal, run: Record<string, unknown>) {
  return call<{ ok: boolean }>(principal, "internal/agent/learn", post({ run })).catch(() => ({ ok: false }));
}

/** A person's thumbs up or down on an answer, with an optional note. The next similar question is planned with it. */
export function rateDecision(principal: Principal, decisionId: string, rating: "up" | "down", note = "") {
  return call<{ ok: boolean; score: number; verdict: string }>(principal, `internal/decisions/${encodeURIComponent(decisionId)}/feedback`, post({ rating, note: note.slice(0, 2000) }));
}

export type LearningDay = { day: string; questions: number; good: number; bad: number; unjudged: number; asked_back: number; choices: number; fallbacks: number; accuracy: number | null };
export type LearningStats = {
  days: number;
  questions: number;
  good: number;
  bad: number;
  accuracy: number | null;
  accuracy_last_7_days: number | null;
  accuracy_previous_7_days: number | null;
  signals: Record<string, number>;
  daily: LearningDay[];
};

/** Day-by-day accuracy of answers, judged by ratings, corrections and how runs ended. */
export function learningStats(principal: Principal, days = 14) {
  return call<LearningStats>(principal, `internal/learning/stats?days=${Math.max(1, Math.min(90, Math.floor(days) || 14))}`);
}

/** Answers people judged wrong, newest first (admins). */
export function learningAttention(principal: Principal, limit = 30) {
  return call<{ turns: Record<string, unknown>[] }>(principal, `internal/learning/attention?limit=${Math.max(1, Math.min(200, Math.floor(limit) || 30))}`);
}

/** A failed run opens an investigation on its own (deduplicated on the backend). Best effort. */
export function reportFailedRun(principal: Principal, body: { run_id: string; service: string; failure: FailureRecord }) {
  return call<{ investigations: { action: string; remediation_id?: string; title?: string }[] }>(principal, "internal/agent/triggers/run-failed", post(body)).catch(() => ({ investigations: [] }));
}

/** One line per scored target, for the plan card and the report. */
const KIND_LABELS: Record<string, string> = {
  intent: "What you asked for",
  resource_group: "Azure scope",
  machine: "Machine",
  service: "Service",
  job: "Jenkins job",
  tag: "Image tag",
  datasource: "Data source",
};

const PLANNER_LABELS: Record<string, string> = {
  claude: "Planned by Claude from the live snapshot",
  fast_path: "Exact ask: planned by the rules (fast path)",
  rules: "Planned by the rules",
  rules_fallback: "Planned by the rules because Claude's plan could not be used",
};

export function confidenceLines(decision: Decision) {
  const head = decision.planner
    ? [`${PLANNER_LABELS[decision.planner] || decision.planner}${decision.planner_note ? ` (${decision.planner_note})` : ""}${decision.plan_ms ? `, ${(decision.plan_ms / 1000).toFixed(1)} s` : ""}`]
    : [];
  return head.concat(
    (decision.resolutions || [])
    .map((item) => {
      const kind = String(item?.kind || "").trim();
      if (!kind) return "";
      const raw = item.chosen?.name || (item.outcome === "ask" ? "asked you" : "none");
      const name = kind === "resource_group" && raw === "subscription" ? "the whole subscription" : raw;
      const label = KIND_LABELS[kind] || kind.replaceAll("_", " ");
      const rule = String(item.rule || "").replaceAll("_", " ");
      const cites = /\(cites ([^)]+)\)/.exec(String(item.chosen?.why || ""))?.[1];
      const confidence = item.rule === "claude_cited" ? item.chosen?.score ?? item.confidence : item.confidence;
      return `${label}: ${name} (confidence ${confidence ?? "?"}${cites ? `, cites ${cites}` : rule ? `, ${rule}` : ""})`;
    })
    .filter(Boolean),
  );
}

/** Error classes the report and the fix loop use. */
export function classifyError(tool: string, summary: string): { system: FailureRecord["system"]; error_class: string } {
  const text = summary.toLowerCase();
  const system: FailureRecord["system"] = tool.startsWith("jenkins")
    ? "jenkins"
    : tool.startsWith("vm.") || tool.startsWith("edge.")
      ? "vm"
      : tool.startsWith("logs.") || tool.startsWith("grafana") || tool.startsWith("prom")
        ? "grafana"
        : tool.startsWith("azure") || tool.startsWith("cost")
          ? "azure"
          : tool.startsWith("acr")
            ? "acr"
            : "other";
  const error_class = /timed? ?out|timeout/.test(text)
    ? "timeout"
    : /401|403|unauthori[sz]ed|forbidden|permission denied|access denied/.test(text)
      ? "auth"
      : /\b404\b|not found|no such|does not exist|can't cd to/.test(text)
        ? "not_found"
        : /not set|not configured|not connected|is missing|no credentials/.test(text)
          ? "config"
        : /\b5\d\d\b|bad gateway|unavailable|connection refused|econnrefused|did not answer/.test(text)
          ? "unreachable"
          : /exited|unhealthy|crash|oom|restarting/.test(text)
            ? "unhealthy"
            : /failure|failed|error/.test(text)
              ? "failed"
              : "unknown";
  return { system, error_class };
}
