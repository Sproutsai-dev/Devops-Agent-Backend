/**
 * The hand-off to the agent that fixes the code of a failed service.
 *
 * That agent is not ready yet. Until FIX_AGENT_URL is set, the call is a dummy: the same payload is built and nothing
 * leaves the console. Setting FIX_AGENT_URL (and FIX_AGENT_TOKEN, when it asks for one) makes the call live.
 */
import type { ServiceOutcome } from "./release-monitor";

export type FixRequest = {
  /** The same for a repeated call, so the agent can ignore a duplicate. */
  id: string;
  run_id: string;
  workflow: string;
  service: string;
  /** Empty when neither Jenkins, the service registry nor GitHub names the repository. */
  repo_url: string;
  failure: "jenkins_failed" | "container_crashed";
  error: string;
  root_cause: string;
  suggested_fix: string;
  error_logs: string;
  failed_tag: string;
  rolled_back_to: string;
  jenkins: { job: string; build: number; stage: string; url: string } | null;
};

/** `sent`: the agent accepted it. `dummy`: no agent is connected yet. `failed`: the agent did not accept it. */
export type HandOff = { service: string; repo_url: string; state: "sent" | "dummy" | "failed"; detail: string };

const FAILED = new Set<ServiceOutcome["state"]>(["rolled_back", "rollback_failed", "failing", "deploy_failed"]);
const LOG_LIMIT = 8000;

/** A log made fit to leave the console: credentials and personal addresses are taken out. */
export function shareable(text: string) {
  return text
    .replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g, "(redacted key)")
    .replace(/(\b[a-z][a-z0-9+.-]*:\/\/)[^\s:@/]*:[^\s@/]+@/gi, "$1(redacted)@")
    .replace(/\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+/gi, "(redacted)")
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)?/g, "(redacted)")
    .replace(/\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\bgh[pousr]_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}|\bglpat-[A-Za-z0-9_-]{16,}|\bsk-[A-Za-z0-9_-]{16,}|\bxox[abprs]-[A-Za-z0-9-]{10,}|\bAIza[A-Za-z0-9_-]{30,}/g, "(redacted)")
    .replace(/((?:^|\s)(?:--password|--token|--secret)[ =])\S+/gim, "$1(redacted)")
    .replace(/(\blogin\b[^\n]*?\s-p[ =]?)\S+/gi, "$1(redacted)")
    .replace(/([A-Za-z0-9_.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|account[_-]?key|access[_-]?key|private[_-]?key|connection[_-]?string|credentials?)["']?\s*[:=]\s*["']?)(?!\(redacted\))[^\s"',]+/gi, "$1(redacted)")
    .replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b/g, "(address removed)");
}

export const needsFix = (outcome: ServiceOutcome) => FAILED.has(outcome.state);

export function fixRequest(run: { run_id: string; workflow: string }, outcome: ServiceOutcome, repoUrl: string): FixRequest {
  return {
    id: `${run.run_id}:${outcome.job || outcome.service}`,
    run_id: run.run_id,
    workflow: run.workflow,
    service: outcome.service,
    repo_url: repoUrl,
    failure: outcome.jenkins || outcome.state === "deploy_failed" ? "jenkins_failed" : "container_crashed",
    error: shareable(outcome.error || ""),
    root_cause: shareable(outcome.cause || outcome.error || ""),
    suggested_fix: shareable(outcome.fix || ""),
    error_logs: shareable(outcome.log || outcome.excerpt || "").slice(0, LOG_LIMIT),
    failed_tag: outcome.tag,
    rolled_back_to: outcome.state === "rolled_back" ? outcome.previous?.tag || "" : "",
    jenkins: outcome.jenkins ? { job: outcome.jenkins.job, build: outcome.jenkins.build, stage: outcome.jenkins.stage, url: outcome.jenkins.url } : null,
  };
}

/** Logs only travel encrypted, or stay on this machine or its Docker network. */
function agentUrl() {
  const raw = (process.env.FIX_AGENT_URL || "").trim();
  if (!raw) return null;
  const url = URL.canParse(raw) ? new URL(raw) : null;
  const local = url && (["127.0.0.1", "host.docker.internal"].includes(url.hostname) || !url.hostname.includes("."));
  if (!url || !(url.protocol === "https:" || (url.protocol === "http:" && local))) throw new Error("FIX_AGENT_URL must be an https address");
  return url;
}

/** Call the fixing agent for one service. It never throws: a release finishes whether or not the agent answers. */
export async function callFixAgent(request: FixRequest): Promise<HandOff> {
  const base = { service: request.service, repo_url: request.repo_url };
  try {
    const url = agentUrl();
    if (!url) return { ...base, state: "dummy", detail: "no fixing agent is connected yet, so nothing was sent" };
    const token = (process.env.FIX_AGENT_TOKEN || "").trim();
    const res = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}) },
      body: JSON.stringify(request),
      redirect: "error",
      signal: AbortSignal.timeout(15_000),
    });
    return res.ok ? { ...base, state: "sent", detail: "" } : { ...base, state: "failed", detail: `it answered HTTP ${res.status}` };
  } catch (err) {
    return { ...base, state: "failed", detail: err instanceof Error && err.message.startsWith("FIX_AGENT_URL") ? err.message : "it could not be reached" };
  }
}

/** The part of the final report that says which services were handed over. */
export function handOffReport(handoffs: HandOff[]) {
  if (!handoffs.length) return "";
  const line = (item: HandOff) => {
    const repo = item.repo_url || "its repository was found neither in Jenkins nor on GitHub";
    if (item.state === "sent") return `- **${item.service}** (${repo}): handed over with its error log and root cause.`;
    return `- **${item.service}** (${repo}): ${item.state === "dummy" ? "prepared, not sent" : `not handed over, ${item.detail}`}.`;
  };
  const dummy = handoffs.some((item) => item.state === "dummy") ? "This is a dummy call: no fixing agent is connected yet, so nothing was sent.\n\n" : "";
  return `### Fixing agent\n\n${dummy}${handoffs.map(line).join("\n")}`;
}
