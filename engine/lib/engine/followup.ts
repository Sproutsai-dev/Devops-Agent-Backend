/**
 * The observe-and-read-more loop.
 *
 * After a plan's reads finish, Claude looks at what came back. When the answer is not there yet (a read
 * failed, came back empty, or the person asked why something happened), it may ask for up to three more
 * read-only steps. The backend checks every one of them and renews the plan hash before they run, so a
 * follow-up can never reach a write. At most three rounds, inside a fixed time budget.
 */
import { llmComplete, type LlmSettings } from "../llm/hosted";
import { loadMachines } from "../machines";
import { catalogServices } from "../service-catalog";

export type FollowUpStep = { tool: string; job?: string; args?: Record<string, string> };

type DoneStep = { id: number; tool: string; status?: string; summary?: string; args?: Record<string, string> };

export const FOLLOWUP_TOOLS = [
  "logs.search",
  "prom.query",
  "grafana.query",
  "obs.service_health",
  "jenkins.query",
  "jenkins.repos",
  "vm.status",
  "vm.ssh",
  "azure.health",
  "cost.query",
];

export const MAX_FOLLOWUP_ROUNDS = 3;
export const FOLLOWUP_BUDGET_MS = 120_000;

const EMPTY = /\b(no (log )?lines|no results|no data|nothing (was )?found|not found|0 matches|returned nothing|empty)\b/i;
const DIGGING = /\b(why|root cause|investigat|diagnos|what caused|slow|keeps? (failing|crashing|restarting)|figure out)\b/i;

export function followUpMode() {
  const mode = (process.env.FOLLOWUP_MODE || "auto").toLowerCase();
  return mode === "off" || mode === "always" ? mode : "auto";
}

/** Whether a finished set of reads deserves a second look. "auto" keeps fast answers fast. */
export function wantsFollowUp(prompt: string, workflow: string, steps: DoneStep[]) {
  const mode = followUpMode();
  if (mode === "off") return false;
  if (!["investigate", "question", "ssh", "operation", "investigation"].includes(workflow)) return false;
  if (mode === "always") return true;
  const reads = steps.filter((step) => step.status && step.status !== "skipped");
  if (reads.some((step) => step.status === "failed")) return true;
  if (reads.some((step) => !String(step.summary || "").trim() || EMPTY.test(String(step.summary || "").slice(0, 400)))) return true;
  return DIGGING.test(prompt);
}

/** Ask Claude for the next reads, or none when the question is already answered. Never throws. */
export async function planFollowUp(
  prompt: string,
  steps: DoneStep[],
  settings: LlmSettings,
  round: number,
  machine = "",
): Promise<{ steps: FollowUpStep[]; note: string }> {
  const machines = loadMachines()
    .map((item) => `${item.id} (${item.role}, ${item.env})`)
    .join("; ");
  const services = catalogServices()
    .map((item) => item.name)
    .join(", ");
  const done = steps
    .map((step) => `Step ${step.id} ${step.tool} ${JSON.stringify(step.args || {})} -> ${step.status || "not run"}: ${String(step.summary || "").replace(/<!--report:[a-z_]+ [\s\S]*?-->/g, "").slice(0, 1500)}`)
    .join("\n");
  const read = [...new Set(steps.filter((step) => /^(logs|prom|grafana|obs)\./.test(step.tool)).map((step) => step.args?.service || "").filter((name) => name && name !== "all"))];
  const content = [
    "You check whether the reads below answer the person's question. Reply with JSON only.",
    'If they answer it, reply {"done":true,"why":"one sentence"}.',
    'If not, reply {"steps":[{"tool":"","args":{}}],"why":"one sentence"} with at most three more read-only steps that fill the gap.',
    `Read tools you may use: ${FOLLOWUP_TOOLS.join(", ")}. No tool may change anything.`,
    "vm.ssh takes args.machine (a machine id) and args.command: one read-only line. Pipes into grep, head, tail, awk, sort, uniq, wc, cut or jq and && are allowed; ;, loops, $( ), backticks and redirection are refused.",
    "Logs are read for the time the question names, or the last 30 minutes when it names none. docker logs and journalctl over vm.ssh take --since with that same time.",
    "Do not repeat a step that already succeeded with the same arguments. When a step failed, try a different source or a narrower query instead.",
    machine ? `Stay on server ${machine}.` : "",
    `Machines: ${machines || "none"}.`,
    `Services: ${services || "none"}.`,
    read.length ? `This question is about ${read.join(", ")}. Use exactly that name in args.service and args.container; do not swap it for a similar name in the list above.` : "",
    `Round ${round} of ${MAX_FOLLOWUP_ROUNDS}.`,
    `Question: ${prompt.slice(0, 4000)}`,
    `Reads so far:\n${done}`,
  ]
    .filter(Boolean)
    .join("\n");
  const raced = await Promise.race([
    llmComplete(settings, content, 1200),
    new Promise<{ error: string }>((resolve) => setTimeout(() => resolve({ error: "The model did not answer in time." }), 25_000)),
  ]);
  if ("error" in raced || !raced.content.trim()) return { steps: [], note: "error" in raced ? raced.error : "empty answer" };
  const match = raced.content.match(/\{[\s\S]*\}/);
  if (!match) return { steps: [], note: "unreadable answer" };
  try {
    const parsed = JSON.parse(match[0]) as { done?: boolean; steps?: FollowUpStep[]; why?: string };
    if (parsed.done || !Array.isArray(parsed.steps)) return { steps: [], note: String(parsed.why || "answered") };
    const seen = new Set(steps.filter((step) => step.status === "succeeded").map((step) => `${step.tool}:${JSON.stringify(step.args || {})}`));
    const next = parsed.steps
      .filter((step) => step && typeof step.tool === "string" && FOLLOWUP_TOOLS.includes(step.tool))
      .map((step) => ({
        tool: step.tool,
        job: typeof step.job === "string" ? step.job : undefined,
        args: Object.fromEntries(Object.entries(step.args || {}).map(([key, value]) => [key, String(value)])),
      }))
      .map((step) => (machine && step.tool === "vm.ssh" ? { ...step, args: { ...step.args, machine } } : step))
      .filter((step) => !seen.has(`${step.tool}:${JSON.stringify(step.args || {})}`))
      .slice(0, 3);
    return { steps: next, note: String(parsed.why || "") };
  } catch {
    return { steps: [], note: "unreadable answer" };
  }
}

/** A failure worth one more try: the network, a timeout, a busy upstream. Never a refusal or a bad request. */
export function isTransient(summary: string) {
  return /\b(ETIMEDOUT|ECONNRESET|ECONNREFUSED|EAI_AGAIN|ENOTFOUND|socket hang up|timed? ?out|timeout|temporarily|try again|rate limit|too many requests|429|502|503|504|bad gateway|service unavailable|gateway timeout|fetch failed)\b/i.test(
    summary,
  );
}
