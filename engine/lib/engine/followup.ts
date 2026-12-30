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
import { logEnvNamed, logNeedles, logStageNamed, logWindowOrDefault } from "../log-window";
import { catalogServices } from "../service-catalog";

export type FollowUpStep = { tool: string; job?: string; args?: Record<string, string> };

type DoneStep = { id: number; tool: string; job?: string; status?: string; summary?: string; args?: Record<string, string> };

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
  // The audit has read everything already, and says itself what it could not read.
  if (steps.some((step) => step.tool === "security.audit")) return false;
  if (mode === "always") return true;
  const reads = steps.filter((step) => step.status && step.status !== "skipped");
  if (reads.some((step) => step.status === "failed")) return true;
  if (reads.some((step) => !String(step.summary || "").trim() || EMPTY.test(String(step.summary || "").slice(0, 400)))) return true;
  return DIGGING.test(prompt);
}

/** The container a name stands for: "sptsbackend", "sprouts backend" and "sproutsbackend" are one. */
function containerOf(name: string) {
  const asked = name.trim().toLowerCase();
  const services = catalogServices();
  if (services.some((item) => item.containers.some((container) => container.toLowerCase() === asked))) return asked;
  const owner = services.find((item) => [item.name, ...item.aliases].some((label) => label.toLowerCase() === asked));
  return (owner?.lokiContainer || owner?.containers[0] || asked).toLowerCase();
}

const METRICS = new Set(["prom.query", "grafana.query"]);
const NO_SERIES = /has no container series/i;
/** Arguments that only describe a step. They do not change what is read. */
const WORDS = new Set(["question", "find", "datasource", "datasource_uid"]);

function sameArgs(step: FollowUpStep) {
  const args = Object.entries(step.args || {}).filter(([key, value]) => value && !WORDS.has(key) && !key.startsWith("_"));
  return JSON.stringify([step.tool, step.job || "", args.sort(([a], [b]) => a.localeCompare(b))]);
}

function hostsOf(step: FollowUpStep) {
  return (step.args?.instances || "").split(",").map((item) => item.trim()).filter(Boolean);
}

function logRead(step: FollowUpStep, prompt: string) {
  const said = [prompt, step.args?.question].filter(Boolean).join("\n");
  const window = logWindowOrDefault(said);
  return {
    container: containerOf(step.args?.container || step.args?.service || ""),
    place: logEnvNamed(said) || logStageNamed(said),
    minutes: Math.round((window.end - window.start) / 60_000),
    needles: logNeedles(step.args?.query || "").map((item) => item.toLowerCase()),
    // A read about APIs counts every request instead of looking at the lines.
    apis: /\b(api|apis|endpoint|endpoints|route|routes)\b/i.test(`${step.args?.find || ""} ${said}`),
  };
}

/**
 * The proposed reads that bring something new. The model words the same read differently each round (another name for
 * the service, one more argument), so reads are compared by what they fetch, not by how they are written.
 */
export function newReads(proposed: FollowUpStep[], done: (FollowUpStep & { status?: string; summary?: string })[], prompt: string): FollowUpStep[] {
  const kept: FollowUpStep[] = [];
  // A failed read was already retried when it ran, so the same one is not asked again either. Another source may be.
  const before = done.filter((step) => step.status === "succeeded" || step.status === "failed");
  for (const step of proposed) {
    const earlier = [...before, ...kept.map((item) => ({ ...item, status: "succeeded", summary: "" }))];
    if (METRICS.has(step.tool)) {
      const wanted = hostsOf(step);
      const covered = earlier.some((item) => {
        if (!METRICS.has(item.tool) || containerOf(item.args?.service || "") !== containerOf(step.args?.service || "")) return false;
        if (item.tool !== step.tool && (item.status === "failed" || NO_SERIES.test(item.summary || ""))) return false;
        const read = hostsOf(item);
        return !read.length || (wanted.length > 0 && wanted.every((host) => read.includes(host)));
      });
      if (!covered) kept.push(step);
      continue;
    }
    if (step.tool === "obs.service_health") {
      const name = containerOf(step.args?.service || "");
      if (!earlier.some((item) => item.tool === step.tool && containerOf(item.args?.service || "") === name)) kept.push(step);
      continue;
    }
    if (step.tool === "logs.search") {
      const read = logRead(step, prompt);
      const same = earlier
        .filter((item) => item.tool === step.tool)
        .map((item) => logRead(item, prompt))
        .filter((item) => item.container === read.container && item.apis === read.apis && (!item.place || item.place === read.place) && item.minutes >= read.minutes);
      if (read.apis || !read.needles.length) {
        if (!same.some((item) => item.apis || !item.needles.length)) kept.push(step);
        continue;
      }
      // Only the texts nobody looked for yet. Several filters for one container are one read.
      const searched = new Set(same.flatMap((item) => item.needles));
      const fresh = read.needles.filter((needle) => !searched.has(needle));
      if (!fresh.length) continue;
      const open = kept.find((item) => {
        if (item.tool !== step.tool) return false;
        const other = logRead(item, prompt);
        return other.container === read.container && other.place === read.place && other.minutes === read.minutes && other.needles.length > 0 && !other.apis;
      });
      if (open) open.args = { ...open.args, query: [...logRead(open, prompt).needles, ...fresh].join(" OR ") };
      else kept.push({ ...step, args: { ...step.args, query: fresh.join(" OR ") } });
      continue;
    }
    if (!earlier.some((item) => sameArgs(item) === sameArgs(step))) kept.push(step);
  }
  return kept;
}

/**
 * The answer to a "why" question, written from the readings only. Empty when the question is not one, or when the
 * model does not answer: the report then has the readings alone.
 */
export async function answerFromReads(prompt: string, steps: DoneStep[], settings: LlmSettings): Promise<string> {
  const reads = steps.filter((step) => step.status && step.status !== "skipped");
  if (!DIGGING.test(prompt) || !reads.some((step) => step.status === "succeeded" && step.summary?.trim())) return "";
  const content = [
    "An operator asked a question and the readings below were taken to answer it. Write the answer they read first.",
    "Use two to five plain sentences. No markdown, no headings, no lists, no backticks.",
    "The first sentence answers the question. If the readings do not show the cause, or show no sign of the problem at all, say exactly that in the first sentence.",
    "Then give the numbers it rests on, each with its server. Never give a CPU or memory number without saying whose it is: write \"the container uses\" for the service alone and \"the whole VM uses\" for the server.",
    "Use only these readings. Something that happened in the same period is not a cause unless the readings connect the two. Do not guess.",
    "Say what was not measured when it matters. These metrics hold no response times, so they cannot prove that requests were fast or slow; only a log line that shows a duration or a timeout can.",
    "When the cause is open, end with the one most useful thing to check next.",
    `Question: ${prompt.slice(0, 4000)}`,
    `Readings:\n${reads.map((step) => `${step.tool} ${JSON.stringify(step.args || {}).slice(0, 400)} -> ${step.status}: ${String(step.summary || "").replace(/<!--report:[a-z_]+ [\s\S]*?-->/g, "").slice(0, 3000)}`).join("\n\n")}`,
  ].join("\n");
  const raced = await Promise.race([
    llmComplete(settings, content, 500).catch(() => ({ error: "no answer" })),
    new Promise<{ error: string }>((resolve) => setTimeout(() => resolve({ error: "timeout" }), 25_000)),
  ]);
  return "error" in raced ? "" : raced.content.replace(/[`*#]/g, "").trim().slice(0, 1500);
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
    .map((step) => `Step ${step.id} ${step.tool} ${JSON.stringify(step.args || {})} -> ${step.status || "not run"}: ${String(step.summary || "").replace(/<!--report:[a-z_]+ [\s\S]*?-->/g, "").slice(0, 2500)}`)
    .join("\n");
  const read = [...new Set(steps.filter((step) => /^(logs|prom|grafana|obs)\./.test(step.tool)).map((step) => step.args?.service || "").filter((name) => name && name !== "all"))];
  const content = [
    "You check whether the reads below answer the person's question. Reply with JSON only.",
    'If they answer it, reply {"done":true,"why":"one sentence"}.',
    'If not, reply {"steps":[{"tool":"","args":{}}],"why":"one sentence"} with at most three more read-only steps that fill the gap.',
    `Read tools you may use: ${FOLLOWUP_TOOLS.join(", ")}. No tool may change anything.`,
    "vm.ssh takes args.machine (a machine id) and args.command: one read-only line. Pipes into grep, head, tail, awk, sort, uniq, wc, cut or jq and && are allowed; ;, loops, $( ), backticks and redirection are refused.",
    "Logs are read for the time the question names, or the last 30 minutes when it names none. docker logs and journalctl over vm.ssh take --since with that same time.",
    "Never ask for a reading that is already there. One prom.query covers every server the service runs on, the container and the whole server, over the time the question names. One obs.service_health per service. Another logs.search on the same container must look for other texts (args.query). When a step failed, try a different source or a narrower query instead.",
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
    const next = newReads(parsed.steps
      .filter((step) => step && typeof step.tool === "string" && FOLLOWUP_TOOLS.includes(step.tool))
      .map((step) => ({
        tool: step.tool,
        job: typeof step.job === "string" ? step.job : undefined,
        args: Object.fromEntries(Object.entries(step.args || {}).map(([key, value]) => [key, String(value)])),
      }))
      .map((step) => (machine && step.tool === "vm.ssh" ? { ...step, args: { ...step.args, machine } } : step)), steps, prompt)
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
