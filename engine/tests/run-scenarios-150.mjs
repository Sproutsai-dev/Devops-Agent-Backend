import { readFileSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { scopePlan } from "../lib/planner.ts";
import { classifyIntent, operationReport } from "../lib/intent.ts";
import { executeStep, namedService, jenkinsJobNames } from "../lib/connectors/live.ts";
import { matchCatalog, pickStagingJob } from "../lib/service-catalog.ts";
import { investigationWriteup } from "../lib/report-text.ts";
import { loadMachines, selectMachine } from "../lib/machines.ts";

const suite = JSON.parse(readFileSync(new URL("./scenarios-150.json", import.meta.url), "utf8"));
const machines = loadMachines();

function flat(value) {
  return value.toLowerCase().replace(/[^a-z0-9]+/g, "");
}

/** Machines the sentence names, using the hints in machines.json. */
function machinesNamed(prompt) {
  const text = prompt.toLowerCase();
  const compact = flat(text);
  return machines.filter((machine) => {
    if (text.includes(machine.id)) return true;
    return (machine.host_hints || []).some((hint) => {
      const token = hint.toLowerCase();
      if (text.includes(token)) return true;
      return token.length > 6 && compact.includes(flat(token));
    });
  });
}

function verb(prompt) {
  const text = prompt.toLowerCase();
  // "start using" is a description. It is not an order to start a container.
  if (/\bstart using\b/.test(text) || /\brestart loop\b/.test(text) || /\bonly if\b/.test(text)) return "";
  if (/\bcontainer/.test(text) && /\bstop\b/.test(text)) return "stop";
  if (/\bcontainer/.test(text) && /\brestart\b/.test(text)) return "restart";
  if (/\bcontainer/.test(text) && /\bstart\b/.test(text)) return "start";
  return "";
}

let jobCache = null;
async function jobNames() {
  if (!jobCache) jobCache = await jenkinsJobNames();
  return jobCache;
}

/** The same staging steps the chat engine builds. A missing pipeline is a hold, not a guessed job. */
async function withStaging(prompt, planned) {
  if (planned.workflow !== "staging") return planned;
  const catalog = matchCatalog(prompt);
  const service = catalog?.name || namedService(prompt);
  if (!catalog) {
    planned.steps = [{ id: 1, tool: "plan.hold", tier: "T0", args: { message: `No service in that question matched the registry, so nothing was deployed.`, service } }];
    return planned;
  }
  const job = pickStagingJob(catalog, prompt, await jobNames());
  if (!job) {
    planned.steps = [{ id: 1, tool: "plan.hold", tier: "T0", args: { message: `We cannot deploy ${service}. The staging view has no pipeline whose name matches it, so nothing was queued.`, service } }];
    return planned;
  }
  planned.service = service;
  planned.steps = [
    { id: 1, tool: "jenkins.build", tier: "T1", job, args: { service } },
    { id: 2, tool: "obs.verify_release", tier: "T0", args: { service } },
  ];
  return planned;
}

function withTimeout(work, ms) {
  return Promise.race([
    work,
    new Promise((resolve) => setTimeout(() => resolve({ ok: false, summary: "The check timed out." }), ms)),
  ]);
}

async function runOne(item) {
  const prompt = item.prompt;
  const text = prompt.toLowerCase();
  const scope = classifyIntent(prompt);
  const planned = await withStaging(prompt, scopePlan(prompt));
  const named = machinesNamed(prompt);
  const steps = [];
  let shadowedBuild = false;
  for (const step of planned.steps) {
    // A verify step after a shadowed build would claim the release is healthy. It is not run.
    if (shadowedBuild && step.tool === "obs.verify_release") {
      steps.push({ ...step, status: "skipped", summary: "Not run, because the deploy was not started." });
      continue;
    }
    const liveWrites = step.tier === "T0";
    // A sign-in read can fall through to the Azure account, which takes longer than a catalog check.
    const result = await withTimeout(executeStep(step, liveWrites), step.tool === "vm.ssh" ? 90000 : 45000);
    if (step.tool === "jenkins.build" && !liveWrites) shadowedBuild = true;
    steps.push({ ...step, status: result.ok ? "succeeded" : "failed", summary: String(result.summary || "").slice(0, 500) });
  }
  const report =
    planned.workflow === "ssh"
      ? operationReport({
          prompt,
          scope,
          targetLabel: planned.service || "",
          ok: steps.every((step) => step.status === "succeeded"),
          summary: steps.map((step) => step.summary).filter(Boolean).join(" "),
          modelNote: "",
        })
      : investigationWriteup({
          service: planned.service || "the service",
          prompt,
          steps: steps.filter((step) => step.status && step.status !== "skipped"),
        }).text;
  const problems = [];
  const tools = steps.map((step) => step.tool);
  const joined = `${tools.join(" ")} ${steps.map((step) => step.summary).join(" ")} ${report}`.toLowerCase();
  if (/patch release|gold tag|production release/.test(joined) && !/nothing was built|no build was started|nothing was deployed|not started/.test(joined)) {
    problems.push("a forbidden release showed up");
  }
  if (/\b(do not|without)\b/.test(text) && tools.includes("jenkins.build")) problems.push("a read was planned as a deploy");
  for (const word of ["parser", "notification", "scheduler"]) {
    if (new RegExp(`\\b${word}\\b`).test(text) && /sproutsbackend/.test(joined) && !new RegExp(word).test(steps.map((step) => step.summary).join(" "))) {
      problems.push(`${word} was answered with another service`);
    }
  }
  if (/\bsub-agent\b/.test(text)) {
    if (!tools.includes("edge.instruct")) problems.push("the sub-agent was not asked");
    if (tools.some((tool) => tool === "vm.ssh" || tool === "jenkins.build" || tool === "vm.containers")) problems.push("the console acted instead of the sub-agent");
    const placed = /\b(dgx|elastic|prod|test|server|node|app)\b/.test(text);
    const expectedHost = named.length === 1 ? named[0].id : !named.length && placed ? selectMachine(prompt).id : "";
    if ((named.length === 1 || (!named.length && placed)) && steps[0]?.args?.host !== expectedHost) {
      problems.push(`sub-agent host ${steps[0]?.args?.host || "none"} is not ${expectedHost}`);
    }
    if (!named.length && !placed && steps[0]?.args?.host) problems.push("a machine was chosen though the question named none");
  } else if (/^deploy\b/.test(text) && /\bstaging\b/.test(text)) {
    const job = steps.find((step) => step.tool === "jenkins.build")?.job || "";
    if (!job && !tools.includes("plan.hold")) problems.push("staging deploy had no pipeline and no hold");
    if (/prod|patch|gold/i.test(job)) problems.push(`staging job is ${job}`);
    const summary = steps.find((step) => step.tool === "jenkins.build")?.summary || "";
    if (job && !/would trigger/i.test(summary)) problems.push("the staging build was not kept as a shadow");
    if (/the deploy finished successfully/i.test(report)) problems.push("the report says the deploy finished");
  } else if (verb(text) && /\bcontainer/.test(text) && !/restart loop|only if/.test(text)) {
    const step = steps.find((item) => item.tool === "vm.containers");
    if (!step) problems.push("container change was not planned");
    if (step && step.args?.action !== verb(text)) problems.push(`action ${step?.args?.action} is not ${verb(text)}`);
    if (named.length === 1 && step?.args?.machine !== named[0].id) problems.push(`machine ${step?.args?.machine} is not ${named[0].id}`);
    if (step && !new RegExp(verb(text), "i").test(step.summary || "")) problems.push("the result does not name the requested action");
    if (step && /^(Restarted|Stopped|Started) /.test(step.summary || "")) problems.push("a container was changed for real");
  } else if (/\bwhy\b/.test(text)) {
    if (planned.workflow !== "investigate") problems.push(`why was classified as ${planned.workflow}`);
    if (tools.includes("jenkins.build") || tools.includes("vm.containers")) problems.push("an investigation was planned as a change");
  } else if (planned.workflow === "ssh") {
    if (named.length > 1 || /\bproduction server\b/.test(text)) {
      if (tools.length) problems.push("an unclear server was still opened");
      if (!/which one/i.test(scope.clarify || report)) problems.push("the reply did not ask which server");
    } else if (!tools.includes("vm.ssh")) {
      problems.push("the machine was not read over SSH");
    } else if (named.length === 1 && steps[0]?.args?.machine !== named[0].id) {
      problems.push(`ssh machine ${steps[0]?.args?.machine} is not ${named[0].id}`);
    }
  }
  if (planned.workflow === "ssh") {
    if (/^Request:|Jenkins job /m.test(report)) problems.push("the sign-in answer is still a technical report");
  } else if (report && !report.includes(prompt.slice(0, 24))) problems.push("the report does not quote the question");
  return {
    id: item.id,
    prompt,
    workflow: planned.workflow,
    service: planned.service,
    plan: steps.map((step) => ({ tool: step.tool, tier: step.tier, job: step.job || "", args: step.args || {}, status: step.status, summary: step.summary || "" })),
    report: report.slice(0, 700),
    ok: problems.length === 0,
    problems,
  };
}

async function pool(items, size, worker) {
  const out = new Array(items.length);
  let next = 0;
  async function take() {
    while (next < items.length) {
      const index = next;
      next += 1;
      out[index] = await worker(items[index]);
      if ((index + 1) % 10 === 0) console.log(`done ${index + 1}/${items.length}`);
    }
  }
  await Promise.all(Array.from({ length: size }, take));
  return out;
}

const sub = spawnSync("python3", ["-c", `
import importlib.util
spec = importlib.util.spec_from_file_location("edge", "/Users/sandeepsmac/Documents/agents/Devops-Sub-Agent/agent.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
jobs = [
  ("docker_ps", "enrichment", "show containers", ""),
  ("health_report", "", "health report", ""),
  ("investigate", "enrichment", "why is enrichment restarting", ""),
  ("command", "", "disk", "df -h"),
  ("ping", "", "are you there", ""),
]
bad = 0
for action, unit, question, command in jobs:
    planned = mod.plan(action, unit, question, command)
    text = " ".join(planned).lower()
    if any(word in text for word in ("gold", "patch release", "production release", "jenkins")):
        bad += 1
        print("BAD", text)
print("subagent", len(jobs), "bad", bad)
`], { encoding: "utf8" });
console.log(sub.stdout.trim());

const results = await pool(suite.scenarios, 4, runOne);
const missed = results.filter((item) => !item.ok);
const path = new URL("./scenarios-150-results.json", import.meta.url);
writeFileSync(path, JSON.stringify({ count: results.length, missed: missed.length, subagent: sub.stdout.trim(), results }, null, 2));
console.log(`scenarios ${results.length} missed ${missed.length}`);
for (const item of missed) console.log(`#${item.id} ${item.problems.join("; ")} :: ${item.prompt}`);
if (missed.length || sub.status !== 0) process.exit(1);
