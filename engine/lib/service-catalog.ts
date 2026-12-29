import { readFileSync, statSync } from "node:fs";
import { resolve } from "node:path";

export type CatalogService = {
  name: string;
  aliases: string[];
  stagingBuild: string;
  stagingDeploy: string;
  patchBuild: string;
  prodJobs: string[];
  acrRepo: string;
  /** "owner/name" on GitHub, from `github_repo:`. */
  githubRepo: string;
  fullRelease: boolean;
  /** Container names on the VM, from `containers:`. */
  containers: string[];
  /** Loki labels from `logs: loki: {app, container}`. Logs are read with these labels only. */
  lokiApp: string;
  lokiContainer: string;
};

let cached: { stamp: string; services: CatalogService[] } | null = null;

/** Service names and Jenkins jobs from the shared registry. A missing file leaves the list empty. A saved change is read at once. */
export function catalogServices(): CatalogService[] {
  const path =
    process.env.OPS_REGISTRY_PATH ||
    resolve(process.cwd(), "../config/services.yaml");
  try {
    const { mtimeMs, size } = statSync(path);
    const stamp = `${path}:${mtimeMs}:${size}`;
    if (cached?.stamp === stamp) return cached.services;
    const services = parseServices(readFileSync(path, "utf8"));
    // A file caught half-way through a save must not empty the list.
    if (services.length || !cached) cached = { stamp, services };
    return cached.services;
  } catch {
    return cached?.services || [];
  }
}

/** Longest alias in the question wins, so "enrichment service" beats a shorter overlap. */
export function matchCatalog(prompt: string): CatalogService | null {
  const text = prompt.toLowerCase();
  let best: CatalogService | null = null;
  let bestLen = 0;
  for (const service of catalogServices()) {
    for (const label of [service.name, ...service.aliases]) {
      const needle = label.trim().toLowerCase();
      if (needle.length < 3 || !text.includes(needle) || needle.length <= bestLen) continue;
      best = service;
      bestLen = needle.length;
    }
  }
  return best;
}

/** Production, patch, and gold jobs are never a staging deploy. */
export function stagingJobAllowed(job: string) {
  const low = job.toLowerCase();
  if (!low) return false;
  return !low.includes("prod") && !low.includes("patch") && !low.includes("gold") && !low.includes("preprod");
}

/** Words that would match an unrelated Jenkins job. */
const GENERIC = new Set(["service", "services", "sprouts", "backend", "frontend", "app"]);

export function serviceTokens(service: CatalogService) {
  const tokens: string[] = [];
  for (const label of [service.name, ...service.aliases]) {
    const whole = label.toLowerCase().replace(/[^a-z0-9]/g, "");
    if (whole.length >= 6 && !GENERIC.has(whole)) tokens.push(whole);
    for (const part of label.toLowerCase().split(/[^a-z0-9]+/)) {
      if (part.length >= 6 && !GENERIC.has(part)) tokens.push(part);
    }
  }
  return [...new Set(tokens)];
}

/** Staging pipelines in the software-stack-pipelines view. The leaf name ends in Dev-Deploy. */
export const STAGING_PIPELINES = [
  "software-stack-pipelines/AI-Teammates-Dev-Deploy",
  "software-stack-pipelines/Email-bounce-Dev-Deploy",
  "software-stack-pipelines/Enrichment-Dev-Deploy",
  "software-stack-pipelines/Enrichment-New-Dev-Deploy",
  "software-stack-pipelines/FrontendFeatureBranch-Staging-Deploy",
  "software-stack-pipelines/SchedulerBackend-Dev-Deploy",
  "software-stack-pipelines/Sprouts-GTM-Backend-Dev-Deploy",
  "software-stack-pipelines/Sprouts-GTM-Frontend-Dev-Deploy",
  "software-stack-pipelines/Sprouts-GTM-Outreach-Dev-Deploy",
  "software-stack-pipelines/SproutsBackend-Dev-Deploy",
  "software-stack-pipelines/SproutsFrontend-Dev-Deploy",
  "software-stack-pipelines/Temporal-Dev-Deploy",
  "software-stack-pipelines/Waterfall-Dev-Deploy",
];

function leaf(job: string) {
  return (job.split("/").pop() || job).toLowerCase();
}

const JOB_NOISE = new Set(["deploy", "pipeline", "build", "jenkins", "please", "using", "only", "that", "this", "with", "sprouts"]);

function jobLeaf(job: string) {
  return (job.split("/").pop() || job).toLowerCase();
}

function jobKind(prompt: string) {
  const text = prompt.toLowerCase();
  const wantsProd = /\bprod/.test(text);
  const wantsDev = /\bdev\b/.test(text) && !wantsProd;
  const wantsStaging = /\bstaging\b/.test(text) && !wantsDev && !wantsProd;
  return { wantsDev, wantsStaging, wantsProd };
}

function wantsCandidatePlatform(prompt: string) {
  // Misspellings such as "candiadte platfrom" count as well.
  return /\bcp\b|\bcand[a-z]{3,8}[ _-]*plat[a-z]{2,6}\b/i.test(prompt) && !/\bsoftware[ _-]*stack\b/i.test(prompt);
}

function jobFits(job: string, kind: { wantsDev: boolean; wantsStaging: boolean; wantsProd: boolean }, prompt: string) {
  const name = job.toLowerCase();
  if (kind.wantsDev) return /dev-deploy/.test(name) && !/prod|patch|gold|preprod|cp-staging/.test(name);
  if (kind.wantsStaging) {
    // Staging is the software-stack view, where the pipelines end in Dev-Deploy. Candidate platform only when it is named.
    if (/prod|patch|gold|preprod/.test(name)) return false;
    if (wantsCandidatePlatform(prompt)) return /staging-deploy/.test(name);
    return /dev-deploy|staging-deploy/.test(name) && !/cp-staging|^candidate-platform\//.test(name);
  }
  // A production deploy stays in the production folder. CP-Prod is only for a candidate-platform question.
  if (kind.wantsProd) {
    if (!/prod/.test(name) || /patch|gold|preprod/.test(name)) return false;
    const candidate = /cp-prod/.test(name);
    return wantsCandidatePlatform(prompt) ? candidate : !candidate;
  }
  return !/prod|patch|gold|preprod/.test(name);
}

/** The Jenkins job the question names. A Dev-Deploy request cannot land on a CP-Staging job in another folder. */
export function pickJobForQuestion(prompt: string, jobs: string[], proposed = "") {
  const kind = jobKind(prompt);
  const text = prompt.toLowerCase();
  const exact = jobs.find((job) => job === proposed || job.endsWith(`/${proposed}`) || jobLeaf(job) === proposed.toLowerCase());
  if (exact && jobFits(exact, kind, prompt)) return exact;
  const tokens = text.split(/[^a-z0-9]+/).filter((part) => part.length >= 5 && !JOB_NOISE.has(part) && !GENERIC.has(part));
  const asked = text.replace(/[^a-z0-9]/g, "");
  const catalog = kind.wantsProd ? matchCatalog(prompt) : null;
  let best = "";
  let bestScore = 0;
  for (const job of jobs) {
    if (!jobFits(job, kind, prompt)) continue;
    const name = job.toLowerCase();
    const compact = name.replace(/[^a-z0-9]/g, "");
    const leafCompact = jobLeaf(job).replace(/[^a-z0-9]/g, "");
    let score = 0;
    for (const token of tokens) {
      if (name.includes(token) || compact.includes(token)) score += token.length;
    }
    if (/\bsprouts\b/.test(text) && /\bfrontend\b/.test(text) && compact.includes("sproutsfrontend")) score += 20;
    if (/\bsprouts\b/.test(text) && /\bbackend\b/.test(text) && compact.includes("sproutsbackend")) score += 20;
    // "sprouts backend prod deploy" matches SproutsBackend-Prod-Deploy and does not match the CP job.
    if (leafCompact && asked.includes(leafCompact)) score += 50;
    if (catalog?.prodJobs.some((item) => item.toLowerCase() === name)) score += 40;
    if (kind.wantsDev && /dev-deploy/.test(name)) score += 15;
    if (kind.wantsStaging) score += /dev-deploy/.test(name) ? 15 : 10;
    if (score > bestScore) {
      best = job;
      bestScore = score;
    }
  }
  return best;
}

/** Jobs the question is about, highest score first. Their scripts go to the planner with the question. */
export function jobsForQuestion(prompt: string, jobs: string[], limit = 6) {
  const kind = jobKind(prompt);
  const tokens = prompt.toLowerCase().split(/[^a-z0-9]+/).filter((part) => part.length >= 5 && !JOB_NOISE.has(part));
  return jobs
    .filter((job) => jobFits(job, kind, prompt))
    .map((job) => {
      const name = job.toLowerCase().replace(/[^a-z0-9]/g, "");
      const score = tokens.reduce((sum, token) => sum + (name.includes(token) ? token.length : 0), 0);
      return { job, score };
    })
    .filter((item) => item.score > 0)
    .sort((a, b) => b.score - a.score)
    .slice(0, limit)
    .map((item) => item.job);
}

/** One staging pipeline. "enrichment" matches Enrichment-Dev-Deploy, not Enrichment-New, unless the question says new. */
export function pickStagingJob(service: CatalogService, prompt: string, liveJobs: string[]) {
  if (service.stagingDeploy && stagingJobAllowed(service.stagingDeploy) && /dev-deploy|staging-deploy/i.test(service.stagingDeploy)) {
    return service.stagingDeploy;
  }
  const tokens = serviceTokens(service);
  const wantsNew = /\bnew\b/i.test(prompt);
  let best = "";
  let bestScore = 0;
  const seen = new Set<string>();
  for (const job of [...liveJobs, ...STAGING_PIPELINES]) {
    if (!job || seen.has(job) || !stagingJobAllowed(job)) continue;
    seen.add(job);
    const name = leaf(job);
    if (!/dev-deploy$|staging-deploy$/.test(name)) continue;
    const compact = name.replace(/[^a-z0-9]/g, "");
    if (!tokens.some((token) => name.includes(token) || compact.includes(token))) continue;
    let score = 1;
    if (tokens.some((token) => name.startsWith(token))) score += 5;
    if (name.includes("new") && !wantsNew) score -= 8;
    if (score > bestScore) {
      best = job;
      bestScore = score;
    }
  }
  return best;
}

function unquote(value: string) {
  const trimmed = value.trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

function listValue(value: string) {
  return value
    .replace(/^\[/, "")
    .replace(/\]$/, "")
    .split(",")
    .map((part) => unquote(part))
    .filter(Boolean);
}

/** Read the services: block. Other YAML sections are ignored. */
function parseServices(text: string): CatalogService[] {
  const services: CatalogService[] = [];
  let inServices = false;
  let current: CatalogService | null = null;
  let listKey = "";
  for (const raw of text.split("\n")) {
    const line = raw.replace(/\s+$/, "");
    if (!line.trim() || line.trim().startsWith("#")) continue;
    if (!line.startsWith(" ")) {
      inServices = line === "services:";
      current = null;
      listKey = "";
      continue;
    }
    if (!inServices) continue;
    const header = line.match(/^  ([A-Za-z0-9_.-]+):\s*$/);
    if (header) {
      current = {
        name: header[1],
        aliases: [],
        stagingBuild: "",
        stagingDeploy: "",
        patchBuild: "",
        prodJobs: [],
        acrRepo: "",
        githubRepo: "",
        fullRelease: true,
        containers: [],
        lokiApp: "",
        lokiContainer: "",
      };
      services.push(current);
      listKey = "";
      continue;
    }
    if (!current) continue;
    // A list may be indented under its key or level with it. YAML allows both.
    const item = line.match(/^ {4,8}- (.+)$/);
    if (item && listKey === "prod") {
      current.prodJobs.push(unquote(item[1]));
      continue;
    }
    if (item && listKey === "containers") {
      current.containers.push(unquote(item[1]));
      continue;
    }
    // logs:\n      loki: {app: sprouts-prod, container: sproutsbackend}
    const loki = line.match(/^      loki:\s*\{(.*)\}\s*$/);
    if (loki && listKey === "logs") {
      for (const pair of loki[1].split(",")) {
        const [k, v] = pair.split(":").map((part) => unquote(part || ""));
        if (k === "app") current.lokiApp = v;
        if (k === "container") current.lokiContainer = v;
      }
      continue;
    }
    const field = line.match(/^    ([A-Za-z0-9_]+):\s*(.*)$/);
    if (!field) continue;
    listKey = "";
    const key = field[1];
    const value = unquote(field[2] || "");
    if (key === "aliases") {
      current.aliases = value
        .replace(/^\[/, "")
        .replace(/\]$/, "")
        .split(",")
        .map((part) => unquote(part))
        .filter(Boolean);
    } else if (key === "staging_build_job") current.stagingBuild = value;
    else if (key === "staging_deploy_job") current.stagingDeploy = value;
    else if (key === "patch_build_job") current.patchBuild = value;
    else if (key === "acr_repo") current.acrRepo = value;
    else if (key === "github_repo") current.githubRepo = value;
    else if (key === "full_release") current.fullRelease = value !== "false";
    else if (key === "logs") listKey = "logs";
    else if (key === "containers") {
      if (value.startsWith("[")) current.containers = listValue(value);
      else listKey = "containers";
    }
    else if (key === "prod_deploy_jobs") {
      if (value.startsWith("[")) {
        current.prodJobs = value
          .replace(/^\[/, "")
          .replace(/\]$/, "")
          .split(",")
          .map((part) => unquote(part))
          .filter(Boolean);
      } else {
        listKey = "prod";
      }
    }
  }
  return services;
}
