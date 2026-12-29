import type { CatalogService } from "./service-catalog";

/**
 * Which GitHub repository each service is built from, worked out from the Jenkins pipelines themselves.
 * Several services can come from one repository, so a pipeline is matched to its service by the image it builds,
 * then by its container, and by its own name last. The repository does not have to be called like the service.
 */
export type PipelineText = { job: string; text: string; /** What the last builds checked out. */ checkouts?: string };
export type PipelineFact = { job: string; services: string[]; repo: string; from: "script" | "builds" | "" };
export type ServiceRepoRow = { service: string; repo: string; jobs: string[]; /** Other repositories its pipelines name. */ others: string[]; known: boolean };

export const plainName = (text: string) => text.toLowerCase().replace(/[^a-z0-9]/g, "");

/** "owner/name" of every GitHub address in a text: https, ssh, with or without a sign-in in front. */
export function githubRepos(text: string) {
  return [...new Set([...text.matchAll(/github\.com[A-Za-z0-9_-]*[:/]([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+)/gi)].map((item) => item[1].replace(/\.git$/i, "").replace(/\.$/, "")))];
}

/** Repositories that hold pipelines or infrastructure, not the code of a service. */
const TOOLING = /pipeline|jenkins|shared-?lib|helm|terraform|infra|devops|deploy-?scripts/i;
/** Lines that are switched off say nothing about what the pipeline does now. */
const live = (text: string) => text.replace(/<!--[\s\S]*?-->/g, " ").replace(/\/\*[\s\S]*?\*\//g, " ").replace(/^\s*(\/\/|#(?!!)).*$/gm, " ");

/** The one repository a text settles for a service, or "" when it names none or several. */
export function repoFor(names: string[], text: string, sure: boolean) {
  const wanted = new Set(names.map(plainName).filter(Boolean));
  const repos = githubRepos(live(text));
  const named = repos.filter((repo) => wanted.has(plainName(repo.split("/")[1])));
  const code = repos.filter((repo) => !TOOLING.test(repo.split("/")[1]));
  return named.length === 1 ? named[0] : sure && !named.length && code.length === 1 ? code[0] : "";
}

/** Image and container names a pipeline sets: IMAGE_NAME = "x", ACR_REPO = 'x', CONTAINER_MAIN = "x", registry.azurecr.io/x:tag. */
function builds(text: string) {
  const script = live(text);
  const values = (pattern: RegExp) => [...script.matchAll(pattern)].map((item) => plainName(item[1].split("/").pop()!.split(/[:@]/)[0])).filter(Boolean);
  return {
    images: new Set([
      ...values(/\b(?:[A-Z0-9_]*IMAGE(?:_?(?:NAME|REPO|REPOSITORY))?|ACR_(?:REPO|REPOSITORY)|(?:ACR|DOCKER)_IMAGE_NAME)\s*=\s*["']?([A-Za-z0-9._/:@-]+)/gi),
      ...values(/azurecr\.io\/([A-Za-z0-9._/-]+)/gi),
      ...values(/\$\{?[A-Z_]*(?:ACR|REGISTRY)[A-Z_]*\}?\/([A-Za-z0-9._/-]+)/gi),
    ]),
    containers: new Set(values(/\bCONTAINER_[A-Z_]+\s*=\s*["']?([A-Za-z0-9._-]+)/gi)),
  };
}

const NOISE = /(patch-?release|dev|staging|stg|prod|cloudrun|gke|build|deploy|pipeline)/gi;
const jobTitle = (job: string) => (job.split("/").pop() || job).replace(/\s+/g, "-").replace(NOISE, "").replace(/-+/g, "-").replace(/^-|-$/g, "");

/** The services a pipeline builds or deploys. A pipeline the registry does not know keeps its own name. */
export function servicesOf(pipeline: PipelineText, catalog: CatalogService[]) {
  const { images, containers } = builds(pipeline.text);
  const labels = (service: CatalogService) => [service.name, ...service.aliases].map(plainName);
  const byImage = catalog.filter((service) => service.acrRepo && images.has(plainName(service.acrRepo)));
  if (byImage.length) return byImage.map((service) => service.name);
  const own = catalog.filter((service) => [service.patchBuild, service.stagingBuild, service.stagingDeploy, ...service.prodJobs].includes(pipeline.job));
  if (own.length) return own.map((service) => service.name);
  const byName = catalog.filter((service) => labels(service).some((label) => images.has(label) || containers.has(label)));
  if (byName.length) return byName.map((service) => service.name);
  const title = plainName(jobTitle(pipeline.job));
  const byTitle = catalog.filter((service) => [...labels(service), plainName(service.acrRepo)].includes(title));
  return byTitle.length ? byTitle.map((service) => service.name) : [jobTitle(pipeline.job)].filter(Boolean);
}

export function pipelineFact(pipeline: PipelineText, catalog: CatalogService[]): PipelineFact {
  const services = servicesOf(pipeline, catalog);
  const names = services.flatMap((name) => {
    const service = catalog.find((item) => item.name === name);
    return service ? [service.name, service.acrRepo, ...service.aliases] : [name];
  });
  const written = repoFor(names, pipeline.text, true);
  const repo = written || repoFor(names, pipeline.checkouts || "", true);
  return { job: pipeline.job, services, repo, from: written ? "script" : repo ? "builds" : "" };
}

/** Staging pipelines say it first, then patch-release pipelines, then the rest. */
const rank = (job: string) => (/prod|patch|gold/i.test(job) ? (/patch/i.test(job) ? 1 : 2) : 0);

/** One row for each service. When its pipelines disagree, the first by rank is the repository and the others are listed. */
export function serviceRepos(facts: PipelineFact[], catalog: CatalogService[]): ServiceRepoRow[] {
  const rows = new Map<string, ServiceRepoRow>();
  for (const fact of [...facts].sort((a, b) => rank(a.job) - rank(b.job))) {
    for (const service of fact.services) {
      const row = rows.get(service) || { service, repo: "", jobs: [], others: [], known: catalog.some((item) => item.name === service) };
      rows.set(service, row);
      if (!fact.repo) continue;
      const same = (repo: string) => repo.toLowerCase() === fact.repo.toLowerCase();
      if (!row.repo) row.repo = fact.repo;
      if (same(row.repo)) row.jobs.push(fact.job);
      else if (!row.others.some(same)) row.others.push(fact.repo);
    }
  }
  return [...rows.values()].sort((a, b) => a.service.localeCompare(b.service));
}

/** The answer to "which services share a repository": shared ones first, then the rest, then what is not settled. */
export function repoReport(rows: ServiceRepoRow[], read: number, unread: string[], question = "") {
  const groups = new Map<string, ServiceRepoRow[]>();
  for (const row of rows) if (row.repo) groups.set(row.repo.toLowerCase(), [...(groups.get(row.repo.toLowerCase()) || []), row]);
  const asked = plainName(question);
  const all = [...groups.values()].sort((a, b) => b.length - a.length);
  const wanted = asked ? all.filter((group) => group.some((row) => plainName(row.service) === asked) || plainName(group[0].repo).endsWith(asked)) : all;
  const line = (group: ServiceRepoRow[]) => `- ${group[0].repo}: ${group.map((row) => row.service).join(", ")}`;
  const shown = wanted.length ? wanted : all;
  const shared = shown.filter((group) => group.length > 1);
  const single = shown.filter((group) => group.length === 1);
  const split = rows.filter((row) => row.others.length);
  const none = rows.filter((row) => !row.repo).map((row) => row.service);
  return [
    `Read ${read} Jenkins pipelines.${asked && !wanted.length ? ` None of them settles "${question}", so all are listed.` : ""}`,
    shared.length ? `Repositories used by more than one service:\n${shared.map(line).join("\n")}` : "No repository is used by more than one service here.",
    single.length ? `One service each:\n${single.map(line).join("\n")}` : "",
    split.length ? `Their pipelines name different repositories:\n${split.map((row) => `- ${row.service}: ${[row.repo, ...row.others].join(" and ")}`).join("\n")}` : "",
    none.length && !wanted.length ? `No repository found in the pipelines of: ${none.join(", ")}.` : none.length && !asked ? `No repository found in the pipelines of: ${none.join(", ")}.` : "",
    unread.length ? `${unread.length} pipelines could not be read: ${unread.slice(0, 10).join(", ")}${unread.length > 10 ? ", …" : ""}.` : "",
  ].filter(Boolean).join("\n");
}
