/**
 * After a release: watch every deployed container for two minutes, roll a crashing service back on its own, and say
 * what really went wrong. Everything it touches comes in through `Io`, so the same code runs in the tests.
 *
 * Order of work: prepareWatch() before the first build (what runs now, and on which tag), the builds, then runWatch().
 */
import type { HandOff } from "../fix-agent";
import { errorKinds, findRootCause, focusLog, linesSince, type JenkinsDiagnosis } from "../error-cause";
import {
  imageRepo,
  isFixedTag,
  judgeContainer,
  pickPreviousVersion,
  wasBroken,
  type ContainerState,
  type PreviousVersion,
  type RegistryImage,
  type Sample,
  type ServiceOutcome,
  type Verdict,
} from "../release-monitor";

/** Where a deploy job puts its containers, read from its pipeline. */
export type Target = {
  ok: boolean;
  reason: string;
  /** Jobs with the same key deploy to the same server and are read together. */
  key: string;
  host: string;
  user: string;
  pem: string;
  machine: string;
  containers: string[];
  tag: string;
  branch: string;
};
export type Listed = { name: string; image: string; id: string };
export type BuildResult = { ok: boolean; summary: string; diagnosis?: JenkinsDiagnosis };

export type Io = {
  target(job: string): Promise<Target>;
  /** Every container on the target's server. */
  list(target: Target): Promise<Listed[]>;
  /** The state of the named containers. A name that is not on the server comes back as "missing". Throws when unreadable. */
  states(target: Target, names: string[]): Promise<ContainerState[]>;
  /** The container's live log of the last 30 minutes, each line with its time. */
  logs(target: Target, name: string): Promise<string>;
  images(repo: string): Promise<RegistryImage[]>;
  digest(repo: string, tag: string): Promise<string>;
  /** The backend's yes or no for one rollback of a job this approved run deployed. */
  authorize(request: { job: string; tag: string; digest: string; gold_digest: string; failing_digest: string; reason: string; adds_tag?: boolean }): Promise<{ ok: boolean; reason: string }>;
  /** Give an image that has no fixed tag one, so a pipeline can deploy it. Never moves an existing tag. */
  tagImage(repo: string, digest: string, tag: string): Promise<BuildResult>;
  setTag(job: string, args: Record<string, string>): Promise<BuildResult>;
  build(job: string, args: Record<string, string>): Promise<BuildResult>;
  /** Claude's reading of a log nothing in code explains. Empty strings when it does not answer. */
  explain(log: string, error: string): Promise<{ error: string; cause: string; fix: string }>;
  aborted(): boolean;
  /** Save and show the state of the watch. */
  save(note: string, percent: number): Promise<void>;
  now(): number;
  sleep(ms: number): Promise<void>;
};

export type Unit = {
  job: string;
  services: string[];
  repos: string[];
  /** The tag this release deploys, and the build step's own arguments, reused by a rollback. */
  tag: string;
  args: Record<string, string>;
  containers: string[];
  host: string;
  beforeTag: string;
  beforeBranch: string;
  before: ContainerState[];
  listed: Listed[];
  /** What GOLD pointed to in each repository before this release. */
  goldBefore?: Record<string, string>;
  /** The kinds of error it already logged in the 30 minutes before this release. */
  errorsBefore?: string[];
  /** Set just before a rollback starts, so a restart of the console carries on with it. */
  rollback?: PreviousVersion & { /** The failing image is what GOLD points to. */ gold: boolean; /** The version gone back to is. */ isGold?: boolean };
  failedBefore?: boolean;
  found?: { error: string; cause: string; fix: string; excerpt: string; log?: string; containers: { name: string; note: string }[] };
  outcome?: ServiceOutcome;
};

export type ReleaseWatch = {
  phase: "preparing" | "deploying" | "monitoring" | "rolling_back" | "done";
  seconds: number;
  /** When the release began. Older log lines belong to the version before it. */
  began_at?: number;
  started_at: number;
  ends_at: number;
  note: string;
  /** What a rollback is doing, next to the monitoring of the other services. */
  rolling?: string;
  units: Unit[];
  /** One line per container for the chat, while it is being watched. */
  /** Which failed services were handed to the fixing agent. Set once, so a restart does not call it again. */
  handoffs?: HandOff[];
  live: { service: string; container: string; state: "watching" | "ok" | "failing" | "unknown"; note: string }[];
};

export type BuildStatus = { status: "succeeded" | "failed" | "not_started"; diagnosis?: JenkinsDiagnosis; summary?: string; /** The console stopped during the build, so nobody saw how it ended. */ unknown?: boolean };

export function watchSeconds() {
  const asked = Number(process.env.RELEASE_MONITOR_SECONDS || "");
  // Two minutes is the least the team asked for. A longer time can be set; a shorter one cannot.
  return Number.isFinite(asked) && asked > 120 ? Math.min(asked, 1800) : 120;
}

const TICK_MS = 10_000;
const EXTRA_MS = 60_000;

async function pooled<T>(items: T[], size: number, work: (item: T) => Promise<void>) {
  const queue = [...items];
  await Promise.all(Array.from({ length: Math.min(size, queue.length) }, async () => {
    for (let next = queue.shift(); next !== undefined; next = queue.shift()) await work(next);
  }));
}

/** Targets hold a private key, so they stay in memory and are never saved with the run. */
const targets = new Map<string, Target>();
async function targetFor(io: Io, job: string) {
  const known = targets.get(job);
  if (known?.ok) return known;
  const read = await io.target(job).catch((err): Target => ({ ok: false, reason: err instanceof Error ? err.message : "the pipeline could not be read", key: "", host: "", user: "", pem: "", machine: "", containers: [], tag: "", branch: "" }));
  targets.set(job, read);
  return read;
}

const plain = (text: string) => text.toLowerCase().replace(/[^a-z0-9]/g, "");
/** Containers whose name or image is called exactly like the service. Used when neither its pipeline nor its registry entry says more. */
const ofNames = (listed: Listed[], names: string[]) => listed.filter((item) => names.some((name) => plain(name) === plain(item.name) || plain(name) === plain(imageRepo(item.image).split("/").pop() || "")));
const ofRepos = (listed: Listed[], repos: string[]) => listed.filter((item) => repos.some((repo) => imageRepo(item.image).toLowerCase() === repo.toLowerCase()));

/** Before the first build: what each job runs now, so a crash can be told from an old problem and undone. */
export async function prepareWatch(io: Io, jobs: Pick<Unit, "job" | "services" | "repos" | "tag" | "args">[]): Promise<ReleaseWatch> {
  const began = io.now();
  const units: Unit[] = jobs.map((job) => ({ ...job, containers: [], host: "", beforeTag: "", beforeBranch: "", before: [], listed: [] }));
  // Every pipeline is read first: two of them can deploy the same image, and a container that one names is not the other's.
  await pooled(units, 4, async (unit) => {
    targets.delete(unit.job);
    unit.containers = (await targetFor(io, unit.job)).containers;
  });
  const named = new Set(units.flatMap((unit) => unit.containers));
  await pooled(units, 4, async (unit) => {
    unit.goldBefore = Object.fromEntries(await Promise.all(unit.repos.map(async (repo) => [repo, await io.digest(repo, "GOLD").catch(() => "")])));
    const target = await targetFor(io, unit.job);
    unit.beforeTag = target.tag;
    // A build that names no tag deploys the one saved on the job.
    unit.tag ||= target.tag || "GOLD";
    unit.beforeBranch = target.branch;
    unit.host = target.machine || target.host;
    if (!target.ok) return;
    try {
      unit.listed = await io.list(target);
      if (!unit.containers.length) unit.containers = ofRepos(unit.listed, unit.repos).map((item) => item.name).filter((name) => !named.has(name));
      if (!unit.containers.length && !unit.repos.length) unit.containers = ofNames(unit.listed, unit.services).map((item) => item.name);
      if (unit.containers.length) unit.before = await io.states(target, unit.containers);
      const logs = await Promise.all(unit.containers.map((name) => io.logs(target, name).catch(() => "")));
      unit.errorsBefore = [...new Set(logs.flatMap((log) => errorKinds(log).map((kind) => kind.key)))].slice(0, 100);
    } catch {
      // Without the earlier state the release still runs; the rollback then uses the registry.
    }
  });
  return { phase: "deploying", seconds: watchSeconds(), began_at: began, started_at: 0, ends_at: 0, note: "", units, live: [] };
}

type Reading = { unit: Unit; samples: Map<string, Sample[]>; unreadable: string };

/** One reading of every unit's containers. Units on the same server share one sign-in. */
async function readAll(io: Io, readings: Reading[]) {
  const hosts = new Map<string, { target: Target; readings: Reading[] }>();
  for (const reading of readings) {
    const target = await targetFor(io, reading.unit.job);
    if (!target.ok) {
      reading.unreadable = target.reason;
      continue;
    }
    if (!reading.unit.containers.length) {
      reading.unreadable = "no container of this service was found on the server its pipeline deploys to";
      continue;
    }
    const host = hosts.get(target.key) || { target, readings: [] };
    host.readings.push(reading);
    hosts.set(target.key, host);
  }
  await Promise.all([...hosts.values()].map(async (host) => {
    const wanted = [...new Set(host.readings.flatMap((reading) => reading.unit.containers))];
    try {
      const states = await io.states(host.target, wanted);
      const at = io.now();
      for (const reading of host.readings) {
        reading.unreadable = "";
        for (const state of states.filter((item) => reading.unit.containers.includes(item.name))) {
          const samples = reading.samples.get(state.name) || [];
          samples.push({ at, state });
          reading.samples.set(state.name, samples);
        }
      }
    } catch (err) {
      for (const reading of host.readings) reading.unreadable = err instanceof Error ? err.message.split("\n")[0].slice(0, 200) : "the server did not answer";
    }
  }));
}

type UnitVerdict = { state: "ok" | "failing" | "pending" | "unknown"; containers: { name: string; note: string; state: Verdict["state"] }[] };

function judgeUnit(reading: Reading, done: boolean, now: number, extended: boolean, fresh = false): UnitVerdict {
  const containers = reading.unit.containers.map((name) => {
    const seen = reading.unit.before.find((item) => item.name === name);
    // After a rollback the containers are new again: only whether each one existed still counts.
    const verdict = judgeContainer(fresh && seen ? { ...seen, id: "" } : seen, reading.samples.get(name) || [], done, now, extended);
    return { name, note: verdict.reason, state: verdict.state };
  });
  const has = (state: string) => containers.some((item) => item.state === state);
  const state = has("failing") ? "failing" : has("pending") || (!containers.length && !done) ? "pending" : has("unknown") || !has("ok") ? "unknown" : "ok";
  return { state, containers };
}

/** Watch some units until each is settled. onFailing is told once per unit, as soon as it is certain. */
async function observe(io: Io, units: Unit[], seconds: number, options: { fresh?: boolean; onTick?: (readings: Reading[], verdicts: Map<Unit, UnitVerdict>, left: number) => Promise<void>; onFailing?: (unit: Unit, verdict: UnitVerdict) => void }) {
  const readings: Reading[] = units.map((unit) => ({ unit, samples: new Map(), unreadable: "" }));
  const settled = new Map<Unit, UnitVerdict>();
  const started = io.now();
  const end = started + seconds * 1000;
  while (true) {
    if (io.aborted()) return { settled, readings, aborted: true };
    const open = readings.filter((reading) => !settled.has(reading.unit));
    await readAll(io, open);
    const now = io.now();
    const done = now >= end;
    const extended = now >= end + EXTRA_MS;
    const verdicts = new Map<Unit, UnitVerdict>(settled);
    for (const reading of open) {
      const verdict = judgeUnit(reading, done, now, extended, options.fresh);
      verdicts.set(reading.unit, verdict);
      if (verdict.state === "failing" || (done && verdict.state !== "pending")) {
        settled.set(reading.unit, verdict);
        if (verdict.state === "failing") options.onFailing?.(reading.unit, verdict);
      }
    }
    await options.onTick?.(readings, verdicts, Math.max(0, Math.round((end - now) / 1000)));
    if (settled.size === units.length) return { settled, readings, aborted: false };
    const wake = Math.min(io.now() + TICK_MS, now < end ? end : Number.POSITIVE_INFINITY);
    while (io.now() < wake && !io.aborted()) await io.sleep(Math.min(1000, wake - io.now()));
  }
}

const label = (unit: Unit) => unit.services.join(" and ") || unit.job.split("/").pop() || unit.job;

/** The real error of a crashing unit, read from its containers' own logs before anything replaces them. */
async function readCause(io: Io, watch: ReleaseWatch, unit: Unit, verdict: UnitVerdict) {
  const target = await targetFor(io, unit.job);
  const bad = verdict.containers.filter((item) => item.state === "failing");
  let best: { error: string; cause: string; fix: string; excerpt: string; log?: string } = { error: "", cause: "", fix: "", excerpt: "" };
  for (const item of bad) {
    if (/ran out of memory|OOMKilled/i.test(item.note)) {
      best = { error: `${item.name}: ${item.note}`, cause: "The process used more memory than the container is allowed.", fix: "Raise the container's memory limit, or lower what the service loads at start.", excerpt: "" };
      break;
    }
    const all = await io.logs(target, item.name).catch(() => "");
    // An old error of a container that was not replaced must not be blamed on this release.
    const log = linesSince(all, watch.began_at || 0) || all;
    const found = { ...findRootCause(log), log: focusLog(log, 8000) };
    if (found.error && !found.cause) {
      const read = await io.explain(log, found.error).catch(() => ({ error: "", cause: "", fix: "" }));
      Object.assign(found, { cause: read.cause, fix: read.fix, error: read.error || found.error });
    }
    if (!best.error || (!best.cause && found.cause)) best = found;
  }
  if (!best.error) best = { ...best, error: bad.map((item) => `${item.name}: ${item.note}`).join("; ") || "the container is not stable" };
  return { ...best, containers: bad.map(({ name, note }) => ({ name, note })) };
}

/** A version of every image this job deploys that is not the failing one. It may be the present GOLD. */
async function chooseVersion(io: Io, unit: Unit, running: ContainerState[], built: boolean, broken: string[]) {
  const fromContainers = running.map((state) => imageRepo(state.image)).filter((repo) => repo && !/^sha256$/.test(repo));
  const repos = unit.repos.length ? unit.repos : [...new Set(fromContainers)];
  if (!repos.length) return { reason: "the service registry names no image repository for it, so no earlier version could be looked up" };
  let first: (Omit<PreviousVersion, "gold"> & { repo: string; gold: string; failing: string[] }) | null = null;
  const images: { repo: string; digest: string; add: boolean }[] = [];
  for (const repo of repos) {
    const own = (state: ContainerState) => imageRepo(state.image).toLowerCase() === repo.toLowerCase();
    const gold = await io.digest(repo, "GOLD").catch(() => "");
    const pinned = !unit.args.repo || unit.args.repo === repo ? unit.args.expect_digest || unit.args.digest || "" : "";
    const deployed = pinned || (unit.tag ? await io.digest(repo, unit.tag).catch(() => "") : "");
    const before = unit.before.find((state) => own(state) && state.digest)?.digest || (unit.before.length === 1 ? unit.before[0].digest : "");
    // A failed build can leave the old container stopped. Its image is not at fault, so it stays a version to go back to.
    const seen = running.filter((state) => own(state) && (built || state.digest !== before)).map((state) => state.digest);
    // An image that was already failing before the release is no way back: the version before that one is.
    const failing = [...new Set([deployed, ...seen, ...broken].filter(Boolean))];
    // A job that deploys two images takes one tag for both, so the tag has to lead to an earlier version in each repository.
    const there: string = first ? await io.digest(repo, first.tag).catch(() => "") : "";
    if (there && !failing.includes(there)) {
      images.push({ repo, digest: there, add: false });
      continue;
    }
    const unsafe = first ? { reason: `tag ${first.tag} is not an earlier version in ${repo} as well, and this job deploys both images with one tag` } : null;
    if (unsafe && (there || !first?.create)) return unsafe;
    let known: RegistryImage[] = [];
    try {
      known = await io.images(repo);
    } catch (err) {
      return { reason: err instanceof Error ? err.message.replace(/\.$/, "") : `the images of ${repo} could not be read` };
    }
    const pick = pickPreviousVersion({ images: known, gold, failing, beforeDigest: before, previousGold: unit.goldBefore?.[repo] });
    if ("reason" in pick) return unsafe || pick;
    images.push({ repo, digest: pick.digest, add: Boolean(first || pick.create) });
    first ||= { ...pick, repo, gold, failing };
  }
  return { ...first!, failing: first!.failing[0] || "", goldFails: Boolean(first!.gold && first!.failing.includes(first!.gold)), images };
}

/** Roll one job back, then watch it again. Never throws; the outcome says how it ended. */
async function rollBack(io: Io, watch: ReleaseWatch, unit: Unit, verdict: UnitVerdict | null, reading: Reading | undefined, build: BuildStatus): Promise<ServiceOutcome> {
  const base: ServiceOutcome = { service: label(unit), job: unit.job, tag: unit.tag, state: "failing", containers: [], ...(build.diagnosis ? { jenkins: build.diagnosis } : {}) };
  if (verdict && !unit.found) unit.found = await readCause(io, watch, unit, verdict);
  const found = unit.found || { error: "", cause: "", fix: "", excerpt: "", containers: [] };
  Object.assign(base, found);
  // When Jenkins itself failed, its console says why the container is down.
  if (build.diagnosis?.error) Object.assign(base, { error: build.diagnosis.error, cause: build.diagnosis.cause, fix: build.diagnosis.fix, excerpt: build.diagnosis.excerpt, log: build.diagnosis.log });
  if (!unit.rollback) {
    const broken = unit.before.filter((state) => found.containers.some((item) => item.name === state.name) && wasBroken(state));
    if (broken.length) base.failedBefore = unit.failedBefore = true;
    const running = found.containers.map((item) => reading?.samples.get(item.name)?.map((sample) => sample.state).filter((state) => state.status !== "missing").at(-1)).filter((state): state is ContainerState => Boolean(state));
    const pick = await chooseVersion(io, unit, running, build.status === "succeeded", broken.map((state) => state.digest));
    if ("reason" in pick) return { ...base, detail: pick.reason };
    if (io.aborted()) return { ...base, detail: "the operation was aborted before the rollback started" };
    const allowed = await io.authorize({ job: unit.job, tag: pick.tag, digest: pick.digest, gold_digest: pick.gold, failing_digest: pick.failing, reason: base.error || "", ...(pick.images.some((image) => image.add) ? { adds_tag: true } : {}) });
    if (!allowed.ok) return { ...base, previous: { tag: pick.tag, digest: pick.digest, how: pick.how }, detail: `the rollback was refused (${allowed.reason.replace(/\.$/, "")})` };
    for (const image of pick.images.filter((item) => item.add)) {
      const tagged = await io.tagImage(image.repo, image.digest, pick.tag).catch((err): BuildResult => ({ ok: false, summary: err instanceof Error ? err.message : "the tag was not added" }));
      if (!tagged.ok) return { ...base, previous: { tag: pick.tag, digest: pick.digest, how: pick.how }, detail: `its previous image has no tag, and adding one failed (${tagged.summary.replace(/\.$/, "")})` };
    }
    // A tag can move. It is read once more right before anything changes.
    const now = await io.digest(pick.repo, pick.tag).catch(() => "");
    if (now !== pick.digest || !isFixedTag(pick.tag)) return { ...base, detail: `tag ${pick.tag} no longer points to the version that was checked` };
    unit.rollback = { tag: pick.tag, digest: pick.digest, how: pick.how, create: pick.create, isGold: pick.gold === pick.digest, gold: pick.goldFails };
  }
  const back = unit.rollback;
  base.failedBefore = unit.failedBefore;
  base.previous = { tag: back.tag, digest: back.digest, how: back.how, create: back.create, ...(back.isGold ? { gold: true } : {}) };
  base.gold = back.gold;
  watch.rolling = `Rolling ${label(unit)} back to ${back.tag}.`;
  await io.save(watch.note, 90);
  const params = Object.fromEntries(Object.entries(unit.args).filter(([key]) => key.startsWith("param.")));
  // The branch goes back too when the release changed it.
  const args = { ...params, service: unit.services[0] || "", TAG: back.tag, tag: back.tag, ...(unit.args.BRANCH && unit.beforeBranch ? { BRANCH: unit.beforeBranch } : {}) };
  const set = await io.setTag(unit.job, args).catch((err): BuildResult => ({ ok: false, summary: err instanceof Error ? err.message : "the tag was not saved" }));
  if (!set.ok) return { ...base, state: "rollback_failed", detail: set.summary.replace(/\.$/, "") };
  const built = await io.build(unit.job, args).catch((err): BuildResult => ({ ok: false, summary: err instanceof Error ? err.message : "Jenkins did not answer" }));
  if (!built.ok) return { ...base, state: "rollback_failed", detail: `Jenkins could not deploy it${built.diagnosis?.stage ? ` (stage ${built.diagnosis.stage})` : ""}: ${(built.diagnosis?.error || built.summary).replace(/\.$/, "")}` };
  watch.rolling = `${label(unit)} is back on ${back.tag}. Checking that it stays up.`;
  await io.save(watch.note, 95);
  const after = await observe(io, [unit], watch.seconds, { fresh: true });
  if (after.aborted) return { ...base, state: "rolled_back", detail: "The operation was aborted before the rollback had been watched." };
  const result = after.settled.get(unit);
  if (result?.state === "failing") return { ...base, state: "rollback_failed", detail: `${result.containers.filter((item) => item.state === "failing").map((item) => `${item.name}: ${item.note}`).join("; ")} on the previous version as well` };
  const digests = after.readings[0]?.unit.containers.map((name) => after.readings[0].samples.get(name)?.at(-1)?.state.digest || "").filter(Boolean) || [];
  if (digests.length && unit.repos.length <= 1 && !digests.includes(back.digest)) return { ...base, state: "rollback_failed", detail: "Jenkins finished, but the containers do not run the previous image" };
  return {
    ...base,
    state: "rolled_back",
    detail: result?.state === "ok" ? `It was then watched for ${Math.round(watch.seconds / 60)} minutes and is stable.` : `Jenkins deployed it, but its containers could not be confirmed as stable (${result?.containers.find((item) => item.note)?.note || after.readings[0]?.unreadable || "no reading"}). Please check it.`,
  };
}

/** Containers the deploy created that the pipeline script does not name in plain text. */
async function findNewContainers(io: Io, units: Unit[], all: Unit[]) {
  const claimed = new Set(all.flatMap((unit) => unit.containers));
  await pooled(units, 4, async (unit) => {
    const target = await targetFor(io, unit.job);
    if (!target.ok) return;
    const listed = await io.list(target).catch(() => [] as Listed[]);
    const own = unit.repos.length ? ofRepos(listed, unit.repos) : unit.containers.length ? [] : ofNames(listed, unit.services);
    const fresh = own.filter((item) => !claimed.has(item.name) && !unit.listed.some((old) => old.id === item.id));
    unit.containers.push(...fresh.map((item) => item.name));
  });
}

/** The errors a stable service logged since the release, for the report. They never cause a rollback on their own. */
async function readLiveLogs(io: Io, watch: ReleaseWatch, unit: Unit) {
  const target = await targetFor(io, unit.job);
  try {
    const logs = await Promise.all(unit.containers.map((name) => io.logs(target, name)));
    const kinds = errorKinds(logs.map((log) => linesSince(log, watch.began_at || 0)).join("\n"));
    const before = new Set(unit.errorsBefore || []);
    Object.assign(unit.outcome!, { logsRead: true, logErrors: kinds.slice(0, 20).map(({ key, line, count }) => ({ line, count, before: before.has(key) })) });
  } catch {
    unit.outcome!.logsRead = false;
  }
}

/** The monitoring itself. Fills in every unit's outcome and returns them. `all` are the units of the whole release. */
export async function runWatch(io: Io, watch: ReleaseWatch, builds: Map<string, BuildStatus>, all = watch.units): Promise<ServiceOutcome[]> {
  const status = (unit: Unit) => builds.get(unit.job) || { status: "not_started" as const };
  for (const unit of watch.units) {
    if (!unit.outcome && status(unit).status === "not_started") unit.outcome = { service: label(unit), job: unit.job, tag: unit.tag, state: "not_deployed", containers: [] };
  }
  const open = watch.units.filter((unit) => !unit.outcome);
  let queue: Promise<void> = Promise.resolve();
  const readings = new Map<Unit, Reading>();
  const later = (unit: Unit, verdict: UnitVerdict | null) => {
    // Rollbacks run one after the other, while the other services are still being watched.
    queue = queue.then(async () => {
      if (io.aborted()) return;
      try {
        unit.outcome = await rollBack(io, watch, unit, verdict, readings.get(unit), status(unit));
      } catch (err) {
        unit.outcome = { service: label(unit), job: unit.job, tag: unit.tag, state: "rollback_failed", containers: [], ...unit.found, detail: err instanceof Error ? err.message : "the rollback stopped" };
      }
      watch.rolling = "";
      await io.save(watch.note, 95);
    });
  };
  // A rollback the console was in the middle of when it restarted is finished first.
  const resumed = open.filter((unit) => unit.rollback);
  for (const unit of resumed) later(unit, null);
  const watched = open.filter((unit) => !unit.rollback);
  if (watched.length) {
    watch.phase = "monitoring";
    watch.started_at = io.now();
    watch.ends_at = watch.started_at + watch.seconds * 1000;
    await io.save("Monitoring.", 1);
    await findNewContainers(io, watched, all);
    // Jenkins failed and nothing was replaced: there is no new container to wait two minutes for.
    const deployed = watched.some((unit) => status(unit).status === "succeeded" || status(unit).unknown);
    const seen = await observe(io, watched, deployed || !(await untouched(io, watched)) ? watch.seconds : 0, {
      onFailing: (unit, verdict) => later(unit, verdict),
      onTick: async (all, verdicts, left) => {
        for (const reading of all) readings.set(reading.unit, reading);
        watch.live = [...verdicts].flatMap(([unit, verdict]) => verdict.containers.map((item) => ({ service: label(unit), container: item.name, state: item.state === "pending" ? ("watching" as const) : item.state === "ignored" ? ("ok" as const) : item.state, note: item.note })));
        const total = watch.live.length;
        const failing = watch.live.filter((item) => item.state === "failing").length;
        await io.save(`Monitoring ${total} container${total === 1 ? "" : "s"}${failing ? `, ${failing} failing` : ""}: ${left} s left.`, Math.min(90, Math.max(1, Math.round((1 - left / watch.seconds) * 90))));
      },
    });
    for (const reading of seen.readings) {
      const unit = reading.unit;
      const verdict = seen.settled.get(unit);
      if (!verdict || verdict.state === "failing") continue;
      const build = status(unit);
      const containers = verdict.containers.filter((item) => item.state === "ok" || item.note).map(({ name, note }) => ({ name, note }));
      const outcome: ServiceOutcome = { service: label(unit), job: unit.job, tag: unit.tag, state: "running", containers };
      if (build.unknown) {
        unit.outcome = { ...outcome, state: "unverified", detail: `the console restarted during its deploy. Its containers ${verdict.state === "ok" ? "are stable" : "could not be confirmed as stable"}, but please check in Jenkins which version they run` };
        continue;
      }
      if (build.status === "failed") {
        const jenkins = build.diagnosis;
        const same = unit.before.length > 0 && unit.before.every((state) => reading.samples.get(state.name)?.at(-1)?.state.id === state.id);
        unit.outcome = {
          ...outcome,
          state: "deploy_failed",
          error: jenkins?.error || build.summary || "",
          cause: jenkins?.cause,
          fix: jenkins?.fix,
          excerpt: jenkins?.excerpt,
          log: jenkins?.log,
          jenkins,
          detail: verdict.state === "ok" ? (same ? "The version from before this release is still running, so nothing had to be rolled back." : "Its containers are up and stable, but the pipeline did not finish. Please check which version they run.") : `Its containers could not be confirmed as stable: ${reading.unreadable || verdict.containers.find((item) => item.note)?.note || "no reading"}.`,
        };
        continue;
      }
      if (verdict.state !== "ok") {
        unit.outcome = { ...outcome, state: "unverified", detail: verdict.containers.filter((item) => item.state === "unknown").map((item) => `${item.name}: ${reading.samples.get(item.name)?.length ? item.note : reading.unreadable || item.note}`).join("; ") || reading.unreadable };
        continue;
      }
      // Jenkins said SUCCESS but nothing was replaced: the new version is not what runs.
      const last = unit.containers.map((name) => reading.samples.get(name)?.at(-1)?.state).filter((state): state is ContainerState => Boolean(state));
      const kept = last.length > 0 && last.every((state) => unit.before.some((old) => old.name === state.name && old.id === state.id));
      unit.outcome = kept ? { ...outcome, state: "unverified", detail: "Jenkins reported success, but its containers were not replaced, so the earlier version is still running" } : outcome;
    }
  }
  await pooled(watched.filter((unit) => unit.outcome?.state === "running"), 4, (unit) => readLiveLogs(io, watch, unit));
  if (watch.units.some((unit) => !unit.outcome)) {
    watch.phase = "rolling_back";
    await io.save(watch.note, 92);
  }
  await queue;
  for (const unit of watch.units) unit.outcome ||= { service: label(unit), job: unit.job, tag: unit.tag, state: "unverified", containers: [], detail: "the monitoring was stopped" };
  watch.phase = "done";
  for (const unit of watch.units) targets.delete(unit.job);
  return watch.units.map((unit) => unit.outcome!);
}

/** True when every container is still the one from before the release, and up. */
async function untouched(io: Io, units: Unit[]) {
  for (const unit of units) {
    const target = await targetFor(io, unit.job);
    if (!target.ok) continue;
    if (!unit.before.length) return false;
    const now = await io.states(target, unit.containers).catch(() => null);
    if (!now || !now.every((state) => state.status === "running" && unit.before.some((old) => old.name === state.name && old.id === state.id))) return false;
  }
  return true;
}
