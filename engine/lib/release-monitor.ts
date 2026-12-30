/**
 * The rules of the release monitor, with no input or output of their own:
 * is a container stable, which version is safe to go back to, and what the final report says.
 */
import type { JenkinsDiagnosis } from "./error-cause";

export type ContainerState = {
  name: string;
  id: string;
  /** running, restarting, exited, dead, created, paused, or missing. */
  status: string;
  restarts: number;
  exitCode: number;
  oomKilled: boolean;
  startedAt: string;
  /** Empty when the image has no health check. */
  health: string;
  image: string;
  digest: string;
  error: string;
};

export type Sample = { at: number; state: ContainerState };

/** "ignored": a one-time task that ended well, or a name in the pipeline that no deploy uses. */
export type Verdict = { state: "ok" | "failing" | "pending" | "unknown" | "ignored"; reason: string };

/** Bad readings in a row, ten seconds apart, before a container counts as failing. */
const IN_A_ROW = 3;

const DOWN = new Set(["exited", "dead", "restarting", "removing", "created", "missing"]);

/** Down or unhealthy before the release: that version is not one to go back to either. */
export function wasBroken(before?: ContainerState) {
  return Boolean(before && (DOWN.has(before.status) || before.health === "unhealthy"));
}

function downReason(state: ContainerState) {
  if (state.status === "missing") return "the container is not on the server any more";
  if (state.oomKilled) return "it was killed because it ran out of memory (OOMKilled)";
  if (state.status === "restarting") return `it keeps restarting (exit code ${state.exitCode})`;
  if (state.status === "created") return `it was created but never started${state.error ? `: ${state.error}` : ""}`;
  return `it stopped with exit code ${state.exitCode}${state.error ? `: ${state.error}` : ""}`;
}

/**
 * One container over the samples taken so far. A single bad reading never fails a container: it has to be down or
 * unhealthy three times in a row, or restart three times (twice, if the monitoring time is over).
 */
export function judgeContainer(before: ContainerState | undefined, samples: Sample[], done: boolean, now: number, extended = false): Verdict {
  if (!samples.length) return done ? { state: "unknown", reason: "its state could not be read on the server" } : { state: "pending", reason: "" };
  const last = samples[samples.length - 1].state;
  const recent = samples.slice(-IN_A_ROW).map((sample) => sample.state);
  const lasting = (bad: (state: ContainerState) => boolean) => recent.length === IN_A_ROW && recent.every(bad);
  const base = before && before.id === last.id ? before.restarts : 0;
  const restarts = Math.max(0, last.restarts - base);
  if (lasting((state) => DOWN.has(state.status))) {
    // Not there before and not there now: a name in the pipeline that this deploy did not use.
    if (last.status === "missing" && before?.status === "missing") return { state: "ignored", reason: "" };
    if (last.status === "missing" && !before) return done ? { state: "unknown", reason: "the pipeline names this container, but it is not on the server" } : { state: "pending", reason: "" };
    // A one-time task (a migration) ends with exit code 0. A service that ran before and has stopped is down.
    if (last.status === "exited" && last.exitCode === 0 && before?.status !== "running") return { state: "ignored", reason: "finished with exit code 0, like a one-time task" };
    return { state: "failing", reason: downReason(last) };
  }
  if (restarts >= (done ? 2 : 3)) return { state: "failing", reason: last.oomKilled ? "it keeps running out of memory (OOMKilled)" : `it restarted ${restarts} times after the deploy (last exit code ${last.exitCode})` };
  if (lasting((state) => state.health === "unhealthy")) {
    return { state: "failing", reason: "its health check fails" };
  }
  if (!done) return { state: "pending", reason: "" };
  if (last.status === "running" && (!last.health || last.health === "healthy")) {
    if (!restarts) return { state: "ok", reason: "" };
    // One restart can be a slow dependency. It counts as stable once it has stayed up.
    const up = now - (Date.parse(last.startedAt) || now);
    if (up >= 45_000) return { state: "ok", reason: "restarted once, then stayed up" };
    return extended ? { state: "unknown", reason: "it restarted once and had not been up for long when the monitoring ended" } : { state: "pending", reason: "" };
  }
  if (!extended) return { state: "pending", reason: "" };
  if (last.health === "starting") return { state: "unknown", reason: "it is running, but its health check had not finished starting" };
  return { state: "unknown", reason: DOWN.has(last.status) ? downReason(last) : "it had not settled when the monitoring ended" };
}

// Version to go back to ----------------------------------------------------------------------------------------

export type RegistryImage = { digest: string; tags: string[]; created: string };
export type PreviousVersion = {
  tag: string;
  digest: string;
  how: string;
  /** This version is the image GOLD points to: a stable GOLD is a good way back. */
  gold?: boolean;
  /** The image has no fixed tag of its own. This tag is added to its digest first, so the pipeline can deploy it. */
  create?: boolean;
};

const MOVING = /^(?:gold|latest|stable|prod|production|current|main|master|dev|develop|staging|test)$/i;

/** A tag that names one version and does not move: never GOLD or latest. */
export function isFixedTag(tag: string) {
  return /^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$/.test(tag) && !MOVING.test(tag);
}

/** The tag a rollback gives an image that has none of its own. */
export const rollbackTag = (digest: string) => `rollback-${digest.replace(/^sha256:/, "").slice(0, 12)}`;

function versionTag(tags: string[]) {
  const versions = tags.filter((tag) => isFixedTag(tag) && /\d+\.\d+/.test(tag));
  return versions.sort((a, b) => b.localeCompare(a, undefined, { numeric: true }))[0] || "";
}

/** "myreg.azurecr.io/team/api:1.2@sha256:..." -> "team/api". */
export function imageRepo(image: string) {
  const path = image.split("@")[0].replace(/:[^/:]+$/, "");
  const parts = path.split("/");
  if (parts.length > 1 && /[.:]|^localhost$/.test(parts[0])) parts.shift();
  return parts.join("/");
}

/**
 * The version to roll back to, or why there is none.
 * An image is found by its digest, also when moving GOLD left it without any tag.
 * 1. The image that ran before the release.
 * 2. Else the image GOLD pointed to before this release moved it, found again in the registry by its digest.
 * 3. Else the newest version-tagged image pushed before the failing one.
 * The previous version may be the present GOLD image: a patch that crashes over a stable GOLD goes back to that GOLD.
 * Only a failing image is never chosen, whatever tags it carries. When GOLD itself is what fails, the version before it is used.
 */
export function pickPreviousVersion(input: { images: RegistryImage[]; gold: string; failing: string[]; beforeDigest?: string; previousGold?: string }): PreviousVersion | { reason: string } {
  const isGold = (image: RegistryImage) => (input.gold ? image.digest === input.gold : image.tags.some((tag) => /^gold$/i.test(tag)));
  const failing = new Set(input.failing.filter(Boolean));
  const safe = (digest: string) => !failing.has(digest);
  for (const [digest, how] of [
    [input.beforeDigest, "the version that ran before this release"],
    [input.previousGold, "the version GOLD pointed to before this release"],
  ]) {
    const image = digest && safe(digest) ? input.images.find((item) => item.digest === digest) : undefined;
    const tag = image ? versionTag(image.tags) || image.tags.find(isFixedTag) || "" : "";
    if (image) return { tag: tag || rollbackTag(image.digest), digest: image.digest, how: how!, ...(isGold(image) ? { gold: true } : {}), ...(tag ? {} : { create: true }) };
  }
  if (!failing.size) return { reason: "the image that is failing could not be identified, so no other version could be proven safe" };
  const failed = input.images.filter((image) => failing.has(image.digest)).map((image) => Date.parse(image.created) || 0);
  const limit = failed.length ? Math.min(...failed) : Number.POSITIVE_INFINITY;
  const older = input.images
    .filter((image) => safe(image.digest) && versionTag(image.tags) && (Date.parse(image.created) || 0) < limit)
    .sort((a, b) => (Date.parse(b.created) || 0) - (Date.parse(a.created) || 0))[0];
  if (older) return { tag: versionTag(older.tags), digest: older.digest, how: "the newest earlier version in the registry", ...(isGold(older) ? { gold: true } : {}) };
  return { reason: "the registry has no earlier version with a fixed tag" };
}

// Report ---------------------------------------------------------------------------------------------------------

export type ServiceOutcome = {
  service: string;
  job: string;
  /** The tag this release deployed. */
  tag: string;
  state: "running" | "rolled_back" | "rollback_failed" | "failing" | "unverified" | "deploy_failed" | "not_deployed";
  /** The real error, from the container's log or the Jenkins console. */
  error?: string;
  cause?: string;
  fix?: string;
  excerpt?: string;
  /** The error log for the fixing agent. Not kept with the run. */
  log?: string;
  containers: { name: string; note: string }[];
  previous?: PreviousVersion;
  /** Why nothing was rolled back, how the rollback ended, or what still runs. */
  detail?: string;
  jenkins?: JenkinsDiagnosis;
  /** Errors in the live log since this release. `before` says the version before it logged the same error. */
  logErrors?: { line: string; count: number; before: boolean }[];
  /** False when the live log could not be read. */
  logsRead?: boolean;
  /** The failing image is what GOLD points to. */
  gold?: boolean;
  /** It was already down or unhealthy before this release. */
  failedBefore?: boolean;
};

const plural = (count: number, one: string, many = `${one}s`) => `${count} ${count === 1 ? one : many}`;
const inline = (text: string) => `\`${text.replace(/`/g, "'").replace(/\s+/g, " ").trim()}\``;
const names = (outcome: ServiceOutcome) => outcome.containers.map((item) => (item.note ? `${item.name} (${item.note})` : item.name)).join(", ");

export function releaseLead(outcomes: ServiceOutcome[]) {
  const count = (state: ServiceOutcome["state"]) => outcomes.filter((item) => item.state === state).length;
  const parts = [
    count("running") ? `${plural(count("running"), "service")} running successfully` : "",
    count("rolled_back") ? `${count("rolled_back")} rolled back` : "",
    count("rollback_failed") + count("failing") ? `${count("rollback_failed") + count("failing")} failing and needing a person` : "",
    count("deploy_failed") ? `${count("deploy_failed")} that could not be deployed` : "",
    count("not_deployed") ? `${count("not_deployed")} not started` : "",
    count("unverified") ? `${count("unverified")} that could not be verified` : "",
  ].filter(Boolean);
  const good = outcomes.length > 0 && outcomes.every((item) => item.state === "running");
  return `${good ? "Release finished" : "Release finished with problems"}: ${parts.join(", ") || "nothing was deployed"}.`;
}

function evidence(outcome: ServiceOutcome) {
  return [
    outcome.failedBefore ? "- It was already failing before this release, so the version from before the release was not used either." : "",
    outcome.cause ? `- Cause: ${outcome.cause}` : "",
    outcome.fix ? `- Suggested fix: ${outcome.fix}` : "",
    outcome.excerpt ? `\n\`\`\`text\n${outcome.excerpt.replace(/```/g, "'''")}\n\`\`\`` : "",
  ].filter(Boolean);
}

/** What the live logs of the stable services say. Errors the earlier version logged as well are kept apart. */
function liveLogs(running: ServiceOutcome[]) {
  const read = running.filter((item) => item.logsRead);
  const unread = running.filter((item) => item.logsRead === false);
  if (!read.length && !unread.length) return [];
  const list = (before: boolean) =>
    read.flatMap((item) => {
      const errors = (item.logErrors || []).filter((error) => error.before === before);
      return errors.length ? [`- **${item.service}**: ${errors.slice(0, 3).map((error) => `${inline(error.line)} (${error.count}×)`).join(", ")}${errors.length > 3 ? `, and ${plural(errors.length - 3, "other kind", "other kinds")}` : ""}`] : [];
    });
  const fresh = list(false);
  const old = list(true);
  const clean = read.filter((item) => !item.logErrors?.length).length;
  return [
    "",
    "### Live logs, last 30 minutes",
    "",
    ...(clean ? [`No errors since this release in ${clean === read.length ? "any of the services above" : plural(clean, "service")}.`] : []),
    ...(fresh.length ? ["", "New since this release. The containers are stable, but please check these:", "", ...fresh] : []),
    ...(old.length ? ["", "Also logged by the version before this release, so not caused by it:", "", ...old] : []),
    ...(unread.length ? ["", `The logs could not be read for: ${unread.map((item) => item.service).join(", ")}.`] : []),
  ];
}

/** What everyone is told in the notice about a release: services that failed, were rolled back, or were not deployed. */
export function releaseProblems(outcomes: ServiceOutcome[]) {
  return outcomes
    .filter((item) => ["rolled_back", "rollback_failed", "failing", "deploy_failed"].includes(item.state))
    .map((item) => {
      const error = (item.error || "unknown error").replace(/\s+/g, " ").trim().replace(/\.$/, "");
      const line = {
        rolled_back: `${item.service} was crashing due to: ${error}. It was rolled back to tag ${item.previous?.tag}.`,
        rollback_failed: `${item.service} is DOWN or failing due to: ${error}. The rollback${item.previous ? ` to tag ${item.previous.tag}` : ""} did not succeed: ${item.detail || "no reason was recorded"}.`,
        failing: `${item.service} is DOWN or failing due to: ${error}. It was not rolled back: ${item.detail || "no reason was recorded"}.`,
        deploy_failed: `${item.service} was not deployed. ${item.jenkins?.job || item.job} ${item.jenkins ? "failed" : "was not built,"} due to: ${error}. ${item.detail || ""}`.trim(),
      }[item.state as "rolled_back" | "rollback_failed" | "failing" | "deploy_failed"];
      return [line, item.cause ? `  Cause: ${item.cause}` : "", item.fix ? `  Suggested fix: ${item.fix}` : ""].filter(Boolean).join("\n");
    });
}

export function releaseReport(outcomes: ServiceOutcome[], seconds: number) {
  const of = (...states: ServiceOutcome["state"][]) => outcomes.filter((item) => states.includes(item.state));
  const lines: string[] = [`**${releaseLead(outcomes)}**`];
  if (of("running", "rolled_back", "rollback_failed", "failing").length) {
    lines.push("", `Every deployed container was monitored for ${seconds >= 120 ? `${Math.round(seconds / 6) / 10} minutes` : `${seconds} seconds`} after the deploy.`);
  }
  const running = of("running");
  if (running.length) {
    lines.push("", "### Running successfully", "", "| Service | Tag | Containers |", "|---|---|---|");
    for (const item of running) lines.push(`| ${item.service} | ${item.tag || "-"} | ${names(item) || "-"} |`);
  }
  lines.push(...liveLogs(running));
  const back = of("rolled_back");
  if (back.length) {
    lines.push("", "### Rolled back");
    for (const item of back) {
      lines.push("", `This service - **${item.service}** is crashing due to the error ${inline(item.error || "unknown error")}, so we have rolled back to the previous version with tag **${item.previous?.tag}**.`, "");
      lines.push(`- Rolled back to: ${item.previous?.how} (${item.previous?.digest.slice(0, 19)}…).${item.previous?.gold ? " It is the present GOLD image, which was not the one crashing." : ""}${item.previous?.create ? " That image had no version tag of its own, so this tag was added to it." : ""} ${item.detail || ""}`.trim());
      if (item.gold) lines.push(`- GOLD still points to the crashing image. ${item.job} is now set to TAG=${item.previous?.tag}, so do not deploy GOLD for this service until a fixed image is released.`);
      lines.push(...evidence(item));
    }
  }
  const stuck = of("rollback_failed", "failing");
  if (stuck.length) {
    lines.push("", "### Failing: a person needs to act");
    for (const item of stuck) {
      lines.push("", `This service - **${item.service}** is crashing due to the error ${inline(item.error || "unknown error")}. ${item.state === "failing" ? "It was not rolled back" : `The rollback${item.previous ? ` to tag **${item.previous.tag}**` : ""} did not succeed`}: ${item.detail || "no reason was recorded"}.`, "");
      lines.push(...evidence(item));
    }
  }
  const failed = of("deploy_failed");
  if (failed.length) {
    lines.push("", "### Could not be deployed");
    for (const item of failed) {
      const jenkins = item.jenkins;
      lines.push("", `**${item.service}** was not deployed. ${jenkins ? `${jenkins.job || item.job}${jenkins.build ? ` build #${jenkins.build}` : ""} failed${jenkins.stage ? ` in the stage **${jenkins.stage}**` : ""}` : `${item.job} was not built,`} due to the error ${inline(item.error || "unknown error")}.`, "");
      if (item.detail) lines.push(`- ${item.detail}`);
      lines.push(...evidence(item));
      if (jenkins?.url) lines.push("", `[Open the Jenkins console](${jenkins.url})`);
    }
  }
  const unsure = of("unverified");
  if (unsure.length) {
    lines.push("", "### Could not be verified", "", "Jenkins deployed these, but the console could not confirm that their containers are stable. Nothing was rolled back.", "");
    for (const item of unsure) lines.push(`- **${item.service}** (${item.tag || "no tag"}): ${item.detail || "its containers could not be read"}`);
  }
  const never = of("not_deployed");
  if (never.length) {
    lines.push("", "### Not started", "", `These were not deployed, so they still run their earlier version: ${never.map((item) => item.service).join(", ")}.`);
  }
  return lines.join("\n");
}
