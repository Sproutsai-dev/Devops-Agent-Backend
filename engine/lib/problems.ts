/**
 * Which problems people are told about, and when. One problem is one notice, however long it lasts and however often the
 * check sees it. Only a service that is down is mailed, once. Pure, so it can be tested without Prometheus.
 */

export type Problem = {
  /** One problem has one key for as long as it lasts. */
  key: string;
  /** Problems with the same group that start together are told in one notice (two full disks on one server). */
  group: string;
  /** 1: degraded, or an alert. 2: down or restarting again and again. Only a higher rank is told about again. */
  rank: number;
  /** A service that is down: the one kind of problem that is mailed. */
  mail: boolean;
  /** Told at once. Otherwise it must be seen in two checks in a row, so one busy minute is not a problem. */
  sure: boolean;
  source: "health" | "prometheus" | "webhook";
  title: string;
  /** Degraded, Stopped, Down, Restarting, or the severity of an alert. */
  status: string;
  /** The service, or the alert's name. */
  name: string;
  server: string;
  reason: string;
  href: string;
};

/** A problem that has not been over for long enough yet. Saved, so a restart does not tell people again. */
export type OpenProblem = { key: string; source: Problem["source"]; rank: number; told: boolean; mailed?: boolean; since: number; seen: number; quiet_since?: number };

/** A problem is over when it was not seen for this long. One that comes back sooner is the same problem. */
export const OVER_AFTER_MS = 30 * 60_000;
/** The same for a degraded service or an alert. An error rate can cross its limit many times a day. */
export const DEGRADED_OVER_AFTER_MS = 6 * 60 * 60_000;
/** A stopped container that is still not back after this is down. A deploy or a short stop is over sooner. */
export const DOWN_MAIL_AFTER_SEC = 5 * 60;
/** A problem nothing can be read about anymore (the server left Prometheus) is forgotten after this. */
export const FORGET_AFTER_MS = 7 * 24 * 60 * 60_000;
/** This many restarts in 30 minutes is a service that keeps restarting. */
export const RESTART_LOOP = 3;

/** What to do about a problem now: show a notice, send a mail, or both. */
export type News = Problem & { since: number; notice: boolean; mailNow: boolean };

/**
 * One check. `clear` says whether an open problem was looked for and is gone; when it could not be looked for (Prometheus
 * did not answer), the problem stays open and nobody is told anything.
 */
export function trackProblems(open: OpenProblem[], current: Problem[], clear: (item: OpenProblem) => boolean, now: number) {
  const seen = new Map(current.map((problem) => [problem.key, problem]));
  const next: OpenProblem[] = [];
  const news: News[] = [];
  for (const item of open) {
    // An alert that Prometheus shows is over when Prometheus no longer shows it, also when a webhook told about it first.
    const problem = seen.get(item.key);
    if (problem) {
      seen.delete(item.key);
      // Saved before `mailed` existed: everything that was told was mailed too.
      const mailed = item.mailed ?? (item.told && item.rank > 1);
      const kept: OpenProblem = { mailed: mailed || problem.mail, key: item.key, source: problem.source === "prometheus" ? "prometheus" : item.source, rank: item.rank, told: item.told, since: item.since, seen: now };
      const notice = !item.told || problem.rank > item.rank;
      const mailNow = problem.mail && !mailed;
      if (notice || mailNow) news.push({ ...problem, since: item.since, notice, mailNow });
      if (notice) {
        Object.assign(kept, { told: true, rank: problem.rank });
      }
      next.push(kept);
    } else if (!clear(item)) {
      if (now - item.seen < FORGET_AFTER_MS) next.push(item);
    } else if (item.told) {
      const quiet = item.quiet_since ?? now;
      if (now - quiet < (item.rank > 1 ? OVER_AFTER_MS : DEGRADED_OVER_AFTER_MS)) next.push({ ...item, quiet_since: quiet });
    }
  }
  for (const problem of seen.values()) {
    next.push({ key: problem.key, source: problem.source, rank: problem.rank, told: problem.sure, mailed: problem.mail, since: now, seen: now });
    if (problem.sure) news.push({ ...problem, since: now, notice: true, mailNow: problem.mail });
  }
  return { open: next, news };
}

/** Problems of one group, as one. */
export function groupNews<T extends Problem>(news: T[]): T[] {
  const groups = new Map<string, T[]>();
  for (const item of news) groups.set(item.group, [...(groups.get(item.group) || []), item]);
  return [...groups.values()].map((items) => ({ ...items[0], reason: [...new Set(items.map((item) => item.reason).filter(Boolean))].slice(0, 6).join("\n") }));
}

type Tile = { name: string; status: string; reason?: string; restarts?: number; gone_sec?: number };

export const serviceKey = (server: string, name: string) => `service|${server}|${name}`.toLowerCase();

/** What is wrong with one service, or null. A single restart (a deploy, a reboot) is not a problem people are told about. */
export function serviceProblem(server: string, label: string, tile: Tile, deployed: Set<string>): Problem | null {
  const looping = (tile.restarts || 0) >= RESTART_LOOP;
  if (tile.status !== "down" && tile.status !== "degraded") return null;
  if (tile.status === "degraded" && /^restarted [^;]* ago$/.test(tile.reason || "")) return null;
  // A release watches the containers it restarts, and reports on them itself.
  if (tile.status === "degraded" && looping && deployed.has(tile.name)) return null;
  const down = tile.status === "down" && (tile.gone_sec ?? DOWN_MAIL_AFTER_SEC) >= DOWN_MAIL_AFTER_SEC;
  const status = down ? "Down" : tile.status === "down" ? "Stopped" : looping ? "Restarting" : "Degraded";
  return {
    key: serviceKey(server, tile.name),
    group: serviceKey(server, tile.name),
    rank: status === "Degraded" ? 1 : 2,
    mail: down,
    sure: status !== "Degraded",
    source: "health",
    title: `${tile.name} ${status === "Restarting" ? "keeps restarting" : status === "Stopped" ? "stopped" : `is ${status.toLowerCase()}`} on ${label}`,
    status,
    name: tile.name,
    server: label,
    reason: tile.reason || "",
    href: `/health?service=${encodeURIComponent(tile.name)}`,
  };
}

export type FiringAlert = { status?: string; labels?: Record<string, string>; annotations?: Record<string, string> };

/** Alerts that always fire, to show that alerting itself works. */
const HEARTBEATS = new Set(["watchdog", "deadmansswitch", "infoinhibitor"]);
/** What makes one alert different from another. Labels added on the way (a cluster, a replica) do not. */
const IDENTITY = ["alertname", "instance", "host", "machine", "job", "service", "namespace", "pod", "container", "name", "device", "mountpoint", "severity"];

/** HostDiskSpaceLow reads as "Host disk space low". Abbreviations stay as they are. */
export function alertWords(name: string) {
  const words = name.replace(/[_-]+/g, " ").replace(/([a-z\d])([A-Z])/g, "$1 $2").replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2").trim().split(/\s+/);
  const text = words.map((word) => (/^[A-Z\d]{2,}$/.test(word) ? word : word.toLowerCase())).join(" ");
  return text.charAt(0).toUpperCase() + text.slice(1);
}

export function alertProblem(alert: FiringAlert, source: "prometheus" | "webhook", serverLabel: (instance: string) => string): Problem | null {
  const labels = alert.labels || {};
  const name = labels.alertname || "Alert";
  if (HEARTBEATS.has(name.toLowerCase())) return null;
  const at = labels.instance || labels.host || labels.machine || labels.nodename || "";
  const server = at ? serverLabel(at) : "";
  const service = labels.container || labels.name || labels.service || "";
  const severity = (labels.severity || "warning").toLowerCase();
  const about = [service, server].filter(Boolean).join(" on ");
  return {
    key: `alert|${IDENTITY.map((label) => labels[label] || "").join("|")}`.toLowerCase(),
    group: `alert|${name}|${about}`.toLowerCase(),
    rank: 1,
    mail: false,
    sure: true,
    source,
    title: `${alertWords(name)}${service ? `: ${about}` : server ? ` on ${server}` : ""}`,
    status: severity.charAt(0).toUpperCase() + severity.slice(1),
    name: service || name,
    server,
    reason: alert.annotations?.description || alert.annotations?.summary || alert.annotations?.message || "",
    href: "/health",
  };
}
