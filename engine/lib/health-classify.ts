/**
 * How the Health board decides a service's state. Pure, so it can be tested without Prometheus or Loki.
 *
 * Up or down comes from Prometheus only (cAdvisor's container_last_seen). Logs never decide that.
 * Degraded needs evidence: error lines well above the service's own baseline, a recent restart,
 * an out-of-memory kill, or memory or CPU close to the container's limit.
 */

export type HealthStatus = "healthy" | "degraded" | "down" | "unmonitored";

export type HealthSignals = {
  /** Prometheus answered the query at all. When it did not, nothing can be said about up or down. */
  promAnswered: boolean;
  /** Seconds since cAdvisor last saw the container. Undefined: no series for it in the last 24 hours. */
  lastSeenAgeSec?: number;
  /** Seconds since the container started. */
  uptimeSec?: number;
  /** Out-of-memory kills in the last hour. */
  oomKills1h?: number;
  /** CPU used, as a percent of the container's CPU limit. Undefined when no limit is set. */
  cpuOfLimitPct?: number;
  /** Working-set memory as a percent of the container's memory limit. Undefined when no limit is set. */
  memOfLimitPct?: number;
  /** Error-looking log lines in the last hour. Undefined when Loki did not answer or has no logs. */
  errors1h?: number;
  /** Error-looking log lines per hour over the 23 hours before that. Undefined when unknown. */
  baselinePerHour?: number;
};

export type HealthVerdict = { status: HealthStatus; reason: string };

/** A container not seen for two minutes is gone: cAdvisor scrapes every 15 to 30 seconds. */
export const DOWN_AFTER_SEC = 120;
/** A gone container that ran for less than this was a one-off job, when Docker also made up its name. */
export const ONE_OFF_MAX_SEC = 60 * 60;
/** A restart this recent marks the service degraded. */
export const RECENT_RESTART_SEC = 30 * 60;
/** Fewer error lines than this in an hour is never degraded, whatever the ratio. */
export const ERROR_FLOOR_PER_HOUR = 30;
/** Error lines must be this many times the service's own hourly baseline. */
export const ERROR_RATIO = 3;
/** Without a baseline, only a clearly high rate counts (5 a minute). */
export const ERROR_NO_BASELINE_PER_HOUR = 300;
export const SATURATION_PCT = 90;

/** `docker run` without --name (a build, a test): a made-up name such as pensive_payne, a short life, and gone. It is not a service that is down. */
export function isFinishedOneOff(name: string, lastSeenAgeSec?: number, seenForSec?: number) {
  return /^[a-z]+_[a-z]+\d?$/.test(name) && lastSeenAgeSec !== undefined && lastSeenAgeSec > DOWN_AFTER_SEC && seenForSec !== undefined && seenForSec < ONE_OFF_MAX_SEC;
}

function minutes(sec: number) {
  const m = Math.round(sec / 60);
  if (m < 60) return `${m} min`;
  const h = Math.round(m / 60);
  return h < 48 ? `${h} h` : `${Math.round(h / 24)} days`;
}

function perMin(perHour: number) {
  const value = perHour / 60;
  return value >= 10 ? value.toFixed(0) : value >= 1 ? value.toFixed(1) : value.toFixed(2);
}

/**
 * The services to mail the team about: newly down or degraded since the last mail. `mailed` is updated in place, and a
 * service that recovered can be mailed again. A release restarts its containers; that restart alone is not a problem.
 */
export function healthNews(services: { name: string; status: string; reason?: string }[], mailed: Record<string, string>, deployed: Set<string>) {
  const names = new Set(services.map((service) => service.name));
  for (const name of Object.keys(mailed)) if (!names.has(name)) delete mailed[name];
  return services.filter((service) => {
    if (service.status !== "degraded" && service.status !== "down") {
      delete mailed[service.name];
      return false;
    }
    if (mailed[service.name] === service.status) return false;
    if (deployed.has(service.name) && /^restarted [^;]* ago$/.test(service.reason || "")) return false;
    mailed[service.name] = service.status;
    return true;
  });
}

export function classifyHealth(s: HealthSignals): HealthVerdict {
  if (!s.promAnswered) return { status: "unmonitored", reason: "Prometheus did not answer" };
  if (s.lastSeenAgeSec === undefined) return { status: "unmonitored", reason: "No cAdvisor series for this container" };
  if (s.lastSeenAgeSec > DOWN_AFTER_SEC) return { status: "down", reason: `Not seen by cAdvisor for ${minutes(s.lastSeenAgeSec)}` };

  const reasons: string[] = [];
  const errors = s.errors1h;
  if (errors !== undefined && errors >= ERROR_FLOOR_PER_HOUR) {
    const base = s.baselinePerHour;
    if (base !== undefined) {
      if (errors > ERROR_RATIO * Math.max(base, 1)) {
        reasons.push(`${perMin(errors)} errors/min, ${base > 0 ? `${(errors / Math.max(base, 1)).toFixed(0)}× its usual ${perMin(base)}` : "usually none"}`);
      }
    } else if (errors >= ERROR_NO_BASELINE_PER_HOUR) {
      reasons.push(`${perMin(errors)} errors/min (no 24 h baseline)`);
    }
  }
  if (s.oomKills1h && s.oomKills1h > 0) reasons.push(`killed for memory ${s.oomKills1h}× in the last hour`);
  else if (s.uptimeSec !== undefined && s.uptimeSec >= 0 && s.uptimeSec < RECENT_RESTART_SEC) reasons.push(`restarted ${minutes(s.uptimeSec)} ago`);
  if (s.memOfLimitPct !== undefined && s.memOfLimitPct >= SATURATION_PCT) reasons.push(`memory at ${s.memOfLimitPct.toFixed(0)}% of its limit`);
  if (s.cpuOfLimitPct !== undefined && s.cpuOfLimitPct >= SATURATION_PCT) reasons.push(`CPU at ${s.cpuOfLimitPct.toFixed(0)}% of its limit`);

  if (reasons.length) return { status: "degraded", reason: reasons.join("; ") };
  return { status: "healthy", reason: "" };
}
