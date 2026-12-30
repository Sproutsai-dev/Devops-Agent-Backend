/** The monitoring itself: can strangers read it, does it see every server, and what does it report now. Reads only. */
import { emptyArea, finding, isPublicIp, plural, some, type AreaResult, type Draft } from "./types";

export type Tools = { prometheus?: string; grafana?: string; grafanaLogs?: string; jenkins?: string };
type Answer = { status: number; headers: Headers; json: unknown } | null;
export type Ask = (url: string) => Promise<Answer>;
export type MonitoringInput = { tools: Tools; machines: { id: string; metrics: boolean }[]; alerts: () => Promise<{ labels?: Record<string, string>; annotations?: Record<string, string>; activeAt?: string }[]>; ask?: Ask; addressOf?: (host: string) => Promise<string> };

const askPlain: Ask = async (url) => {
  try {
    const res = await fetch(url, { redirect: "manual", signal: AbortSignal.timeout(10000) });
    const text = await res.text();
    let json: unknown = null;
    try {
      json = JSON.parse(text);
    } catch {
      json = null;
    }
    return { status: res.status, headers: res.headers, json };
  } catch {
    return null;
  }
};

async function resolved(host: string) {
  const { lookup } = await import("node:dns/promises");
  return (await lookup(host, { family: 4 }).catch(() => ({ address: "" }))).address;
}

const older = (a: string, b: string) => {
  const [x, y] = [a, b].map((text) => text.split(".").map(Number));
  for (let at = 0; at < Math.max(x.length, y.length); at += 1) if ((x[at] || 0) !== (y[at] || 0)) return (x[at] || 0) < (y[at] || 0);
  return false;
};

export async function auditMonitoring(input: MonitoringInput): Promise<AreaResult> {
  const area = emptyArea();
  const ask = input.ask || askPlain;
  const add = (draft: Omit<Draft, "source">) => area.findings.push(finding({ source: "monitoring", ...draft }));
  const base = (url = "") => url.trim().replace(/\/$/, "");
  const isPublic = async (url: string) => {
    try {
      return isPublicIp(await (input.addressOf || resolved)(new URL(url).hostname));
    } catch {
      return false;
    }
  };
  const open = async (name: string, url: string, path: string, reads: string) => {
    const answer = await ask(`${url}${path}`);
    if (!answer) return void area.missing.push(`${name} did not answer, so it was not checked.`);
    area.checked.push(name);
    if (answer.status !== 200 || !answer.json) return;
    const wide = await isPublic(url);
    add({ rule: "monitoring-open", severity: wide ? "high" : "low", area: "Data leak", target: name, title: wide ? `${name} can be read by everybody on the internet` : `${name} answers without a login inside your network`, evidence: `A request without a login returned ${reads}. Its address is ${wide ? "public" : "private"}.`, risk: wide ? "Strangers see your servers, services and errors, which is the map for an attack." : "Any machine or person on the network can read it.", solution: ["Put a login in front of it, for example basic auth in nginx.", ...(wide ? ["Close its port for the internet, or allow only your addresses."] : []), "Give the login to Grafana and to this agent."], effect: "Grafana, this agent and everything else that reads it needs the login at the same moment." });
  };
  const prometheus = base(input.tools.prometheus);
  const grafana = base(input.tools.grafana);
  const logs = base(input.tools.grafanaLogs);
  const jenkins = base(input.tools.jenkins);
  await Promise.all([
    prometheus ? open("Prometheus", prometheus, "/api/v1/status/buildinfo", "its details") : void area.missing.push("Prometheus is not connected, so targets and alerts were not checked."),
    grafana ? open("Grafana", grafana, "/api/search?limit=1", "its dashboards") : undefined,
    logs && logs !== grafana ? open("Grafana for logs", logs, "/api/search?limit=1", "its dashboards") : undefined,
  ]);

  if (prometheus) {
    const targets = await ask(`${prometheus}/api/v1/targets?state=active`);
    const active = (targets?.json as { data?: { activeTargets?: { health?: string; labels?: Record<string, string>; lastError?: string }[] } } | null)?.data?.activeTargets;
    if (active) {
      const down = active.filter((item) => item.health === "down");
      if (down.length) add({ rule: "targets-down", severity: "medium", area: "Monitoring", target: "Prometheus", title: `${down.length} of ${active.length} monitored targets do not answer`, evidence: some(down.map((item) => `${item.labels?.job || "job"} at ${item.labels?.instance || "?"}: ${(item.lastError || "down").slice(0, 80)}`), 8), risk: "Nobody notices when something goes wrong there.", solution: ["Start the exporter again, or remove a target that no longer exists."] });
      area.checked.push(plural(active.length, "monitored target"));
    }
    const rules = await ask(`${prometheus}/api/v1/rules?type=alert`);
    const groups = (rules?.json as { data?: { groups?: { rules?: unknown[] }[] } } | null)?.data?.groups;
    if (groups && !groups.some((group) => group.rules?.length)) add({ rule: "no-alert-rules", severity: "medium", area: "Monitoring", target: "Prometheus", title: "Prometheus has no alert rules", evidence: "The list of alert rules is empty. Alerts made in Grafana are not counted here.", risk: "It collects numbers and tells nobody when one is bad.", solution: ["Add rules for: server down, disk nearly full, containers that restart, and many failed sign-ins."], sure: false });
    const firing = await input.alerts().catch(() => null);
    if (firing?.length) add({ rule: "alerts-firing", severity: firing.some((alert) => /critical|page/i.test(alert.labels?.severity || "")) ? "high" : "medium", area: "Monitoring", target: "Prometheus alerts", title: `${plural(firing.length, "alert")} ${firing.length === 1 ? "is" : "are"} firing now`, evidence: some(firing.map((alert) => `${alert.labels?.alertname || "alert"}${alert.labels?.instance ? ` on ${alert.labels.instance}` : ""}`), 10), risk: "An alert that stays on is one people stop reading.", solution: ["Ask this agent to investigate each alert by name, or remove rules that say nothing."] });
  }
  const blind = input.machines.filter((machine) => !machine.metrics).map((machine) => machine.id);
  if (blind.length) add({ rule: "servers-unwatched", severity: "medium", area: "Monitoring", target: "Servers", title: `${plural(blind.length, "server")} ${blind.length === 1 ? "sends" : "send"} no metrics`, evidence: `No node exporter, cAdvisor or Alloy runs on ${some(blind, 12)}.`, risk: "A full disk, a crypto miner or an outage there is not seen.", solution: ["Install node exporter, listening on the private address only.", "Add the server to Prometheus."] });

  area.coverage.push({ source: "monitoring", part: "Prometheus, Grafana and their targets and alerts", count: input.machines.length, state: !prometheus ? "not checked" : area.missing.length ? "partly" : "checked", note: prometheus ? "" : "Prometheus is not connected" });
  if (!jenkins) area.coverage.push({ source: "monitoring", part: "Jenkins", count: 0, state: "not checked", note: "it is not connected" });
  if (jenkins) {
    const front = await ask(`${jenkins}/api/json`);
    const version = front?.headers.get("x-jenkins") || "";
    if (!front) area.missing.push("Jenkins did not answer, so it was not checked.");
    else area.checked.push("Jenkins");
    area.coverage.push({ source: "monitoring", part: "Jenkins", count: 1, state: front ? "partly" : "not checked", note: front ? "its version and what it shows without a login. Jobs, plugins and stored passwords are not read" : "it did not answer" });
    if (front?.status === 200 && front.json) add({ rule: "jenkins-open", severity: (await isPublic(jenkins)) ? "critical" : "high", area: "Access", target: "Jenkins", title: "Jenkins shows its jobs without a login", evidence: "A request without a login returned the list of jobs.", risk: "Build logs and settings hold passwords, and Jenkins can change production.", solution: ["Under Manage Jenkins, Security, take every right away from Anonymous."], effect: "Links to builds only open after a sign-in." });
    const newest = version ? await fetchText("https://updates.jenkins.io/stable/latestCore.txt", input.ask) : "";
    // A weekly release has two numbers, a long-term one three.
    if (/^\d+\.\d+\.\d+$/.test(version) && /^\d+\.\d+\.\d+$/.test(newest) && older(version, newest)) add({ rule: "jenkins-old", severity: older(version.split(".").slice(0, 2).join("."), newest.split(".").slice(0, 2).join(".")) ? "high" : "medium", area: "Updates", target: "Jenkins", title: `Jenkins ${version} is behind the current version ${newest}`, evidence: `It tells its version, ${version}, to everybody who asks.`, risk: "Flaws in old Jenkins versions are published, and Jenkins holds the keys to your deploys.", solution: ["Back up the Jenkins home folder.", "Update Jenkins and then its plugins at a quiet moment."], effect: "No builds run for a few minutes." });
  }
  return area;
}

async function fetchText(url: string, ask?: Ask) {
  if (ask) return String((await ask(url))?.json || "");
  try {
    const res = await fetch(url, { signal: AbortSignal.timeout(8000) });
    return res.ok ? (await res.text()).trim() : "";
  } catch {
    return "";
  }
}
