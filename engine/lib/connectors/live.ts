import { execFile } from "node:child_process";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { resolve } from "node:path";
import { promisify } from "node:util";
import { Client } from "ssh2";
import { integrationUrl } from "../integrations";
import {
  applyScriptRepair,
  classifyDeployFailure,
  containerOnPort,
  deployTarget,
  isStagingDeployJob,
  serviceContainers,
  vmRepairCommand,
  type DeployRepair,
  type VmRepair,
} from "../deploy-repair";
import { matchContainer } from "../container-request";
import { machinePhrase } from "../labels";
import { isLive, lineReader, quietly, say, sshStory, stage } from "../live";
import { redactSecrets } from "../redact";
import { logEnvNamed, logNeedles, logStageNamed, logWindow, logWindowOrDefault, type LogWindow } from "../log-window";
import { classifyHealth, DOWN_AFTER_SEC, isFinishedOneOff } from "../health-classify";
import { diagnoseJenkins, focusLog, type JenkinsDiagnosis } from "../error-cause";
import { imageRepo, type ContainerState } from "../release-monitor";
import type { Listed, Target } from "../engine/release-watch";
import { markIncompleteCommand, parseReleaseState, parseScriptState, pollScriptCommand, RELEASE_ARGUMENT, RELEASE_MACHINE, RELEASE_SCRIPTS, releaseStateCommand, scriptErrors, startScriptCommand, type ReleaseScript, type ReleaseServerState } from "../release-scripts";
import { checkPath } from "./ops-tools";
import { applyEdits, changeCount, checkSyntaxScript, diffLines, editFileScript, editPathProblem, editPrompt, packEdits, parseEditAnswer, parseReadFile, readFileScript, sha256, unpackEdits } from "../file-edit";
import { isAllowedSshCommand, isWriteSshCommand, loadMachines, machineDirectory, readMachinePem, signIn, type SshView } from "../machines";
import { forgetRoute, knownAddresses, openMachine, serverAt, sshPort } from "../server-address";
import { canonicalServerName, displayServerName } from "../server-name";
import { pipelineFact, plainName, repoFor, repoReport, serviceRepos, type PipelineFact, type ServiceRepoRow } from "../repo-map";
import { catalogServices, jobsForQuestion, matchCatalog, pickJobForQuestion, pickStagingJob, STAGING_PIPELINES } from "../service-catalog";
import { patchReleaseBranch } from "../standards";
import { NEEDS_INPUT, certbotScript, cronScript, jobFromTemplate, needsInput, nginxScript, writeFileScript } from "./ops-tools";
import { azCall, azCleanup, type AzResult } from "./az-ops";
import { configFile } from "../config-file";
import { azureReadLogin, noAccess } from "../azure/logins";

type Step = { tool: string; tier: string; job?: string; args?: Record<string, string> };
type ConnectorStatus = "ok" | "offline" | "disconnected";

const execFileAsync = promisify(execFile);
const AZ_BINS = ["az", "/opt/homebrew/bin/az", "/usr/local/bin/az"];

let siblingEnvFile: Record<string, string> | null = null;
let siblingEnvMtime = 0;

/** Credentials the operations agent already has, used when this console's own env left them blank. Values are never logged. */
function siblingEnv(name: string) {
  const path = resolve(process.cwd(), "../.env");
  // Re-read when the file changes, so a subscription added later is not stuck on the first snapshot.
  let mtime = 0;
  try {
    mtime = statSync(path).mtimeMs;
  } catch {
    siblingEnvFile = {};
    return "";
  }
  if (!siblingEnvFile || mtime !== siblingEnvMtime) {
    siblingEnvMtime = mtime;
    siblingEnvFile = {};
    try {
      const text = readFileSync(path, "utf8");
      for (const line of text.split("\n")) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith("#") || !trimmed.includes("=")) continue;
        const split = trimmed.indexOf("=");
        const key = trimmed.slice(0, split).trim();
        let value = trimmed.slice(split + 1).trim();
        if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) value = value.slice(1, -1);
        if (key && value) siblingEnvFile[key] = value;
      }
    } catch {
      // The agent env is optional. The console still uses its own env and the vault.
    }
  }
  return siblingEnvFile[name] || "";
}

function basicAuth(user: string, password: string) {
  return "Basic " + Buffer.from(`${user}:${password}`).toString("base64");
}

/** ARM token for reads: the server's login that sees the most of the subscription. Key Vault is not called. */
export async function azureArmToken(): Promise<string | null> {
  return (await azureReadLogin())?.token || null;
}

/** Resolve a connector credential from this process or the backend env file. Never log the value. */
export async function envOrVault(...names: string[]) {
  for (const name of names) {
    const value = process.env[name] || siblingEnv(name);
    if (value) return value;
  }
  return "";
}

/** The GitHub account connected in Settings, else the token in the environment. */
async function githubToken() {
  const { connectedToken } = await import("../connections");
  return (await connectedToken("github")) || (await envOrVault("GITHUB_TOKEN"));
}

/** Private key from the creds folder. The file contents are not logged. */
function pemFromCreds() {
  const dir = process.env.VM_PEM_DIR?.trim() || resolve(process.cwd(), "../../creds");
  let files: string[] = [];
  try {
    files = readdirSync(dir).filter((name) => name.endsWith(".pem"));
  } catch {
    return "";
  }
  const preferred = (process.env.OPS_ENV || "staging").toLowerCase().startsWith("prod")
    ? "sprouts-prod-db_key.pem"
    : "sprouts-test-db_key.pem";
  const hit = files.find((name) => name === preferred) || files[0];
  if (!hit) return "";
  return readFileSync(resolve(dir, hit), "utf8");
}

/** A service or container name made safe for a query. Empty stays empty: there is no default service. */
function safeName(value: string) {
  return (value || "").replace(/[^a-zA-Z0-9._-]/g, "");
}

async function jenkinsAuth() {
  const url = ((await integrationUrl("jenkinsUrl", ["JENKINS_URL"])) || (await envOrVault("JENKINS_URL"))).replace(/\/$/, "");
  return { url };
}

/** The one Jenkins account: JENKINS_USER with its API token. No other user, token or password is tried. Values are not logged. */
function jenkinsAttempts() {
  const user = (process.env.JENKINS_USER || siblingEnv("JENKINS_USER")).trim();
  const secret = (process.env.JENKINS_ADMIN_TOKEN || siblingEnv("JENKINS_ADMIN_TOKEN")).trim();
  return user && secret ? [{ user, secret }] : [];
}

/** whoAmI can be forbidden while the job API still accepts the same sign-in. */
async function jenkinsAccepts(url: string, user: string, secret: string) {
  const headers = { authorization: basicAuth(user, secret) };
  const who = await fetch(`${url}/whoAmI/api/json`, { headers, signal: AbortSignal.timeout(8000) }).catch(() => null);
  if (!who) return "down" as const;
  if (who.ok) return "ok" as const;
  if (who.status !== 401 && who.status !== 403) return "miss" as const;
  const root = await fetch(`${url}/api/json?tree=mode`, { headers, signal: AbortSignal.timeout(8000) }).catch(() => null);
  if (root?.ok) return "ok" as const;
  if (root && root.status !== 401 && root.status !== 403) return "miss" as const;
  return "denied" as const;
}

type JenkinsSession = { url: string; user: string; secret: string };

const jenkinsSessionCache = { at: 0, session: null as JenkinsSession | null, refusal: "" };

/** Signs in with the one Jenkins account. A rejected token is not reused. */
async function jenkinsSession(): Promise<JenkinsSession | { refusal: string }> {
  if (Date.now() - jenkinsSessionCache.at < 60_000 && (jenkinsSessionCache.session || jenkinsSessionCache.refusal)) {
    return jenkinsSessionCache.session || { refusal: jenkinsSessionCache.refusal };
  }
  const { url } = await jenkinsAuth();
  if (!url) {
    jenkinsSessionCache.at = Date.now();
    jenkinsSessionCache.session = null;
    jenkinsSessionCache.refusal = "The Jenkins address is not set, so the pipeline list could not be read.";
    return { refusal: jenkinsSessionCache.refusal };
  }
  const attempts = jenkinsAttempts();
  if (!attempts.length) {
    jenkinsSessionCache.at = Date.now();
    jenkinsSessionCache.session = null;
    jenkinsSessionCache.refusal = "The Jenkins address is set, but JENKINS_USER or JENKINS_ADMIN_TOKEN is missing, so the pipeline list could not be read.";
    return { refusal: jenkinsSessionCache.refusal };
  }
  let denied = false;
  let reached = false;
  let deniedUser = attempts[0]?.user || "the Jenkins user";
  for (const attempt of attempts) {
    const outcome = await jenkinsAccepts(url, attempt.user, attempt.secret);
    if (outcome === "down") continue;
    reached = true;
    if (outcome === "ok") {
      jenkinsSessionCache.at = Date.now();
      jenkinsSessionCache.session = { url, user: attempt.user, secret: attempt.secret };
      jenkinsSessionCache.refusal = "";
      return jenkinsSessionCache.session;
    }
    if (outcome === "denied") {
      denied = true;
      deniedUser = attempt.user;
    }
  }
  jenkinsSessionCache.at = Date.now();
  jenkinsSessionCache.session = null;
  jenkinsSessionCache.refusal = !reached
    ? "The Jenkins address is set, but Jenkins could not be reached, so the pipeline list was not read."
    : denied
      ? `The Jenkins address is set, but Jenkins did not accept the sign-in for ${deniedUser}. The API token was rejected, so nothing was started.`
      : "The Jenkins address is set, but the pipeline list was not found there, so nothing was started.";
  return { refusal: jenkinsSessionCache.refusal };
}

export async function probeConnector(id: string): Promise<{ ok: boolean; status: ConnectorStatus; detail: string; fingerprint?: string }> {
  try {
    if (id === "aws") {
      const { awsStatus } = await import("../decide");
      const st = await awsStatus({ userId: "console", role: "admin", name: "Console", email: "" } as Parameters<typeof awsStatus>[0]);
      if (!st.connected) return { ok: false, status: /not set up|no AWS credentials/i.test(st.error || "") ? "disconnected" : "offline", detail: st.error || "AWS is not connected." };
      return { ok: true, status: "ok", detail: `AWS · ${st.identity || "signed in"} · account ${st.account || ""} · all enabled regions${st.root ? " · ROOT KEYS: use an IAM user" : ""}` };
    }
    if (id === "gcp") {
      const { connectionCheck } = await import("../connections");
      return connectionCheck("gcp");
    }
    if (id === "jenkins") {
      const session = await jenkinsSession();
      if ("refusal" in session) return { ok: false, status: session.refusal.includes("not set") || session.refusal.includes("no API token") ? "disconnected" : "offline", detail: session.refusal };
      const res = await fetch(`${session.url}/api/json?tree=jobs[name]`, {
        headers: { authorization: basicAuth(session.user, session.secret) },
      });
      if (!res.ok) return { ok: false, status: "offline", detail: jenkinsRefusal(res.status) };
      const data = (await res.json()) as { jobs?: unknown[] };
      return { ok: true, status: "ok", detail: `Jenkins reachable · ${(data.jobs || []).length} jobs` };
    }
    if (id === "prometheus") {
      const url = (await integrationUrl("prometheusUrl", ["PROMETHEUS_URL"])) || (await envOrVault("PROMETHEUS_URL")).replace(/\/$/, "");
      if (!url) return { ok: false, status: "disconnected", detail: "Set PROMETHEUS_URL." };
      // Prometheus is open. There is no user or password.
      const res = await fetch(`${url}/-/ready`);
      if (!res.ok) return { ok: false, status: "offline", detail: `Prometheus ${res.status}` };
      return { ok: true, status: "ok", detail: "Prometheus ready" };
    }
    if (id === "grafana" || id === "grafana_logs") {
      const url =
        (await integrationUrl(id === "grafana_logs" ? "grafanaLogsUrl" : "grafanaMetricsUrl", [
          id === "grafana_logs" ? "GRAFANA_LOGS_URL" : "GRAFANA_METRICS_URL",
        ])) || (await envOrVault(id === "grafana_logs" ? "GRAFANA_LOGS_URL" : "GRAFANA_METRICS_URL")).replace(/\/$/, "");
      const user = await envOrVault(id === "grafana_logs" ? "GRAFANA_LOGS_USER" : "GRAFANA_METRICS_USER");
      const password = await envOrVault(id === "grafana_logs" ? "GRAFANA_LOGS_PASSWORD" : "GRAFANA_METRICS_PASSWORD");
      if (!url) return { ok: false, status: "disconnected", detail: "Set the Grafana URL." };
      const headers: Record<string, string> = {};
      if (user && password) headers.authorization = basicAuth(user, password);
      // /api/org answers 200 with these credentials. /ready does not exist on this host, so a 404 there is not a failed login.
      const res = await fetch(`${url}/api/org`, { headers }).catch(() => null);
      if (!res) return { ok: false, status: "offline", detail: "Grafana could not be reached." };
      if (res.status === 401) return { ok: false, status: "offline", detail: "Grafana rejected credentials." };
      if (!res.ok) return { ok: false, status: "offline", detail: `Grafana ${res.status}` };
      if (id === "grafana_logs") {
        const names = await knownContainers().catch(() => []);
        return { ok: true, status: "ok", detail: names.length ? `Grafana logs reachable · ${names.length} containers` : "Grafana logs reachable" };
      }
      const metrics = await metricsDatasource().catch(() => null);
      return { ok: true, status: "ok", detail: metrics ? "Grafana metrics reachable · Prometheus datasource" : "Grafana metrics reachable" };
    }
    if (id === "azure") {
      const login = await azureReadLogin();
      const token = login?.token;
      const sub = await envOrVault("AZURE_SUBSCRIPTION_ID");
      if (!token) return { ok: false, status: "disconnected", detail: "Set AZURE_CLIENT_ID, AZURE_TENANT_ID and AZURE_CLIENT_SECRET." };
      if (!sub) return { ok: false, status: "disconnected", detail: "Set AZURE_SUBSCRIPTION_ID." };
      const res = await fetch(`https://management.azure.com/subscriptions/${sub}?api-version=2022-12-01`, {
        headers: { authorization: `Bearer ${token}` },
      });
      if (!res.ok) return { ok: false, status: "offline", detail: `Azure ARM ${res.status}` };
      // An app with a role on one registry can open the subscription and still see none of its resources.
      if (login.sees === 0) return { ok: false, status: "offline", detail: noAccess([login.app]) };
      return { ok: true, status: "ok", detail: "Azure subscription reachable" };
    }
    if (id === "github") {
      const gh = await githubToken();
      if (!gh) return { ok: false, status: "disconnected", detail: "No GitHub token is saved for this console." };
      const res = await fetch("https://api.github.com/user", { headers: { authorization: `Bearer ${gh}`, "user-agent": "sprouts-ops-console" } });
      if (!res.ok) return { ok: false, status: "offline", detail: `GitHub ${res.status}` };
      return { ok: true, status: "ok", detail: "GitHub token valid" };
    }
    if (id === "vm") {
      // One empty hostname is not the fleet. Tailscale lists every catalog machine.
      const hosts = await machineDirectory();
      const online = hosts.filter((item) => item.online && item.address);
      if (!online.length) return { ok: false, status: "disconnected", detail: "Tailscale is not showing the catalog machines." };
      const located = await addressForMachine("sprouts-prod-app");
      const probe = await signIn("sprouts-prod-app", "", located.host);
      const seen = `${online.length} of ${hosts.length} machines are on Tailscale.`;
      if (probe.ok) return { ok: true, status: "ok", detail: `${probe.summary} ${seen}` };
      return { ok: false, status: "offline", detail: `${probe.summary} ${seen}` };
    }
    if (id === "edge") {
      // Any VM dials this console. A recent report is the live check. There is no inbound connection.
      const { latestEdgeReport } = await import("../edge-agent");
      const report = latestEdgeReport();
      if (report && Date.now() - report.at < 5 * 60 * 1000) {
        return { ok: report.ok, status: report.ok ? "ok" : "offline", detail: `${report.host}: ${report.detail}` };
      }
      return { ok: false, status: "offline", detail: "No sub-agent has called in. Deploy it on the VM and point it at this console." };
    }
    return { ok: false, status: "disconnected", detail: "Unknown connector" };
  } catch (err) {
    return { ok: false, status: "offline", detail: err instanceof Error ? err.message : "probe failed" };
  }
}

/** `at` is the moment the query is evaluated for, in Unix seconds. Without it, now. */
export async function queryPrometheus(expr: string, timeoutMs = 1500, at?: number) {
  const url = (await envOrVault("PROMETHEUS_URL")).replace(/\/$/, "");
  if (!url) throw new Error("Prometheus is not connected");
  const res = await fetch(`${url}/api/v1/query?query=${encodeURIComponent(expr)}${at ? `&time=${at}` : ""}`, {
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!res.ok) throw new Error(`Prometheus ${res.status}`);
  return res.json() as Promise<{ data?: { result?: { metric: Record<string, string>; value: [number, string] }[] } }>;
}

export async function searchLogs(container: string) {
  const found = await searchGrafanaLogs(container);
  return found.lines;
}

export type ServerEntry = {
  /** The value the Health board reads: a Prometheus instance (or log environment), else the Fleet id. */
  id: string;
  label: string;
  /** Other names for the same machine, e.g. spark-539e for dgx-1. */
  aliases: string[];
  group: "Azure VMs" | "GPU / DGX" | "Elastic" | "Other tailnet";
  metrics: boolean;
};
type GrafanaServerList = { servers: string[]; connected: boolean; detail: string; entries?: ServerEntry[] };

const SERVER_DROPDOWN_NAMES = ["server", "servers", "instance", "host", "hostname", "node", "vm", "environment", "env"];

let grafanaServerCache: { at: number; body: GrafanaServerList } | null = null;

type GrafanaVariable = {
  name?: string;
  type?: string;
  query?: string | { query?: string };
  definition?: string;
  options?: { text?: string | string[]; value?: string | string[] }[];
  datasource?: { uid?: string } | string;
};

/** Headers for the Grafana metrics host. The password is never returned. */
async function grafanaMetricsClient() {
  // Same host the operations agent uses when the console has not stored its own URL.
  const url =
    (await integrationUrl("grafanaMetricsUrl", ["GRAFANA_METRICS_URL"])) ||
    (await envOrVault("GRAFANA_METRICS_URL")).replace(/\/$/, "") ||
    "https://grafana-metrics.aiflow.net.in";
  if (!url) return null;
  const user = await envOrVault("GRAFANA_METRICS_USER");
  const password = await envOrVault("GRAFANA_METRICS_PASSWORD");
  const headers: Record<string, string> = { accept: "application/json" };
  if (user && password) headers.authorization = basicAuth(user, password);
  else if (password) headers.authorization = `Bearer ${password}`;
  return { url, headers };
}

function variableQuery(variable: GrafanaVariable) {
  if (typeof variable.query === "string") return variable.query;
  if (variable.query && typeof variable.query.query === "string") return variable.query.query;
  return variable.definition || "";
}

/** Last argument of label_values(...), which is the label Grafana's dropdown queries. */
function labelFromQuery(query: string) {
  const match = query.match(/label_values\((.*)\)\s*$/);
  if (!match) return "";
  const inside = match[1];
  const comma = inside.lastIndexOf(",");
  const label = (comma === -1 ? inside : inside.slice(comma + 1)).trim();
  return /^[A-Za-z_][A-Za-z0-9_]*$/.test(label) ? label : "";
}

function dropdownValues(variable: GrafanaVariable) {
  const saved = (variable.options || []).flatMap((option) => {
    const text = Array.isArray(option.text) ? option.text[0] : option.text || "";
    const value = Array.isArray(option.value) ? option.value[0] : option.value || "";
    return [text, value];
  });
  const custom = variable.type === "custom" ? variableQuery(variable).split(",") : [];
  return [...saved, ...custom].map(cleanServerName).filter(Boolean);
}

function cleanServerName(value: string) {
  const text = value.trim();
  if (!text || text === "All" || text.startsWith("$") || text.length > 80) return "";
  if (!/^[\w .:@/-]+$/.test(text)) return "";
  return text;
}

async function readJsonBody(res: Response) {
  return (await res.json().catch(() => null)) as unknown;
}

/** Live values for a query dropdown, so a server added in Grafana appears without a saved snapshot. */
async function liveLabelValues(grafanaUrl: string, headers: Record<string, string>, label: string, datasourceUid: string) {
  const targets: { url: string; headers: Record<string, string> }[] = [];
  if (datasourceUid && !datasourceUid.startsWith("$")) {
    targets.push({
      url: `${grafanaUrl}/api/datasources/proxy/uid/${encodeURIComponent(datasourceUid)}/api/v1/label/${encodeURIComponent(label)}/values`,
      headers,
    });
  }
  const prometheus =
    (await integrationUrl("prometheusUrl", ["PROMETHEUS_URL"])) || (await envOrVault("PROMETHEUS_URL")).replace(/\/$/, "");
  if (prometheus) {
    const promHeaders: Record<string, string> = { accept: "application/json" };
    targets.push({ url: `${prometheus}/api/v1/label/${encodeURIComponent(label)}/values`, headers: promHeaders });
  }
  const found: string[] = [];
  for (const target of targets) {
    const res = await fetch(target.url, { headers: target.headers, signal: AbortSignal.timeout(5000) }).catch(() => null);
    if (!res?.ok) continue;
    const data = (await readJsonBody(res)) as { data?: string[] } | null;
    for (const name of data?.data || []) {
      const clean = cleanServerName(String(name));
      if (clean) found.push(clean);
    }
    if (found.length) break;
  }
  return found;
}

/**
 * Server names from Grafana dashboard dropdowns.
 * A custom list is read from the dashboard. A query list is resolved live.
 */
async function readGrafanaServerDropdown(): Promise<GrafanaServerList> {
  const client = await grafanaMetricsClient();
  if (!client) return { servers: [], connected: false, detail: "Grafana metrics are not connected." };
  let search: Response;
  try {
    search = await fetch(`${client.url}/api/search?type=dash-db&limit=20`, {
      headers: client.headers,
      signal: AbortSignal.timeout(5000),
    });
  } catch {
    return { servers: [], connected: false, detail: "Grafana could not be reached." };
  }
  if (search.status === 401) return { servers: [], connected: false, detail: "Grafana rejected credentials." };
  if (!search.ok) return { servers: [], connected: false, detail: `Grafana ${search.status}.` };
  const dashboards = (await readJsonBody(search)) as { uid?: string }[] | null;
  if (!Array.isArray(dashboards)) return { servers: [], connected: false, detail: "Grafana did not return a dashboard list." };

  const byName = new Map<string, { values: Set<string>; label: string; uid: string }>();
  const pages = await Promise.all(
    dashboards.slice(0, 12).map(async (dash) => {
      if (!dash.uid || !/^[A-Za-z0-9_-]+$/.test(dash.uid)) return null;
      const res = await fetch(`${client.url}/api/dashboards/uid/${dash.uid}`, {
        headers: client.headers,
        signal: AbortSignal.timeout(5000),
      }).catch(() => null);
      if (!res?.ok) return null;
      return readJsonBody(res);
    }),
  );

  for (const page of pages) {
    const list = (page as { dashboard?: { templating?: { list?: GrafanaVariable[] } } } | null)?.dashboard?.templating?.list || [];
    for (const variable of list) {
      const name = (variable.name || "").toLowerCase();
      if (!SERVER_DROPDOWN_NAMES.includes(name)) continue;
      const bucket = byName.get(name) || { values: new Set<string>(), label: "", uid: "" };
      for (const value of dropdownValues(variable)) bucket.values.add(value);
      const label = labelFromQuery(variableQuery(variable));
      const uid = variable.datasource && typeof variable.datasource === "object" ? variable.datasource.uid || "" : "";
      if (label) {
        bucket.label = label;
        bucket.uid = uid;
      }
      byName.set(name, bucket);
    }
  }

  const chosen = SERVER_DROPDOWN_NAMES.find((name) => byName.has(name));
  if (!chosen) return { servers: [], connected: true, detail: "Grafana has no server dropdown." };
  const bucket = byName.get(chosen)!;
  if (bucket.label) {
    const live = await liveLabelValues(client.url, client.headers, bucket.label, bucket.uid);
    if (live.length) {
      return { servers: [...new Set(live)].sort((a, b) => a.localeCompare(b)), connected: true, detail: `Servers from the Grafana ${chosen} dropdown.` };
    }
  }
  const servers = [...bucket.values].sort((a, b) => a.localeCompare(b));
  if (!servers.length) return { servers: [], connected: true, detail: "Grafana's server dropdown is empty." };
  return { servers, connected: true, detail: `Servers from the Grafana ${chosen} dropdown.` };
}

const LOG_ENVS = ["sprouts-test", "sprouts-prod", "metantz"] as const;

/** Drop repeated names, including the same host written more than one way. */
function uniqueServers(names: string[]) {
  const seen = new Set<string>();
  const unique: string[] = [];
  for (const name of names) {
    const canonical = canonicalServerName(name);
    const key = canonical.toLowerCase();
    if (!key || seen.has(key)) continue;
    seen.add(key);
    unique.push(canonical);
  }
  return unique;
}

/** Host names from Prometheus. This is the same `instance` label Grafana's dropdown queries. */
async function prometheusInstances(): Promise<string[]> {
  try {
    const url = (await envOrVault("PROMETHEUS_URL")).replace(/\/$/, "");
    if (!url) return [];
    const res = await fetch(`${url}/api/v1/label/instance/values`, { signal: AbortSignal.timeout(8000) });
    if (!res.ok) return [];
    const data = (await res.json()) as { data?: string[] };
    return uniqueServers(data.data || []);
  } catch {
    return [];
  }
}

/** Cached for 30 seconds so the top bar can refresh without rereading every dashboard. */
export async function listGrafanaServers(): Promise<GrafanaServerList> {
  if (grafanaServerCache && Date.now() - grafanaServerCache.at < 30_000) return grafanaServerCache.body;
  // Fold host aliases first, then keep a single sorted name for each host.
  const instances = uniqueServers(await prometheusInstances());
  const body: GrafanaServerList = instances.length
    ? {
        servers: instances.sort((a, b) => a.localeCompare(b)),
        connected: true,
        detail: "Each host is listed once. Database VMs stay separate from the app hosts.",
      }
    : await readGrafanaServerDropdown();
  if (!instances.length && body.servers.length) body.servers = uniqueServers(body.servers);
  // Every server, not only the ones Prometheus scrapes: Fleet (Azure, tailnet, config) joined with the instances.
  body.entries = await serverEntries(body.servers);
  body.servers = body.entries.map((entry) => entry.id);
  grafanaServerCache = { at: Date.now(), body };
  return body;
}

const GROUP_ORDER: ServerEntry["group"][] = ["Azure VMs", "GPU / DGX", "Elastic", "Other tailnet"];

function groupFor(name: string, azure: boolean, role = ""): ServerEntry["group"] {
  const low = name.toLowerCase();
  if (azure || /^sprouts-|^metantz/.test(low)) return "Azure VMs";
  if (role === "dgx" || /^(dgx|spark)-/.test(low)) return "GPU / DGX";
  if (role === "elastic" || role === "windows" || /elastic|^es-node/.test(low)) return "Elastic";
  return "Other tailnet";
}

/** The union of Prometheus instances and the Fleet inventory, grouped, with friendly names and aliases. */
async function serverEntries(instances: string[]): Promise<ServerEntry[]> {
  const { fleetInventory } = await import("../fleet-inventory");
  // The inventory is cached; on a cold start it is not waited for longer than a few seconds.
  const inventory = await Promise.race([
    fleetInventory().catch(() => null),
    new Promise<null>((resolve) => setTimeout(() => resolve(null), 4000)),
  ]);
  const scraped = new Map(instances.map((name) => [name.toLowerCase(), name]));
  const used = new Set<string>();
  const entries: ServerEntry[] = [];
  for (const machine of inventory?.machines || []) {
    const names = [machine.id, machine.azure?.name || "", machine.tailnet?.name || ""].filter(Boolean);
    const instance = names.map((name) => scraped.get(canonicalServerName(name).toLowerCase()) || scraped.get(name.toLowerCase())).find(Boolean) || "";
    if (instance && used.has(instance.toLowerCase())) continue;
    if (instance) used.add(instance.toLowerCase());
    const id = instance || machine.id;
    const label = displayServerName(machine.id);
    const aliases = [...new Set([machine.id, machine.tailnet?.name || "", instance].filter((name) => name && name.toLowerCase() !== label.toLowerCase()))];
    entries.push({ id, label, aliases, group: groupFor(machine.id, Boolean(machine.azure), machine.role), metrics: Boolean(instance) });
  }
  for (const instance of instances) {
    if (used.has(instance.toLowerCase())) continue;
    entries.push({ id: instance, label: displayServerName(instance), aliases: [], group: groupFor(instance, false), metrics: true });
  }
  return entries.sort(
    (a, b) => GROUP_ORDER.indexOf(a.group) - GROUP_ORDER.indexOf(b.group) || Number(b.metrics) - Number(a.metrics) || a.label.localeCompare(b.label),
  );
}

export async function queryGrafana(expr: string) {
  const data = await queryGrafanaSeries(expr);
  const n = data.data?.result?.length || 0;
  const latest = data.data?.result?.[0]?.value?.[1];
  return n ? `Grafana returned ${n} series${latest != null ? `, latest ${latest}` : ""}.` : "Grafana returned no series for this query.";
}

type AzureResourceRow = { name: string; group: string; type: string; location: string };

/** Short label for an ARM type, e.g. Microsoft.Compute/virtualMachines -> Compute/virtualMachines. */
function azureTypeLabel(type: string) {
  return type.replace(/^Microsoft\./i, "");
}

/**
 * Every resource the console can see. The service principal is often scoped to one group (the Key Vaults),
 * while the signed-in Azure CLI account sees the whole subscription, so both are read and the fuller list wins.
 */
async function azureResourceList(token: string | null, sub: string, group: string): Promise<{ rows: AzureResourceRow[]; source: string }> {
  const [principal, account] = await Promise.all([azureResourcesFromPrincipal(token, sub, group), azureResourcesFromAccount(group)]);
  return account.rows.length > principal.rows.length ? account : principal;
}

async function azureResourcesFromPrincipal(token: string | null, sub: string, group: string): Promise<{ rows: AzureResourceRow[]; source: string }> {
  if (token && sub) {
    try {
      const scope = group ? `subscriptions/${sub}/resourceGroups/${encodeURIComponent(group)}` : `subscriptions/${sub}`;
      let url: string | undefined = `https://management.azure.com/${scope}/resources?api-version=2021-04-01`;
      const rows: AzureResourceRow[] = [];
      for (let page = 0; url && page < 20; page += 1) {
        const res: Response = await fetch(url, { headers: { authorization: `Bearer ${token}` }, signal: AbortSignal.timeout(10000) });
        if (!res.ok) break;
        const data = (await res.json()) as { value?: { id?: string; name?: string; type?: string; location?: string }[]; nextLink?: string };
        for (const item of data.value || []) {
          const fromId = /\/resourceGroups\/([^/]+)/i.exec(item.id || "")?.[1] || "";
          rows.push({ name: item.name || "unnamed", group: fromId, type: item.type || "", location: item.location || "" });
        }
        url = data.nextLink;
      }
      if (rows.length) return { rows, source: "the service principal" };
    } catch {
      // The CLI account is read as well.
    }
  }
  return { rows: [], source: "" };
}

async function azureResourcesFromAccount(group: string): Promise<{ rows: AzureResourceRow[]; source: string }> {
  const args = ["resource", "list", "--query", "[].{name:name,group:resourceGroup,type:type,location:location}", "-o", "json"];
  if (group) args.splice(2, 0, "--resource-group", group);
  const out = await azOutput(args, 30000);
  if (!out.trim().startsWith("[")) return { rows: [], source: "" };
  try {
    const parsed = JSON.parse(out) as Partial<AzureResourceRow>[];
    return {
      rows: parsed.map((row) => ({ name: row.name || "unnamed", group: row.group || "", type: row.type || "", location: row.location || "" })),
      source: "the signed-in Azure account",
    };
  } catch {
    return { rows: [], source: "" };
  }
}

/** Resource inventory (by type and by group) plus resource health, for the subscription or one group. */
export async function azureResourceHealth(group = "") {
  const token = await azureArmToken();
  const sub = await envOrVault("AZURE_SUBSCRIPTION_ID");
  const where = group ? `resource group ${group}` : "the subscription";
  const [inventory, health] = await Promise.all([
    azureResourceList(token, sub, group),
    (async () => {
      if (!token || !sub) return null;
      const scope = group ? `subscriptions/${sub}/resourceGroups/${encodeURIComponent(group)}` : `subscriptions/${sub}`;
      const res = await fetch(
        `https://management.azure.com/${scope}/providers/Microsoft.ResourceHealth/availabilityStatuses?api-version=2022-10-01`,
        { headers: { authorization: `Bearer ${token}` }, signal: AbortSignal.timeout(8000) },
      ).catch(() => null);
      if (!res?.ok) return null;
      const data = (await res.json().catch(() => ({}))) as { value?: { name?: string; properties?: { availabilityState?: string } }[] };
      return data.value || [];
    })(),
  ]);
  const { rows, source } = inventory;
  if (!rows.length && health === null) throw new Error("Azure did not return resources. Check the subscription and the Azure sign-in.");

  const lines: string[] = [];
  if (rows.length) {
    const groups = new Map<string, AzureResourceRow[]>();
    const types = new Map<string, number>();
    // Azure group names are not case-sensitive: METANTZ and metantz are one group.
    const groupName = new Map<string, string>();
    for (const row of rows) {
      const raw = row.group || "(no group)";
      const key = groupName.get(raw.toLowerCase()) || raw;
      groupName.set(raw.toLowerCase(), key);
      groups.set(key, [...(groups.get(key) || []), row]);
      const label = azureTypeLabel(row.type);
      types.set(label, (types.get(label) || 0) + 1);
    }
    lines.push(`Azure lists ${rows.length} resources in ${groups.size} resource group${groups.size === 1 ? "" : "s"} for ${where} (read through ${source}).`);
    lines.push("");
    lines.push("Services by type:");
    for (const [label, count] of [...types.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))) {
      lines.push(`- ${label}: ${count}`);
    }
    lines.push("");
    lines.push("Resources by group:");
    for (const [name, list] of [...groups.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
      const location = [...new Set(list.map((row) => row.location).filter(Boolean))].join(", ");
      lines.push(`- ${name}${location ? ` (${location})` : ""}: ${list.length}`);
      for (const row of [...list].sort((a, b) => a.type.localeCompare(b.type) || a.name.localeCompare(b.name))) {
        lines.push(`  - ${row.name} (${azureTypeLabel(row.type)})`);
      }
    }
  } else {
    lines.push(`Azure answered for ${where}, but no resource list came back.`);
  }
  lines.push("");
  if (health === null) lines.push("Resource health could not be read.");
  else if (!health.length) lines.push("Resource health: Azure returned no health rows for these resources.");
  else {
    const bad = health.filter((row) => row.properties?.availabilityState && row.properties.availabilityState !== "Available");
    lines.push(
      bad.length
        ? `Resource health: ${bad.length} of ${health.length} resources are not Available (${bad.slice(0, 10).map((row) => row.name || "unnamed").join(", ")}).`
        : `Resource health: ${health.length} resources report Available.`,
    );
  }
  // The chat renders a card from this. It is the last line so plain readers can drop it.
  const rich = {
    total: rows.length,
    scope: where,
    source,
    groups: [...rows.reduce((map, row) => {
      const raw = row.group || "(no group)";
      const key = [...map.keys()].find((k) => k.toLowerCase() === raw.toLowerCase()) || raw;
      map.set(key, [...(map.get(key) || []), row]);
      return map;
    }, new Map<string, AzureResourceRow[]>()).entries()]
      .sort((a, b) => a[0].localeCompare(b[0]))
      .map(([name, list]) => ({
        name,
        regions: [...new Set(list.map((row) => row.location).filter(Boolean))],
        resources: [...list]
          .sort((a, b) => a.type.localeCompare(b.type) || a.name.localeCompare(b.name))
          .map((row) => ({ name: row.name, type: azureTypeLabel(row.type) })),
      })),
    types: [...rows.reduce((map, row) => map.set(azureTypeLabel(row.type), (map.get(azureTypeLabel(row.type)) || 0) + 1), new Map<string, number>()).entries()]
      .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
      .map(([type, count]) => ({ type, count })),
    health: health === null
      ? { state: "unknown", total: 0, unavailable: [] as string[] }
      : {
          state: health.length ? "read" : "empty",
          total: health.length,
          unavailable: health
            .filter((row) => row.properties?.availabilityState && row.properties.availabilityState !== "Available")
            .map((row) => row.name || "unnamed"),
        },
  };
  lines.push(`<!--report:azure_inventory ${JSON.stringify(rich).replace(/--/g, "\\u002d\\u002d")}-->`);
  return lines.join("\n");
}

/** SSH for a task. The remote command runs until it exits. There is no time limit. */
function sshExec(host: string, username: string, privateKey: string, command: string, timeoutMs = 0, onExit?: (code: number | null) => void) {
  const key = privateKey.includes("\\n") ? privateKey.replace(/\\n/g, "\n") : privateKey;
  return new Promise<string>((resolve, reject) => {
    const conn = new Client();
    const story = sshStory(serverAt(host));
    let out = "";
    let phase: "connecting" | "running" = "connecting";
    // Only the release monitor sets a limit: one server that does not answer must not hold up the others.
    const timer = timeoutMs ? setTimeout(() => fail(new Error(`The server did not answer within ${Math.round(timeoutMs / 1000)} s`)), timeoutMs) : undefined;
    const fail = (err: Error) => {
      clearTimeout(timer);
      conn.end();
      story.failed(err.message.split("\n")[0].slice(0, 160));
      // A dropped session still keeps every byte the command already printed.
      const logged = redactSecrets(out).trim();
      const prefix = phase === "running" ? "CONNECTED" : "NOT_CONNECTED";
      if (phase === "connecting") forgetRoute(host);
      reject(new Error(logged ? `${prefix} ${err.message}\n${logged}` : `${prefix} ${err.message}`));
    };
    story.connecting();
    conn
      .on("ready", () => {
        phase = "running";
        story.connected();
        story.command(command);
        conn.exec(command, (err, stream) => {
          if (err) {
            fail(err);
            return;
          }
          const took = (buf: Buffer) => {
            out += buf.toString("utf8");
            story.output(buf.toString("utf8"));
          };
          stream.on("data", took);
          stream.stderr.on("data", took);
          let code: number | null = null;
          stream.on("exit", (value: number | null) => {
            code = value ?? null;
          });
          stream.on("close", () => {
            onExit?.(code);
            clearTimeout(timer);
            conn.end();
            story.closed();
            // Secret values are replaced. The command log itself is stored in full.
            resolve(redactSecrets(out.trim()));
          });
        });
      })
      .on("error", (err: Error) => {
        fail(err);
      })
      .connect({
        host,
        port: sshPort(),
        username,
        privateKey: key,
        readyTimeout: 0,
        keepaliveInterval: 30_000,
        keepaliveCountMax: 4,
        // Pin the host only when the operator set a fingerprint. An empty value does not invent one.
        ...(process.env.VM_KNOWN_HOST_FINGERPRINT?.trim()
          ? {
              hostHash: "sha256" as const,
              hostVerifier: (fingerprint: string) => fingerprint === process.env.VM_KNOWN_HOST_FINGERPRINT?.trim(),
            }
          : {}),
      });
  });
}

export async function vmReadStatus(service: string, machineId = "") {
  const opened = await openMachine(machineId, service);
  if (!opened.ok) throw new Error(opened.summary);
  const { host, pem, user } = opened;
  const unit = safeName(service);
  // Status, container list, and the last journal lines. No restarts and no writes.
  const remote = `systemctl is-active ${unit} || true; docker ps -a --filter name=${unit} --format '{{.Names}} {{.Status}}' || true; journalctl -u ${unit} -n 15 --no-pager || true`;
  const output = await sshExec(host, user, pem, remote);
  return output || "(no output)";
}

/** Status codes stay out of the report. The sentence says what the operator can do. */
function jenkinsRefusal(status: number) {
  if (status === 401 || status === 403) return "Jenkins did not accept the console sign-in, so the deploy was not started.";
  if (status === 404) return "That staging pipeline was not found, so nothing was deployed.";
  return "Jenkins did not start the pipeline, so nothing was deployed.";
}

/** software-stack-pipelines is a Jenkins view. A folder URL for that prefix does not exist. */
function jenkinsPathCandidates(job: string) {
  const parts = job.split("/").filter(Boolean);
  if (parts.length <= 1) return [`job/${encodeURIComponent(parts[0] || job)}`];
  const leaf = parts[parts.length - 1];
  const folder = parts.map((part) => `job/${encodeURIComponent(part)}`).join("/");
  const view = `view/${encodeURIComponent(parts[0])}/job/${encodeURIComponent(leaf)}`;
  const root = `job/${encodeURIComponent(leaf)}`;
  return [folder, view, root];
}

const jenkinsPathCache = new Map<string, string>();

/** The first Jenkins path that actually contains this job. A 404 tries the view, then the root job. */
async function jenkinsLocate(session: JenkinsSession, job: string) {
  const cached = jenkinsPathCache.get(job);
  const candidates = cached ? [cached, ...jenkinsPathCandidates(job).filter((path) => path !== cached)] : jenkinsPathCandidates(job);
  let lastStatus = 404;
  for (const path of candidates) {
    const res = await fetch(`${session.url}/${path}/api/json?tree=name,lastBuild[number,result,url],property[parameterDefinitions[name,choices,defaultParameterValue[value]]]`, {
      headers: { authorization: basicAuth(session.user, session.secret) },
      signal: AbortSignal.timeout(8000),
    }).catch(() => null);
    if (!res) continue;
    lastStatus = res.status;
    if (res.ok) {
      jenkinsPathCache.set(job, path);
      return { path, res };
    }
    if (res.status !== 404) return { error: jenkinsRefusal(res.status) };
  }
  return { error: jenkinsRefusal(lastStatus) };
}

export async function jenkinsGetJob(job: string) {
  const session = await jenkinsSession();
  if ("refusal" in session) throw new Error(session.refusal);
  const located = await jenkinsLocate(session, job);
  if ("error" in located) throw new Error(located.error);
  return located.res.json() as Promise<{ name?: string; lastBuild?: { number: number; result: string; url: string } }>;
}

const jenkinsNameCache = { at: 0, names: [] as string[] };

/** One pipeline script. Credentials in the rest of the config are not returned. */
export async function jenkinsPipelineScript(job: string) {
  const session = await jenkinsSession();
  if ("refusal" in session || !job) return "";
  const located = await jenkinsLocate(session, job);
  if ("error" in located) return "";
  const loaded = await readPipelineScript(session, located.path);
  return redactSecrets(loaded.script || "").slice(0, 1600);
}

/** Job names and the scripts of the jobs the question names. The planner uses this to choose a real pipeline. */
export async function jenkinsPlanningBrief(prompt: string) {
  if (!/\b(jenkins|pipeline|deploy|build)\b/i.test(prompt)) return "";
  const live = await jenkinsJobNames().catch(() => [] as string[]);
  const jobs = live.length ? live : [...STAGING_PIPELINES];
  const related = jobsForQuestion(prompt, jobs);
  const scripts: string[] = [];
  for (const job of related) {
    const script = live.length ? await jenkinsPipelineScript(job).catch(() => "") : "";
    if (script.trim()) scripts.push(`Job ${job}\n${script}`);
  }
  return [
    "Jenkins jobs. A jenkins.build job must be copied exactly from this list. Do not invent a path or a folder.",
    "A request that says dev deploy uses a job whose name contains Dev-Deploy. That is not a CP-Staging job and not a Prod job.",
    "A request that says staging uses the software-stack pipeline, whose name contains Dev-Deploy. A candidate platform job (CP-Staging, or a Staging-Deploy outside software-stack) is used only when the request names candidate platform or CP.",
    jobs.join("\n").slice(0, 24000),
    scripts.length ? `Pipeline scripts for the jobs this question names:\n${scripts.join("\n\n").slice(0, 12000)}` : "",
  ]
    .filter(Boolean)
    .join("\n");
}

export async function jenkinsJobNames() {
  if (Date.now() - jenkinsNameCache.at < 60_000 && jenkinsNameCache.names.length) return jenkinsNameCache.names;
  const session = await jenkinsSession();
  const names: string[] = [];
  if (!("refusal" in session)) {
    const walk = async (path: string, prefix: string, depth: number) => {
      if (depth > 3) return;
      const res = await fetch(`${session.url}/${path}api/json?tree=jobs[name,_class]`, {
        headers: { authorization: basicAuth(session.user, session.secret) },
        signal: AbortSignal.timeout(8000),
      }).catch(() => null);
      if (!res?.ok) return;
      const data = (await res.json()) as { jobs?: { name?: string; _class?: string }[] };
      for (const job of data.jobs || []) {
        const name = job.name || "";
        if (!name) continue;
        const full = prefix ? `${prefix}/${name}` : name;
        if ((job._class || "").includes("Folder")) {
          await walk(`${path}job/${encodeURIComponent(name)}/`, full, depth + 1);
        } else {
          names.push(full);
        }
      }
    };
    await walk("", "", 0);
  }
  jenkinsNameCache.at = Date.now();
  jenkinsNameCache.names = names;
  return names;
}

/** Job names, or a plain reason the list could not be read. An empty list is not a missing service. */
export async function jenkinsCatalog(): Promise<{ names: string[]; refusal: string }> {
  const session = await jenkinsSession();
  if ("refusal" in session) return { names: [], refusal: session.refusal };
  const names = await jenkinsJobNames();
  return { names, refusal: "" };
}

const BLOCKED_COMMAND = /rm\s+-rf\s+\/|mkfs|shutdown|reboot|poweroff|curl[^|\n]*\|\s*(?:sh|bash)|wget[^|\n]*\|\s*(?:sh|bash)|dd\s+if=|>\s*\/dev\/|chmod\s+777|\.pem|id_rsa|id_ed25519|\.env/i;
const STARTS_CONSUMER = /\bdocker\s+run\b|\bdocker\s+compose\s+up\b|\bdocker-compose\s+up\b/i;

function unescapeXml(value: string) {
  return value
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'");
}

/** Shell blocks from a Jenkins config. The raw file is not stored. */
export function shellCommands(config: string) {
  const found: string[] = [];
  const blocks = config.matchAll(/<command>(?:<!\[CDATA\[)?([\s\S]*?)(?:\]\]>)?<\/command>/g);
  for (const match of blocks) {
    const command = unescapeXml(match[1] || "").trim();
    if (command && !found.includes(command)) found.push(command);
  }
  if (!found.length) {
    const scripts = config.matchAll(/sh\s+'''([\s\S]*?)'''|sh\s+"""([\s\S]*?)"""/g);
    for (const match of scripts) {
      const command = (match[1] || match[2] || "").trim();
      if (command && !found.includes(command)) found.push(command);
    }
  }
  return found.slice(0, 20);
}

/** Docker run lines from a job. A build or echo does not count, and blocked commands are dropped. */
export function consumerRunCommands(config: string) {
  return shellCommands(config).filter((command) => STARTS_CONSUMER.test(command) && !BLOCKED_COMMAND.test(command));
}

/** Run commands from one Jenkins job. An empty list means the running container is the source. */
export async function jenkinsConsumerCommands(job: string) {
  const session = await jenkinsSession();
  if ("refusal" in session || !job) return [];
  const located = await jenkinsLocate(session, job);
  if ("error" in located) return [];
  const res = await fetch(`${session.url}/${located.path}/config.xml`, {
    headers: { authorization: basicAuth(session.user, session.secret) },
    signal: AbortSignal.timeout(8000),
  }).catch(() => null);
  if (!res?.ok) return [];
  return consumerRunCommands(await res.text());
}

/** A Jenkins job whose name contains this service. Empty when the list has no such job. */
export function jobForService(service: string, jobs: string[]) {
  const whole = service.toLowerCase().replace(/[^a-z0-9]/g, "");
  if (whole.length < 4) return "";
  let best = "";
  for (const job of jobs) {
    const compact = job.toLowerCase().replace(/[^a-z0-9]/g, "");
    if (!compact.includes(whole)) continue;
    if (!best || job.length < best.length) best = job;
  }
  return best;
}

type JenkinsParameter = {
  name?: string;
  choices?: string[];
  defaultParameterValue?: { value?: string | boolean | number | null };
};

/** Staging jobs offer Build & Deploy and Deploy Last Build. A staging run always takes Build & Deploy. */
function parameterValue(job: string, parameter: JenkinsParameter) {
  const staging = /dev-deploy|staging-deploy/i.test(job);
  if (staging) {
    const buildAndDeploy = (parameter.choices || []).find((choice) => /build\s*(?:&|and)\s*deploy/i.test(choice));
    if (buildAndDeploy) return buildAndDeploy;
  }
  const value = parameter.defaultParameterValue?.value;
  if (value == null || value === "") return "";
  return String(value);
}

/** A parameterized job rejects POST /build. Staging ACTION is Build & Deploy, not Build alone. */
function jenkinsParameterBody(
  job: string,
  properties: { parameterDefinitions?: JenkinsParameter[] }[] | undefined,
  overrides?: Record<string, string>,
) {
  const body = new URLSearchParams();
  for (const property of properties || []) {
    for (const parameter of property.parameterDefinitions || []) {
      const value = parameterValue(job, parameter);
      if (!parameter.name || !value) continue;
      body.set(parameter.name, value);
    }
  }
  // Standard values from Settings ride on the step as "param.NAME". Any one whose NAME the job declares is passed,
  // so a value added in Settings reaches the pipeline without a code change. Undeclared names are left out.
  const declared = new Map<string, string>();
  for (const property of properties || []) {
    for (const parameter of property.parameterDefinitions || []) {
      if (parameter.name) declared.set(parameter.name.toLowerCase(), parameter.name);
    }
  }
  for (const [key, value] of Object.entries(overrides || {})) {
    if (!key.startsWith("param.") || !value) continue;
    const name = declared.get(key.slice(6).trim().toLowerCase());
    if (name) body.set(name, value);
  }
  // Patch releases pass the patch TAG. Full production passes GOLD. They replace the job default and any standard value.
  const tag = overrides?.TAG || "";
  const branch = overrides?.BRANCH || "";
  if (tag) body.set("TAG", tag);
  if (branch) body.set("BRANCH", branch);
  return body;
}

type BuildUpdate = { summary: string; percent: number };

function sleep(ms: number) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function jenkinsRead(session: JenkinsSession, target: string) {
  const url = target.startsWith("http") ? target : `${session.url}/${target.replace(/^\//, "")}`;
  return fetch(url, {
    headers: { authorization: basicAuth(session.user, session.secret) },
    signal: AbortSignal.timeout(15000),
  }).catch(() => null);
}

/** The console of a failed build, with secrets removed: its tail, and the real error found in it. It is read, never executed. */
async function failedConsole(session: JenkinsSession, path: string, number: number, job: string, result: string) {
  let res = await jenkinsRead(session, `${path}/${number}/consoleText`);
  if (!res?.ok) {
    await sleep(3000);
    res = await jenkinsRead(session, `${path}/${number}/consoleText`);
  }
  const url = `${session.url}/${path}/${number}/console`;
  if (!res?.ok) {
    return {
      tail: "Jenkins did not return the build log.",
      log: "",
      diagnosis: { job, build: number, result, stage: "", skipped: [], url, error: `Jenkins did not return the console of build ${number}, so its error could not be read`, cause: "", fix: "", excerpt: "" } as JenkinsDiagnosis,
    };
  }
  const raw = redactSecrets((await res.text()).slice(-600_000));
  const lines = raw.split("\n").map((line) => line.trim()).filter(Boolean);
  const diagnosis = diagnoseJenkins({ job, build: number, result, url, console: raw });
  if (result === "ABORTED") Object.assign(diagnosis, { error: "The build was stopped in Jenkins before it finished", cause: "A person or a time limit in Jenkins stopped it.", fix: "" });
  else if (!diagnosis.error) diagnosis.error = lines.filter((line) => !/^(\[Pipeline\]|Finished: )/.test(line)).at(-1)?.slice(0, 300) || "The build stopped without a console line";
  return { tail: lines.slice(-180).join("\n").slice(0, 12000), log: focusLog(raw), diagnosis };
}

function escapeXml(value: string) {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

/** The pipeline script inside a job config. Credentials in the rest of the file stay untouched. */
function extractPipelineScript(xml: string) {
  const cdata = xml.match(/<script><!\[CDATA\[([\s\S]*?)\]\]><\/script>/);
  if (cdata) return { script: cdata[1], mode: "cdata" as const };
  const text = xml.match(/<script>([\s\S]*?)<\/script>/);
  if (!text) return null;
  return { script: unescapeXml(text[1]), mode: "text" as const };
}

function replacePipelineScript(xml: string, script: string) {
  if (xml.includes("<script><![CDATA[")) {
    if (script.includes("]]>")) return "";
    return xml.replace(/<script><!\[CDATA\[[\s\S]*?\]\]><\/script>/, `<script><![CDATA[${script}]]></script>`);
  }
  return xml.replace(/<script>[\s\S]*?<\/script>/, `<script>${escapeXml(script)}</script>`);
}

type LocatedMachine = { host: string; source: string; user: string; name: string; group: string };

/**
 * The public address Azure lists first, then the Tailscale one, each only after a sign-in with it worked. The address on a
 * deploy pipeline is used only when neither has this server.
 */
async function addressForMachine(machineId: string, group = ""): Promise<LocatedMachine> {
  const opened = await openMachine(machineId, "", group);
  const machine = opened.machine;
  const azure = { ...opened.azure, user: opened.user };
  if (opened.ok) return { host: opened.host, source: opened.source, user: opened.user, name: azure.name, group: azure.group };
  if (machine.role === "dgx" || machine.role === "windows" || !machine.role) return { host: "", source: opened.summary, user: opened.user, name: "", group: "" };
  // Only the Sprouts app pipelines. Another service's deploy is not this server's address.
  const jobs = opened.pem ? appPipelineJobs(machine) : [];
  const session = jobs.length ? await jenkinsSession() : { refusal: "" };
  if (!("refusal" in session)) {
    for (const job of jobs) {
      const located = await jenkinsLocate(session, job);
      if ("error" in located) continue;
      const script = (await readPipelineScript(session, located.path)).script;
      const target = deployTarget(script);
      if (target?.host) {
        // Keep the Azure virtual machine, so a rejected key can still be read through the Azure account.
        return {
          host: target.host,
          source: azure.name
            ? "Its Azure and Tailscale addresses did not work, so the address saved on its Sprouts deploy pipeline was used"
            : "Azure does not list this server, so the address saved on its Sprouts deploy pipeline was used",
          user: target.user || azure.user || machine.user || "",
          name: azure.name,
          group: azure.group,
        };
      }
    }
  }
  // No address works. The Azure account can still run a read on the virtual machine it lists.
  return { host: "", source: opened.summary, user: opened.user, name: azure.name, group: azure.group };
}

/** Run the signed-in Azure CLI. A missing binary tries the next path. The command text is not logged. */
async function azOutput(args: string[], timeout: number) {
  for (const bin of AZ_BINS) {
    try {
      // A task command waits until Azure finishes. Lookups still use a clock.
      const options = { ...(timeout > 0 ? { timeout } : {}), maxBuffer: 32 * 1024 * 1024 };
      const { stdout } = await execFileAsync(bin, args, options);
      return stdout;
    } catch (err) {
      const missing = (err as NodeJS.ErrnoException).code === "ENOENT";
      if (missing) continue;
      return "";
    }
  }
  return "";
}

/** Run the signed-in Azure CLI and keep its error text (for az.call steps). timeout 0 waits until Azure finishes. */
async function azRun(args: string[], timeout: number): Promise<AzResult> {
  for (const bin of AZ_BINS) {
    try {
      const { stdout, stderr } = await execFileAsync(bin, args, { ...(timeout > 0 ? { timeout } : {}), maxBuffer: 32 * 1024 * 1024 });
      return { ok: true, stdout, stderr };
    } catch (err) {
      const e = err as NodeJS.ErrnoException & { stdout?: string; stderr?: string };
      if (e.code === "ENOENT") continue;
      return { ok: false, stdout: e.stdout || "", stderr: e.stderr || e.message };
    }
  }
  return { ok: false, stdout: "", stderr: "The Azure CLI (az) is not installed on this machine." };
}

/** Read-only command through the Azure account when the saved sign-in key does not match. */
async function azureReadCommand(group: string, name: string, command: string) {
  if (!/^[A-Za-z0-9_.()-]+$/.test(group) || !/^[A-Za-z0-9_.()-]+$/.test(name)) return "";
  if (!isAllowedSshCommand(command)) return "";
  const stdout = await azOutput(
    ["vm", "run-command", "invoke", "-g", group, "-n", name, "--command-id", "RunShellScript", "--scripts", command, "-o", "json"],
    0,
  );
  if (!stdout.trim().startsWith("{")) return "";
  try {
    const body = JSON.parse(stdout) as { value?: { code?: string; message?: string }[] };
    const hit = (body.value || []).find((item) => /succeeded/i.test(item.code || "") && item.message);
    const message = hit?.message || "";
    const marked = message.match(/\[stdout\]\s*([\s\S]*?)(?:\[stderr\]|$)/i);
    return (marked?.[1] || "").trim();
  } catch {
    return "";
  }
}

/** Sprouts backend and frontend pipelines for this app server. Other production jobs are not its address. */
function appPipelineJobs(machine: { env: string; role: string }) {
  if (machine.role !== "app") return [];
  const jobs: string[] = [];
  for (const service of catalogServices()) {
    const blob = `${service.name} ${service.aliases.join(" ")}`.toLowerCase();
    if (!/sptsbackend|sprouts backend|sprouts-frontend|sprouts frontend/.test(blob)) continue;
    if (machine.env === "prod") jobs.push(...service.prodJobs);
    else if (service.stagingDeploy) jobs.push(service.stagingDeploy);
  }
  return [...new Set(jobs)];
}

/** The VM as the console's own Azure sign-in sees it, for when the Azure CLI is signed out or missing. */
export async function azureVmFromApi(fits: (name: string) => boolean) {
  const empty = { host: "", user: "", name: "", group: "" };
  const token = await azureArmToken();
  const sub = await envOrVault("AZURE_SUBSCRIPTION_ID");
  if (!token || !sub) return empty;
  const listed = await fetch(`https://management.azure.com/subscriptions/${sub}/providers/Microsoft.Compute/virtualMachines?api-version=2023-07-01`, {
    headers: { authorization: `Bearer ${token}` },
  });
  if (!listed.ok) return empty;
  const body = (await listed.json()) as {
    value?: { name?: string; id?: string; properties?: { osProfile?: { adminUsername?: string }; networkProfile?: { networkInterfaces?: { id?: string }[] } } }[];
  };
  const vm = (body.value || []).find((item) => item.name && fits(item.name));
  const nicId = vm?.properties?.networkProfile?.networkInterfaces?.[0]?.id;
  const user = vm?.properties?.osProfile?.adminUsername || "";
  const name = vm?.name || "";
  const group = (vm?.id || "").match(/\/resourceGroups\/([^/]+)/i)?.[1] || "";
  if (!nicId) return { host: "", user, name, group };
  const nicRes = await fetch(`https://management.azure.com${nicId}?api-version=2023-05-01`, { headers: { authorization: `Bearer ${token}` } });
  if (!nicRes.ok) return { host: "", user, name, group };
  const nic = (await nicRes.json()) as { properties?: { ipConfigurations?: { properties?: { publicIPAddress?: { id?: string } } }[] } };
  const publicId = nic.properties?.ipConfigurations?.[0]?.properties?.publicIPAddress?.id;
  if (!publicId) return { host: "", user, name, group };
  const ipRes = await fetch(`https://management.azure.com${publicId}?api-version=2023-05-01`, { headers: { authorization: `Bearer ${token}` } });
  if (!ipRes.ok) return { host: "", user, name, group };
  const ip = (await ipRes.json()) as { properties?: { ipAddress?: string } };
  return { host: ip.properties?.ipAddress || "", user, name, group };
}

async function readPipelineScript(session: JenkinsSession, path: string) {
  const res = await jenkinsRead(session, `${path}/config.xml`);
  if (!res?.ok) return { xml: "", script: "" };
  const xml = await res.text();
  return { xml, script: extractPipelineScript(xml)?.script || "" };
}

/** Branch pattern from the registry. This does not open a pipeline. */
function releaseNaming() {
  try {
    const text = readFileSync(configFile("services.yaml"), "utf8");
    const branch = text.match(/^ {2}branch:\s*"?([^"\n]+)"?/m)?.[1]?.trim() || "";
    const patch = text.match(/^ {2}patch_tag:\s*"?([^"\n]+)"?/m)?.[1]?.trim() || "";
    return { branch, patch };
  } catch {
    return { branch: "", patch: "" };
  }
}

/** The branch a patch release uses. The Settings value wins. Nothing is built. */
export async function patchBranch(service: string) {
  const configured = patchReleaseBranch();
  if (configured) {
    const named = service ? ` for ${service}` : "";
    return `Patch releases${named} use branch ${configured}. That branch is set in Settings. Nothing was built.`;
  }
  const naming = releaseNaming();
  const pattern = naming.branch || "release/{major}.{minor}.{release}";
  const tag = naming.patch || "{major}.{minor}.{release}.{patch:02d}";
  const named = catalogServices().find((item) => item.name === service);
  if (!named?.patchBuild) {
    return `Patch releases use branch ${pattern}. The patch tag pattern is ${tag}. No pipeline was started.`;
  }
  // A named service can show the branch written in its patch job. The job is only read.
  const session = await jenkinsSession();
  if ("refusal" in session) {
    return `Patch releases use branch ${pattern}. ${named.name} patch job is ${named.patchBuild}. It was not started. ${session.refusal}`;
  }
  const located = await jenkinsLocate(session, named.patchBuild);
  if ("error" in located) {
    return `Patch releases use branch ${pattern}. ${named.name} patch job is ${named.patchBuild}. It was not started.`;
  }
  const script = (await readPipelineScript(session, located.path)).script;
  const branch = script.match(/\bBRANCH\s*=\s*["']([^"']+)["']/)?.[1] || "";
  if (!branch) {
    return `${named.name} patch job ${named.patchBuild} does not name a branch. The registry pattern is ${pattern}. Nothing was built.`;
  }
  return `${named.name} patch job ${named.patchBuild} uses branch ${branch}. The registry pattern is ${pattern}. Nothing was built.`;
}

/** Replace the TAG parameter, and BRANCH when that parameter exists. The rest of the script stays. */
function applyReleaseValues(script: string, tag: string, branch: string) {
  let next = script;
  const apply = (name: string, value: string) => {
    if (!value || !/^[A-Za-z0-9._/-]+$/.test(value)) return false;
    const param = new RegExp(`(name:\\s*['"]${name}['"][^\\n]*defaultValue:\\s*['"])[^'"]*(['"])`);
    if (param.test(next)) {
      next = next.replace(param, `$1${value}$2`);
      return true;
    }
    const line = new RegExp(`^(\\s*${name}=).*$`, "m");
    if (line.test(next)) {
      next = next.replace(line, `$1${value}`);
      return true;
    }
    return false;
  };
  const tagSet = apply("TAG", tag);
  if (branch) apply("BRANCH", branch);
  return { script: next, tagSet };
}

/** Save the release tag onto the job, then the build sends the same values as parameters. */
async function writeReleaseParameters(job: string, tag: string, branch: string) {
  if (!tag) return { ok: false, summary: `${job} was not updated because the image tag was empty.` };
  const session = await jenkinsSession();
  if ("refusal" in session) return { ok: false, summary: session.refusal };
  const located = await jenkinsLocate(session, job);
  if ("error" in located) return { ok: false, summary: located.error };
  const loaded = await readPipelineScript(session, located.path);
  const applied = applyReleaseValues(loaded.script, tag, branch);
  if (!applied.tagSet) return { ok: false, summary: `${job} has no TAG parameter to update, so it was not saved.` };
  if (applied.script === loaded.script) return { ok: true, summary: `${job} already uses tag ${tag}.` };
  const saved = await savePipelineScript(session, located.path, loaded.xml, applied.script);
  if (!saved) return { ok: false, summary: `${job} could not be saved, so the tag was not changed.` };
  return { ok: true, summary: `${job} now uses tag ${tag}${branch ? ` and branch ${branch}` : ""}.` };
}

/** Write the script back only when the edit is still a pipeline. The job is not saved otherwise. */
async function savePipelineScript(session: JenkinsSession, path: string, xml: string, script: string) {
  if (!script.includes("pipeline") || !xml.includes("<script")) return false;
  const next = replacePipelineScript(xml, script);
  if (!next || next === xml) return false;
  const crumbRes = await jenkinsRead(session, "crumbIssuer/api/json");
  const headers: Record<string, string> = {
    authorization: basicAuth(session.user, session.secret),
    "content-type": "application/xml",
  };
  if (crumbRes?.ok) {
    const crumb = (await crumbRes.json()) as { crumb: string; crumbRequestField: string };
    headers[crumb.crumbRequestField] = crumb.crumb;
  }
  const res = await fetch(`${session.url}/${path}/config.xml`, {
    method: "POST",
    headers,
    body: next,
    redirect: "manual",
  }).catch(() => null);
  return !!res && [200, 201, 302, 303].includes(res.status);
}

/** Key for the staging app VM. Production keys are not used for a staging repair. */
function stagingPem(job: string, script: string) {
  const metantz = /metantz/i.test(`${job}\n${script}`);
  const file = metantz ? "metantz-test-app-server_key.pem" : "sprouts_test_app_key.pem";
  return { file, pem: readMachinePem(file) };
}

/**
 * Run one allowlisted repair on the VM named in the pipeline.
 * The console line is not sent to the shell.
 */
async function repairOnVm(job: string, script: string, repair: VmRepair) {
  const target = deployTarget(script);
  const key = stagingPem(job, script);
  if (!target) return { ok: false, note: "The pipeline script has no SSH host, so the VM was not changed." };
  if (!key.pem) return { ok: false, note: `The key file ${key.file} is not in the creds folder, so ${target.host} was not changed.` };
  try {
    if (repair.action === "free-port") {
      const listing = await sshExec(target.host, target.user, key.pem, "docker ps --format '{{.Names}}|{{.Ports}}'");
      const name = containerOnPort(listing, repair.port, script);
      if (!name) {
        return { ok: false, note: `Port ${repair.port} is not held by this service, so no container was removed.` };
      }
      const output = await sshExec(target.host, target.user, key.pem, `docker rm -f ${name} && echo __DONE__`);
      if (!output.includes("__DONE__")) return { ok: false, note: `Could not remove ${name} on ${target.host}.` };
      return { ok: true, note: `Signed in to ${target.host} and removed ${name}, which was using port ${repair.port}.` };
    }
    const command = vmRepairCommand(repair, script);
    if (!command) return { ok: false, note: "That console line did not name a container this pipeline owns, so the VM was not changed." };
    const output = await sshExec(target.host, target.user, key.pem, command);
    if (!output.includes("__DONE__")) return { ok: false, note: `The repair on ${target.host} did not finish.` };
    if (repair.action === "remove-container") return { ok: true, note: `Signed in to ${target.host} and removed ${repair.name}.` };
    if (repair.action === "start-docker") return { ok: true, note: `Signed in to ${target.host} and started Docker.` };
    if (repair.action === "prune") return { ok: true, note: `Signed in to ${target.host} and cleared unused Docker images to free disk space.` };
    if (repair.action === "create-network") return { ok: true, note: `Signed in to ${target.host} and created the ${repair.name} network.` };
    const names = serviceContainers(script).join(" and ");
    return { ok: true, note: `Signed in to ${target.host} and removed ${names}.` };
  } catch (err) {
    const reason = err instanceof Error ? err.message : "SSH did not connect";
    return { ok: false, note: `Could not sign in to ${target.host}. ${reason}.` };
  }
}

/**
 * Stay with one queued build until Jenkins records a result.
 * The report is not written from the queue acceptance alone.
 */
/** Jobs whose running build an abort asked to stop. The build is stopped once Jenkins has started it. */
const stopRequests = new Set<string>();
export function requestJenkinsStop(job: string) {
  stopRequests.add(job);
}

async function followBuild(
  session: JenkinsSession,
  path: string,
  location: string,
  label: string,
  previousNumber: number,
  onProgress?: (update: BuildUpdate) => void,
  stopKey = "",
) {
  const started = Date.now();
  let number = 0;
  let stopSent = false;
  const queue = location;
  let lastSummary = "";
  let lastEmit = 0;
  // The build's own console, read as it grows. Only when somebody is watching.
  const buildLog = lineReader((line) => say("out", line), 2000);
  let read = 0;
  const follow = async (build: number) => {
    if (!isLive()) return;
    const res = await jenkinsRead(session, `${path}/${build}/logText/progressiveText?start=${read}`);
    const size = Number(res?.headers.get("x-text-size") || 0);
    if (!res?.ok || size <= read) return;
    buildLog.push(await res.text().catch(() => ""));
    read = size;
  };
  // The bar should move, without a new chat line on every poll.
  const report = (summary: string, percent: number) => {
    const now = Date.now();
    if (summary === lastSummary && now - lastEmit < 15000) return;
    lastSummary = summary;
    lastEmit = now;
    onProgress?.({ summary, percent });
  };
  // Follow the build until Jenkins reports a result. A long pipeline is not stopped on a clock.
  while (true) {
    if (!number && queue) {
      const queued = await jenkinsRead(session, queue.endsWith("api/json") ? queue : `${queue.replace(/\/$/, "")}/api/json`);
      const item = queued?.ok ? ((await queued.json()) as { executable?: { number?: number }; cancelled?: boolean }) : null;
      if (item?.cancelled) return { ok: false, summary: `${label} Jenkins cancelled the queued build.`, signature: "cancelled", number: 0, consoleText: "", stopped: true };
      if (item?.executable?.number) number = item.executable.number;
      else report(`${label} Waiting in the Jenkins queue.`, 8);
    }
    if (!number) {
      const last = await jenkinsRead(session, `${path}/lastBuild/api/json?tree=number,building`);
      const body = last?.ok ? ((await last.json()) as { number?: number; building?: boolean }) : null;
      if (body?.number && body.number > previousNumber) number = body.number;
    }
    if (number && stopKey && stopRequests.has(stopKey) && !stopSent) {
      // Abort: Jenkins has the build; ask it to stop, then keep following until Jenkins reports it stopped.
      stopSent = true;
      const headers: Record<string, string> = { authorization: basicAuth(session.user, session.secret) };
      const crumbRes = await jenkinsRead(session, "crumbIssuer/api/json");
      if (crumbRes?.ok) {
        const crumb = (await crumbRes.json()) as { crumb: string; crumbRequestField: string };
        headers[crumb.crumbRequestField] = crumb.crumb;
      }
      await fetch(`${session.url}/${path}/${number}/stop`, { method: "POST", headers, redirect: "manual" }).catch(() => null);
      onProgress?.({ summary: `${label} Aborting: asked Jenkins to stop build #${number}.`, percent: 90 });
    }
    if (number) {
      await follow(number);
      const current = await jenkinsRead(session, `${path}/${number}/api/json?tree=result,building,estimatedDuration`);
      const build = current?.ok
        ? ((await current.json()) as { result?: string | null; building?: boolean; estimatedDuration?: number })
        : null;
      if (build?.building) {
        const estimate = Number(build.estimatedDuration) || 0;
        const elapsed = Date.now() - started;
        const percent = estimate > 0 ? Math.min(90, Math.max(12, Math.round((elapsed / estimate) * 100))) : Math.min(85, 15 + Math.round(elapsed / 8000));
        report(`${label} Build #${number} is running.`, percent);
      } else if (build && build.building === false && build.result) {
        if (stopKey) stopRequests.delete(stopKey);
        await follow(number);
        buildLog.end();
        if (build.result === "SUCCESS") {
          return { ok: true, summary: `Build ${number} completed successfully.`, signature: "SUCCESS", number, consoleText: "", stopped: false };
        }
        if (build.result === "ABORTED" && stopSent) {
          return { ok: false, summary: `Build ${number} was stopped by the abort (Jenkins: ABORTED).`, signature: "ABORTED", number, consoleText: "", stopped: true };
        }
        const { tail: consoleText, log, diagnosis } = await failedConsole(session, path, number, stopKey || label, build.result);
        const reason = consoleText.split("\n").map((line) => line.trim()).filter(Boolean).reverse().find((line) => /error|failed|exception|failure|not found|already in use|allocated|no space|daemon/i.test(line)) || "The build stopped without a console line.";
        return {
          stopped: build.result === "ABORTED",
          ok: false,
          summary: `Build ${number} stopped. ${reason.replace(/\s+/g, " ").slice(0, 240)}`,
          signature: reason.slice(0, 240),
          number,
          consoleText,
          failure: { diagnosis, log },
        };
      }
    }
    await sleep(4000);
  }
}

/** Why a build failed, and the end of its console for a closer reading. */
export type BuildFailure = { diagnosis: JenkinsDiagnosis; log: string };

/** Build a job and follow it to its result. A failed build comes back with the real error from its console. */
export async function jenkinsBuild(job: string, live: boolean, onProgress?: (update: BuildUpdate) => void, overrides?: Record<string, string>): Promise<{ ok: boolean; summary: string; failure?: BuildFailure }> {
  const seen: { failure?: BuildFailure } = {};
  const result = await buildAndFollow(job, live, onProgress, overrides, seen);
  return result.ok || !seen.failure ? result : { ...result, failure: seen.failure };
}

async function buildAndFollow(
  job: string,
  live: boolean,
  onProgress: ((update: BuildUpdate) => void) | undefined,
  overrides: Record<string, string> | undefined,
  seen: { failure?: BuildFailure },
) {
  const session = await jenkinsSession();
  if ("refusal" in session) throw new Error(session.refusal);
  const located = await jenkinsLocate(session, job);
  if ("error" in located) throw new Error(located.error);
  const info = (await located.res.json()) as {
    lastBuild?: { number: number; result: string };
    property?: { parameterDefinitions?: JenkinsParameter[] }[];
  };
  let wanted = overrides;
  if (overrides?.BRANCH && overrides.branch_asked === "yes") {
    // The person named a branch. A pipeline that cannot take one would silently build another branch.
    const names = (info.property || []).flatMap((property) => property.parameterDefinitions || []).map((parameter) => parameter.name || "").filter((name) => /branch/i.test(name));
    const name = names.find((item) => /^(git_?)?branch(_?name)?$/i.test(item)) || (names.length === 1 ? names[0] : "");
    if (!name) {
      return { ok: false, summary: `${job} has ${names.length ? `several branch parameters (${names.join(", ")})` : "no branch parameter"}, so it cannot be told to build ${overrides.BRANCH}. Nothing was started.` };
    }
    wanted = { ...overrides, BRANCH: "", [`param.${name}`]: overrides.BRANCH };
  }
  const parameters = jenkinsParameterBody(job, info.property, wanted);
  const submitted = [...parameters.entries()].map(([name, value]) => `${name}=${value}`).join(", ");
  const label = submitted ? `${job} (${submitted})` : job;
  if (!live) {
    return {
      ok: true,
      summary: `Shadow: would trigger ${label}. Last build ${info.lastBuild?.number ?? "none"} ${info.lastBuild?.result || ""}`.trim(),
    };
  }
  const path = located.path;
  const repairable = isStagingDeployJob(job);
  let loaded = repairable ? await readPipelineScript(session, path) : { xml: "", script: "" };
  const notes: string[] = [];
  let floor = info.lastBuild?.number || 0;
  let previous = "";
  // A staging failure is fixed, then the pipeline is started again. The same error after a fix stops the loop.
  const attempts = repairable ? 4 : 3;
  for (let attempt = 1; attempt <= attempts; attempt += 1) {
    const crumbRes = await jenkinsRead(session, "crumbIssuer/api/json");
    const headers: Record<string, string> = { authorization: basicAuth(session.user, session.secret) };
    if (crumbRes?.ok) {
      const crumb = (await crumbRes.json()) as { crumb: string; crumbRequestField: string };
      headers[crumb.crumbRequestField] = crumb.crumb;
    }
    const endpoint = parameters.size ? "buildWithParameters" : "build";
    if (parameters.size) headers["content-type"] = "application/x-www-form-urlencoded";
    const res = await fetch(`${session.url}/${path}/${endpoint}`, {
      method: "POST",
      headers,
      body: parameters.size ? parameters : undefined,
      redirect: "manual",
    }).catch(() => null);
    if (!res || ![200, 201, 302, 303].includes(res.status)) {
      const summary = jenkinsRefusal(res?.status || 0);
      notes.push(summary);
      if (attempt === attempts) return { ok: false, summary: notes.join(" ") };
      onProgress?.({ summary: `${summary} Starting it again.`, percent: 5 });
      continue;
    }
    const watched = await followBuild(session, path, res.headers.get("location") || "", label, floor, onProgress, job);
    if (watched.number) floor = watched.number;
    seen.failure = "failure" in watched ? watched.failure : undefined;
    if (watched.ok) {
      notes.push(watched.summary);
      return { ok: true, summary: notes.join(" ") };
    }
    notes.push(watched.summary);
    if (watched.stopped) {
      notes.push("Somebody stopped it, so it was not started again.");
      return { ok: false, summary: notes.join(" ") };
    }
    if (!repairable) {
      if (watched.signature && watched.signature === previous) {
        return { ok: false, summary: `${watched.summary} The same failure came back, so it was not queued again.` };
      }
      previous = watched.signature;
      if (attempt < attempts) onProgress?.({ summary: `${watched.summary} Starting Build & Deploy again.`, percent: 5 });
      continue;
    }
    if (watched.signature && watched.signature === previous) {
      notes.push("The same failure came back after that fix, so it was not started again.");
      return { ok: false, summary: notes.join(" ") };
    }
    previous = watched.signature;
    // The last attempt has no following deploy, so there is nothing to repair for.
    if (attempt === attempts) {
      notes.push("The pipeline was started four times and still did not succeed, so it was stopped.");
      return { ok: false, summary: notes.join(" ") };
    }
    const repair = classifyDeployFailure(watched.consoleText, loaded.script);
    const fixed = await applyDeployRepair(session, path, job, loaded, repair, onProgress);
    loaded = fixed.loaded;
    notes.push(fixed.note);
    if (!fixed.ok) return { ok: false, summary: notes.join(" ") };
    const again = "Started the pipeline again with Build & Deploy.";
    notes.push(again);
    onProgress?.({ summary: again, percent: 8 });
  }
  return { ok: false, summary: notes.join(" ") || `${label} did not complete successfully.` };
}

/** Fix the script in Jenkins, or the VM named by that script, before the next deploy. */
async function applyDeployRepair(
  session: JenkinsSession,
  path: string,
  job: string,
  loaded: { xml: string; script: string },
  repair: DeployRepair | null,
  onProgress?: (update: BuildUpdate) => void,
) {
  if (!repair) {
    return {
      ok: false,
      loaded,
      note: "The console did not show a script line or a VM fault that can be fixed safely, so it was not started again.",
    };
  }
  if (repair.kind === "script") {
    if (!repair.from) {
      return { ok: false, loaded, note: "The pipeline script has an error that cannot be edited safely, so it was not changed." };
    }
    const next = applyScriptRepair(loaded.script, repair);
    if (next === loaded.script) {
      return { ok: false, loaded, note: "The pipeline script was not changed." };
    }
    onProgress?.({ summary: `The pipeline script says ${repair.from}. Updating it to ${repair.to}, then deploying again.`, percent: 6 });
    const saved = await savePipelineScript(session, path, loaded.xml, next);
    if (!saved) return { ok: false, loaded, note: "The pipeline script could not be saved, so it was not started again." };
    return { ok: true, loaded: { xml: replacePipelineScript(loaded.xml, next), script: next }, note: `Updated the pipeline script, replacing ${repair.from} with ${repair.to}.` };
  }
  onProgress?.({ summary: `${repair.detail} Fixing that on the VM, then deploying again.`, percent: 6 });
  const repaired = await repairOnVm(job, loaded.script, repair);
  return { ok: repaired.ok, loaded, note: repaired.note };
}

export async function azureCost(month: string) {
  const token = await azureArmToken();
  const sub = await envOrVault("AZURE_SUBSCRIPTION_ID");
  if (!token || !sub) throw new Error("Azure is not connected");
  const [y, m] = month.split("-").map(Number);
  const from = `${y}-${String(m).padStart(2, "0")}-01`;
  const to = `${y}-${String(m).padStart(2, "0")}-28`;
  const res = await fetch(`https://management.azure.com/subscriptions/${sub}/providers/Microsoft.CostManagement/query?api-version=2023-03-01`, {
    method: "POST",
    headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
    body: JSON.stringify({
      type: "ActualCost",
      timeframe: "Custom",
      timePeriod: { from, to },
      dataset: { granularity: "None", aggregation: { totalCost: { name: "Cost", function: "Sum" } } },
    }),
  });
  if (!res.ok) throw new Error(`Azure Cost ${res.status}`);
  const data = (await res.json()) as { properties?: { rows?: [number][] } };
  const total = data.properties?.rows?.[0]?.[0];
  return { summary: total != null ? `Actual cost ${total} for ${month}` : `Cost query returned for ${month}` };
}

/** Image tags from the signed-in Azure account. The registry's own group is used. No group is hardcoded. */
export async function acrTagNames(repo: string) {
  const registry = (await envOrVault("AZURE_ACR_NAME")).replace(/[^A-Za-z0-9.-]/g, "");
  const name = repo.replace(/[^A-Za-z0-9._/-]/g, "");
  if (!registry) throw new Error("The container registry name is not set, so image tags were not read.");
  if (!name) throw new Error("No image repository was named, so tags were not read.");
  const stdout = await azOutput(["acr", "repository", "show-tags", "-n", registry, "--repository", name, "-o", "json"], 30000);
  if (!stdout.trim().startsWith("[")) {
    throw new Error(`Image tags for ${name} were not read from ${registry}. The signed-in Azure account did not return them.`);
  }
  try {
    const tags = JSON.parse(stdout) as unknown[];
    return tags.filter((item): item is string => typeof item === "string");
  } catch {
    throw new Error(`Image tags for ${name} were not read from ${registry}.`);
  }
}

/** The digest a tag points to now, and when it was last updated. Read-only (az acr repository show). */
export async function acrTagInfo(repo: string, tag: string): Promise<{ digest: string; updated: string }> {
  const registry = (await envOrVault("AZURE_ACR_NAME")).replace(/[^A-Za-z0-9.-]/g, "");
  const name = repo.replace(/[^A-Za-z0-9._/-]/g, "");
  const wanted = tag.replace(/[^A-Za-z0-9._-]/g, "");
  if (!registry || !name || !wanted) return { digest: "", updated: "" };
  const stdout = await azOutput(["acr", "repository", "show", "-n", registry, "--image", `${name}:${wanted}`, "-o", "json"], 30000);
  try {
    const body = JSON.parse(stdout) as { digest?: string; lastUpdateTime?: string };
    return { digest: body.digest || "", updated: body.lastUpdateTime || "" };
  } catch {
    return { digest: "", updated: "" };
  }
}

export async function acrDigest(repo: string, tag: string) {
  return (await acrTagInfo(repo, tag)).digest;
}

export type AcrImage = { digest: string; tags: string[]; created: string; updated: string };

/**
 * Images of one repository, newest push first. Read-only.
 * Uses `az acr manifest list-metadata`, and the older `az acr repository show-manifests` when that is missing.
 * Untagged manifests (dangling layers, platform children) are left out: a release always starts from a tagged push.
 * A rollback asks for them too, because the image that was GOLD before may have had no other tag.
 */
export async function acrImages(repo: string, top = 10, untagged = false): Promise<AcrImage[]> {
  const registry = (await envOrVault("AZURE_ACR_NAME")).replace(/[^A-Za-z0-9.-]/g, "");
  const name = repo.replace(/[^A-Za-z0-9._/-]/g, "");
  if (!registry) throw new Error("The container registry name is not set, so images were not read.");
  if (!name) throw new Error("No image repository was named, so images were not read.");
  // A busy repository gets many untagged pushes. The image from before a release must still be on the list.
  const limit = String(Math.max(50, top));
  let stdout = await azOutput(["acr", "manifest", "list-metadata", "-r", registry, "-n", name, "--orderby", "time_desc", "--top", limit, "-o", "json"], 45000);
  if (!stdout.trim().startsWith("[")) {
    stdout = await azOutput(["acr", "repository", "show-manifests", "-n", registry, "--repository", name, "--orderby", "time_desc", "--top", limit, "-o", "json"], 45000);
  }
  if (!stdout.trim().startsWith("[")) throw new Error(`Images of ${name} were not read from ${registry}. The signed-in Azure account did not return them.`);
  let rows: { digest?: string; tags?: string[] | null; createdTime?: string; lastUpdateTime?: string; timestamp?: string }[] = [];
  try {
    rows = JSON.parse(stdout);
  } catch {
    throw new Error(`Images of ${name} were not read from ${registry}.`);
  }
  const images = rows
    .map((row) => ({
      digest: row.digest || "",
      tags: (row.tags || []).filter((tag) => typeof tag === "string"),
      created: row.createdTime || row.timestamp || row.lastUpdateTime || "",
      updated: row.lastUpdateTime || row.timestamp || row.createdTime || "",
    }))
    .filter((image) => /^sha256:[a-f0-9]{64}$/.test(image.digest) && (untagged || image.tags.length));
  // Retagging GOLD moves lastUpdateTime, so the push time (createdTime) decides which image is newest.
  images.sort((a, b) => (Date.parse(b.created) || 0) - (Date.parse(a.created) || 0));
  return images.slice(0, Math.max(1, top));
}

/** The tag a person would recognise for an image: a version tag before latest, never GOLD. */
export function imageLabel(image: { tags: string[] }) {
  const named = image.tags.filter((tag) => tag !== "GOLD");
  return named.find((tag) => /\d+\.\d+/.test(tag)) || named.find((tag) => tag !== "latest") || named[0] || "";
}

/**
 * Tag one digest as GOLD and push it, inside the registry (`az acr import --force`, no docker pull).
 * The source is the digest itself, so a tag that moves meanwhile cannot change what becomes GOLD.
 */
async function acrPromoteGold(args: Record<string, string>, live: boolean) {
  const registry = (await envOrVault("AZURE_ACR_NAME")).replace(/[^A-Za-z0-9.-]/g, "");
  const repo = (args.repo || "").replace(/[^A-Za-z0-9._/-]/g, "");
  const digest = args.digest || "";
  const label = args.source_tag ? `${repo}:${args.source_tag}` : repo;
  if (!registry) return { ok: false, summary: "The container registry name is not set, so GOLD was not changed." };
  if (repo && !digest) return { ok: false, summary: `${label} was not found in the registry, so GOLD was not changed` };
  if (!repo || !/^sha256:[a-f0-9]{64}$/.test(digest)) return { ok: false, summary: "The image digest was not valid, so GOLD was not changed." };
  const before = await acrTagInfo(repo, "GOLD").catch(() => ({ digest: "", updated: "" }));
  if (before.digest === digest) return { ok: true, summary: `${repo}:GOLD already points to ${label} (${digest.slice(0, 19)}…). Nothing to push.` };
  const command = ["acr", "import", "-n", registry, "--source", `${registry}.azurecr.io/${repo}@${digest}`, "--image", `${repo}:GOLD`, "--force"];
  if (!live) return { ok: true, summary: `Shadow: would tag ${label} (${digest.slice(0, 19)}…) as ${repo}:GOLD and push it (az ${command.join(" ")}).` };
  const ran = await azRun(command, 300000);
  if (!ran.ok) return { ok: false, summary: `${repo}:GOLD was not pushed: ${(ran.stderr || "az acr import failed").trim().slice(0, 300)}` };
  const after = await acrTagInfo(repo, "GOLD").catch(() => ({ digest: "", updated: "" }));
  if (after.digest !== digest) return { ok: false, summary: `${repo}:GOLD reads ${after.digest.slice(0, 19) || "nothing"}… after the push, not ${digest.slice(0, 19)}…, so the release stopped.` };
  const was = before.digest ? ` It was ${before.digest.slice(0, 19)}… before.` : "";
  return { ok: true, summary: `Tagged ${label} (${digest.slice(0, 19)}…) as ${repo}:GOLD and pushed it to ${registry}.${was}` };
}

// Full production release: the team's scripts on the release server ---------------------------------------------------

const releaseServer = () => openMachine(RELEASE_MACHINE);

/** What the release server says about its scripts and earlier releases. Read-only. */
export async function releaseServerState(): Promise<ReleaseServerState> {
  const server = await releaseServer();
  if (!server.ok) throw new Error(server.summary);
  say("info", `Reading the release scripts and earlier releases on ${RELEASE_MACHINE}`);
  const output = await quietly(() => sshExec(server.host, server.user, server.pem, releaseStateCommand(), RELEASE_SSH_MS));
  const state = parseReleaseState(output);
  if (!state) throw new Error(`the reading on ${RELEASE_MACHINE} was cut off`);
  return state;
}

/** After azure-release.sh: every image that carried the last release must carry the new one, and be GOLD. */
async function checkReleasedImages(repos: string[], tag: string) {
  const wrong: string[] = [];
  const queue = [...repos];
  await Promise.all(Array.from({ length: 5 }, async () => {
    for (let repo = queue.shift(); repo; repo = queue.shift()) {
      const [made, gold] = await Promise.all([acrDigest(repo, tag).catch(() => ""), acrDigest(repo, "GOLD").catch(() => "")]);
      if (!made) wrong.push(`${repo} has no ${tag}`);
      else if (made !== gold) wrong.push(`${repo}:GOLD is not the ${tag} image`);
    }
  }));
  return wrong.sort();
}

/**
 * Run one release script on the release server and wait for it. No pipeline may start unless it really finished:
 * its exit code, errors in its output (branches) and the registry itself (images) are all checked.
 */
async function runReleaseScript(args: Record<string, string>, live: boolean, onProgress?: (update: { summary: string; percent: number }) => void) {
  const script = args.name as ReleaseScript;
  const argument = args.tag || "";
  const label = `${script} ${argument}`;
  if (args.machine !== RELEASE_MACHINE || !RELEASE_SCRIPTS.includes(script) || !RELEASE_ARGUMENT.test(argument)) return { ok: false, summary: "The release script or the release tag was not valid, so nothing was run." };
  if (!live) return { ok: true, summary: `Would run ./${label} in ~/release on ${RELEASE_MACHINE}. Live writes are off, so nothing was run.` };
  const server = await releaseServer();
  if (!server.ok) return { ok: false, summary: server.summary };
  // The script runs on by itself on the server and is asked every five seconds: those connections are not listed.
  const run = (command: string) => quietly(() => sshExec(server.host, server.user, server.pem, command, RELEASE_SSH_MS));
  say("info", `SSH connection to ${RELEASE_MACHINE} started`);
  onProgress?.({ summary: `Starting ${label} on ${RELEASE_MACHINE}.`, percent: 5 });
  const begun = parseScriptState(await run(startScriptCommand(script, argument)));
  const joined = begun.state === "busy" && begun.detail === label && args.resume === "yes";
  if (begun.state === "busy" && !joined) return { ok: false, summary: `${begun.detail || "Another release script"} is still running on ${RELEASE_MACHINE}, so ${label} was not started.` };
  if (begun.state === "done" && args.resume !== "yes") return { ok: false, summary: `${label} already ran on ${RELEASE_MACHINE} after this release was planned, so it was not run again. Ask for the release again.` };
  if (begun.state === "unusable") return { ok: false, summary: `~/release/${script} is missing or not executable on ${RELEASE_MACHINE}, so nothing was run.` };
  if (!joined && begun.state !== "done" && begun.state !== "started") return { ok: false, summary: `${label} was not started: ${begun.log.slice(-300) || "the server gave no answer"}` };
  say("ok", `SSH connection to ${RELEASE_MACHINE} succeeded`);
  say("cmd", `cd ~/release && ./${label}`);
  say("info", begun.state === "done" ? `${script} had already finished` : joined ? `${script} is already running there, following it` : `${script} started`);
  const log = lineReader((line) => say("out", line), 2000);
  let shown = "";
  const started = Date.now();
  let seen = { state: "", detail: "", log: "" };
  let missed = 0;
  while (seen.state !== "exit") {
    if (begun.state !== "done") await new Promise((resolve) => setTimeout(resolve, 5000));
    try {
      seen = parseScriptState(await run(pollScriptCommand(script, argument)));
      missed = 0;
      // Only what is new since the last look. The log is cut to its end when it is very long, so it may not start the same.
      const from = seen.log.startsWith(shown) ? shown.length : Math.max(0, seen.log.lastIndexOf(shown.slice(-200)) + Math.min(200, shown.length));
      log.push(seen.log.slice(from));
      shown = seen.log;
    } catch (err) {
      missed += 1;
      say("fail", `${RELEASE_MACHINE} did not answer, trying again (${missed})`);
      if (missed >= 24) return { ok: false, summary: `${RELEASE_MACHINE} stopped answering while ${label} was running (${err instanceof Error ? err.message.split("\n")[0] : "no answer"}). The script goes on there by itself. No pipeline was started. Ask for the full production release again to continue with this release.` };
      continue;
    }
    if (seen.state === "gone") return { ok: false, summary: `${label} stopped before it finished.\n${seen.log.slice(-1500)}` };
    const minutes = Math.round((Date.now() - started) / 60_000);
    if (minutes >= 180) return { ok: false, summary: `${label} has been running for three hours and is still going on ${RELEASE_MACHINE}. No pipeline was started. Ask for the full production release again when it is done.` };
    onProgress?.({ summary: `${label} is running on ${RELEASE_MACHINE}${minutes ? `, ${minutes} min` : ""}. ${seen.log.split("\n").at(-1)?.slice(0, 200) || ""}`.trim(), percent: 50 });
  }
  log.end();
  say(seen.detail === "0" ? "ok" : "fail", `${script} ended with exit code ${seen.detail}`);
  say("info", `SSH connection to ${RELEASE_MACHINE} closed`);
  const tail = seen.log.slice(-1500);
  if (seen.detail !== "0") return { ok: false, summary: `${label} failed with exit code ${seen.detail}.\n${tail}` };
  let wrong: string[] = [];
  if (script === "azure-release.sh") {
    onProgress?.({ summary: "Checking the new images in the container registry.", percent: 90 });
    wrong = await checkReleasedImages((args.repos || "").split(",").filter(Boolean), args.release_tag || "");
  } else if (args.accept_errors !== "yes") {
    wrong = scriptErrors(seen.log);
  }
  if (wrong.length) {
    await run(markIncompleteCommand(script, argument)).catch(() => "");
    return { ok: false, summary: `${label} ended, but not everything was done: ${wrong.slice(0, 8).join("; ")}${wrong.length > 8 ? `; and ${wrong.length - 8} more` : ""}.\n${tail}` };
  }
  const checked = script === "azure-release.sh" ? ` ${(args.repos || "").split(",").filter(Boolean).length} images now carry ${args.release_tag} and are GOLD.${args.unchecked ? ` Not checked, because they had no ${args.previous} image and azure-release.sh does not list them: ${args.unchecked}.` : ""}` : "";
  return { ok: true, summary: `${label} ${begun.state === "done" ? "had already finished" : "finished"} on ${RELEASE_MACHINE}.${checked}${tail ? `\n${tail}` : ""}` };
}

/** Give one image a fixed tag, so a pipeline can deploy it. An existing tag is never moved: there is no --force. */
export async function acrTagDigest(repo: string, digest: string, tag: string) {
  const registry = (await envOrVault("AZURE_ACR_NAME")).replace(/[^A-Za-z0-9.-]/g, "");
  const name = repo.replace(/[^A-Za-z0-9._/-]/g, "");
  if (!registry || !name || !/^sha256:[a-f0-9]{64}$/.test(digest) || !/^rollback-[a-f0-9]{12}$/.test(tag)) return { ok: false, summary: "The image or the tag was not valid, so no tag was added." };
  const there = await acrDigest(name, tag).catch(() => "");
  if (there) return there === digest ? { ok: true, summary: `${name}:${tag} is already there.` } : { ok: false, summary: `${name}:${tag} already points to another image` };
  const ran = await azRun(["acr", "import", "-n", registry, "--source", `${registry}.azurecr.io/${name}@${digest}`, "--image", `${name}:${tag}`], 300000);
  if (!ran.ok) return { ok: false, summary: `${name}:${tag} was not added: ${redactSecrets((ran.stderr || "az acr import failed").trim()).slice(0, 300)}` };
  return { ok: true, summary: `Tagged ${digest.slice(0, 19)}… as ${name}:${tag}.` };
}

/** One question to the release server takes seconds. The scripts themselves are not bound by this. */
const RELEASE_SSH_MS = 60_000;

/**
 * The GitHub repository of a service, read live from its Jenkins pipelines, in the order given. The script comes first,
 * then what the last builds really checked out, for a pipeline that builds the address from a variable.
 * A pipeline that names several repositories counts only when one is called like the service: a wrong repository would
 * send a code fix to the wrong place. `guessed` jobs were found by their name only, so there the repository has to be
 * called like the service in any case.
 */
export async function pipelineRepoUrl(names: string[], jobNames: string[], guessed: string[] = []) {
  const session = await jenkinsSession();
  if ("refusal" in session) return "";
  const own = (text: string, sure: boolean) => repoFor(names, text, sure);
  for (const job of [...jobNames, ...guessed.filter((item) => !jobNames.includes(item))]) {
    const sure = jobNames.includes(job);
    const located = await jenkinsLocate(session, job).catch(() => null);
    if (!located || "error" in located) continue;
    const { xml, script } = await readPipelineScript(session, located.path);
    let repo = own(`${xml}\n${script}`, sure);
    if (!repo) {
      const builds = await jenkinsRead(session, `${located.path}/api/json?tree=builds[actions[remoteUrls]]{0,5}`).catch(() => null);
      if (builds?.ok) repo = own(await builds.text().catch(() => ""), sure);
    }
    if (repo) return `https://github.com/${repo}`;
  }
  return "";
}

const repoMapCache = { at: 0, rows: [] as ServiceRepoRow[], read: 0, unread: [] as string[] };
/** Jobs that build or deploy a service. The rest (cleanups, backups, GOLD promotion) do not say where code lives. */
const CODE_JOB = /build|deploy|dev|staging|patch/i;
const NOT_CODE_JOB = /clean-?up|backup|rollback|promote|gold/i;

/**
 * The repository of every service, worked out from all staging, patch-release and production pipelines in Jenkins.
 * Read-only: nothing is built. Kept for 30 minutes. A partly unreadable Jenkins is not kept.
 */
export async function pipelineRepoMap(onProgress?: (update: { summary: string; percent: number }) => Promise<void> | void) {
  if (repoMapCache.rows.length && Date.now() - repoMapCache.at < 30 * 60_000) return { ...repoMapCache, refusal: "" };
  const none = { rows: [] as ServiceRepoRow[], read: 0, unread: [] as string[] };
  const session = await jenkinsSession();
  if ("refusal" in session) return { ...none, refusal: session.refusal || "Jenkins did not accept the sign-in." };
  const catalog = catalogServices();
  const named = catalog.flatMap((service) => [service.patchBuild, service.stagingBuild, service.stagingDeploy, ...service.prodJobs]).filter(Boolean);
  const found = await jenkinsJobNames().catch(() => [] as string[]);
  const jobs = (found.length ? found : [...new Set(named)]).filter((job) => named.includes(job) || (CODE_JOB.test(job) && !NOT_CODE_JOB.test(job)));
  const facts: PipelineFact[] = [];
  const unread: string[] = [];
  const queue = [...jobs];
  let done = 0;
  const reader = async () => {
    for (let job = queue.shift(); job; job = queue.shift()) {
      const path = job.split("/").map((part) => `job/${encodeURIComponent(part)}`).join("/");
      const { xml, script } = await readPipelineScript(session, path).catch(() => ({ xml: "", script: "" }));
      if (!xml) unread.push(job);
      else {
        // The settings around the script also hold the repository of a Jenkinsfile kept in git.
        const text = `${script}\n${xml.replace(/<script>[\s\S]*?<\/script>/g, "")}`;
        let fact = pipelineFact({ job, text }, catalog);
        if (!fact.repo) {
          const builds = await jenkinsRead(session, `${path}/api/json?tree=builds[actions[remoteUrls]]{0,5}`).catch(() => null);
          if (builds?.ok) fact = pipelineFact({ job, text, checkouts: await builds.text().catch(() => "") }, catalog);
        }
        facts.push(fact);
      }
      done += 1;
      if (done % 10 === 0) await onProgress?.({ summary: `Read ${done} of ${jobs.length} pipelines.`, percent: Math.round((done / jobs.length) * 100) });
    }
  };
  await Promise.all(Array.from({ length: 8 }, reader));
  const made = { rows: serviceRepos(facts, catalog), read: facts.length, unread };
  if (facts.length && unread.length * 4 < jobs.length) Object.assign(repoMapCache, made, { at: Date.now() });
  return { ...made, refusal: "" };
}

const githubCache = { at: 0, repos: [] as string[] };

/**
 * The repository called like the service, looked up with the console's GitHub connector. Read-only. Empty when GitHub
 * is not connected, or when none or several fit and no known organisation of the team settles it.
 */
export async function githubRepoUrl(names: string[], owners: string[]) {
  const token = await githubToken();
  if (!token) return "";
  if (!githubCache.repos.length || Date.now() - githubCache.at > 10 * 60_000) {
    const base = (process.env.GITHUB_API_URL || "https://api.github.com").replace(/\/$/, "");
    const found: string[] = [];
    for (let page = 1; page <= 20; page += 1) {
      const res = await fetch(`${base}/user/repos?per_page=100&page=${page}`, {
        headers: { authorization: `Bearer ${token}`, accept: "application/vnd.github+json", "user-agent": "sprouts-ops-console" },
        signal: AbortSignal.timeout(15_000),
      });
      if (!res.ok) return "";
      const rows = (await res.json()) as { full_name?: string; archived?: boolean }[];
      found.push(...rows.filter((row) => row.full_name && !row.archived).map((row) => row.full_name!));
      if (rows.length < 100) break;
    }
    Object.assign(githubCache, { at: Date.now(), repos: found });
  }
  for (const name of names.map(plainName).filter(Boolean)) {
    const fits = githubCache.repos.filter((repo) => plainName(repo.split("/")[1]) === name);
    const ours = fits.filter((repo) => owners.some((owner) => owner.toLowerCase() === repo.split("/")[0].toLowerCase()));
    const repo = ours.length === 1 ? ours[0] : fits.length === 1 ? fits[0] : "";
    if (repo) return `https://github.com/${repo}`;
  }
  return "";
}

const azureBriefCache = { at: 0, text: "" };

/** Groups, machines, and registries the signed-in Azure account can see. Claude copies a group from this list. */
export async function azurePlanningBrief(prompt: string) {
  if (!/\b(azure|resources?|metanz\w*|acr|registr(?:y|ies)|vms?|virtual machines?|servers?|groups?)\b/i.test(prompt)) return "";
  if (azureBriefCache.text && Date.now() - azureBriefCache.at < 5 * 60 * 1000) return azureBriefCache.text;
  const [groups, machines, registries, resources] = await Promise.all([
    azOutput(["group", "list", "--query", "[].{name:name,location:location}", "-o", "json"], 20000),
    azOutput(["vm", "list", "-d", "--query", "[].{name:name,group:resourceGroup}", "-o", "json"], 25000),
    azOutput(["acr", "list", "--query", "[].{name:name,group:resourceGroup}", "-o", "json"], 20000),
    azOutput(["resource", "list", "--query", "[].{name:name,group:resourceGroup,type:type}", "-o", "json"], 30000),
  ]);
  // Logic block: keep every group in the brief, with a few of its resources, so Claude can match Metantz or Sprouts.
  let resourceLines = "";
  if (resources.trim().startsWith("[")) {
    try {
      const rows = JSON.parse(resources) as { name?: string; group?: string; type?: string }[];
      const byGroup = new Map<string, string[]>();
      for (const row of rows) {
        const group = row.group || "";
        if (!group) continue;
        const listed = byGroup.get(group) || [];
        if (listed.length >= 12) continue;
        const kind = (row.type || "").split("/").pop() || "";
        listed.push(kind ? `${row.name || "unnamed"} (${kind})` : row.name || "unnamed");
        byGroup.set(group, listed);
      }
      resourceLines = [...byGroup.entries()].map(([group, listed]) => `${group}: ${listed.join(", ")}`).join("\n");
    } catch {
      resourceLines = "";
    }
  }
  const text = [
    "Azure resource groups from the signed-in account. When a step needs a group, set args.resourceGroup to a name copied from this list.",
    "Use the group that contains the resource the question is about. A Metantz machine uses the metantz group. A Sprouts production app uses that app server's group. A Sprouts test app uses the test server's group. Do not reuse one group for every question, and do not invent a group.",
    groups.trim().startsWith("[") ? `Resource groups:\n${groups.trim().slice(0, 4000)}` : "",
    machines.trim().startsWith("[") ? `Virtual machines:\n${machines.trim().slice(0, 4000)}` : "",
    registries.trim().startsWith("[") ? `Container registries:\n${registries.trim().slice(0, 2000)}` : "",
    resourceLines ? `Resources:\n${resourceLines.slice(0, 6000)}` : "",
  ]
    .filter(Boolean)
    .join("\n");
  if (text.includes("Resource groups:")) {
    azureBriefCache.at = Date.now();
    azureBriefCache.text = text;
  }
  return text;
}

export async function acrTags(repo: string) {
  const names = await acrTagNames(repo);
  return { summary: `Tags: ${names.slice(0, 12).join(", ") || "(none)"}` };
}

/** Read the running container, or start a second one from that image. Ports and env values stay on the VM. */
async function vmContainerStep(step: Step, live: boolean): Promise<{ ok: boolean; summary: string }> {
  const service = safeName(step.args?.service || "");
  if (!service) return { ok: false, summary: "No service or container was named, so nothing was read on the server." };
  const opened = await openMachine(step.args?.machine || "", service);
  if (!opened.ok) return { ok: false, summary: opened.summary };
  const listed = await sshExec(opened.host, opened.user, opened.pem, "docker ps -a --format '{{.Names}}|{{.Image}}'");
  const rows = listed.split("\n").map((line) => line.trim()).filter(Boolean);
  const hit = rows.find((line) => line.toLowerCase().includes(service.toLowerCase()));
  if (!hit) {
    return {
      ok: false,
      summary: `Signed in to ${opened.machine.id} as ${opened.user} with ${opened.machine.pem}. No container named ${service} is on that VM, so a second one was not started.`,
    };
  }
  const [name, image] = hit.split("|");
  const safeImage = /^[a-zA-Z0-9._/:@-]+$/.test(image || "") ? image : "";
  const inspect = await sshExec(
    opened.host,
    opened.user,
    opened.pem,
    `docker inspect --format '{{.HostConfig.NetworkMode}} {{.HostConfig.RestartPolicy.Name}}' ${name}`,
  );
  const [network, restart] = inspect.split(/\s+/);
  const net = /^[a-zA-Z0-9._-]+$/.test(network || "") ? network : "bridge";
  const policy = /^[a-z-]+$/.test(restart || "") ? restart : "unless-stopped";
  if (step.tool === "vm.inspect") {
    return {
      ok: true,
      summary: `Signed in to ${opened.machine.id} as ${opened.user} with ${opened.machine.pem}. ${name} uses ${safeImage || "its current image"} on network ${net}.`,
    };
  }
  if (!safeImage || !/^[a-zA-Z0-9][a-zA-Z0-9._-]*$/.test(name || "")) {
    return { ok: false, summary: `The container on ${opened.machine.id} could not be copied safely, so a second one was not started.` };
  }
  const dest = `${name}-2`;
  if (!live) {
    return { ok: true, summary: `Would start ${dest} from ${safeImage} on ${opened.machine.id}. Host ports and environment values are not copied.` };
  }
  const output = await sshExec(
    opened.host,
    opened.user,
    opened.pem,
    `docker run -d --name ${dest} --network ${net} --restart ${policy} ${safeImage}`,
  );
  return { ok: true, summary: `Started ${dest} on ${opened.machine.id} from ${safeImage}. ${output}` };
}

function stripAnsi(text: string) {
  return text.replace(/\u001b\[[0-9;]*m/g, "");
}

/** Turn a Jenkins console into the failed stage and the test cases that did not pass. */
export function summarizeJenkinsConsole(job: string, number: string, result: string, raw: string) {
  const text = stripAnsi(raw);
  const leaf = job.split("/").pop() || job;
  const started = [...text.matchAll(/\[Pipeline\] \{ \(([^)]+)\)/g)]
    .map((item) => item[1])
    .filter((name) => name !== "Declarative: Post Actions");
  const skipped = [...text.matchAll(/Stage "([^"]+)" skipped due to earlier failure/g)].map((item) => item[1]);
  const skippedSet = new Set(skipped);
  const failedStage = [...started].reverse().find((name) => !skippedSet.has(name)) || "";
  const lines = [`${leaf} build ${number} finished ${result || "without a result"}.`];
  if (failedStage && result && result !== "SUCCESS") lines.push(`The stage that stopped the pipeline is ${failedStage}.`);
  if (skipped.length) lines.push(`These later stages did not run: ${skipped.join(", ")}.`);
  // Logic block: Jest prints one summary after every suite. That block names the failed tests.
  const marker = "Summary of all failing tests";
  const at = text.lastIndexOf(marker);
  if (at >= 0) {
    const block = text.slice(at, at + 24000);
    const suites = block.match(/Test Suites:.*$/m)?.[0]?.trim() || "";
    const tests = block.match(/^Tests:.*$/m)?.[0]?.trim() || "";
    if (suites) lines.push(suites);
    if (tests) lines.push(tests);
    const body = block.split(/Test Suites:/)[0].replace(marker, "").trim();
    const parts = body.split(/\n(?=FAIL )/);
    for (const part of parts) {
      const file = part.match(/^FAIL\s+(\S+)/)?.[1] || "";
      const cases = part.split(/\n(?=\s*● )/).slice(file ? 1 : 0);
      for (const item of cases) {
        const title = item.match(/●\s+(.+)/)?.[1]?.trim() || "";
        if (!title) continue;
        const added = new Map(
          [...item.matchAll(/^\s*\+\s+"([^"]+)":\s*(.*)$/gm)].map((match) => [match[1], match[2].replace(/,\s*$/, "").trim()]),
        );
        const removed = new Map(
          [...item.matchAll(/^\s*-\s+"([^"]+)":\s*(.*)$/gm)].map((match) => [match[1], match[2].replace(/,\s*$/, "").trim()]),
        );
        const unexpected = [...added.entries()]
          .filter(([key]) => !removed.has(key) && key !== "$set")
          .map(([key, value]) => `${key} set to ${value}`);
        const changed = [...removed.entries()]
          .filter(([key]) => added.has(key) && key !== "$set")
          .map(([key, value]) => `${key} was ${added.get(key)} and the test expected ${value}`);
        const why = [...unexpected, ...changed].slice(0, 4).join("; ");
        lines.push(file ? `Failed: ${title} (${file})` : `Failed: ${title}`);
        if (why) lines.push(why);
      }
    }
  } else if (result && result !== "SUCCESS") {
    const reason = text
      .split("\n")
      .map((line) => line.trim())
      .filter((line) => line && /error|failed|exception|FAILURE/i.test(line) && !/^Finished:/.test(line))
      .at(-1);
    if (reason) lines.push(reason.slice(0, 500));
  }
  lines.push("No new build was started.");
  return redactSecrets(lines.join("\n")).slice(0, 4000);
}

/** Read one existing build. This never posts a new build. */
async function jenkinsFailureReport(session: JenkinsSession, prompt: string, number: string) {
  const jobs = await jenkinsJobNames();
  const pool = jobs.length ? jobs : [...STAGING_PIPELINES];
  const catalog = matchCatalog(prompt);
  const job = pickJobForQuestion(prompt, pool) || catalog?.stagingDeploy || "";
  if (!job) return `No Jenkins job matched that question, so build ${number || "the latest build"} was not read. No build was started.`;
  const located = await jenkinsLocate(session, job);
  if ("error" in located) throw new Error(located.error);
  let build = number;
  if (!build) {
    const info = (await located.res.json()) as { lastBuild?: { number?: number } };
    build = String(info.lastBuild?.number || "");
  }
  if (!build) return `${job} has no build to read. No build was started.`;
  const metaRes = await jenkinsRead(session, `${located.path}/${build}/api/json?tree=number,result`);
  if (!metaRes?.ok) return `${job} build ${build} could not be read. No build was started.`;
  const meta = (await metaRes.json()) as { result?: string | null };
  const logRes = await jenkinsRead(session, `${located.path}/${build}/consoleText`);
  if (!logRes?.ok) return `${job} build ${build} finished ${meta.result || "without a result"}, but Jenkins did not return the console. No build was started.`;
  return summarizeJenkinsConsole(job, build, meta.result || "", await logRes.text());
}

/** What one named pipeline did: its latest build, or the build number asked for. This never posts a build. */
async function jenkinsJobReport(job: string, number: string, question: string): Promise<{ ok: boolean; summary: string }> {
  const session = await jenkinsSession();
  if ("refusal" in session) return { ok: false, summary: session.refusal };
  const located = await jenkinsLocate(session, job);
  if ("error" in located) return { ok: false, summary: `${job} could not be read. ${located.error}` };
  const read = async (which: string) => {
    const res = await jenkinsRead(session, `${located.path}/${which}/api/json?tree=number,result,building,timestamp,duration`);
    return res?.ok ? ((await res.json()) as { number: number; result?: string | null; building?: boolean; timestamp?: number; duration?: number }) : null;
  };
  const wanted = number.replace(/\D/g, "");
  let build = await read(wanted || "lastBuild");
  if (!build) return { ok: false, summary: wanted ? `${job} has no build ${wanted} to read. No build was started.` : `${job} has no build yet. No build was started.` };
  const notes: string[] = [];
  const aboutFailure = /\b(fail\w*|error\w*|broke\w*|why)\b/i.test(question);
  if (!wanted && aboutFailure && !build.building && build.result === "SUCCESS") {
    const failed = await read("lastFailedBuild");
    if (!failed) return { ok: true, summary: `The latest build of ${job}, #${build.number}, finished SUCCESS, and Jenkins keeps no failed build of it. No build was started.` };
    notes.push(`The latest build, #${build.number}, finished SUCCESS. The last one that failed is #${failed.number}:`);
    build = failed;
  }
  const at = build.timestamp ? ` It started ${new Date(build.timestamp).toISOString().slice(0, 16).replace("T", " ")} UTC.` : "";
  if (build.building) return { ok: true, summary: `${job} build #${build.number} is still running.${at} No new build was started.` };
  if (build.result === "SUCCESS") {
    const minutes = build.duration ? ` and took ${Math.max(1, Math.round(build.duration / 60000))} min` : "";
    return { ok: true, summary: `${job} build #${build.number} finished SUCCESS${minutes}.${at} No new build was started.` };
  }
  const log = await jenkinsRead(session, `${located.path}/${build.number}/consoleText`);
  if (!log?.ok) return { ok: false, summary: `${job} build #${build.number} finished ${build.result || "without a result"}, but Jenkins did not return its console, so the reason is not known. No build was started.` };
  return { ok: true, summary: [...notes, summarizeJenkinsConsole(job, String(build.number), build.result || "", await log.text())].join("\n") };
}

/**
 * Stop the running build of a pipeline, or take it out of the queue. With several pipelines (staging and production of
 * one service) only the one that runs is stopped; when more than one runs, nothing is stopped and the person is told.
 */
export async function jenkinsStopRunning(jobs: string[], live: boolean, onProgress?: (update: BuildUpdate) => void): Promise<{ ok: boolean; summary: string }> {
  const session = await jenkinsSession();
  if ("refusal" in session) return { ok: false, summary: session.refusal };
  const found: { job: string; path: string; running: number[]; queued: number }[] = [];
  const idle: string[] = [];
  for (const job of [...new Set(jobs.filter(Boolean))]) {
    const located = await jenkinsLocate(session, job);
    if ("error" in located) return { ok: false, summary: `${job} could not be read. ${located.error} Nothing was stopped.` };
    const res = await jenkinsRead(session, `${located.path}/api/json?tree=builds[number,building,result],queueItem[id]`);
    if (!res?.ok) return { ok: false, summary: `The builds of ${job} could not be read, so nothing was stopped.` };
    const body = (await res.json()) as { builds?: { number: number; building?: boolean; result?: string | null }[]; queueItem?: { id?: number } | null };
    const running = (body.builds || []).filter((build) => build.building).map((build) => build.number);
    const queued = Number(body.queueItem?.id || 0);
    if (running.length || queued) found.push({ job, path: located.path, running, queued });
    else idle.push(`${job}${body.builds?.[0] ? ` (last build #${body.builds[0].number}, ${body.builds[0].result || "no result"})` : ""}`);
  }
  if (!found.length) return { ok: true, summary: `No build is running, so nothing was stopped: ${idle.join(", ")}.` };
  const named = (item: (typeof found)[number]) => `${item.job} ${item.running.length ? `build ${item.running.map((n) => `#${n}`).join(", ")}` : "(waiting in the queue)"}`;
  if (found.length > 1) return { ok: false, summary: `More than one pipeline is running: ${found.map(named).join(" and ")}. Nothing was stopped. Say which environment to stop.` };
  const target = found[0];
  if (!live) return { ok: true, summary: `Would stop ${named(target)}. Live writes are off, so nothing was stopped.` };
  const headers: Record<string, string> = { authorization: basicAuth(session.user, session.secret) };
  const crumbRes = await jenkinsRead(session, "crumbIssuer/api/json");
  if (crumbRes?.ok) {
    const crumb = (await crumbRes.json()) as { crumb: string; crumbRequestField: string };
    headers[crumb.crumbRequestField] = crumb.crumb;
  }
  const post = (path: string) => fetch(`${session.url}/${path}`, { method: "POST", headers, redirect: "manual", signal: AbortSignal.timeout(15000) }).catch(() => null);
  const refused: string[] = [];
  if (target.queued) {
    const res = await post(`queue/cancelItem?id=${target.queued}`);
    if (!res || res.status >= 400) refused.push("the queued build");
  }
  for (const number of target.running) {
    const res = await post(`${target.path}/${number}/stop`);
    if (!res || res.status >= 400) refused.push(`build #${number}`);
  }
  if (refused.length) return { ok: false, summary: `Jenkins refused to stop ${refused.join(" and ")} of ${target.job}. Check that the Jenkins account may cancel builds.` };
  if (!target.running.length) return { ok: true, summary: `Took the queued build of ${target.job} out of the Jenkins queue. It never started.` };
  onProgress?.({ summary: `Asked Jenkins to stop ${named(target)}.`, percent: 60 });
  // A stop counts only once Jenkins says that the build ended.
  const ended: string[] = [];
  for (const number of target.running) {
    let state = "";
    for (let tries = 0; tries < 20 && !state; tries += 1) {
      const res = await jenkinsRead(session, `${target.path}/${number}/api/json?tree=building,result`);
      const build = res?.ok ? ((await res.json()) as { building?: boolean; result?: string | null }) : null;
      if (build && !build.building) state = build.result || "stopped";
      else await sleep(3000);
    }
    if (!state) return { ok: false, summary: `Jenkins accepted the stop, but ${target.job} build #${number} was still running a minute later. Look at it in Jenkins.` };
    ended.push(`#${number} (${state})`);
  }
  return { ok: true, summary: `Stopped ${target.job} build ${ended.join(", ")}. What it had already deployed is not rolled back.` };
}

/** Jenkins reads. This never posts a build. */
async function jenkinsReadOnly(prompt: string) {
  const session = await jenkinsSession();
  if ("refusal" in session) throw new Error(session.refusal);
  const text = prompt.toLowerCase();
  // A numbered build, or a question about a failed deploy, reads that console instead of listing job names.
  const number = prompt.match(/\bbuild\s*#?\s*(\d{1,8})\b/i)?.[1] || "";
  const aboutFailure = /\b(console|fail|failed|failure|test case|tests|why)\b/i.test(prompt);
  if (number || (aboutFailure && /\b(deploy|pipeline|build|jenkins)\b/i.test(prompt))) {
    return jenkinsFailureReport(session, prompt, number);
  }
  if (/\bqueue\b/.test(text)) {
    const res = await jenkinsRead(session, "queue/api/json?tree=items[task[name]]");
    if (!res?.ok) throw new Error(`Jenkins queue ${res?.status || 0}`);
    const data = (await res.json()) as { items?: { task?: { name?: string } }[] };
    const items = data.items || [];
    const names = items.map((item) => item.task?.name).filter(Boolean).slice(0, 8);
    return `Jenkins queue has ${items.length} item${items.length === 1 ? "" : "s"}${names.length ? `: ${names.join(", ")}` : ""}. No build was started.`;
  }
  const catalog = matchCatalog(prompt);
  const jobs = await jenkinsJobNames();
  if (/\blast\b/.test(text) && /\bbuild\b/.test(text)) {
    const job = catalog ? pickStagingJob(catalog, prompt, jobs) : "";
    if (!job) return `No staging pipeline matched ${catalog?.name || "that service"}. No build was started.`;
    const located = await jenkinsLocate(session, job);
    if ("error" in located) throw new Error(located.error);
    const buildRes = await jenkinsRead(session, `${located.path}/lastSuccessfulBuild/api/json?tree=number,result`);
    const last = buildRes?.ok ? ((await buildRes.json()) as { number?: number }) : null;
    return last
      ? `Last successful build of ${job} is #${last.number}. No new build was started.`
      : `${job} has no successful build. No new build was started.`;
  }
  const service = catalog?.name || namedService(prompt) || "that service";
  const tokens = (catalog ? [catalog.name, ...catalog.aliases] : [service])
    .map((item) => item.toLowerCase().replace(/[^a-z0-9]/g, ""))
    .filter((item) => item.length > 3);
  const matched = jobs
    .filter((job) => {
      const low = job.toLowerCase();
      if (/prod|patch|gold/.test(low)) return false;
      return tokens.some((token) => low.includes(token));
    })
    .slice(0, 8);
  return matched.length
    ? `Jenkins jobs for ${service}: ${matched.join(", ")}. No build was started.`
    : `No Jenkins job name matched ${service}. No build was started.`;
}

export async function executeStep(
  step: Step,
  liveWrites: boolean,
  onProgress?: (update: { summary: string; percent: number }) => void,
  about: { chatId?: string; runId?: string } = {},
): Promise<{ ok: boolean; summary: string; failure?: BuildFailure }> {
  const write = step.tier !== "T0";
  try {
    if (step.tool === "plan.hold") {
      return { ok: false, summary: step.args?.message || "Stopped before any deploy." };
    }
    if (step.tool === "edge.instruct") {
      // The sub-agent runs this on the VM. This console only queues it.
      const { instructMachine } = await import("../fleet");
      const { listEdgeHosts } = await import("../edge-agent");
      const action = step.args?.action || "investigate";
      const unit = step.args?.unit || "";
      const host = step.args?.host || "";
      if (!host) {
        const hosts = listEdgeHosts();
        if (!hosts.length) {
          return { ok: false, summary: "No sub-agent has called in, and the question did not name a machine. Nothing was run from this console." };
        }
        const lines: string[] = [];
        for (const name of hosts) {
          const sent = await instructMachine(name, action, unit);
          lines.push(sent.detail);
        }
        return { ok: true, summary: lines.join(" ") };
      }
      const sent = await instructMachine(host, action, unit);
      const output = sent.output ? ` ${sent.output.slice(0, 400)}` : "";
      return { ok: sent.ok, summary: `${sent.detail}${output}`.trim() };
    }
    if (step.tool === "jenkins.query") {
      const planned = (step.job || step.args?.job || "").trim();
      // A planned job is read exactly. Guessing another one from the words would answer about the wrong pipeline.
      if (planned) return jenkinsJobReport(planned, step.args?.build || "", step.args?.question || step.args?.prompt || "");
      const asked = [step.args?.prompt || step.args?.question, step.args?.service, step.args?.build ? `build ${step.args.build}` : ""].filter(Boolean).join(" ");
      return { ok: true, summary: await jenkinsReadOnly(asked) };
    }
    if (step.tool === "acr.name") {
      const registry = await envOrVault("AZURE_ACR_NAME");
      return { ok: Boolean(registry), summary: registry ? `The configured ACR name is ${registry}.` : "ACR name is not configured." };
    }
    if (step.tool === "github.reach") {
      const gh = await githubToken();
      if (!gh) return { ok: false, summary: "GitHub is not connected." };
      const res = await fetch("https://api.github.com/user", {
        headers: { authorization: `Bearer ${gh}`, "user-agent": "sprouts-ops-console" },
      }).catch(() => null);
      if (!res) return { ok: false, summary: "GitHub could not be reached." };
      return { ok: res.ok, summary: res.ok ? "GitHub answered. The console can reach it." : `GitHub answered ${res.status}.` };
    }
    if (step.tool === "github.commits") {
      const service = step.args?.service || "that service";
      return { ok: true, summary: `The service registry does not name a GitHub repository for ${service}, so no commits were read.` };
    }
    if (step.tool === "approvals.list") {
      const { pendingApprovalLines } = await import("../engine/runtime");
      return { ok: true, summary: pendingApprovalLines() };
    }
    if (step.tool === "catalog.staging") {
      const names = catalogServices().filter((service) => service.stagingDeploy || service.stagingBuild).map((service) => service.name);
      return { ok: true, summary: names.length ? `Staging services: ${names.join(", ")}. Nothing was deployed.` : "No staging services are registered. Nothing was deployed." };
    }
    if (step.tool === "prometheus.ready") {
      const probed = await probeConnector("prometheus");
      return { ok: probed.ok, summary: probed.detail };
    }
    if (step.tool === "grafana.metrics_status" || step.tool === "grafana.logs_status") {
      const probed = await probeConnector(step.tool === "grafana.logs_status" ? "grafana_logs" : "grafana");
      return { ok: probed.ok, summary: probed.detail };
    }
    if (step.tool === "release.branch") {
      return { ok: true, summary: await patchBranch(step.args?.service || "") };
    }
    if (step.tool === "jenkins.build") {
      return jenkinsBuild(step.job || "", liveWrites && write, onProgress, step.args);
    }
    if (step.tool === "acr.promote_gold") {
      return acrPromoteGold(step.args || {}, liveWrites);
    }
    if (step.tool === "vm.edit_file") {
      return editServerFile(step.args || {}, liveWrites && write);
    }
    if (step.tool === "vm.run_script") {
      return runReleaseScript(step.args || {}, liveWrites && write, onProgress);
    }
    if (step.tool === "jenkins.set_tag") {
      if (!liveWrites && write) return { ok: true, summary: `Shadow: would set TAG=${step.args?.TAG || step.args?.tag || ""} on ${step.job}` };
      const saved = await writeReleaseParameters(step.job || "", step.args?.TAG || step.args?.tag || "", step.args?.BRANCH || "");
      return { ok: saved.ok, summary: saved.summary || (saved.ok ? `Set TAG on ${step.job}.` : `TAG was not saved on ${step.job}.`) };
    }
    if (step.tool === "jenkins.create_job") {
      return createJenkinsJob(step.args || {}, liveWrites && write);
    }
    if (step.tool === "jenkins.delete_job") {
      return deleteJenkinsJob(step.args?.name || "", liveWrites && write);
    }
    if (step.tool === "jenkins.stop_build") {
      if (step.args?.running === "yes") {
        return jenkinsStopRunning([step.args?.job || step.job || "", ...(step.args?.also || "").split("||")], liveWrites && write, onProgress);
      }
      // Undo of a build during an abort: the follow loop stops it once Jenkins has started it.
      requestJenkinsStop(step.args?.job || "");
      return { ok: true, summary: `Asked Jenkins to stop the build of ${step.args?.job || "the job"}.` };
    }
    if (step.tool === "az.call") {
      return azCall(step.args?.command || "", write, liveWrites, azRun);
    }
    if (step.tool === "az.cleanup") {
      return azCleanup(step.args || {}, liveWrites, azRun, onProgress);
    }
    if (step.tool === "jenkins.read_config") {
      const script = await jenkinsPipelineScript(step.args?.job || step.job || "");
      return script ? { ok: true, summary: `Pipeline of ${step.args?.job || step.job}:\n${script}` } : { ok: false, summary: `The pipeline of ${step.args?.job || step.job} could not be read.` };
    }
    if (step.tool === "jenkins.repos") {
      const map = await pipelineRepoMap(onProgress);
      if (map.refusal) return { ok: false, summary: map.refusal };
      if (!map.read) return { ok: false, summary: "No Jenkins pipeline could be read." };
      return { ok: true, summary: repoReport(map.rows, map.read, map.unread, step.args?.service || step.args?.repo || "") };
    }
    if (["vm.write_file", "vm.cron", "nginx.site", "vm.certbot"].includes(step.tool)) {
      const args = step.args || {};
      const built =
        step.tool === "vm.write_file" ? writeFileScript(args) : step.tool === "vm.cron" ? cronScript(args) : step.tool === "nginx.site" ? nginxScript(args) : certbotScript(args);
      if (!built.ok) return { ok: false, summary: built.reason };
      if (!liveWrites) return { ok: true, summary: `Would run on ${args.machine}:\n${built.script}\nLive writes are off, so the server was not changed. Undo: ${built.undo}` };
      const ran = await runServerScript(args.machine || "", built.script, args.service || "", { command: built.script, output: true });
      return { ok: ran.ok, summary: `${ran.summary}\nUndo: ${built.undo}` };
    }
    if (step.tool === "dns.check") return dnsCheck(step.args || {}, onProgress);
    if (step.tool === "https.check") return httpsCheck(step.args?.url || "");
    if (step.tool === "logs.search") {
      const named = (step.args?.container || step.args?.service || "").trim();
      if (!named) return { ok: false, summary: "No service in that question matched the registry, so nothing was read." };
      const name = safeName(named);
      // The time the question names is what is read, however long. Without one it is the last 30 minutes.
      const window = logWindowOrDefault(logTimeText(step.args));
      // A decided plan carries the registry's Loki labels and the datasource it chose. Those are used as given.
      const found = await searchGrafanaLogs(name, step.args?.query || "", window, {
        app: step.args?.app || "",
        container: step.args?.datasource_uid ? step.args?.container || "" : "",
        datasourceUid: step.args?.datasource_uid || "",
        // The same container name can log from test and prod. The environment the question names is the only one read.
        env: logEnvNamed(step.args?.question || ""),
        stage: logStageNamed(step.args?.question || ""),
      });
      const span = window.label;
      if (!found.lines.length) {
        const filter = found.query ? ` matching ${found.query}` : "";
        const where = found.env ? ` on ${found.env}` : "";
        return { ok: true, summary: `Grafana logs for ${found.containers.join(", ")}${where} returned no lines${filter} during ${span}.` };
      }
      const asked = `${step.args?.find || ""} ${step.args?.question || ""}`;
      const aboutApis = /\b(api|apis|endpoint|endpoints|route|routes)\b/i.test(asked);
      const ranked = aboutApis ? countApis(found.lines) : [];
      if (ranked.length) {
        const [top, ...rest] = ranked;
        const others = rest.slice(0, 8).map((hit) => `${hit.method} ${hit.path} | ${hit.count}`).join("\n");
        const capped = found.truncated ? " More lines were still in that window." : "";
        return {
          ok: true,
          summary: `Most: ${top.method} ${top.path}\nCount: ${top.count}\nLines: ${found.lines.length}\nOthers:\n${others}\nNote: Counted every API line${found.sources.length ? ` from ${found.sources.join(", ")}` : ""} during ${span}.${capped}`,
        };
      }
      const picked = linesToRead([...found.lines, ...found.older]);
      const identified = await identifyInLogs(step.args?.find || "what these logs show", found.containers, picked, span);
      // Written from the labels Loki returned with the lines, not by the model, so it shows what was really read.
      const partly = picked.length < found.lines.length + found.older.length ? ` ${picked.length} of them were analysed: lines that look like errors first, then the newest.` : "";
      const more = found.truncated
        ? ` This container logs a lot: every line was read back to ${new Date(found.reached).toISOString().slice(0, 16).replace("T", " ")} UTC, and before that ${found.older.length} lines that look like errors${found.olderCut ? " (there are more)" : ""}.`
        : "";
      return { ok: true, summary: `Read ${found.lines.length} log lines from ${found.sources.join(", ") || found.containers.join(", ")} during ${span}.${partly}${more}\n\n${identified}` };
    }
    if (step.tool === "obs.service_health") {
      // Same reading the Service health tab uses. Nothing is loaded from a stored report.
      const named = (step.args?.service || "").trim();
      if (!named) return { ok: false, summary: "No service in that question matched the registry, so nothing was read." };
      const name = safeName(named);
      // The board of a named environment also says why a service is degraded. The board of all servers knows only up or down.
      const board = await liveHealth(logEnvNamed(step.args?.question || ""));
      const matched = containerCandidates(name, board.services.map((service) => service.name));
      const tiles = board.services.filter((service) => matched.includes(service.name));
      if (!tiles.length) return { ok: true, summary: `Health endpoint: ${name} is unmonitored.` };
      const status = tiles.some((service) => service.status !== "healthy") ? "degraded" : "healthy";
      const reasons = tiles
        .filter((service) => service.status !== "healthy" && service.reason)
        .map((service) => (tiles.length > 1 ? `${service.name}: ${service.reason}` : service.reason || "").replace(/\.$/, ""))
        .join("; ");
      return { ok: true, summary: `Health endpoint: ${name} matches ${tiles.map((service) => service.name).join(", ")} and is ${status}.${reasons ? ` Reason: ${reasons}.` : ""}` };
    }
    if (step.tool === "obs.error_rate") {
      // The agent loop's error reading: error lines in the last N minutes, as a number it can compare.
      const name = safeName(step.args?.service || "");
      if (!name) return { ok: false, summary: "No service was named, so no error count was read." };
      return errorRate(name, Number(step.args?.minutes || 30));
    }
    if (step.tool === "obs.running_digest") {
      const name = safeName(step.args?.service || "");
      if (!name) return { ok: false, summary: "No service was named, so the running image was not read." };
      return runningDigest(name, step.args?.machine || "", step.args?.digest || "");
    }
    if (step.tool === "jenkins.recent_failures") {
      return jenkinsRecentFailures(Number(step.args?.minutes || 15));
    }
    if (step.tool === "prom.alerts") {
      return prometheusAlerts();
    }
    if (step.tool === "obs.verify_release") {
      // This runs only after the Jenkins build has recorded SUCCESS. It reads that service's containers.
      const name = safeName(step.args?.service || "");
      if (!name) return { ok: false, summary: "The release step did not say which service to verify, so nothing was read." };
      const reading = await readServiceSignals(name, "prometheus");
      const down = /has no container series/i.test(reading);
      return { ok: !down, summary: `After the pipeline completed. ${reading}` };
    }
    if (step.tool === "prom.query") {
      const named = (step.args?.service || "").trim();
      if (!named) return { ok: false, summary: "No service in that question matched the registry, so nothing was read." };
      const name = safeName(named);
      return { ok: true, summary: await readServiceSignals(name, "prometheus", step.args?.instances || "", logWindow(step.args?.question || "")) };
    }
    if (step.tool === "grafana.query") {
      const named = (step.args?.service || "").trim();
      if (!named) return { ok: false, summary: "No service in that question matched the registry, so nothing was read." };
      const name = safeName(named);
      return { ok: true, summary: await readServiceSignals(name, "grafana", "", logWindow(step.args?.question || "")) };
    }
    if (step.tool === "azure.health") {
      return { ok: true, summary: await azureResourceHealth(step.args?.group || step.args?.resourceGroup || "") };
    }
    if (step.tool === "azure.cost_review") {
      // Inventory, cost, prices and host usage over the window, joined into savings with a PDF. Read-only.
      const { azureCostReview } = await import("../azure/cost-review");
      const days = Number(step.args?.days || 90);
      const review = await azureCostReview({ days: Number.isFinite(days) ? days : 90, from: step.args?.from || "", to: step.args?.to || "", group: step.args?.group || "", pdf: step.args?.pdf !== "no", onProgress });
      return { ok: review.ok, summary: review.summary };
    }
    if (step.tool === "security.audit") {
      const { consoleAudit } = await import("../audit/console");
      const audit = await consoleAudit({ scope: step.args?.scope, target: step.args?.target, domain: step.args?.domain, only: step.args?.only, chatId: about.chatId, runId: about.runId, onProgress });
      return { ok: audit.ok, summary: audit.summary };
    }
    if (step.tool === "cost.query") {
      const now = new Date();
      const month = `${now.getUTCFullYear()}-${String(now.getUTCMonth() + 1).padStart(2, "0")}`;
      return { ok: true, summary: (await azureCost(month)).summary };
    }
    if (step.tool === "acr.list_tags" || step.tool === "acr.get_digest") {
      const repo = safeName(step.args?.repo || step.args?.service || "");
      if (!repo) return { ok: false, summary: "No image repository was named, so no tags were read." };
      return { ok: true, summary: (await acrTags(repo)).summary };
    }
    if (step.tool.startsWith("git.")) {
      const gh = await githubToken();
      if (!gh) throw new Error("GitHub is not connected");
      if (!liveWrites && write) return { ok: true, summary: `Shadow: skipped ${step.tool}` };
      return { ok: false, summary: `The console has no way to run ${step.tool}, so nothing was done on GitHub.` };
    }
    if (step.tool === "vm.containers") {
      // Only the containers named in the prompt. docker stop/start/restart, never a remove.
      const action = step.args?.action || "";
      if (!["start", "stop", "restart"].includes(action)) {
        return { ok: false, summary: `The step does not say start, stop or restart${action ? ` (it says ${action})` : ""}, so nothing was changed.` };
      }
      if (!step.args?.machine) return { ok: false, summary: "The step does not name a server, so nothing was changed." };
      const queries = (step.args?.targets || "").split(/\|\||,/).map((item) => item.trim()).filter(Boolean);
      const opened = await openMachine(step.args?.machine || "", step.args?.service || "");
      // The same address SSH uses. A Tailscale miss must not send this to a different host.
      const located = await addressForMachine(step.args?.machine || opened.machine.id, step.args?.resourceGroup || "");
      const host = located.host || opened.host;
      if (!host) return { ok: false, summary: located.source || opened.summary || `No address is set for ${opened.machine.id}.` };
      if (!opened.pem && opened.machine.pem) return { ok: false, summary: opened.summary };
      const where = machinePhrase(opened.machine.id);
      let listed = "";
      try {
        listed = await sshExec(host, opened.user, opened.pem, "docker ps -a --format '{{.Names}}'");
      } catch (err) {
        const reason = err instanceof Error ? err.message : "sign-in failed";
        return { ok: false, summary: `Could not ${action} on ${where}. ${reason} Nothing was changed.` };
      }
      const names = listed.split("\n").map((line) => line.trim()).filter((name) => /^[a-zA-Z0-9][a-zA-Z0-9_.-]*$/.test(name));
      const chosen: string[] = [];
      const missing: string[] = [];
      const ambiguous: string[] = [];
      for (const query of queries) {
        const hit = matchContainer(query, names);
        if (hit.name && !chosen.includes(hit.name)) chosen.push(hit.name);
        else if (hit.options.length) ambiguous.push(`${query} matches ${hit.options.join(", ")}`);
        else missing.push(query);
      }
      if (!chosen.length) {
        const why = ambiguous.length ? ambiguous.join(". ") : `Could not ${action} ${queries.join(", ")}. None of those containers are on ${where}.`;
        return { ok: false, summary: why };
      }
      if (!liveWrites || !write) {
        return { ok: true, summary: `Would ${action} ${chosen.join(" and ")} on ${where}.` };
      }
      const remote = `docker ${action} ${chosen.join(" ")} && docker inspect --format '{{.Name}} {{.State.Status}}' ${chosen.join(" ")}`;
      const output = await sshExec(host, opened.user, opened.pem, remote);
      const states = output
        .split("\n")
        .map((line) => line.replace(/^\//, "").trim())
        .filter((line) => /\b(running|exited|created|dead|restarting)\b/.test(line));
      const settled = (name: string) => {
        const line = states.find((item) => item.startsWith(name + " ")) || "";
        if (action === "stop") return /\b(exited|created|dead)\b/.test(line);
        return /\brunning\b/.test(line);
      };
      const changed = chosen.filter(settled);
      const stuck = chosen.filter((name) => !settled(name));
      const extra = [
        missing.length ? `Not on ${where}: ${missing.join(", ")}.` : "",
        ambiguous.length ? `${ambiguous.join(". ")}.` : "",
        stuck.length ? `Still not ${action === "stop" ? "stopped" : "running"}: ${stuck.join(", ")}.` : "",
      ].filter(Boolean).join(" ");
      const verb = action === "stop" ? "Stopped" : action === "start" ? "Started" : "Restarted";
      const done = changed.length ? `${verb} ${changed.join(" and ")} on ${where}.` : `Could not ${action} ${chosen.join(" and ")} on ${where}.`;
      return { ok: !missing.length && !ambiguous.length && !stuck.length, summary: `${done} ${extra}`.trim() };
    }
    if (step.tool === "vm.ssh") {
      const machineId = step.args?.machine || "";
      // Docker errors on .State.Health when a container has no health check, and then that container prints nothing.
      const command = (step.args?.command || "").replace(
        /\{\{(?:if|with) \.State\.Health\}\}[\s\S]*?\{\{end\}\}/g,
        "{{json .State}}",
      );
      if (step.args && command !== step.args.command) step.args.command = command;
      const located = await addressForMachine(machineId, step.args?.resourceGroup || "");
      if (!located.host && !located.name) {
        const role = loadMachines().find((item) => item.id === machineId)?.role || "";
        if (role === "dgx" || role === "windows") {
          return { ok: false, summary: located.source || `Tailscale is not showing ${machineId}, so nothing was opened.` };
        }
        return { ok: false, summary: located.source || "Azure does not list this server, and its Sprouts deploy pipeline does not record an address." };
      }
      // The terminal shows the command while the sign-in and the read are still running.
      stage(`Connecting to ${machineId}`, 20);
      // A write uses the saved key only. The Azure account is not a path around the role check.
      if ((isWriteSshCommand(command) || write) && !liveWrites) {
        return { ok: true, summary: `Would run ${command} on ${machineId}. Live writes are off, so the server was not changed.` };
      }
      // The backend tiered this command and authorized the step (a write only after an admin approved it).
      const permitWrite = ["T0", "T1", "T2"].includes(step.tier) && !isAllowedSshCommand(command);
      const opened = located.host
        ? await signIn(machineId, step.args?.service || "", located.host, command, located.user, permitWrite, () => stage(`Running the command on ${machineId}`, 60))
        : { ok: false as const, summary: located.source };
      if (opened.ok) {
        const fromAzure = ["Azure", "Tailscale", "saved"].includes(located.source) ? "" : ` ${located.source}.`;
        const code = "code" in opened ? opened.code : 0;
        // A change that ended with an error did not happen. A read may end with 1 (a grep without a match), but not
        // because the program is missing or may not run.
        const failed = write ? code !== 0 : code === null || code === 126 || code === 127;
        return { ok: !failed, summary: redactSecrets(`${opened.summary}${fromAzure}`.trim()) };
      }
      if (located.name && located.group && command && isAllowedSshCommand(command)) {
        say("info", `Asking Azure to run it on ${located.name} instead`);
        stage("Reading the result through Azure", 70);
        const read = await azureReadCommand(located.group, located.name, command);
        if (read) return { ok: true, summary: `AZURE_ACCOUNT\n${read}` };
      }
      const fromAzure = !located.host || ["Azure", "Tailscale", "saved"].includes(located.source) ? "" : ` ${located.source}.`;
      return { ok: false, summary: redactSecrets(`${opened.summary}${fromAzure}`.trim()) };
    }
    if (step.tool === "vm.status") {
      const name = safeName(step.args?.service || step.args?.unit || "");
      if (!name) return { ok: false, summary: "No service was named, so no status was read on the server." };
      const output = await vmReadStatus(name, step.args?.machine || "");
      return { ok: true, summary: output };
    }
    if (step.tool === "vm.inspect" || step.tool === "vm.clone") {
      return await vmContainerStep(step, liveWrites && write);
    }
    if (step.tool === "vm.replay") {
      // This command was taken from the Jenkins job. The running container is not read.
      const command = step.args?.command || "";
      if (!STARTS_CONSUMER.test(command) || BLOCKED_COMMAND.test(command)) {
        return { ok: false, summary: "That Jenkins command does not start a consumer, so it was not run." };
      }
      const opened = await openMachine(step.args?.machine || "", step.args?.service || "");
      if (!opened.ok) return { ok: false, summary: opened.summary };
      if (!liveWrites || !write) {
        return { ok: true, summary: `Would run the Jenkins command on ${opened.machine.id} as ${opened.user}.` };
      }
      let code: number | null = null;
      const output = await sshExec(opened.host, opened.user, opened.pem, command, 0, (value) => {
        code = value;
      });
      if (code !== 0) return { ok: false, summary: `The Jenkins command on ${opened.machine.id} failed${code === null ? "" : ` with exit code ${code}`}. ${output}` };
      return { ok: true, summary: `Ran the Jenkins command on ${opened.machine.id}. ${output}` };
    }
    if (step.tool.startsWith("vm.")) {
      const opened = await openMachine(step.args?.machine || "", step.args?.service || "");
      if (!opened.ok) throw new Error(opened.summary);
      if (!liveWrites && write) return { ok: true, summary: `Would run on ${opened.machine.id} as ${opened.user}. The key file is ${opened.machine.pem}.` };
      return { ok: false, summary: `Signed in to ${opened.machine.id} as ${opened.user}. The console does not know the step ${step.tool}, so nothing was run.` };
    }
    if (step.tool === "report.answer") {
      // A follow-up answered from figures already in the chat. Nothing is read or run.
      const answer = (step.args?.answer || "").trim();
      return answer ? { ok: true, summary: answer } : { ok: false, summary: "The answer step came without an answer." };
    }
    if (step.tool === "report.render") {
      return { ok: true, summary: "Report rendered from live query results" };
    }
    // A step nothing above handles did not run. Reporting it as done would be made up.
    return { ok: false, summary: `The console does not know the step ${step.tool}, so it did not run.` };
  } catch (err) {
    return { ok: false, summary: err instanceof Error ? err.message : "step failed" };
  }
}

export type HealthTile = {
  name: string;
  status: string;
  error_rate: number;
  /** Where the up/down evidence came from, e.g. "Prometheus · cAdvisor on sprouts-prod". */
  tag: string;
  full_release: boolean;
  /** Why it is degraded or down, in words. Empty when healthy. */
  reason?: string;
  /** Restarts in the last 30 minutes. */
  restarts?: number;
  /** Seconds since the container was last seen. */
  gone_sec?: number;
  /** Error-looking log lines per minute over the last hour, from Loki. -1 when unknown. */
  errors_per_min?: number;
  /** The same, averaged over the 23 hours before. -1 when unknown. */
  baseline_per_min?: number;
  /** CPU as a percent of one core. -1 when unknown. */
  cpu_pct?: number;
  mem_bytes?: number;
  /** Memory as a percent of the container limit. -1 when no limit. */
  mem_pct?: number;
  /** Loki has log lines for this container. */
  logs?: boolean;
  /** Twelve five-minute points over the last hour. */
  trace?: number[];
  trace_kind?: "errors" | "cpu" | "none";
  /** Error lines per five minutes over the last hour, from Loki. Empty when the container has no logs. */
  error_trace?: number[];
  /** CPU cores per five minutes over the last hour, from cAdvisor. Empty when Prometheus has no series. */
  cpu_trace?: number[];
};

/** Service names from config/services.yaml, read each time. A service added there shows up without a code change. */
function registryServices(): { name: string; full_release: boolean }[] {
  const listed = catalogServices().map((svc) => ({ name: svc.name, full_release: svc.fullRelease }));
  return listed.length ? listed : FALLBACK_REGISTRY;
}

/** Used only when services.yaml cannot be read. */
const FALLBACK_REGISTRY: { name: string; full_release: boolean }[] = [
  { name: "sptsbackend", full_release: true },
  { name: "sprouts-frontend", full_release: true },
  { name: "llm-gateway", full_release: true },
  { name: "resume_match", full_release: true },
  { name: "assessment-service", full_release: true },
  { name: "autosourcing", full_release: true },
  { name: "autoscheduling", full_release: true },
  { name: "sprouts-enrichment", full_release: true },
  { name: "email", full_release: true },
  { name: "mergeparser", full_release: true },
  { name: "question-gen", full_release: true },
  { name: "job-desc-gen", full_release: true },
  { name: "interviewagent", full_release: true },
  { name: "schedulerbackend", full_release: true },
  { name: "match-consumer", full_release: true },
  { name: "answer-gen", full_release: true },
  { name: "agentic-analytics", full_release: true },
  { name: "topicsimilarity", full_release: true },
  { name: "frauddetection-cv", full_release: true },
  { name: "sprouts-gtm-backend", full_release: false },
  { name: "sprouts-gtm-frontend", full_release: false },
];

const discovered = new Set<string>();

export function registryHealth(): HealthTile[] {
  return registryServices().map((svc) => ({
    name: svc.name,
    status: "unmonitored",
    error_rate: -1,
    tag: "registry",
    full_release: svc.full_release,
  }));
}

/** A service the text actually names. Empty when the text is not about one service. */
export function mentionedService(prompt: string): string | null {
  const text = prompt.toLowerCase();
  const names = [...registryServices().map((svc) => svc.name), ...discovered].sort((a, b) => b.length - a.length);
  const hit = names.find((name) => text.includes(name.toLowerCase()));
  if (hit) return hit;
  if (text.includes("resume")) return "resume_match";
  if (text.includes("assessment") || text.includes("assesment")) return "assessment-service";
  if (text.includes("fraud")) return "frauddetection-cv";
  if (text.includes("spts") || text.includes("sproutsbackend")) return "sptsbackend";
  return null;
}

/** Pick the service named in the question. An unmatched question does not become sptsbackend. */
export function namedService(prompt: string) {
  const catalog = matchCatalog(prompt);
  if (catalog) return catalog.name;
  const text = prompt.toLowerCase();
  const names = [...registryServices().map((svc) => svc.name), ...discovered].sort((a, b) => b.length - a.length);
  const hit = names.find((name) => text.includes(name.toLowerCase()));
  if (hit) return hit;
  if (text.includes("resume")) return "resume_match";
  if (text.includes("assessment") || text.includes("assesment")) return "assessment-service";
  if (text.includes("gtm")) return "sprouts-gtm-backend";
  if (text.includes("fraud")) return "frauddetection-cv";
  if (text.includes("spts") || text.includes("sproutsbackend")) return "sptsbackend";
  return "";
}

/** The command line shown in the investigation trace. It matches what the step actually runs. */
export function commandFor(step: { tool: string; job?: string; args?: Record<string, string> }) {
  const service = safeName(step.args?.service || step.args?.container || "") || "(no service named)";
  switch (step.tool) {
    case "release.branch":
      return "read the patch release branch from the registry. No build is started.";
    case "acr.promote_gold":
      if (!step.args?.digest) return `${step.args?.repo || ""}:${step.args?.source_tag || "latest"} was not found in the registry, so this service will not be deployed`;
      return `az acr import --source ${step.args?.repo || ""}@${step.args?.digest || ""} --image ${step.args?.repo || ""}:GOLD --force (tag ${step.args?.source_tag || "the chosen image"} as GOLD and push)`;
    case "vm.edit_file":
      return `ssh ${step.args?.machine || "the server"}: copy ${step.args?.path} to ${step.args?.path}.bak-<time>, then change it (sha256 ${(step.args?.after || "").slice(0, 12)})\n${step.args?.diff || step.args?.instruction || ""}`;
    case "vm.run_script":
      return `ssh ${step.args?.machine || RELEASE_MACHINE}\ncd ~/release && ./${step.args?.name || ""} ${step.args?.tag || ""}`;
    case "obs.service_health":
      return `prometheus query up{job="${service}"}`;
    case "logs.search": {
      const query = step.args?.query ? ` matching ${step.args.query}` : "";
      const find = step.args?.find ? `. Identify: ${step.args.find}` : "";
      const span = logWindowOrDefault(logTimeText(step.args)).label;
      const env = logEnvNamed(step.args?.question || "") || logStageNamed(step.args?.question || "");
      return `grafana logs for ${service}${env ? ` on ${env}` : ""}${query} during ${span}${find}`;
    }
    case "prom.query":
      return `prometheus query container cpu, memory, network, and host cpu, memory, disk for ${service}`;
    case "grafana.query":
      return `grafana metrics query container cpu, memory, network, and host cpu, memory, disk for ${service}`;
    case "azure.cost_review":
      return `azure read every resource${step.args?.group ? ` in ${step.args.group}` : ""}, its Azure Monitor usage (CPU, memory, disk, traffic, storage, calls) and its Cost Management cost per day ${step.args?.from && step.args?.to ? `from ${step.args.from} to ${step.args.to}` : `over the last ${step.args?.days || 90} days`}, then list prices. Reads only.`;
    case "security.audit":
      return step.args?.only
        ? `check finding ${step.args.only} again. Reads only.`
        : `read ${step.args?.target || (step.args?.scope && step.args.scope !== "all" ? step.args.scope : "every connected cloud account, every server, DNS and the monitoring")} and look for open ports, data leaks, weak settings and signs of an attack. Reads only.`;
    case "azure.health":
      return step.args?.group
        ? `azure GET resources and resource health for resource group ${step.args.group}`
        : "azure GET resources and resource health for the configured subscription";
    case "vm.ssh":
      return [`ssh ${step.args?.machine || "the server"}`, step.args?.command || "sign-in"].join("\n");
    case "edge.instruct":
      return `sub-agent ${step.args?.host || "unnamed"}: ${step.args?.action || "investigate"} ${step.args?.unit || ""}`.trim();
    case "jenkins.query": {
      const build = step.args?.build ? ` build ${step.args.build}` : "";
      return `jenkins console${build}. No build is started.`;
    }
    case "vm.status":
      return `ssh status: systemctl is-active ${service}; docker ps --filter name=${service}; journalctl -u ${service} -n 15`;
    case "vm.containers": {
      const action = step.args?.action || "stop";
      const targets = (step.args?.targets || service).split(/\s*(?:\|\||,)\s*/).join(", ");
      return `ssh ${step.args?.machine || "the VM"}: docker ${action} ${targets}`;
    }
    case "vm.inspect":
      return `ssh docker ps and docker inspect for ${service}. Environment values are not copied.`;
    case "vm.clone":
      return `ssh docker run a second ${service} from the container already on that VM. Host ports are not copied.`;
    case "vm.replay":
      return `ssh on ${step.args?.machine || "the VM"}: the Jenkins run command for ${service}.`;
    case "az.call":
      return step.args?.command || "az";
    case "az.cleanup":
      return `wait for Azure to finish ${step.args?.of || "the create"} ${step.args?.name || ""}, then delete it${step.args?.tag ? ` and everything tagged ${step.args.tag}` : ""}, and check it is gone`;
    case "aws.call":
      return `aws ${step.args?.service || ""} ${step.args?.operation || ""} ${step.args?.params || "{}"}${step.args?.region ? ` (region ${step.args.region})` : ""}`;
    case "aws.route53_record":
      return step.args?.action === "restore"
        ? `route53: put ${step.args?.name} ${step.args?.type} back as it was before (delete it if it was new), after the change is INSYNC`
        : `route53 ${(step.args?.action || "upsert").toUpperCase()} ${step.args?.name} ${step.args?.type || "A"} ${step.args?.value} ttl ${step.args?.ttl || 300}${step.args?.zone ? ` in ${step.args.zone}` : ""}`;
    case "nginx.site":
    case "vm.cron":
    case "vm.write_file":
    case "vm.certbot": {
      const args = step.args || {};
      const built = step.tool === "nginx.site" ? nginxScript(args) : step.tool === "vm.cron" ? cronScript(args) : step.tool === "vm.write_file" ? writeFileScript(args) : certbotScript(args);
      return built.ok ? `ssh ${args.machine || "the server"} bash <<'SCRIPT'\n${built.script}\nSCRIPT` : `${step.tool}: ${built.reason}`;
    }
    case "jenkins.create_job":
      return `jenkins: create ${step.args?.name} from ${step.args?.template}${step.args?.repo_url ? ` with repository ${step.args.repo_url}` : ""}. Nothing is built.`;
    case "jenkins.delete_job":
      return `jenkins: delete the job ${step.args?.name}`;
    case "jenkins.stop_build":
      return `jenkins: stop the running build of ${step.args?.job}`;
    case "obs.error_rate":
      return `grafana logs for ${service}: count error lines in the last ${step.args?.minutes || 30} minutes`;
    case "obs.running_digest":
      return `ssh docker inspect ${service}: the image digest it runs${step.args?.digest ? `, compared with ${step.args.digest.slice(0, 19)}…` : ""}`;
    case "jenkins.recent_failures":
      return `jenkins: builds that finished FAILURE or UNSTABLE in the last ${step.args?.minutes || 15} minutes. No build is started.`;
    case "prom.alerts":
      return "prometheus GET /api/v1/alerts (firing alerts)";
    case "dns.check":
      return `dig ${step.args?.name} @1.1.1.1 @8.8.8.8${step.args?.expect ? `, waiting up to ${step.args?.wait_seconds || 180}s for ${step.args.expect}` : ""}`;
    case "https.check":
      return `GET ${step.args?.url} and read its certificate`;
    default:
      return step.job ? `${step.tool} ${step.job}` : step.tool;
  }
}

const SERVICE_NAME = /^[a-zA-Z0-9._-]{2,80}$/;
const RELEASE_ALIAS: Record<string, string> = {
  sproutsbackend: "sptsbackend",
  "sproutsbackend-consumers": "sptsbackend",
  "assesment-service": "assessment-service",
  "enrichment-service": "sprouts-enrichment",
};
const SKIP_CONTAINERS = new Set(["cadvisor", "promtail", "node-exporter"]);

function safeInstance(value: string) {
  const name = value.trim();
  return SERVICE_NAME.test(name) ? name : "";
}

/** Which log environment a Grafana instance belongs to. Loki groups logs as sprouts-test, sprouts-prod, or metantz. */
function logEnvForInstance(instance: string) {
  const name = instance.toLowerCase();
  if (LOG_ENVS.includes(name as (typeof LOG_ENVS)[number])) return name;
  if (name.includes("metantz")) return "metantz";
  if (name.includes("test")) return "sprouts-test";
  if (name.includes("prod")) return "sprouts-prod";
  return "";
}

function instancePattern(env: string) {
  // Database hosts must not be included when the app environment is selected.
  if (env === "sprouts-test-db") return "sprouts-test-db.*";
  if (env === "sprouts-prod-db") return "sprouts-prod-db.*";
  if (env === "sprouts-test") return "sprouts-test-vm|sprouts-test-app-vm";
  if (env === "sprouts-prod") return "sprouts-prod-vm|sprouts-prod-app-vm";
  if (env === "metantz") return "metantz.*";
  return "";
}

let lokiUidCache: { at: number; uid: string } | null = null;
let containerNameCache: { at: number; names: string[] } | null = null;
let metricsUidCache: { at: number; url: string; uid: string; headers: Record<string, string> } | null = null;

const SKIP_SOURCE = /amaara|amara/i;

type SeriesBody = { data?: { result?: { metric: Record<string, string>; value?: [number, string] }[] } };

/** Loki is a datasource inside Grafana logs. The Grafana host does not serve /loki itself. */
async function lokiProxy(path: string, timeoutMs = 8000, datasourceUid = "") {
  const url = (await envOrVault("GRAFANA_LOGS_URL")).replace(/\/$/, "");
  const user = await envOrVault("GRAFANA_LOGS_USER");
  const password = await envOrVault("GRAFANA_LOGS_PASSWORD");
  if (!url || !user || !password) return null;
  const headers: Record<string, string> = { accept: "application/json", authorization: basicAuth(user, password) };
  if (!lokiUidCache || Date.now() - lokiUidCache.at > 5 * 60_000) {
    const listed = await fetch(`${url}/api/datasources`, { headers, signal: AbortSignal.timeout(8000) }).catch(() => null);
    const rows = listed?.ok ? ((await listed.json()) as { name?: string; type?: string; uid?: string }[]) : [];
    lokiUidCache = {
      at: Date.now(),
      uid: rows.find((row) => row.type === "loki" && row.uid && !SKIP_SOURCE.test(row.name || ""))?.uid || "",
    };
  }
  const uid = datasourceUid || lokiUidCache.uid;
  if (!uid) return null;
  return fetch(`${url}/api/datasources/proxy/uid/${encodeURIComponent(uid)}${path}`, {
    headers,
    signal: AbortSignal.timeout(timeoutMs),
  }).catch(() => null);
}

/** Container names Grafana logs already has. Amara is left out. */
async function knownContainers() {
  if (containerNameCache && Date.now() - containerNameCache.at < 30_000) return containerNameCache.names;
  const res = await lokiProxy("/loki/api/v1/label/container/values");
  const data = res?.ok ? ((await res.json()) as { data?: string[] }) : { data: [] };
  const names = (data.data || []).filter((name) => SERVICE_NAME.test(name) && !SKIP_SOURCE.test(name));
  containerNameCache = { at: Date.now(), names };
  return names;
}

/** The registry name and the container name Grafana actually stores are not always the same. */
function containerCandidates(asked: string, known: string[]) {
  const name = asked.toLowerCase();
  const aliases = new Set<string>([name]);
  for (const [container, registry] of Object.entries(RELEASE_ALIAS)) {
    if (container === name || registry === name) aliases.add(container);
  }
  const exact = known.filter((item) => aliases.has(item.toLowerCase()));
  if (exact.length) return exact;
  const token = name.replace(/^sprouts-/, "").replace(/-service$/, "");
  if (token.length < 4) return [];
  return known.filter((item) => item.toLowerCase().includes(token)).slice(0, 6);
}

type LogLine = { ts: string; text: string; source: string };
type LogStream = { data?: { result?: { stream?: { container?: string; service_name?: string }; values?: string[][] }[] } };

/** One Loki page. Timestamps stay strings so a later page can start just before the oldest line. */
async function lokiPage(selector: string, startNs: string, endNs: string, limit: number, datasourceUid = "") {
  const res = await lokiProxy(
    `/loki/api/v1/query_range?query=${encodeURIComponent(selector)}&limit=${limit}&start=${startNs}&end=${endNs}&direction=backward`,
    20000,
    datasourceUid,
  );
  if (!res) throw new Error("Grafana logs are not connected");
  if (res.status === 401 || res.status === 403) throw new Error("Grafana logs did not accept the console sign-in, so no log lines came back.");
  if (!res.ok) throw new Error("Grafana logs did not return lines for that service.");
  const data = (await res.json()) as LogStream;
  const rows: LogLine[] = [];
  for (const stream of data.data?.result || []) {
    const label = stream.stream?.container || "";
    const source = [label, stream.stream?.service_name].filter(Boolean).join(" on ");
    for (const value of stream.values || []) {
      const text = redactSecrets(`${label ? `[${label}] ` : ""}${value[1] || ""}`).trim();
      if (text && value[0]) rows.push({ ts: value[0], text, source });
    }
  }
  // Loki answers stream by stream. Newest first over all streams, so a cut never drops a whole stream.
  return rows.sort((a, b) => (BigInt(a.ts) < BigInt(b.ts) ? 1 : BigInt(a.ts) > BigInt(b.ts) ? -1 : 0));
}

/** HTTP routes in the scraped lines, with ids folded so the same API is one count. */
function countApis(lines: string[]) {
  const counts = new Map<string, { method: string; path: string; count: number }>();
  const pattern = /\b(GET|POST|PUT|PATCH|DELETE|HEAD)\s+(\/[a-zA-Z0-9_./{}-]{2,})/g;
  for (const line of lines) {
    for (const match of line.matchAll(pattern)) {
      const path = match[2]
        .split("?")[0]
        .replace(/\/+$/, "")
        .replace(/\/[a-f0-9]{12,}/gi, "/{id}")
        .replace(/\/\d{2,}(?=\/|$)/g, "/{id}");
      const method = match[1].toUpperCase();
      const key = `${method} ${path}`;
      const hit = counts.get(key) || { method, path, count: 0 };
      hit.count += 1;
      counts.set(key, hit);
    }
  }
  return [...counts.values()].sort((a, b) => b.count - a.count);
}

/** Recent lines from the Grafana logs datasource. A named clock range keeps every line in that range. */
type LokiLabels = { app?: string; container?: string; datasourceUid?: string; env?: string; stage?: string };

/** A label value safe inside a Loki selector string. */
function labelValue(value: string) {
  return value.replace(/["\\{}|`]/g, "").trim().slice(0, 120);
}

/** The words that name the time of a log read. The person's question comes first. */
function logTimeText(args: Record<string, string> = {}) {
  return [args.question, args.from && args.to ? `${args.from} to ${args.to}` : args.from ? `since ${args.from}` : "", args.find].filter(Boolean).join("\n");
}

async function searchGrafanaLogs(
  container: string,
  query = "",
  window: { start: number; end: number } = logWindowOrDefault(""),
  labels: LokiLabels = {},
) {
  // With registry labels the selector is exact: {app, container} on the chosen datasource. No name guessing.
  const exact = Boolean(labels.container);
  let containers: string[];
  let base: string;
  if (exact) {
    containers = [labelValue(labels.container || "")];
    base = labels.app
      ? `{app="${labelValue(labels.app)}", container="${containers[0]}"}`
      : `{container="${containers[0]}"}`;
  } else {
    const known = await knownContainers();
    containers = containerCandidates(safeName(container), known);
    if (!containers.length) throw new Error(`Grafana logs has no container matching ${container}.`);
    base = containers.length === 1 ? `{container="${containers[0]}"}` : `{container=~"${containers.join("|")}"}`;
  }
  // Loki keeps the environment (sprouts-prod, sprouts-test, metantz) in service_name.
  const env = labelValue(labels.env || "");
  // "on production" names no server: everything but the test server is read, and the answer lists the servers it read.
  const only = env ? `="${env}"` : labels.stage === "production" ? `!="sprouts-test"` : labels.stage === "test" ? `="sprouts-test"` : "";
  if (only) base = base.replace(/}$/, `, service_name${only}}`);
  const uid = labels.datasourceUid || "";
  const needles = logNeedles(query);
  const filter = needles.length ? ` |~ "(?i)(${needles.map((text) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\\\$&")).join("|")})"` : "";
  const selector = base + filter;
  let endNs = String(BigInt(window.end) * 1_000_000n);
  const startNs = String(BigInt(window.start) * 1_000_000n);
  const lines: string[] = [];
  const sources = new Set<string>();
  let truncated = false;
  for (let page = 0; page < 40; page += 1) {
    const rows = await lokiPage(selector, startNs, endNs, 1000, uid);
    if (!rows.length) break;
    let oldest = endNs;
    for (const row of rows) {
      lines.push(row.text);
      if (row.source) sources.add(row.source);
      if (BigInt(row.ts) < BigInt(oldest)) oldest = row.ts;
    }
    if (rows.length < 1000 || BigInt(oldest) <= BigInt(startNs)) break;
    endNs = (BigInt(oldest) - 1n).toString();
    if (page === 39) truncated = true;
  }
  // A long window on a busy container does not fit. The rest of it is still searched for lines that look like errors.
  const older: string[] = [];
  const reached = Number(BigInt(endNs) / 1_000_000n);
  let olderCut = false;
  for (let page = 0; truncated && page < 5; page += 1) {
    const rows = await lokiPage(`${selector} ${ERROR_LINE}`, startNs, endNs, 1000, uid);
    for (const row of rows) older.push(row.text);
    if (rows.length < 1000) break;
    endNs = (BigInt(rows[rows.length - 1].ts) - 1n).toString();
    olderCut = page === 4;
  }
  return { containers, env: env || labels.stage || "", sources: [...sources], lines, older, olderCut, reached, query: needles.join(" or "), truncated };
}

const READ_CHARS = 14000;

/** The lines the model reads. When they do not all fit, lines that look like errors go first, then the newest. */
function linesToRead(lines: string[]) {
  const clipped = lines.map((line) => line.slice(0, 2000));
  if (clipped.join("\n").length <= READ_CHARS) return clipped;
  const keep = new Set<number>();
  let used = 0;
  const take = (index: number, budget: number) => {
    if (keep.has(index) || used + clipped[index].length + 1 > budget) return;
    keep.add(index);
    used += clipped[index].length + 1;
  };
  clipped.forEach((line, index) => ERROR_LINE_RE.test(line) && take(index, READ_CHARS * 0.8));
  clipped.forEach((_, index) => take(index, READ_CHARS));
  return clipped.filter((_, index) => keep.has(index));
}

/** Claude reads the scraped lines and names what the plan asked to identify. */
async function identifyInLogs(find: string, containers: string[], lines: string[], span: string) {
  const { llmComplete } = await import("../llm/hosted");
  const { globalStore } = await import("../engine/runtime");
  const body = lines.join("\n").slice(0, READ_CHARS);
  const asked = await llmComplete(
    globalStore.llm,
    [
      "You are reading Grafana log lines that were just scraped.",
      "Answer only from these lines. Name counts only when the lines support them.",
      "If the lines do not show the answer, say what is missing. Do not call the lines errors unless they are errors.",
      "When the answer is an API, use this shape and no markdown, asterisks, backticks, or tables:",
      "Most: GET /path",
      "Count: 3",
      "Lines: 400",
      "Others:",
      "GET /other | 1",
      "Note: one or two plain sentences.",
      `Identify: ${find}`,
      `Containers: ${containers.join(", ")}. Lines: ${lines.length}. These lines are from ${span}.`,
      body,
    ].join("\n"),
    800,
  );
  if ("error" in asked || !asked.content.trim()) {
    return `I read ${lines.length} log lines from ${containers.join(", ")}, but I could not identify an answer from them.`;
  }
  return asked.content.trim();
}

/** The Prometheus datasource inside Grafana metrics. A source named Amara is not used. */
async function metricsDatasource() {
  if (metricsUidCache && Date.now() - metricsUidCache.at < 5 * 60_000) return metricsUidCache;
  const client = await grafanaMetricsClient();
  if (!client) return null;
  const listed = await fetch(`${client.url}/api/datasources`, { headers: client.headers, signal: AbortSignal.timeout(8000) }).catch(() => null);
  if (!listed?.ok) return null;
  const rows = (await listed.json()) as { name?: string; type?: string; uid?: string; isDefault?: boolean }[];
  const usable = rows.filter((row) => row.type === "prometheus" && row.uid && !SKIP_SOURCE.test(row.name || ""));
  const chosen = usable.find((row) => row.name === "prometheus") || usable.find((row) => row.isDefault) || usable[0];
  if (!chosen?.uid) return null;
  metricsUidCache = { at: Date.now(), url: client.url, uid: chosen.uid, headers: client.headers };
  return metricsUidCache;
}

export async function queryGrafanaSeries(expr: string, timeoutMs = 8000, at?: number): Promise<SeriesBody> {
  const target = await metricsDatasource();
  if (!target) throw new Error("Grafana metrics are not connected");
  const res = await fetch(
    `${target.url}/api/datasources/proxy/uid/${encodeURIComponent(target.uid)}/api/v1/query?query=${encodeURIComponent(expr)}${at ? `&time=${at}` : ""}`,
    { headers: target.headers, signal: AbortSignal.timeout(timeoutMs) },
  );
  if (res.status === 401 || res.status === 403) throw new Error("Grafana did not accept the console sign-in.");
  if (!res.ok) throw new Error("Grafana did not return that chart.");
  return (await res.json()) as SeriesBody;
}

function seriesRows(data: SeriesBody) {
  const rows: { instance: string; value: number }[] = [];
  for (const row of data.data?.result || []) {
    const instance = row.metric.instance || "";
    if (!instance || SKIP_SOURCE.test(instance)) continue;
    const value = Number(row.value?.[1]);
    if (Number.isFinite(value)) rows.push({ instance, value });
  }
  return rows;
}

function readingNumber(value: number, unit: "pct" | "bytes" | "Bps") {
  if (unit === "pct") return `${value.toFixed(1)}%`;
  if (unit === "bytes") {
    const mb = value / (1024 * 1024);
    return mb >= 1024 ? `${(mb / 1024).toFixed(1)} GB` : `${Math.round(mb)} MB`;
  }
  if (value >= 1024 * 1024) return `${(value / (1024 * 1024)).toFixed(1)} MB/s`;
  if (value >= 1024) return `${(value / 1024).toFixed(1)} KB/s`;
  return `${Math.round(value)} B/s`;
}

function escapeProm(value: string) {
  return value.replace(/[.+*?^${}()|[\]\\]/g, "\\$&");
}

type Reading = { now?: number; average?: number; peak?: number; before?: number };

/** CPU and memory cells of one server: the average, the peak and the time before. Without a time, the number now. */
function readingCells(reading: Reading, unit: "pct" | "bytes", window: boolean) {
  const show = (value?: number) => (value === undefined ? "n/a" : readingNumber(value, unit));
  // A history that could not be read leaves the last number, marked as such.
  return window ? [reading.average === undefined ? `${show(reading.now)}${reading.now === undefined ? "" : " (latest)"}` : show(reading.average), show(reading.peak), show(reading.before)] : [show(reading.now)];
}

function markdownTable(head: string[], rows: string[][]) {
  return [head, head.map((_, index) => (index ? "---:" : "---")), ...rows].map((row) => `| ${row.join(" | ")} |`).join("\n");
}

/** What in these numbers could slow a service down. Fixed limits, so the same numbers always give the same words. */
function loadSigns(place: string, container: string, own: { cpu: Reading; memory: Reading }, host: { cpu: Reading; memory: Reading; disk: Reading }) {
  const top = (reading: Reading) => reading.peak ?? reading.now ?? 0;
  const signs: string[] = [];
  if (top(host.cpu) >= 85) signs.push(`the VM ${place} reached ${readingNumber(top(host.cpu), "pct")} CPU`);
  if (top(host.memory) >= 90) signs.push(`the VM ${place} reached ${readingNumber(top(host.memory), "pct")} memory`);
  if ((host.disk.now ?? 0) >= 90) signs.push(`the disk of ${place} is ${readingNumber(host.disk.now!, "pct")} full`);
  const rose = (reading: Reading, least: number) => reading.average !== undefined && reading.before !== undefined && reading.average >= reading.before * 1.5 && reading.average - reading.before >= least;
  if (rose(own.cpu, 10)) signs.push(`the ${container} container on ${place} used more CPU than before`);
  if (rose(own.memory, 200 * 1024 * 1024)) signs.push(`the ${container} container on ${place} used more memory than before`);
  if (rose(host.cpu, 15)) signs.push(`the VM ${place} as a whole used more CPU than before`);
  return signs;
}

/**
 * The same container and host charts the Grafana metrics dashboards show, for every server the service runs on.
 * With a window, the numbers cover that time and are compared with the same length of time before it.
 * Prometheus is queried directly, or through the Grafana metrics datasource.
 */
async function readServiceSignals(name: string, source: "prometheus" | "grafana", onlyInstances = "", window: LogWindow | null = null) {
  const known = await knownContainers();
  const containers = containerCandidates(safeName(name), known);
  const asked = containers.length ? containers : [safeName(name)];
  // The decision may narrow the read to the host the question named (qwen36-prod on spark-dd23).
  const hosts = onlyInstances
    .split(",")
    .map((item) => safeInstance(item))
    .filter(Boolean);
  const selector = `name=~"${asked.join("|")}"${hosts.length ? `,instance=~"${hosts.map(escapeProm).join("|")}"` : ""}`;
  const query = source === "grafana" ? queryGrafanaSeries : queryPrometheus;
  const at = window ? Math.floor(window.end / 1000) : undefined;
  const span = window ? Math.max(60, Math.round((window.end - window.start) / 1000)) : 0;
  const read = async (expr: string) => new Map(seriesRows(await query(expr, 8000, at)).map((row) => [row.instance, row.value]));
  // The history is extra. When it cannot be read, the numbers of the moment still are.
  const past = async (expr: string, time: number) => new Map(seriesRows(await query(expr, 20_000, time).catch(() => ({}) as SeriesBody)).map((row) => [row.instance, row.value]));
  const measure = async (expr: string) => {
    const range = `[${span}s:${Math.max(60, Math.ceil(span / 300))}s]`;
    const [now, average, peak, before] = await Promise.all([
      read(expr),
      window ? past(`avg_over_time((${expr})${range})`, at!) : null,
      window ? past(`max_over_time((${expr})${range})`, at!) : null,
      window ? past(`avg_over_time((${expr})${range})`, at! - span) : null,
    ]);
    return (instance: string): Reading => ({ now: now.get(instance), average: average?.get(instance), peak: peak?.get(instance), before: before?.get(instance) });
  };
  const [cpu, memory, receive, seen] = await Promise.all([
    measure(`sum by (instance) (rate(container_cpu_user_seconds_total{${selector}}[5m])) * 100`),
    measure(`sum by (instance) (container_memory_working_set_bytes{${selector}})`),
    read(`sum by (instance) (rate(container_network_receive_bytes_total{${selector}}[5m]))`),
    read(`max by (instance) (container_last_seen{${selector}})`),
  ]);
  const instances = [...seen.keys()].sort();
  const label = source === "grafana" ? "Grafana metrics" : "Prometheus";
  if (!instances.length) return `${label} has no container series for ${asked.join(", ")}.`;
  const pattern = instances.map(escapeProm).join("|");
  const [hostCpu, hostMemory, hostDisk] = await Promise.all([
    measure(`100 - (avg by (instance) (rate(node_cpu_seconds_total{mode="idle",instance=~"${pattern}"}[5m])) * 100)`),
    measure(`(1 - (node_memory_MemAvailable_bytes{instance=~"${pattern}"} / node_memory_MemTotal_bytes{instance=~"${pattern}"})) * 100`),
    read(
      `(1 - (node_filesystem_avail_bytes{instance=~"${pattern}",fstype!="tmpfs",mountpoint="/"} / node_filesystem_size_bytes{instance=~"${pattern}",fstype!="tmpfs",mountpoint="/"})) * 100`,
    ),
  ]);
  const own = asked.join(" + ");
  const signs: string[] = [];
  let unread = false;
  let compared = Boolean(window);
  const over = Boolean(window);
  const ownRows: string[][] = [];
  const hostRows: string[][] = [];
  for (const instance of instances) {
    const mine = { cpu: cpu(instance), memory: memory(instance) };
    const host = { cpu: hostCpu(instance), memory: hostMemory(instance), disk: { now: hostDisk.get(instance) } };
    signs.push(...loadSigns(instance, own, mine, host));
    if ([mine.cpu, mine.memory, host.cpu, host.memory, host.disk].some((reading) => reading.now === undefined && !("average" in reading && reading.average !== undefined))) unread = true;
    if ([mine.cpu, mine.memory, host.cpu, host.memory].some((reading) => reading.average === undefined)) compared = false;
    const network = receive.get(instance);
    ownRows.push([instance, ...readingCells(mine.cpu, "pct", over), ...readingCells(mine.memory, "bytes", over), network === undefined ? "n/a" : readingNumber(network, "Bps")]);
    hostRows.push([instance, ...readingCells(host.cpu, "pct", over), ...readingCells(host.memory, "pct", over), host.disk.now === undefined ? "n/a" : readingNumber(host.disk.now, "pct")]);
  }
  const columns = over ? ["CPU average", "CPU peak", "CPU before", "Memory average", "Memory peak", "Memory before"] : ["CPU", "Memory"];
  // Two tables, never one line per server: the same server name with two CPU numbers reads as two readings of one thing.
  const tables = [
    `#### Container: ${own} only`,
    `What ${own} alone uses on each VM. CPU is a share of one core.`,
    markdownTable(["Container on", ...columns, "Network in"], ownRows),
    "#### Whole VM: everything running on it",
    `The full load of each VM, with ${own} and all its other containers. CPU is a share of all cores.`,
    markdownTable(["VM", ...columns, "Disk used"], hostRows),
  ].join("\n\n");
  const when = !window
    ? "right now"
    : compared
      ? `during ${window.label}. "Before" is the same length of time just before that`
      : `during ${window.label}. Part of the history of that time could not be read; "latest" marks the last number of that time`;
  const verdict = signs.length
    ? `Signs of overload: ${signs.join("; ")}.`
    : unread
      ? "No sign of overload in the numbers that were read, but some are missing."
      : `No sign of overload in CPU, memory or disk${compared ? " during that time" : ""}.`;
  return `${label} for ${own}, ${when}.\n\n${tables}\n\n${verdict}`.slice(0, 4000);
}

export type Suggestion = { kind: "slow" | "errors"; service: string; host: string; prompt: string };

let suggestionCache: { at: number; body: Suggestion[] } | null = null;

/** Example questions built from what is running now: a real container on a real host, and one Loki has logs for. */
export async function liveSuggestions(): Promise<Suggestion[]> {
  if (suggestionCache && Date.now() - suggestionCache.at < 5 * 60 * 1000) return suggestionCache.body;
  const out: Suggestion[] = [];
  let rows: { metric: Record<string, string> }[] = [];
  try {
    rows = (await queryPrometheus('max by (name, instance) (container_last_seen{name!="",name!="/",name!="POD"})', 8000)).data?.result || [];
  } catch {
    rows = [];
  }
  const running = rows
    .map((row) => ({ name: row.metric.name || "", host: row.metric.instance || "" }))
    .filter((row) => SERVICE_NAME.test(row.name) && !SKIP_CONTAINERS.has(row.name) && !/exporter$/.test(row.name) && row.host);
  const slow = running.find((row) => /prod/.test(row.host)) || running[0];
  if (slow) {
    out.push({ kind: "slow", service: slow.name, host: slow.host, prompt: `Why is ${slow.name} slow on ${displayServerName(slow.host)} in the last hour?` });
  }
  let logged: string[] = [];
  try {
    logged = await containersFromLogs("sprouts-prod");
  } catch {
    logged = [];
  }
  const runningNames = new Set(running.map((row) => row.name));
  const errors = logged.find((name) => runningNames.has(name) && name !== slow?.name) || logged[0];
  if (errors) out.push({ kind: "errors", service: errors, host: "", prompt: `Show errors for ${errors} in the last 30 minutes` });
  suggestionCache = { at: Date.now(), body: out };
  return out;
}

/** Container names that have logs in one environment. */
async function containersFromLogs(env: string): Promise<string[]> {
  const res = await lokiProxy(`/loki/api/v1/label/container/values?query=${encodeURIComponent(`{service_name="${env}"}`)}`);
  if (!res?.ok) return [];
  const data = (await res.json()) as { data?: string[] };
  return (data.data || []).filter((name) => SERVICE_NAME.test(name) && !SKIP_CONTAINERS.has(name));
}

/** Seconds since cAdvisor last saw each container. A small age means the container is running. Finished one-off containers are left out. */
async function containerAges(selector: string) {
  const [seen, first] = await Promise.all([queryPrometheus(selector, 8000), promRows(`min by (name) (min_over_time(${selector}[24h]))`, 15000)]);
  const now = Date.now() / 1000;
  const freshest = new Map<string, number>();
  for (const row of seen.data?.result || []) {
    const container = row.metric.name || "";
    if (!SERVICE_NAME.test(container) || SKIP_CONTAINERS.has(container)) continue;
    const age = now - Number(row.value?.[1] || 0);
    const previous = freshest.get(container);
    if (previous === undefined || age < previous) freshest.set(container, age);
  }
  // This board also decides the "is down" mails: a build or test container that finished is not an outage.
  for (const [name, since] of byName(first)) {
    const age = freshest.get(name);
    if (age !== undefined && isFinishedOneOff(name, age, now - age - since)) freshest.delete(name);
  }
  return freshest;
}

type PromRow = { metric: Record<string, string>; value?: [number, string]; values?: [number, string][] };

/** Prometheus directly, else the Prometheus datasource inside Grafana metrics. Null when neither answers. */
async function promRows(expr: string, timeoutMs = 12000): Promise<PromRow[] | null> {
  try {
    return ((await queryPrometheus(expr, timeoutMs)) as { data?: { result?: PromRow[] } }).data?.result || [];
  } catch {
    try {
      return ((await queryGrafanaSeries(expr, timeoutMs)) as { data?: { result?: PromRow[] } }).data?.result || [];
    } catch {
      return null;
    }
  }
}

function byName(rows: PromRow[] | null, label = "name") {
  const out = new Map<string, number>();
  for (const row of rows || []) {
    const name = row.metric[label] || "";
    const value = Number(row.value?.[1]);
    if (!name || !Number.isFinite(value)) continue;
    out.set(name, Math.max(out.get(name) ?? -Infinity, value));
  }
  return out;
}

function seriesByName(rows: PromRow[] | null, label = "name") {
  const out = new Map<string, number[]>();
  for (const row of rows || []) {
    const name = row.metric[label] || "";
    if (!name) continue;
    out.set(name, (row.values || []).map((pair) => Number(pair[1]) || 0));
  }
  return out;
}

/** Lines that look like errors. Matched case-insensitively against each log line. */
const ERROR_LINE = '|~ "(?i)(error|exception|traceback|fatal|panic)"';

type LokiRows = { data?: { result?: { metric?: Record<string, string>; value?: [number, string]; values?: [number, string][] }[] } };

async function lokiMetric(path: string, timeoutMs: number) {
  const res = await lokiProxy(path, timeoutMs).catch(() => null);
  if (!res?.ok) return null;
  return ((await res.json().catch(() => null)) as LokiRows | null)?.data?.result || null;
}

/** Error-line counts per container from Loki: the last hour, the 24 hours before, and a 12-point trace. */
async function lokiErrorSignals(env: string) {
  const stream = `{service_name="${env}"} ${ERROR_LINE}`;
  const nowNs = BigInt(Date.now()) * 1_000_000n;
  const instant = (range: string) =>
    lokiMetric(`/loki/api/v1/query?query=${encodeURIComponent(`sum by (container) (count_over_time(${stream} [${range}]))`)}&time=${nowNs}`, 25000);
  const hourNs = 3600n * 1_000_000_000n;
  const [last, day, trace] = await Promise.all([
    instant("1h"),
    instant("24h"),
    lokiMetric(
      `/loki/api/v1/query_range?query=${encodeURIComponent(`sum by (container) (count_over_time(${stream} [5m]))`)}&start=${nowNs - hourNs}&end=${nowNs}&step=300`,
      25000,
    ),
  ]);
  const pick = (rows: typeof last) => {
    const out = new Map<string, number>();
    for (const row of rows || []) {
      const name = row.metric?.container || "";
      if (name) out.set(name, Number(row.value?.[1]) || 0);
    }
    return out;
  };
  // Loki leaves out the five-minute steps with no matching lines, so each step is placed by its time and the gaps are zero.
  const startSec = Number((nowNs - hourNs) / 1_000_000_000n);
  const series = new Map<string, number[]>();
  for (const row of trace || []) {
    const name = row.metric?.container || "";
    if (!name) continue;
    const points = new Array<number>(13).fill(0);
    for (const [ts, value] of row.values || []) {
      const slot = Math.round((Number(ts) - startSec) / 300);
      if (slot >= 0 && slot < points.length) points[slot] = Number(value) || 0;
    }
    series.set(name, points);
  }
  return { answered: last !== null, last: pick(last), day: day === null ? null : pick(day), series };
}

type Signals = {
  promAnswered: boolean;
  seen: Map<string, number>;
  start: Map<string, number>;
  cpu: Map<string, number>;
  cpuLimit: Map<string, number>;
  mem: Map<string, number>;
  memLimit: Map<string, number>;
  oom: Map<string, number>;
  restarts: Map<string, number>;
  cpuTrace: Map<string, number[]>;
  hosts: Map<string, string>;
};

/** cAdvisor readings per container name for one Prometheus selector. Up or down is decided from these alone. */
async function promSignals(selector: string): Promise<Signals> {
  const sel = `{${selector}}`;
  const [seen, first, start, cpu, cpuLimit, mem, memLimit, oom, cpuTrace, hosts, resets, recreated] = await Promise.all([
    promRows(`max by (name) (max_over_time(container_last_seen${sel}[24h]))`, 15000),
    promRows(`min by (name) (min_over_time(container_last_seen${sel}[24h]))`, 15000),
    promRows(`max by (name) (container_start_time_seconds${sel})`),
    promRows(`sum by (name) (rate(container_cpu_usage_seconds_total${sel}[5m]))`),
    promRows(`max by (name) (container_spec_cpu_quota${sel} / container_spec_cpu_period${sel})`),
    promRows(`max by (name) (container_memory_working_set_bytes${sel})`),
    promRows(`max by (name) (container_spec_memory_limit_bytes${sel} > 0 < 1e15)`),
    promRows(`sum by (name) (increase(container_oom_events_total${sel}[1h]))`),
    promRows(`sum by (name) (rate(container_cpu_usage_seconds_total${sel}[5m]))[1h:5m]`, 15000),
    promRows(`max by (name, instance) (container_last_seen${sel})`),
    // Docker restarting a container keeps its id, and its CPU counter starts again at zero. A new container has a new id.
    promRows(`max by (name) (resets(container_cpu_usage_seconds_total${sel}[30m]))`),
    promRows(`max by (name) (count by (name, instance) (count by (name, instance, id) (count_over_time(container_last_seen${sel}[30m]))) - 1)`),
  ]);
  const restarts = byName(resets);
  for (const [name, count] of byName(recreated)) restarts.set(name, (restarts.get(name) || 0) + count);
  const hostOf = new Map<string, string>();
  for (const row of hosts || []) if (row.metric.name && row.metric.instance) hostOf.set(row.metric.name, row.metric.instance);
  const running = byName(seen);
  const now = Date.now() / 1000;
  for (const [name, since] of byName(first)) {
    const last = running.get(name);
    if (last !== undefined && isFinishedOneOff(name, now - last, last - since)) running.delete(name);
  }
  return {
    promAnswered: seen !== null,
    seen: running,
    start: byName(start),
    cpu: byName(cpu),
    cpuLimit: byName(cpuLimit),
    mem: byName(mem),
    memLimit: byName(memLimit),
    oom: byName(oom),
    restarts,
    cpuTrace: seriesByName(cpuTrace),
    hosts: hostOf,
  };
}

function boardTile(
  name: string,
  known: Map<string, boolean>,
  prom: Signals,
  logs: Awaited<ReturnType<typeof lokiErrorSignals>> | null,
  where: string,
): HealthTile {
  const now = Date.now() / 1000;
  const lastSeen = prom.seen.get(name);
  const started = prom.start.get(name);
  const cpuCores = prom.cpu.get(name);
  const cpuLimit = prom.cpuLimit.get(name);
  const mem = prom.mem.get(name);
  const memLimit = prom.memLimit.get(name);
  const errors1h = logs?.answered ? (logs.last.get(name) ?? 0) : undefined;
  const day = logs?.day?.get(name);
  const baselinePerHour = logs?.day && errors1h !== undefined ? Math.max(0, ((day ?? 0) - errors1h) / 23) : undefined;
  const verdict = classifyHealth({
    promAnswered: prom.promAnswered,
    lastSeenAgeSec: lastSeen === undefined ? undefined : Math.max(0, now - lastSeen),
    uptimeSec: started === undefined || started <= 0 ? undefined : now - started,
    restarts30m: prom.restarts.get(name),
    oomKills1h: prom.oom.get(name),
    cpuOfLimitPct: cpuCores !== undefined && cpuLimit && cpuLimit > 0 ? (cpuCores / cpuLimit) * 100 : undefined,
    memOfLimitPct: mem !== undefined && memLimit ? (mem / memLimit) * 100 : undefined,
    errors1h,
    baselinePerHour,
  });
  const host = prom.hosts.get(name) || where;
  const errorTrace = logs?.series.get(name);
  const hasLogs = Boolean(errorTrace?.length || (logs?.last.get(name) ?? 0) > 0 || (day ?? 0) > 0);
  return {
    name,
    status: verdict.status,
    error_rate: -1,
    tag: prom.promAnswered ? `Prometheus · cAdvisor on ${displayServerName(host)}` : "Prometheus did not answer",
    full_release: known.get(name) || known.get(RELEASE_ALIAS[name] || "") || false,
    reason: verdict.reason,
    restarts: prom.restarts.get(name) || 0,
    gone_sec: lastSeen === undefined ? undefined : Math.max(0, now - lastSeen),
    // No log lines at all is not "zero errors": the row then shows CPU instead.
    errors_per_min: errors1h === undefined || !hasLogs ? -1 : errors1h / 60,
    baseline_per_min: baselinePerHour === undefined ? -1 : baselinePerHour / 60,
    cpu_pct: cpuCores === undefined ? -1 : cpuCores * 100,
    mem_bytes: mem === undefined ? -1 : mem,
    mem_pct: mem !== undefined && memLimit ? (mem / memLimit) * 100 : -1,
    logs: hasLogs,
    trace: hasLogs && logs?.answered ? errorTrace || new Array<number>(13).fill(0) : prom.cpuTrace.get(name) || [],
    trace_kind: hasLogs && logs?.answered ? "errors" : prom.cpuTrace.get(name)?.length ? "cpu" : "none",
    // The board shows errors and CPU side by side, so both traces go out.
    error_trace: hasLogs && logs?.answered ? errorTrace || new Array<number>(13).fill(0) : [],
    cpu_trace: prom.cpuTrace.get(name) || [],
  };
}

const boardCache = new Map<string, { at: number; body: Awaited<ReturnType<typeof liveHealthUncached>> }>();

const boardReads = new Map<string, ReturnType<typeof liveHealthUncached>>();

export async function liveHealth(instance = "") {
  const key = safeInstance(instance);
  const hit = boardCache.get(key);
  if (hit && Date.now() - hit.at < 60_000) return hit.body;
  // The page and the menu dots ask at the same moment. They share one read.
  let read = boardReads.get(key);
  if (!read) {
    read = liveHealthUncached(instance).finally(() => boardReads.delete(key));
    boardReads.set(key, read);
  }
  const body = await read;
  boardCache.set(key, { at: Date.now(), body });
  return body;
}

export type ServerHealth = { id: string; down: number; degraded: number };

/** The servers with a service that is down or degraded, counted from the same boards the Health page shows. */
export async function unhealthyServers(): Promise<{ servers: ServerHealth[]; checked_at: string }> {
  const ids = ((await listGrafanaServers()).entries || []).filter((entry) => entry.metrics).map((entry) => entry.id);
  const found: ServerHealth[] = [];
  let next = 0;
  // Three servers at a time, so Prometheus and Loki are not asked about every server at once.
  const worker = async () => {
    while (next < ids.length) {
      const id = ids[next++];
      const services = (await liveHealth(id).catch(() => null))?.services || [];
      const count = (status: string) => services.filter((service) => service.status === status).length;
      const row = { id, down: count("down"), degraded: count("degraded") };
      if (row.down || row.degraded) found.push(row);
    }
  };
  await Promise.all([worker(), worker(), worker()]);
  return { servers: found.sort((a, b) => ids.indexOf(a.id) - ids.indexOf(b.id)), checked_at: new Date().toISOString() };
}

async function liveHealthUncached(
  instance = "",
): Promise<{ services: HealthTile[]; source: "prometheus" | "registry"; checked_at: string; detail: string }> {
  const known = new Map(registryServices().map((svc) => [svc.name, svc.full_release]));
  const wanted = safeInstance(instance);
  const checked_at = new Date().toISOString();
  const usable = (name: string) => SERVICE_NAME.test(name) && !SKIP_CONTAINERS.has(name);

  // A log environment (sprouts-prod): its app hosts in Prometheus decide up or down; Loki adds error counts.
  if (wanted && LOG_ENVS.includes(wanted as (typeof LOG_ENVS)[number])) {
    const [prom, logs, logNames] = await Promise.all([
      promSignals(`instance=~"${instancePattern(wanted)}",name!="",name!="/",name!="POD"`),
      lokiErrorSignals(wanted).catch(() => null),
      containersFromLogs(wanted).catch(() => [] as string[]),
    ]);
    const names = [...new Set([...prom.seen.keys(), ...logNames])].filter(usable).sort();
    const services = names.map((name) => boardTile(name, known, prom, logs, wanted));
    for (const name of names) discovered.add(name);
    return {
      source: prom.promAnswered && services.length ? "prometheus" : "registry",
      services,
      checked_at,
      detail: `Services on the ${wanted} hosts. Up or down from Prometheus (cAdvisor); error counts from Loki${logs?.answered ? "" : ", which did not answer"}.`,
    };
  }

  // One host: cAdvisor containers, or the Windows workloads Prometheus can actually see.
  if (wanted) {
    const pattern = instancePattern(wanted);
    const env = logEnvForInstance(wanted);
    const [prom, logs] = await Promise.all([
      promSignals(pattern ? `instance=~"${pattern}",name!="",name!="/",name!="POD"` : `instance="${wanted}",name!="",name!="/",name!="POD"`),
      env ? lokiErrorSignals(env).catch(() => null) : Promise.resolve(null),
    ]);
    const names = [...prom.seen.keys()].filter(usable).sort();
    const services = names.map((name) => boardTile(name, known, prom, logs, wanted));
    // Docker Desktop containers are not scraped here. Elasticsearch and Tailscale are.
    if (!services.length && /^elastic-node-[12]$/.test(wanted)) {
      const plain = (name: string, ok: boolean, tag: string): HealthTile => ({
        name,
        status: ok ? "healthy" : "down",
        error_rate: -1,
        tag,
        full_release: false,
        reason: ok ? "" : `${tag} reports it down`,
      });
      const elastic = await promRows(`elasticsearch_node_api_up{instance="${wanted}"}`);
      if (elastic?.length) services.push(plain("elasticsearch", elastic.some((row) => row.value?.[1] === "1"), "Prometheus · elasticsearch exporter"));
      const tailscale = await promRows(`windows_process_info{instance="${wanted}",process=~"tailscaled|tailscale-ipn"}`);
      if (tailscale?.length) services.push(plain("tailscale", true, "Prometheus · windows exporter"));
    }
    for (const name of services.map((service) => service.name)) discovered.add(name);
    const label = displayServerName(wanted);
    const windows = /^elastic-node-[12]$/.test(wanted);
    const found = services.map((service) => service.name);
    return {
      source: prom.promAnswered && services.length ? "prometheus" : "registry",
      services,
      checked_at,
      detail: windows
        ? found.length
          ? `${label} is running ${found.join(" and ")}. Kibana is in Docker Desktop and is not scraped.`
          : `${label} did not report Elasticsearch or Tailscale.`
        : services.length
          ? `Services on ${label}${env ? ` (${env})` : ""}.`
          : prom.promAnswered
            ? `No containers on ${label}.`
            : "Prometheus did not answer.",
    };
  }

  // No instance selected: every running container, up or down by last-seen age only (kept light, used by other pages).
  let ages = new Map<string, number>();
  try {
    ages = await containerAges('container_last_seen{name!="",name!="/",name!="POD"}');
  } catch {
    ages = new Map();
  }
  const services: HealthTile[] = [...ages.entries()]
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(([name, age]) => ({
      name,
      status: age <= DOWN_AFTER_SEC ? "healthy" : "down",
      error_rate: -1,
      tag: "Prometheus · cAdvisor",
      full_release: known.get(name) || known.get(RELEASE_ALIAS[name] || "") || false,
    }));
  for (const name of services.map((service) => service.name)) discovered.add(name);
  return { source: services.length ? "prometheus" : "registry", services, checked_at, detail: "All instances." };
}


// Operation tools ---------------------------------------------------------------------------------------------

/** Run a built script on a server as one bash process. The caller already checked the tier and the approval. */
export async function runServerScript(machineId: string, script: string, service: string, view: SshView) {
  const located = await addressForMachine(machineId, "");
  if (!located.host) return { ok: false, summary: located.source || `No address was found for ${machineId}, so nothing was changed.` };
  // The exit code is printed, because the session reports only the output.
  const command = `echo ${Buffer.from(script, "utf8").toString("base64")} | base64 -d | bash 2>&1; echo "OPS_EXIT=$?"`;
  const opened = await signIn(machineId, service, located.host, command, located.user, true, undefined, false, view);
  const text = opened.summary.replace(command, "(script)");
  const asked = needsInput(text);
  if (asked) return { ok: false, summary: `${NEEDS_INPUT} ${asked}\n${text}` };
  const code = Number(text.match(/OPS_EXIT=(\d+)/)?.[1] ?? (opened.ok ? 0 : 1));
  const shown = text.replace(/\n?OPS_EXIT=\d+\s*$/, "").trim();
  return { ok: opened.ok && code === 0, summary: code === 0 ? shown : `${shown}\nThe script stopped with exit code ${code}.` };
}

/** Run several read-only commands on a Windows machine, one after the other, and return what they printed as one text. */
export async function runWindowsCommands(machineId: string, commands: string[], view: SshView) {
  const located = await addressForMachine(machineId, "");
  if (!located.host) return { ok: false, summary: located.source || `No address was found for ${machineId}.` };
  const parts: string[] = [];
  for (const command of commands) {
    const opened = await signIn(machineId, "", located.host, command, located.user, true, undefined, false, view);
    // Without a sign-in the next command would fail the same way.
    if (!opened.ok) return parts.length ? { ok: true, summary: parts.join("\n") } : { ok: false, summary: opened.summary };
    parts.push(opened.summary);
  }
  return { ok: true, summary: parts.join("\n") };
}

/** Read a text file of a server, for an edit. Nothing on the server changes. */
export async function readServerFile(machine: string, path: string) {
  const bad = editPathProblem(path);
  if (bad) return { ok: false as const, reason: bad };
  const ran = await runServerScript(machine, readFileScript(path), "", { command: `cat ${path}`, output: false });
  if (!ran.ok) return { ok: false as const, reason: ran.summary.split("\n")[0] };
  const read = parseReadFile(ran.summary);
  // A link must not lead to a protected file.
  const real = read.ok ? checkPath(read.path) : "";
  return real ? { ok: false as const, reason: real } : read;
}

/**
 * Work out the change for one file, before anybody approves it: read the file, let Claude write the edits, apply them
 * here, and check the syntax on the server. An answer that does not fit goes back to Claude, up to three times.
 */
export async function draftFileEdit(args: Record<string, string>, question: string, ask: (prompt: string) => Promise<string>, onPart?: () => void): Promise<{ ok: true; args: Record<string, string> } | { ok: false; reason: string }> {
  const { machine = "", path = "", instruction = "" } = args;
  const name = path.split("/").pop() || path;
  say("info", `${name}: reading the file as it is now`);
  const file = await readServerFile(machine, path);
  say(file.ok ? "ok" : "fail", file.ok ? `${name}: read, ${file.content.split("\n").length} lines` : `${name}: ${file.reason}`);
  onPart?.();
  if (!file.ok) return { ok: false, reason: `${path} on ${machine} could not be edited: ${file.reason.replace(/\.$/, "")}.` };
  let problem = "";
  for (let attempt = 1; attempt <= 3; attempt += 1) {
    if (problem) say("fail", `${name}: ${problem.split("\n")[0]} Claude corrects it.`);
    say("info", `${name}: Claude is writing the change`);
    const answer = parseEditAnswer(await ask(editPrompt({ machine, path: file.path, instruction, question, content: redactSecrets(file.content), problem })));
    if (!answer) {
      problem = "It was not the JSON that was asked for.";
      continue;
    }
    if (!answer.edits.length && answer.problem) return { ok: false, reason: `${file.path} on ${machine} was not changed: ${answer.problem}` };
    const next = applyEdits(file.content, answer.edits);
    if (!next.ok) {
      problem = next.reason;
      continue;
    }
    const diff = diffLines(file.content, next.content);
    say("ok", `${name}: change written, ${changeCount(diff)}`);
    const check = checkSyntaxScript(file.path, next.content);
    if (!check.ok) return { ok: false, reason: check.reason };
    if (check.script) say("info", `${name}: checking the syntax of the new version`);
    const checked = check.script ? await runServerScript(machine, check.script, "", { command: `check the syntax of the new ${name} (in a temporary file)`, output: true }) : { ok: true, summary: "" };
    if (!checked.ok) {
      problem = `The changed file has a syntax error: ${checked.summary.slice(-600)}`;
      continue;
    }
    if (check.script) say("ok", `${name}: syntax check passed`);
    onPart?.();
    return { ok: true, args: { ...args, path: file.path, before: sha256(file.content), after: sha256(next.content), edits: packEdits(answer.edits), diff: redactSecrets(diff), change: answer.summary } };
  }
  return { ok: false, reason: `${file.path} on ${machine} was not changed. No change that fits the file came back after three tries. The last problem: ${problem}` };
}

async function editServerFile(args: Record<string, string>, live: boolean) {
  const { machine = "", path = "" } = args;
  const name = path.split("/").pop() || path;
  say("info", `${name} update started`);
  stage(`Reading ${name}`, 10);
  const file = await readServerFile(machine, path);
  if (!file.ok) return { ok: false, summary: `${path} was not changed: ${file.reason}` };
  if (sha256(file.content) !== args.before) return { ok: false, summary: `${path} was changed by someone after it was read, so it was not touched. Ask again and the change is worked out on the new file.` };
  const next = applyEdits(file.content, unpackEdits(args.edits || ""));
  if (!next.ok || sha256(next.content) !== args.after) return { ok: false, summary: `The change no longer gives the file that was shown, so ${path} was not touched.` };
  const built = editFileScript(path, next.content, args.before);
  if (!built.ok) return { ok: false, summary: built.reason };
  say("ok", `${name} is still the version the plan was made for`);
  if (!live) say("info", "Live writes are off, so nothing is written");
  if (!live) return { ok: true, summary: `Would back up and change ${path} on ${machine}. Live writes are off, so nothing was changed.\n${args.diff || ""}` };
  stage(`Backing up and writing ${name}`, 50);
  const ran = await runServerScript(machine, built.script, "", { command: `cp -p ${path} ${path}.bak-<time> && tee ${path} < <the new version, checked by its fingerprint>`, output: true });
  say(ran.ok ? "ok" : "fail", ran.ok ? `${name} update completed, the old version is kept as a backup` : `${name} was not updated`);
  const said = ran.summary.replace(/^Connected to .*\n/, "").trim();
  return { ok: ran.ok, summary: ran.ok ? `Changed ${path} on ${machine}. ${args.change || ""}\n${said}\n${args.diff || ""}` : said };
}

/** Resolve a name through public resolvers, waiting for the expected answer when one is given. */
async function dnsCheck(args: Record<string, string>, onProgress?: (update: { summary: string; percent: number }) => void) {
  const name = (args.name || "").trim().replace(/\.$/, "");
  if (!/^[a-z0-9.*-]+\.[a-z]{2,}$/i.test(name)) return { ok: false, summary: `${name || "(empty)"} is not a DNS name.` };
  const expect = (args.expect || "").trim();
  const wait = Math.min(300, Math.max(0, Number(args.wait_seconds || (expect ? 120 : 0)) || 0));
  const { Resolver } = await import("node:dns/promises");
  const resolver = new Resolver();
  resolver.setServers(["1.1.1.1", "8.8.8.8"]);
  const started = Date.now();
  let seen: string[] = [];
  for (;;) {
    const a = await resolver.resolve4(name).catch(() => [] as string[]);
    const cname = a.length ? [] : await resolver.resolveCname(name).catch(() => [] as string[]);
    seen = [...a, ...cname];
    if (!expect ? seen.length : seen.some((v) => v.replace(/\.$/, "") === expect.replace(/\.$/, ""))) break;
    if ((Date.now() - started) / 1000 >= wait) break;
    onProgress?.({ summary: `Waiting for ${name} to resolve${expect ? ` to ${expect}` : ""} (${Math.round((Date.now() - started) / 1000)}s).`, percent: 50 });
    await new Promise((r) => setTimeout(r, 10000));
  }
  const ok = expect ? seen.some((v) => v.replace(/\.$/, "") === expect.replace(/\.$/, "")) : seen.length > 0;
  return { ok, summary: `${name} resolves to ${seen.join(", ") || "nothing"}${expect ? (ok ? ` (expected ${expect}).` : `, not ${expect} yet, after ${wait}s.`) : "."}` };
}

/** Status code and certificate of an https URL. */
async function httpsCheck(url: string) {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return { ok: false, summary: `${url || "(empty)"} is not a URL.` };
  }
  if (parsed.protocol !== "https:") return { ok: false, summary: "Give an https:// URL." };
  const tls = await import("node:tls");
  const cert = await new Promise<{ issuer: string; validTo: string; error: string }>((resolveCert) => {
    const socket = tls.connect({ host: parsed.hostname, port: Number(parsed.port || 443), servername: parsed.hostname, timeout: 10000 }, () => {
      const peer = socket.getPeerCertificate();
      resolveCert({ issuer: String(peer?.issuer?.O || peer?.issuer?.CN || ""), validTo: String(peer?.valid_to || ""), error: socket.authorized ? "" : String(socket.authorizationError || "") });
      socket.end();
    });
    socket.on("error", (err) => resolveCert({ issuer: "", validTo: "", error: err.message }));
    socket.on("timeout", () => { socket.destroy(); resolveCert({ issuer: "", validTo: "", error: "timed out" }); });
  });
  const res = await fetch(url, { redirect: "manual", signal: AbortSignal.timeout(10000) }).catch((err: Error) => err);
  const status = res instanceof Response ? res.status : 0;
  const ok = !cert.error && status > 0 && status < 500;
  return { ok, summary: `${url}: HTTP ${status || "no answer"}; certificate ${cert.error ? `problem: ${cert.error}` : `from ${cert.issuer || "unknown"}, valid to ${cert.validTo}`}.` };
}

/** A new Jenkins job copied from a template job. Nothing is built; a name that exists is never overwritten. */
/** Delete a Jenkins job (an approved order, or the undo of a job this console created). */
async function deleteJenkinsJob(name: string, live: boolean) {
  const session = await jenkinsSession();
  if ("refusal" in session) return { ok: false, summary: session.refusal };
  const located = await jenkinsLocate(session, name);
  if ("error" in located) return { ok: true, summary: `There is no Jenkins job ${name}; nothing to delete.` };
  if (!live) return { ok: true, summary: `Would delete the Jenkins job ${name}. Live writes are off, so Jenkins was not changed.` };
  const headers: Record<string, string> = { authorization: basicAuth(session.user, session.secret) };
  const crumbRes = await jenkinsRead(session, "crumbIssuer/api/json");
  if (crumbRes?.ok) {
    const crumb = (await crumbRes.json()) as { crumb: string; crumbRequestField: string };
    headers[crumb.crumbRequestField] = crumb.crumb;
  }
  const res = await fetch(`${session.url}/${located.path}/doDelete`, { method: "POST", headers, redirect: "manual" }).catch(() => null);
  const after = await jenkinsLocate(session, name);
  const gone = "error" in after;
  return { ok: gone, summary: gone ? `Deleted the Jenkins job ${name}. Verified gone.` : `Jenkins did not delete ${name} (${res ? res.status : "no answer"}).` };
}

async function createJenkinsJob(args: Record<string, string>, live: boolean) {
  const name = (args.name || "").replace(/^\/+|\/+$/g, "");
  const template = (args.template || "").replace(/^\/+|\/+$/g, "");
  if (!name || !template || !/^[A-Za-z0-9 ._/-]+$/.test(name)) return { ok: false, summary: "The new job needs a name (folder/Name) and a template job." };
  const session = await jenkinsSession();
  if ("refusal" in session) return { ok: false, summary: session.refusal };
  const exists = await jenkinsLocate(session, name);
  if (!("error" in exists)) return { ok: false, summary: `${NEEDS_INPUT} A Jenkins job named ${name} already exists. What should the new job be called?` };
  const located = await jenkinsLocate(session, template);
  if ("error" in located) return { ok: false, summary: `The template job ${template} could not be read: ${located.error}` };
  const loaded = await readPipelineScript(session, located.path);
  const built = jobFromTemplate(loaded.xml, args);
  if (!built.ok) return { ok: false, summary: built.reason };
  const leaf = name.split("/").pop() || name;
  const folder = name.includes("/") ? name.slice(0, name.lastIndexOf("/")) : "";
  const preview = redactSecrets(built.xml).slice(0, 4000);
  if (!live) return { ok: true, summary: `Would create ${name} from ${template}. Live writes are off, so Jenkins was not changed.\n${preview}` };
  let base = "";
  if (folder) {
    const found = await jenkinsLocate(session, folder);
    if ("error" in found) return { ok: false, summary: `${NEEDS_INPUT} The folder ${folder} was not found in Jenkins. Which folder should ${leaf} go in?` };
    base = `${found.path}/`;
  }
  const headers: Record<string, string> = { authorization: basicAuth(session.user, session.secret), "content-type": "application/xml" };
  const crumbRes = await jenkinsRead(session, "crumbIssuer/api/json");
  if (crumbRes?.ok) {
    const crumb = (await crumbRes.json()) as { crumb: string; crumbRequestField: string };
    headers[crumb.crumbRequestField] = crumb.crumb;
  }
  const res = await fetch(`${session.url}/${base}createItem?name=${encodeURIComponent(leaf)}`, { method: "POST", headers, body: built.xml, redirect: "manual" }).catch(() => null);
  if (!res || ![200, 201, 302, 303].includes(res.status)) return { ok: false, summary: `Jenkins did not create ${name} (${res ? res.status : "no answer"}).` };
  return { ok: true, summary: `Created ${name} from ${template}. Nothing was built. Undo: delete the job ${name} in Jenkins.\n${preview}` };
}


// Agent loop reads -------------------------------------------------------------------------------------------

const ERROR_LINE_RE = /\b(error|exception|fatal|panic|traceback)\b|\s5\d\d\s/i;

/** Error lines for a service in the last N minutes, from Grafana logs. "error_lines=N" is what the backend reads. */
export async function errorRate(service: string, minutes = 30) {
  const span = Math.max(1, Math.min(30 * 24 * 60, Number.isFinite(minutes) ? minutes : 30));
  const end = Date.now();
  try {
    const found = await searchGrafanaLogs(service, "", { start: end - span * 60_000, end });
    const errors = found.lines.filter((line) => ERROR_LINE_RE.test(typeof line === "string" ? line : JSON.stringify(line))).length;
    const capped = found.truncated ? " (more lines were in the window; the count is a floor)" : "";
    return { ok: true, summary: `error_lines=${errors} window=${span}m total_lines=${found.lines.length} containers=${found.containers.join(",")}${capped}` };
  } catch (err) {
    return { ok: false, summary: `The error count for ${service} was not read: ${err instanceof Error ? err.message : "Grafana did not answer"}.` };
  }
}

/** The image digest the service's container runs, read with docker inspect on its server. */
export async function runningDigest(service: string, machine = "", expected = "") {
  const opened = await openMachine(machine, service);
  if (!opened.ok) return { ok: false, summary: opened.summary };
  const listed = await sshExec(opened.host, opened.user, opened.pem, `docker ps --filter name=${service} --format '{{.Names}}'`).catch(() => "");
  const names = listed.split("\n").map((line) => line.trim()).filter((name) => /^[a-zA-Z0-9][a-zA-Z0-9_.-]*$/.test(name));
  if (!names.length) return { ok: false, summary: `No running container matches ${service} on ${opened.machine.id}.` };
  const lines: string[] = [];
  for (const name of names.slice(0, 4)) {
    // The digest is on the image, not on the container, so the container's image is looked up first.
    const out = await sshExec(opened.host, opened.user, opened.pem, `docker inspect --format '{{.Config.Image}}' ${name}; docker image inspect --format '{{range .RepoDigests}}{{.}} {{end}}' $(docker inspect --format '{{.Image}}' ${name})`).catch(() => "");
    const image = out.trim().split(/\s+/)[0] || "";
    const digest = digestFor(image, out.split("\n").slice(1).join(" "));
    lines.push(`${name}: running_digest=${digest || "unknown"} image=${image}${expected && digest ? (digest === expected ? " (matches)" : " (MISMATCH)") : ""}`);
  }
  return { ok: true, summary: `On ${opened.machine.id}:\n${lines.join("\n")}` };
}

/** Builds that finished FAILURE or UNSTABLE recently, one JSON object per line, for the backend's poller. */
export async function jenkinsRecentFailures(minutes = 15) {
  const session = await jenkinsSession();
  if ("refusal" in session) return { ok: false, summary: session.refusal };
  const since = Date.now() - Math.max(1, minutes) * 60_000;
  const res = await jenkinsRead(session, "api/json?tree=jobs[fullName,url,lastCompletedBuild[number,result,timestamp,url],jobs[fullName,url,lastCompletedBuild[number,result,timestamp,url]]]");
  if (!res?.ok) return { ok: false, summary: `Jenkins answered ${res?.status || "nothing"}.` };
  type JobRow = { fullName?: string; lastCompletedBuild?: { number?: number; result?: string; timestamp?: number; url?: string }; jobs?: JobRow[] };
  const body = (await res.json()) as { jobs?: JobRow[] };
  const rows: string[] = [];
  const walk = (jobs: JobRow[] = []) => {
    for (const job of jobs) {
      const last = job.lastCompletedBuild;
      if (last && (last.result === "FAILURE" || last.result === "UNSTABLE") && (last.timestamp || 0) >= since) {
        rows.push(JSON.stringify({ job: job.fullName, build: last.number, result: last.result, url: last.url }));
      }
      if (job.jobs) walk(job.jobs);
    }
  };
  walk(body.jobs);
  return { ok: true, summary: `Failed builds in the last ${minutes} minutes: ${rows.length}\n${rows.join("\n")}` };
}

/** Firing Prometheus alerts, one JSON object per line, for the backend's poller. */
export async function prometheusAlerts() {
  const firing = await firingAlerts().catch((err: Error) => err.message);
  if (typeof firing === "string") return { ok: false, summary: firing };
  return { ok: true, summary: `Firing alerts: ${firing.length}\n${firing.map((alert) => JSON.stringify(alert)).join("\n")}` };
}

/** Every alert that fires in Prometheus now. Throws when that cannot be read, which is not the same as no alerts. */
export async function firingAlerts() {
  const url = (await envOrVault("PROMETHEUS_URL")).replace(/\/$/, "");
  if (!url) throw new Error("Prometheus is not connected.");
  const res = await fetch(`${url}/api/v1/alerts`, { signal: AbortSignal.timeout(8000) }).catch(() => null);
  if (!res?.ok) throw new Error(`Prometheus answered ${res?.status || "nothing"}.`);
  const body = (await res.json()) as { data?: { alerts?: { state?: string; labels?: Record<string, string>; annotations?: Record<string, string>; activeAt?: string }[] } };
  return (body.data?.alerts || []).filter((alert) => alert.state === "firing").map((alert) => ({ labels: alert.labels, annotations: alert.annotations, activeAt: alert.activeAt }));
}

/**
 * The release a deploy can roll back to: the image the service runs now, and a fixed tag in the registry that points
 * to it (never GOLD or latest, which move). Empty when either cannot be read, so no rollback is offered.
 */
export async function previousRelease(service: string, repo: string): Promise<{ tag: string; digest: string; reason: string }> {
  const running = await runningDigest(service).catch(() => ({ ok: false, summary: "" }));
  const digest = running.ok ? running.summary.match(/sha256:[0-9a-f]{64}/)?.[0] || "" : "";
  if (!digest) return { tag: "", digest: "", reason: `the image ${service} runs now could not be read` };
  const registry = (await envOrVault("AZURE_ACR_NAME")).replace(/[^A-Za-z0-9.-]/g, "");
  const name = repo.replace(/[^A-Za-z0-9._/-]/g, "");
  if (!registry || !name) return { tag: "", digest, reason: "the registry or repository is not set" };
  const stdout = await azOutput(["acr", "repository", "show-manifests", "-n", registry, "--repository", name, "--query", `[?digest=='${digest}'].tags | [0]`, "-o", "json"], 30000).catch(() => "");
  let tags: string[] = [];
  try {
    tags = (JSON.parse(stdout || "[]") as unknown[]).filter((item): item is string => typeof item === "string");
  } catch {
    tags = [];
  }
  const fixed = tags.filter((tag) => !/^(gold|latest|stable|prod)$/i.test(tag)).sort().reverse();
  if (!fixed.length) return { tag: "", digest, reason: `no fixed tag points to the running image ${digest.slice(0, 19)}…` };
  return { tag: fixed[0], digest, reason: "" };
}

// Release monitor reads -----------------------------------------------------------------------------------------

const CONTAINER_NAME = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$/;
const MONITOR_SSH_MS = 25_000;

/** The registry digest of an image, out of "repo@sha256:..." entries. The entry of the same repository wins. */
function digestFor(image: string, repoDigests: string) {
  const entries = repoDigests.split(/\s+/).filter((entry) => /@sha256:[0-9a-f]{64}$/.test(entry));
  const own = entries.find((entry) => imageRepo(entry) === imageRepo(image)) || entries[0] || "";
  return own.split("@")[1] || "";
}

/** Where a deploy job puts its containers: the server, the key for it, the container names and the tag saved on the job. */
export async function releaseTarget(job: string): Promise<Target> {
  const none = (reason: string, tag = "", branch = ""): Target => ({ ok: false, reason, key: "", host: "", user: "", pem: "", machine: "", containers: [], tag, branch });
  const session = await jenkinsSession();
  if ("refusal" in session) return none(session.refusal);
  const located = await jenkinsLocate(session, job);
  if ("error" in located) return none(located.error || "the pipeline was not found");
  const { script: source } = await readPipelineScript(session, located.path);
  if (!source) return none(`the pipeline script of ${job} could not be read`);
  // Groovy takes either quote. The readers below look for double quotes, and for a bare name after --name.
  const script = source.replace(/'([A-Za-z0-9_.-]+)'/g, '"$1"').replace(/(--name(?:=|\s+))"([^"$]+)"/g, "$1$2");
  const saved = (name: string) =>
    script.match(new RegExp(`name:\\s*['"]${name}['"][^\\n]*defaultValue:\\s*['"]([^'"]*)['"]`))?.[1] || script.match(new RegExp(`^\\s*${name}\\s*=\\s*['"]?([A-Za-z0-9._/-]+)`, "m"))?.[1] || "";
  const tag = saved("TAG");
  const branch = saved("BRANCH");
  const direct = script.match(/\bssh\b[^\n]*?\s([a-z_][a-z0-9_-]{0,31})@([A-Za-z0-9][A-Za-z0-9.-]+)/);
  const address = deployTarget(script) || (direct ? { user: direct[1], host: direct[2] } : null);
  // Pipelines named CloudRun or GKE run on the production app server too, so every job without an address falls back to it.
  const product = /metantz/i.test(`${job} ${address?.host || ""}`) ? "metantz" : "sprouts";
  const machines = loadMachines().filter((machine) => machine.pem);
  const known = address ? await Promise.all(machines.map(async (machine) => ({ machine, at: await knownAddresses(machine).catch(() => [] as string[]) }))) : [];
  // The machine whose own address is in the pipeline, else the product's production app server.
  const owner = known.find((item) => item.at.includes(address!.host))?.machine;
  const machine = owner || machines.find((item) => item.product === product && item.env === "prod" && item.role === "app");
  if (!machine) return none("no server in the machine list matches its pipeline", tag, branch);
  const opened = await openMachine(machine.id);
  if (!opened.pem) return none(opened.summary, tag, branch);
  // The pipeline can hold an address that only works inside Azure, or an old one. A known server is opened where it is now.
  const host = address && !owner ? address.host : opened.host;
  if (!host) return none(opened.summary, tag, branch);
  const user = address && !owner ? address.user || opened.user : opened.user;
  const { pem } = opened;
  return { ok: true, reason: "", key: `${user}@${host}`, host, user, pem, machine: machine.id, containers: serviceContainers(script).filter((name) => CONTAINER_NAME.test(name)), tag, branch };
}

/** Run one read-only docker script on the target. $D is docker, with sudo when the account needs it. */
async function dockerRead(target: Target, script: string) {
  const command = `D=docker; $D ps -q >/dev/null 2>&1 || D="sudo -n docker"; if $D ps -q >/dev/null 2>&1; then ${script}; echo OPS_END; else echo OPS_NO_DOCKER; fi`;
  const out = await quietly(() => sshExec(target.host, target.user, target.pem, command, MONITOR_SSH_MS));
  if (/^OPS_NO_DOCKER$/m.test(out)) throw new Error(`Docker did not answer on ${target.machine || target.host}`);
  if (!/^OPS_END$/m.test(out)) throw new Error(`The reading on ${target.machine || target.host} was cut off`);
  return out.replace(/^OPS_END$/m, "").trim();
}

export async function releaseList(target: Target): Promise<Listed[]> {
  const out = await dockerRead(target, "$D ps -a --no-trunc --format '{{.Names}}|{{.Image}}|{{.ID}}'");
  return out
    .split("\n")
    .map((line) => line.trim().split("|"))
    .filter((row) => row.length === 3 && CONTAINER_NAME.test(row[0]))
    .map(([name, image, id]) => ({ name, image, id }));
}

export async function releaseStates(target: Target, names: string[]): Promise<ContainerState[]> {
  const wanted = names.filter((name) => CONTAINER_NAME.test(name));
  if (!wanted.length) return [];
  const format = "{{.Id}}|{{.State.Status}}|{{.RestartCount}}|{{.State.ExitCode}}|{{.State.OOMKilled}}|{{.State.StartedAt}}|{{if .State.Health}}{{.State.Health.Status}}{{end}}|{{.Config.Image}}|{{.State.Error}}";
  const out = await dockerRead(
    target,
    `for n in ${wanted.join(" ")}; do s=$($D inspect --type container --format '${format}' "$n" 2>/dev/null); if [ -n "$s" ]; then echo "OPSC|$n|$s"; echo "OPSD|$n|$($D image inspect --format '{{range .RepoDigests}}{{.}} {{end}}' "$($D inspect --type container --format '{{.Image}}' "$n")" 2>/dev/null)"; else echo "OPSC|$n"; fi; done`,
  );
  const lines = out.split("\n");
  return wanted.map((name) => {
    const row = lines.find((line) => line.startsWith(`OPSC|${name}|`))?.split("|").slice(2);
    const missing: ContainerState = { name, id: "", status: "missing", restarts: 0, exitCode: 0, oomKilled: false, startedAt: "", health: "", image: "", digest: "", error: "" };
    if (!row) return missing;
    const [id, status, restarts, exitCode, oom, startedAt, health, image, ...error] = row;
    const digests = lines.find((line) => line.startsWith(`OPSD|${name}|`))?.split("|")[2] || "";
    return { name, id, status, restarts: Number(restarts) || 0, exitCode: Number(exitCode) || 0, oomKilled: oom === "true", startedAt, health: health === "none" ? "" : health, image, digest: digestFor(image, digests), error: error.join("|").trim() };
  });
}

/** What a container wrote in the last 30 minutes, with times, and with secrets removed. Its last lines when it was silent. */
export async function releaseLogs(target: Target, name: string) {
  if (!CONTAINER_NAME.test(name)) return "";
  const recent = await dockerRead(target, `$D logs --timestamps --since 30m ${name} 2>&1 | tail -c 400000`);
  return recent || dockerRead(target, `$D logs --timestamps --tail 200 ${name} 2>&1 | tail -c 60000`);
}
