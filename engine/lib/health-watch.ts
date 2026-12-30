import { firingAlerts, listGrafanaServers, liveHealth, probeConnector } from "./connectors/live";
import { find, put } from "./db";
import { justDeployed, listConnectors, recordAlert, recordHistory } from "./engine/runtime";
import { notifyTeamOfDown } from "./mail";
import { alertProblem, groupNews, serviceKey, serviceProblem, trackProblems, type FiringAlert, type OpenProblem, type Problem } from "./problems";
import { displayServerName } from "./server-name";

const WATCH_VERSION = 5;
const STATE_KEY = "open_problems";

type WatchState = {
  timer?: ReturnType<typeof setInterval>;
  version?: number;
  /** The problems people know about. Undefined until the saved ones were read. */
  open?: OpenProblem[];
  /** One check at a time: the timer and an alert webhook share the list above. */
  queue?: Promise<unknown>;
  waiting?: boolean;
  sources?: string;
};

const watch = globalThis as { __opsHealthWatch?: WatchState };

function state(): WatchState {
  if (!watch.__opsHealthWatch) watch.__opsHealthWatch = {};
  return watch.__opsHealthWatch;
}

/** The list survives a restart, or every deploy of the console would tell people about every open problem again. */
async function openProblems(): Promise<OpenProblem[]> {
  const current = state();
  if (!current.open) {
    const rows = await find("settings", { key: STATE_KEY });
    current.open = Array.isArray(rows[0]?.value) ? (rows[0].value as OpenProblem[]) : [];
  }
  return current.open;
}

function inTurn<T>(work: () => Promise<T>): Promise<T> {
  const next = (state().queue || Promise.resolve()).catch(() => undefined).then(work);
  state().queue = next;
  return next;
}

/** Compare with what is known, save it, and tell people once about what is new. */
async function settle(current: Problem[], clear: (item: OpenProblem) => boolean) {
  const { open, news } = trackProblems(await openProblems(), current, clear, Date.now());
  // Saved before anybody is told. When it cannot be saved nobody is told yet, and the next check tries again.
  await put("settings", { key: STATE_KEY }, { id: STATE_KEY, key: STATE_KEY, value: open });
  state().open = open;
  // An alert about a container that is already reported as down or degraded is the same problem.
  const services = new Set(open.filter((item) => item.source === "health" && item.told).map((item) => item.key));
  const told = groupNews(news.filter((item) => item.source === "health" || !services.has(serviceKey(item.server, item.name))));
  if (!told.length) return;
  const ids = told.filter((item) => item.notice).map((item) => recordAlert(item.title, [`Status: ${item.status}`, item.server ? `Server: ${item.server}` : "", item.reason].filter(Boolean).join("\n"), { summary: item.reason.split("\n")[0] || item.status, kind: "health", href: item.href }));
  // Everything is a notice in the console. Only a service that is down is also a mail.
  await notifyTeamOfDown(told.filter((item) => item.mailNow), ids).catch(() => undefined);
}

/** One pass over every server Prometheus reads: each service on it, then every alert that fires. */
export async function checkProblems() {
  const deployed = justDeployed();
  const current: Problem[] = [];
  const fine = new Set<string>();
  const servers = (await listGrafanaServers()).entries?.filter((entry) => entry.metrics) || [];
  // One server after the other: a check every three minutes must not load Prometheus.
  for (const { id } of servers) {
    const label = displayServerName(id);
    const board = await liveHealth(id).catch(() => null);
    for (const tile of board?.services || []) {
      const problem = serviceProblem(label, label, tile, deployed);
      if (problem) current.push(problem);
      // Unmonitored means that nothing could be read. That is neither a problem nor the end of one.
      else if (tile.status !== "unmonitored") fine.add(serviceKey(label, tile.name));
    }
  }
  const alerts = await firingAlerts().catch(() => null);
  for (const alert of alerts || []) {
    const problem = alertProblem(alert, "prometheus", displayServerName);
    if (problem) current.push(problem);
  }
  await inTurn(() => settle(current, (item) => (item.source === "health" ? fine.has(item.key) : item.source === "prometheus" && alerts !== null)));
}

/** Alerts sent to the webhook. They stay open until the sender says that they are resolved. */
export async function alertsReceived(alerts: FiringAlert[]) {
  const over = new Set<string>();
  const current: Problem[] = [];
  for (const alert of alerts) {
    const problem = alertProblem(alert, "webhook", displayServerName);
    if (!problem) continue;
    if (alert.status === "resolved") over.add(problem.key);
    else current.push(problem);
  }
  await inTurn(() => settle(current, (item) => item.source === "webhook" && over.has(item.key)));
}

/** Probe every source for the top bar. A change goes on the activity list only. */
async function checkSources() {
  const list = listConnectors().filter((source) => source.id !== "vm" && !/amaara|amara/i.test(source.name || ""));
  const results = await Promise.all(
    list.map(async (source) => {
      const result = await probeConnector(source.id);
      // Keep the top-bar count in step with the last live probe.
      source.status = result.status;
      source.note = result.detail;
      source.lastTest = new Date().toISOString();
      return { name: source.name, status: result.status };
    }),
  );
  const down = results.filter((source) => source.status !== "ok").map((source) => `${source.name}: ${source.status}`).sort();
  const signature = down.join(", ");
  if (state().sources === signature) return;
  state().sources = signature;
  if (down.length) recordHistory({ kind: "source", title: "Sources need attention", detail: signature, href: "/settings?tab=integration" });
}

function check() {
  const current = state();
  // A slow check is not started a second time.
  if (!current.waiting) {
    current.waiting = true;
    void checkProblems()
      .catch((err) => console.warn("problems not checked:", err instanceof Error ? err.message : err))
      .finally(() => (current.waiting = false));
  }
  void checkSources().catch(() => undefined);
}

/** Start the 3-minute check once per process. */
export function startHealthWatch() {
  const current = state();
  if (current.timer && current.version === WATCH_VERSION) return;
  if (current.timer) clearInterval(current.timer);
  current.version = WATCH_VERSION;
  current.timer = setInterval(check, 3 * 60 * 1000);
  check();
}
