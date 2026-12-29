import { liveHealth, probeConnector } from "./connectors/live";
import { justDeployed, listConnectors, recordAlert, recordHistory } from "./engine/runtime";
import { healthNews } from "./health-classify";
import { noticeCopy } from "./notice-templates";
import { notifyAdminsOfSources, notifyTeamOfUnhealthy } from "./mail";

const WATCH_VERSION = 4;

type WatchState = {
  timer?: ReturnType<typeof setInterval>;
  version?: number;
  last: Record<string, string>;
  /** The bad status each service was last mailed about. */
  mailed?: Record<string, string>;
  sources?: string;
  /** The last notice about each service, so its mail names it. */
  notices?: Record<string, string>;
};

const watch = globalThis as { __opsHealthWatch?: WatchState };

function state(): WatchState {
  if (!watch.__opsHealthWatch) watch.__opsHealthWatch = { last: {} };
  return watch.__opsHealthWatch;
}

/** One pass: refresh the board, then mail and notify only when a measured service is not healthy. */
async function checkHealthAndAlert() {
  const board = await liveHealth();
  const seen = new Set<string>();
  for (const service of board.services) {
    seen.add(service.name);
    const previous = state().last[service.name];
    state().last[service.name] = service.status;
    // Unmonitored means the secret or scrape is missing. That is not an outage.
    if (service.status !== "degraded" && service.status !== "down") continue;
    if (previous === service.status) continue;
    const copy = noticeCopy("health", { service: service.name, status: service.status }, `/health?service=${encodeURIComponent(service.name)}`);
    (state().notices ||= {})[service.name] = recordAlert(copy.title, copy.body, { summary: copy.summary, kind: copy.kind, href: copy.href });
  }
  // A service that recovered can alert again the next time it fails.
  for (const name of Object.keys(state().last)) {
    if (!seen.has(name)) delete state().last[name];
  }
  const news = healthNews(board.services, (state().mailed ||= {}), justDeployed());
  await notifyTeamOfUnhealthy(news, news.map((item) => state().notices?.[item.name] || "").filter(Boolean)).catch(() => undefined);
}

/** Probe every source. Mail and notify only when the not-connected set changes. */
async function checkSourcesAndAlert() {
  const list = listConnectors().filter((source) => source.id !== "vm" && !/amaara|amara/i.test(source.name || ""));
  const results = await Promise.all(
    list.map(async (source) => {
      const result = await probeConnector(source.id);
      // Keep the top-bar count in step with the last live probe.
      source.status = result.status;
      source.note = result.detail;
      source.lastTest = new Date().toISOString();
      return { name: source.name, status: result.status, detail: result.detail };
    }),
  );
  const down = results.filter((source) => source.status !== "ok");
  const signature = down
    .map((source) => `${source.name}:${source.status}`)
    .sort()
    .join("|");
  if (!down.length || state().sources === signature) {
    if (!down.length) state().sources = "";
    return;
  }
  state().sources = signature;
  const lines = down.map((source) => `${source.name} is ${source.status}. ${source.detail}`).join("\n");
  const copy = noticeCopy("source", { count: String(down.length), total: String(results.length), lines });
  const noticeId = recordAlert(copy.title, copy.body, { summary: copy.summary, kind: copy.kind, href: copy.href });
  recordHistory({
    kind: "source",
    title: copy.summary,
    detail: down.map((source) => `${source.name}: ${source.status}`).join(", "),
    href: "/settings?tab=integration",
  });
  await notifyAdminsOfSources(down, results.length, noticeId).catch(() => undefined);
}

/** Start the 3-minute health check and source probe once per process. */
export function startHealthWatch() {
  const current = state();
  if (current.timer && current.version === WATCH_VERSION) return;
  if (current.timer) clearInterval(current.timer);
  current.version = WATCH_VERSION;
  current.timer = setInterval(() => {
    void checkHealthAndAlert().catch(() => undefined);
    void checkSourcesAndAlert().catch(() => undefined);
  }, 3 * 60 * 1000);
  void checkHealthAndAlert().catch(() => undefined);
  void checkSourcesAndAlert().catch(() => undefined);
}
