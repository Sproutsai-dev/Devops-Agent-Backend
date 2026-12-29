/**
 * What each Azure resource was used for over the window, from Azure Monitor platform metrics (hourly).
 * Azure keeps these for 93 days for every resource, so they reach back further than the console's own Grafana.
 * A metric that is missing, refused or shorter than the window is reported as that, never filled in.
 */
import { pool, type ArmReader } from "./arm";
import type { Period } from "./period";

export const METRIC_RETENTION_DAYS = 93;
const HOUR = 3600_000;
const DAY = 24 * HOUR;
const CHUNK_DAYS = 30;
/** How far back "recent" reaches: a burst weeks ago says nothing about today. */
export const RECENT_DAYS = 14;

type Agg = "average" | "total" | "count";
export type Stat = {
  metric: string;
  unit: string;
  agg: Agg;
  /** Mean of the hourly averages (average metrics only). */
  avg: number | null;
  /** 95th percentile of the hourly averages. */
  p95: number | null;
  /** 5th percentile, for metrics where low is busy (free memory). */
  p05: number | null;
  /** Highest one-minute sample inside any hour. */
  max: number | null;
  min: number | null;
  /** Sum over the window (total and count metrics only). */
  sum: number | null;
  /** Mean per day over the last RECENT_DAYS of the window (total and count metrics only); null when part of those days could not be read. */
  recent: number | null;
  /** Sum per day, by date (total and count metrics only). A day without any value is not in it. */
  daily: Record<string, number>;
  busiest: { date: string; sum: number } | null;
  first: number | null;
  last: number | null;
  /** Hours that had a value. */
  hours: number;
};
export type Usage = {
  /** expired: the whole period is older than Azure keeps usage. */
  state: "measured" | "empty" | "none" | "failed" | "expired";
  note: string;
  stats: Record<string, Stat>;
  /** Days with at least one hourly value for the main metric. */
  days: number;
};
type Point = { timeStamp: string; average?: number; maximum?: number; minimum?: number; total?: number; count?: number };
type MetricAnswer = { value?: { name?: { value?: string }; unit?: string; errorCode?: string; timeseries?: { metadatavalues?: { name?: { value?: string }; value?: string }[]; data?: Point[] }[] }[] };
const hasPoints = (data: MetricAnswer) => (data.value || []).some((item) => (item.timeseries || []).some((series) => series.data?.length));
type Definition = {
  id?: string;
  name?: { value?: string };
  unit?: string;
  primaryAggregationType?: string;
  supportedAggregationTypes?: string[];
  metricAvailabilities?: { timeGrain?: string }[];
};

/** The metrics that say how much a resource is used, by type. The first is the one its coverage is judged by. */
const WANTED: Record<string, [string, Agg][]> = {
  "microsoft.compute/virtualmachines": [
    ["Percentage CPU", "average"],
    ["Available Memory Bytes", "average"],
    ["Available Memory Percentage", "average"],
    ["Network In Total", "total"],
    ["Network Out Total", "total"],
    ["Disk Read Bytes", "total"],
    ["Disk Write Bytes", "total"],
    ["Disk Read Operations/Sec", "average"],
    ["Disk Write Operations/Sec", "average"],
    ["VM Uncached IOPS Consumed Percentage", "average"],
    ["VM Uncached Bandwidth Consumed Percentage", "average"],
    ["CPU Credits Remaining", "average"],
  ],
  "microsoft.compute/disks": [
    ["Composite Disk Read Operations/sec", "average"],
    ["Composite Disk Write Operations/sec", "average"],
    ["Composite Disk Read Bytes/sec", "average"],
    ["Composite Disk Write Bytes/sec", "average"],
  ],
  "microsoft.storage/storageaccounts": [
    ["UsedCapacity", "average"],
    ["Transactions", "total"],
    ["Ingress", "total"],
    ["Egress", "total"],
  ],
  "microsoft.keyvault/vaults": [
    ["ServiceApiHit", "count"],
    ["ServiceApiLatency", "average"],
    ["Availability", "average"],
  ],
  "microsoft.containerregistry/registries": [
    ["StorageUsed", "average"],
    ["TotalPullCount", "total"],
    ["TotalPushCount", "total"],
  ],
  "microsoft.network/publicipaddresses": [
    ["ByteCount", "total"],
    ["PacketCount", "total"],
  ],
  "microsoft.network/networkinterfaces": [
    ["BytesSentRate", "total"],
    ["BytesReceivedRate", "total"],
  ],
};

/** The value 95% of the samples stay at or under (nearest rank). */
export function percentile(values: number[], q: number): number | null {
  if (!values.length) return null;
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.max(0, Math.ceil(q * sorted.length) - 1)];
}

/** `window` is the time asked for, in ms; `recent` is only worked out when it is given. */
export function summarise(metric: string, unit: string, agg: Agg, points: Point[], window?: { from: number; to: number }): Stat {
  // Two chunks share their edge, so a timestamp is counted once.
  const byTime = new Map<string, Point>();
  for (const point of points) if (typeof point[agg] === "number") byTime.set(point.timeStamp, point);
  const rows = [...byTime.values()].sort((a, b) => a.timeStamp.localeCompare(b.timeStamp));
  const values = rows.map((row) => row[agg] as number);
  const sum = values.reduce((a, b) => a + b, 0);
  const have = values.length > 0;
  const peaks = rows.map((row) => row.maximum).filter((v): v is number => typeof v === "number");
  // Azure sometimes records a zero minimum in an hour that was nowhere near zero (free memory, mostly). Real lows stay.
  const lows = rows.filter((row) => !(row.minimum === 0 && (row.average ?? 0) > 0)).map((row) => row.minimum).filter((v): v is number => typeof v === "number");
  const level = agg === "average";
  const daily: Record<string, number> = {};
  if (!level) for (const row of rows) daily[row.timeStamp.slice(0, 10)] = (daily[row.timeStamp.slice(0, 10)] || 0) + (row[agg] as number);
  const busiest = Object.entries(daily).reduce<Stat["busiest"]>((best, [date, total]) => (total > (best?.sum ?? 0) ? { date, sum: total } : best), null);
  let recent: number | null = null;
  if (!level && have && window) {
    const start = Math.max(window.from, window.to - RECENT_DAYS * DAY);
    const late = rows.filter((row) => Date.parse(row.timeStamp) >= start && Date.parse(row.timeStamp) < window.to);
    recent = late.reduce((total, row) => total + (row[agg] as number), 0) / Math.max(1, (window.to - start) / DAY);
  }
  return {
    metric,
    unit,
    agg,
    avg: level && have ? sum / values.length : null,
    p95: level ? percentile(values, 0.95) : null,
    p05: level ? percentile(values, 0.05) : null,
    max: level && have ? peaks.reduce((a, b) => Math.max(a, b), Math.max(...values)) : null,
    min: level && have ? lows.reduce((a, b) => Math.min(a, b), Math.min(...values)) : null,
    sum: !level && have ? sum : null,
    recent,
    daily,
    busiest,
    first: have ? values[0] : null,
    last: have ? values[values.length - 1] : null,
    hours: values.length,
  };
}

function spans(from: number, to: number) {
  const out: string[] = [];
  for (let at = from; at < to; at += CHUNK_DAYS * DAY) {
    const end = Math.min(to, at + CHUNK_DAYS * DAY);
    out.push(`${new Date(at).toISOString().slice(0, 19)}Z/${new Date(end).toISOString().slice(0, 19)}Z`);
  }
  return out;
}

/** The hours of the period that Azure still keeps, up to the last full hour. Null when it keeps none of them any more. */
export function metricWindow(period: Pick<Period, "start" | "end">, now: number): { from: number; to: number } | null {
  const oldest = Math.floor(now / DAY) * DAY - (METRIC_RETENTION_DAYS - 1) * DAY;
  if (period.end <= oldest) return null;
  return { from: Math.max(period.start, oldest), to: Math.min(period.end, Math.floor(now / HOUR) * HOUR) };
}

export async function readUsage(arm: ArmReader, resource: { id: string; type: string }, window: { from: number; to: number }): Promise<Usage> {
  const blank = (state: Usage["state"], note: string): Usage => ({ state, note, stats: {}, days: 0 });
  const listed = await arm.get<{ value?: Definition[] }>(`${resource.id}/providers/Microsoft.Insights/metricDefinitions?api-version=2024-02-01`, (data) => Boolean(data.value?.length));
  if (!listed.ok) {
    // Types without platform metrics (a virtual network's rules, an SSH key) answer 400 or 404 here.
    return [400, 404].includes(listed.status) ? blank("none", "Azure publishes no usage metrics for this type") : blank("failed", listed.error);
  }
  const known = new Map((listed.data.value || []).filter((d) => d.name?.value).map((d) => [d.name!.value!.toLowerCase(), d]));
  if (!known.size) {
    // Every VM, disk, storage account, vault, registry and address has metrics, so an empty list means they were hidden.
    return WANTED[resource.type.toLowerCase()]
      ? blank("failed", "Azure listed no metrics for it, although this type has them: the signed-in identity probably cannot read monitoring (the Monitoring Reader role)")
      : blank("none", "Azure listed no usage metrics for it");
  }
  const hourly = (d: Definition) => !d.metricAvailabilities?.length || d.metricAvailabilities.some((item) => item.timeGrain === "PT1H");
  let wanted: [string, Agg][] = (WANTED[resource.type.toLowerCase()] || []).filter(([name]) => known.has(name.toLowerCase()) && hourly(known.get(name.toLowerCase())!));
  if (!WANTED[resource.type.toLowerCase()]) {
    wanted = [...known.values()]
      .filter((d) => hourly(d) && /^(average|total|count)$/i.test(d.primaryAggregationType || ""))
      .slice(0, 8)
      .map((d) => [d.name!.value!, d.primaryAggregationType!.toLowerCase() as Agg]);
  }
  if (!wanted.length) return blank("none", "Azure publishes no hourly usage metrics for this resource");

  const { from, to } = window;
  if (to <= from) return blank("empty", "No full hour of the period has passed yet");
  const points = new Map<string, Point[]>(wanted.map(([name]) => [name, []]));
  const units = new Map<string, string>();
  const failures: string[] = [];
  let recentRead = true;
  const names = encodeURIComponent(wanted.map(([name]) => name).join(","));
  const chunks = spans(from, to);
  for (const span of chunks) {
    const read = await arm.get<MetricAnswer>(
      `${resource.id}/providers/Microsoft.Insights/metrics?api-version=2024-02-01&metricnames=${names}&aggregation=Average,Maximum,Minimum,Total,Count&interval=PT1H&timespan=${encodeURIComponent(span)}`,
      hasPoints,
    );
    if (!read.ok) {
      failures.push(read.error);
      if (Date.parse(span.split("/")[1]) > to - RECENT_DAYS * DAY) recentRead = false;
      continue;
    }
    for (const item of read.data.value || []) {
      const name = wanted.find(([want]) => want.toLowerCase() === (item.name?.value || "").toLowerCase())?.[0];
      if (!name) continue;
      units.set(name, item.unit || "");
      for (const series of item.timeseries || []) points.get(name)!.push(...(series.data || []));
    }
  }
  if (failures.length === chunks.length) return blank("failed", failures[0]);
  const stats: Record<string, Stat> = {};
  for (const [name, agg] of wanted) {
    const stat = summarise(name, units.get(name) || "", agg, points.get(name) || [], recentRead ? { from, to } : undefined);
    if (stat.hours) stats[name] = stat;
  }
  const hours = Math.max(0, ...Object.values(stats).map((stat) => stat.hours));
  const main = stats[wanted[0][0]]?.hours ?? hours;
  const partial = failures.length ? `${failures.length} of ${chunks.length} parts of the window could not be read (${failures[0]}), so totals cover less than the window` : "";
  if (!hours) return { ...blank("empty", partial || "Azure returned no usage values for this window") };
  return { state: "measured", note: partial, stats, days: Math.round((main / 24) * 10) / 10 };
}

export type BlobTiers = { tiers: Record<string, number>; note: string };

/** Bytes per access tier now, from the blob service of a storage account. */
export async function readBlobTiers(arm: ArmReader, id: string, now: number): Promise<BlobTiers> {
  const to = Math.floor(now / HOUR) * HOUR;
  const span = `${new Date(to - 3 * DAY).toISOString().slice(0, 19)}Z/${new Date(to).toISOString().slice(0, 19)}Z`;
  const read = await arm.get<MetricAnswer>(
    `${id}/blobServices/default/providers/Microsoft.Insights/metrics?api-version=2024-02-01&metricnames=BlobCapacity&aggregation=Average&interval=PT1H&timespan=${encodeURIComponent(span)}&$filter=${encodeURIComponent("BlobType eq '*' and Tier eq '*'")}`,
    hasPoints,
  );
  if (!read.ok) return { tiers: {}, note: read.error };
  const tiers: Record<string, number> = {};
  for (const item of read.data.value || []) {
    for (const series of item.timeseries || []) {
      const tier = series.metadatavalues?.find((meta) => (meta.name?.value || "").toLowerCase() === "tier")?.value || "Untiered";
      const latest = [...(series.data || [])].reverse().find((point) => typeof point.average === "number")?.average;
      if (latest) tiers[tier] = (tiers[tier] || 0) + latest;
    }
  }
  return { tiers, note: "" };
}

export async function readAllUsage(
  arm: ArmReader,
  resources: { id: string; type: string }[],
  window: { from: number; to: number },
  onDone?: (done: number, total: number) => void,
): Promise<Map<string, Usage>> {
  const out = new Map<string, Usage>();
  let done = 0;
  await pool(resources, 8, async (resource) => {
    let usage: Usage;
    try {
      usage = await readUsage(arm, resource, window);
    } catch (err) {
      usage = { state: "failed", note: err instanceof Error ? err.message : String(err), stats: {}, days: 0 };
    }
    out.set(resource.id.toLowerCase(), usage);
    done += 1;
    onDone?.(done, resources.length);
  });
  return out;
}
