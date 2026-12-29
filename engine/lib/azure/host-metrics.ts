/** Host CPU, memory and disk from the console's own node exporter, and which VM each host is. */

export type HostVm = { id: string; name: string; privateIps: string; publicIps: string };
export type HostUsage = {
  instance: string;
  host: string;
  cpuAvg?: number;
  cpuP95?: number;
  cpuMax?: number;
  memAvg?: number;
  memP95?: number;
  memMax?: number;
  cpus?: number;
  memGb?: number;
  diskGb?: number;
  diskFreeGb?: number;
  days?: number;
};

const norm = (value: string) => value.toLowerCase().replace(/:\d+$/, "").replace(/[^a-z0-9]/g, "");

type Series = { data?: { result?: { metric: Record<string, string>; value?: [number, string] }[] } };

async function promQuery(expr: string): Promise<{ rows: { instance: string; value: number; metric: Record<string, string> }[]; source: string }> {
  const live = await import("../connectors/live");
  const attempts: [string, () => Promise<Series>][] = [
    ["Grafana", () => live.queryGrafanaSeries(expr, 60000)],
    ["Prometheus", () => live.queryPrometheus(expr, 60000)],
  ];
  let lastError = "";
  for (const [source, run] of attempts) {
    try {
      const body = await run();
      const rows = (body.data?.result || [])
        .map((row) => ({ instance: row.metric.instance || "", value: Number(row.value?.[1]), metric: row.metric }))
        .filter((row) => row.instance && Number.isFinite(row.value));
      return { rows, source };
    } catch (err) {
      lastError = err instanceof Error ? err.message : String(err);
    }
  }
  throw new Error(lastError || "No metrics source answered");
}

/** Host usage over `days` days that ended `hoursAgo` hours ago (0: they end now). */
export async function hostUsage(days: number, hoursAgo = 0): Promise<{ usage: HostUsage[]; source: string; note: string }> {
  const cpu = `(100 - avg by (instance) (rate(node_cpu_seconds_total{mode="idle"}[5m])) * 100)`;
  const mem = `((1 - (node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)) * 100)`;
  const win = `[${days}d:1h]${hoursAgo > 0 ? ` offset ${Math.round(hoursAgo)}h` : ""}`;
  const queries: Record<string, string> = {
    cpuAvg: `avg_over_time(${cpu}${win})`,
    cpuP95: `quantile_over_time(0.95, ${cpu}${win})`,
    cpuMax: `max_over_time(${cpu}${win})`,
    memAvg: `avg by (instance) (avg_over_time(${mem}${win}))`,
    memP95: `max by (instance) (quantile_over_time(0.95, ${mem}${win}))`,
    memMax: `max by (instance) (max_over_time(${mem}${win}))`,
    cpus: `count by (instance) (node_cpu_seconds_total{mode="idle"})`,
    memGb: `max by (instance) (node_memory_MemTotal_bytes) / 1073741824`,
    diskGb: `sum by (instance) (max by (instance, device) (node_filesystem_size_bytes{fstype=~"ext[234]|xfs|btrfs"})) / 1073741824`,
    diskFreeGb: `sum by (instance) (max by (instance, device) (node_filesystem_avail_bytes{fstype=~"ext[234]|xfs|btrfs"})) / 1073741824`,
    days: `max by (instance) ((time() - ${Math.round(hoursAgo) * 3600} - min_over_time(timestamp(node_memory_MemTotal_bytes)${win})) / 86400)`,
  };
  const byInstance = new Map<string, HostUsage>();
  let source = "";
  const errors: string[] = [];
  await Promise.all(
    Object.entries(queries).map(async ([key, expr]) => {
      try {
        const result = await promQuery(expr);
        source = source || result.source;
        for (const row of result.rows) {
          const item = byInstance.get(row.instance) || { instance: row.instance, host: row.instance.replace(/:\d+$/, "") };
          (item as Record<string, unknown>)[key] = row.value;
          byInstance.set(row.instance, item);
        }
      } catch (err) {
        errors.push(`${key}: ${err instanceof Error ? err.message : String(err)}`);
      }
    }),
  );
  // Host names behind IP:port instances.
  try {
    const names = await promQuery(`max by (instance, nodename) (node_uname_info)`);
    for (const row of names.rows) {
      const item = byInstance.get(row.instance);
      // node-exporter in a container reports the container id (e.g. 1db24821e85b) as nodename; keep the instance label then.
      const nodename = row.metric.nodename || "";
      if (item && nodename && !/^[0-9a-f]{12,64}$/i.test(nodename)) item.host = nodename;
    }
  } catch {
    // The instance label is used as the host name.
  }
  const note = errors.length === Object.keys(queries).length ? `Metrics could not be read: ${errors[0]}` : "";
  return { usage: [...byInstance.values()], source, note };
}

// Words that name the kind of machine rather than which one: "Sprouts-Prod-App-Server" and the
// Prometheus instance "sprouts-prod-vm" both reduce to {sprouts, prod}.
const FILLER = new Set(["vm", "app", "server", "srv", "host", "node", "machine", "instance", "azure"]);
const coreTokens = (value: string) =>
  value
    .toLowerCase()
    .replace(/:\d+$/, "")
    .split(/[^a-z0-9]+/)
    .filter((t) => t && !FILLER.has(t));
const sameTokens = (a: string[], b: string[]) => a.length > 0 && a.length === b.length && a.every((t) => b.includes(t));

/** Pairs each VM with at most one metrics instance, and each instance with at most one VM. */
export function matchUsage(vms: HostVm[], usage: HostUsage[]): Map<string, HostUsage> {
  const out = new Map<string, HostUsage>();
  const taken = new Set<string>();
  const ipsOf = (vm: HostVm) => `${vm.privateIps},${vm.publicIps}`.split(/[,\s]+/).filter(Boolean);
  // Private IPs repeat across separate VNets (two VMs here are both 172.16.0.4), so an IP only counts when one VM has it.
  const ipCount = new Map<string, number>();
  for (const vm of vms) for (const ip of ipsOf(vm)) ipCount.set(ip, (ipCount.get(ip) || 0) + 1);
  const rules: ((vm: HostVm, u: HostUsage) => boolean)[] = [
    (vm, u) => ipsOf(vm).some((ip) => ipCount.get(ip) === 1 && ip === u.instance.replace(/:\d+$/, "")),
    (vm, u) => norm(u.host) === norm(vm.name) || norm(u.instance) === norm(vm.name),
    (vm, u) => sameTokens(coreTokens(vm.name), coreTokens(u.instance)) || sameTokens(coreTokens(vm.name), coreTokens(u.host)),
  ];
  for (const rule of rules) {
    for (const vm of vms) {
      if (out.has(vm.id)) continue;
      const hits = usage.filter((u) => !taken.has(u.instance) && rule(vm, u));
      if (hits.length === 1) {
        out.set(vm.id, hits[0]);
        taken.add(hits[0].instance);
      }
    }
  }
  return out;
}
