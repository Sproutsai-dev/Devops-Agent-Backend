/**
 * Azure cost and usage report. It reads every resource in the subscription, its Azure Monitor metrics over the period
 * asked for (CPU, memory, storage, traffic, calls), what each one cost per day, and list prices, and only then writes the report.
 * Every figure comes from Azure or the console's own host metrics. One that could not be read is listed as missing.
 * Nothing here changes Azure: see arm.ts, which only sends reads.
 */
import { renderPdf, type PdfBlock } from "../pdf-report";
import { put } from "../db";
import { consoleReader, pool, type ArmReader, type Read } from "./arm";
import { estimateNext, readCosts, weekly, type CostData } from "./cost-data";
import { hostUsage, matchUsage, type HostUsage } from "./host-metrics";
import { daysText, isoDay, reviewPeriod } from "./period";
import { makePrices, type Prices } from "./prices";
import { METRIC_RETENTION_DAYS, RECENT_DAYS, metricWindow, readAllUsage, readBlobTiers, type BlobTiers, type Usage } from "./usage";

const HOURS_PER_MONTH = 730;
const GB = 1024 ** 3;
/** Fewer measured days than this and no smaller size, idle VM or reservation is recommended, however short the period is. */
const SIZING_DAYS = 14;

type ArmItem = { id: string; name: string; type?: string; location?: string; kind?: string; sku?: { name?: string; tier?: string }; createdTime?: string; properties?: Record<string, unknown> };
type VmItem = ArmItem & {
  properties?: {
    hardwareProfile?: { vmSize?: string };
    storageProfile?: { osDisk?: { osType?: string }; dataDisks?: unknown[] };
    networkProfile?: { networkInterfaces?: { id?: string }[] };
    instanceView?: { statuses?: { code?: string }[] };
  };
};
type DiskItem = ArmItem & { managedBy?: string; properties?: { diskSizeGB?: number; diskState?: string; tier?: string; timeCreated?: string } };
type NicItem = ArmItem & { properties?: { ipConfigurations?: { properties?: { privateIPAddress?: string; publicIPAddress?: { id?: string } } }[] } };
type IpItem = ArmItem & { properties?: { ipAddress?: string; ipConfiguration?: { id?: string }; natGateway?: { id?: string } } };
type StorageItem = ArmItem & { properties?: { accessTier?: string; isHnsEnabled?: boolean } };
type SizeItem = { id?: string; name: string; numberOfCores: number; memoryInMB: number; maxDataDiskCount: number };

export type Finding = {
  area: string;
  target: string;
  action: string;
  evidence: string;
  monthly: number | null;
  /** The most it could save a month, when that depends on a decision or on something Azure does not tell. Never part of the total. */
  upTo?: number | null;
  /** now: saved as soon as it is done. reservation: only once the reservation is exchanged or ends. */
  when?: "now" | "reservation";
};
export type ReviewDeps = {
  arm?: ArmReader;
  hosts?: (days: number, hoursAgo: number) => Promise<{ usage: HostUsage[]; source: string; note: string }>;
  prices?: (currency: string) => Prices;
  now?: number;
};

const TYPE_LABEL: Record<string, string> = {
  "microsoft.compute/virtualmachines": "Virtual machine",
  "microsoft.compute/disks": "Managed disk",
  "microsoft.compute/snapshots": "Disk snapshot",
  "microsoft.storage/storageaccounts": "Storage account",
  "microsoft.keyvault/vaults": "Key vault",
  "microsoft.containerregistry/registries": "Container registry",
  "microsoft.network/publicipaddresses": "Public IP",
  "microsoft.network/networkinterfaces": "Network interface",
  "microsoft.network/networksecuritygroups": "Network security group",
  "microsoft.network/virtualnetworks": "Virtual network",
};
/** The order the report walks through the resource types. Types not named here follow, dearest first. */
const TYPE_ORDER = ["microsoft.compute/virtualmachines", "microsoft.compute/disks", "microsoft.compute/snapshots", "microsoft.storage/storageaccounts", "microsoft.containerregistry/registries", "microsoft.keyvault/vaults", "microsoft.network/publicipaddresses"];

const typeOf = (id: string) => {
  const parts = (id.toLowerCase().split("/providers/").pop() || "").split("/");
  return parts.length >= 2 ? `${parts[0]}/${parts.slice(1).filter((_, i) => i % 2 === 0).join("/")}` : "subscription";
};
const nameOf = (id: string) => id.split("/").filter(Boolean).pop() || id;
const groupOf = (id: string) => id.match(/\/resourcegroups\/([^/]+)/i)?.[1] || "";
export const typeLabel = (type: string) => {
  const known = TYPE_LABEL[type.toLowerCase()];
  if (known) return known;
  const words = (type.split("/").pop() || type).replace(/([a-z])([A-Z])/g, "$1 $2").toLowerCase();
  return words.charAt(0).toUpperCase() + words.slice(1);
};

const money = (value: number | null | undefined, currency: string) =>
  value == null || !Number.isFinite(value) ? "n/a" : `${currency} ${value.toLocaleString("en-US", { maximumFractionDigits: Math.abs(value) < 100 ? 2 : 0 })}`;
const pct = (value?: number | null) => (value == null || !Number.isFinite(value) ? "n/a" : `${value.toFixed(1)}%`);
const round = (value: number | null | undefined, digits = 1) => (value == null || !Number.isFinite(value) ? null : Number(value.toFixed(digits)));
const size = (bytes: number | null | undefined) => {
  if (bytes == null || !Number.isFinite(bytes)) return "n/a";
  const units = ["B", "KB", "MB", "GB", "TB", "PB"];
  let value = bytes;
  let at = 0;
  while (value >= 1024 && at < units.length - 1) {
    value /= 1024;
    at += 1;
  }
  return `${value.toFixed(at && value < 100 ? 1 : 0)} ${units[at]}`;
};
const count = (value: number | null | undefined) => {
  if (value == null || !Number.isFinite(value)) return "n/a";
  if (value >= 1e9) return `${(value / 1e9).toFixed(1)} billion`;
  if (value >= 1e6) return `${(value / 1e6).toFixed(1)} million`;
  return Math.round(value).toLocaleString("en-US");
};
/** Rounded as the usage reader does, so a day short of a few minutes still counts. */
const tenth = (value: number) => Math.round(value * 10) / 10;
const plus = (a: number | null | undefined, b: number | null | undefined) => (a == null && b == null ? null : (a || 0) + (b || 0));

/** One size down in the same family: Standard_D4s_v3 -> Standard_D2s_v3. */
export function smallerSize(vmSize: string) {
  const match = vmSize.match(/^(Standard_[A-Za-z]+)(\d+)(.*)$/);
  if (!match) return "";
  const cores = Number(match[2]);
  if (cores <= 1) return "";
  const next = cores >= 4 ? cores / 2 : cores - 1;
  return Number.isInteger(next) ? `${match[1]}${next}${match[3]}` : "";
}

/** What Azure bills a Premium disk as, from its size: 1024 GB is a P30. */
export function diskTier(sizeGb: number) {
  const steps: [number, number][] = [[4, 1], [8, 2], [16, 3], [32, 4], [64, 6], [128, 10], [256, 15], [512, 20], [1024, 30], [2048, 40], [4096, 50], [8192, 60], [16384, 70], [32767, 80]];
  return steps.find(([limit]) => sizeGb <= limit)?.[1] ?? null;
}

type VmUse = {
  cpuAvg: number | null;
  cpuP95: number | null;
  cpuMax: number | null;
  memAvg: number | null;
  memP95: number | null;
  memMax: number | null;
  /** Hours the VM reported CPU, which is the time it was switched on. */
  hours: number | null;
  days: number | null;
  cpuSource: string;
  memSource: string;
  memDays: number | null;
};

/** CPU and memory of a VM. Azure Monitor first, as it covers the window; the console's host metrics where Azure has none. */
export function vmUse(usage: Usage | undefined, host: HostUsage | undefined, memoryGb: number | null, hostSource: string): VmUse {
  const cpu = usage?.stats["Percentage CPU"];
  const freePct = usage?.stats["Available Memory Percentage"];
  const freeBytes = usage?.stats["Available Memory Bytes"];
  const total = (memoryGb ?? host?.memGb ?? 0) * GB;
  const used = (free: number | null | undefined, of: number) => (free == null || !of ? null : Math.max(0, Math.min(100, (1 - free / of) * 100)));
  const out: VmUse = {
    cpuAvg: null, cpuP95: null, cpuMax: null, memAvg: null, memP95: null, memMax: null, hours: null, days: null, cpuSource: "", memSource: "", memDays: null,
  };
  if (cpu) {
    Object.assign(out, { cpuAvg: cpu.avg, cpuP95: cpu.p95, cpuMax: cpu.max, hours: cpu.hours, days: cpu.hours / 24, cpuSource: "Azure Monitor" });
  } else if (host?.cpuP95 != null) {
    Object.assign(out, { cpuAvg: host.cpuAvg ?? null, cpuP95: host.cpuP95, cpuMax: host.cpuMax ?? null, days: host.days ?? null, cpuSource: hostSource });
  }
  const free = freePct || (freeBytes && total ? freeBytes : undefined);
  if (free) {
    const of = free === freePct ? 100 : total;
    // Memory is busiest when the least is free, so the 95th percentile used is the 5th percentile free.
    Object.assign(out, { memAvg: used(free.avg, of), memP95: used(free.p05, of), memMax: used(free.min, of), memSource: "Azure Monitor", memDays: free.hours / 24 });
  } else if (host?.memP95 != null) {
    Object.assign(out, { memAvg: host.memAvg ?? null, memP95: host.memP95, memMax: host.memMax ?? null, memSource: hostSource, memDays: host.days ?? null });
  }
  return out;
}

/** The latest day a storage account was really used. Azure's own checks and a look in the portal make a few calls on an idle one. */
export function lastUsed(usage: Usage | undefined): string | null {
  const { Transactions, Ingress, Egress } = usage?.stats || {};
  const days = new Set([Transactions, Ingress, Egress].flatMap((stat) => Object.keys(stat?.daily || {})));
  return [...days].filter((day) => (Transactions?.daily[day] || 0) >= 25 || (Ingress?.daily[day] || 0) + (Egress?.daily[day] || 0) >= 1024 ** 2).sort().pop() || null;
}

function usageText(type: string, usage: Usage | undefined, days: number, extra: string[] = [], recentDays = RECENT_DAYS, past = false): string[] {
  const holds = past ? "held" : "holds";
  const end = past ? " at the end" : "";
  const s = usage?.stats || {};
  const parts: string[] = [];
  switch (type) {
    case "microsoft.compute/virtualmachines":
      if (s["Network In Total"] || s["Network Out Total"]) parts.push(`network ${size(s["Network In Total"]?.sum)} in, ${size(s["Network Out Total"]?.sum)} out`);
      if (s["Disk Read Bytes"] || s["Disk Write Bytes"]) parts.push(`disk ${size(s["Disk Read Bytes"]?.sum)} read, ${size(s["Disk Write Bytes"]?.sum)} written`);
      if (s["VM Uncached IOPS Consumed Percentage"]) parts.push(`disk operations at ${pct(s["VM Uncached IOPS Consumed Percentage"].p95)} of the size's limit (p95)`);
      break;
    case "microsoft.compute/disks": {
      const ops = plus(s["Composite Disk Read Operations/sec"]?.avg, s["Composite Disk Write Operations/sec"]?.avg);
      const peak = plus(s["Composite Disk Read Operations/sec"]?.max, s["Composite Disk Write Operations/sec"]?.max);
      const bytes = plus(s["Composite Disk Read Bytes/sec"]?.avg, s["Composite Disk Write Bytes/sec"]?.avg);
      if (ops != null) parts.push(`${ops.toFixed(1)} operations/s on average, ${peak?.toFixed(0)} at the busiest minutes`);
      if (bytes != null) parts.push(`${size(bytes)}/s on average`);
      break;
    }
    case "microsoft.storage/storageaccounts": {
      const held = s.UsedCapacity;
      if (held) parts.push(`${holds} ${size(held.last)}${end}${held.first != null && held.last != null && Math.abs(held.last - held.first) > held.first * 0.02 ? ` (${size(held.first)} at the start)` : ""}`);
      if (s.Transactions) parts.push(`${count(s.Transactions.sum)} transactions`);
      if (s.Ingress || s.Egress) parts.push(`${size(s.Ingress?.sum)} in, ${size(s.Egress?.sum)} out`);
      if (s.Transactions || s.Ingress || s.Egress) {
        const used = lastUsed(usage);
        parts.push(`${used ? `last used ${used}` : "no day of real use in the window"}${usage?.note ? " (some days could not be read)" : ""}`);
      }
      break;
    }
    case "microsoft.keyvault/vaults":
      if (s.ServiceApiHit) parts.push(`${count(s.ServiceApiHit.sum)} calls (${count((s.ServiceApiHit.sum || 0) / days)} a day)${s.ServiceApiHit.recent != null ? `, ${count(s.ServiceApiHit.recent)} a day over ${past ? "its" : "the"} last ${recentDays} days` : ""}`);
      if (s.ServiceApiLatency) parts.push(`${s.ServiceApiLatency.avg?.toFixed(0)} ms average latency`);
      if (s.Availability) parts.push(`${pct(s.Availability.avg)} available`);
      break;
    case "microsoft.containerregistry/registries":
      if (s.StorageUsed) parts.push(`${holds} ${size(s.StorageUsed.last)}${end}${s.StorageUsed.first != null ? ` (${size(s.StorageUsed.first)} at the start)` : ""}`);
      if (s.TotalPullCount || s.TotalPushCount) parts.push(`${count(s.TotalPullCount?.sum ?? 0)} pulls, ${count(s.TotalPushCount?.sum ?? 0)} pushes`);
      break;
    case "microsoft.network/publicipaddresses":
      if (s.ByteCount) parts.push(`${size(s.ByteCount.sum)} of traffic`);
      break;
    default:
      for (const stat of Object.values(s)) {
        const bytes = /bytes/i.test(stat.unit);
        const value = stat.agg === "average" ? stat.avg : stat.sum;
        parts.push(`${stat.metric}: ${bytes ? size(value) : (value ?? 0).toLocaleString("en-US", { maximumFractionDigits: 2 })}${stat.agg === "average" ? " on average" : " in total"}`);
      }
  }
  return [...extra, ...parts];
}

export async function azureCostReview(
  opts: { days?: number; from?: string; to?: string; group?: string; runId?: string; pdf?: boolean; onProgress?: (update: { summary: string; percent: number }) => void } = {},
  deps: ReviewDeps = {},
) {
  const now = deps.now ?? Date.now();
  const period = reviewPeriod(opts, now);
  if (typeof period === "string") return { ok: false, summary: `The Azure report was not made. ${period}.` };
  const { days, current } = period;
  // Cost and usage are read side by side, so the bar only ever moves forward.
  let reached = 0;
  const tell = (summary: string, percent: number) => {
    reached = Math.max(reached, percent);
    opts.onProgress?.({ summary, percent: reached });
  };
  const missing: string[] = [];
  if (period.note) missing.push(period.note);
  // Azure drops usage after 93 days, so an older period has less of it, or none.
  const window = metricWindow(period, now);
  const windowDays = window ? Math.max(0, window.to - window.from) / 86400_000 : 0;
  const metricDays = window ? Math.max(1, Math.round(windowDays)) : 0;
  const recentDays = Math.min(RECENT_DAYS, Math.max(1, metricDays));

  // ---------------------------------------------------------------- 1. what exists
  tell("Signing in to Azure for reading", 2);
  const arm = deps.arm || (await consoleReader());
  if (!arm.identities.length || !arm.subscription) {
    return {
      ok: false,
      summary: `The Azure report was not made. ${arm.identities.length ? "No Azure subscription is set for the console" : "The console has no working Azure sign-in"}: set the Azure service principal, or sign in with \`az login\` on the machine that runs the console, and ask again.`,
    };
  }
  const sub = `/subscriptions/${arm.subscription}`;
  tell("Listing every resource in the subscription", 5);
  const [resourceRead, vmRead, stateRead, diskRead, nicRead, ipRead, storageRead] = await Promise.all([
    arm.list<ArmItem>(`${sub}/resources?api-version=2021-04-01&$expand=createdTime`),
    arm.list<VmItem>(`${sub}/providers/Microsoft.Compute/virtualMachines?api-version=2024-07-01`),
    arm.list<VmItem>(`${sub}/providers/Microsoft.Compute/virtualMachines?api-version=2024-07-01&statusOnly=true`),
    arm.list<DiskItem>(`${sub}/providers/Microsoft.Compute/disks?api-version=2024-03-02`),
    arm.list<NicItem>(`${sub}/providers/Microsoft.Network/networkInterfaces?api-version=2024-05-01`),
    arm.list<IpItem>(`${sub}/providers/Microsoft.Network/publicIPAddresses?api-version=2024-05-01`),
    arm.list<StorageItem>(`${sub}/providers/Microsoft.Storage/storageAccounts?api-version=2023-05-01`),
  ]);
  const inScope = (id: string) => !opts.group || groupOf(id).toLowerCase() === opts.group.toLowerCase();
  const take = <T extends { id: string }>(read: Read<T[]>, what: string): T[] => {
    if (!read.ok) {
      missing.push(`${what} could not be listed. ${read.error}.`);
      return [];
    }
    return read.data.filter((item) => inScope(item.id));
  };
  const vms = take(vmRead, "Virtual machines");
  const states = new Map(take(stateRead, "VM power states").map((vm) => [vm.id.toLowerCase(), vm]));
  const disks = take(diskRead, "Managed disks");
  const nics = take(nicRead, "Network interfaces");
  const ips = take(ipRead, "Public IPs");
  const storage = take(storageRead, "Storage account settings");
  // The general list can leave out what a detail list shows, so they are joined.
  const everything = new Map<string, { id: string; name: string; type: string; group: string; location: string; sku: string; created: string }>();
  for (const item of [...take(resourceRead, "The resource list"), ...vms, ...disks, ...ips, ...nics, ...storage] as ArmItem[]) {
    const key = item.id.toLowerCase();
    const known = everything.get(key);
    everything.set(key, {
      id: known?.id || item.id,
      name: item.name || nameOf(item.id),
      type: typeOf(item.id),
      group: groupOf(item.id),
      location: item.location || known?.location || "",
      sku: item.sku?.name || known?.sku || "",
      created: (item.createdTime || known?.created || "").slice(0, 10),
    });
  }
  if (!everything.size) {
    return {
      ok: false,
      summary: `Azure returned no resources${opts.group ? ` in resource group ${opts.group}` : ""}, so there is nothing to report. ${missing[0] || "Check the group name and that the signed-in identity can read the subscription."}`,
    };
  }

  // ---------------------------------------------------------------- 2. usage and cost
  const resources = [...everything.values()];
  const costWork = readCosts(arm, period, !opts.group, (label) => tell(label, 10));
  let shown = 0;
  const expired = `Azure keeps usage for ${METRIC_RETENTION_DAYS} days, and this period is older`;
  const usageWork = !window ? Promise.resolve(new Map(resources.map((item): [string, Usage] => [item.id.toLowerCase(), { state: "expired", note: expired, stats: {}, days: 0 }]))) : readAllUsage(arm, resources, window, (done, total) => {
    const percent = 10 + Math.round((done / total) * 60);
    if (percent >= shown + 5 || done === total) {
      shown = percent;
      tell(`Read ${metricDays} day${metricDays === 1 ? "" : "s"} of usage for ${done} of ${total} resources`, percent);
    }
  });
  const hostWork = (deps.hosts || hostUsage)(days, current ? 0 : (now - period.end) / 3600_000).catch((err) => ({ usage: [] as HostUsage[], source: "", note: err instanceof Error ? err.message : String(err) }));
  const tierWork = pool(storage, 6, async (account) => [account.id.toLowerCase(), await readBlobTiers(arm, account.id, now)] as const);
  const locations = [...new Set(vms.map((vm) => (vm.location || "").toLowerCase()).filter(Boolean))];
  const sizeWork = pool(locations, 4, async (region) => [region, await arm.get<{ value?: SizeItem[] }>(`${sub}/providers/Microsoft.Compute/locations/${region}/vmSizes?api-version=2024-07-01`)] as const);
  const [costRead, usage, hosts, tierRows, sizeRows] = await Promise.all([costWork, usageWork, hostWork, tierWork, sizeWork]);
  const tiers = new Map<string, BlobTiers>(tierRows);
  const sizes = new Map<string, Map<string, SizeItem>>();
  for (const [region, read] of sizeRows) {
    if (read.ok) sizes.set(region, new Map((read.data.value || []).map((item) => [item.name.toLowerCase(), item])));
    else missing.push(`VM sizes for ${region} could not be read, so no smaller size is checked there. ${read.error}.`);
  }
  missing.push(...costRead.notes);

  // ---------------------------------------------------------------- 3. cost per resource
  const costs: CostData = costRead;
  const daily = costs.daily?.filter((row) => inScope(row.id)) ?? null;
  const currency = costs.currency || "USD";
  const totalCost = daily ? daily.reduce((sum, row) => sum + row.cost, 0) : null;
  // Today is still being billed, so it is in the total but not in an average.
  const lastFull = isoDay(period.end - (period.today ? 2 : 1) * 86400_000);
  const fullDays = period.today ? days - 1 : days;
  const todayById = new Map<string, number>();
  for (const row of daily || []) if (row.date > lastFull) todayById.set(row.id, (todayById.get(row.id) || 0) + row.cost);
  const monthly = (cost: number, ids: Iterable<string> = todayById.keys()) =>
    fullDays > 0 ? ((cost - [...ids].reduce((sum, id) => sum + (todayById.get(id.toLowerCase()) || 0), 0)) * 30) / fullDays : null;
  // The rate of an old period is not today's rate, so nothing is said about the coming month from it.
  const estimate = daily && current ? estimateNext(daily, lastFull) : null;
  if (period.today) missing.push(`Today (${period.to}) is part of the period, and its cost and usage are still coming in, so the total will rise.`);
  if (!current) missing.push(`The next 30 days were not estimated and savings have no monthly figure, because the period ended on ${daysText(period.to, period.to)} and does not show what is spent now.`);
  else if (daily && !estimate) missing.push("There are fewer than 7 full days of cost in the period, so the next 30 days were not estimated.");
  const costById = new Map<string, number>();
  const serviceById = new Map<string, Map<string, number>>();
  const lastDay = new Map<string, string>();
  const byService = new Map<string, number>();
  for (const row of daily || []) {
    costById.set(row.id, (costById.get(row.id) || 0) + row.cost);
    const services = serviceById.get(row.id) || new Map<string, number>();
    services.set(row.service, (services.get(row.service) || 0) + row.cost);
    serviceById.set(row.id, services);
    byService.set(row.service, (byService.get(row.service) || 0) + row.cost);
    if (row.cost > 0 && row.date > (lastDay.get(row.id) || "")) lastDay.set(row.id, row.date);
  }
  const costOf = (id: string) => (daily ? costById.get(id.toLowerCase()) || 0 : null);
  const nextOf = (id: string) => (estimate ? estimate.byId.get(id.toLowerCase()) || 0 : null);
  const reserved = (id: string) => (costs.pricing || []).some((row) => row.id === id.toLowerCase() && row.cost > 0 && /reservation|savings ?plan/i.test(row.model));
  const metersOf = (id: string) =>
    (costs.meters || []).filter((row) => row.id === id.toLowerCase() && row.cost >= 0.01).sort((a, b) => b.cost - a.cost);

  // ---------------------------------------------------------------- 4. each VM, with its disks and addresses
  const nicById = new Map(nics.map((nic) => [nic.id.toLowerCase(), nic]));
  const ipById = new Map(ips.map((ip) => [ip.id.toLowerCase(), ip]));
  const vmInfo = vms.map((vm) => {
    const configs = (vm.properties?.networkProfile?.networkInterfaces || []).flatMap((ref) => nicById.get((ref.id || "").toLowerCase())?.properties?.ipConfigurations || []);
    const publicIds = configs.map((config) => (config.properties?.publicIPAddress?.id || "").toLowerCase()).filter(Boolean);
    const attached = disks.filter((disk) => (disk.managedBy || "").toLowerCase() === vm.id.toLowerCase());
    const power = (states.get(vm.id.toLowerCase())?.properties?.instanceView?.statuses || []).find((status) => /^powerstate\//i.test(status.code || ""))?.code?.split("/")[1] || "";
    const vmSize = vm.properties?.hardwareProfile?.vmSize || "";
    const region = (vm.location || "").toLowerCase();
    return {
      vm,
      id: vm.id,
      name: vm.name,
      vmSize,
      region,
      power,
      windows: /windows/i.test(vm.properties?.storageProfile?.osDisk?.osType || ""),
      spec: sizes.get(region)?.get(vmSize.toLowerCase()) || null,
      privateIps: configs.map((config) => config.properties?.privateIPAddress || "").filter(Boolean).join(","),
      publicIps: publicIds.map((id) => ipById.get(id)?.properties?.ipAddress || "").filter(Boolean).join(","),
      publicIds,
      disks: attached,
    };
  });
  const matched = matchUsage(vmInfo, hosts.usage);
  const vmRows = vmInfo.map((info) => {
    const host = matched.get(info.id);
    const use = vmUse(usage.get(info.id.toLowerCase()), host, info.spec ? info.spec.memoryInMB / 1024 : null, hosts.source);
    const services = serviceById.get(info.id.toLowerCase()) || new Map<string, number>();
    const compute = daily ? services.get("Virtual Machines") || 0 : null;
    const other = daily ? (costOf(info.id) || 0) - (compute || 0) : null;
    const disk = daily ? info.disks.reduce((sum, item) => sum + (costOf(item.id) || 0), 0) : null;
    const address = daily ? info.publicIds.reduce((sum, id) => sum + (costOf(id) || 0), 0) : null;
    const network = plus(other, address);
    const all = daily ? (compute || 0) + (network || 0) + (disk || 0) : null;
    const next = estimate ? [info.id, ...info.disks.map((item) => item.id), ...info.publicIds].reduce((sum, id) => sum + (nextOf(id) || 0), 0) : null;
    const busyHours = info.spec && use.cpuAvg != null && use.hours ? (use.cpuAvg / 100) * info.spec.numberOfCores * use.hours : null;
    const month = all != null ? monthly(all, [info.id, ...info.disks.map((item) => item.id), ...info.publicIds]) : null;
    // Cost per hour used only means something when cost and usage cover the same days.
    return { ...info, host, use, compute, network, disk, all, next, month, reserved: reserved(info.id), perCpuHour: compute && busyHours && !period.today && windowDays >= days ? compute / busyHours : null };
  });

  // ---------------------------------------------------------------- 5. recommendations
  tell("Working out savings from the usage", 80);
  const prices = (deps.prices || makePrices)(currency);
  const findings: Finding[] = [];
  const exchange =
    now < Date.parse("2027-02-01T00:00:00Z")
      ? "Exchange the reservation for the smaller size, or switch when it ends. Microsoft ends reservation exchanges for VMs on 1 February 2027; one bought before then keeps a single exchange after that date."
      : "A reservation bought before 1 February 2027 has one exchange left; one bought later cannot be exchanged, so switch when it ends.";
  const unsized: string[] = [];
  for (const row of vmRows) {
    const { use, name, vmSize, region, windows, spec, power } = row;
    const target = name;
    if (power === "deallocated" || power === "stopped") {
      const price = await prices.vm(vmSize, region, windows);
      if (power === "stopped") {
        findings.push({
          area: "Compute", target, action: "Deallocate it. A VM that is stopped but not deallocated is still billed for compute.", evidence: 'Its power state is "stopped".',
          monthly: row.reserved ? null : (nextOf(row.id) ?? (current && price.payg != null ? price.payg * HOURS_PER_MONTH : null)), when: "now",
        });
      } else if (row.next) {
        findings.push({
          area: "Compute", target, action: "If it is no longer needed, take a snapshot, then delete the VM with its disks and public IP. They are billed while it is off.",
          evidence: `It is deallocated, and its disks and address still cost about ${money(row.next, currency)} a month.`, monthly: row.next, when: "now",
        });
      }
      continue;
    }
    const measuredDays = use.cpuP95 != null && use.memP95 != null ? tenth(Math.min(use.days ?? 0, use.memDays ?? 0)) : 0;
    // A shorter period still shows a VM that runs short; only from 14 days on does it show one that is too large.
    const sizable = measuredDays >= SIZING_DAYS;
    if (!measuredDays || measuredDays < Math.min(SIZING_DAYS, Math.max(1, Math.floor(windowDays)))) {
      // A period that is too short for every VM is said once, below.
      if (measuredDays && windowDays < SIZING_DAYS) continue;
      unsized.push(`${name} (${use.cpuP95 == null ? "no CPU data" : use.memP95 == null ? "no memory data" : `only ${Math.floor(Math.min(use.days ?? 0, use.memDays ?? 0))} days of data`})`);
      continue;
    }
    const net = usage.get(row.id.toLowerCase())?.stats;
    const traffic = plus(net?.["Network In Total"]?.sum, net?.["Network Out Total"]?.sum);
    const seen = `Over ${Math.round(Math.min(use.days!, use.memDays!))} days CPU was ${pct(use.cpuP95)} at p95 (peak ${pct(use.cpuMax)}) and memory ${pct(use.memP95)} at p95 (peak ${pct(use.memMax)}).`;
    const nextCompute = row.next != null && daily ? (nextOf(row.id) || 0) * ((row.compute || 0) / Math.max(costOf(row.id) || 0, 1e-9)) : null;
    if (sizable && use.cpuP95! < 3 && traffic != null && traffic / Math.max(1, use.days!) < 200 * 1024 ** 2) {
      findings.push({
        area: "Compute", target, action: `Check whether anyone still uses it, and deallocate it if not.${row.reserved ? " It runs on a reservation, which is paid either way." : ""}`,
        evidence: `${seen} It moved only ${size(traffic)} of network traffic.`, monthly: row.reserved ? null : nextCompute, when: "now",
      });
      continue;
    }
    const price = await prices.vm(vmSize, region, windows);
    const smaller = smallerSize(vmSize);
    const small = smaller ? sizes.get(region)?.get(smaller.toLowerCase()) : undefined;
    let kept = { size: vmSize, price };
    if (sizable && spec && small) {
      const cpuAfter = (use.cpuP95! * spec.numberOfCores) / small.numberOfCores;
      const memAfter = (use.memP95! * spec.memoryInMB) / small.memoryInMB;
      const memPeak = ((use.memMax ?? use.memP95!) * spec.memoryInMB) / small.memoryInMB;
      const dataDisks = row.vm.properties?.storageProfile?.dataDisks?.length || 0;
      if (cpuAfter <= 70 && memAfter <= 80 && memPeak <= 90 && dataDisks <= small.maxDataDiskCount) {
        const smallPrice = await prices.vm(smaller, region, windows);
        const list = row.reserved
          ? price.ri1y != null && smallPrice.ri1y != null ? (price.ri1y - smallPrice.ri1y) / 12 : null
          : price.payg != null && smallPrice.payg != null ? (price.payg - smallPrice.payg) * HOURS_PER_MONTH : null;
        // Never more than what the VM is going to cost.
        const saving = !current ? null : list != null && nextCompute != null ? Math.min(list, nextCompute) : list;
        findings.push({
          area: "Rightsize", target, action: `Resize ${vmSize} to ${smaller}.${row.reserved ? ` ${exchange}` : ""}`,
          evidence: `${seen} On ${smaller} (${small.numberOfCores} vCPU, ${small.memoryInMB / 1024} GB) that is about ${cpuAfter.toFixed(0)}% CPU and ${memAfter.toFixed(0)}% memory at p95, ${memPeak.toFixed(0)}% memory at the peak.`,
          monthly: saving != null && saving > 0 ? saving : null, when: row.reserved ? "reservation" : "now",
        });
        kept = { size: smaller, price: smallPrice };
      }
    }
    if (use.memP95! > 90 || (use.memP95! > 80 && (use.memMax ?? 0) >= 95)) {
      findings.push({ area: "Capacity", target, action: "It runs short of memory. Find what uses it, or plan a size with more memory; do not make it smaller.", evidence: seen, monthly: null });
    }
    if (use.cpuP95! > 85) {
      findings.push({ area: "Capacity", target, action: "Do not make it smaller; plan for a larger size if this continues.", evidence: seen, monthly: null });
    }
    // A reservation only pays off for a VM that is on nearly all the time. Priced on the size it should keep.
    const on = use.hours != null ? use.hours / (windowDays * 24) : null;
    if (sizable && costs.pricing && !row.reserved && on != null && on > 0.9 && kept.price.payg != null && kept.price.ri1y != null) {
      const saving = kept.price.payg * HOURS_PER_MONTH - kept.price.ri1y / 12;
      if (saving > 0) {
        findings.push({
          area: "Reservation", target, action: `Buy a one-year reservation for ${kept.size} if it will stay on.`,
          evidence: `It was on ${pct(on * 100)} of the window with no reservation. List price in ${region}: ${money(kept.price.payg * HOURS_PER_MONTH, currency)} a month on demand, ${money(kept.price.ri1y / 12, currency)} reserved.`,
          monthly: current ? saving : null, when: "now",
        });
      }
    }
  }

  const premium: string[] = [];
  for (const disk of disks) {
    const state = disk.properties?.diskState || "";
    const gb = disk.properties?.diskSizeGB || 0;
    const next = nextOf(disk.id);
    if (/^unattached$/i.test(state) && !disk.managedBy) {
      findings.push({ area: "Storage", target: disk.name, action: "Take a snapshot if the data matters, then delete the disk.", evidence: `${disk.sku?.name || "Disk"}, ${gb} GB, attached to no VM.`, monthly: next || null, when: "now" });
      continue;
    }
    const s = usage.get(disk.id.toLowerCase());
    if (!/^premium_(lrs|zrs)$/i.test(disk.sku?.name || "") || s?.state !== "measured") continue;
    const peak = plus(s.stats["Composite Disk Read Operations/sec"]?.max, s.stats["Composite Disk Write Operations/sec"]?.max);
    const flow = plus(s.stats["Composite Disk Read Bytes/sec"]?.max, s.stats["Composite Disk Write Bytes/sec"]?.max);
    const average = plus(s.stats["Composite Disk Read Operations/sec"]?.avg, s.stats["Composite Disk Write Operations/sec"]?.avg);
    // Standard SSD gives 500 operations and 100 MB a second up to 4 TB.
    if (peak == null || flow == null || average == null || s.days < SIZING_DAYS || gb > 4096 || peak > 400 || flow > 80 * 1024 ** 2) continue;
    const tier = diskTier(gb);
    const redundancy = /zrs/i.test(disk.sku?.name || "") ? "ZRS" : "LRS";
    if (!tier) continue;
    const standard = await prices.disk(`E${tier}`, redundancy, (disk.location || "").toLowerCase());
    const operations = standard.per10kOps != null ? ((average * 30 * 86400) / 10000) * standard.per10kOps : null;
    const saving = next != null && standard.month != null && operations != null ? next - standard.month - operations : null;
    if (saving != null && saving < 1) continue;
    premium.push(disk.name);
    findings.push({
      area: "Storage", target: disk.name, action: "Move it from Premium SSD to Standard SSD, after testing: Standard SSD answers more slowly, which a database can notice.",
      evidence: `Over ${Math.round(s.days)} days its busiest minutes reached ${peak.toFixed(0)} operations/s and ${size(flow)}/s; Standard SSD gives 500 and 100 MB/s.${next != null && standard.month != null && operations != null ? ` It costs ${money(next, currency)} a month now; an E${tier} lists at ${money(standard.month, currency)} plus at most ${money(operations, currency)} for operations.` : ""}`,
      monthly: saving, when: "now",
    });
  }
  for (const item of resources.filter((r) => r.type === "microsoft.compute/snapshots")) {
    const age = item.created ? Math.floor((now - Date.parse(item.created)) / 86400_000) : null;
    if (age != null && age > 30) {
      findings.push({ area: "Storage", target: item.name, action: "Delete the snapshot if it is no longer needed.", evidence: `It is ${age} days old.`, monthly: nextOf(item.id) || null, when: "now" });
    }
  }
  if (nicRead.ok && ipRead.ok) {
    for (const ip of ips.filter((item) => !item.properties?.ipConfiguration?.id && !item.properties?.natGateway?.id)) {
      findings.push({ area: "Network", target: ip.name, action: "Release the public IP.", evidence: `${ip.sku?.name || "Basic"} address ${ip.properties?.ipAddress || ""} is attached to nothing.`.replace(/\s+/g, " "), monthly: nextOf(ip.id) || null, when: "now" });
    }
  }
  const storageInfo = new Map(storage.map((account) => [account.id.toLowerCase(), account]));
  for (const account of storage) {
    const key = account.id.toLowerCase();
    const read = usage.get(key);
    const s = read?.stats || {};
    const next = nextOf(account.id);
    const hot = tiers.get(key)?.tiers.Hot || 0;
    const held = s.UsedCapacity?.last ?? null;
    const readShare = s.Egress?.sum != null && held && windowDays ? (s.Egress.sum * 30) / windowDays / held : null;
    // One day of real use in the last two weeks and it is in use, however quiet the average looks.
    const used = lastUsed(read);
    const recentStart = new Date(Math.floor(now / 86400_000) * 86400_000 - RECENT_DAYS * 86400_000).toISOString().slice(0, 10);
    const allRead = [s.Transactions, s.Ingress, s.Egress].every((stat) => stat?.recent != null);
    const unused =
      read?.state === "measured" && !read.note && read.days >= SIZING_DAYS && held != null && held > 10 * GB && next != null && next >= 1 &&
      allRead && (used == null || used < recentStart);
    const busiest = s.Transactions?.busiest;
    if (unused) {
      findings.push({
        area: "Storage", target: account.name,
        action: "Check whether it is still needed. If not, delete it after taking what matters; if it must be kept, move it to the Cold or Archive tier.",
        evidence: `It holds ${size(held)} and was ${used ? `last used on ${used}` : "not really used on any day in the window"}.${busiest ? ` Its busiest day was ${busiest.date}, with ${count(busiest.sum)} transactions.` : ""} In the whole window ${size(s.Ingress!.sum)} went in and ${size(s.Egress!.sum)} came out. It costs ${money(next, currency)} a month.`,
        monthly: null, upTo: next,
      });
    } else if (hot > 50 * GB && readShare != null && readShare < 0.2 && (next == null || next >= 1)) {
      const redundancy = (account.sku?.name || "").split("_")[1] || "LRS";
      const [hotPrice, coolPrice] = account.properties?.isHnsEnabled ? [null, null] : await Promise.all([prices.blobGb("Hot", redundancy, account.location || ""), prices.blobGb("Cool", redundancy, account.location || "")]);
      const list = current && hotPrice != null && coolPrice != null ? (hot / GB) * (hotPrice - coolPrice) : null;
      const most = list != null && list > 0 ? Math.min(list, next ?? list) : null;
      findings.push({
        area: "Storage", target: account.name, action: "Add a lifecycle rule that moves blobs nobody has read for 30 days to the Cool tier. A rule on last access needs access time tracking turned on first; a rule on last modified date works without it.",
        evidence: `${size(hot)} is in the Hot tier, and only about ${(readShare * 100).toFixed(1)}% of what it holds is read in a month.${most != null ? ` At list prices this saves at most ${money(most, currency)} a month, if all of it moved; reading or deleting Cool data early costs extra.` : ""} How much is old enough to move is not known, so no saving is counted.`,
        monthly: null, upTo: most,
      });
    }
    if (/GRS|GZRS/i.test(account.sku?.name || "") && (next == null || next >= 1)) {
      findings.push({ area: "Storage", target: account.name, action: "Use locally redundant storage (LRS) if this data does not need a copy in a second region.", evidence: `It uses ${account.sku?.name}${next != null ? ` and costs ${money(next, currency)} a month` : ""}. The saving depends on how that splits, so it is not counted.`, monthly: null });
    }
  }
  for (const item of resources) {
    const s = usage.get(item.id.toLowerCase())?.stats || {};
    const next = nextOf(item.id);
    const level = item.type === "microsoft.storage/storageaccounts" ? s.UsedCapacity : item.type === "microsoft.containerregistry/registries" ? s.StorageUsed : undefined;
    if (level?.first != null && level.last != null && level.last > level.first * 1.5 && level.last - level.first > 50 * GB) {
      findings.push({
        area: "Growth", target: item.name, action: "Find what writes to it and set a limit on how long data is kept.",
        evidence: `It grew from ${size(level.first)} at the start of the window to ${size(level.last)} ${current ? "now" : "at its end"}.${estimate ? " The 30-day estimate assumes the size stays as it is now, so it will be too low if this goes on." : ""}`,
        monthly: null,
      });
    }
    if (item.type === "microsoft.containerregistry/registries" && s.StorageUsed?.last != null) {
      const included = { basic: 10, standard: 100, premium: 500 }[item.sku.toLowerCase()];
      const over = included ? s.StorageUsed.last / GB - included : 0;
      if (over > 10) {
        const stored = metersOf(item.id).filter((row) => /data stored/i.test(row.meter)).reduce((sum, row) => sum + row.cost, 0);
        const whole = costOf(item.id) || 0;
        // Today's rate, not the window average: a registry that grew costs more now than it did on average.
        const most = next != null && stored > 0 && whole > 0 ? next * Math.min(1, stored / whole) : null;
        findings.push({
          area: "Storage", target: item.name, action: "Remove old image tags and untagged images, keeping the ones that run and the GOLD tags.",
          evidence: `It ${current ? "holds" : "held"} ${size(s.StorageUsed.last)}${current ? "" : " at the end of the period"}; the ${item.sku} plan includes ${included} GB.${most ? ` At the rate of the last ${estimate!.daysUsed === 14 ? "two weeks" : `${estimate!.daysUsed} days`} its storage costs about ${money(most, currency)} a month, which is the most this can save.` : ""} How much is unused is not known, so no saving is counted.`,
          monthly: null, upTo: most,
        });
      }
    }
    if (item.type === "microsoft.keyvault/vaults" && (s.ServiceApiHit?.recent ?? 0) > 20000 && (next || 0) >= 1) {
      findings.push({
        area: "Operations", target: item.name, action: "Keep secrets in memory in the services that call it, and read them again only every few minutes.",
        evidence: `It was called ${count(s.ServiceApiHit!.recent)} times a day over the last ${recentDays} days (${count((s.ServiceApiHit!.sum || 0) / (windowDays || 1))} a day over the whole window) and costs ${money(next, currency)} a month. How far the calls can drop is not known, so no saving is counted.`,
        monthly: null, upTo: next,
      });
    }
  }
  if (prices.failures()) missing.push("Some Azure list prices could not be read, so the recommendations that need them show no saving.");
  findings.sort((a, b) => (b.monthly ?? -1) - (a.monthly ?? -1) || (b.upTo ?? -1) - (a.upTo ?? -1));
  // One figure per resource: two ideas for the same account cannot both save all of it.
  const mostByTarget = new Map<string, number>();
  for (const f of findings) if (f.upTo != null) mostByTarget.set(f.target, Math.max(mostByTarget.get(f.target) || 0, f.upTo));
  const possible = [...mostByTarget.values()].reduce((sum, value) => sum + value, 0);
  const savingNow = findings.filter((f) => f.when === "now").reduce((sum, f) => sum + (f.monthly ?? 0), 0);
  const savingLater = findings.filter((f) => f.when === "reservation").reduce((sum, f) => sum + (f.monthly ?? 0), 0);
  const totalSaving = savingNow + savingLater;
  if (window && vms.length && windowDays < SIZING_DAYS) {
    missing.push(`Smaller sizes, idle VMs and reservations were not judged, because ${days < SIZING_DAYS ? `the period is under ${SIZING_DAYS} days` : `usage covers under ${SIZING_DAYS} days of the period`}. Ask for ${SIZING_DAYS} days or more to get them.`);
  }

  // ---------------------------------------------------------------- 6. every resource
  const diskOwner = new Map(vmInfo.flatMap((info) => info.disks.map((disk) => [disk.id.toLowerCase(), info.name] as const)));
  const ipOwner = new Map(vmInfo.flatMap((info) => info.publicIds.map((id) => [id, info.name] as const)));
  const vmById = new Map(vmRows.map((row) => [row.id.toLowerCase(), row]));
  const diskById = new Map(disks.map((disk) => [disk.id.toLowerCase(), disk]));
  const detail = resources.map((item) => {
    const key = item.id.toLowerCase();
    const read = usage.get(key);
    const extra: string[] = [];
    const vm = vmById.get(key);
    if (vm) {
      extra.push(`CPU ${pct(vm.use.cpuAvg)} on average, ${pct(vm.use.cpuP95)} at p95`, `memory ${pct(vm.use.memAvg)} on average, ${pct(vm.use.memP95)} at p95`);
      if (vm.host?.diskGb && vm.host.diskFreeGb != null) extra.push(`file systems ${Math.round(vm.host.diskGb - vm.host.diskFreeGb)} of ${Math.round(vm.host.diskGb)} GB used`);
    }
    const disk = diskById.get(key);
    if (disk) extra.push(`${disk.properties?.diskSizeGB ?? "?"} GB ${disk.sku?.name || ""}, ${diskOwner.has(key) ? `on ${diskOwner.get(key)}` : (disk.properties?.diskState || "state unknown").toLowerCase()}`);
    if (ipOwner.has(key)) extra.push(`on ${ipOwner.get(key)}`);
    const account = storageInfo.get(key);
    if (account) extra.push(`${account.sku?.name || ""} ${account.properties?.accessTier || ""}`.trim());
    const blobs = Object.entries(tiers.get(key)?.tiers || {}).sort((a, b) => b[1] - a[1]);
    const lines = usageText(item.type, read, Math.max(1, read?.days || days), extra, recentDays, !current);
    if (blobs.length) lines.push(`blobs by tier${current ? "" : " today"}: ${blobs.map(([tier, bytes]) => `${tier} ${size(bytes)}`).join(", ")}`);
    return {
      ...item,
      label: typeLabel(item.type),
      cost: costOf(item.id),
      next: nextOf(item.id),
      usage: lines,
      state: read?.state || "none",
      days: read?.state === "measured" ? read.days : null,
      note: read?.note || "",
      meters: metersOf(item.id).slice(0, 4),
    };
  });
  const typeCost = new Map<string, number>();
  for (const item of detail) typeCost.set(item.type, (typeCost.get(item.type) || 0) + (item.cost || 0));
  const typeRank = (type: string) => (TYPE_ORDER.includes(type) ? TYPE_ORDER.indexOf(type) - 1000 : -(typeCost.get(type) || 0) / 1e6);
  detail.sort((a, b) => typeRank(a.type) - typeRank(b.type) || a.type.localeCompare(b.type) || (b.cost ?? 0) - (a.cost ?? 0) || a.name.localeCompare(b.name));
  // Cost on something no list shows: deleted during the window, or a charge on the subscription itself.
  const gone = [...costById.entries()]
    .filter(([id, cost]) => !everything.has(id) && cost >= 0.005)
    .map(([id, cost]) => ({ name: nameOf(id) || "the subscription", type: typeLabel(typeOf(id)), cost, lastDay: lastDay.get(id) || "" }))
    .sort((a, b) => b.cost - a.cost);
  const measured = detail.filter((item) => item.state === "measured").length;
  const refused = detail.filter((item) => item.state === "failed");
  const empty = detail.filter((item) => item.state === "empty");
  const partial = detail.filter((item) => item.state === "measured" && item.note);
  const noMetrics = detail.filter((item) => item.state === "none");
  const short = vmRows.filter((row) => row.use.days != null && row.use.days < windowDays * 0.9);
  const listNames = (items: { name: string }[], limit = 8) => `${items.slice(0, limit).map((item) => item.name).join(", ")}${items.length > limit ? ` and ${items.length - limit} more` : ""}`;
  if (!window) missing.push(`Usage is missing for the whole period: Azure keeps usage metrics for ${METRIC_RETENTION_DAYS} days, and ${period.label} is older. Only cost is shown, and no size was judged.`);
  else if (window.from > period.start) {
    missing.push(`Azure keeps usage metrics for ${METRIC_RETENTION_DAYS} days, so usage covers ${current ? `the last ${metricDays} days` : `only ${daysText(isoDay(window.from), period.to)} (${metricDays} day${metricDays === 1 ? "" : "s"})`} while cost covers ${days}.`);
  }
  if (refused.length) missing.push(`Usage could not be read for ${refused.length} resource${refused.length === 1 ? "" : "s"} (${listNames(refused)}). ${refused[0].note}.`);
  if (empty.length) missing.push(`Azure returned no usage values for ${listNames(empty)}.`);
  if (partial.length) missing.push(`Usage is incomplete for ${listNames(partial)}. ${partial[0].note}.`);
  if (short.length) missing.push(`CPU data covers fewer days than the window for ${short.map((row) => `${row.name} (${Math.floor(row.use.days!)} days, from ${row.use.cpuSource})`).join(", ")}. A VM has no CPU data while it is switched off.`);
  const tierFailed = storage.filter((account) => tiers.get(account.id.toLowerCase())?.note);
  if (tierFailed.length) missing.push(`Blob tiers could not be read for ${listNames(tierFailed)}.`);
  if (unsized.length && window) missing.push(`No size was recommended for ${unsized.join(", ")}.`);
  if (vms.length && vmRows.some((row) => !row.power)) missing.push(`The power state is not known for ${listNames(vmRows.filter((row) => !row.power))}.`);

  const services = [...byService.entries()].filter(([, cost]) => cost >= 0.005).sort((a, b) => b[1] - a[1]);
  const weeks = daily ? weekly(daily, fullDays, lastFull) : [];

  // ---------------------------------------------------------------- 7. text
  tell("Writing the report", 92);
  const lines: string[] = [];
  lines.push(`Azure cost review for ${period.label}: ${resources.length} resources, ${vms.length} VMs.`);
  lines.push(`Window: ${costs.from} to ${costs.to}, whole days (UTC)${period.today ? ", today so far included" : ""}. Scope: ${opts.group ? `resource group ${opts.group}` : "the whole subscription"}.`);
  lines.push(
    totalCost != null
      ? `Cost over the window (amortized, reservations spread over the VMs that use them): ${money(totalCost, currency)}${monthly(totalCost) != null && days !== 30 ? ` (${current ? "about" : "an average of"} ${money(monthly(totalCost), currency)} a month${period.today ? ", without today" : ""})` : ""}.`
      : `Actual cost: not available. ${costs.notes[0] || ""}`.trim(),
  );
  if (costs.billed) lines.push(`Charged in the same window (invoice basis): ${money(costs.billed.total, currency)}${costs.billed.reservations ? `, of which ${money(costs.billed.reservations, currency)} bought reservations` : ""}.`);
  if (estimate) {
    lines.push(`Estimate for the next 30 days: about ${money(estimate.next30, currency)}${estimate.weeks > 1 ? `, between ${money(estimate.low, currency)} and ${money(estimate.high, currency)}` : ""}. It is the daily average of ${estimate.from} to ${estimate.to} times 30${estimate.weeks > 1 ? `; the range is the cheapest and dearest of the last ${["two", "three", "four"][estimate.weeks - 2]} weeks` : ""}.${days === 90 ? ` For 90 days that is about ${money(estimate.next30 * 3, currency)}.` : ""} It assumes usage stays as it is.`);
  }
  lines.push(
    totalSaving > 0
      ? `Estimated savings: about ${money(totalSaving, currency)} a month from ${findings.filter((f) => f.monthly != null).length} priced recommendations: ${money(savingNow, currency)} can be saved now, ${money(savingLater, currency)} once reservations are exchanged or end.`
      : findings.length ? "The recommendations below have no saving that can be priced from this data."
        : !window || windowDays < SIZING_DAYS ? "Savings on sizes could not be judged from this period (see Missing or incomplete)."
        : refused.length || unsized.length ? "Savings could not be judged, because usage is missing (see Missing or incomplete)." : "No savings were found from the data that came back.",
  );
  if (possible > 0) lines.push(`Not counted: up to ${money(possible, currency)} a month more, which depends on what you decide to keep (marked "up to" below).`);
  lines.push(!window ? `Usage was not read: ${expired}.` : `Usage was read from Azure Monitor for ${measured} of ${resources.length} resources (hourly, ${metricDays} day${metricDays === 1 ? "" : "s"}). ${noMetrics.length} have no usage metrics in Azure (${[...new Set(noMetrics.map((item) => item.label.toLowerCase()))].slice(0, 6).join(", ") || "none"}).`);
  if (services.length) {
    lines.push("", "Cost by service (window):");
    for (const [name, cost] of services.slice(0, 15)) lines.push(`- ${name}: ${money(cost, currency)}`);
  }
  if (vmRows.length) {
    lines.push("", "VM usage:");
    for (const row of vmRows) {
      const net = usage.get(row.id.toLowerCase())?.stats || {};
      lines.push(
        `- ${row.name} (${row.vmSize}${row.spec ? `, ${row.spec.numberOfCores} vCPU, ${row.spec.memoryInMB / 1024} GB` : ""}, ${row.power || "state unknown"}${row.reserved ? ", reserved" : ""}): CPU avg ${pct(row.use.cpuAvg)} p95 ${pct(row.use.cpuP95)} peak ${pct(row.use.cpuMax)}; memory avg ${pct(row.use.memAvg)} p95 ${pct(row.use.memP95)}; network in ${size(net["Network In Total"]?.sum)} out ${size(net["Network Out Total"]?.sum)}; ${row.use.days != null ? `${Math.round(row.use.days)} days of data` : "no usage data"}. Window cost with disks and network ${money(row.all, currency)} (compute ${money(row.compute, currency)}, disks ${money(row.disk, currency)}, network ${money(row.network, currency)})${row.perCpuHour ? `; ${money(row.perCpuHour, currency)} per vCPU-hour really used` : ""}.`,
      );
    }
  }
  lines.push("", "Recommendations (largest saving first):");
  if (!findings.length) lines.push("- None.");
  findings.forEach((f, i) => lines.push(`${i + 1}. [${f.area}] ${f.target}: ${f.action} ${f.evidence} Saving: ${f.monthly != null ? `${money(f.monthly, currency)}/mo${f.when === "reservation" ? " once the reservation changes" : ""}` : f.upTo != null ? `up to ${money(f.upTo, currency)}/mo` : "not priced"}.`));
  const others = detail.filter((item) => item.type !== "microsoft.compute/virtualmachines" && (item.usage.length || (item.cost ?? 0) >= 0.005));
  if (others.length) {
    lines.push("", "Other resources, usage and window cost:");
    for (const item of others) lines.push(`- ${item.label} ${item.name} (${item.group}): ${item.cost != null ? money(item.cost, currency) : "cost n/a"}; ${item.usage.join("; ") || item.note || "no usage metrics"}.`);
  }
  if (gone.length) {
    lines.push("", "Billed in the window but no longer listed:");
    for (const item of gone) lines.push(`- ${item.type} ${item.name}: ${money(item.cost, currency)}, last charged ${item.lastDay}.`);
  }
  lines.push("", "Missing or incomplete:");
  if (missing.length) for (const note of missing) lines.push(`- ${note}`);
  else lines.push("- Nothing: every read this report needs came back.");
  const closing = "Savings use Azure list prices, capped at what the resource really costs; a discount on your agreement can change them. Nothing was changed in Azure.";
  lines.push("", closing);

  // ---------------------------------------------------------------- 8. pdf
  let pdfPath = "";
  if (opts.pdf !== false) {
    const title = `Azure cost and usage report: ${period.label}`;
    // Without an estimate the column would be empty all the way down.
    const nextHead = estimate ? ["Next 30 d"] : [];
    const nextCell = (value: number | null) => (estimate ? [c2(value)] : []);
    const c2 = (value: number | null | undefined) => (value == null ? "n/a" : value.toFixed(2));
    const blocks: PdfBlock[] = [
      { kind: "title", text: title },
      { kind: "heading", text: "Summary" },
      ...lines.slice(0, lines.indexOf("")).map((text) => ({ kind: "bullet", text }) as PdfBlock),
      { kind: "heading", text: "Cost by service" },
      services.length ? { kind: "table", rows: [["Service", `Window (${currency})`, "Share"], ...services.map(([n, c]) => [n, c.toFixed(2), pct((c / (totalCost || 1)) * 100)])] } : { kind: "text", text: "Cost was not available." },
      ...(weeks.length ? ([{ kind: "heading", text: "Cost by week" }, { kind: "table", rows: [["Week from", `Cost (${currency})`], ...weeks.map((week) => [week.from, week.cost.toFixed(2)])] }] as PdfBlock[]) : []),
      { kind: "heading", text: "Virtual machines: usage" },
      { kind: "table", rows: [["VM", "Size", "State", "CPU avg", "p95", "peak", "Mem avg", "p95", "peak", "Days"], ...vmRows.map((r) => [r.name, r.vmSize.replace(/^Standard_/, ""), r.power || "?", pct(r.use.cpuAvg), pct(r.use.cpuP95), pct(r.use.cpuMax), pct(r.use.memAvg), pct(r.use.memP95), pct(r.use.memMax), r.use.days != null ? String(Math.round(r.use.days)) : "-"])] },
      { kind: "heading", text: `Virtual machines: cost over the window (${currency})` },
      { kind: "table", rows: [["VM", "Reserved", "Compute", "Disks", "Network", "Total", ...nextHead], ...vmRows.map((r) => [r.name, r.reserved ? "yes" : "no", c2(r.compute), c2(r.disk), c2(r.network), c2(r.all), ...nextCell(r.next)])] },
      { kind: "heading", text: "Recommendations" },
      findings.length
        ? { kind: "table", rows: [["#", "Area", "Resource", `Saving/mo (${currency})`, "When"], ...findings.map((f, i) => [String(i + 1), f.area, f.target, f.monthly != null ? f.monthly.toFixed(2) : f.upTo != null ? `up to ${money(f.upTo, currency)}/mo` : "not priced", f.when === "reservation" ? "reservation" : f.monthly != null ? "now" : "-"])] }
        : { kind: "text", text: "No recommendations." },
      ...findings.map((f, i) => ({ kind: "bullet", text: `${i + 1}. ${f.target}: ${f.action} Evidence: ${f.evidence}` }) as PdfBlock),
    ];
    for (const label of [...new Set(detail.map((item) => item.label))]) {
      const rows = detail.filter((item) => item.label === label);
      blocks.push({ kind: "heading", text: `${label} (${rows.length})` });
      blocks.push({ kind: "table", rows: [["Name", "Group", "Region", `Window (${currency})`, ...nextHead], ...rows.map((r) => [r.name, r.group, r.location, c2(r.cost), ...nextCell(r.next)])] });
      for (const r of rows) {
        const meters = r.meters.map((m) => `${m.meter} ${money(m.cost, currency)} (${m.quantity.toLocaleString("en-US", { maximumFractionDigits: 1 })}${m.unit ? `, unit ${m.unit}` : ""})`).join("; ");
        if (r.usage.length || meters) blocks.push({ kind: "bullet", text: `${r.name}: ${r.usage.join("; ") || r.note || "no usage metrics"}.${meters ? ` Billed for: ${meters}.` : ""}` });
      }
    }
    if (gone.length) blocks.push({ kind: "heading", text: "Billed in the window but no longer listed" }, { kind: "table", rows: [["Resource", "Type", `Window (${currency})`, "Last charged"], ...gone.map((g) => [g.name, g.type, g.cost.toFixed(2), g.lastDay])] });
    blocks.push(
      { kind: "heading", text: "Missing or incomplete" },
      ...(missing.length ? missing.map((text) => ({ kind: "bullet", text }) as PdfBlock) : [{ kind: "text", text: "Nothing: every read this report needs came back." } as PdfBlock]),
      { kind: "heading", text: "Method" },
      { kind: "text", text: `Read with ${arm.identities.join(" and ")}. Cost is Azure Cost Management, amortized, by resource and day. Usage is Azure Monitor platform metrics, hourly; p95 is the value 95% of the hours stay under, and a peak is the highest one-minute sample. A zero for free memory in an hour whose average is above zero is a recording gap and is left out. VM hosts without Azure metrics use the console's own ${hosts.source || "Grafana"} readings. Sizes are given in units of 1024.` },
      { kind: "text", text: `A smaller VM size is recommended only with at least ${SIZING_DAYS} days of CPU and memory data, when the next size down would stay at or under 70% CPU and 80% memory at p95, and 90% memory at the peak. ${closing}` },
    );
    try {
      // Logic block: the API puts the PDF in the iDrive bucket and keeps only its details in Mongo.
      const file = `azure-cost-review-${new Date(now).toISOString().slice(0, 10)}-${(opts.runId || Date.now().toString(36)).replace(/[^a-zA-Z0-9_-]/g, "")}.pdf`;
      const doc = {
        id: file,
        filename: file,
        kind: "pdf",
        content_type: "application/pdf",
        content_b64: renderPdf(blocks, title).toString("base64"),
        run_id: opts.runId || "",
      };
      await put("reports", { id: file }, doc);
      pdfPath = `/api/v1/reports/${file}`;
      lines.push("", `PDF report: ${pdfPath}`);
    } catch (err) {
      missing.push(`The PDF could not be saved: ${err instanceof Error ? err.message : String(err)}.`);
    }
  }

  // The chat renders a card from this. It is the last line so plain readers can drop it.
  const rich = {
    days,
    label: period.label,
    current,
    today: period.today,
    metricDays,
    resources: resources.length,
    vms: vms.length,
    scope: opts.group ? `resource group ${opts.group}` : "whole subscription",
    from: costs.from,
    to: costs.to,
    currency,
    windowCost: round(totalCost, 2),
    monthlyCost: totalCost != null ? round(monthly(totalCost), 2) : null,
    estimate: estimate ? { next30: round(estimate.next30, 2), low: round(estimate.low, 2), high: round(estimate.high, 2), weeks: estimate.weeks, from: estimate.from, to: estimate.to } : null,
    billed: costs.billed ? { total: round(costs.billed.total, 2), reservations: round(costs.billed.reservations, 2) } : null,
    totalSaving: current ? round(totalSaving, 2) : null,
    savingNow: round(savingNow, 2),
    savingLater: round(savingLater, 2),
    possible: round(possible, 2),
    savingPct: estimate?.next30 ? round((totalSaving / estimate.next30) * 100, 1) : current && totalCost && monthly(totalCost) ? round((totalSaving / monthly(totalCost)!) * 100, 1) : null,
    pdf: pdfPath,
    services: services.map(([name, cost]) => ({ name, cost: round(cost, 2) })),
    weeks: weeks.map((week) => ({ from: week.from, cost: round(week.cost, 2) })),
    vmRows: vmRows.map((row) => ({
      name: row.name,
      size: row.vmSize,
      state: row.power,
      cpuAvg: round(row.use.cpuAvg), cpuP95: round(row.use.cpuP95), cpuMax: round(row.use.cpuMax),
      memAvg: round(row.use.memAvg), memP95: round(row.use.memP95),
      days: row.use.days != null ? Math.round(row.use.days) : null,
      monthly: round(row.month, 2),
      netIn: usage.get(row.id.toLowerCase())?.stats["Network In Total"]?.sum ?? null,
      netOut: usage.get(row.id.toLowerCase())?.stats["Network Out Total"]?.sum ?? null,
      reserved: row.reserved,
      grafanaHost: row.host ? row.host.host || row.host.instance : null,
    })),
    detail: detail.map((item) => ({ name: item.name, type: item.label, group: item.group, cost: round(item.cost, 2), next: round(item.next, 2), usage: item.usage, note: item.state === "measured" ? "" : item.note })),
    gone: gone.map((item) => ({ ...item, cost: round(item.cost, 2) })),
    findings: findings.map((f) => ({ ...f, monthly: round(f.monthly, 2), upTo: round(f.upTo, 2) })),
    missing,
    notes: [closing],
  };
  lines.push(`<!--report:cost_review ${JSON.stringify(rich).replace(/--/g, "\\u002d\\u002d")}-->`);
  return { ok: true, summary: lines.join("\n"), pdf: pdfPath, findings, totalSaving, currency, data: rich };
}
