/** The Azure cost and usage report against a fake Azure. Run: node --import ./tests/support/resolve-ts.mjs tests/cost-review.mjs */
import assert from "node:assert/strict";

// Logic block: the cost review stores PDFs through the console data API. Keep those rows in memory for this test.
const reportDocs = new Map();
const previousFetch = globalThis.fetch;
globalThis.fetch = async (url, init = {}) => {
  if (String(url).includes("/api/v1/internal/data")) {
    const body = JSON.parse(String(init.body || "{}"));
    if (body.collection !== "reports") return new Response("unknown collection", { status: 404 });
    if (body.op === "insert") {
      reportDocs.set(body.doc.id, body.doc);
      return Response.json({ ok: true });
    }
    if (body.op === "find") {
      const docs = [...reportDocs.values()].filter((doc) => Object.entries(body.filter || {}).every(([key, value]) => doc[key] === value));
      return Response.json({ docs });
    }
    if (body.op === "patch") {
      let matched = 0;
      for (const [id, doc] of reportDocs) {
        if (Object.entries(body.filter || {}).every(([key, value]) => doc[key] === value)) {
          reportDocs.set(id, { ...doc, ...body.fields });
          matched += 1;
        }
      }
      return Response.json({ matched });
    }
    return new Response("unknown operation", { status: 400 });
  }
  return previousFetch(url, init);
};

const { azureCostReview, smallerSize, diskTier, vmUse } = await import("../lib/azure/cost-review.ts");
const { makeReader } = await import("../lib/azure/arm.ts");
const { estimateNext, weekly } = await import("../lib/azure/cost-data.ts");
const { summarise } = await import("../lib/azure/usage.ts");
const { makePrices } = await import("../lib/azure/prices.ts");

let n = 0;
const check = async (name, fn) => { await fn(); n += 1; console.log(`ok   ${name}`); };
const DAY = 86400_000;
const GB = 1024 ** 3;
const NOW = Date.parse("2026-12-23T13:00:00Z");
const TODAY = Date.parse("2026-12-23T00:00:00Z");
const S = "/subscriptions/sub1";
const id = (group, type, name) => `${S}/resourceGroups/${group}/providers/${type}/${name}`;
const VM = id("Prod", "Microsoft.Compute/virtualMachines", "app-1");
const TWIN = id("Other", "Microsoft.Compute/virtualMachines", "app-1");
const OS = id("PROD", "Microsoft.Compute/disks", "app-1_os");
const LOOSE = id("Prod", "Microsoft.Compute/disks", "loose");
const NIC = id("Prod", "Microsoft.Network/networkInterfaces", "app-1-nic");
const IP = id("Prod", "Microsoft.Network/publicIPAddresses", "app-1-ip");
const ST = id("Prod", "Microsoft.Storage/storageAccounts", "backups");
const KV = id("Prod", "Microsoft.KeyVault/vaults", "secrets");
const ACR = id("Prod", "Microsoft.ContainerRegistry/registries", "images");
const NSG = id("Prod", "Microsoft.Network/networkSecurityGroups", "rules");
const BUS = id("Prod", "Microsoft.ServiceBus/namespaces", "bus");
const GONE = id("Prod", "Microsoft.Compute/virtualMachines", "old-vm");

// The value every hour has, per resource type.
const LEVELS = {
  virtualmachines: { "Percentage CPU": [10, 12, 30], "Available Memory Bytes": [48 * GB, 45 * GB, 0], "Network In Total": 1 * GB, "Network Out Total": 2 * GB },
  disks: { "Composite Disk Read Operations/sec": [5, 5, 40], "Composite Disk Write Operations/sec": [5, 5, 60], "Composite Disk Read Bytes/sec": [1e6, 1e6, 5e6], "Composite Disk Write Bytes/sec": [1e6, 1e6, 5e6] },
  storageaccounts: { UsedCapacity: [800 * GB, 800 * GB, 800 * GB], Transactions: 100, Ingress: 1e6, Egress: 1e6 },
  vaults: { ServiceApiHit: 5000, ServiceApiLatency: [12, 12, 40] },
  registries: { StorageUsed: [300 * GB, 300 * GB, 300 * GB], TotalPullCount: 3, TotalPushCount: 1 },
  publicipaddresses: { ByteCount: 3 * GB },
  namespaces: { IncomingMessages: 7 },
};
const kind = (path) => path.toLowerCase().split("/providers/")[1].split("/")[1];
const json = (body, status = 200, headers = {}) => new Response(JSON.stringify(body), { status, headers });
const calls = [];

function azure(over = {}) {
  return async (url, init = {}) => {
    const u = new URL(url);
    const path = decodeURIComponent(u.pathname);
    calls.push(`${init.method} ${path}`);
    const token = init.headers.authorization;
    const custom = over.on?.(u, path, init, token);
    if (custom) return custom;
    if (/CostManagement\/query$/.test(path)) {
      const body = JSON.parse(init.body);
      const dims = body.dataset.grouping.map((g) => g.name);
      const cost = [[VM, "Virtual Machines", 4], [VM, "Bandwidth", 1], [OS, "Storage", 5], [LOOSE, "Storage", 1], [IP, "Virtual Network", 0.1], [ST, "Storage", 0.6], [KV, "Key Vault", 0.2], [ACR, "Container Registry", 1], [TWIN, "Virtual Machines", 2]];
      const span = Math.round((Date.parse(body.timePeriod.to) - Date.parse(body.timePeriod.from)) / DAY);
      if (body.dataset.granularity === "Daily") {
        const rows = [];
        for (let d = 0; d < span; d += 1) {
          const date = Number(new Date(Date.parse(body.timePeriod.from) + d * DAY).toISOString().slice(0, 10).replaceAll("-", ""));
          for (const [rid, service, c] of cost) rows.push([c, date, rid.toLowerCase(), service, "USD"]);
          if (d < 10) rows.push([3, date, GONE.toLowerCase(), "Virtual Machines", "USD"]);
        }
        // Two pages: a report that only reads the first would show half the bill.
        const second = u.searchParams.get("$skiptoken");
        const half = Math.floor(rows.length / 2);
        return json({ properties: { columns: ["Cost", "UsageDate", "ResourceId", "ServiceName", "Currency"].map((name) => ({ name })), rows: second ? rows.slice(half) : rows.slice(0, half), nextLink: second ? null : `${url}&$skiptoken=2` } });
      }
      const all = [...cost.map(([rid, s, c]) => [rid, s, c * span]), [GONE, "Virtual Machines", 30]];
      if (dims.includes("Meter")) return json({ properties: { columns: ["Cost", "UsageQuantity", "ResourceId", "Meter", "UnitOfMeasure", "Currency"].map((name) => ({ name })), rows: all.map(([rid, s, c]) => [c, 10, rid, `${s} Data Stored`, "1 GB", "USD"]) } });
      if (dims.includes("ChargeType")) return json({ properties: { columns: ["Cost", "PricingModel", "ChargeType", "Currency"].map((name) => ({ name })), rows: [[1000, "OnDemand", "Usage", "USD"], [500, "Reservation", "Purchase", "USD"]] } });
      return json({ properties: { columns: ["Cost", "ResourceId", "PricingModel", "Currency"].map((name) => ({ name })), rows: all.map(([rid, s, c]) => [c, rid, rid === VM && s === "Virtual Machines" ? "Reservation" : "OnDemand", "USD"]) } });
    }
    if (/metricDefinitions$/.test(path)) {
      const levels = LEVELS[kind(path)];
      if (!levels) return json({ error: { code: "ResourceTypeNotSupported" } }, 400);
      return json({ value: Object.entries(levels).map(([name, v]) => ({ name: { value: name }, unit: /Byte|Capacity|StorageUsed/.test(name) ? "Bytes" : "Count", primaryAggregationType: Array.isArray(v) ? "Average" : "Total", metricAvailabilities: [{ timeGrain: "PT1H" }] })) });
    }
    if (/Insights\/metrics$/.test(path)) {
      const [from, to] = u.searchParams.get("timespan").split("/").map((t) => Date.parse(t));
      assert.ok(to - from <= 30 * DAY, "no query spans more than 30 days");
      assert.ok(from >= NOW - 93 * DAY, "nothing older than Azure keeps is asked for");
      const names = u.searchParams.get("metricnames").split(",");
      if (names[0] === "BlobCapacity") return json({ value: [{ name: { value: "BlobCapacity" }, timeseries: [{ metadatavalues: [{ name: { value: "tier" }, value: "Hot" }], data: [{ timeStamp: "x", average: 780 * GB }, { timeStamp: "y" }] }] }] });
      const hours = Array.from({ length: (to - from) / 3600_000 }, (_, i) => new Date(from + i * 3600_000).toISOString());
      return json({ value: names.map((name) => { const v = LEVELS[kind(path)][name]; return { name: { value: name }, unit: /Byte/.test(name) ? "Bytes" : "Count", timeseries: [{ data: hours.map((timeStamp) => (Array.isArray(v) ? { timeStamp, average: v[0], maximum: v[2] || v[0], minimum: v[1] } : { timeStamp, total: v, count: v })) }] }; }) });
    }
    const item = (rid, extra = {}) => ({ id: rid, name: rid.split("/").pop(), location: "eastus", ...extra });
    if (/\/resources$/.test(path)) return json({ value: [item(VM), item(TWIN), item(OS), item(LOOSE), item(NIC), item(IP), item(ST), item(KV), item(ACR, { sku: { name: "Standard" } }), item(NSG), item(BUS)] });
    if (/virtualMachines$/.test(path) && u.searchParams.get("statusOnly")) return json({ value: [VM, TWIN].map((v) => item(v, { properties: { instanceView: { statuses: [{ code: "ProvisioningState/succeeded" }, { code: "PowerState/running" }] } } })) });
    if (/virtualMachines$/.test(path)) return json({ value: [item(VM, { properties: { hardwareProfile: { vmSize: "Standard_E8as_v5" }, storageProfile: { osDisk: { osType: "Linux" } }, networkProfile: { networkInterfaces: [{ id: NIC }] } } }), item(TWIN, { properties: { hardwareProfile: { vmSize: "Standard_E8as_v5" }, storageProfile: { osDisk: { osType: "Linux" } } } })] });
    if (/\/disks$/.test(path)) return json({ value: [item(OS, { managedBy: VM, sku: { name: "Premium_LRS" }, properties: { diskSizeGB: 1024, diskState: "Attached" } }), item(LOOSE, { sku: { name: "Standard_LRS" }, properties: { diskSizeGB: 64, diskState: "Unattached" } })] });
    if (/networkInterfaces$/.test(path)) return json({ value: [item(NIC, { properties: { ipConfigurations: [{ properties: { privateIPAddress: "10.0.0.4", publicIPAddress: { id: IP.toUpperCase() } } }] } })] });
    if (/publicIPAddresses$/.test(path)) return json({ value: [item(IP, { sku: { name: "Standard" }, properties: { ipAddress: "1.2.3.4", ipConfiguration: { id: `${NIC}/ipConfigurations/a` } } })] });
    if (/storageAccounts$/.test(path)) return json({ value: [item(ST, { sku: { name: "Standard_LRS" }, properties: { accessTier: "Hot" } })] });
    if (/vmSizes$/.test(path)) return json({ value: [{ name: "Standard_E8as_v5", numberOfCores: 8, memoryInMB: 65536, maxDataDiskCount: 16 }, { name: "Standard_E4as_v5", numberOfCores: 4, memoryInMB: 32768, maxDataDiskCount: 8 }] });
    throw new Error(`unexpected ${path}`);
  };
}
const retail = async (url) => {
  const q = decodeURIComponent(url);
  const vm = q.match(/armSkuName eq '([^']+)'/)?.[1];
  const base = { type: "Consumption", tierMinimumUnits: 0 };
  if (vm) { const p = vm.includes("E8") ? 0.4 : 0.2; return json({ Items: [{ ...base, productName: "Virtual Machines Easv5 Series Windows", skuName: "x", meterName: "x", unitPrice: p * 9, unitOfMeasure: "1 Hour" }, { ...base, productName: "Virtual Machines Easv5 Series", skuName: "x Spot", meterName: "x Spot", unitPrice: 0.01, unitOfMeasure: "1 Hour" }, { ...base, productName: "Virtual Machines Easv5 Series", skuName: "x", meterName: "x", unitPrice: p, unitOfMeasure: "1 Hour" }, { type: "Reservation", reservationTerm: "1 Year", productName: "Virtual Machines Easv5 Series", skuName: "x", meterName: "x", unitPrice: p * 8760 * 0.6, unitOfMeasure: "1 Hour" }] }); }
  if (/E30 LRS/.test(q)) return json({ Items: [{ ...base, productName: "Standard SSD Managed Disks", skuName: "E30 LRS", meterName: "E30 LRS Disk", unitPrice: 76.8, unitOfMeasure: "1/Month" }, { ...base, productName: "Standard SSD Managed Disks", skuName: "E30 LRS", meterName: "E30 LRS Disk Operations", unitPrice: 0.002, unitOfMeasure: "10K" }] });
  const tier = q.match(/skuName eq '(Hot|Cool) LRS'/)?.[1];
  if (tier) return json({ Items: [{ ...base, productName: "General Block Blob v2", skuName: `${tier} LRS`, meterName: `${tier} LRS Data Stored`, unitPrice: tier === "Hot" ? 0.018 : 0.01, unitOfMeasure: "1 GB/Month" }] });
  return json({ Items: [] });
};
const run = (over = {}, opts = {}, identities = [{ name: "principal", token: "t1" }]) =>
  azureCostReview({ days: 90, ...opts }, { now: NOW, arm: makeReader({ identities, subscription: "sub1", fetcher: azure(over), sleep: async () => {} }), hosts: over.hosts || (async () => ({ usage: [], source: "", note: "" })), prices: (c) => makePrices(c, over.retail || retail) });
const near = (a, b, by = 0.02) => assert.ok(Math.abs(a - b) <= by, `${a} is not ${b}`);
const DAILY = 14.9;

await check("the whole bill is read over every page, and each resource gets only its own cost", async () => {
  const r = await run();
  assert.ok(r.ok, r.summary);
  near(r.data.windowCost, DAILY * 90 + 30);
  assert.equal(r.data.from, "2026-09-24"); assert.equal(r.data.to, "2026-12-22");
  const vms = r.data.detail.filter((d) => d.name === "app-1");
  assert.deepEqual(vms.map((d) => [d.group.toLowerCase(), d.cost]).sort(), [["other", 180], ["prod", 450]], "two VMs with one name stay apart");
  const listed = r.data.detail.reduce((s, d) => s + (d.cost || 0), 0) + r.data.gone.reduce((s, g) => s + g.cost, 0);
  near(listed, r.data.windowCost, 0.05);
  assert.deepEqual(r.data.billed, { total: 1500, reservations: 500 });
  assert.equal(r.data.gone[0].name, "old-vm"); assert.equal(r.data.gone[0].lastDay, "2026-10-03");
});

await check("the next 30 days leave out what was deleted, and the range is from real weeks", async () => {
  const r = await run();
  near(r.data.estimate.next30, DAILY * 30); near(r.data.estimate.low, DAILY * 30); near(r.data.estimate.high, DAILY * 30);
});

await check("usage of every type is read for 90 days, also for a type the report has no list for", async () => {
  const r = await run();
  const of = (name, group = "prod") => r.data.detail.find((d) => d.name === name && d.group.toLowerCase() === group).usage.join("; ");
  const hours = 90 * 24;
  assert.match(of("app-1"), /CPU 10\.0% on average/); assert.match(of("app-1"), /memory 25\.0% on average/);
  assert.match(of("app-1"), new RegExp(`${(hours / 1024).toFixed(1)} TB in, ${((2 * hours) / 1024).toFixed(1)} TB out`));
  assert.match(of("secrets"), /10\.8 million calls \(120,000 a day\)/);
  assert.match(of("backups"), /holds 800 GB.*216,000 transactions.*Hot 780 GB/);
  assert.match(of("images"), /holds 300 GB.*6,480 pulls, 2,160 pushes/);
  assert.match(of("bus"), /IncomingMessages: 15,120 in total/);
  assert.equal(r.data.vmRows[0].days, 90);
  assert.match(r.data.detail.find((d) => d.name === "rules").note, /publishes no usage metrics/);
  assert.deepEqual(r.data.missing, []);
});

await check("savings: right size from real memory, reservation kept apart, nothing counted twice", async () => {
  const r = await run();
  const by = (area, target) => r.data.findings.filter((f) => f.area === area && f.target === target);
  const right = by("Rightsize", "app-1");
  assert.equal(right.length, 2);
  const res = right.find((f) => f.when === "reservation"); const now = right.find((f) => f.when === "now");
  assert.match(res.action, /1 February 2027/);
  near(res.monthly, 0.2 * 8760 * 0.6 / 12); // the reservation price difference
  near(now.monthly, 60); // list says 146, but that VM only costs 60 a month
  const buy = by("Reservation", "app-1"); assert.equal(buy.length, 1); assert.match(buy[0].action, /E4as_v5/);
  near(by("Storage", "loose")[0].monthly, 30);
  near(by("Storage", "app-1_os")[0].monthly, 150 - 76.8 - (10 * 30 * 86400 / 10000) * 0.002);
  assert.equal(by("Storage", "backups")[0].monthly, null); assert.match(by("Storage", "backups")[0].evidence, /at most USD 6\.24 a month/);
  assert.equal(by("Operations", "secrets")[0].monthly, null);
  near(r.data.savingNow + r.data.savingLater, r.data.totalSaving);
});

await check("a refused cost read says so and prints no made-up cost", async () => {
  const r = await run({ on: (u, path) => (/CostManagement/.test(path) ? json({ error: { message: "no" } }, 403) : null) });
  assert.ok(r.ok); assert.equal(r.data.windowCost, null); assert.equal(r.data.estimate, null);
  assert.ok(r.data.detail.every((d) => d.cost === null)); assert.ok(r.data.vmRows.every((v) => v.monthly === null));
  assert.match(r.data.missing.join(" "), /Cost is missing.*refused the read \(403\).*Cost Management Reader/);
  assert.match(r.summary, /Actual cost: not available/);
});

await check("a refused or empty usage read is listed, and that VM gets no size", async () => {
  const r = await run({ on: (u, path) => (path.includes("/resourceGroups/Prod/providers/Microsoft.Compute/virtualMachines/app-1/") ? json({}, 403) : path.includes("Vault/vaults/secrets/providers/Microsoft.Insights/metrics") && !/Definitions/.test(path) ? json({ value: [] }) : null) });
  assert.match(r.data.missing.join(" "), /could not be read for 1 resource \(app-1\)/);
  assert.match(r.data.missing.join(" "), /no usage values for secrets/);
  assert.match(r.data.missing.join(" "), /No size was recommended for app-1 \(no CPU data\)/);
  assert.equal(r.data.findings.filter((f) => f.area === "Rightsize").length, 1);
});

await check("a missing list makes no claim about it, and missing prices leave the saving open", async () => {
  const r = await run({ on: (u, path) => (/networkInterfaces$/.test(path) ? json({}, 403) : null), retail: async () => json({}, 500) });
  assert.match(r.data.missing.join(" "), /Network interfaces could not be listed/);
  assert.equal(r.data.findings.filter((f) => f.area === "Network").length, 0);
  assert.match(r.data.missing.join(" "), /list prices could not be read/);
  assert.ok(r.data.findings.filter((f) => f.area === "Rightsize").every((f) => f.monthly === null));
});

await check("throttling is waited out; the second identity fills what the first cannot see", async () => {
  let hits = 0;
  const r = await run({ on: (u, path, init, token) => {
    if (/CostManagement/.test(path) && token.endsWith("t1")) return json({}, 403);
    if (/CostManagement/.test(path) && (hits += 1) <= 2) return json({}, 429, { "x-ms-ratelimit-microsoft.costmanagement-qpu-retry-after": "7" });
    if (/\/resources$/.test(path) && token.endsWith("t1")) return json({ value: [] });
    return null;
  } }, {}, [{ name: "principal", token: "t1" }, { name: "cli", token: "t2" }]);
  near(r.data.windowCost, DAILY * 90 + 30); assert.equal(r.data.resources, 11);
});

await check("an identity that gets an empty success for metrics does not hide them: the other one is asked", async () => {
  const blind = (u, path, init, token) => (/Microsoft\.Insights/.test(path) && token.endsWith("t1") ? json({ value: [] }) : null);
  const both = await run({ on: blind }, {}, [{ name: "principal", token: "t1" }, { name: "cli", token: "t2" }]);
  assert.deepEqual(both.data.missing, []); assert.equal(both.data.vmRows[0].days, 90); assert.match(both.data.detail.find((d) => d.name === "backups").usage.join(), /Hot 780 GB/);
  const alone = await run({ on: blind });
  assert.match(alone.data.missing.join(" "), /could not be read for 9 resources.*Monitoring Reader/);
  assert.equal(alone.data.findings.filter((f) => f.area === "Rightsize").length, 0);
});

await check("progress never goes backwards", async () => {
  const seen = []; await run({}, { onProgress: (u) => seen.push(u.percent) });
  assert.ok(seen.length > 5); assert.deepEqual(seen, [...seen].sort((a, b) => a - b));
});

await check("one resource group: only its resources and only its cost", async () => {
  const r = await run({}, { group: "other" });
  assert.equal(r.data.resources, 1); near(r.data.windowCost, 180); assert.equal(r.data.billed, null);
});

await check("more than 93 days: cost covers it all, usage says how far it reaches", async () => {
  const r = await run({}, { days: 180 });
  near(r.data.windowCost, DAILY * 180 + 30); assert.equal(r.data.metricDays, 92);
  assert.match(r.data.missing.join(" "), /usage covers the last 92 days while cost covers 180/);
});

await check("only reads leave the console, and a token never leaves Azure", async () => {
  assert.ok(calls.every((c) => c.startsWith("GET ") || /^POST .*\/Microsoft\.CostManagement\/query$/.test(c)));
  const arm = makeReader({ identities: [{ name: "a", token: "t" }], subscription: "s", fetcher: async () => json({ value: [], nextLink: "https://evil.example/x" }) });
  await assert.rejects(() => arm.list("/subscriptions/s/resources"), /outside Azure/);
});

await check("no sign-in is a plain failure", async () => {
  const r = await run({}, {}, []);
  assert.equal(r.ok, false); assert.match(r.summary, /no working Azure sign-in/);
});

await check("small pieces: sizes, tiers, weeks, late cost, host fallback, edges between chunks", async () => {
  assert.equal(smallerSize("Standard_E8as_v5"), "Standard_E4as_v5"); assert.equal(smallerSize("Standard_B1s"), "");
  assert.equal(diskTier(1024), 30); assert.equal(diskTier(30), 4);
  const day = (back, cost) => ({ date: new Date(TODAY - back * DAY).toISOString().slice(0, 10), id: "a", service: "s", cost });
  const rows = [day(1, 1), ...Array.from({ length: 40 }, (_, i) => day(i + 2, 10))];
  const e = estimateNext(rows, "2026-12-22"); near(e.next30, 300); assert.equal(e.to, "2026-12-21");
  assert.equal(estimateNext(rows.slice(0, 4), "2026-12-22"), null);
  assert.equal(weekly(rows, 41, "2026-12-22").length, 5);
  const p = (h, v) => ({ timeStamp: `2026-12-01T0${h}:00:00Z`, total: v });
  assert.equal(summarise("m", "", "total", [p(1, 5), p(2, 5), p(2, 5)]).sum, 10);
  const u = vmUse(undefined, { instance: "h", host: "h", cpuP95: 20, memP95: 40, days: 16 }, 64, "Grafana");
  assert.equal(u.cpuSource, "Grafana"); assert.equal(u.days, 16);
});

// Gives one resource its own metric values: `make(hoursAgo)` returns the point for that hour.
const gives = (rid, values) => (u, path) => {
  if (!path.toLowerCase().startsWith(`${rid.toLowerCase()}/providers/microsoft.insights/metrics`) || /Definitions/.test(path)) return null;
  const [from, to] = u.searchParams.get("timespan").split("/").map((t) => Date.parse(t));
  const hours = Array.from({ length: (to - from) / 3600_000 }, (_, i) => from + i * 3600_000);
  return json({ value: u.searchParams.get("metricnames").split(",").map((name) => ({ name: { value: name }, unit: "Bytes", timeseries: [{ data: hours.map((t) => {
    const v = (values[name] ?? (() => LEVELS[kind(path)][name]))((TODAY - t) / 3600_000);
    return { timeStamp: new Date(t).toISOString(), ...(Array.isArray(v) ? { average: v[0], minimum: v[1], maximum: v[2] || v[0] } : { total: v, count: v }) };
  }) }] })) });
};
const found = (r, target, area) => r.data.findings.filter((f) => f.target === target && (!area || f.area === area));

await check("a false zero in free memory is no peak, a real low is", async () => {
  const at = (h, average, minimum) => ({ timeStamp: `2026-12-01T0${h}:00:00Z`, average, minimum });
  assert.equal(summarise("m", "", "average", [at(1, 50, 0), at(2, 40, 12)]).min, 12);
  assert.equal(summarise("m", "", "average", [at(1, 50, 0.2), at(2, 40, 12)]).min, 0.2);
  assert.equal(summarise("m", "", "average", [at(1, 0, 0), at(2, 40, 12)]).min, 0, "an hour that was zero throughout stays");
  // 48 GB free of 64 leaves room for half the size; one false zero used to block it.
  const r = await run({ on: gives(VM, { "Available Memory Bytes": (ago) => [48 * GB, ago === 500 ? 0 : 45 * GB] }) });
  assert.equal(found(r, "app-1", "Rightsize").length, 2);
  const real = await run({ on: gives(VM, { "Available Memory Bytes": (ago) => [48 * GB, ago === 500 ? 1 * GB : 45 * GB] }) });
  assert.equal(found(real, "app-1", "Rightsize").length, 1, "only the VM that never ran low");
});

await check("recent is the last 14 days a day, and nothing when they could not be read", async () => {
  const to = TODAY; const from = to - 90 * DAY;
  const points = Array.from({ length: 90 * 24 }, (_, i) => ({ timeStamp: new Date(from + i * 3600_000).toISOString(), total: i < 76 * 24 ? 1000 : 2 }));
  assert.equal(summarise("m", "", "total", points, { from, to }).recent, 48);
  const s = summarise("m", "", "total", points, { from, to });
  assert.equal(s.daily["2026-12-22"], 48); assert.deepEqual(s.busiest, { date: "2026-09-24", sum: 24000 }); assert.equal(Object.keys(s.daily).length, 90);
  assert.equal(summarise("m", "", "total", points.slice(0, 76 * 24), { from, to }).recent, 0, "hours without a value count as zero");
  assert.equal(summarise("m", "", "total", points.slice(-48), { from: to - 2 * DAY, to }).recent, 48, "a short window uses its own days");
  assert.equal(summarise("m", "", "average", [{ timeStamp: "2026-12-20T00:00:00Z", average: 5 }], { from, to }).recent, null);
  // The last part of the window is refused: a busy account must not look unused.
  const r = await run({ on: (u, path) => (path.startsWith(`${ST}/providers/Microsoft.Insights/metrics`) && !/Definitions/.test(path) && u.searchParams.get("timespan").includes("/2026-12-23") ? json({}, 403) : null) });
  assert.ok(found(r, "backups").every((f) => !/still needed/.test(f.action)));
});

await check("an account used once in the last 14 days is in use, one last used before that is questioned", async () => {
  // All of one day's use in one hour, `back` days before the end of the window; nothing on every other day.
  const once = (back) => ({ Transactions: (ago) => (ago === back * 24 - 5 ? 1302 : 0), Ingress: (ago) => (ago === back * 24 - 5 ? 94 * 1024 ** 2 : 0), Egress: (ago) => (ago === back * 24 - 5 ? 166 * 1024 ** 2 : 0) });
  const text = (r) => r.data.detail.find((d) => d.name === "backups").usage.join();
  for (const back of [1, 14]) {
    const r = await run({ on: gives(ST, once(back)) });
    assert.equal(found(r, "backups").length, 1); assert.match(found(r, "backups")[0].action, /lifecycle rule/, `used ${back} days before the end`);
    assert.match(text(r), back === 1 ? /last used 2026-12-22/ : /last used 2026-12-09/);
  }
  const old = await run({ on: gives(ST, once(15)) });
  assert.match(found(old, "backups")[0].action, /still needed/);
  assert.match(found(old, "backups")[0].evidence, /last used on 2026-12-08\. Its busiest day was 2026-12-08, with 1,302 transactions.*94\.0 MB went in and 166 MB came out/);
  // Few calls but real data, and many calls with next to none, are both use.
  for (const one of [{ Transactions: () => 0, Ingress: (ago) => (ago === 30 ? 1024 ** 2 : 0), Egress: () => 0 }, { Transactions: (ago) => (ago === 30 ? 25 : 0), Ingress: () => 0, Egress: () => 0 }]) {
    assert.match(found(await run({ on: gives(ST, one) }), "backups")[0].action, /lifecycle rule/);
  }
  // Quiet in all that was read, but the last part of the window was refused.
  const quiet = gives(ST, { Transactions: () => 0, Ingress: () => 0, Egress: () => 0 });
  const refused = await run({ on: (u, path, ...rest) => (path.startsWith(`${ST}/providers/Microsoft.Insights/metrics`) && !/Definitions/.test(path) && u.searchParams.get("timespan").includes("/2026-12-23") ? json({}, 403) : quiet(u, path, ...rest)) });
  assert.ok(found(refused, "backups").every((f) => !/still needed/.test(f.action))); assert.match(text(refused), /some days could not be read/);
});

const QUIET = { Transactions: () => 8 / 24, Ingress: () => 100, Egress: () => 200 };
await check("an account nobody uses is questioned once, with its whole cost as the most; a busy one is not", async () => {
  const r = await run({ on: gives(ST, QUIET) });
  const [f, ...rest] = found(r, "backups");
  assert.equal(rest.length, 0, "not also told to use the Cool tier");
  assert.match(f.action, /still needed.*Cold or Archive/); assert.match(f.evidence, /holds 800 GB and was not really used on any day in the window\. Its busiest day was 2026-\d\d-\d\d, with 8 transactions.*USD 18 a month/);
  assert.equal(f.monthly, null); near(f.upTo, 18);
  const busy = found(await run(), "backups");
  assert.equal(busy.length, 1); assert.match(busy[0].action, /Cool tier.*access time tracking turned on first.*last modified date works without it/); near(busy[0].upTo, 6.24);
  const filling = await run({ on: gives(ST, { ...QUIET, Ingress: () => 0.01 * GB }) });
  assert.ok(found(filling, "backups").every((x) => !/still needed/.test(x.action)), "data still goes in");
});

await check("a growing account or registry is named, a steady one is not", async () => {
  const r = await run({ on: gives(ST, { UsedCapacity: (ago) => [(ago > 1000 ? 200 : 2600) * GB, 200 * GB] }) });
  const [f] = found(r, "backups", "Growth");
  assert.match(f.evidence, /from 200 GB at the start of the window to 2\.5 TB now.*estimate assumes/); assert.equal(f.monthly, null); assert.equal(f.upTo ?? null, null);
  assert.equal(found(r, "images", "Growth").length, 0);
  const small = await run({ on: gives(ST, { UsedCapacity: (ago) => [(ago > 1000 ? 10 : 50) * GB, 10 * GB] }) });
  assert.equal(found(small, "backups", "Growth").length, 0, "five times as much, but only 40 GB");
  const registry = await run({ on: gives(ACR, { StorageUsed: (ago) => [(ago > 1000 ? 100 : 300) * GB, 100 * GB] }) });
  assert.equal(found(registry, "images", "Growth").length, 1);
});

await check("a registry can save today's rate, not the average of the window", async () => {
  // Storage cost 1 a day until the last 20 days, then 3: the average is 43 a month, today's rate 90.
  const on = (u, path, init) => {
    if (!/CostManagement/.test(path)) return null;
    const body = JSON.parse(init.body); const from = Date.parse(body.timePeriod.from);
    if (body.dataset.granularity === "Daily") return json({ properties: { columns: ["Cost", "UsageDate", "ResourceId", "ServiceName", "Currency"].map((name) => ({ name })), rows: Array.from({ length: 90 }, (_, d) => [d < 70 ? 1 : 3, Number(new Date(from + d * DAY).toISOString().slice(0, 10).replaceAll("-", "")), ACR.toLowerCase(), "Container Registry", "USD"]) } });
    if (body.dataset.grouping.some((g) => g.name === "Meter")) return json({ properties: { columns: ["Cost", "UsageQuantity", "ResourceId", "Meter", "UnitOfMeasure", "Currency"].map((name) => ({ name })), rows: [[104, 10, ACR, "Data Stored", "1 GB", "USD"], [26, 90, ACR, "Standard Registry Unit", "1/Day", "USD"]] } });
    return null;
  };
  const [f] = found(await run({ on }), "images", "Storage");
  near(f.upTo, 90 * (104 / 130)); assert.match(f.evidence, /about USD 72 a month, which is the most/);
});

await check("vault calls: a burst that stopped is no finding, calls that go on are", async () => {
  const over = await run({ on: gives(KV, { ServiceApiHit: (ago) => (ago > 20 * 24 ? 50000 : 10) }) });
  assert.equal(found(over, "secrets").length, 0);
  assert.match(over.data.detail.find((d) => d.name === "secrets").usage.join(), /a day\), 240 a day over the last 14 days/);
  const [f] = found(await run({ on: gives(KV, { ServiceApiHit: (ago) => (ago > 14 * 24 ? 0 : 5000) }) }), "secrets");
  assert.match(f.evidence, /called 120,000 times a day over the last 14 days \(18,667 a day over the whole window\)/); near(f.upTo, 6);
});

await check("a VM short of memory is named, one that is only fairly full is not", async () => {
  // 64 GB: 16% free is 84% used; the lowest minute decides the peak.
  const memory = (low) => gives(VM, { "Available Memory Bytes": (ago) => [0.16 * 64 * GB, (ago === 500 ? low : 0.15) * 64 * GB] });
  const r = await run({ on: memory(0.02) });
  const [f] = found(r, "app-1", "Capacity");
  assert.match(f.action, /runs short of memory/); assert.match(f.evidence, /memory 84\.0% at p95 \(peak 98\.0%\)/);
  assert.equal(found(await run({ on: memory(0.1) }), "app-1", "Capacity").length, 0);
  assert.equal(found(await run({ on: memory(0) }), "app-1", "Capacity").length, 0, "a false zero does not raise it");
  const [cpu] = found(await run({ on: gives(VM, { "Percentage CPU": () => [90, 80, 95] }) }), "app-1", "Capacity");
  assert.match(cpu.action, /^Do not make it smaller; plan for a larger size/);
});

await check("what depends on a decision is shown apart, never in the saving, and sorted after it", async () => {
  const r = await run({ on: gives(ST, QUIET) });
  near(r.data.possible, 18 + 30 + 6); // account, registry, vault
  const priced = r.data.findings.reduce((sum, f) => sum + (f.monthly ?? 0), 0);
  near(r.data.totalSaving, priced); near(r.totalSaving, priced);
  assert.match(r.summary, /Not counted: up to USD 54 a month more/); assert.match(r.summary, /Saving: up to USD 18\/mo\./);
  const rank = r.data.findings.map((f) => [f.monthly ?? -1, f.upTo ?? -1]);
  assert.deepEqual(rank, [...rank].sort((a, b) => b[0] - a[0] || b[1] - a[1]));
  assert.deepEqual(r.data.findings.filter((f) => f.monthly == null).map((f) => f.target), ["images", "backups", "secrets"]);
});

await check("the PDF is stored in Mongo and opens as a PDF", async () => {
  const r = await run({}, { runId: "t1" });
  const name = r.pdf.split("/").pop();
  const stored = reportDocs.get(name);
  assert.ok(stored, "the PDF document is in the reports collection");
  assert.equal(Buffer.from(stored.content_b64, "base64").subarray(0, 5).toString(), "%PDF-");
});

await check("a second PDF with the same name replaces the Mongo document", async () => {
  const first = await run({}, { runId: "same" });
  const name = first.pdf.split("/").pop();
  const before = reportDocs.get(name).content_b64;
  reportDocs.set(name, { ...reportDocs.get(name), content_b64: "old" });
  await run({}, { runId: "same" });
  assert.notEqual(reportDocs.get(name).content_b64, "old");
  assert.equal(reportDocs.get(name).content_b64, before);
});
// ---------------------------------------------------------------- the period the question names
const no90 = (r) => assert.ok(!/ {2}| \.(?:\s|$)/m.test(r.summary.split("\n\n")[0]) && !/\b90[ -]days?\b/i.test(r.summary), "no text says 90 days");

await check("7 days: the period is named, sizes are not judged, a VM short of memory still is", async () => {
  const spans = [];
  const r = await run({ on: (u, path, init) => { if (/CostManagement/.test(path)) spans.push(JSON.parse(init.body).timePeriod); return null; } }, { days: 7 });
  assert.match(r.summary, /^Azure cost review for the last 7 days: /);
  assert.ok(spans.every((s) => s.from === "2026-12-16T00:00:00Z" && s.to === "2026-12-22T23:59:59Z"));
  near(r.data.windowCost, DAILY * 7 + 7 * 3); assert.equal(r.data.metricDays, 7); assert.equal(r.data.weeks.length, 1);
  assert.ok(r.data.findings.every((f) => !["Rightsize", "Reservation", "Compute"].includes(f.area)));
  assert.ok(found(r, "app-1_os").length === 0, "no smaller disk type from 7 days either");
  assert.match(r.data.missing.join(" "), /were not judged, because the period is under 14 days/);
  assert.ok(r.data.estimate); assert.match(r.summary, /Estimate for the next 30 days: about USD [\d.,]+\. It is the daily average of 2026-12-16 to 2026-12-22/);
  no90(r);
  const full = await run({ on: gives(VM, { "Available Memory Bytes": () => [0.05 * 64 * GB, 0.04 * 64 * GB] }) }, { days: 7 });
  assert.equal(found(full, "app-1", "Capacity").length, 1);
});

await check("13 days judge no size, 14 days do", async () => {
  const sized = async (days) => (await run({}, { days })).data.findings.filter((f) => ["Rightsize", "Reservation"].includes(f.area)).length;
  assert.equal(await sized(13), 0); assert.equal(await sized(14), 3);
});

await check("a past calendar month: its own days, no estimate and no monthly saving", async () => {
  const asked = []; const hosts = [];
  const r = await run({
    on: (u, path) => { if (/Insights\/metrics$/.test(path) && !/blobServices/.test(path)) asked.push(u.searchParams.get("timespan")); return null; },
    hosts: async (days, hoursAgo) => { hosts.push([days, hoursAgo]); return { usage: [], source: "", note: "" }; },
  }, { days: 30, from: "2026-11-01", to: "2026-11-30", runId: "nov" });
  assert.match(r.summary, /^Azure cost review for 1 to 30 November 2026: /); assert.equal(r.data.label, "1 to 30 November 2026");
  assert.ok(asked.length && asked.every((s) => s === "2026-11-01T00:00:00Z/2026-12-01T00:00:00Z"));
  assert.deepEqual(hosts, [[30, 22 * 24 + 13]]);
  near(r.data.windowCost, DAILY * 30 + 30); near(r.data.monthlyCost, DAILY * 30 + 30);
  assert.equal(r.data.estimate, null); assert.equal(r.data.current, false); assert.equal(r.data.totalSaving, null);
  assert.match(r.data.missing.join(" "), /next 30 days were not estimated.*ended on 30 November 2026/);
  assert.ok(r.data.findings.length > 0); assert.ok(r.data.findings.every((f) => f.monthly == null && f.upTo == null));
  assert.ok(r.data.findings.some((f) => f.area === "Rightsize"), "30 measured days are enough to judge a size");
  assert.ok(r.data.findings.every((f) => !/n\/a|a month now|\bnow\b/.test(f.evidence)), "an old period is not called now");
  assert.match(r.data.detail.find((d) => d.name === "backups").usage.join(), /held 800 GB at the end/);
  no90(r);
  const pdf = Buffer.from(reportDocs.get(r.pdf.split("/").pop()).content_b64, "base64").toString("latin1");
  assert.match(pdf, /report: 1 to 30 November 2026/);
});

await check("a period Azure keeps no usage for any more: cost only, and it says so", async () => {
  let metrics = 0;
  const r = await run({ on: (u, path) => { if (/Insights/.test(path) && !/blobServices/.test(path)) metrics += 1; return null; } }, { from: "2026-08-01", to: "2026-08-31" });
  assert.equal(metrics, 0); assert.equal(r.data.metricDays, 0); near(r.data.windowCost, DAILY * 31 + 30);
  assert.match(r.data.missing.join(" "), /Usage is missing for the whole period: Azure keeps usage metrics for 93 days, and 1 to 31 August 2026 is older/);
  assert.match(r.summary, /Usage was not read/);
  assert.ok(r.data.findings.every((f) => !["Rightsize", "Reservation", "Compute"].includes(f.area))); no90(r);
  const half = await run({}, { from: "2026-09-01", to: "2026-09-30" });
  assert.match(half.data.missing.join(" "), /usage covers only 22 to 30 September 2026 \(9 days\) while cost covers 30/);
  assert.match(half.data.missing.join(" "), /usage covers under 14 days of the period/);
});

await check("a period with today in it: today is in the total, not in an average, and it says so", async () => {
  // Today has cost only 1 so far, on one resource.
  const on = (u, path, init) => {
    if (!/CostManagement/.test(path)) return null;
    const body = JSON.parse(init.body); if (body.dataset.granularity !== "Daily") return null;
    const from = Date.parse(body.timePeriod.from);
    return json({ properties: { columns: ["Cost", "UsageDate", "ResourceId", "ServiceName", "Currency"].map((name) => ({ name })), rows: Array.from({ length: 23 }, (_, d) => [d === 22 ? 1 : 10, Number(new Date(from + d * DAY).toISOString().slice(0, 10).replaceAll("-", "")), VM.toLowerCase(), "Virtual Machines", "USD"]) } });
  };
  const r = await run({ on }, { from: "2026-12-01", to: "2026-12-23" });
  assert.match(r.summary, /^Azure cost review for 1 to 23 December 2026: /); assert.match(r.summary, /today so far included/);
  near(r.data.windowCost, 221); near(r.data.monthlyCost, 300); near(r.data.estimate.next30, 300); assert.equal(r.data.estimate.to, "2026-12-22");
  near(r.data.vmRows.find((v) => v.monthly).monthly, 300);
  assert.match(r.data.missing.join(" "), /Today \(2026-12-23\) is part of the period, and its cost and usage are still coming in/);
  const only = await run({}, { from: "2026-12-23", to: "2026-12-23" });
  assert.match(only.summary, /^Azure cost review for 23 December 2026: /); assert.equal(only.data.monthlyCost, null); assert.equal(only.data.estimate, null); no90(only);
});

await check("no period is 90 days, and dates that make no sense are refused", async () => {
  const r = await run({}, { days: undefined });
  assert.match(r.summary, /^Azure cost review for the last 90 days: /); assert.equal(r.data.days, 90); assert.equal(r.data.from, "2026-09-24");
  for (const [from, to, why] of [["2027-01-01", "2027-01-31", /has not begun/], ["2026-11-15", "2026-11-01", /ends before it starts/], ["2026-02-30", "2026-03-02", /not two dates/], ["2026-11-01", "", /not two dates/]]) {
    const bad = await run({}, { from, to }); assert.equal(bad.ok, false); assert.match(bad.summary, why);
  }
  const long = await run({}, { from: "2024-01-01", to: "2026-11-30" });
  assert.equal(long.data.days, 365); assert.match(long.data.missing.join(" "), /only the last 365 days/);
});
console.log(`${n} checks passed`);
