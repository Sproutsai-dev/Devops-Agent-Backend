/** Actual cost from Azure Cost Management: per resource and day, per billed meter, and how each resource is priced. */
import type { ArmReader } from "./arm";
import { isoDay, type Period } from "./period";

const DAY = 86400_000;
export type DayRow = { date: string; id: string; service: string; cost: number };
export type MeterRow = { id: string; meter: string; unit: string; quantity: number; cost: number };
export type CostData = {
  from: string;
  to: string;
  currency: string;
  /** Amortized cost per day, resource and service. Null when Cost Management did not answer. */
  daily: DayRow[] | null;
  meters: MeterRow[] | null;
  pricing: { id: string; model: string; cost: number }[] | null;
  /** What was charged in the window, reservation purchases included. Null when it was not read. */
  billed: { total: number; reservations: number } | null;
  notes: string[];
};

export async function readCosts(arm: ArmReader, period: Pick<Period, "from" | "to">, whole: boolean, onStep?: (label: string) => void): Promise<CostData> {
  const { from, to } = period;
  const notes: string[] = [];
  const dim = (name: string) => ({ type: "Dimension", name });
  const body = (type: string, granularity: string, grouping: string[], quantity = false) => ({
    type,
    timeframe: "Custom",
    timePeriod: { from: `${from}T00:00:00Z`, to: `${to}T23:59:59Z` },
    dataset: {
      granularity,
      aggregation: { totalCost: { name: "Cost", function: "Sum" }, ...(quantity ? { usage: { name: "UsageQuantity", function: "Sum" } } : {}) },
      grouping: grouping.map(dim),
    },
  });
  let currency = "";
  const read = async (label: string, request: unknown) => {
    onStep?.(label);
    const answer = await arm.cost(request);
    if (!answer.ok) return { rows: null, error: answer.error };
    const at = (name: string) => answer.data.columns.indexOf(name);
    if (answer.data.rows.length && at("cost") < 0) return { rows: null, error: "Cost Management answered without a cost column" };
    const rows = answer.data.rows.map((row) => {
      const text = (name: string) => (at(name) < 0 ? "" : String(row[at(name)] ?? ""));
      const number = (name: string) => (at(name) < 0 ? 0 : Number(row[at(name)]) || 0);
      currency = currency || text("currency");
      return { text, number };
    });
    return { rows, error: "" };
  };

  // One after the other: Cost Management counts every query against a small per-minute allowance.
  const day = await read("Reading the cost of every resource for each day", body("AmortizedCost", "Daily", ["ResourceId", "ServiceName"]));
  if (!day.rows) {
    return { from, to, currency, daily: null, meters: null, pricing: null, billed: null, notes: [`Cost is missing from this report. ${day.error}. Reading it needs the Cost Management Reader role on the subscription.`] };
  }
  const daily = day.rows.map((row) => {
    const raw = row.text("usagedate");
    return { date: /^\d{8}$/.test(raw) ? `${raw.slice(0, 4)}-${raw.slice(4, 6)}-${raw.slice(6, 8)}` : raw.slice(0, 10), id: row.text("resourceid").toLowerCase(), service: row.text("servicename") || "Other", cost: row.number("cost") };
  });

  let meter = await read("Reading what each resource was billed for", body("AmortizedCost", "None", ["ResourceId", "Meter", "UnitOfMeasure"], true));
  if (!meter.rows) meter = await read("Reading what each resource was billed for", body("AmortizedCost", "None", ["ResourceId", "Meter"], true));
  if (!meter.rows) notes.push(`The billed quantities (GB, hours, operations) are not shown. ${meter.error}.`);
  const meters = meter.rows?.map((row) => ({ id: row.text("resourceid").toLowerCase(), meter: row.text("meter"), unit: row.text("unitofmeasure"), quantity: row.number("usagequantity"), cost: row.number("cost") })) ?? null;

  const model = await read("Reading which resources run on reservations", body("AmortizedCost", "None", ["ResourceId", "PricingModel"]));
  if (!model.rows) notes.push(`Which VMs run on a reservation could not be read, so reservation savings are not counted. ${model.error}.`);
  const pricing = model.rows?.map((row) => ({ id: row.text("resourceid").toLowerCase(), model: row.text("pricingmodel"), cost: row.number("cost") })) ?? null;

  let billed: CostData["billed"] = null;
  if (whole) {
    const invoice = await read("Reading what was charged, reservation purchases included", body("ActualCost", "None", ["PricingModel", "ChargeType"]));
    if (invoice.rows) {
      billed = {
        total: invoice.rows.reduce((sum, row) => sum + row.number("cost"), 0),
        reservations: invoice.rows.filter((row) => /purchase/i.test(row.text("chargetype"))).reduce((sum, row) => sum + row.number("cost"), 0),
      };
    } else notes.push(`The amount charged (invoice basis) could not be read. ${invoice.error}.`);
  }

  // The queries describe one bill, so their totals must agree.
  const total = daily.reduce((sum, row) => sum + row.cost, 0);
  for (const [name, rows] of [["billed quantities", meters], ["pricing model", pricing]] as const) {
    if (!rows) continue;
    const other = rows.reduce((sum, row) => sum + row.cost, 0);
    if (Math.abs(other - total) > Math.max(1, total * 0.01)) notes.push(`Cost Management's own answers differ: by day the total is ${total.toFixed(2)}, by ${name} it is ${other.toFixed(2)}.`);
  }
  return { from, to, currency, daily, meters, pricing, billed, notes };
}

export type Estimate = { next30: number; low: number; high: number; from: string; to: string; daysUsed: number; /** Whole weeks the range comes from. */ weeks: number; byId: Map<string, number> };

/**
 * The next 30 days if nothing changes: the average of the last 14 settled days, times 30. The range is the cheapest and the
 * dearest of the last four weeks at the same length. Azure posts cost up to two days late, so the last days only count once
 * their total looks complete next to the week before.
 */
export function estimateNext(daily: DayRow[], to: string): Estimate | null {
  const byDay = new Map<string, number>();
  for (const row of daily) byDay.set(row.date, (byDay.get(row.date) || 0) + row.cost);
  let end = Date.parse(`${to}T00:00:00Z`);
  const dayTotal = (at: number) => byDay.get(isoDay(at)) || 0;
  for (let back = 0; back < 3; back += 1) {
    const before = Array.from({ length: 7 }, (_, i) => dayTotal(end - (i + 1) * DAY)).sort((a, b) => a - b)[3];
    if (dayTotal(end) >= before * 0.8) break;
    end -= DAY;
  }
  const first = Math.min(...[...byDay.keys()].map((d) => Date.parse(`${d}T00:00:00Z`)));
  const available = Math.round((end - first) / DAY) + 1;
  if (!Number.isFinite(available) || available < 7) return null;
  const used = Math.min(14, available);
  const since = isoDay(end - (used - 1) * DAY);
  const until = isoDay(end);
  const byId = new Map<string, number>();
  let sum = 0;
  for (const row of daily) {
    if (row.date < since || row.date > until) continue;
    sum += row.cost;
    byId.set(row.id, (byId.get(row.id) || 0) + (row.cost / used) * 30);
  }
  const weeks: number[] = [];
  for (let week = 0; week < 4 && (week + 1) * 7 <= available; week += 1) {
    let cost = 0;
    for (let i = 0; i < 7; i += 1) cost += dayTotal(end - (week * 7 + i) * DAY);
    weeks.push((cost / 7) * 30);
  }
  const next30 = (sum / used) * 30;
  return { next30, low: Math.min(next30, ...weeks), high: Math.max(next30, ...weeks), from: since, to: until, daysUsed: used, weeks: weeks.length, byId };
}

/** Seven-day totals, oldest first, ending on the last day of the window. A first part week is left out. */
export function weekly(daily: DayRow[], days: number, to: string) {
  const end = Date.parse(`${to}T00:00:00Z`);
  const count = Math.floor(days / 7);
  const out = Array.from({ length: count }, (_, i) => ({ from: isoDay(end - ((count - i) * 7 - 1) * DAY), cost: 0 }));
  for (const row of daily) {
    const back = Math.floor((end - Date.parse(`${row.date}T00:00:00Z`)) / DAY / 7);
    const at = count - 1 - back;
    if (at >= 0 && at < count) out[at].cost += row.cost;
  }
  return out;
}
