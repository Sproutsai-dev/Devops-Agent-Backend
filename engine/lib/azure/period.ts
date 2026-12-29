/** The period the cost report covers: whole UTC days, first and last day included. */

const DAY = 86400_000;
/** One Cost Management query covers about a year; 366 lets a leap year through whole. */
const MAX_DAYS = 366;
const MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];

export type Period = {
  /** First and last day, as YYYY-MM-DD. */
  from: string;
  to: string;
  days: number;
  /** Start of the first day, and end of the last one, in ms. */
  start: number;
  end: number;
  /** The period ends today, so its last day is still being billed. */
  today: boolean;
  /** The period ends yesterday or today, so its rate is today's rate. An older one says nothing about now. */
  current: boolean;
  /** "the last 30 days" or "1 to 30 November 2026". */
  label: string;
  /** Why the period is shorter than asked for, when it is. */
  note: string;
};

export const isoDay = (at: number) => new Date(at).toISOString().slice(0, 10);

/** 1 to 30 November 2026, with the month or year written once when both days share it. */
export function daysText(from: string, to: string) {
  const parts = (day: string) => ({ d: Number(day.slice(8)), m: MONTHS[Number(day.slice(5, 7)) - 1], y: day.slice(0, 4) });
  const [a, b] = [parts(from), parts(to)];
  const last = `${b.d} ${b.m} ${b.y}`;
  if (from === to) return last;
  if (a.y !== b.y) return `${a.d} ${a.m} ${a.y} to ${last}`;
  return a.m === b.m ? `${a.d} to ${last}` : `${a.d} ${a.m} to ${last}`;
}

const dayStart = (text: string) => {
  const at = /^\d{4}-\d{2}-\d{2}$/.test(text) ? Date.parse(`${text}T00:00:00Z`) : NaN;
  return Number.isFinite(at) && isoDay(at) === text ? at : NaN;
};

/** The period from `from` and `to`, else the last `days` whole days. A string says why the dates cannot be used. */
export function reviewPeriod(opts: { days?: number; from?: string; to?: string }, now: number): Period | string {
  const today = Math.floor(now / DAY) * DAY;
  let start: number;
  let last: number;
  let note = "";
  if (opts.from || opts.to) {
    start = dayStart(opts.from || "");
    last = dayStart(opts.to || "");
    if (!Number.isFinite(start) || !Number.isFinite(last)) return `The period "${opts.from || "?"} to ${opts.to || "?"}" is not two dates like 2026-11-01`;
    if (last < start) return `The period ${opts.from} to ${opts.to} ends before it starts`;
    if (start > today) return `The period ${opts.from} to ${opts.to} has not begun yet`;
    if (last > today) last = start === today ? today : today - DAY;
  } else {
    last = today - DAY;
    start = today - Math.max(1, Math.round(opts.days || 90)) * DAY;
  }
  if ((last - start) / DAY + 1 > MAX_DAYS) {
    start = last - 364 * DAY;
    note = "Azure answers for about one year of cost at a time, so only the last 365 days of the period are covered.";
  }
  const days = Math.round((last - start) / DAY) + 1;
  const from = isoDay(start);
  const to = isoDay(last);
  return {
    from, to, days, start, end: last + DAY, note,
    today: last === today,
    current: last >= today - DAY,
    label: last === today - DAY && days > 1 ? `the last ${days} days` : daysText(from, to),
  };
}
