type Clock = { hour: number; minute: number };
export type LogWindow = { start: number; end: number; label: string };

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;
/** Used only when the question names no time. */
export const DEFAULT_LOG_MINUTES = 30;
/** Loki refuses a query over more than about 30 days. */
const MAX_SPAN = 30 * DAY;

const COUNTS: Record<string, number> = {
  a: 1, an: 1, one: 1, two: 2, three: 3, four: 4, five: 5, six: 6, seven: 7, eight: 8, nine: 9, ten: 10, twelve: 12, fifteen: 15, twenty: 20, thirty: 30,
  couple: 2, "a couple": 2, "couple of": 2, "a couple of": 2, few: 3, "a few": 3, half: 0.5, "half a": 0.5, "half an": 0.5,
};
const COUNT = String.raw`\d{1,4}(?:\.\d{1,2})?|(?:a\s+)?couple(?:\s+of)?|(?:a\s+)?few|half(?:\s+an?)?|an?|one|two|three|four|five|six|seven|eight|nine|ten|twelve|fifteen|twenty|thirty`;
const UNIT = String.raw`minutes?|mins?|hours?|hrs?|days?|weeks?|months?`;

/** People here write IST. A question that says UTC means UTC, which is what the containers log in. */
function zoneOf(text: string) {
  return /\b(utc|gmt)\b/i.test(text) ? { offset: "+00:00", name: "UTC", tz: "UTC" } : { offset: "+05:30", name: "IST", tz: "Asia/Kolkata" };
}

function to24(hour: number, ampm: string) {
  const afternoon = ampm.toLowerCase().startsWith("p");
  if (afternoon) return hour === 12 ? 12 : hour + 12;
  return hour === 12 ? 0 : hour;
}

function clockIn(at: number, timeZone: string, hour12: boolean) {
  return new Intl.DateTimeFormat("en-US", { timeZone, hour: hour12 ? "numeric" : "2-digit", minute: "2-digit", hourCycle: hour12 ? "h12" : "h23" }).format(at);
}

function dayIn(at: number, timeZone: string) {
  return new Intl.DateTimeFormat("en-CA", { timeZone, year: "numeric", month: "2-digit", day: "2-digit" }).format(at);
}

/** The clock times in a sentence: 11:42am, 3 pm, 14:05. "3 to 5 pm" is 3 pm to 5 pm. */
function clocks(text: string) {
  const full = text.replace(/\b(\d{1,2})((?::\d{2})?)\s*(to|and|until|till|-|–)\s*(\d{1,2})((?::\d{2})?)\s*([ap])\.?m\b\.?/gi, (_, h1, m1, join, h2, m2, half) => {
    // "11 to 1 pm" starts before noon.
    const first = Number(h1) % 12 > Number(h2) % 12 ? (half.toLowerCase() === "p" ? "a" : "p") : half;
    return `${h1}${m1} ${first}m ${join} ${h2}${m2} ${half}m`;
  });
  const found: Clock[] = [];
  const pattern = /(?<![\d:.-])(?:(\d{1,2})(?:[:.](\d{2})|[ \t]+(\d{2}))?\s*(a\.?m\b\.?|p\.?m\b\.?)|([01]?\d|2[0-3]):([0-5]\d)(?!\s*[ap]\.?m|[\d:]))/gi;
  for (const match of full.matchAll(pattern)) {
    if (match[5] !== undefined) {
      found.push({ hour: Number(match[5]), minute: Number(match[6]) });
      continue;
    }
    const hour12 = Number(match[1]);
    const minute = Number(match[2] || match[3] || 0);
    if (hour12 < 1 || hour12 > 12 || minute > 59) continue;
    found.push({ hour: to24(hour12, match[4]), minute });
  }
  return found;
}

/** A clock time on the day the question means: today, or yesterday when it says so or when today's has not come yet. */
function clockAt(clock: Clock, text: string, now: Date) {
  const zone = zoneOf(text);
  const day = dayIn(now.getTime() - (/\byesterday\b/i.test(text) ? DAY : 0), zone.tz);
  const at = Date.parse(`${day}T${String(clock.hour).padStart(2, "0")}:${String(clock.minute).padStart(2, "0")}:00${zone.offset}`);
  return at > now.getTime() ? at - DAY : at;
}

function named(at: number, text: string, now: Date) {
  const zone = zoneOf(text);
  const day = dayIn(at, zone.tz);
  return `${clockIn(at, zone.tz, true)}${day === dayIn(now.getTime(), zone.tz) ? "" : ` on ${day}`}`;
}

/** Two clock times in the question, such as 11:42am to 12:20pm. */
export function clockRange(text: string, now = new Date()): LogWindow | null {
  const found = clocks(text);
  if (found.length < 2) return null;
  const start = clockAt(found[0], text, now);
  const length = ((found[1].hour * 60 + found[1].minute - found[0].hour * 60 - found[0].minute + 1440) % 1440) * MINUTE || DAY;
  // 11:42pm to 12:20am is the next morning. A window never ends in the future.
  const end = Math.min(start + length, now.getTime());
  return { start, end, label: `${named(start, text, now)} to ${named(end, text, now)} ${zoneOf(text).name}` };
}

function endingNow(span: number, words: string, now: Date): LogWindow {
  const kept = Math.min(span, MAX_SPAN);
  const end = now.getTime();
  const start = end - kept;
  const text = kept < span ? "the last 30 days (the longest one log query allows)" : words;
  // Containers log in UTC and people here read IST, so a short window shows both.
  const label =
    kept <= DAY
      ? `${text} (${clockIn(start, "Asia/Kolkata", true)} to ${clockIn(end, "Asia/Kolkata", true)} IST, ${clockIn(start, "UTC", false)} to ${clockIn(end, "UTC", false)} UTC)`
      : text;
  return { start, end, label };
}

/** "in the last hour", "past 30 minutes", "last 24h", "5 hours logs", "2 days ago". The window ends now. */
export function relativeRange(text: string, now = new Date()): LogWindow | null {
  const match =
    new RegExp(String.raw`\b(?:last|past|previous)\s+(?:(${COUNT})[\s-]*)?(${UNIT}|hr|h|m|d)\b`, "i").exec(text) ||
    /\bnow-(\d{1,4})(h|m|d)\b/i.exec(text) ||
    // Without "last" the count is required, and "every 5 minutes" or "after 2 hours" is not a period to read. Nor is "3 times a day".
    new RegExp(String.raw`(?<!\b(?:every|each|after|than|takes?|took)\s+|[\w.-])(${COUNT.replace("|an?|", "|")})[\s-]*(${UNIT}|h)\b`, "i").exec(text);
  if (!match) return null;
  const words = (match[1] || "").toLowerCase().replace(/\s+/g, " ");
  const count = words ? COUNTS[words] ?? Number(words) : 1;
  if (!count) return null;
  const month = /^mo/i.test(match[2]);
  if (month) return endingNow(count * 30 * DAY, "the last 30 days", now);
  const unit = match[2].toLowerCase()[0];
  const size = unit === "m" ? MINUTE : unit === "h" ? HOUR : unit === "d" ? DAY : 7 * DAY;
  if (count === 0.5 && unit === "h") return endingNow(30 * MINUTE, "the last 30 minutes", now);
  const word = unit === "m" ? "minute" : unit === "h" ? "hour" : unit === "d" ? "day" : "week";
  return endingNow(count * size, count === 1 ? `the last ${word}` : `the last ${count} ${word}s`, now);
}

/** "since 3 pm", "after 14:30", "today", "since yesterday", "yesterday". */
function sinceRange(text: string, now: Date): LogWindow | null {
  const zone = zoneOf(text);
  const end = now.getTime();
  const [clock] = clocks(text);
  if (clock && /\b(since|after|from|starting)\b/i.test(text)) {
    const start = clockAt(clock, text, now);
    return { start, end, label: `${named(start, text, now)} to now (${named(end, text, now)} ${zone.name})` };
  }
  const midnight = Date.parse(`${dayIn(end, zone.tz)}T00:00:00${zone.offset}`);
  if (/\byesterday\b/i.test(text)) {
    return /\b(since|from)\s+yesterday\b/i.test(text) ? { start: midnight - DAY, end, label: "yesterday and today" } : { start: midnight - DAY, end: midnight, label: "yesterday" };
  }
  // From six in the evening to six in the morning, or to now when the night is not over.
  if (/\b(last night|overnight)\b/i.test(text)) return { start: midnight - 6 * HOUR, end: Math.min(midnight + 6 * HOUR, end), label: `last night, 6 PM to 6 AM ${zone.name}` };
  if (/\b(today|(since|this) (this )?morning|since midnight)\b/i.test(text)) return { start: midnight, end, label: `today, since midnight ${zone.name}` };
  return null;
}

/** The time a question names, or null. Earlier lines win: the person's own words come before a plan's wording. */
export function logWindow(text: string, now = new Date()): LogWindow | null {
  for (const line of text.split("\n")) {
    const found = clockRange(line, now) || relativeRange(line, now) || sinceRange(line, now);
    if (found) return found;
  }
  return null;
}

/** What a log read covers: the time the question names, else the last 30 minutes. */
export function logWindowOrDefault(text: string, now = new Date()): LogWindow {
  return logWindow(text, now) || endingNow(DEFAULT_LOG_MINUTES * MINUTE, `the last ${DEFAULT_LOG_MINUTES} minutes`, now);
}

/** The same period as docker logs options. */
export function dockerSince(text: string, now = new Date()) {
  const window = logWindowOrDefault(text, now);
  const iso = (at: number) => new Date(at).toISOString().replace(/\.\d+Z$/, "Z");
  return now.getTime() - window.end < MINUTE ? `--since ${Math.ceil((window.end - window.start) / MINUTE)}m` : `--since ${iso(window.start)} --until ${iso(window.end)}`;
}

/** The log environment a question names in words ("on sprouts-prod"). A database host is not one. Two environments are not one either. */
export function logEnvNamed(text: string) {
  const found = new Set<string>();
  for (const match of text.matchAll(/(?<![a-z0-9-])sprouts[- ](prod|test)(?:[- ](?:app|vm))*(?![a-z0-9]|[- ]db\b|-[a-z0-9])/gi)) found.add(`sprouts-${match[1].toLowerCase()}`);
  if (/(?<![a-z0-9-])metantz(?![a-z0-9-])/i.test(text)) found.add("metantz");
  return found.size === 1 ? [...found][0] : "";
}

/** "on production" or "on staging" without a server name. Production is every server but the test one (metantz is production too). */
export function logStageNamed(text: string): "production" | "test" | "" {
  const prod = /(?<![\w-])(?:prod|production)(?![\w-])/i.test(text);
  const test = /(?<![\w-])(?:on|in|from|for)\s+(?:the\s+)?(?:test|staging|stage|dev)(?![\w-])|(?<![\w-])(?:test|staging|stage|dev)\s+(?:servers?|env|environment|vms?|logs?)(?![\w-])/i.test(text);
  return prod === test ? "" : prod ? "production" : "test";
}

/** The texts a log filter looks for: "error OR crash" and "error|crash" are two texts, not one phrase. */
export function logNeedles(query: string) {
  const clean = query.slice(0, 400).replace(/["'\\`{}]/g, " ").split(/\s+OR\s+|\|/i).map((part) => part.replace(/\s+/g, " ").trim().slice(0, 80));
  return [...new Set(clean.filter(Boolean))].slice(0, 12);
}
