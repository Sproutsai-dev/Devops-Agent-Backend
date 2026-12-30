/** The audit as a PDF that anybody can read: what matters first on page one, then one short card for each problem. */
import { INK, LEFT, Pages, QUIET, WIDTH, box, gap, para, put, stack, textWidth, type Piece, type Rgb } from "../pdf-page";
import { PRIORITY, WHO, entriesOf, plainGap, type Entry } from "./plain";
import { SEVERITIES, tally, type Covered, type Finding, type Severity } from "./types";

const COLOR: Record<Severity, Rgb> = { critical: [0.72, 0.11, 0.11], high: [0.79, 0.32, 0.05], medium: [0.62, 0.45, 0.02], low: [0.16, 0.4, 0.62], info: [0.38, 0.41, 0.47] };
const PALE: Record<Severity, Rgb> = { critical: [0.99, 0.93, 0.93], high: [0.995, 0.945, 0.915], medium: [0.99, 0.965, 0.89], low: [0.925, 0.955, 0.985], info: [0.95, 0.955, 0.965] };
const WHITE: Rgb = [1, 1, 1];
const RULE: Rgb = [0.86, 0.87, 0.89];
const PAD = 14;
const things = (count: number, one: string, many = `${one}s`) => `${count} ${count === 1 ? one : many}`;

const heading = (text: string, color: Rgb = INK) => stack(gap(6), para(text, LEFT, WIDTH, { size: 16, bold: true, color }), gap(4));

/** "HIGH  Fix this week" on the colour of the level. */
function badge(level: Severity, x: number): Piece {
  const text = `${PRIORITY[level].name.toUpperCase()}: ${PRIORITY[level].when}`;
  return { height: 17, draw: [box(x, 0, textWidth(text, 8.5, true) + 14, 15, COLOR[level]), put(text, x + 7, 10.6, { size: 8.5, bold: true, color: WHITE })] };
}

const LABEL = 92;
const TEXT_AT = LEFT + PAD + LABEL;
const TEXT_WIDTH = WIDTH - PAD * 2 - LABEL;
/** A label on the left and its text on the right, so the eye finds the same thing in the same place on every card. */
const part = (label: string, text: string): Piece[] => {
  if (!text) return [];
  const body = para(text, TEXT_AT, TEXT_WIDTH, { size: 10.5 });
  return [{ height: body.height + 5, draw: [put(label, LEFT + PAD, 10.5, { size: 9.5, bold: true, color: QUIET }), ...body.draw] }];
};

/** One row per place: its name, what is special there, and the small ticket number. */
function placeRows(entry: Entry, doubt: boolean): Piece[] {
  return entry.places.map((place, at) => {
    const left = para([place.name, place.detail].filter(Boolean).join(": ") + (place.sure || doubt ? "" : " (please check first)"), TEXT_AT, TEXT_WIDTH - 82, { size: 10.5 });
    const ticket = `Ticket ${place.id}`;
    const label = entry.places.length === 1 ? "Where" : `Where (${entry.places.length})`;
    return { height: left.height + 1, draw: [...(at ? [] : [put(label, LEFT + PAD, 10.5, { size: 9.5, bold: true, color: QUIET })]), ...left.draw, put(ticket, LEFT + WIDTH - PAD - textWidth(ticket, 8), 10.5, { size: 8, color: QUIET })] };
  });
}

/** The card in pieces that may stand on different pages: the text, and then the places. */
function card(entry: Entry, number: number): Piece[] {
  const doubt = entry.places.every((place) => !place.sure);
  const top = stack(
    gap(9),
    badge(entry.severity, LEFT + PAD),
    gap(4),
    para(`${number}. ${entry.title}`, LEFT + PAD, WIDTH - PAD * 2, { size: 13, bold: true }),
    gap(4),
    ...(doubt ? [para("This may be harmless. Please check it before you change anything.", LEFT + PAD, WIDTH - PAD * 2, { size: 10, bold: true, color: COLOR[entry.severity] }), gap(4)] : []),
    ...part("What is wrong", entry.worse ? `The same kind of problem as number ${entry.worse}, but less dangerous here.` : entry.means),
    ...part("What to do", entry.worse ? `The same as for number ${entry.worse}.` : entry.todo),
    ...part("Side effects", entry.care),
    ...part("Who can fix it", WHO[entry.who]),
  );
  const rows = placeRows(entry, doubt);
  const pieces = rows.length <= 8 ? [stack(top, ...rows, gap(8))] : [stack(top, ...rows.slice(0, 4)), ...rows.slice(4, -1), stack(rows[rows.length - 1], gap(8))];
  return pieces.map((piece) => ({ height: piece.height, draw: [box(LEFT, 0, WIDTH, piece.height, PALE[entry.severity]), box(LEFT, 0, 4, piece.height, COLOR[entry.severity]), ...piece.draw] }));
}

/** The low ones and the facts are short: a line of what, a line of what to do, and the names. */
function shortRow(entry: Entry, number: number): Piece {
  const names = entry.places.map((place) => [place.name, place.detail].filter(Boolean).join(": "));
  const where = names.length > 12 ? `${names.slice(0, 12).join(", ")} and ${names.length - 12} more` : names.join(", ");
  const x = LEFT + PAD;
  const width = WIDTH - PAD;
  const body = stack(gap(7), para(`${number}. ${entry.title}`, x, width, { size: 11.5, bold: true }), gap(1), para(entry.worse ? `The same kind of problem as number ${entry.worse}, but less dangerous here.` : entry.means, x, width), para(entry.severity === "info" ? entry.todo : `What to do: ${entry.todo}`, x, width), para(`Where: ${where}`, x, width, { size: 9, color: QUIET }), gap(7));
  return { height: body.height, draw: [box(LEFT, 6, 3, body.height - 12, COLOR[entry.severity]), box(LEFT, body.height - 0.6, WIDTH, 0.6, RULE), ...body.draw] };
}

function verdict(counts: Record<Severity, number>) {
  if (counts.critical) return `Your systems need attention today. ${things(counts.critical, "problem")} ${counts.critical === 1 ? "is" : "are"} critical: strangers may be able to reach your data.`;
  if (counts.high) return `Nothing is critical, but ${things(counts.high, "problem")} should be fixed this week.`;
  if (counts.medium + counts.low) return "Nothing is urgent. The problems below can be fixed step by step.";
  return "No problems were found in the parts that could be checked.";
}

/** Four boxes: how many, how urgent, and what the word means. */
function levels(counts: Record<Severity, number>): Piece {
  const shown: Severity[] = ["critical", "high", "medium", "low"];
  const width = (WIDTH - 24) / 4;
  const boxes = shown.map((level, at) => {
    const x = LEFT + at * (width + 8);
    return { x, level, body: stack(gap(10), para(String(counts[level]), x + 10, width - 20, { size: 26, bold: true, color: COLOR[level], lead: 30 }), para(PRIORITY[level].name, x + 10, width - 20, { size: 12, bold: true }), para(PRIORITY[level].when, x + 10, width - 20, { size: 10, bold: true, color: COLOR[level] }), gap(4), para(PRIORITY[level].means, x + 10, width - 20, { size: 8.5, color: QUIET }), gap(9)) };
  });
  const height = Math.max(...boxes.map((one) => one.body.height));
  return { height, draw: boxes.flatMap((one) => [box(one.x, 0, width, height, PALE[one.level]), box(one.x, 0, width, 4, COLOR[one.level]), ...one.body.draw]) };
}

const WORDS: [string, string][] = [
  ["Container", "A box in which one app runs on a server."],
  ["Encryption", "Data is scrambled on its way, so that others cannot read it."],
  ["Firewall", "A gatekeeper that decides who may connect to a server."],
  ["Key", "A password for programs."],
  ["Port", "A numbered door of a server. Each service, such as a website or a database, uses its own."],
  ["Private network (VPN)", "A closed connection that only your team can use. Tailscale is one."],
  ["Server", "A computer that runs your websites, apps or databases."],
  ["Two-step sign-in (MFA)", "A password and a second proof, such as a code on your phone."],
];

export type ReportInput = { about: string; day: string; findings: Finding[]; coverage: Covered[]; places: Record<string, string>; technical: string; note?: string };

export function plainReport(input: ReportInput): Buffer {
  const { findings, coverage } = input;
  const counts = tally(findings);
  const entries = entriesOf(findings);
  const numbered = entries.map((entry, at) => ({ entry, number: at + 1 }));
  const problems = findings.length - counts.info;
  const kinds = entries.filter((entry) => entry.severity !== "info").length;
  const pages = new Pages();
  const text = (value: string, style = {}) => pages.add(para(value, LEFT, WIDTH, { size: 10.5, ...style }));

  // Page one: everything somebody needs who reads no further.
  pages.add(stack(para("Security report", LEFT, WIDTH, { size: 26, bold: true, lead: 32 }), para(`${input.about}, ${input.day}`, LEFT, WIDTH, { size: 11, color: QUIET }), gap(12)));
  pages.add(stack(para(verdict(counts), LEFT, WIDTH, { size: 13, bold: true }), gap(4)));
  if (problems) text(`The check found ${things(problems, "problem")}. Many are the same problem in several places, so this report describes ${things(kinds, "kind")} of problem. The check only looked. Nothing was changed.`);
  if (input.note) text(input.note, { color: QUIET });
  pages.add(gap(12));
  if (problems) pages.add(levels(counts));
  const urgent = numbered.filter(({ entry }) => entry.severity === "critical" || entry.severity === "high");
  const start = (urgent.length ? urgent : numbered.filter(({ entry }) => entry.severity !== "info")).filter(({ entry }) => !entry.worse).slice(0, 6);
  if (start.length) {
    pages.add(stack(gap(12), heading("Start here"), para("Fix these first, from top to bottom. The problem number leads you to the full explanation on the next pages.", LEFT, WIDTH, { size: 10 }), gap(4), ...start.map(({ entry, number }) => stack(para(`${entry.title} (problem ${number})`, LEFT, WIDTH, { size: 11, bold: true, color: COLOR[entry.severity] }), para(entry.todo, LEFT + 14, WIDTH - 14, { size: 10 }), gap(5)))));
  }
  pages.add(
    stack(
      gap(6),
      heading("How to read this report"),
      ...[
        "The most urgent problems come first. The colour and the label of each problem tell you when to act.",
        "A ticket number such as \"A-8BA639\" is only a name for one problem in one place, like the number on a parcel. It says nothing about how serious it is.",
        "To have a problem fixed, type \"fix finding\" and its ticket number in the DevOps agent. The agent shows you its plan and changes nothing before you approve it.",
        "Short names in brackets, such as (TLS 1.2), are for your technical team. You can skip them.",
        `Your technical team finds the exact details and commands in the second file, ${input.technical}.`,
      ].map((line) => ({ ...para(line, LEFT + 12, WIDTH - 12, { size: 10.5 }) })).map((piece) => ({ height: piece.height + 4, draw: [box(LEFT, 5, 4, 4, INK), ...piece.draw] })),
    ),
  );

  // The problems, the worst first.
  for (const level of SEVERITIES) {
    const rows = numbered.filter(({ entry }) => entry.severity === level);
    if (!rows.length) continue;
    const long = level !== "low" && level !== "info";
    if (long) pages.turn();
    const intro = stack(gap(long ? 0 : 14), heading(level === "info" ? "Good to know" : `${PRIORITY[level].name}: ${PRIORITY[level].when.toLowerCase()}`, COLOR[level]), para(`${PRIORITY[level].means} ${level === "info" ? "" : `${things(rows.length, "kind")} of problem in ${things(counts[level], "place")}.`}`, LEFT, WIDTH, { size: 10.5, color: QUIET }), gap(8));
    pages.add(intro, 150);
    for (const { entry, number } of rows) {
      if (long) {
        for (const piece of card(entry, number)) pages.add(piece);
        pages.add(gap(10));
      } else pages.add(shortRow(entry, number));
    }
  }

  // What nobody looked at.
  const full = coverage.filter((row) => row.state === "checked").length;
  const open = coverage.filter((row) => row.state !== "checked");
  if (coverage.length) {
    pages.add(stack(gap(16), heading("What could not be checked"), para(open.length ? `${full} of ${coverage.length} parts of your systems were checked completely. The parts below were not, so there may be problems in them that this report does not show.` : `All ${coverage.length} parts of your systems were checked completely.`, LEFT, WIDTH, { size: 10.5 }), gap(6)), 60);
    for (const row of open) {
      const x = LEFT + 96;
      const body = stack(gap(5), para(`${input.places[row.source] || row.source}: ${row.part}`, x, WIDTH - 96, { size: 10.5, bold: true }), para(plainGap(row.note), x, WIDTH - 96, { size: 9.5, color: QUIET }), gap(5));
      const color = row.state === "partly" ? COLOR.medium : COLOR.critical;
      pages.add({ height: body.height, draw: [put(row.state === "partly" ? "Partly checked" : "Not checked", LEFT, 15.5, { size: 9.5, bold: true, color }), box(LEFT, body.height - 0.6, WIDTH, 0.6, RULE), ...body.draw] });
    }
  }
  pages.add(stack(gap(16), heading("Words in this report"), ...WORDS.map(([word, meaning]) => { const body = para(meaning, LEFT + 150, WIDTH - 150); return { height: body.height + 4, draw: [put(word, LEFT, 10, { bold: true }), ...body.draw] }; })));
  return pages.finish(`Security report, ${input.day}`);
}
