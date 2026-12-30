/**
 * The security audit: every connected cloud, the inside of every server, DNS and the monitoring, joined into findings
 * with a solution each. It only reads. A finding keeps the exact steps that would fix it, and those run only as a plan
 * an admin approved (app/decide/audit.py).
 */
import { find, insert, patch, put } from "../db";
import type { FleetMachine } from "../fleet-inventory";
import { renderPdf, type PdfBlock } from "../pdf-report";
import { consoleReader, pool, type ArmReader } from "../azure/arm";
import { auditAzure, type CloudAudit } from "./azure";
import { readCloud, type CloudAnswer } from "./backend-clouds";
import { auditDns, type DnsDeps } from "./dns";
import { auditMonitoring, type MonitoringInput } from "./monitoring";
import { exposureFindings, type Inside } from "./ports";
import { auditFlows, type Place, type Route } from "./flows";
import { auditServer, type AuditedServer, type RunScript } from "./server";
import { auditWindows, type RunWindows } from "./windows";
import { PRIORITY, entriesOf, type Entry } from "./plain";
import { plainReport } from "./report";
import { SEVERITIES, emptyArea, isPublicIp, ordered, plural, some, tally, type AreaResult, type Covered, type Exposure, type Finding, type Severity, type Source } from "./types";

export type Scope = "all" | Source;
export type AuditOptions = { scope?: string; target?: string; domain?: string; only?: string; chatId?: string; runId?: string; onProgress?: (update: { summary: string; percent: number }) => void };
export type AuditDeps = {
  arm?: () => Promise<ArmReader>;
  cloud: (name: "aws" | "gcp") => Promise<CloudAnswer>;
  machines: () => Promise<FleetMachine[]>;
  run: RunScript;
  /** Windows machines are opened only when this is given. */
  runWindows?: RunWindows;
  monitoring: () => Promise<Omit<MonitoringInput, "machines">>;
  domains?: () => string[];
  /** Public addresses of a host name. */
  resolve?: (host: string) => Promise<string[]>;
  dns?: DnsDeps;
  save?: boolean;
  now?: number;
};
type Stored = { id: string; scope: string; target: string; created_at: string; findings_json?: string; checked_json?: string };

const SCOPES: Record<Scope, string> = { all: "your infrastructure", azure: "Azure", aws: "AWS", gcp: "Google Cloud", server: "the servers", dns: "domains and DNS", monitoring: "monitoring" };
const flat = (text: string) => text.toLowerCase().replace(/[^a-z0-9]+/g, "");

export function scopeOf(text = ""): Scope {
  const word = text.toLowerCase().trim();
  if (/^(server|servers|vm|vms|containers?|nginx)$/.test(word)) return "server";
  if (/^(google|google cloud)$/.test(word)) return "gcp";
  return word in SCOPES ? (word as Scope) : "all";
}

function add(to: AreaResult, from: AreaResult) {
  to.findings.push(...from.findings);
  to.checked.push(...from.checked);
  to.missing.push(...from.missing);
  to.coverage.push(...from.coverage);
}

/** Why a machine of the fleet is not opened. Empty when it is. */
const isWindows = (machine: FleetMachine) => machine.role === "windows" || /windows/i.test(machine.azure?.os || machine.tailnet?.os || "");
function notOpened(machine: FleetMachine, windows: boolean): string {
  if (isWindows(machine) && (!windows || machine.role !== "windows")) return "it runs Windows and the agent has no sign-in for it. Add it to config/machines.json with the role windows";
  if (machine.azure && machine.azure.power && !/running/i.test(machine.azure.power)) return "it is switched off";
  if (machine.keyState === "missing" || machine.keyState === "not_mapped") return "its SSH key is not on the agent's server";
  if (machine.tailnet && !machine.tailnet.online && !machine.azure) return "it is offline on Tailscale";
  return "";
}

const AREAS: Record<Source, string> = { azure: "Azure", aws: "AWS", gcp: "Google Cloud", server: "Machines", dns: "DNS", monitoring: "Monitoring" };

/** The coverage rows in a fixed order, and one line that counts them. */
export function coverageOf(rows: Covered[]) {
  const order = Object.keys(AREAS);
  const sorted = [...rows].sort((a, b) => order.indexOf(a.source) - order.indexOf(b.source));
  const count = (state: Covered["state"]) => rows.filter((row) => row.state === state).length;
  return { rows: sorted, text: `${count("checked")} of ${plural(rows.length, "part")} fully checked, ${count("partly")} partly, ${count("not checked")} not checked.` };
}

export async function securityAudit(options: AuditOptions, deps: AuditDeps): Promise<{ ok: boolean; summary: string; findings: Finding[]; missing: string[] }> {
  const scope = scopeOf(options.scope);
  const target = (options.target || "").trim();
  const only = (options.only || "").trim().toUpperCase();
  const now = deps.now ?? Date.now();
  const tell = (summary: string, percent: number) => options.onProgress?.({ summary, percent });
  const total = emptyArea();
  const wanted = (area: Scope) => scope === "all" || scope === area;
  const why = (err: unknown) => (err instanceof Error ? err.message : String(err)).split("\n")[0].slice(0, 200);

  // Clouds ----------------------------------------------------------------------------------------------------
  // The servers need the firewall rules around them, and DNS needs to know which addresses are yours.
  const needsClouds = scope !== "monitoring";
  const cloud = async (name: "azure" | "aws" | "gcp"): Promise<CloudAudit | null> => {
    if (!needsClouds || (["azure", "aws", "gcp"].includes(scope) && scope !== name)) return null;
    try {
      const read = name === "azure" ? await auditAzure(await (deps.arm || (() => consoleReader()))()) : readCloud(name, await deps.cloud(name));
      tell(`${SCOPES[name]}: ${plural(read.area.findings.length + read.exposures.length, "thing")} to look at`, 25);
      return read;
    } catch (err) {
      total.missing.push(`${SCOPES[name]} was not checked: ${why(err)}.`);
      return null;
    }
  };
  tell("Reading Azure, AWS and Google Cloud", 5);
  const [clouds, fleet] = await Promise.all([
    Promise.all((["azure", "aws", "gcp"] as const).map(cloud)),
    scope === "dns" ? Promise.resolve([]) : deps.machines().catch((err) => {
      total.missing.push(`The list of servers could not be read: ${why(err)}.`);
      return [];
    }),
  ]);
  const read = clouds.filter((item): item is CloudAudit => Boolean(item));
  const exposures = read.flatMap((item) => item.exposures);
  for (const [at, name] of (["azure", "aws", "gcp"] as const).entries()) if (clouds[at] && wanted(name)) add(total, clouds[at]!.area);

  // Servers ---------------------------------------------------------------------------------------------------
  const ipOf = (machine: FleetMachine) => machine.azure?.publicIp || (isPublicIp(machine.tailnet?.ip || "") ? machine.tailnet!.ip : "");
  const same = (exposure: Exposure, machine: FleetMachine) => (ipOf(machine) && ipOf(machine) === exposure.ip) || [machine.id, machine.azure?.name || "", machine.tailnet?.name || ""].some((name) => name && flat(name) === flat(exposure.machine));
  const named = (machine: FleetMachine) => !target || [machine.id, machine.azure?.name || "", machine.tailnet?.name || "", ipOf(machine)].some((name) => name && (flat(name) === flat(target) || flat(name).includes(flat(target))));
  const boxes = fleet.filter((machine) => machine.role !== "device" && named(machine) && (wanted("server") || scope === "monitoring" || exposures.some((item) => same(item, machine))));
  const opened = new Map<string, AuditedServer>();
  let done = 0;
  await pool(boxes, 5, async (machine) => {
    const reason = notOpened(machine, Boolean(deps.runWindows));
    const box = { id: machine.id, publicIp: ipOf(machine) || exposures.find((item) => same(item, machine))?.ip || "", cloud: Boolean(machine.azure || exposures.some((item) => same(item, machine))) };
    const result = reason || (isWindows(machine) ? await auditWindows(box, deps.runWindows!) : await auditServer(box, deps.run));
    done += 1;
    tell(`${machine.id}: ${typeof result === "string" ? "not checked" : `${plural(result.area.findings.length, "finding")}`} (${done} of ${plural(boxes.length, "server")})`, 25 + Math.round((done / boxes.length) * 45));
    if (typeof result === "string") {
      if (wanted("server")) total.coverage.push({ source: "server", part: machine.id, count: 0, state: "not checked", note: result.replace(/\.$/, "") });
      if (wanted("server")) total.missing.push(`${machine.id} was not opened: ${result.replace(/\.$/, "")}.`);
      return;
    }
    opened.set(machine.id, result);
    if (wanted("server")) {
      add(total, result.area);
      total.coverage.push({ source: "server", part: machine.id, count: result.area.findings.length, state: result.root && !result.area.missing.length ? "checked" : "partly", note: `${isWindows(machine) ? "Windows" : /dgx|gpu/.test(machine.role) ? "DGX / GPU machine" : "Linux"}, ${plural(result.listening.length, "open port")}, ${result.names.length ? `${plural(new Set(result.names.map((item) => item.name)).size, "container")}, ` : ""}${plural(result.flows.length, "kind")} of connection${result.root ? "" : ". The agent's login has no admin rights there"}` });
    }
  });
  if (wanted("server")) total.checked.push(`the inside of ${opened.size} of ${plural(boxes.length, "server")}`);
  let routes: Route[] = [];
  if (wanted("server") && opened.size) {
    const places: Place[] = fleet.map((machine) => ({ id: machine.id, env: machine.env, publicIp: ipOf(machine), addresses: [machine.azure?.privateIp, ipOf(machine), machine.tailnet?.ip, ...(machine.alsoOnTailnet || []).map((node) => node.ip)].filter((ip): ip is string => Boolean(ip)) }));
    const flows = await auditFlows({ opened: [...opened.values()], places, inner: read.flatMap((item) => item.inner), services: read.flatMap((item) => item.services), resolve: deps.resolve });
    routes = flows.routes;
    add(total, flows);
    total.coverage.push({ source: "server", part: "Traffic between machines, storage and databases, and to the outside", count: routes.length, state: "partly", note: `connections open during the audit and addresses in container settings, on ${opened.size} of ${plural(boxes.length, "machine")}. Traffic at other times is only visible with flow logs` });
  }
  const devices = fleet.filter((machine) => machine.role === "device" && named(machine));
  if (wanted("server") && devices.length && !target) total.coverage.push({ source: "server", part: "Personal computers on Tailscale", count: devices.length, state: "not checked", note: `${some(devices.map((machine) => machine.id), 8)}. The agent does not open people's own computers` });
  if (scope !== "dns") {
    const inside = (exposure: Exposure): Inside | undefined => {
      const machine = fleet.find((item) => same(exposure, item));
      return machine && opened.get(machine.id);
    };
    total.findings.push(...exposureFindings(exposures, inside));
  }

  // DNS and monitoring ----------------------------------------------------------------------------------------
  await Promise.all([
    (async () => {
      if (!wanted("dns") || (target && scope === "all")) return;
      tell("Looking up domains, certificates and public host names", 72);
      const known = { ips: new Set([...read.flatMap((item) => [...item.known.ips]), ...fleet.map(ipOf).filter(Boolean)]), complete: read.length > 0 && read.every((item) => item.known.complete || (!item.known.ips.size && !item.area.checked.length)) };
      const extra = options.domain ? options.domain.split(/[\s,]+/) : read.some((item) => item.zones.length) ? [] : deps.domains?.() || [];
      const zones = read.flatMap((item) => item.zones).filter((zone) => !options.domain || extra.some((name) => zone.zone === name || name.endsWith(`.${zone.zone}`)));
      add(total, await auditDns({ zones, domains: extra, known }, deps.dns).catch((err) => ({ ...emptyArea(), missing: [`DNS was not checked: ${why(err)}.`] })));
    })(),
    (async () => {
      if (!wanted("monitoring") || (target && scope === "all")) return;
      tell("Checking the monitoring itself", 76);
      const input = await deps.monitoring();
      add(total, await auditMonitoring({ ...input, machines: [...opened.values()].map((item) => ({ id: item.machine, metrics: item.metrics })) }).catch((err) => ({ ...emptyArea(), missing: [`Monitoring was not checked: ${why(err)}.`] })));
    })(),
  ]);

  let findings = ordered(total.findings);
  if (target) findings = findings.filter((item) => flat(`${item.target} ${item.title}`).includes(flat(target)) || [...opened.keys()].some((name) => flat(name) === flat(item.target)));
  const missing = [...new Set(total.missing)];

  // After a fix: is it still there? ----------------------------------------------------------------------------
  if (only) {
    const ids = only.split(/[\s,]+/).filter(Boolean);
    const still = findings.filter((item) => ids.includes(item.id));
    if (still.length) return { ok: false, summary: `Still there: ${still.map((item) => `${item.id} ${item.title}. ${item.evidence}`).join("\n")}${still.length < ids.length ? `\nFixed: ${ids.filter((id) => !still.some((item) => item.id === id)).join(", ")}.` : ""}`, findings: still, missing };
    // A place that could not be read says nothing about the fix.
    if (!total.checked.length || (target && missing.some((line) => /not opened|could not/.test(line) && flat(line).includes(flat(target))))) return { ok: false, summary: `${ids.join(", ")} could not be checked again. ${missing.slice(0, 3).join(" ")}`, findings: [], missing };
    return { ok: true, summary: `Fixed: ${ids.join(", ")}. The same check no longer finds ${ids.length === 1 ? "it" : "them"}.${missing.length ? ` Not everything could be read this time: ${missing.slice(0, 3).join(" ")}` : ""}`, findings: [], missing };
  }

  const covered = coverageOf(total.coverage);
  const reached = covered.rows.filter((row) => row.state !== "not checked").length;
  // "No problems found" is only true of what was read.
  const nothing = !findings.length && (covered.rows.length ? !reached : !total.checked.length);
  if (nothing) return { ok: false, summary: `The audit could not read anything.\n${missing.map((line) => `- ${line}`).join("\n")}`, findings, missing };

  tell("Writing the report", 90);
  const counts = tally(findings);
  const problems = findings.length - counts.info;
  const about = target ? `${target}` : SCOPES[scope];
  const day = new Date(now).toISOString().slice(0, 10);
  const id = `audit-${(options.runId || now.toString(36)).replace(/[^a-zA-Z0-9_-]/g, "")}`;
  let before: { new: string[]; gone: number; at: string } | null = null;
  if (deps.save !== false) {
    const last = ((await find("security_audits", { scope, target }, { created_at: -1 }, 1).catch(() => [])) as Stored[])[0];
    if (last && last.id !== id) {
      const old = new Set((JSON.parse(last.findings_json || "[]") as Finding[]).map((item) => item.id));
      const ids = new Set(findings.map((item) => item.id));
      before = { new: findings.filter((item) => !old.has(item.id)).map((item) => item.id), gone: [...old].filter((item) => !ids.has(item)).length, at: last.created_at.slice(0, 10) };
    }
  }

  const lines = [
    `Security audit of ${about}: ${problems ? `${plural(problems, "problem")} found` : reached < covered.rows.length ? `no problems found in the ${reached} of ${covered.rows.length} parts that could be read` : "no problems found"}${problems ? ` (${(["critical", "high", "medium", "low"] as Severity[]).filter((level) => counts[level]).map((level) => `${counts[level]} ${level}`).join(", ")})` : ""}.`,
    "Nothing was changed. The audit only reads.",
    ...(before ? [`Since the audit of ${before.at}: ${before.new.length} new, ${before.gone} no longer there.`] : []),
    `Checked: ${total.checked.join("; ")}.`,
  ];
  const entries = entriesOf(findings);
  for (const level of SEVERITIES) {
    const rows = entries.filter((entry) => entry.severity === level);
    if (!rows.length) continue;
    const places = (entry: Entry) => `${some(entry.places.map((place) => `${[place.name, place.detail].filter(Boolean).join(": ")} (${place.id})`), 12)}`;
    lines.push("", `${PRIORITY[level].name}: ${PRIORITY[level].when.toLowerCase()} (${counts[level]})`, ...rows.map((entry) => `- ${entry.title}. ${entry.todo}${entry.places.every((place) => !place.sure) ? " Check first, it may be harmless." : ""} Where: ${places(entry)}.`));
  }
  if (problems) lines.push("", `A code such as ${findings[0].id} is the ticket number of one problem in one place. To have it fixed, write "fix finding ${findings[0].id}". The agent shows its plan first, and nothing runs before an admin approves it.`);
  if (covered.rows.length) lines.push("", `Coverage: ${covered.text}`, ...covered.rows.filter((row) => row.state !== "checked").slice(0, 30).map((row) => `- ${AREAS[row.source]}, ${row.part}: ${row.state}${row.note ? `, ${row.note}` : ""}`));
  if (missing.length) lines.push("", "Not checked", ...missing.map((line) => `- ${line}`));

  let pdf = "";
  let technical = "";
  if (deps.save !== false) {
    const row = { id, run_id: options.runId || "", chat_id: options.chatId || "", scope, target, domain: options.domain || "", created_at: new Date(now).toISOString(), counts, findings_json: JSON.stringify(findings), missing_json: JSON.stringify(missing), checked_json: JSON.stringify(total.checked), coverage_json: JSON.stringify(covered.rows), routes_json: JSON.stringify(routes.slice(0, 1000)) };
    try {
      if (!(await patch("security_audits", { id }, row))) await insert("security_audits", row);
    } catch (err) {
      lines.push("", `The findings could not be saved, so "fix finding" will not know them: ${why(err)}.`);
    }
    const store = async (file: string, body: Buffer) => {
      await put("reports", { id: file }, { id: file, filename: file, kind: "pdf", content_type: "application/pdf", content_b64: body.toString("base64"), run_id: options.runId || "" });
      return `/api/v1/reports/${file}`;
    };
    try {
      // Two files: one that everybody can read, and one with the evidence and the commands for whoever does the work.
      const [file, detail] = ["security-report", "security-technical"].map((name) => `${name}-${day}-${id.slice(6)}.pdf`);
      const title = `Security audit of ${about}, ${day}: technical details`;
      technical = await store(detail, renderPdf(auditBlocks({ title, findings, checked: total.checked, missing, coverage: covered.rows, routes }), title));
      pdf = await store(file, plainReport({ about: about.charAt(0).toUpperCase() + about.slice(1), day: new Date(now).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" }), findings, coverage: covered.rows, places: AREAS, technical: detail }));
      lines.push("", `PDF report: ${pdf}`, `Technical details: ${technical}`);
    } catch (err) {
      missing.push(`The PDF could not be saved: ${why(err)}.`);
      lines.push("", `The PDF could not be saved: ${why(err)}.`);
    }
  }
  const card = {
    about,
    at: new Date(now).toISOString(),
    counts,
    checked: total.checked,
    missing,
    coverage: covered.rows,
    routes: routes.slice(0, 120),
    routeCount: routes.length,
    before,
    pdf,
    technical,
    entries,
    findings: findings.slice(0, 250).map(({ id: ref, severity, source, area, target: where, title, evidence, risk, solution, commands, effect, sure, fix }) => ({ id: ref, severity, source, area, target: where, title, evidence: evidence.slice(0, 700), risk, solution, commands: commands?.slice(0, 4), effect, sure, ready: Boolean(fix?.length) })),
    more: Math.max(0, findings.length - 250),
  };
  lines.push(`<!--report:security_audit ${JSON.stringify(card).replace(/--/g, "\\u002d\\u002d")}-->`);
  return { ok: true, summary: lines.join("\n"), findings, missing };
}

/** The technical file: every finding with its evidence, steps and commands. The plain report is in report.ts. */
export function auditBlocks(input: { title: string; findings: Finding[]; checked: string[]; missing: string[]; coverage?: Covered[]; routes?: Route[] }): PdfBlock[] {
  const covered = coverageOf(input.coverage || []);
  const counts = tally(input.findings);
  const levels = SEVERITIES.filter((level) => counts[level]);
  const gaps = covered.rows.filter((row) => row.state !== "checked" && row.note);
  return [
    { kind: "title", text: input.title },
    { kind: "text", text: "For the people who repair the problems. The security report explains the same problems in plain words. Nothing was changed: the audit only reads." },
    { kind: "table", rows: [["Level", "When", "Findings"], ...levels.map((level) => [PRIORITY[level].name, PRIORITY[level].when, String(counts[level])])] },
    ...levels.flatMap((level): PdfBlock[] => [
      { kind: "heading", text: `${PRIORITY[level].name.toUpperCase()}: ${PRIORITY[level].when} (${counts[level]})` },
      ...input.findings.filter((item) => item.severity === level).flatMap((item): PdfBlock[] => [
        { kind: "heading", text: item.title },
        { kind: "text", text: `Ticket ${item.id}  |  ${PRIORITY[level].name}  |  ${AREAS[item.source]}  |  ${item.target}` },
        { kind: "text", text: `Evidence: ${item.evidence}${item.sure ? "" : " This may be harmless, so check it first."}` },
        { kind: "text", text: `Risk: ${item.risk}` },
        { kind: "text", text: "Steps:" },
        ...item.solution.map((line): PdfBlock => ({ kind: "bullet", text: line })),
        ...(item.effect ? [{ kind: "text", text: `Side effects: ${item.effect}` } as PdfBlock] : []),
        ...(item.commands?.length ? [{ kind: "text", text: "Commands:" } as PdfBlock] : []),
        ...(item.commands || []).slice(0, 6).map((line): PdfBlock => ({ kind: "bullet", text: line })),
      ]),
    ]),
    ...(covered.rows.length ? [{ kind: "heading", text: "Coverage" } as PdfBlock, { kind: "text", text: covered.text } as PdfBlock, { kind: "table", rows: [["Where", "What", "Items", "State"], ...covered.rows.map((row) => [AREAS[row.source], row.part, String(row.count), row.state])] } as PdfBlock, ...gaps.map((row): PdfBlock => ({ kind: "bullet", text: `${AREAS[row.source]}, ${row.part}: ${row.note}` }))] : []),
    ...(input.routes?.length ? [{ kind: "heading", text: "Who talks to whom" } as PdfBlock, { kind: "table", rows: [["From", "To", "What", "Port", "Way", "Encryption"], ...input.routes.slice(0, 400).map((row) => [row.from, row.to, row.what, String(row.port), row.path, row.crypt])] } as PdfBlock] : []),
    { kind: "heading", text: "Checked" },
    ...input.checked.map((text): PdfBlock => ({ kind: "bullet", text })),
    { kind: "heading", text: "Not checked" },
    ...(input.missing.length ? input.missing.map((text): PdfBlock => ({ kind: "bullet", text })) : [{ kind: "text", text: "Everything this audit reads came back." } as PdfBlock]),
  ];
}

