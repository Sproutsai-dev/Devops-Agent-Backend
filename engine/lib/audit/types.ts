/**
 * The security audit: what one finding is, and how findings are told apart, ordered and counted.
 *
 * The audit only reads. A finding carries the steps that would fix it, but nothing here runs them: "fix finding A-1B2C"
 * makes a plan of those steps in the backend (app/decide/audit.py), and an admin approves it like any other change.
 */
import { createHash } from "node:crypto";

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Source = "azure" | "aws" | "gcp" | "server" | "dns" | "monitoring";
export type FixStep = { tool: "az.call" | "aws.call" | "vm.ssh" | "vm.write_file"; args: Record<string, string> };

export type Finding = {
  /** Stable from one audit to the next: made from the rule and the target. */
  id: string;
  rule: string;
  severity: Severity;
  source: Source;
  /** Exposure, Data leak, Access, Attack signs, Configuration, Updates, Monitoring, DNS and mail. */
  area: string;
  target: string;
  title: string;
  evidence: string;
  risk: string;
  /** What to do, in order. */
  solution: string[];
  /** Commands for a person, when the agent has no safe way to do it itself. */
  commands?: string[];
  /** The exact steps the agent runs after the approval. */
  fix?: FixStep[];
  /** What stops working while or after it is fixed. Shown with the solution and again on the plan. */
  effect?: string;
  /** The person first says which addresses keep access. In these steps ALLOW stands for them; `fix` closes it for everyone. */
  keepSome?: { ports: number[]; seen: string[]; steps: FixStep[] };
  /** False when the reading only suggests it, so a person should look before acting. */
  sure: boolean;
};

/** Replaced in the backend by the addresses the person names. */
export const ALLOW = "__ALLOW__";

export type Draft = Omit<Finding, "id" | "sure"> & { sure?: boolean };

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export function finding(draft: Draft): Finding {
  const id = `A-${createHash("sha256").update(`${draft.rule}\n${draft.source}\n${draft.target.toLowerCase()}`).digest("hex").slice(0, 6).toUpperCase()}`;
  return { ...draft, id, sure: draft.sure ?? true };
}

/** One of each, the worst first. The same rule on the same target is one finding, whichever check saw it. */
export function ordered(list: Finding[]): Finding[] {
  const byId = new Map<string, Finding>();
  for (const item of list) {
    const other = byId.get(item.id);
    if (!other || SEVERITIES.indexOf(item.severity) < SEVERITIES.indexOf(other.severity)) byId.set(item.id, item);
  }
  return [...byId.values()].sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || Number(b.sure) - Number(a.sure) || a.area.localeCompare(b.area) || a.target.localeCompare(b.target));
}

export const tally = (list: Finding[]) => Object.fromEntries(SEVERITIES.map((level) => [level, list.filter((item) => item.severity === level).length])) as Record<Severity, number>;

export type AreaResult = {
  findings: Finding[];
  /** What was read, in words, with a count. */
  checked: string[];
  /** What could not be read, and what would make it readable. */
  missing: string[];
  /** The same as rows: every part of the estate the audit knows of, and how far it got there. */
  coverage: Covered[];
};

export type CoverState = "checked" | "partly" | "not checked";
export type Covered = { source: Source; part: string; count: number; state: CoverState; note: string };

export const emptyArea = (): AreaResult => ({ findings: [], checked: [], missing: [], coverage: [] });

/** A public address and the ports its cloud firewall lets the whole internet reach. */
export type Exposure = {
  source: "azure" | "aws" | "gcp";
  machine: string;
  ip: string;
  /** Every TCP port, or the listed ranges. */
  open: [number, number][];
  /** The same for UDP, which floods and amplification attacks use. */
  udp?: [number, number][];
  /** The rules that open them, in words. */
  rules: string[];
  /** Machines that share the firewall, this one included. A change reaches all of them. */
  shared: string[];
  /** How to close ports for the internet, for everyone or except for the addresses ALLOW stands for. Null when the agent cannot do it there. */
  close: (ports: number[], keepSome: boolean) => FixStep[] | null;
  /** The same as commands for a person. */
  byHand: (ports: number[]) => string[];
};

/** A machine inside a cloud network, and the TCP ports its firewall lets every neighbour in that network reach. */
export type Inner = { machine: string; privateIp: string; network: string; open: [number, number][] };
/** A storage account or managed database that machines may talk to, by the start of its host name. */
export type Service = { name: string; host: string; kind: "storage" | "database" | "vault" | "registry"; source: "azure" | "aws" | "gcp" };

/** Addresses of the connected accounts, to tell a DNS record that points at something nobody owns any more. */
export type Known = { ips: Set<string>; complete: boolean };

// Addresses ------------------------------------------------------------------------------------------------

const ip4 = (text: string) => {
  const parts = text.split(".").map(Number);
  return parts.length === 4 && parts.every((part) => Number.isInteger(part) && part >= 0 && part <= 255) ? ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0 : null;
};

export function inCidr(address: string, cidr: string) {
  const [base, bits = "32"] = cidr.split("/");
  const a = ip4(address);
  const b = ip4(base);
  const size = Number(bits);
  if (a == null || b == null || !(size >= 0 && size <= 32)) return false;
  const mask = size === 0 ? 0 : (0xffffffff << (32 - size)) >>> 0;
  return (a & mask) >>> 0 === (b & mask) >>> 0;
}

const PRIVATE = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "0.0.0.0/8"];
/** An IPv4 address of the open internet. Tailscale's 100.64.0.0/10 is not. */
export const isPublicIp = (address: string) => ip4(address) != null && !PRIVATE.some((range) => inCidr(address, range));
export const isPrivateIp = (address: string) => ip4(address) != null && !isPublicIp(address);

export const plural = (count: number, one: string, many = `${one}s`) => `${count} ${count === 1 ? one : many}`;
export const some = (items: string[], limit = 6) => `${items.slice(0, limit).join(", ")}${items.length > limit ? ` and ${items.length - limit} more` : ""}`;
