import { readdirSync } from "node:fs";
import { resolve } from "node:path";
import { formatEdgeEvidence, latestEdgeReport, listEdgeHosts, queueEdgeJob } from "./edge-agent";
import { tailscale, tailscaleStatus } from "./tailscale-cli";

export type Machine = { name: string; os: string; online: boolean; dns: string; self: boolean; ip?: string; lastSeen?: string };
export type TailscaleState = "running" | "stopped" | "needs_login" | "starting" | "not_installed" | "error";

type TailscalePeer = { HostName?: string; DNSName?: string; OS?: string; Online?: boolean; TailscaleIPs?: string[]; LastSeen?: string };

/** Machines on the tailnet. The address used to call a sub-agent stays off the page. */
export async function listMachines(): Promise<{ ok: boolean; state: TailscaleState; detail: string; machines: Machine[]; cli?: string }> {
  const status = await tailscaleStatus();
  if ("error" in status) {
    return status.error === "not_installed"
      ? { ok: false, state: "not_installed", detail: "The Tailscale CLI was not found on this Mac (looked in PATH, /usr/local/bin, /opt/homebrew/bin and the Tailscale app). Install Tailscale, then reload.", machines: [] }
      : { ok: false, state: "error", detail: `Tailscale did not answer: ${status.message || "unknown error"}.`, machines: [] };
  }
  let data: { BackendState?: string; Health?: string[]; Self?: TailscalePeer; Peer?: Record<string, TailscalePeer> };
  try {
    data = JSON.parse(status.stdout);
  } catch {
    return { ok: false, state: "error", detail: "Tailscale answered, but its status could not be read.", machines: [] };
  }
  const backend = data.BackendState || "";
  const state: TailscaleState =
    backend === "Running" ? "running" : backend === "Stopped" ? "stopped" : backend === "NeedsLogin" || backend === "NeedsMachineAuth" ? "needs_login" : backend === "Starting" ? "starting" : "error";
  const live = state === "running";
  const machines: Machine[] = [];
  const self = data.Self;
  const toMachine = (peer: TailscalePeer, isSelf: boolean): Machine => ({
    name: peer.HostName || "",
    os: peer.OS || "",
    // Peers of a stopped client come from its last network map: their Online flag is stale, so none counts as online.
    online: isSelf ? live : live && Boolean(peer.Online),
    dns: (peer.DNSName || "").replace(/\.$/, ""),
    self: isSelf,
    ip: peer.TailscaleIPs?.find((ip) => !ip.includes(":")) || "",
    lastSeen: peer.LastSeen && !peer.LastSeen.startsWith("0001") ? peer.LastSeen : "",
  });
  if (self?.HostName) machines.push(toMachine(self, true));
  for (const peer of Object.values(data.Peer || {})) if (peer.HostName) machines.push(toMachine(peer, false));
  machines.sort((a, b) => Number(b.online) - Number(a.online) || a.name.localeCompare(b.name));
  const peers = machines.filter((m) => !m.self);
  const detail =
    state === "running"
      ? `${peers.filter((m) => m.online).length} of ${peers.length} machines online.`
      : state === "stopped"
        ? `Tailscale is stopped on this Mac, so no machine can be reached. Open the Tailscale app and click Connect (or run \`tailscale up\`).${peers.length ? ` The ${peers.length} machines below are from its last network map.` : ""}`
        : state === "needs_login"
          ? "Tailscale on this Mac is signed out. Sign in from the Tailscale app (or run `tailscale login`)."
          : state === "starting"
            ? "Tailscale is still starting on this Mac. Reload in a few seconds."
            : `Tailscale reports state "${backend || "unknown"}". ${(data.Health || []).join(" ")}`.trim();
  return { ok: live, state, detail, machines, cli: status.bin };
}

export function pemFolder() {
  // The workspace creds folder, unless VM_PEM_DIR points somewhere else.
  const dir = process.env.VM_PEM_DIR?.trim() || resolve(process.cwd(), "../../creds");
  if (!dir) return { dir: "", files: [] as string[] };
  try {
    const files = readdirSync(dir).filter((name) => name.endsWith(".pem"));
    return { dir, files };
  } catch {
    return { dir, files: [] as string[] };
  }
}

const ACTIONS = new Set(["ping", "hostname", "docker_ps", "service_status", "health_report", "investigate", "command"]);

/** One ping, so Check reports a live round trip when Tailscale can reach the machine. */
async function tailscalePing(name: string) {
  try {
    const { stdout } = await tailscale(["ping", "--c", "1", "--timeout", "3s", name], 6000);
    const line = stdout.split("\n").map((item) => item.trim()).find(Boolean) || "";
    const timing = line.match(/in ([\d.]+ ?ms)/i);
    return timing ? `Reachable on Tailscale in ${timing[1].replace(" ", "")}.` : "Reachable on Tailscale.";
  } catch {
    return "";
  }
}

/** A check or a command for one VM. The sub-agent runs it on the machine, because the console cannot connect in. */
export async function instructMachine(name: string, action: string, unit = "") {
  if (!ACTIONS.has(action)) {
    return { ok: false, detail: "That instruction is not one the sub-agent runs." };
  }
  // A command is the shell text. An investigation carries the question. Other actions use the unit name.
  const extra = action === "command" ? { command: unit } : action === "investigate" ? { question: unit } : undefined;
  queueEdgeJob(name, action, action === "command" ? "" : unit, extra);
  const report = latestEdgeReport(name);
  if (report && Date.now() - report.at < 5 * 60 * 1000) {
    const output = [report.output, report.metrics?.container_stats, report.metrics?.memory, report.metrics?.cpu].filter(Boolean).join("\n");
    return { ok: report.ok, detail: `${report.host}: ${report.detail}`, output };
  }

  const fleet = await listMachines();
  const machine = fleet.machines.find((item) => item.name.toLowerCase() === name.toLowerCase() && !item.self);
  if (machine?.online) {
    const ping = await tailscalePing(machine.name);
    return { ok: true, detail: ping || "Online on Tailscale. The sub-agent has not called in yet." };
  }
  if (machine && !machine.online) return { ok: false, detail: "That machine is offline on Tailscale." };
  return { ok: false, detail: "That machine has not called in. Install the sub-agent and point it at this console." };
}

/** Ask every sub-agent that has called in, then attach the latest VM readings to the answer. */
export async function subAgentEvidence(prompt: string, service: string) {
  const hosts = listEdgeHosts();
  if (!hosts.length) return formatEdgeEvidence([], false);
  const queuedAt = Date.now();
  for (const host of hosts) {
    queueEdgeJob(host, "investigate", service, { question: prompt });
  }
  const deadline = Date.now() + 8000;
  let fresh: NonNullable<ReturnType<typeof latestEdgeReport>>[] = [];
  while (Date.now() < deadline) {
    await new Promise((resolve) => setTimeout(resolve, 500));
    fresh = hosts.map((host) => latestEdgeReport(host)).filter((item): item is NonNullable<typeof item> => Boolean(item && item.at >= queuedAt));
    if (fresh.length) break;
  }
  const reports = fresh.length ? fresh : hosts.map((host) => latestEdgeReport(host)).filter((item): item is NonNullable<typeof item> => Boolean(item));
  return formatEdgeEvidence(reports, fresh.length === 0);
}
