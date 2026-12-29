import { azureVmList } from "./azure-vms";
import { listMachines, pemFolder, type Machine as TailnetMachine, type TailscaleState } from "./fleet";
import { loadMachines, type Machine as ConfigMachine } from "./machines";
import { keysFor } from "./server-address";

export type FleetSource = "azure" | "tailscale" | "config";
export type KeyState = "on_disk" | "missing" | "not_needed" | "not_mapped";

export type FleetMachine = {
  id: string;
  sources: FleetSource[];
  /** False for a machine found in Azure or on the tailnet that has no entry in config/machines.json yet. */
  configured: boolean;
  product: string;
  env: string;
  role: string;
  tags: string[];
  pem: string;
  keyState: KeyState;
  azure?: { name: string; group: string; size: string; power: string; privateIp: string; publicIp: string; location: string; os: string };
  tailnet?: { name: string; dns: string; ip: string; os: string; online: boolean; lastSeen: string };
  /** More tailnet nodes on the same box, from tailnet_aliases in config. */
  alsoOnTailnet?: { name: string; dns: string; ip: string; os: string; online: boolean; lastSeen: string }[];
};

export type FleetInventory = {
  machines: FleetMachine[];
  azure: { ok: boolean; detail: string; count: number };
  tailscale: { state: TailscaleState; detail: string };
  builtAt: string;
};

const flat = (value: string) => value.toLowerCase().replace(/[^a-z0-9]+/g, "");

/** Names a config entry answers to: its id plus every host hint long enough to be specific. */
function namesOf(machine: ConfigMachine) {
  return [machine.id, ...(machine.host_hints || [])].map(flat).filter((name) => name.length > 5);
}

function matchesConfig(machine: ConfigMachine, candidates: string[], ips: string[]) {
  if (machine.host && ips.includes(machine.host)) return true;
  const names = namesOf(machine);
  return candidates.map(flat).some((candidate) => candidate && names.includes(candidate));
}

/** Best guess for a machine nobody has configured yet, from its name. */
function infer(name: string): { env: string; role: string; product: string } {
  const text = name.toLowerCase();
  const env = /prod/.test(text) ? "prod" : /test|stag|dev|qa/.test(text) ? "test" : "";
  const role = /dgx|spark|gpu/.test(text)
    ? "gpu"
    : /^es-|elastic/.test(text)
      ? "elastic"
      : /\bdb\b|-db|database|mongo|postgres/.test(text)
        ? "db"
        : /app|server|api/.test(text)
          ? "app"
          : "server";
  const product = /metantz/.test(text) ? "metantz" : /sprout/.test(text) ? "sprouts" : "";
  return { env, role, product };
}

/** Personal devices on the tailnet are not servers: Windows and Mac desktops, WSL shells. They are listed, but as devices. */
function isServerPeer(peer: TailnetMachine) {
  if (peer.self) return false;
  if (!/linux/i.test(peer.os)) return false;
  return !/^(wsl-|desktop-)/i.test(peer.name);
}

async function build(force: boolean): Promise<FleetInventory> {
  const [azure, tail] = await Promise.all([azureVmList(force), listMachines()]);
  const config = loadMachines();
  const pems = new Set(pemFolder().files);
  const result: FleetMachine[] = [];

  for (const entry of config) {
    const keyless = Boolean(entry.keyless) || !entry.pem;
    result.push({
      id: entry.id,
      sources: ["config"],
      configured: true,
      product: entry.product || "",
      env: entry.env || "",
      role: entry.role || "",
      tags: entry.tags || [],
      pem: entry.pem || "",
      keyState: keyless ? "not_needed" : pems.has(entry.pem) ? "on_disk" : "missing",
    });
  }

  // Azure VMs: attach to a configured machine by name, or add a new one.
  for (const { user: _user, keys: _keys, ...vm } of azure.vms) {
    const index = config.findIndex((entry) => matchesConfig(entry, [vm.name], [vm.privateIp, vm.publicIp]));
    const existing = index >= 0 ? result[index] : result.find((item) => item.azure && flat(item.azure.name) === flat(vm.name));
    if (existing) {
      existing.azure = vm;
      if (!existing.sources.includes("azure")) existing.sources.push("azure");
      continue;
    }
    const guess = infer(vm.name);
    // A new VM needs no entry in the machine list: its key is found by the public key Azure put on it, or by its name.
    const [pem = ""] = keysFor({ id: vm.name, pem: "", product: "", env: "", role: "", tags: [], host_hints: [vm.name] }, { ...vm, user: _user, keys: _keys });
    result.push({ id: vm.name, sources: ["azure"], configured: false, ...guess, tags: [], pem, keyState: pem ? "on_disk" : "not_mapped", azure: vm });
  }

  // Tailnet peers: attach by configured address, alias or Azure name. Anything else is added, servers and devices alike.
  const claimedHosts = new Set<string>();
  for (const peer of tail.machines) {
    if (peer.self) continue;
    const candidates = [peer.name, peer.dns.split(".")[0]];
    const node = { name: peer.name, dns: peer.dns, ip: peer.ip || "", os: peer.os, online: peer.online, lastSeen: peer.lastSeen || "" };
    // A configured alias is the same box: list it under that machine, not as a machine of its own.
    const owner = config.findIndex((entry) => (entry.tailnet_aliases || []).some((alias) => candidates.some((name) => flat(name) === flat(alias))));
    if (owner >= 0) {
      const home = result[owner];
      home.alsoOnTailnet = [...(home.alsoOnTailnet || []), node];
      if (!home.sources.includes("tailscale")) home.sources.push("tailscale");
      continue;
    }
    const index = config.findIndex((entry) => matchesConfig(entry, candidates, [peer.ip || ""]));
    let target: FleetMachine | undefined = index >= 0 ? result[index] : undefined;
    if (!target) target = result.find((item) => item.azure && candidates.some((name) => flat(name) === flat(item.azure!.name)));
    if (target) {
      // The configured address wins over a second tailnet node of the same box (a WSL shell on a Windows node).
      if (target.tailnet && !(index >= 0 && config[index].host === peer.ip)) continue;
      target.tailnet = { name: peer.name, dns: peer.dns, ip: peer.ip || "", os: peer.os, online: peer.online, lastSeen: peer.lastSeen || "" };
      if (!target.sources.includes("tailscale")) target.sources.push("tailscale");
      claimedHosts.add(peer.name.toLowerCase());
      continue;
    }
    // Every tailnet node is listed, so the register matches the Tailscale app. Laptops and desktops are marked as devices.
    const guess = isServerPeer(peer) ? infer(peer.name) : { env: "", role: "device", product: "" };
    result.push({
      id: peer.name,
      sources: ["tailscale"],
      configured: false,
      ...guess,
      tags: [],
      pem: "",
      // A tailnet-only server is opened with Tailscale SSH, so no PEM is expected.
      keyState: "not_needed",
      tailnet: { name: peer.name, dns: peer.dns, ip: peer.ip || "", os: peer.os, online: peer.online, lastSeen: peer.lastSeen || "" },
    });
  }
  // A Linux node that shares its host name with a configured Windows node is the same box (WSL). Drop the duplicate.
  const machines = result.filter((item) => item.configured || item.sources.includes("azure") || !claimedHosts.has(item.id.toLowerCase()));

  return {
    machines,
    azure: { ok: azure.ok, detail: azure.detail, count: azure.vms.length },
    tailscale: { state: tail.state, detail: tail.detail },
    builtAt: new Date().toISOString(),
  };
}

const TTL = 60 * 1000;
const globalCache = globalThis as unknown as { __fleetInventory?: { at: number; value: FleetInventory }; __fleetInventoryRun?: Promise<FleetInventory> };

function refresh(force = false) {
  if (!globalCache.__fleetInventoryRun) {
    globalCache.__fleetInventoryRun = build(force)
      .then((value) => {
        globalCache.__fleetInventory = { at: Date.now(), value };
        return value;
      })
      .finally(() => {
        globalCache.__fleetInventoryRun = undefined;
      });
  }
  return globalCache.__fleetInventoryRun;
}

/** Machines merged from Azure, Tailscale and config. Fresh for a minute; an older list is served while a new one is built. */
export async function fleetInventory(force = false): Promise<FleetInventory> {
  const cached = globalCache.__fleetInventory;
  if (cached && !force) {
    if (Date.now() - cached.at > TTL) void refresh();
    return cached.value;
  }
  return refresh(force);
}
