import ssh2, { Client, type AuthenticationType } from "ssh2";
import { azureVmList, type AzureVmRow } from "./azure-vms";
import { pemFolder } from "./fleet";
import { say } from "./live";
import { ensureTailscale, fleetTailscaleHost, loadMachines, readMachinePem, selectMachine, type Machine } from "./machines";
import { tailscaleStatus } from "./tailscale-cli";

/**
 * Where a server is and how to sign in to it, worked out live for every SSH connection.
 * The public address Azure lists now comes first. The Tailscale address is used when the server has no public address,
 * or when that one does not let this console in. The account and the key come from Azure too, so a new VM needs no entry
 * in config/machines.json. A route is kept only after a sign-in with it worked.
 */
export type Route = { host: string; source: "saved" | "Azure" | "Tailscale"; user: string; key: string; pem: string };
export type OpenedMachine = { ok: boolean; summary: string; machine: Machine; user: string; host: string; pem: string; source: string; azure: { name: string; group: string } };

const flat = (value: string) => value.toLowerCase().replace(/[^a-z0-9]+/g, "");
const namesOf = (machine: Machine) => [machine.id, ...(machine.host_hints || [])].map(flat).filter((name) => name.length > 4);
/** "sprouts-test-db-vm" is sprouts-test-db. "sprouts-prod-app-server-2" is another server, never sprouts-prod-app-server. */
const sameServer = (name: string, names: string[]) => names.includes(flat(name)) || names.includes(flat(name).replace(/(vm|server)$/, ""));

const env = (name: string) => (process.env[name] || "").trim();
export const sshPort = () => Number(env("VM_TEST_PORT")) || 22;
const CONNECT_MS = () => Number(env("VM_CONNECT_TIMEOUT_MS")) || 10_000;
const ROUTE_TTL = 5 * 60_000;

/** The Azure VM of a machine: the exact name first, then a running one, then the group that was asked for. */
export function pickVm(machine: Machine, vms: AzureVmRow[], group = "") {
  const names = namesOf(machine);
  const score = (vm: AzureVmRow) => (group && vm.group === group.toLowerCase() ? 8 : 0) + (flat(vm.name) === flat(machine.id) ? 4 : 0) + (names.includes(flat(vm.name)) ? 2 : 0) + (/running/i.test(vm.power) ? 1 : 0);
  return vms.filter((vm) => sameServer(vm.name, names)).sort((a, b) => score(b) - score(a))[0];
}

type Peer = { HostName?: string; DNSName?: string; OS?: string; Online?: boolean; TailscaleIPs?: string[] };

type Net = { running: boolean; detail: string; peers: Peer[] };
const keptNet = globalThis as unknown as { __tailnet?: { at: number; value: Promise<Net> } };
/** One reading serves the servers that are looked up together. */
function tailnet(fresh = false) {
  const cached = keptNet.__tailnet;
  if (cached && !fresh && Date.now() - cached.at < 10_000) return cached.value;
  const value = readTailnet();
  keptNet.__tailnet = { at: Date.now(), value };
  return value;
}

async function readTailnet(): Promise<Net> {
  const status = await tailscaleStatus();
  if ("error" in status) return { running: false, detail: status.error === "not_installed" ? "Tailscale is not installed on this Mac" : `Tailscale did not answer: ${status.message}`, peers: [] as Peer[] };
  try {
    const data = JSON.parse(status.stdout) as { BackendState?: string; Peer?: Record<string, Peer> };
    return { running: data.BackendState === "Running", detail: data.BackendState === "Running" ? "" : `Tailscale is not connected on this Mac (${data.BackendState || "unknown state"})`, peers: Object.values(data.Peer || {}) };
  } catch {
    return { running: false, detail: "The Tailscale status could not be read", peers: [] as Peer[] };
  }
}

function pickPeer(machine: Machine, vm: AzureVmRow | undefined, peers: Peer[]) {
  const names = [...namesOf(machine), ...(vm ? [flat(vm.name)] : [])];
  const fits = peers.filter((peer) => (machine.host && peer.TailscaleIPs?.includes(machine.host)) || [peer.HostName || "", (peer.DNSName || "").split(".")[0]].some((name) => name && sameServer(name, names)));
  return fits.sort((a, b) => Number(b.Online !== false) - Number(a.Online !== false))[0];
}
const peerIp = (peer?: Peer) => peer?.TailscaleIPs?.find((ip) => !ip.includes(":")) || peer?.TailscaleIPs?.[0] || "";

/** PEM files that fit a server: the one whose public key Azure put on it, then the one in the machine list, then the one called like it. */
export function keysFor(machine: Machine, vm?: AzureVmRow) {
  const { files } = pemFolder();
  const wanted = new Set((vm?.keys || []).map((key) => key.trim().split(/\s+/)[1]).filter(Boolean));
  const matches = wanted.size
    ? files.filter((file) => {
        const parsed = ssh2.utils.parseKey(readMachinePem(file));
        if (parsed instanceof Error) return false;
        const key = Array.isArray(parsed) ? parsed[0] : parsed;
        return wanted.has(key.getPublicSSH().toString("base64"));
      })
    : [];
  const names = [...namesOf(machine), ...(vm ? [flat(vm.name)] : [])];
  const named = files.filter((file) => sameServer(file.replace(/\.pem$/, "").replace(/[_-]?key$/i, ""), names));
  return [...new Set([...matches, ...(machine.pem && files.includes(machine.pem) ? [machine.pem] : []), ...named])].slice(0, 4);
}

/** A machine by id: the machine list, then a VM of that name in Azure, then a Linux node on the tailnet. Never a similar one. */
export async function findMachine(id: string): Promise<Machine | null> {
  const known = loadMachines();
  const listed = known.find((item) => item.id === id) || known.find((item) => [item.id, ...(item.host_hints || [])].some((name) => flat(name) === flat(id)));
  if (listed) return listed;
  const made = (name: string, keyless: boolean): Machine => ({ id: name, pem: "", product: "", env: /prod/i.test(name) ? "prod" : /test|stag|dev/i.test(name) ? "test" : "", role: "server", tags: [], host_hints: [name], keyless });
  const inList = (vms: AzureVmRow[]) => vms.find((vm) => flat(vm.name) === flat(id));
  // A VM created a moment ago is not in the kept list yet.
  const vm = inList((await azureVmList()).vms) || inList((await azureVmList(true)).vms);
  if (vm) return made(vm.name, false);
  const peer = (await tailnet()).peers.find((item) => /linux/i.test(item.OS || "") && [item.HostName || "", (item.DNSName || "").split(".")[0]].some((name) => name && flat(name) === flat(id)));
  return peer ? made(peer.HostName || id, true) : null;
}

type Tried = { ok: true; key: string } | { ok: false; auth: boolean; why: string };

/** One sign-in and nothing else: no command is sent. */
function trySignIn(host: string, user: string, keys: string[]): Promise<Tried> {
  return new Promise((resolve) => {
    const conn = new Client();
    let last = "";
    let refused = false;
    let settled = false;
    const left = [...keys];
    let asked = false;
    const done = (result: Tried) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      conn.end();
      conn.destroy();
      resolve(result);
    };
    const seconds = Math.round(CONNECT_MS() / 1000);
    const timer = setTimeout(() => done({ ok: false, auth: false, why: `no answer on port ${sshPort()} within ${seconds} s` }), CONNECT_MS());
    const pinned = env("VM_KNOWN_HOST_FINGERPRINT");
    conn
      .on("ready", () => done({ ok: true, key: last || keys[0] }))
      .on("error", (err: Error & { code?: string; level?: string }) => {
        const auth = refused || err.level === "client-authentication";
        const why = auth
          ? `the server answered but did not accept ${user} with ${keys.join(" or ")}`
          : err.code === "ECONNREFUSED"
            ? `port ${sshPort()} refused the connection`
            : err.code === "EHOSTUNREACH" || err.code === "ENETUNREACH"
              ? "there is no network route to it"
              : err.code === "ENOTFOUND"
                ? "the name does not resolve"
                : `the connection failed (${err.message.split("\n")[0].slice(0, 120)})`;
        done({ ok: false, auth, why });
      })
      .on("close", () => done({ ok: false, auth: false, why: "the server closed the connection" }))
      .connect({
        host,
        port: sshPort(),
        username: user,
        readyTimeout: 0,
        authHandler: ((_methods: AuthenticationType[], _partial: boolean, next: (method: unknown) => void) => {
          // The same first question every later connection sends. Tailscale SSH signs in on it, without a key.
          if (!asked) {
            asked = true;
            return next({ type: "none", username: user });
          }
          const key = left.shift();
          if (!key) {
            refused = true;
            return next(false);
          }
          last = key;
          next({ type: "publickey", username: user, key: readMachinePem(key) });
        }) as never,
        ...(pinned ? { hostHash: "sha256" as const, hostVerifier: (fingerprint: string) => fingerprint === pinned } : {}),
      });
  });
}

const kept = globalThis as unknown as { __sshRoutes?: Map<string, { at: number; value: OpenedMachine }>; __sshRouteRuns?: Map<string, Promise<OpenedMachine>> };
const routes = () => (kept.__sshRoutes ||= new Map());
const runs = () => (kept.__sshRouteRuns ||= new Map());

/** The name of the server at this address, for a line in the live terminal. */
export function serverAt(host: string) {
  for (const item of routes().values()) if (item.value.host === host) return item.value.machine.id;
  return host;
}

/** A connection to this address failed: the next one looks the address up again. */
export function forgetRoute(host: string) {
  for (const [id, item] of routes()) if (item.value.host === host) routes().delete(id);
}

async function resolveRoute(machine: Machine, group: string): Promise<OpenedMachine> {
  say("info", `Looking up the address of ${machine.id} in Azure`);
  let list = await azureVmList();
  let vm = pickVm(machine, list.vms, group);
  // Not in the kept list, or stopped in it: a VM that was just created or started shows up in a new reading.
  if (list.ok && (!vm || (vm.power && !/running/i.test(vm.power)))) {
    list = await azureVmList(true);
    vm = pickVm(machine, list.vms, group);
  }
  let azureUser = vm?.user || "";
  let publicIp = (vm?.publicIp || "").split(",")[0].trim();
  let azure = { name: vm?.name || "", group: vm?.group || "" };
  let azureNote = !list.ok ? `Azure could not be read (${list.detail})` : !vm ? "Azure does not list it" : !publicIp ? `Azure lists ${vm.name} without a public IP` : "";
  if (!list.ok) {
    // The Azure CLI is signed out or missing. The console's own Azure sign-in may still see the VM.
    const { azureVmFromApi } = await import("./connectors/live");
    const found = await azureVmFromApi((name) => sameServer(name, namesOf(machine))).catch(() => null);
    if (found?.name) {
      azureUser = found.user;
      publicIp = found.host;
      azure = { name: found.name, group: found.group };
      azureNote = publicIp ? "" : `Azure lists ${found.name} without a public IP`;
    }
  }
  const users = [...new Set([azureUser, machine.user || "", env("VM_SSH_USER"), env("VM_TEST_USER"), "azureuser"].filter(Boolean))].slice(0, 2);
  const keys = keysFor(machine, vm);
  const base = { machine, user: users[0], host: "", pem: "", source: "", azure };
  if (!keys.length) {
    const wants = machine.pem ? `The key file ${machine.pem} is not in the creds folder` : `No PEM file in the creds folder fits ${machine.id}. Put its key there as ${machine.id}_key.pem`;
    return { ...base, ok: false, summary: `${wants}${machine.pem ? `, so ${machine.id} was not opened` : ""}.` };
  }
  const failed: string[] = [];
  const attempt = async (host: string, source: Route["source"], label: string): Promise<OpenedMachine | null> => {
    for (const user of users) {
      say("info", `Testing the sign-in to ${machine.id} at its ${label} ${host} as ${user}`);
      const tried = await trySignIn(host, user, keys);
      say(tried.ok ? "ok" : "fail", tried.ok ? `${machine.id} accepts ${user} at ${host}` : `${label} ${host}: ${tried.why}`);
      if (tried.ok) return { ...base, ok: true, summary: "", host, user, pem: readMachinePem(tried.key), source, machine: { ...machine, pem: tried.key } };
      if (!tried.auth) {
        const rule = source === "Azure" && /no answer/.test(tried.why) ? "; an Azure network rule may block this Mac" : "";
        failed.push(`${label} ${host}: ${tried.why}${rule}`);
        return null;
      }
      failed.push(`${label} ${host}: ${tried.why}`);
    }
    return null;
  };
  // An address an operator set for this one server wins. Nothing is set by default.
  const saved = env(`VM_HOST_${machine.id.toUpperCase().replace(/[^A-Z0-9]/g, "_")}`) || (machine.id === "sprouts-test-db" ? env("VM_TEST_HOST") : "");
  const stopped = vm && vm.power && !/running/i.test(vm.power) ? ` Azure shows it as ${vm.power}.` : "";
  const opened = (saved && (await attempt(saved, "saved", "address from the settings"))) || (publicIp && !stopped && (await attempt(publicIp, "Azure", "public IP")));
  if (opened) return opened;
  if (azureNote) failed.push(azureNote);
  if (!stopped) {
    let net = await tailnet();
    if (!net.running && !/not installed/.test(net.detail)) {
      const problem = await ensureTailscale();
      if (!problem) net = await tailnet(true);
    }
    const peer = pickPeer(machine, vm, net.peers);
    const ip = peerIp(peer);
    if (!net.running) failed.push(net.detail);
    else if (!ip) failed.push("it is not on this tailnet");
    else if (peer?.Online === false) failed.push(`Tailscale IP ${ip}: the server is offline on Tailscale`);
    else {
      const tail = await attempt(ip, "Tailscale", "Tailscale IP");
      if (tail) return tail;
    }
  }
  return {
    ...base,
    ok: false,
    // The key stays here, so an address from the server's own deploy pipeline can still be tried.
    pem: readMachinePem(keys[0]),
    machine: { ...machine, pem: keys[0] },
    summary: `Could not connect to ${machine.id} as ${users[0]} with ${keys.join(" or ")}. No command was sent.${stopped}${failed.length ? ` Tried: ${failed.join("; ")}.` : ""}`,
  };
}

/** Address, account and key of a server, with a sign-in that worked in the last five minutes. */
export async function openMachine(machineId: string, prompt = "", group = ""): Promise<OpenedMachine> {
  // Only a request that names no server falls back to the words of the question.
  const machine = machineId ? await findMachine(machineId) : selectMachine(prompt);
  const none = { user: "", host: "", pem: "", source: "", azure: { name: "", group: "" } };
  if (!machine) {
    const stub: Machine = { id: machineId, pem: "", product: "", env: "", role: "", tags: [], host_hints: [] };
    return { ...none, ok: false, machine: stub, summary: `${machineId} is not in the machine list, in Azure or on Tailscale, so nothing was opened.` };
  }
  if (machine.keyless || machine.role === "dgx" || machine.role === "windows") {
    const user = machine.user || env("VM_SSH_USER") || "azureuser";
    const stopped = await ensureTailscale();
    const host = stopped ? "" : await fleetTailscaleHost(machine);
    return { ...none, ok: Boolean(host), machine, user, host, source: "Tailscale", summary: host ? "" : stopped || `Tailscale is running, but ${machine.id} is not online on this tailnet.` };
  }
  const key = `${machine.id}|${group.toLowerCase()}`;
  const hit = routes().get(key);
  if (hit && Date.now() - hit.at < ROUTE_TTL) return hit.value;
  const running = runs().get(key);
  if (running) return running;
  const run = resolveRoute(machine, group)
    .then((value) => {
      if (value.ok) routes().set(key, { at: Date.now(), value });
      return value;
    })
    .finally(() => runs().delete(key));
  runs().set(key, run);
  return run;
}

/** Every address a server has now, to recognise it in a pipeline. Nothing is connected. */
export async function knownAddresses(machine: Machine) {
  const [list, net] = await Promise.all([azureVmList(), tailnet()]);
  const vm = pickVm(machine, list.vms);
  const saved = env(`VM_HOST_${machine.id.toUpperCase().replace(/[^A-Z0-9]/g, "_")}`) || (machine.id === "sprouts-test-db" ? env("VM_TEST_HOST") : "");
  return [saved, ...(vm ? `${vm.publicIp},${vm.privateIp}`.split(",") : []), ...(pickPeer(machine, vm, net.peers)?.TailscaleIPs || [])].map((item) => item.trim()).filter(Boolean);
}
