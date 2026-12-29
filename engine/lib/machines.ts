import { spawn } from "node:child_process";
import { readFileSync, readdirSync } from "node:fs";
import { resolve } from "node:path";
import { Client } from "ssh2";
import { configFile } from "./config-file";
import { sshStory } from "./live";
import { forgetRoute, openMachine, sshPort } from "./server-address";
import { tailscale } from "./tailscale-cli";

export type Machine = {
  id: string;
  pem: string;
  product: string;
  env: string;
  role: string;
  tags: string[];
  host_hints: string[];
  /** Other tailnet nodes on the same box (the Elasticsearch side of a Windows node). Shown in the Fleet, never used to pick an SSH address. */
  tailnet_aliases?: string[];
  user?: string;
  host?: string;
  /** No PEM by design: reached over Tailscale SSH (or a password for the Windows nodes). */
  keyless?: boolean;
};

/** The five tagged machines. A missing file leaves the list empty. */
export function loadMachines(): Machine[] {
  const path = configFile("machines.json");
  try {
    const data = JSON.parse(readFileSync(path, "utf8")) as { machines?: Machine[] };
    return data.machines || [];
  } catch {
    return [];
  }
}

function hasWord(text: string, word: string) {
  return new RegExp(`\\b${word}\\b`).test(text);
}

function flat(value: string) {
  return value.toLowerCase().replace(/[^a-z0-9]+/g, "");
}

/** The VM named by the question. A consumer defaults to the test app VM. */
export function selectMachine(prompt: string): Machine {
  const text = (prompt || "").toLowerCase();
  const machines = loadMachines();
  const compact = flat(text);
  for (const machine of machines) {
    if (text.includes(machine.id)) return machine;
    // "sprouts prod app server" matches the hint sprouts-prod-app-server.
    for (const hint of machine.host_hints || []) {
      const token = hint.toLowerCase();
      if (text.includes(token)) return machine;
      if (token.length > 6 && compact.includes(flat(token))) return machine;
    }
  }
  const product = text.includes("metantz") ? "metantz" : "sprouts";
  let env = "test";
  if (/\b(prod|production)\b/.test(text)) env = "prod";
  else if (!/\b(test|staging)\b/.test(text)) {
    const configured = (process.env.OPS_ENV || "staging").toLowerCase();
    env = configured.startsWith("prod") ? "prod" : "test";
  }
  const role = /\b(database|mongo|postgres|redis)\b/.test(text) || hasWord(text, "db") ? "db" : "app";
  let best = machines[0];
  let bestScore = -1;
  for (const machine of machines) {
    let score = 0;
    if (machine.product === product) score += 5;
    if (machine.env === env) score += 4;
    if (machine.role === role) score += 4;
    // A question never lands on the other environment's machine: with no test VM for a product, a test question stays on a test VM.
    if (machine.env !== env) score -= 20;
    if (score > bestScore) {
      best = machine;
      bestScore = score;
    }
  }
  return (
    best || {
      id: "sprouts-test-app",
      pem: "sprouts_test_app_key.pem",
      product: "sprouts",
      env: "test",
      role: "app",
      tags: ["test", "app"],
      host_hints: ["sprouts-test-app"],
    }
  );
}

function credsDir() {
  return process.env.VM_PEM_DIR?.trim() || resolve(process.cwd(), "../../creds");
}

/** PEM text for one catalogue file. The text is for SSH only and is not logged. */
export function readMachinePem(fileName: string) {
  const name = fileName.split("/").pop() || "";
  if (!name.endsWith(".pem")) return "";
  try {
    const files = readdirSync(credsDir());
    if (!files.includes(name)) return "";
    return readFileSync(resolve(credsDir(), name), "utf8");
  } catch {
    return "";
  }
}

type TailscalePeer = { HostName?: string; DNSName?: string; TailscaleIPs?: string[] };

/** The Tailscale address. The .ts.net name needs MagicDNS, which this machine is not resolving. */
function tailscaleAddress(peer: TailscalePeer) {
  const addresses = peer.TailscaleIPs || [];
  const ipv4 = addresses.find((item) => /^\d{1,3}(\.\d{1,3}){3}$/.test(item));
  if (ipv4) return ipv4;
  const other = addresses.find((item) => item.includes(":"));
  if (other) return other;
  return (peer.DNSName || "").replace(/\.$/, "") || peer.HostName || "";
}

/** The Windows elastic-node password. Read from the backend env and never logged. */
function windowsPassword() {
  const fromProcess = (process.env.WINDOWS_SSH_PASSWORD || "").trim();
  if (fromProcess) return fromProcess;
  try {
    const path = resolve(process.cwd(), "../.env");
    const text = readFileSync(path, "utf8");
    for (const line of text.split("\n")) {
      const trimmed = line.trim();
      if (!trimmed.startsWith("WINDOWS_SSH_PASSWORD=")) continue;
      let value = trimmed.slice("WINDOWS_SSH_PASSWORD=".length).trim();
      if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) value = value.slice(1, -1);
      return value;
    }
  } catch {
    return "";
  }
  return "";
}

/** Start Tailscale when this Mac is logged out of the tailnet. Empty means it is up. */
export async function ensureTailscale() {
  try {
    const { stdout } = await tailscale(["status", "--json"], 5000);
    const data = JSON.parse(stdout) as { BackendState?: string };
    if (data.BackendState === "Running") return "";
  } catch {
    // Status failed. Try to bring the tailnet up below.
  }
  try {
    await tailscale(["up", "--timeout=20s"], 25000);
    return "";
  } catch {
    return "Tailscale is not running on this Mac, so the sign-in did not start.";
  }
}

/** Live Tailscale address for a DGX or Windows node. Empty when that peer is offline. */
export async function fleetTailscaleHost(machine: Machine) {
  try {
    const { stdout } = await tailscale(["status", "--json"], 5000);
    const data = JSON.parse(stdout) as { Peer?: Record<string, TailscalePeer & { Online?: boolean }> };
    const hints = (machine.host_hints || []).map((hint) => hint.toLowerCase());
    const peer = Object.values(data.Peer || {}).find((item) => {
      if (machine.host && (item.TailscaleIPs || []).includes(machine.host)) return true;
      const blob = `${item.HostName || ""} ${item.DNSName || ""}`.toLowerCase();
      return hints.some((hint) => hint.length > 4 && blob.includes(hint));
    });
    if (!peer || peer.Online === false) return "";
    return tailscaleAddress(peer) || machine.host || "";
  } catch {
    return machine.host || "";
  }
}

export type FleetHost = { id: string; label: string; user: string; address: string; online: boolean };

/** Tailscale address for each catalog machine. SSH is not opened here. */
export async function machineDirectory(): Promise<FleetHost[]> {
  const machines = loadMachines();
  let peers: TailscalePeer[] = [];
  let selfOffline = false;
  try {
    const { stdout } = await tailscale(["status", "--json"], 4000);
    const data = JSON.parse(stdout) as { BackendState?: string; Self?: TailscalePeer; Peer?: Record<string, TailscalePeer> };
    selfOffline = data.BackendState === "Stopped";
    peers = [data.Self, ...Object.values(data.Peer || {})].filter(Boolean) as TailscalePeer[];
  } catch {
    peers = [];
  }
  return machines.map((machine) => {
    const user = machine.user || "azureuser";
    const hints = (machine.host_hints || []).map((hint) => hint.toLowerCase());
    const peer = peers.find((item) => {
      const blob = `${item.HostName || ""} ${item.DNSName || ""}`.toLowerCase();
      if (machine.host && (item.TailscaleIPs || []).includes(machine.host)) return true;
      return hints.some((hint) => hint.length > 4 && blob.includes(hint));
    });
    const address = machine.host || (peer ? tailscaleAddress(peer) : "");
    const online = !selfOffline && Boolean(peer && (peer as TailscalePeer & { Online?: boolean }).Online !== false && address);
    return { id: machine.id, label: machine.id, user, address, online };
  });
}

/** Run ssh and stop as soon as Tailscale asks for a browser check. The check link is not kept. `onOpen` is called once the server answers. */
function sshCommand(args: string[], onOpen?: () => void, onOutput?: (text: string) => void) {
  return new Promise<{ stdout: string; stderr: string; code: number }>((resolve, reject) => {
    const child = spawn("ssh", args, { stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    let settled = false;
    let answered = false;
    // The ssh program does not say when it is signed in. The first output, or a clean end, is the proof.
    const open = () => {
      if (!answered) onOpen?.();
      answered = true;
    };
    const fail = (message: string, killed = false) => {
      if (settled) return;
      settled = true;
      const err = new Error(message) as Error & { stderr: string; stdout: string; killed: boolean };
      err.stderr = stderr.replace(/https:\/\/login\.tailscale\.com\/\S+/g, "");
      err.stdout = stdout;
      err.killed = killed;
      reject(err);
    };
    child.stdout.on("data", (buf: Buffer) => {
      stdout += buf.toString("utf8");
      open();
      onOutput?.(buf.toString("utf8"));
    });
    child.stderr.on("data", (buf: Buffer) => {
      stderr += buf.toString("utf8");
      if (/tailscale ssh requires|to authenticate, visit/i.test(stderr)) {
        child.kill("SIGTERM");
        fail("Tailscale SSH requires an additional check");
      }
    });
    child.on("error", (err: Error) => {
      fail(err.message);
    });
    child.on("close", (code: number | null) => {
      if (settled) return;
      // ssh itself ends with 255. Any other code is the remote command's own answer, so the sign-in worked.
      if (code !== null && code !== 255) {
        settled = true;
        open();
        resolve({ stdout, stderr, code });
        return;
      }
      fail(`SSH exited ${code ?? "unknown"}`);
    });
  });
}

const SSH_COMMANDS = new Set([
  "",
  "docker ps --format '{{.Names}}\\t{{.Status}}'",
  "docker ps -a --format '{{.Names}}\\t{{.Status}}'",
  "df -h",
  "free -m && cat /proc/loadavg",
  "uptime",
]);

/** True only for the read-only commands a sign-in request is allowed to run. */
export function isAllowedSshCommand(command: string) {
  return SSH_COMMANDS.has(command);
}

/**
 * A single write on the VM: docker cleanup, or one insert, update, delete, create, drop, or truncate.
 * Chained shells stay out. Those need an admin before they run.
 */
export function isWriteSshCommand(command: string) {
  const text = command.trim();
  if (!text || text.length > 300) return false;
  if (/[;&|`$<>\\\n\r]/.test(text) || text.includes("$(")) return false;
  const docker = /^(sudo\s+)?docker\s+(system\s+prune(?:\s+(?:-[A-Za-z]+|--[a-z-]+))*|(?:container\s+|image\s+|volume\s+|network\s+)?(?:rm|rmi)\s+[A-Za-z0-9_.:/-]+(?:\s+[A-Za-z0-9_.:/-]+)*)$/i;
  const sql = /^(insert|update|delete|create|drop|truncate)\b(?:\s+\S+){0,12}$/i;
  return docker.test(text) || sql.test(text);
}

/** The write the person asked to run. A question about a write is not itself a write. */
export function writeCommandFromPrompt(prompt: string) {
  const text = prompt.trim();
  if (!/\b(run|execute|clean|prune|delete|remove|insert|update|create|drop|truncate)\b/i.test(text)) return "";
  const docker = text.match(/\bdocker\s+system\s+prune(?:\s+(?:-[A-Za-z]+|--[a-z-]+))*/i)
    || text.match(/\bdocker\s+(?:container\s+|image\s+|volume\s+|network\s+)?(?:rm|rmi)\s+[A-Za-z0-9_.:/-]+(?:\s+[A-Za-z0-9_.:/-]+)*/i);
  const sql = text.match(/\b(insert|update|delete|create|drop|truncate)\b(?:\s+\S+){0,12}/i);
  const command = (docker?.[0] || sql?.[0] || "").replace(/\s+/g, " ").trim();
  return isWriteSshCommand(command) ? command : "";
}

/** What the live terminal shows of a command, when the command itself is not readable (a packed script, a file in base64). */
export type SshView = { command: string; output: boolean };

/** How a command ended, in words. The backend's self-checks read "ended with exit code N". */
function ending(code: number | null) {
  if (code === 0) return "The command finished.";
  return code === null ? "The command was stopped before it finished." : `The command ended with exit code ${code}.`;
}

/** Open a session. The command is not cut off. A handshake failure is reported before the command starts. */
function sshSession(
  where: string,
  host: string,
  user: string,
  pem: string,
  password: string,
  command: string,
  onStatus?: (line: string) => void,
  view?: SshView,
) {
  return new Promise<{ out: string; code: number | null }>((resolve, reject) => {
    const conn = new Client();
    const story = sshStory(where);
    // The live terminal never shows the sign-in password, also when a command prints it.
    const show = (text: string) => (view && !view.output ? undefined : story.output(password ? text.split(password).join("(redacted)") : text));
    let out = "";
    let phase: "connecting" | "running" = "connecting";
    const fail = (err: Error) => {
      conn.end();
      story.failed(err.message.split("\n")[0].slice(0, 160));
      // A dropped session still keeps every byte the command already printed.
      const error = new Error(`${phase === "running" ? "CONNECTED" : "NOT_CONNECTED"} ${err.message}`) as Error & { output?: string };
      error.output = out;
      reject(error);
    };
    const done = (value: string, code: number | null = 0) => {
      conn.end();
      story.closed();
      resolve({ out: value, code });
    };
    story.connecting();
    conn
      .on("keyboard-interactive", (_name, _instructions, _lang, prompts, finish) => {
        finish(prompts.map(() => password));
      })
      .on("ready", () => {
        phase = "running";
        story.connected();
        if (command) story.command(view?.command ?? command);
        onStatus?.(command ? `Connected. Running ${view?.command ?? command}.` : "Connected.");
        if (!command) {
          done("connected");
          return;
        }
        conn.exec(command, (err, stream) => {
          if (err) {
            fail(err);
            return;
          }
          const took = (buf: Buffer) => {
            out += buf.toString("utf8");
            show(buf.toString("utf8"));
          };
          stream.on("data", took);
          stream.stderr.on("data", took);
          let code: number | null = null;
          stream.on("exit", (value: number | null) => {
            code = value ?? null;
          });
          stream.on("close", () => done(out.trim(), code));
        });
      })
      .on("error", (err: Error) => {
        fail(err);
      })
      .connect({
        host,
        port: pem ? sshPort() : 22,
        username: user,
        password: password || undefined,
        privateKey: pem || undefined,
        tryKeyboard: Boolean(password),
        readyTimeout: 0,
        // A server that disappears in the middle of a command is noticed after two minutes. A slow command is not cut.
        keepaliveInterval: 30_000,
        keepaliveCountMax: 4,
        hostVerifier: () => true,
      });
  });
}

/** Sign in. `ok` says that the command ran; `code` is its exit code. A write runs only after the caller has already checked the operator role. */
export async function signIn(
  machineId: string,
  prompt = "",
  preferredHost = "",
  command = "",
  preferredUser = "",
  permitWrite = false,
  onStatus?: (line: string) => void,
  again = false,
  view?: SshView,
): Promise<{ ok: boolean; summary: string; machine: Machine; user: string; host: string; code?: number | null }> {
  const opened = { ...(await openMachine(machineId, prompt)) };
  const where = opened.machine.id;
  const host = preferredHost || opened.host;
  // The Azure admin account, or the account named on this server's own deploy, wins over the default.
  const user = preferredUser || opened.user;
  opened.user = user;
  if (!opened.pem && opened.machine.pem) return { ok: false as const, summary: opened.summary, machine: opened.machine, user: opened.user, host };
  if (!host) return { ok: false as const, summary: opened.ok ? `No address was found for ${where}.` : opened.summary, machine: opened.machine, user: opened.user, host: "" };
  // A short read runs as itself. Any other command runs only after the caller has checked the operator role.
  if (command && !isAllowedSshCommand(command) && !permitWrite) {
    return {
      ok: false as const,
      summary: `This command on ${where} was not approved, so it was not run.`,
      machine: opened.machine,
      user: opened.user,
      host,
    };
  }
  // A saved key, or a Windows password, confirms the session without a diagnostic command.
  if (opened.pem || (opened.machine.role === "windows" && !opened.pem)) {
    const password = opened.machine.role === "windows" && !opened.pem ? windowsPassword() : "";
    if (opened.machine.role === "windows" && !opened.pem && !password) {
      return { ok: false as const, summary: `Reached the Tailscale address for ${where}, but the Windows sign-in password is not set.`, machine: opened.machine, user: opened.user, host };
    }
    try {
      const { out: stdout, code } = await sshSession(where, host, opened.user, opened.pem, password, command, onStatus, view);
      // The Windows password is removed. The rest of the command log is stored whole.
      const shown = (password ? stdout.split(password).join("") : stdout).trim();
      const summary = command
        ? `Connected to ${where} as ${opened.user}. ${ending(code)}\n${shown || "(empty)"}`
        : `Connected to ${where} as ${opened.user}.`;
      return { ok: true as const, summary, machine: opened.machine, user: opened.user, host, code };
    } catch (err) {
      const raw = err instanceof Error ? err.message : "SSH failed";
      const captured = err && typeof err === "object" && "output" in err && typeof (err as { output?: unknown }).output === "string" ? (err as { output: string }).output : "";
      const text = password ? raw.split(password).join("") : raw;
      // Whatever reached this console is kept after the status line. Nothing already printed is dropped.
      const logged = (password ? captured.split(password).join("") : captured).trim();
      // NOT_CONNECTED means the handshake never finished, so the command was not sent.
      if (/^NOT_CONNECTED/.test(text)) {
        forgetRoute(host);
        // The address worked a few minutes ago and does not now. No command was sent, so look it up again, once.
        const moved = again ? null : await openMachine(machineId, prompt);
        if (moved?.ok) return signIn(machineId, prompt, moved.host, command, moved.user, permitWrite, onStatus, true, view);
        if (moved) return { ok: false as const, summary: moved.summary, machine: moved.machine, user: moved.user, host };
      }
      const reason = text.replace(/^(NOT_)?CONNECTED /, "").split("\n")[0].slice(0, 160);
      const how = `as ${opened.user}${opened.machine.pem ? ` with ${opened.machine.pem}` : ""}`;
      const detail = /^NOT_CONNECTED/.test(text) && /authentication methods failed|permission denied|all configured authentication/i.test(text)
        ? `Connected to ${where} at ${host}, but the sign-in was rejected for ${opened.user}${opened.machine.pem ? ` with ${opened.machine.pem}` : ""}. The command did not start.`
        : /NOT_CONNECTED|ECONNREFUSED|ENOTFOUND|EHOSTUNREACH|timed out while waiting for handshake/i.test(text)
          ? `Could not connect to ${where} at ${host} ${how}: ${reason}. The command did not start.`
          : /CONNECTED /i.test(text)
            ? `Connected to ${where} at ${host}. The command was running and then stopped.`
            : `Could not sign in to ${where} as ${opened.user}.`;
      return { ok: false as const, summary: logged ? `${detail}\n${logged}` : detail, machine: opened.machine, user: opened.user, host };
    }
  }
  const args = [
    "-o", "BatchMode=yes",
    "-o", "ConnectTimeout=0",
    "-o", "ServerAliveInterval=30",
    "-o", "ServerAliveCountMax=4",
    "-o", "StrictHostKeyChecking=accept-new",
    "-o", "UserKnownHostsFile=/dev/null",
  ];
  if (opened.pem && opened.machine.pem) {
    args.push("-i", resolve(credsDir(), opened.machine.pem), "-o", "IdentitiesOnly=yes");
  }
  args.push(`${opened.user}@${host}`, command || "exit");
  const story = sshStory(where);
  story.connecting();
  try {
    const { stdout, stderr, code } = await sshCommand(args, () => {
      story.connected();
      if (command) story.command(view?.command ?? command);
    }, command && (!view || view.output) ? story.output : undefined);
    story.closed();
    // A command's whole printout is the result. A bare sign-in only needs the hostname.
    if (command) {
      const errors = stderr.split("\n").filter((line) => !/^Warning: Permanently added/.test(line)).join("\n").trim();
      const shown = [stdout.trim(), errors].filter(Boolean).join("\n");
      return {
        ok: true as const,
        summary: `Connected to ${where} as ${opened.user}. ${ending(code)}\n${shown || "(empty)"}`,
        machine: opened.machine,
        user: opened.user,
        host,
        code,
      };
    }
    const hostname = stdout.trim().split("\n").filter(Boolean).pop() || opened.host;
    return {
      ok: true as const,
      summary: `Signed in to ${where} as ${opened.user}. The hostname is ${hostname}.`,
      machine: opened.machine,
      user: opened.user,
      host,
    };
  } catch (err) {
    const extra = err as { stderr?: string | Buffer; stdout?: string | Buffer; killed?: boolean };
    const chunk = (value?: string | Buffer) => !value ? "" : typeof value === "string" ? value : value.toString("utf8");
    // Drop the one-time check link. It dies when this SSH process ends.
    const text = `${err instanceof Error ? err.message : "SSH failed"}\n${chunk(extra.stderr)}\n${chunk(extra.stdout)}`.replace(/https:\/\/login\.tailscale\.com\/\S+/g, "");
    const detail = /permission denied/i.test(text)
      ? opened.pem
        ? `Reached ${where} at ${host}, but ${opened.user} rejected the key on this Mac.`
        : `Reached ${where} at ${host} over Tailscale, but ${opened.user} did not accept this Mac.`
      : /tailscale ssh requires|to authenticate, visit/i.test(text)
        ? `Tailscale is connected, but Tailscale SSH on ${where} is waiting for a browser check on this Mac.`
        : /connection refused|could not resolve|no route|network is unreachable/i.test(text)
          ? `Could not connect to ${where} at ${host}. The command did not start.`
          : `Could not sign in to ${where} as ${opened.user}.`;
    story.failed(detail);
    const remote = chunk(extra.stdout).replace(/https:\/\/login\.tailscale\.com\/\S+/g, "").trim();
    return { ok: false as const, summary: remote ? `${detail}\n${remote}` : detail, machine: opened.machine, user: opened.user, host };
  }
}
