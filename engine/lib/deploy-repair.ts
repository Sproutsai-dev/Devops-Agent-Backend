/** Decide how a failed staging deploy can be fixed. The console text is never executed. */

const SAFE_NAME = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$/;
const COMMANDS = ["docker", "ssh", "git", "echo", "npm", "curl", "python3", "python", "node"];

export type ScriptRepair = {
  kind: "script";
  signature: string;
  detail: string;
  /** Empty when the script is at fault but there is no safe edit. */
  from: string;
  to: string;
};

export type VmRepair = {
  kind: "vm";
  signature: string;
  detail: string;
  action: "remove-container" | "free-port" | "start-docker" | "prune" | "create-network" | "clear-containers";
  name: string;
  port: string;
};

export type DeployRepair = ScriptRepair | VmRepair;

/** Staging pipelines only. Production, patch, gold, and preprod jobs are left alone. */
export function isStagingDeployJob(job: string) {
  const low = job.toLowerCase();
  if (!/dev-deploy|staging-deploy/.test(low)) return false;
  return !/prod|patch|gold|preprod/.test(low);
}

/** Host and user written in the pipeline. Nothing is guessed when the script has no SSH_HOST. */
export function deployTarget(script: string) {
  const host = script.match(/\bSSH_HOST\s*=\s*"([A-Za-z0-9.-]+)"/)?.[1] || "";
  const user = script.match(/\bSSH_USER\s*=\s*"([A-Za-z_][A-Za-z0-9_-]{0,31})"/)?.[1] || "azureuser";
  if (!host || host.length > 253 || !/^[A-Za-z0-9.-]+$/.test(host)) return null;
  return { host, user };
}

/** Container names this pipeline creates. Other containers on the VM are not touched. */
export function serviceContainers(script: string) {
  const names = new Set<string>();
  for (const match of script.matchAll(/\bCONTAINER_[A-Z0-9_]+\s*=\s*"([A-Za-z0-9][A-Za-z0-9_.-]{0,63})"/g)) {
    names.add(match[1]);
  }
  for (const match of script.matchAll(/--name(?:=|\s+)([A-Za-z0-9][A-Za-z0-9_.-]{0,63})/g)) {
    names.add(match[1]);
  }
  return [...names];
}

function networks(script: string) {
  const names = new Set<string>();
  for (const match of script.matchAll(/\b[A-Z0-9_]*NETWORK[A-Z0-9_]*\s*=\s*"([A-Za-z0-9][A-Za-z0-9_.-]{0,63})"/g)) {
    names.add(match[1]);
  }
  return [...names];
}

function ports(script: string) {
  const found = new Set<string>();
  for (const match of script.matchAll(/-p\s+(\d{2,5}):(\d{2,5})/g)) {
    found.add(match[1]);
    found.add(match[2]);
  }
  return found;
}

function failureLine(text: string) {
  const lines = text.split("\n").map((line) => line.trim()).filter(Boolean);
  const hit = [...lines].reverse().find((line) => /error|failed|exception|failure|not found|already in use|allocated|no space|daemon/i.test(line));
  return (hit || lines.at(-1) || "The build stopped without a console line.").replace(/\s+/g, " ").slice(0, 240);
}

/** One insertion, deletion, substitution, or swapped pair. dokcer and docker count as one change. */
function distance(left: string, right: string) {
  if (Math.abs(left.length - right.length) > 1) return 9;
  const rows = Array.from({ length: left.length + 1 }, () => new Array<number>(right.length + 1).fill(0));
  for (let i = 0; i <= left.length; i += 1) rows[i][0] = i;
  for (let j = 0; j <= right.length; j += 1) rows[0][j] = j;
  for (let i = 1; i <= left.length; i += 1) {
    for (let j = 1; j <= right.length; j += 1) {
      const cost = left[i - 1] === right[j - 1] ? 0 : 1;
      rows[i][j] = Math.min(rows[i - 1][j] + 1, rows[i][j - 1] + 1, rows[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && left[i - 1] === right[j - 2] && left[i - 2] === right[j - 1]) {
        rows[i][j] = Math.min(rows[i][j], rows[i - 2][j - 2] + 1);
      }
    }
  }
  return rows[left.length][right.length];
}

/** A one-character misspelling of a command the same script already uses. */
function commandTypo(consoleText: string, script: string) {
  const match = consoleText.match(/\b([a-z][a-z0-9_-]{1,30}): command not found/i);
  const token = (match?.[1] || "").toLowerCase();
  // A real command that is missing on the machine is not a script typo.
  if (!token || COMMANDS.includes(token)) return null;
  if (!new RegExp(`(^|[^A-Za-z0-9_-])${token}([^A-Za-z0-9_-]|$)`).test(script)) return null;
  const known = COMMANDS.filter((command) => distance(token, command) === 1);
  if (known.length !== 1) return null;
  return { from: token, to: known[0] };
}

function ownsContainer(script: string, name: string) {
  return SAFE_NAME.test(name) && serviceContainers(script).includes(name);
}

/**
 * Classify one failed console.
 * A script typo is edited in Jenkins. A container, port, disk, or Docker daemon fault is fixed on the VM.
 */
export function classifyDeployFailure(consoleText: string, script: string): DeployRepair | null {
  const text = consoleText || "";
  const detail = failureLine(text);
  const typo = commandTypo(text, script);
  if (typo) {
    return { kind: "script", signature: `typo:${typo.from}`, detail, from: typo.from, to: typo.to };
  }
  // Groovy and shell syntax live in the pipeline script. An application SyntaxError is not edited here.
  if (/WorkflowScript|groovy\.lang|org\.codehaus\.groovy|syntax error near unexpected token/i.test(text)) {
    return { kind: "script", signature: "script-syntax", detail, from: "", to: "" };
  }

  const used = text.match(/container name ["'/]*([A-Za-z0-9][A-Za-z0-9_.-]*)["']?\s+is already in use/i);
  if (used && ownsContainer(script, used[1])) {
    return { kind: "vm", action: "remove-container", name: used[1], port: "", signature: `name:${used[1]}`, detail };
  }

  if (/port is already allocated/i.test(text)) {
    const port = text.match(/:(\d{2,5})\b[^\n]{0,80}port is already allocated|port is already allocated[^\n]{0,40}:(\d{2,5})/i);
    const number = port?.[1] || port?.[2] || "";
    if (number && ports(script).has(number)) {
      return { kind: "vm", action: "free-port", name: "", port: number, signature: `port:${number}`, detail };
    }
  }

  if (/cannot connect to the docker daemon|is the docker daemon running/i.test(text)) {
    return { kind: "vm", action: "start-docker", name: "", port: "", signature: "docker-daemon", detail };
  }
  if (/no space left on device/i.test(text)) {
    return { kind: "vm", action: "prune", name: "", port: "", signature: "disk-full", detail };
  }

  const network = text.match(/network ([A-Za-z0-9][A-Za-z0-9_.-]*) not found/i);
  if (network && networks(script).includes(network[1])) {
    return { kind: "vm", action: "create-network", name: network[1], port: "", signature: `net:${network[1]}`, detail };
  }

  // Docker says that an old container of this pipeline is in the way. Only that removes them: a missing image, a failed
  // build or a crash of the application is not fixed by removing what runs now.
  if (/error response from daemon:[^\n]*(conflict|already in use|already exists in network|marked for removal|removal of container|cannot remove)/i.test(text) && serviceContainers(script).length) {
    return { kind: "vm", action: "clear-containers", name: "", port: "", signature: "docker-remote", detail };
  }
  return null;
}

/** Replace the misspelled command. The rest of the pipeline script stays as it was. */
export function applyScriptRepair(script: string, repair: ScriptRepair) {
  if (!repair.from || !repair.to || repair.from === repair.to) return script;
  const pattern = new RegExp(`(^|[^A-Za-z0-9_-])${repair.from}(?=$|[^A-Za-z0-9_-])`, "g");
  const next = script.replace(pattern, `$1${repair.to}`);
  if (!next.includes("pipeline") || next === script) return script;
  return next;
}

/** Fixed SSH command for one VM repair. Empty when the console did not name something this pipeline owns. */
export function vmRepairCommand(repair: VmRepair, script: string) {
  if (repair.action === "remove-container" && ownsContainer(script, repair.name)) {
    return `docker rm -f ${repair.name} && echo __DONE__`;
  }
  if (repair.action === "start-docker") {
    return "sudo systemctl start docker && sudo systemctl is-active docker && echo __DONE__";
  }
  if (repair.action === "prune") {
    return "docker container prune -f && docker image prune -f && echo __DONE__";
  }
  if (repair.action === "create-network" && networks(script).includes(repair.name)) {
    return `docker network create ${repair.name} || true && echo __DONE__`;
  }
  if (repair.action === "clear-containers") {
    const names = serviceContainers(script).filter((name) => SAFE_NAME.test(name));
    if (!names.length) return "";
    // A missing container is not a reason to skip the next deploy.
    return `docker rm -f ${names.join(" ")} || true && echo __DONE__`;
  }
  return "";
}

/** Which allowlisted container publishes this port. A different container is left running. */
export function containerOnPort(listing: string, port: string, script: string) {
  if (!/^\d{2,5}$/.test(port)) return "";
  const owned = new Set(serviceContainers(script));
  for (const line of listing.split("\n")) {
    const [name, portsText] = line.split("|");
    if (!name || !owned.has(name.trim())) continue;
    if ((portsText || "").includes(`:${port}->`) || (portsText || "").includes(`:${port}/`)) return name.trim();
  }
  return "";
}
