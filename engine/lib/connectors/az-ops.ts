/**
 * Azure CLI steps: one az command (no shell), and the clean-up that undoes a create during an abort.
 *
 * The clean-up waits while Azure is still creating anything the step made (a VM create keeps going on Azure's
 * side after an abort), then deletes the VM, then what was made with it (network cards, public IPs, security
 * groups, disks, networks), and checks that nothing tagged for this step is left. The runner is passed in, so
 * the logic is tested without Azure.
 */

export type AzResult = { ok: boolean; stdout: string; stderr: string };
export type AzRunner = (args: string[], timeoutMs: number) => Promise<AzResult>;
export type Progress = (update: { summary: string; percent: number }) => void;

const BUSY = /^(creating|updating|accepted|provisioning|inprogress|running|deleting|migrating)$/i;
const ORDER = [
  "microsoft.compute/virtualmachines",
  "microsoft.compute/virtualmachinescalesets",
  "microsoft.network/networkinterfaces",
  "microsoft.network/publicipaddresses",
  "microsoft.network/networksecuritygroups",
  "microsoft.compute/disks",
  "microsoft.network/virtualnetworks",
];

/** Split a command into words the way a shell would for quotes, without running a shell. null when it has shell syntax. */
export function shellWords(text: string): string[] | null {
  if (/[;&|`<>\n]|\$\(/.test(text)) return null;
  const words: string[] = [];
  let current = "";
  let quote: "'" | '"' | "" = "";
  let started = false;
  for (const ch of text) {
    if (quote) {
      if (ch === quote) quote = "";
      else current += ch;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      started = true;
      continue;
    }
    if (/\s/.test(ch)) {
      if (started || current) words.push(current);
      current = "";
      started = false;
      continue;
    }
    current += ch;
    started = true;
  }
  if (quote) return null;
  if (started || current) words.push(current);
  return words;
}

export function azArgs(command: string): string[] | null {
  const words = shellWords(command.trim());
  if (!words || !words.length) return null;
  const args = words[0] === "az" ? words.slice(1) : words;
  if (!args.length) return null;
  if (!args.includes("-o") && !args.includes("--output")) args.push("-o", "json");
  return args;
}

function option(args: string[], ...names: string[]) {
  for (let i = 0; i < args.length; i += 1) {
    if (names.includes(args[i]) && i + 1 < args.length) return args[i + 1];
    for (const name of names) if (args[i].startsWith(`${name}=`)) return args[i].slice(name.length + 1);
  }
  return "";
}

function words(args: string[]) {
  const out: string[] = [];
  for (const arg of args) {
    if (arg.startsWith("-")) break;
    out.push(arg);
  }
  return out;
}

function errorLine(result: AzResult) {
  return (result.stderr || result.stdout).split("\n").map((line) => line.trim()).filter(Boolean).find((line) => /error|not found|failed|invalid|conflict/i.test(line)) || (result.stderr || "").trim().slice(0, 300);
}

/** Run one approved az command. A create first checks the resource is not there already (the plan said it would be new). */
export async function azCall(command: string, write: boolean, live: boolean, run: AzRunner): Promise<{ ok: boolean; summary: string }> {
  const args = azArgs(command);
  if (!args) return { ok: false, summary: "That az command has shell syntax or unbalanced quotes; it was not run." };
  const verbs = words(args);
  const shown = `az ${args.join(" ")}`;
  if (write && !live) return { ok: true, summary: `Would run: ${shown}\nLive writes are off, so Azure was not changed.` };
  if (write && verbs[verbs.length - 1] === "create") {
    const name = option(args, "--name", "-n");
    const group = option(args, "--resource-group", "-g");
    if (verbs[0] === "group" && name) {
      const exists = await run(["group", "exists", "-n", name, "-o", "tsv"], 60000);
      if (exists.ok && exists.stdout.trim() === "true") return { ok: false, summary: `MISMATCH: the resource group ${name} already exists, but the approved plan creates it. Nothing was run.` };
    } else if (name && group) {
      const found = await run(["resource", "list", "-g", group, "--name", name, "-o", "json"], 60000);
      if (found.ok && found.stdout.trim().startsWith("[") && (JSON.parse(found.stdout) as unknown[]).length) {
        return { ok: false, summary: `MISMATCH: ${name} already exists in ${group}, but the approved plan creates it. Nothing was run.` };
      }
    }
  }
  // A create waits until Azure has finished it (az waits for long-running operations unless --no-wait).
  const result = await run(args, write ? 0 : 120000);
  if (!result.ok) return { ok: false, summary: `${shown}\nAzure refused it: ${errorLine(result)}` };
  const out = result.stdout.trim();
  return { ok: true, summary: `${shown}\n${out.length > 6000 ? `${out.slice(0, 6000)}\n… (cut)` : out || "Done."}` };
}

type Resource = { id: string; type: string; name: string; provisioningState?: string };

async function listTagged(run: AzRunner, tag: string, group: string, name: string): Promise<Resource[]> {
  const found: Resource[] = [];
  if (tag) {
    const res = await run(["resource", "list", "--tag", tag, "-o", "json"], 120000);
    if (res.ok && res.stdout.trim().startsWith("[")) found.push(...(JSON.parse(res.stdout) as Resource[]));
  }
  if (name && group) {
    const res = await run(["resource", "list", "-g", group, "--name", name, "-o", "json"], 120000);
    if (res.ok && res.stdout.trim().startsWith("[")) found.push(...(JSON.parse(res.stdout) as Resource[]));
  }
  const seen = new Set<string>();
  return found.filter((item) => item?.id && !seen.has(item.id.toLowerCase()) && seen.add(item.id.toLowerCase()));
}

/** What a VM was made with: its network cards, their public IPs and security groups, and its disks. */
async function vmParts(run: AzRunner, group: string, name: string): Promise<string[]> {
  const shown = await run(["vm", "show", "-g", group, "-n", name, "-o", "json"], 120000);
  if (!shown.ok || !shown.stdout.trim().startsWith("{")) return [];
  const vm = JSON.parse(shown.stdout) as {
    storageProfile?: { osDisk?: { managedDisk?: { id?: string } }; dataDisks?: { managedDisk?: { id?: string } }[] };
    networkProfile?: { networkInterfaces?: { id?: string }[] };
  };
  const ids: string[] = [];
  if (vm.storageProfile?.osDisk?.managedDisk?.id) ids.push(vm.storageProfile.osDisk.managedDisk.id);
  for (const disk of vm.storageProfile?.dataDisks || []) if (disk.managedDisk?.id) ids.push(disk.managedDisk.id);
  for (const nic of vm.networkProfile?.networkInterfaces || []) {
    if (!nic.id) continue;
    ids.push(nic.id);
    const card = await run(["network", "nic", "show", "--ids", nic.id, "-o", "json"], 120000);
    if (!card.ok || !card.stdout.trim().startsWith("{")) continue;
    const body = JSON.parse(card.stdout) as { ipConfigurations?: { publicIPAddress?: { id?: string } }[]; networkSecurityGroup?: { id?: string } };
    for (const conf of body.ipConfigurations || []) if (conf.publicIPAddress?.id) ids.push(conf.publicIPAddress.id);
    if (body.networkSecurityGroup?.id) ids.push(body.networkSecurityGroup.id);
  }
  return ids;
}

function typeOf(id: string) {
  const match = /\/providers\/([^/]+\/[^/]+)\//i.exec(`${id}/`);
  return (match?.[1] || "").toLowerCase();
}

function rank(type: string) {
  const index = ORDER.indexOf(type.toLowerCase());
  return index === -1 ? ORDER.length : index;
}

/**
 * Undo an Azure create: wait until Azure has finished, delete what it made (VM first), and check it is gone.
 * args: kind (vm | group | created), name, resource_group, tag (ops-op=...), of (the az group, e.g. "vm").
 */
export async function azCleanup(
  args: Record<string, string>,
  live: boolean,
  run: AzRunner,
  onProgress?: Progress,
  opts: { pollMs?: number; timeoutMs?: number; sleep?: (ms: number) => Promise<void> } = {},
): Promise<{ ok: boolean; summary: string }> {
  const pollMs = opts.pollMs ?? 15000;
  const timeoutMs = opts.timeoutMs ?? 45 * 60 * 1000;
  const sleep = opts.sleep ?? ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
  const { kind = "created", name = "", resource_group: group = "", tag = "", of = "" } = args;
  const label = `${of || "resource"} ${name}`.trim();
  if (!live) return { ok: true, summary: `Would wait for Azure to finish ${label}, then delete it${tag ? ` and everything tagged ${tag}` : ""}. Live writes are off, so Azure was not changed.` };
  if (kind === "group") {
    const del = await run(["group", "delete", "-n", name, "--yes", "-o", "json"], 0);
    const exists = await run(["group", "exists", "-n", name, "-o", "tsv"], 60000);
    const gone = exists.ok && exists.stdout.trim() === "false";
    return { ok: gone, summary: gone ? `Deleted the resource group ${name} and everything in it. Verified gone.` : `The resource group ${name} is still there: ${errorLine(del)}` };
  }
  // 1. Wait while Azure is still making anything this step created.
  const started = Date.now();
  let items = await listTagged(run, tag, group, name);
  while (items.some((item) => BUSY.test(item.provisioningState || ""))) {
    if (Date.now() - started > timeoutMs) {
      return { ok: false, summary: `Azure was still creating ${label} after ${Math.round(timeoutMs / 60000)} minutes; nothing was deleted yet. Retry the abort to keep waiting.` };
    }
    const busy = items.filter((item) => BUSY.test(item.provisioningState || "")).map((item) => `${item.name} (${item.provisioningState})`);
    onProgress?.({ summary: `Aborting: waiting for Azure to finish ${busy.join(", ")} before deleting it.`, percent: 30 });
    await sleep(pollMs);
    items = await listTagged(run, tag, group, name);
  }
  // 2. Everything it made: tagged resources, the named one, and (for a VM) its disks, cards, IPs and security groups.
  const ids = new Set(items.map((item) => item.id));
  if (kind === "vm" && group && name) for (const id of await vmParts(run, group, name)) ids.add(id);
  if (!ids.size) return { ok: true, summary: `Azure has nothing left from ${label}; there was nothing to delete.` };
  const ordered = [...ids].sort((a, b) => rank(typeOf(a)) - rank(typeOf(b)));
  const deleted: string[] = [];
  const failed: string[] = [];
  for (const id of ordered) {
    onProgress?.({ summary: `Aborting: deleting ${id.split("/").slice(-2).join("/")}.`, percent: 60 });
    const res = typeOf(id) === "microsoft.compute/virtualmachines" ? await run(["vm", "delete", "--ids", id, "--yes", "-o", "json"], 0) : await run(["resource", "delete", "--ids", id, "-o", "json"], 0);
    if (res.ok) deleted.push(id);
    else failed.push(`${id.split("/").slice(-1)[0]}: ${errorLine(res)}`);
  }
  // 3. Check nothing is left.
  const left: string[] = [];
  for (const id of ordered) {
    const shown = await run(["resource", "show", "--ids", id, "-o", "json"], 60000);
    if (shown.ok && shown.stdout.trim().startsWith("{")) left.push(id.split("/").slice(-2).join("/"));
  }
  const names = deleted.map((id) => id.split("/").slice(-2).join("/"));
  if (!left.length) return { ok: true, summary: `Deleted ${names.length} Azure resource${names.length === 1 ? "" : "s"} from ${label}: ${names.join(", ")}. Verified gone.` };
  return { ok: false, summary: `Still in Azure after the clean-up: ${left.join(", ")}.${failed.length ? ` Errors: ${failed.join("; ")}` : ""} Deleted: ${names.join(", ") || "nothing"}.` };
}
