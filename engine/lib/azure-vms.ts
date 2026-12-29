import { execFile } from "node:child_process";
import { promisify } from "node:util";

const exec = promisify(execFile);
const AZ_BINS = ["az", "/opt/homebrew/bin/az", "/usr/local/bin/az"];

/** One virtual machine as Azure lists it now. */
export type AzureVmRow = {
  name: string;
  group: string;
  size: string;
  /** "running", "deallocated", "stopped". */
  power: string;
  privateIp: string;
  publicIp: string;
  location: string;
  os: string;
  /** The administrator account the VM was created with. */
  user: string;
  /** Public keys Azure put on the VM when it was created. They tell which PEM file opens it. */
  keys: string[];
};

export type AzureVmList = { ok: boolean; detail: string; vms: AzureVmRow[] };

const QUERY =
  "[].{name:name,group:resourceGroup,size:hardwareProfile.vmSize,power:powerState,privateIp:privateIps,publicIp:publicIps,location:location,os:storageProfile.osDisk.osType,user:osProfile.adminUsername,keys:osProfile.linuxConfiguration.ssh.publicKeys[].keyData}";
const TTL = 60_000;
const shared = globalThis as unknown as { __azureVms?: { at: number; value: AzureVmList }; __azureVmsRun?: Promise<AzureVmList> };

async function read(): Promise<AzureVmList> {
  let last = "";
  for (const bin of AZ_BINS) {
    try {
      const { stdout } = await exec(bin, ["vm", "list", "-d", "--query", QUERY, "-o", "json"], { timeout: 40_000, maxBuffer: 32 * 1024 * 1024 });
      const vms = (JSON.parse(stdout) as Partial<Record<keyof AzureVmRow, unknown>>[]).map((row) => {
        const text = (value: unknown) => (typeof value === "string" ? value.trim() : "");
        return {
          name: text(row.name),
          group: text(row.group).toLowerCase(),
          size: text(row.size),
          power: text(row.power).replace(/^VM /, ""),
          privateIp: text(row.privateIp),
          publicIp: text(row.publicIp),
          location: text(row.location),
          os: text(row.os),
          user: text(row.user),
          keys: Array.isArray(row.keys) ? row.keys.filter((key): key is string => typeof key === "string") : [],
        };
      });
      return { ok: true, detail: `${vms.length} VMs from the Azure subscription.`, vms };
    } catch (err) {
      const e = err as NodeJS.ErrnoException & { stderr?: string; killed?: boolean };
      if (e.code === "ENOENT") continue;
      last = e.killed ? "no answer within 40 s" : (e.stderr || e.message || "").trim().split("\n")[0];
      break;
    }
  }
  return { ok: false, detail: last ? `Azure CLI did not answer: ${last}` : "The Azure CLI is not installed on this Mac.", vms: [] };
}

/** The live list, at most a minute old. Several callers at once share one reading; a failed one is kept for 15 seconds. */
export async function azureVmList(force = false): Promise<AzureVmList> {
  const cached = shared.__azureVms;
  if (cached && !force && Date.now() - cached.at < (cached.value.ok ? TTL : 15_000)) return cached.value;
  if (!shared.__azureVmsRun) {
    shared.__azureVmsRun = read()
      .then((value) => {
        shared.__azureVms = { at: Date.now(), value };
        return value;
      })
      .finally(() => {
        shared.__azureVmsRun = undefined;
      });
  }
  return shared.__azureVmsRun;
}
