import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { consoleReader, type ArmReader } from "./azure/arm";
import { noAccess } from "./azure/logins";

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

async function fromCli(): Promise<AzureVmList> {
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

type Ref = { id?: string };
type ArmVm = Ref & {
  name?: string;
  location?: string;
  properties?: {
    hardwareProfile?: { vmSize?: string };
    storageProfile?: { osDisk?: { osType?: string } };
    osProfile?: { adminUsername?: string; linuxConfiguration?: { ssh?: { publicKeys?: { keyData?: string }[] } } };
    networkProfile?: { networkInterfaces?: Ref[] };
    instanceView?: { statuses?: { code?: string }[] };
  };
};
type ArmNic = Ref & { properties?: { ipConfigurations?: { properties?: { privateIPAddress?: string; publicIPAddress?: Ref } }[] } };
type ArmIp = Ref & { properties?: { ipAddress?: string } };

/** The same list from Azure Resource Manager, read with every login the server has. */
export async function vmsFromArm(arm: ArmReader): Promise<AzureVmList> {
  const compute = `/subscriptions/${arm.subscription}/providers/Microsoft.Compute/virtualMachines?api-version=2024-07-01`;
  const network = `/subscriptions/${arm.subscription}/providers/Microsoft.Network`;
  const [vms, states, nics, ips] = await Promise.all([
    arm.list<ArmVm>(compute),
    arm.list<ArmVm>(`${compute}&statusOnly=true`),
    arm.list<ArmNic>(`${network}/networkInterfaces?api-version=2023-05-01`),
    arm.list<ArmIp>(`${network}/publicIPAddresses?api-version=2023-05-01`),
  ]);
  if (!vms.ok) return { ok: false, detail: `${vms.error}.`, vms: [] };
  const key = (item?: Ref) => (item?.id || "").toLowerCase();
  const stateOf = new Map((states.ok ? states.data : []).map((item) => [key(item), item]));
  const nicOf = new Map((nics.ok ? nics.data : []).map((item) => [key(item), item]));
  const ipOf = new Map((ips.ok ? ips.data : []).map((item) => [key(item), item.properties?.ipAddress || ""]));
  const rows = vms.data.map((vm): AzureVmRow => {
    const props = vm.properties || {};
    const configs = (props.networkProfile?.networkInterfaces || []).flatMap((nic) => nicOf.get(key(nic))?.properties?.ipConfigurations || []);
    const power = (stateOf.get(key(vm))?.properties?.instanceView?.statuses || []).find((item) => /^PowerState\//i.test(item.code || ""));
    return {
      name: vm.name || "",
      group: (/\/resourceGroups\/([^/]+)/i.exec(vm.id || "")?.[1] || "").toLowerCase(),
      size: props.hardwareProfile?.vmSize || "",
      power: (power?.code || "").replace(/^PowerState\//i, ""),
      privateIp: configs.map((item) => item.properties?.privateIPAddress || "").filter(Boolean).join(","),
      publicIp: configs.map((item) => ipOf.get(key(item.properties?.publicIPAddress)) || "").filter(Boolean).join(","),
      location: vm.location || "",
      os: props.storageProfile?.osDisk?.osType || "",
      user: props.osProfile?.adminUsername || "",
      keys: (props.osProfile?.linuxConfiguration?.ssh?.publicKeys || []).flatMap((item) => (item.keyData ? [item.keyData] : [])),
    };
  });
  return { ok: true, detail: `${rows.length} VMs from the Azure subscription.`, vms: rows };
}

/** The Azure CLI first. When its sign-in shows no VMs, the server's app registrations are asked too. */
async function read(): Promise<AzureVmList> {
  const cli = await fromCli();
  if (cli.vms.length) return cli;
  const arm = await consoleReader().catch(() => null);
  if (!arm?.apps.length || !arm.subscription) return cli;
  const listed = await vmsFromArm(arm);
  if (listed.vms.length) return listed;
  // No VM from any login: the likely reason is a missing role, so it is not reported as a working, empty list.
  return { ok: false, detail: listed.ok ? noAccess(arm.apps).replace("no resources", "no virtual machines") : listed.detail, vms: [] };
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
