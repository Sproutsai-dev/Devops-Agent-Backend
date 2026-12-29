import { execFile } from "node:child_process";
import { promisify } from "node:util";
/** ARM token from the service principal in the environment. Key Vault is not called. */
async function azureArmToken(): Promise<string | null> {
  const tenant = process.env.AZURE_TENANT_ID;
  const clientId = process.env.AZURE_CLIENT_ID;
  const clientSecret = process.env.AZURE_CLIENT_SECRET;
  if (!tenant || !clientId || !clientSecret) return null;
  const body = new URLSearchParams({
    grant_type: "client_credentials",
    client_id: clientId,
    client_secret: clientSecret,
    scope: "https://management.azure.com/.default",
  });
  const res = await fetch(`https://login.microsoftonline.com/${tenant}/oauth2/v2.0/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body,
  });
  if (!res.ok) return null;
  const data = (await res.json()) as { access_token: string };
  return data.access_token;
}

const exec = promisify(execFile);

export type AzureResource = { name: string; type: string; group: string; location: string };
export type AzureInventory = {
  connected: boolean;
  detail: string;
  subscription: string;
  groups: string[];
  vaults: AzureResource[];
  registries: AzureResource[];
  storage: AzureResource[];
  machines: AzureResource[];
  other: number;
};

const EMPTY: AzureInventory = {
  connected: false,
  detail: "Azure is not connected.",
  subscription: "",
  groups: [],
  vaults: [],
  registries: [],
  storage: [],
  machines: [],
  other: 0,
};

function groupOf(id: string) {
  const match = id.match(/\/resourceGroups\/([^/]+)/i);
  return match?.[1] || "";
}

/** The signed-in Azure CLI can see registries, storage, and VMs the service principal cannot. Names only. */
async function resourcesFromAz(): Promise<AzureResource[]> {
  const bins = ["az", "/opt/homebrew/bin/az", "/usr/local/bin/az"];
  for (const bin of bins) {
    try {
      const { stdout } = await exec(
        bin,
        ["resource", "list", "--query", "[].{name:name,type:type,id:id,location:location}", "-o", "json"],
        { timeout: 25000 },
      );
      const rows = JSON.parse(stdout) as { name?: string; type?: string; id?: string; location?: string }[];
      return rows.map((item) => ({
        name: item.name || "",
        type: item.type || "",
        group: groupOf(item.id || ""),
        location: item.location || "",
      }));
    } catch {
      // Try the next az binary. A missing login leaves the service-principal list as it is.
    }
  }
  return [];
}

let registryCache: { at: number; names: string[] } | null = null;

/** Registry names for the integrations form. A recent answer is reused so the page does not list Azure on every paint. */
export async function registryNames() {
  if (registryCache && Date.now() - registryCache.at < 10 * 60 * 1000) return registryCache.names;
  const inventory = await Promise.race([
    listAzureInventory(),
    new Promise<AzureInventory>((resolve) => setTimeout(() => resolve(EMPTY), 12000)),
  ]);
  const names = inventory.registries.map((item) => item.name).filter(Boolean);
  if (names.length) registryCache = { at: Date.now(), names };
  return names;
}

/** Every resource this identity can see in the subscription. Names only. */
export async function listAzureInventory(): Promise<AzureInventory> {
  const token = await azureArmToken();
  if (!token) return { ...EMPTY, detail: "The service principal could not sign in to Azure." };
  const headers = { authorization: `Bearer ${token}` };
  const subs = await fetch("https://management.azure.com/subscriptions?api-version=2022-12-01", { headers });
  if (!subs.ok) return { ...EMPTY, detail: `Azure subscriptions returned ${subs.status}.` };
  const subList = (await subs.json()) as { value?: { subscriptionId?: string; displayName?: string; state?: string }[] };
  const subscription = (subList.value || []).find((item) => item.state === "Enabled") || subList.value?.[0];
  if (!subscription?.subscriptionId) return { ...EMPTY, detail: "No Azure subscription is visible to this identity." };

  const [groupsRes, resourcesRes] = await Promise.all([
    fetch(`https://management.azure.com/subscriptions/${subscription.subscriptionId}/resourcegroups?api-version=2022-09-01`, { headers }),
    fetch(`https://management.azure.com/subscriptions/${subscription.subscriptionId}/resources?api-version=2021-04-01`, { headers }),
  ]);
  const groups = groupsRes.ok ? (((await groupsRes.json()) as { value?: { name?: string }[] }).value || []).map((item) => item.name || "").filter(Boolean) : [];
  const resources = resourcesRes.ok ? (((await resourcesRes.json()) as { value?: { name?: string; type?: string; id?: string; location?: string }[] }).value || []) : [];

  const typed: AzureResource[] = resources.map((item) => ({
    name: item.name || "",
    type: item.type || "",
    group: groupOf(item.id || ""),
    location: item.location || "",
  }));
  const pick = (rows: AzureResource[], type: string) => rows.filter((item) => item.type.toLowerCase() === type);
  const known = new Set(["microsoft.keyvault/vaults", "microsoft.containerregistry/registries", "microsoft.storage/storageaccounts", "microsoft.compute/virtualmachines"]);
  let registries = pick(typed, "microsoft.containerregistry/registries");
  let storage = pick(typed, "microsoft.storage/storageaccounts");
  let machines = pick(typed, "microsoft.compute/virtualmachines");
  // Fill the types the service principal cannot see from the signed-in Azure CLI.
  if (!registries.length || !storage.length || !machines.length) {
    const fromAz = await resourcesFromAz();
    if (!registries.length) registries = pick(fromAz, "microsoft.containerregistry/registries");
    if (!storage.length) storage = pick(fromAz, "microsoft.storage/storageaccounts");
    if (!machines.length) machines = pick(fromAz, "microsoft.compute/virtualmachines");
  }
  return {
    connected: true,
    detail: "Listed from the Azure subscription.",
    subscription: subscription.displayName || "Azure subscription",
    groups,
    vaults: pick(typed, "microsoft.keyvault/vaults"),
    registries,
    storage,
    machines,
    other: typed.filter((item) => !known.has(item.type.toLowerCase())).length,
  };
}
