import { consoleReader, type ArmReader } from "./arm";
import { noAccess } from "./logins";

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

/** Every resource the server's Azure logins can see in the configured subscription. Names only. */
export async function listAzureInventory(open: () => Promise<ArmReader> = consoleReader): Promise<AzureInventory> {
  const arm = await open();
  if (!arm.identities.length) return { ...EMPTY, detail: "The server could not sign in to Azure." };
  if (!arm.subscription) return { ...EMPTY, detail: "No Azure subscription is set. Set AZURE_SUBSCRIPTION_ID." };
  const root = `/subscriptions/${arm.subscription}`;
  const [about, groupList, listed] = await Promise.all([
    arm.get<{ displayName?: string }>(`${root}?api-version=2022-12-01`),
    arm.list<{ id?: string; name?: string }>(`${root}/resourcegroups?api-version=2022-09-01`),
    arm.list<{ id?: string; name?: string; type?: string; location?: string }>(`${root}/resources?api-version=2021-04-01`),
  ]);
  const subscription = (about.ok && about.data.displayName) || "Azure subscription";
  if (!listed.ok) return { ...EMPTY, subscription, detail: `${listed.error}.` };
  // Azure answers a login without a role with an empty list. That is missing access, not an empty subscription.
  if (!listed.data.length) return { ...EMPTY, subscription, detail: noAccess(arm.apps) };

  const typed: AzureResource[] = listed.data.map((item) => ({
    name: item.name || "",
    type: item.type || "",
    group: groupOf(item.id || ""),
    location: item.location || "",
  }));
  const pick = (type: string) => typed.filter((item) => item.type.toLowerCase() === type);
  const known = new Set(["microsoft.keyvault/vaults", "microsoft.containerregistry/registries", "microsoft.storage/storageaccounts", "microsoft.compute/virtualmachines"]);
  return {
    connected: true,
    detail: "Listed from the Azure subscription.",
    subscription,
    groups: groupList.ok ? groupList.data.map((item) => item.name || "").filter(Boolean) : [],
    vaults: pick("microsoft.keyvault/vaults"),
    registries: pick("microsoft.containerregistry/registries"),
    storage: pick("microsoft.storage/storageaccounts"),
    machines: pick("microsoft.compute/virtualmachines"),
    other: typed.filter((item) => !known.has(item.type.toLowerCase())).length,
  };
}
