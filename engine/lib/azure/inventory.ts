import { consoleReader, pool, type ArmReader } from "./arm";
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
  /** Every other resource type in the subscription, largest first. */
  types: { type: string; items: AzureResource[] }[];
  /** True when the server's logins cannot read the whole subscription, so a missing resource may only be hidden. */
  partial: boolean;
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
  types: [],
  partial: false,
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

type Permissions = { value?: { actions?: string[] }[] };
const readsAll = (data: Permissions) => (data.value || []).some((item) => (item.actions || []).some((action) => /^\*(\/read)?$/i.test(action)));

/**
 * Whether the logins miss something. Azure leaves out what a login may not read without saying so, so the login's own
 * permissions are read: on the subscription, and otherwise on each resource group it can see. The registry that
 * deployments use must be in the list as well.
 */
async function sawOnlyPart(arm: ArmReader, root: string, groups: string[], registries: string[], registry: string) {
  const path = "/providers/Microsoft.Authorization/permissions?api-version=2022-04-01";
  const whole = await arm.get<Permissions>(`${root}${path}`, readsAll);
  if (whole.ok && readsAll(whole.data)) return false;
  const each = await pool(groups.slice(0, 40), 6, (name) => arm.get<Permissions>(`${root}/resourcegroups/${encodeURIComponent(name)}${path}`, readsAll));
  if (each.some((read) => read.ok && !readsAll(read.data))) return true;
  return Boolean(registry) && !registries.some((name) => name.toLowerCase() === registry.toLowerCase());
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
  const groups = groupList.ok ? groupList.data.map((item) => item.name || "").filter(Boolean) : [];
  const registries = pick("microsoft.containerregistry/registries");
  const partial = await sawOnlyPart(arm, root, groups, registries.map((item) => item.name), (process.env.AZURE_ACR_NAME || "").trim().split(".")[0]);
  const rest = new Map<string, AzureResource[]>();
  for (const item of typed) {
    const type = item.type.toLowerCase();
    if (!known.has(type)) rest.set(type, [...(rest.get(type) || []), item]);
  }
  return {
    connected: true,
    detail: partial
      ? `The server's Azure login can read only part of this subscription, so resources are missing here. ${arm.apps.length > 1 ? "One of the apps" : "The app"} ${arm.apps.join(" or ")} needs the Reader role on the subscription.`
      : "Listed from the Azure subscription.",
    subscription,
    groups,
    vaults: pick("microsoft.keyvault/vaults"),
    registries,
    storage: pick("microsoft.storage/storageaccounts"),
    machines: pick("microsoft.compute/virtualmachines"),
    other: [...rest.values()].flat().length,
    types: [...rest].map(([type, items]) => ({ type, items })).sort((a, b) => b.items.length - a.items.length || a.type.localeCompare(b.type)),
    partial,
  };
}
