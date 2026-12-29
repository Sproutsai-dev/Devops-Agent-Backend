/** Azure reads use the login that can see the subscription, and missing access is told as missing access. Fake Azure, no az. */
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const dir = mkdtempSync(join(tmpdir(), "logins-"));
const keyfile = join(dir, "keyfile.json");
writeFileSync(keyfile, JSON.stringify({ appId: "file-app", password: "p", tenant: "t" }));
Object.assign(process.env, { PATH: dir, AZURE_TENANT_ID: "t", AZURE_CLIENT_ID: "env-app", AZURE_CLIENT_SECRET: "s", AZURE_SUBSCRIPTION_ID: "sub1", AZURE_KEYFILE_PATH: keyfile });

const id = (type, name) => `/subscriptions/sub1/resourceGroups/Prod/providers/${type}/${name}`;
const item = (type, name) => ({ id: id(type, name), name, type, location: "centralindia" });
const VM = id("Microsoft.Compute/virtualMachines", "app-1");
const full = {
  actions: ["*/read"],
  resources: [item("Microsoft.KeyVault/vaults", "kv"), item("Microsoft.ContainerRegistry/registries", "acr"), item("Microsoft.Storage/storageAccounts", "st"), item("Microsoft.Compute/virtualMachines", "app-1"), item("Microsoft.Network/virtualNetworks", "net")],
  resourcegroups: [{ id: "/subscriptions/sub1/resourceGroups/Prod", name: "Prod" }],
  virtualMachines: [{ id: VM, name: "app-1", location: "centralindia", properties: { hardwareProfile: { vmSize: "D2" }, storageProfile: { osDisk: { osType: "Linux" } }, osProfile: { adminUsername: "azureuser", linuxConfiguration: { ssh: { publicKeys: [{ keyData: "ssh-rsa A" }] } } }, networkProfile: { networkInterfaces: [{ id: id("Microsoft.Network/networkInterfaces", "nic") }] } } }],
  status: [{ id: VM.toUpperCase(), name: "app-1", properties: { instanceView: { statuses: [{ code: "ProvisioningState/succeeded" }, { code: "PowerState/running" }] } } }],
  networkInterfaces: [{ id: id("Microsoft.Network/networkInterfaces", "nic"), properties: { ipConfigurations: [{ properties: { privateIPAddress: "10.0.0.4", publicIPAddress: { id: id("Microsoft.Network/publicIPAddresses", "ip") } } }] } }],
  publicIPAddresses: [{ id: id("Microsoft.Network/publicIPAddresses", "ip"), properties: { ipAddress: "20.1.1.1" } }],
};
/** app -> its world: an object of lists, {} for an app with no role, or a status to refuse with. */
let world = {};
globalThis.fetch = async (input, init = {}) => {
  const url = new URL(String(input));
  if (url.host === "login.microsoftonline.com") {
    const app = new URLSearchParams(String(init.body)).get("client_id");
    return app in world ? Response.json({ access_token: app }) : new Response("{}", { status: 401 });
  }
  assert.equal(url.host, "management.azure.com");
  const mine = world[init.headers.authorization.replace("Bearer ", "")];
  if (typeof mine === "number") return new Response("{}", { status: mine });
  const last = url.pathname.split("/").pop();
  if (last === "permissions") {
    const group = url.pathname.match(/resourcegroups\/([^/]+)/i)?.[1];
    return Response.json({ value: [{ actions: mine[group ? "groupActions" : "actions"] || ["Microsoft.KeyVault/vaults/read"] }] });
  }
  if (last === "sub1") return Response.json({ displayName: "Azure subscription 1" });
  return Response.json({ value: mine[url.searchParams.has("statusOnly") ? "status" : last] || [] });
};
const { azureReadLogin } = await import("../lib/azure/logins.ts");
const { listAzureInventory } = await import("../lib/azure/inventory.ts");
const { azureVmList } = await import("../lib/azure-vms.ts");
const { probeConnector } = await import("../lib/connectors/live.ts");
let clock = Date.now();
Date.now = () => clock;
const set = (next) => { world = next; clock += 3600_000; delete globalThis.__azureVms; };
let n = 0;
const check = async (name, fn) => { await fn(); n += 1; console.log(`ok   ${name}`); };

await check("the keyfile's login is used when the environment's sees nothing", async () => {
  set({ "env-app": {}, "file-app": full });
  assert.equal((await azureReadLogin()).app, "file-app");
  const seen = await listAzureInventory();
  assert.equal(seen.connected, true);
  assert.equal(seen.subscription, "Azure subscription 1");
  assert.deepEqual([seen.vaults, seen.registries, seen.storage, seen.machines].map((rows) => rows.map((row) => row.name)), [["kv"], ["acr"], ["st"], ["app-1"]]);
  assert.equal(seen.other, 1);
  assert.deepEqual(seen.types.map((row) => [row.type, row.items.map((item) => item.name)]), [["microsoft.network/virtualnetworks", ["net"]]]);
  assert.equal(seen.partial, false);
  assert.deepEqual(seen.groups, ["Prod"]);
});
await check("VMs come from Azure Resource Manager with addresses, power and keys", async () => {
  assert.deepEqual((await azureVmList(true)).vms, [{ name: "app-1", group: "prod", size: "D2", power: "running", privateIp: "10.0.0.4", publicIp: "20.1.1.1", location: "centralindia", os: "Linux", user: "azureuser", keys: ["ssh-rsa A"] }]);
});
await check("the environment's login stays first when both see the same", async () => {
  set({ "env-app": full, "file-app": full });
  assert.equal((await azureReadLogin()).app, "env-app");
  assert.equal((await listAzureInventory()).machines.length, 1);
});
const { resources, resourcegroups } = full;
await check("a login that reads only some resources is told as partial", async () => {
  set({ "env-app": {}, "file-app": { resources: resources.slice(0, 1), resourcegroups } });
  const seen = await listAzureInventory();
  assert.deepEqual([seen.connected, seen.partial, seen.vaults.length, seen.machines.length], [true, true, 1, 0]);
  assert.match(seen.detail, /only part.*env-app or file-app needs the Reader role/);
});
await check("Reader on every resource group is not partial, unless the deploy registry is missing", async () => {
  set({ "env-app": {}, "file-app": { resources, resourcegroups, groupActions: ["*/read"] } });
  process.env.AZURE_ACR_NAME = "acr";
  assert.equal((await listAzureInventory()).partial, false);
  process.env.AZURE_ACR_NAME = "elsewhere";
  assert.equal((await listAzureInventory()).partial, true);
  delete process.env.AZURE_ACR_NAME;
});
await check("no access is told as missing access, not as an empty subscription", async () => {
  set({ "env-app": {}, "file-app": {} });
  const seen = await listAzureInventory();
  assert.equal(seen.connected, false);
  assert.match(seen.detail, /env-app and app file-app.*Reader role/);
  const vms = await azureVmList(true);
  assert.equal(vms.ok, false);
  assert.match(vms.detail, /no virtual machines.*Reader role/);
  const probe = await probeConnector("azure");
  assert.equal(probe.ok, false);
  assert.match(probe.detail, /Reader role/);
});
await check("a refused list gives Azure's status", async () => {
  set({ "env-app": 403, "file-app": 403 });
  assert.match((await listAzureInventory()).detail, /403/);
});
await check("no login at all is told as a failed sign-in", async () => {
  set({});
  const seen = await listAzureInventory();
  assert.equal(seen.connected, false);
  assert.match(seen.detail, /could not sign in/);
});
console.log(`${n} checks passed`);
