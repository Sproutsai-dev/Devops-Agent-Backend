/** Azure CLI steps and the abort clean-up, with a fake az. Run: node tests/az-ops.mjs */
import assert from "node:assert/strict";
const az = await import("../lib/connectors/az-ops.ts");
const t = await import("../lib/connectors/ops-tools.ts");
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

let n = 0;
const check = async (name, fn) => { await fn(); n += 1; console.log(`ok   ${name}`); };
const bashOk = (script) => { const dir = mkdtempSync(join(tmpdir(), "ops-")); const f = join(dir, "s.sh"); writeFileSync(f, script); execFileSync("bash", ["-n", f]); };
const sub = "/subscriptions/s/resourceGroups/rg/providers";
const ids = {
  vm: `${sub}/Microsoft.Compute/virtualMachines/vm1`,
  nic: `${sub}/Microsoft.Network/networkInterfaces/vm1VMNic`,
  pip: `${sub}/Microsoft.Network/publicIPAddresses/vm1PublicIP`,
  nsg: `${sub}/Microsoft.Network/networkSecurityGroups/vm1NSG`,
  disk: `${sub}/Microsoft.Compute/disks/vm1_OsDisk`,
};

await check("az words: quotes kept, shell syntax refused, json output added", () => {
  assert.deepEqual(az.azArgs(`az vm list -g "my rg"`), ["vm", "list", "-g", "my rg", "-o", "json"]);
  assert.equal(az.azArgs("az vm list; rm -rf /"), null);
  assert.equal(az.azArgs("az vm list $(whoami)"), null);
  assert.equal(az.azArgs(`az vm list -g "open`), null);
});

await check("a create in shadow shows the command and never calls Azure", async () => {
  const calls = [];
  const r = await az.azCall("az vm create -g rg -n vm1 --image U --tags ops-op=abcdef0123", true, false, async (a) => { calls.push(a); return { ok: true, stdout: "[]", stderr: "" }; });
  assert.ok(r.ok && /Would run: az vm create/.test(r.summary)); assert.equal(calls.length, 0);
});

await check("a live create stops on a mismatch when the resource already exists", async () => {
  const calls = [];
  const r = await az.azCall("az storage account create -g rg -n st1", true, true, async (a) => { calls.push(a.join(" ")); return { ok: true, stdout: JSON.stringify([{ id: "x" }]), stderr: "" }; });
  assert.equal(r.ok, false); assert.match(r.summary, /^MISMATCH: st1 already exists in rg/); assert.equal(calls.length, 1);
});

await check("abort clean-up waits while Azure creates the VM, then deletes the VM first and checks it is gone", async () => {
  let lists = 0; const deleted = []; const progress = [];
  const fake = async (a) => {
    const cmd = a.join(" ");
    if (cmd.startsWith("resource list --tag")) { lists += 1; return { ok: true, stdout: JSON.stringify(lists < 3 ? [{ id: ids.vm, type: "Microsoft.Compute/virtualMachines", name: "vm1", provisioningState: "Creating" }] : [{ id: ids.vm, name: "vm1", provisioningState: "Succeeded" }, { id: ids.nic, name: "vm1VMNic", provisioningState: "Succeeded" }]), stderr: "" }; }
    if (cmd.startsWith("resource list -g")) return { ok: true, stdout: "[]", stderr: "" };
    if (cmd.startsWith("vm show")) return { ok: true, stdout: JSON.stringify({ storageProfile: { osDisk: { managedDisk: { id: ids.disk } } }, networkProfile: { networkInterfaces: [{ id: ids.nic }] } }), stderr: "" };
    if (cmd.startsWith("network nic show")) return { ok: true, stdout: JSON.stringify({ ipConfigurations: [{ publicIPAddress: { id: ids.pip } }], networkSecurityGroup: { id: ids.nsg } }), stderr: "" };
    if (cmd.startsWith("vm delete") || cmd.startsWith("resource delete")) { deleted.push(a[a.indexOf("--ids") + 1]); return { ok: true, stdout: "", stderr: "" }; }
    if (cmd.startsWith("resource show")) return { ok: false, stdout: "", stderr: "ResourceNotFound" };
    throw new Error(`unexpected az ${cmd}`);
  };
  const r = await az.azCleanup({ kind: "vm", name: "vm1", resource_group: "rg", tag: "ops-op=abcdef0123", of: "vm" }, true, fake, (u) => progress.push(u.summary), { pollMs: 1, sleep: async () => {} });
  assert.ok(r.ok, r.summary); assert.match(r.summary, /Verified gone/);
  assert.equal(lists, 3);
  assert.ok(progress.some((p) => /waiting for Azure to finish vm1 \(Creating\)/.test(p)));
  assert.deepEqual(deleted, [ids.vm, ids.nic, ids.pip, ids.nsg, ids.disk]);
});

await check("a clean-up that leaves something reports exactly what is left", async () => {
  const fake = async (a) => {
    const cmd = a.join(" ");
    if (cmd.startsWith("resource list --tag")) return { ok: true, stdout: JSON.stringify([{ id: ids.pip, name: "vm1PublicIP", provisioningState: "Succeeded" }]), stderr: "" };
    if (cmd.startsWith("resource delete")) return { ok: false, stdout: "", stderr: "ERROR: InUseByResource" };
    if (cmd.startsWith("resource show")) return { ok: true, stdout: "{\"id\":\"x\"}", stderr: "" };
    return { ok: true, stdout: "[]", stderr: "" };
  };
  const r = await az.azCleanup({ kind: "created", name: "", resource_group: "", tag: "ops-op=abcdef0123", of: "network public-ip" }, true, fake, undefined, { sleep: async () => {} });
  assert.equal(r.ok, false); assert.match(r.summary, /Still in Azure after the clean-up: publicIPAddresses\/vm1PublicIP/); assert.match(r.summary, /InUseByResource/);
});

await check("a waiting clean-up gives up at its time limit without deleting", async () => {
  let deletes = 0;
  const fake = async (a) => {
    const cmd = a.join(" ");
    if (cmd.startsWith("resource list --tag")) return { ok: true, stdout: JSON.stringify([{ id: ids.vm, name: "vm1", provisioningState: "Creating" }]), stderr: "" };
    if (cmd.includes("delete")) deletes += 1;
    return { ok: true, stdout: "[]", stderr: "" };
  };
  const r = await az.azCleanup({ kind: "vm", tag: "ops-op=abcdef0123", of: "vm", name: "vm1" }, true, fake, undefined, { timeoutMs: -1, sleep: async () => {} });
  assert.equal(r.ok, false); assert.match(r.summary, /still creating .* nothing was deleted yet/i); assert.equal(deletes, 0);
});

await check("undo scripts: restore a written file, delete a certificate, drop certbot's redirect block", () => {
  const restore = t.writeFileScript({ path: "/etc/app/conf.yml", action: "restore" });
  assert.ok(restore.ok); bashOk(restore.script); assert.match(restore.script, /bak-\*/); assert.doesNotMatch(restore.script, /\brm\b/);
  const cert = t.certbotScript({ domain: "api.example.com", action: "delete" });
  assert.ok(cert.ok); bashOk(cert.script); assert.match(cert.script, /certbot delete --cert-name "\$D"/);
  const nginx = t.nginxScript({ domain: "api.example.com", conf_path: "/etc/nginx/sites-available/default", action: "remove" });
  assert.ok(nginx.ok); bashOk(nginx.script); assert.match(nginx.script, /removed certbot's redirect block/);
});

console.log(`\n${n} passed`);
