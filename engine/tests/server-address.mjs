/** Every SSH connection finds its server live: Azure public IP, then Tailscale, with the right account and key. Fake az, tailscale and SSH servers. */
import assert from "node:assert/strict";
import { chmodSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import ssh2 from "ssh2";

const dir = mkdtempSync(join(tmpdir(), "addr-"));
const at = (name) => join(dir, name);
const key = () => ssh2.utils.generateKeyPairSync("rsa", { bits: 2048 });
const [host, right, other] = [key(), key(), key()];
for (const [name, pair] of [["sprouts-test-db_key.pem", right], ["sprouts-prod-db_key.pem", other], ["team.pem", other]]) writeFileSync(at(name), pair.private);
for (const tool of ["az", "tailscale"]) {
  writeFileSync(at(tool), `#!${process.execPath}\nconst s = JSON.parse(require("fs").readFileSync(${JSON.stringify(at("state.json"))}));\nconst a = process.argv.slice(2);\n${tool === "az" ? 's.calls; if (s.azError) { process.stderr.write(s.azError); process.exit(1); }\nif (a[0] === "vm" && a[1] === "list") process.stdout.write(JSON.stringify(s.vms)); else process.exit(2);' : 'if (a[0] === "status") process.stdout.write(JSON.stringify(s.net)); else process.exit(1);'}\n`);
  chmodSync(at(tool), 0o755);
}
const vm = (name, over = {}) => ({ name, group: "G", power: "VM running", publicIp: "127.0.0.1", privateIp: "10.0.0.4", user: "azureuser", keys: [`${right.public} x`], ...over });
const peer = (HostName, ip, over = {}) => ({ HostName, DNSName: `${HostName}.t.ts.net.`, OS: "linux", Online: true, TailscaleIPs: [ip], ...over });
// The VM list also asks Azure over HTTPS when az shows none. This test has no Azure.
globalThis.fetch = async () => { throw new Error("no network in this test"); };
const { forgetRoute, openMachine, knownAddresses } = await import("../lib/server-address.ts");
function world({ vms = [], peers = [], running = true, azError = "" }) {
  writeFileSync(at("state.json"), JSON.stringify({ vms, azError, net: { BackendState: running ? "Running" : "Stopped", Peer: Object.fromEntries(peers.map((item, i) => [i, item])) } }));
  delete globalThis.__azureVms;
  delete globalThis.__tailnet;
  forgetRoute("127.0.0.1");
  forgetRoute("127.0.0.2");
}
// Two servers on one port: 127.0.0.1 stands for the public address and 127.0.0.2 for the Tailscale one.
const seen = [];
const commands = [];
const accepts = { "127.0.0.1": { user: "azureuser", pair: right }, "127.0.0.2": { user: "azureuser", pair: right } };
const serve = (address, port) => new Promise((done, fail) => {
  const server = new ssh2.Server({ hostKeys: [host.private] }, (client) => {
    client.on("authentication", (ctx) => {
      if (ctx.method !== "publickey") return ctx.reject(["publickey"]);
      const want = accepts[address];
      if (ctx.username !== want.user || !ctx.key.data.equals(ssh2.utils.parseKey(want.pair.private).getPublicSSH())) return ctx.reject(["publickey"]);
      ctx.accept();
    }).on("ready", () => {
      seen.push(address);
      client.on("session", (accept) => accept().on("exec", (take, _no, info) => { commands.push(`${address} ${info.command}`); const s = take(); s.write("done\n"); s.exit(Number(info.command.match(/exit (\d+)$/)?.[1] ?? 0)); s.end(); }));
    }).on("error", () => {});
  });
  server.on("error", fail).listen(port, address, () => done(server));
});
let open = await serve("127.0.0.1", 0);
const port = open.address().port;
const tail = await serve("127.0.0.2", port).catch(() => { console.log("skipped: this machine has no second loopback address (macOS)"); process.exit(0); });
Object.assign(process.env, { PATH: `${dir}:/usr/bin:/bin`, VM_PEM_DIR: dir, VM_TEST_PORT: String(port), VM_CONNECT_TIMEOUT_MS: "3000" });
for (const name of ["VM_TEST_HOST", "VM_HOST_SPROUTS_TEST_DB", "VM_TEST_USER", "VM_SSH_USER"]) delete process.env[name];
let n = 0;
const ok = (text) => { n += 1; console.log(`ok   ${text}`); };

world({ vms: [vm("sprouts-test-db"), vm("sprouts-test-db-2", { publicIp: "192.0.2.1" })], peers: [peer("sprouts-test-db", "127.0.0.2")] });
let got = await openMachine("sprouts-test-db");
assert.deepEqual([got.ok, got.host, got.source, got.user, got.machine.pem], [true, "127.0.0.1", "Azure", "azureuser", "sprouts-test-db_key.pem"], got.summary);
ok("the public address from Azure comes before the Tailscale one");

world({ vms: [vm("sprouts-test-db", { publicIp: "" })], peers: [peer("sprouts-test-db-2", "192.0.2.9"), peer("sprouts-test-db", "127.0.0.2")] });
got = await openMachine("sprouts-test-db");
assert.deepEqual([got.ok, got.host, got.source], [true, "127.0.0.2", "Tailscale"], got.summary);
world({ azError: "Please run 'az login'", peers: [peer("sprouts-test-db-vm", "127.0.0.2")] });
got = await openMachine("sprouts-test-db");
assert.deepEqual([got.ok, got.host], [true, "127.0.0.2"], got.summary);
ok("Tailscale is used when Azure has no public address or cannot be read");

world({ vms: [vm("payments-new-vm", { user: "opsadmin", keys: [`${other.public} azure`] })] });
accepts["127.0.0.1"] = { user: "opsadmin", pair: other };
got = await openMachine("payments-new-vm");
assert.equal(got.ok, true, got.summary);
assert.deepEqual([got.host, got.user], ["127.0.0.1", "opsadmin"]);
assert.ok(["team.pem", "sprouts-prod-db_key.pem"].includes(got.machine.pem));
ok("a new Azure VM needs no entry: address, account and key all come from Azure");

const { signIn } = await import("../lib/machines.ts");
const { executeStep } = await import("../lib/connectors/live.ts");
const ran = await executeStep({ id: 1, tool: "vm.ssh", tier: "T0", args: { machine: "payments-new-vm", command: "uptime" } });
assert.ok(ran.ok, ran.summary);
assert.equal(commands.at(-1), "127.0.0.1 uptime");
commands.length = 0;
for (const id of ["payments-new", "payments-new-vm-2", "nothing-here"]) {
  got = await openMachine(id);
  assert.equal(got.ok, false);
  assert.match(got.summary, /not in the machine list, in Azure or on Tailscale/);
}
const wrong = await executeStep({ id: 1, tool: "vm.ssh", tier: "T0", args: { machine: "nothing-here", command: "uptime" } });
assert.equal(wrong.ok, false);
assert.equal(commands.length, 0);
ok("a name that is not a server never opens a similar one");

accepts["127.0.0.1"] = { user: "azureuser", pair: other };
world({ vms: [vm("sprouts-test-db", { keys: [] })], peers: [peer("sprouts-test-db", "127.0.0.2")] });
got = await openMachine("sprouts-test-db");
assert.deepEqual([got.ok, got.host], [true, "127.0.0.2"], got.summary);
world({ vms: [vm("sprouts-test-db", { keys: [] })] });
got = await openMachine("sprouts-test-db");
assert.equal(got.ok, false);
assert.match(got.summary, /as azureuser with sprouts-test-db_key\.pem\. No command was sent\. Tried: public IP 127\.0\.0\.1: the server answered but did not accept azureuser with sprouts-test-db_key\.pem; it is not on this tailnet\./);
await new Promise((done) => open.close(done));
world({ vms: [vm("sprouts-test-db")], peers: [peer("sprouts-test-db", "100.1.1.1", { Online: false })] });
got = await signIn("sprouts-test-db", "", "", "uptime");
assert.match(got.summary, /public IP 127\.0\.0\.1: port \d+ refused the connection; Tailscale IP 100\.1\.1\.1: the server is offline on Tailscale/);
world({ vms: [vm("sprouts-test-db", { power: "VM deallocated" })] });
assert.match((await openMachine("sprouts-test-db")).summary, /Azure shows it as deallocated/);
world({ vms: [], running: false });
assert.match((await openMachine("sprouts-test-db")).summary, /Azure does not list it; Tailscale is not connected on this Mac \(Stopped\)/);
ok("a failure names every address, the account, the key file and the reason");

// The public address stops answering between two commands: the next one goes to Tailscale.
accepts["127.0.0.1"] = { user: "azureuser", pair: right };
open = await serve("127.0.0.1", port);
world({ vms: [vm("sprouts-test-db")], peers: [peer("sprouts-test-db", "127.0.0.2")] });
assert.equal((await openMachine("sprouts-test-db")).host, "127.0.0.1");
const count = seen.length;
await openMachine("sprouts-test-db");
assert.equal(seen.length, count, "a working route is reused");
assert.deepEqual(await knownAddresses((await openMachine("sprouts-test-db")).machine), ["127.0.0.1", "10.0.0.4", "127.0.0.2"]);
await new Promise((done) => open.close(done));
commands.length = 0;
const step = { id: 1, tool: "vm.ssh", tier: "T0", args: { machine: "sprouts-test-db", command: "uptime" } };
assert.ok((await executeStep(step)).ok);
assert.deepEqual(commands, ["127.0.0.2 uptime"]);
ok("an address that stopped working is looked up again at once, and the command runs only once");

// A command that ends with an error: a change did not happen; a read still answered.
const run = (tier, command) => executeStep({ id: 1, tool: "vm.ssh", tier, args: { machine: "sprouts-test-db", command } }, true);
let ended = await run("T1", "docker restart api; exit 1");
assert.deepEqual([ended.ok, /ended with exit code 1\.\ndone/.test(ended.summary)], [false, true], ended.summary);
ended = await run("T1", "docker restart api");
assert.deepEqual([ended.ok, /The command finished\./.test(ended.summary)], [true, true], ended.summary);
ended = await run("T0", "grep x y; exit 1");
assert.deepEqual([ended.ok, /exit code 1/.test(ended.summary)], [true, true], ended.summary);
assert.equal((await run("T0", "nope; exit 127")).ok, false);
ok("a change that ended with an error is not reported as done, over a saved key");

// The same over Tailscale SSH, where the ssh program carries the exit code. 255 is ssh's own failure.
writeFileSync(at("ssh"), `#!/bin/sh\nfor last; do :; done\necho "ran $last"\necho "why" >&2\nexit "\${last##* }"\n`);
chmodSync(at("ssh"), 0o755);
const { loadMachines } = await import("../lib/machines.ts");
const keyless = loadMachines().find((item) => !item.pem && item.role !== "windows");
if (keyless) {
  world({ peers: [peer(keyless.id, "127.0.0.2")] });
  for (const [code, good, says] of [[0, true, /command finished/], [1, true, /ended with exit code 1\.\nran .*\nwhy/], [255, false, /Could not sign in/]]) {
    got = await signIn(keyless.id, "", "127.0.0.2", `exit ${code}`, "", true);
    assert.equal(got.ok, good, got.summary);
    assert.match(got.summary, says);
  }
  ok("over Tailscale SSH the command's own exit code is not mistaken for a failed sign-in");
}
console.log(`\n${n} passed`);
tail.close();
process.exit(0);
