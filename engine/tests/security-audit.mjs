/** The security audit against stand-in clouds, servers and name servers. Run: node --import ./tests/support/resolve-ts.mjs tests/security-audit.mjs */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { writeFileSync } from "node:fs";

const rows = { security_audits: new Map(), reports: new Map() };
globalThis.fetch = async (url, init = {}) => {
  if (!String(url).includes("/api/v1/internal/data")) throw new Error(`the test must not reach ${url}`);
  const body = JSON.parse(String(init.body || "{}"));
  const table = rows[body.collection];
  const hit = (doc) => Object.entries(body.filter || {}).every(([key, value]) => doc[key] === value);
  if (body.op === "insert") table.set(body.doc.id, body.doc);
  if (body.op === "find") return Response.json({ docs: [...table.values()].filter(hit).reverse().slice(0, body.limit || 99) });
  if (body.op === "patch") {
    const docs = [...table.values()].filter(hit);
    for (const doc of docs) table.set(doc.id, { ...doc, ...body.fields });
    return Response.json({ matched: docs.length });
  }
  return Response.json({ ok: true });
};

const { securityAudit, scopeOf } = await import("../lib/audit/index.ts");
const { openPorts } = await import("../lib/audit/azure.ts");
const { closeAws } = await import("../lib/audit/backend-clouds.ts");
const { nginxBlocks, readFacts, serverFindings } = await import("../lib/audit/server.ts");
const { inCidr, isPublicIp } = await import("../lib/audit/types.ts");
const { makeReader } = await import("../lib/azure/arm.ts");
let n = 0;
const test = async (name, work) => {
  await work();
  n += 1;
  console.log(`ok ${n} ${name}`);
};

// A stand-in Azure --------------------------------------------------------------------------------------------
const sub = "/subscriptions/s1";
const net = `${sub}/resourceGroups/rg/providers/Microsoft.Network`;
const rule = (name, priority, ports, from = "*", access = "Allow") => ({ name, properties: { priority, direction: "Inbound", access, protocol: "Tcp", sourceAddressPrefix: from, destinationAddressPrefix: "*", ...(Array.isArray(ports) ? { destinationPortRanges: ports } : { destinationPortRange: ports }) } });
const azureState = {
  rules: [rule("mongo", 300, "27017"), rule("ssh", 310, "22"), rule("web", 320, ["80", "443"])],
};
const calls = [];
const azure = () => {
  const things = {
    "Microsoft.Compute/virtualMachines": [{ id: `${sub}/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/qdrant-node1`, name: "qdrant-node1", properties: { networkProfile: { networkInterfaces: [{ id: `${net}/networkInterfaces/nic1` }] } } }],
    "Microsoft.Network/networkInterfaces": [{ id: `${net}/networkInterfaces/nic1`, name: "nic1", properties: { networkSecurityGroup: { id: `${net}/networkSecurityGroups/nsg1` }, ipConfigurations: [{ properties: { privateIPAddress: "10.0.0.4", publicIPAddress: { id: `${net}/publicIPAddresses/ip1` } } }] } }],
    "Microsoft.Network/publicIPAddresses": [
      { id: `${net}/publicIPAddresses/ip1`, name: "ip1", sku: { name: "Standard" }, properties: { ipAddress: "52.10.0.1", ipConfiguration: { id: "x" } } },
      { id: `${net}/publicIPAddresses/ip2`, name: "ip2", properties: { ipAddress: "52.10.0.2" } },
    ],
    "Microsoft.Network/networkSecurityGroups": [{ id: `${net}/networkSecurityGroups/nsg1`, name: "nsg1", properties: { securityRules: azureState.rules, defaultSecurityRules: [rule("DenyAllInBound", 65500, "*", "*", "Deny")], networkInterfaces: [{ id: `${net}/networkInterfaces/nic1` }] } }],
    "Microsoft.Storage/storageAccounts": [{ id: `${sub}/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/photos`, name: "photos", properties: { allowBlobPublicAccess: true, minimumTlsVersion: "TLS1_0", supportsHttpsTrafficOnly: true, networkAcls: { defaultAction: "Allow" } } }],
  };
  return makeReader({
    identities: [{ name: "test", token: "t" }],
    subscription: "s1",
    sleep: async () => {},
    fetcher: async (url, init) => {
      const { pathname } = new URL(url);
      calls.push(init.method);
      if (pathname === "/subscriptions") return Response.json({ value: [{ id: sub, subscriptionId: "s1", state: "Enabled" }] });
      if (/\/containers$/.test(pathname)) return Response.json({ value: [{ id: `${pathname}/public`, name: "public", properties: { publicAccess: "Container" } }, { id: `${pathname}/own`, name: "own", properties: { publicAccess: "None" } }] });
      if (/\/blobServices\/default$/.test(pathname)) return Response.json({ properties: { deleteRetentionPolicy: { enabled: true } } });
      if (/Microsoft\.Security/.test(pathname)) return Response.json({ error: { code: "AuthorizationFailed" } }, { status: 403 });
      const key = Object.keys(things).find((name) => pathname.endsWith(name));
      return Response.json({ value: key ? things[key] : [] });
    },
  });
};

// A stand-in server -------------------------------------------------------------------------------------------
const answer = `Connected to qdrant-node1 as azureuser. The command finished.

@@self
root yes
kernel 5.15.0
os Ubuntu 22.04 LTS
up 8640000
reboot yes
disk 91%
@@updates
tool apt
refreshed ${Math.floor(Date.now() / 1000) - 3600}
upd openssl 3.0.2 security
upd vim 8 normal
@@listen
0.0.0.0:27017\tusers:(("mongod",pid=9,fd=1))
0.0.0.0:22\tusers:(("sshd",pid=1,fd=3))
127.0.0.1:6379\tusers:(("redis-server",pid=2,fd=3))
@@peers
10.0.0.4:27017\t203.0.113.9:51000
10.0.0.4:22\t10.0.0.9:51000
@@sshd
port 22
permitrootlogin no
passwordauthentication yes
file /etc/ssh/sshd_config
@@users
uid0 root
shell root L
keys azureuser 2 1700000000 600
@@logins
failed 900
from 198.51.100.7 880
ok publickey azureuser 10.0.0.9 12
@@docker
version 27.1
sock 660
{"name":"/api","image":"acme/api:1","privileged":true,"net":"bridge","pid":"","user":"","caps":null,"mounts":[{"from":"/var/run/docker.sock","rw":true}],"ports":{"9200/tcp":[{"HostIp":"0.0.0.0","HostPort":"9200"}]},"restarts":9,"memory":0,"created":"2026-01-01T00:00:00Z"}
@@envnames
/api DB_PASSWORD OPENAI_API_KEY 
@@nginx
version nginx/1.18.0 (Ubuntu)
file /etc/nginx/nginx.conf
http {
include /etc/nginx/conf.d/*.conf;
}
file /etc/nginx/conf.d/a.conf
server {
listen 80;
server_name shop.example.com;
location /es {
proxy_pass http://127.0.0.1:9200;
}
}
@@certs
@@weblog
lines 5000
probes 120
from 198.51.100.7 100
served 3 /.env
@@procs
odd 77 kdev /tmp/kdev
odd 88 node /usr/bin/node (deleted)
@@persist
@@files
@@probes
redis 6379 200
@@guard
on fail2ban
@@end`;
const ran = [];
const machine = (id, more = {}) => ({ id, sources: ["azure"], configured: false, product: "", env: "", role: "db", tags: [], pem: "a.pem", keyState: "on_disk", azure: { name: id, group: "rg", size: "", power: "running", privateIp: "10.0.0.4", publicIp: "52.10.0.1", location: "", os: "Linux" }, ...more });
const dns = {
  lookup: async (name, type) => {
    if (type === "TXT" && name === "example.com") return { exists: true, values: ["v=spf1 include:_spf.google.com -all"] };
    if (type === "TXT" && name === "_dmarc.example.com") return { exists: true, values: ["v=DMARC1; p=none"] };
    if (type === "MX") return { exists: true, values: ["1 mx.example.com"] };
    if (name === "old-shop.azurewebsites.net") return { exists: false, values: [] };
    return { exists: true, values: [] };
  },
  open: async (host) => (host === "jenkins.example.com" ? { status: 403, headers: { "x-jenkins": "2.440.1", server: "nginx/1.18.0" }, body: "", https: true } : host === "example.com" ? { status: 200, headers: { "strict-transport-security": "max-age=1" }, body: "", https: true } : null),
  certificate: async () => ({ until: Date.now() + 5 * 86400000, trusted: true, reason: "", issuer: "Let's Encrypt" }),
  names: async () => ["example.com", "test-api.example.com", "jenkins.example.com"],
};
const deps = (more = {}) => ({
  arm: async () => azure(),
  cloud: async (name) =>
    name === "gcp"
      ? { connected: false }
      : {
          connected: true,
          findings: [{ rule: "root-key", severity: "critical", area: "Access", target: "AWS root user", title: "The AWS root user has access keys", evidence: "The account summary shows an active root access key.", risk: "Whoever has this key owns the whole account.", solution: ["Find what uses it, and give that its own IAM role.", "Delete the key."] }],
          checked: ["1 EC2 instance"],
          missing: [],
          ips: ["3.3.3.3"],
          exposures: [{ machine: "web-1", ip: "3.3.3.3", names: ["security group sg allows 22 from anywhere"], shared: ["web-1"], rules: [{ group: "sg-1", region: "ap-south-1", protocol: "tcp", from: 22, to: 22, cidrs: ["0.0.0.0/0"], cidrs6: [] }] }],
          zones: [{ zone: "example.com", records: [{ name: "jenkins.example.com", type: "A", values: ["52.10.0.1"] }, { name: "gone.example.com", type: "A", values: ["9.9.9.9"] }, { name: "db.example.com", type: "A", values: ["10.0.0.4"] }, { name: "shop.example.com", type: "CNAME", values: ["old-shop.azurewebsites.net"] }] }],
        },
  machines: async () => [machine("qdrant-node1"), machine("off-1", { azure: { ...machine("x").azure, name: "off-1", power: "deallocated", publicIp: "" } }), machine("sandeeps-mac", { role: "device" })],
  run: async (id, script) => {
    ran.push(id);
    assert.match(script, /^timeout 240 bash -c /);
    return { ok: true, summary: answer };
  },
  monitoring: async () => ({
    tools: { prometheus: "http://prom:9090", jenkins: "https://jenkins.example.com" },
    alerts: async () => [{ labels: { alertname: "HostDown", severity: "critical" } }],
    addressOf: async () => "52.10.0.1",
    ask: async (url) => {
      const json = url.includes("buildinfo") ? {} : url.includes("targets") ? { data: { activeTargets: [{ health: "down", labels: { job: "node", instance: "a:9100" }, lastError: "refused" }, { health: "up" }] } } : url.includes("rules") ? { data: { groups: [{ rules: [{}] }] } } : url.includes("latestCore") ? "2.528.3" : null;
      return { status: url.includes("jenkins.example.com") ? 403 : 200, headers: new Headers({ "x-jenkins": "2.440.1" }), json };
    },
  }),
  dns,
  ...more,
});
const has = (audit, rule, target) => audit.findings.find((item) => item.rule === rule && (!target || item.target === target));

await test("addresses and scopes", () => {
  assert.ok(inCidr("10.1.2.3", "10.0.0.0/8") && !inCidr("11.0.0.1", "10.0.0.0/8") && inCidr("200.1.1.1", "0.0.0.0/0"));
  assert.ok(isPublicIp("52.10.0.1") && !isPublicIp("100.64.0.9") && !isPublicIp("nothing"));
  assert.deepEqual(["VMs", "gcp", "", "aws", "sponge"].map(scopeOf), ["server", "gcp", "all", "aws", "all"]);
});

await test("Azure's rule order decides what is open", () => {
  const nsg = (rules) => ({ properties: { securityRules: rules } });
  assert.deepEqual(openPorts(nsg([rule("deny", 100, "27017", "Internet", "Deny"), rule("all", 200, "27000-27020")])).open, [[27000, 27016], [27018, 27020]]);
  assert.deepEqual(openPorts(nsg([rule("office", 100, "22", "203.0.113.4/32")])).open, []);
  assert.deepEqual(openPorts(nsg([{ name: "halves", properties: { priority: 100, direction: "Inbound", access: "Allow", protocol: "*", sourceAddressPrefixes: ["0.0.0.0/1", "128.0.0.0/1"], destinationPortRange: "22" } }])).open, [[22, 22]]);
});

await test("AWS: what else a rule opened is put back before it is removed", () => {
  const steps = closeAws([{ group: "sg-1", region: "r", protocol: "tcp", from: 20, to: 30, cidrs: ["0.0.0.0/0"], cidrs6: ["::/0"] }], [22, 27017], true);
  assert.deepEqual(steps.map((step) => step.args.operation), ["authorize_security_group_ingress", "authorize_security_group_ingress", "revoke_security_group_ingress"]);
  assert.deepEqual(JSON.parse(steps[0].args.params).IpPermissions.map((item) => [item.FromPort, item.ToPort]), [[20, 21], [23, 30]]);
  assert.equal(JSON.parse(steps[1].args.params).IpPermissions[0].IpRanges[0].CidrIp, "__ALLOW__");
  assert.equal(closeAws([{ group: "sg-1", region: "r", protocol: "-1", from: 0, to: 65535, cidrs: ["0.0.0.0/0"], cidrs6: [] }], [22], false), null);
});

let full;
await test("one full audit joins every source", async () => {
  full = await securityAudit({ scope: "all", chatId: "chat-1", runId: "R-1" }, deps());
  assert.ok(full.ok, full.summary);
  const mongo = has(full, "open-data", "qdrant-node1");
  assert.equal(mongo.severity, "critical");
  assert.match(mongo.evidence, /27017 mongod/);
  assert.match(mongo.evidence, /203\.0\.113\.9/);
  assert.deepEqual(mongo.keepSome.seen, ["203.0.113.9"]);
  assert.match(mongo.fix[0].args.command, /^az network nsg rule create -g rg --nsg-name nsg1 -n audit-deny-/);
  assert.ok(Number(/--priority (\d+)/.exec(mongo.fix[0].args.command)[1]) < 300);
  assert.equal(has(full, "public-blobs", "photos").severity, "critical");
  assert.ok(has(full, "unused-ip", "ip2") && has(full, "root-key") && has(full, "open-sign-in", "web-1"));
  assert.ok(has(full, "tool-public", "jenkins.example.com") && has(full, "private-ip") && has(full, "certificate", "example.com"));
  assert.equal(has(full, "dangling-cname", "shop.example.com").severity, "high");
  assert.match(has(full, "unknown-ip").evidence, /gone\.example\.com \(9\.9\.9\.9\)/);
  assert.ok(has(full, "targets-down") && has(full, "alerts-firing") && has(full, "jenkins-old") && has(full, "monitoring-open"));
  assert.deepEqual(ran, ["qdrant-node1"]);
  assert.ok(full.missing.some((line) => /off-1 was not opened: it is switched off/.test(line)) && full.missing.some((line) => /Google Cloud was not checked/.test(line)) && full.missing.some((line) => /Security Reader/.test(line)));
  assert.ok(calls.every((method) => method === "GET"));
  for (const item of full.findings) assert.ok(item.solution.length && item.risk && item.evidence && /^A-[0-9A-F]{6}$/.test(item.id), item.rule);
  assert.equal(new Set(full.findings.map((item) => item.id)).size, full.findings.length);
});

await test("inside the server", () => {
  const rules = full.findings.filter((item) => item.source === "server").map((item) => item.rule);
  for (const rule of ["privileged-container", "docker-sock", "published-ports", "restarting", "env-secrets", "ssh-password", "security-updates", "needs-reboot", "disk-full", "nginx-inner", "nginx-http", "nginx-version", "sensitive-served", "odd-process", "no-login:redis", "no-auto-updates", "ssh-attack"]) assert.ok(rules.includes(rule), rule);
  assert.ok(!rules.includes("malware-process") && !rules.includes("ld-preload"));
  assert.doesNotMatch(has(full, "odd-process").evidence, /node/);
  assert.equal(has(full, "no-login:redis").severity, "low");
});

await test("the report: order, card, PDF and the stored findings", () => {
  const levels = ["critical", "high", "medium", "low", "info"];
  const order = full.findings.map((item) => levels.indexOf(item.severity));
  assert.deepEqual(order, [...order].sort((a, b) => a - b));
  const card = JSON.parse(/<!--report:security_audit ([\s\S]*?)-->/.exec(full.summary)[1]);
  assert.equal(card.findings.length, full.findings.length);
  assert.match(card.pdf, /^\/api\/v1\/reports\/security-report-.*\.pdf$/);
  const pdf = [...rows.reports.values()][0];
  assert.equal(Buffer.from(pdf.content_b64, "base64").subarray(0, 5).toString(), "%PDF-");
  const saved = rows.security_audits.get("audit-R-1");
  assert.equal(saved.chat_id, "chat-1");
  assert.equal(JSON.parse(saved.findings_json).length, full.findings.length);
  assert.ok(!Object.keys(saved).some((key) => /b64/.test(key)));
});

await test("a check after a fix says fixed, still there, or cannot tell", async () => {
  const id = has(full, "open-data", "qdrant-node1").id;
  const again = await securityAudit({ scope: "azure", only: id }, deps());
  assert.ok(!again.ok && /Still there/.test(again.summary));
  azureState.rules.unshift(rule("audit-deny", 299, "27017", "Internet", "Deny"));
  const fixed = await securityAudit({ scope: "azure", only: id }, deps());
  assert.ok(fixed.ok && /^Fixed/.test(fixed.summary), fixed.summary);
  const broken = await securityAudit({ scope: "azure", only: id }, deps({ arm: async () => { throw new Error("no sign-in"); } }));
  assert.ok(!broken.ok && /could not be checked again/.test(broken.summary));
  const away = await securityAudit({ scope: "servers", target: "qdrant-node1", only: has(full, "ssh-password").id }, deps({ run: async () => ({ ok: false, summary: "Could not connect" }) }));
  assert.ok(!away.ok && /could not be checked again/.test(away.summary), away.summary);
});

await test("the second audit says what is new and what is gone", async () => {
  const next = await securityAudit({ scope: "all", runId: "R-2" }, deps());
  assert.match(next.summary, /Since the audit of .*: 0 new, 1 no longer there/);
});

await test("one server only", async () => {
  const one = await securityAudit({ scope: "servers", target: "qdrant-node1", runId: "R-3" }, deps());
  assert.ok(one.findings.length > 5 && one.findings.every((item) => /qdrant-node1/.test(`${item.target} ${item.title}`)), one.findings.map((item) => item.target).join());
  assert.ok(!has(one, "public-blobs"));
});

await test("nothing readable is not a clean result", async () => {
  const none = await securityAudit({ runId: "R-4", scope: "aws" }, deps({ cloud: async () => ({ connected: false }), machines: async () => [] }));
  assert.ok(!none.ok && /could not read anything/.test(none.summary));
});

await test("a script that was cut off, and a server without sudo", () => {
  const { facts, complete } = readFacts("@@self\nroot no\n@@listen\n0.0.0.0:22\t");
  assert.equal(complete, false);
  const seen = serverFindings({ id: "a", publicIp: "" }, facts);
  assert.match(seen.area.missing.join(), /no sudo/);
  assert.equal(nginxBlocks(["server {", "location / {", "}", "}", "}"]).blocks.length, 1);
});

// Coverage: every check is proven with a planted problem --------------------------------------------------------
const { readFileSync, readdirSync } = await import("node:fs");
const { auditAzure } = await import("../lib/audit/azure.ts");
const { auditDns } = await import("../lib/audit/dns.ts");
const { auditFlows } = await import("../lib/audit/flows.ts");
const { auditMonitoring } = await import("../lib/audit/monitoring.ts");
const { exposureFindings } = await import("../lib/audit/ports.ts");
const { WINDOWS_COMMANDS, WINDOWS_PARTS, auditWindows, windowsFindings } = await import("../lib/audit/windows.ts");
const proposed = new Map();
const fired = new Set(full.findings.map((item) => item.rule));
const rulesOf = (list) => {
  const rules = new Set(list.map((item) => item.rule));
  for (const item of list) {
    proposed.set(item.id, item);
    fired.add(item.rule);
    assert.ok(item.solution.length && item.risk && item.evidence && item.title, item.rule);
  }
  return rules;
};
const factsOf = (text) => readFacts(`${text}\n@@end`).facts;
const all = (rules, wanted) => assert.deepEqual(wanted.filter((rule) => !rules.has(rule)), [], "planted, but not found");

/** An Azure account. `parts` answers by the end of the path, so a check that asks for something else gets nothing. */
const cloudOf = (parts) =>
  makeReader({
    identities: [{ name: "t", token: "t" }], subscription: "s1", sleep: async () => {},
    fetcher: async (url, init) => {
      assert.equal(init.method, "GET");
      const { pathname } = new URL(url);
      const hit = Object.keys(parts).sort((a, b) => b.length - a.length).find((end) => pathname.toLowerCase().endsWith(end.toLowerCase()));
      return Response.json(hit ? (Array.isArray(parts[hit]) ? { value: parts[hit] } : parts[hit]) : { value: [] });
    },
  });
const res = (type, name, properties = {}, more = {}) => ({ id: `${sub}/resourceGroups/rg/providers/${type}/${name}`, name, type, properties, ...more });
const OLD = "2020-01-01T00:00:00Z";

await test("Azure: every planted problem is found", async () => {
  const vm = (name, nic, more) => res("Microsoft.Compute/virtualMachines", name, { networkProfile: { networkInterfaces: [{ id: `${net}/networkInterfaces/${nic}` }] } }, more);
  const card = (name, ip, extra = {}) => res("Microsoft.Network/networkInterfaces", name, { ipConfigurations: [{ properties: { privateIPAddress: ip, subnet: { id: `${net}/virtualNetworks/v/subnets/a` }, ...extra } }] });
  const role = (id, type, principal) => ({ id: `r-${id}-${principal}`, properties: { scope: sub, roleDefinitionId: `/x/${id}`, principalType: type, principalId: principal } });
  const [owner, contributor] = ["8e3af657-a8ff-443c-a75c-2fe8c4bcb635", "b24988ac-6180-42a0-ab88-20f7382dd24c"];
  const lb = `${net}/loadBalancers/lb/frontendIPConfigurations/f`;
  const answer = await auditAzure(cloudOf({
    "Compute/virtualMachines": [vm("a", "n1", { identity: { principalId: "vm-a" } }), vm("b", "n2")],
    "Network/networkInterfaces": [card("n1", "10.0.0.4", { publicIPAddress: { id: `${net}/publicIPAddresses/p1` } }), card("n2", "10.0.0.5")],
    "Network/publicIPAddresses": [res("Microsoft.Network/publicIPAddresses", "p1", { ipAddress: "52.1.1.1", ipConfiguration: { id: "x" } })],
    "Network/networkSecurityGroups": [{ ...res("Microsoft.Network/networkSecurityGroups", "used", { securityRules: [], subnets: [{ id: "z" }] }) }],
    "Network/virtualNetworks": [res("Microsoft.Network/virtualNetworks", "v", { virtualNetworkPeerings: [{ properties: { remoteVirtualNetwork: { id: "/subscriptions/other/x/virtualNetworks/far" } } }] })],
    "Network/networkWatchers": [res("Microsoft.Network/networkWatchers", "w")],
    "Network/applicationGateways": [res("Microsoft.Network/applicationGateways", "gate", { sku: { name: "Standard_v2" } })],
    "Network/loadBalancers": [res("Microsoft.Network/loadBalancers", "lb", { frontendIPConfigurations: [{ id: lb, properties: { publicIPAddress: { id: "p" } } }], loadBalancingRules: [{ properties: { frontendIPConfiguration: { id: lb }, protocol: "Tcp", frontendPort: 9999, backendPort: 27017 } }] })],
    "Storage/storageAccounts": [res("Microsoft.Storage/storageAccounts", "files", { allowBlobPublicAccess: true, isSftpEnabled: true, keyCreationTime: { key1: OLD } })],
    "blobServices/default": { properties: {} },
    "Compute/disks": [res("Microsoft.Compute/disks", "d", { networkAccessPolicy: "AllowAll", diskState: "ActiveSAS" })],
    "Compute/snapshots": [res("Microsoft.Compute/snapshots", "s", { diskState: "ActiveSAS" })],
    "KeyVault/vaults": [res("Microsoft.KeyVault/vaults", "kv")],
    "vaults/kv/secrets": [{ id: "1", name: "old", properties: { attributes: { enabled: true, created: 1500000000, exp: 1600000000 } } }],
    "Sql/servers": [res("Microsoft.Sql/servers", "sql", { minimalTlsVersion: "1.0" })],
    "sql/firewallRules": [{ id: "1", name: "azure", properties: { startIpAddress: "0.0.0.0", endIpAddress: "0.0.0.0" } }],
    "auditingSettings/default": { properties: { state: "Disabled" } },
    "DBforPostgreSQL/flexibleServers": [res("Microsoft.DBforPostgreSQL/flexibleServers", "pg", { backup: { backupRetentionDays: 1 } })],
    "require_secure_transport": { properties: { value: "off" } },
    "DocumentDB/mongoClusters": [res("Microsoft.DocumentDB/mongoClusters", "mongo")],
    "mongo/firewallRules": [{ id: "1", name: "all", properties: { startIpAddress: "0.0.0.0", endIpAddress: "255.255.255.255" } }],
    "DocumentDB/databaseAccounts": [res("Microsoft.DocumentDB/databaseAccounts", "cos")],
    "Cache/redis": [res("Microsoft.Cache/redis", "red", { enableNonSslPort: true })],
    "ContainerRegistry/registries": [res("Microsoft.ContainerRegistry/registries", "reg", { anonymousPullEnabled: true, adminUserEnabled: true })],
    "Web/sites": [res("Microsoft.Web/sites", "app", { httpsOnly: false })],
    "config/web": { properties: { remoteDebuggingEnabled: true, minTlsVersion: "1.0" } },
    "ContainerService/managedClusters": [res("Microsoft.ContainerService/managedClusters", "k8s")],
    "ContainerInstance/containerGroups": [res("Microsoft.ContainerInstance/containerGroups", "aci", { ipAddress: { type: "Public", ip: "52.1.1.9", ports: [{ port: 6379 }] } })],
    "App/containerApps": [res("Microsoft.App/containerApps", "aca", { configuration: { ingress: { external: true, allowInsecure: true } } })],
    "CognitiveServices/accounts": [res("Microsoft.CognitiveServices/accounts", "ai")],
    "RecoveryServices/vaults": [],
    "Authorization/roleAssignments": [role(contributor, "ServicePrincipal", "vm-a"), ...[1, 2, 3, 4].map((x) => role(owner, "User", `o${x}`)), ...[1, 2, 3, 4, 5, 6].map((x) => role(contributor, "User", `c${x}`))],
    "Authorization/roleDefinitions": [{ id: "c", properties: { type: "CustomRole", roleName: "helper", permissions: [{ actions: ["*"] }] } }],
    "Security/alerts": [{ id: "1", name: "x", properties: { status: "Active", severity: "High", alertType: "T", alertDisplayName: "Strange sign-in", description: "seen", compromisedEntity: "a", startTimeUtc: OLD } }],
    "Security/assessments": [{ id: "/x/providers/Microsoft.Security/assessments/1", properties: { displayName: "Encrypt", status: { code: "Unhealthy" }, resourceDetails: { Id: "/x/vm" } } }],
    "Security/pricings": [{ id: "1", name: "VirtualMachines", properties: { pricingTier: "Free" } }],
    "management/values": [{ id: "1", caller: "x", operationName: { value: "Microsoft.Network/networkSecurityGroups/securityRules/write" }, status: { value: "Succeeded" } }],
    "/resources": [{ id: "1", type: "Microsoft.Compute/virtualMachines" }, { id: "2", type: "Microsoft.Synapse/workspaces" }],
  }));
  const rules = rulesOf(answer.area.findings);
  all(rules, ["no-nsg", "outbound-open", "foreign-peering", "no-flow-logs", "ddos-plan", "no-waf", "gateway-no-waf", "lb-inner-port", "public-blobs-allowed", "storage-any-network", "storage-tls", "storage-soft-delete", "storage-old-key", "storage-sftp", "disk-sas", "snapshot-sas", "vault-any-network", "vault-purge", "secret-expired", "secret-old", "vault-no-log", "db-plain", "db-short-backup", "db-old-tls", "db-no-audit", "db-azure-services", "db-everyone", "cosmos-everyone", "redis-plain", "redis-any-network", "acr-anonymous", "acr-admin", "app-http", "app-weak", "aks-open", "aci-public", "aca-http", "any-network:AI service", "vm-no-backup", "vm-full-rights", "many-owners", "app-full-rights", "many-contributors", "custom-star-role", "defender-alert:T", "defender-advice", "defender-off", "activity-log", "sensitive-changes"]);
  const row = answer.area.coverage.find((item) => /All resources/.test(item.part));
  assert.ok(row.state === "partly" && /synapse\/workspaces \(1\)/.test(row.note), "a kind without a check is named");
  assert.deepEqual(answer.inner.map((item) => item.privateIp), ["10.0.0.4", "10.0.0.5"]);
});

await test("Azure: a tidy account stays quiet", async () => {
  const quiet = await auditAzure(cloudOf({
    "Storage/storageAccounts": [res("Microsoft.Storage/storageAccounts", "files", { allowBlobPublicAccess: false, publicNetworkAccess: "Disabled", supportsHttpsTrafficOnly: true, minimumTlsVersion: "TLS1_2", keyCreationTime: { key1: new Date().toISOString() } })],
    "blobServices/default": { properties: { deleteRetentionPolicy: { enabled: true } } },
    "Insights/diagnosticSettings": [{ id: "1" }],
  }));
  assert.deepEqual(quiet.area.findings.map((item) => item.rule), []);
});

await test("UDP that can flood others, and every port open", () => {
  const exposure = (more) => ({ source: "azure", machine: "m", ip: "52.1.1.1", open: [], udp: [], rules: ["r"], shared: ["m"], close: () => null, byHand: () => [], ...more });
  const inside = () => ({ machine: "m", listening: [{ port: 9200, address: "0.0.0.0", process: "java" }, { port: 9090, address: "0.0.0.0", process: "" }, { port: 8080, address: "0.0.0.0", process: "" }], udp: [{ port: 53, address: "0.0.0.0", process: "" }], peers: [] });
  all(rulesOf(exposureFindings([exposure({ open: [[0, 65535]], udp: [[0, 65535]] })], inside)), ["open-udp", "all-ports-open", "open-data", "open-metrics", "open-admin"]);
  assert.deepEqual(exposureFindings([exposure({ udp: [[53, 53]] })], () => ({ machine: "m", listening: [], udp: [], peers: [] })), []);
});

const planted = `@@self
root yes
os Ubuntu 22.04
up 90000
@@updates
tool apt
refreshed 1500000000
@@listen
0.0.0.0:9200\tusers:(("java",pid=9,fd=1))
0.0.0.0:11434\tusers:(("ollama",pid=9,fd=1))
0.0.0.0:22\t
@@udp
@@sshd
passwordauthentication yes
permitemptypasswords yes
@@firewall
Status: inactive
input 1 -P INPUT ACCEPT
@@users
uid0 root
uid0 backup2
shell bob NP
group docker carol
group sudo dave
@@logins
failed 500
from 198.51.100.7 400
ok password bob 198.51.100.7 1
@@docker
version 27
sock 666
{"name":"/db","image":"postgres","privileged":false,"net":"n","pid":"","user":"","caps":null,"mounts":[{"from":"/etc","rw":true}],"ports":{"5432/tcp":[{"HostIp":"0.0.0.0","HostPort":"5432"}]},"restarts":0}
@@flows
in db 5432 203.0.113.9 - 2
hba db host all trust
hba host host 0.0.0.0/0 md5
pgplain host
flag db DEBUG true
@@flood
cookies 0
half 900
track 95 100
web yes
@@gpu
card 1 NVIDIA GB10, 580.1
toolkit 1.17.4
@@nginx
version nginx/1.18.0
http {
ssl_protocols TLSv1 TLSv1.2;
}
server {
listen 443 ssl;
server_name a.example.com;
autoindex on;
}
@@cnginx
container web
version nginx/1.27
http {
}
server {
listen 80;
server_name b.example.com;
autoindex on;
}
@@certs
/etc/x/full.pem\tJan  1 00:00:00 2020 GMT
@@weblog
lines 100000
top 198.51.100.9 90000
@@procs
bad 5 xmrig
@@persist
preload yes
cron /etc/cron.d/x
@@files
readable /srv/app/.env
webroot /var/www/html/.git
writable /etc/x
@@probes
ollama 11434 200
ray 0 200 ray
redis 6380 200 cache
@@guard`;

await test("a Linux or DGX machine: every planted problem is found", () => {
  const seen = serverFindings({ id: "dgx-1", publicIp: "52.1.1.1" }, factsOf(planted));
  all(rulesOf(serverFindings({ id: "b", publicIp: "" }, factsOf("@@weblog\nlines 9\nprobes 4\nsamepage 2 /.env\n@@end")).area.findings), ["start-page-answers"]);
  const rules = rulesOf(seen.area.findings);
  all(rules, ["host-firewall", "db-no-password", "db-weak-login", "db-plain", "debug-on", "syn-cookies", "syn-flood", "conntrack-full", "no-rate-limit", "one-loud-client", "docker-group", "gpu-toolkit", "malware-process", "ld-preload", "odd-cron", "uid0", "ssh-empty", "ssh-guessed", "ssh-attack", "ssh-from-outside", "no-password-user", "host-mount", "root-containers", "sock-world", "nginx-autoindex", "nginx-tls", "cert-file", "readable-secrets", "webroot-secrets", "writable-etc", "stale-lists", "no-guard", "no-login:ollama", "no-login:ray"]);
  assert.ok(seen.area.findings.some((item) => item.rule === "nginx-autoindex" && item.target === "web on dgx-1"), "nginx inside a container is read too");
  assert.deepEqual(seen.peers, [{ local: 5432, remote: "203.0.113.9" }], "a client of a container is seen behind Docker's port");
});

await test("a tidy machine stays quiet", () => {
  const tidy = `@@self\nroot yes\nos Ubuntu 24.04\nup 90000\n@@updates\ntool apt\nrefreshed ${Math.floor(Date.now() / 1000)}\n@@listen\n0.0.0.0:22\t\n127.0.0.1:5432\t\n@@udp\n@@sshd\npasswordauthentication no\npermitrootlogin no\n@@firewall\nStatus: active\ninput 9 -P INPUT DROP\n@@users\nuid0 root\n@@logins\nfailed 2\n@@docker\n@@flows\nhba host host 10.0.0.0/8 scram-sha-256\n@@flood\ncookies 1\nhalf 0\ntrack 10 262144\n@@gpu\ntoolkit 1.18.0\n@@nginx\n@@weblog\n@@procs\n@@persist\n@@files\n@@probes\nmongodb 27017 401\n@@guard\non unattended-upgrades\non fail2ban`;
  assert.deepEqual(serverFindings({ id: "a", publicIp: "52.1.1.1" }, factsOf(tidy)).area.findings.map((item) => item.rule), []);
});

await test("a Windows machine", async () => {
  const text = `@@self\nroot yes\nos Microsoft Windows 10 Pro 10.0.19045\nup 90000\ndisk 96%\nreboot yes\n@@updates\nlast 2020-01-01 KB1\nauto off\n@@firewall\nprofile Public False Allow\n@@defender\nlive False\nage 30\nskip C:\\x\nthreat 2026-01-01 Trojan\n@@listen\n0.0.0.0:9200\tjava\n0.0.0.0:3389\tsvchost\n@@udp\n@@flows\nin host 9200 100.64.0.9 java 3\n@@probes\nelasticsearch 9200 200\n@@users\nnopass kiosk\nadmin a\nadmin b\nadmin c\nadmin d\n@@access\nrdp 1 0\nsmb1 True\nuac 0\nautologon yes\nshare data Full\nbitlocker Off\nsshpass 1\n@@logins\nfailed 300\nfrom 198.51.100.7 290\ncleared yes\n@@persist\ntask Updater\n@@procs\nodd 4 a C:\\Users\\Public\\a.exe\nbad 5 xmrig\n@@guard`;
  all(rulesOf(windowsFindings({ id: "elastic-node-1", publicIp: "" }, factsOf(text)).area.findings), ["win-firewall", "win-defender-off", "win-defender-old", "win-threat", "win-exclusions", "win-updates", "win-old", "needs-reboot", "win-rdp-nla", "win-smb1", "win-uac", "win-autologon", "win-share", "ssh-password", "no-password-user", "win-admins", "ssh-attack", "win-log-cleared", "odd-cron", "malware-process", "odd-process", "win-bitlocker", "disk-full", "no-login:elasticsearch"]);
  const tidy = `@@self\nroot yes\nos Microsoft Windows 11 Pro\nup 90000\ndisk 40%\n@@updates\nlast ${new Date().toISOString().slice(0, 10)} KB1\n@@firewall\nprofile Public True Block\n@@defender\nlive True\nage 0\n@@users\nadmin a\n@@access\nrdp 0 1\nsmb1 False\nuac 1\nbitlocker On\nsshpass 0\n@@logins\nfailed 1`;
  assert.deepEqual(windowsFindings({ id: "w", publicIp: "" }, factsOf(tidy)).area.findings.map((item) => item.rule), []);
  assert.ok(WINDOWS_COMMANDS.every((command) => command.length < 8000), "Windows cuts a longer command line");
  assert.ok(WINDOWS_PARTS.every((part) => !/\b(Set|New|Remove|Stop|Start|Restart|Disable|Enable|Add|Install|Uninstall|Clear|Invoke-Expression)-[A-Z]\w+/.test(part.replace(/'[^']*'/g, ""))), "the Windows checks only read");
  const half = await auditWindows({ id: "w", publicIp: "" }, async () => ({ ok: true, summary: "@@self\nroot yes" }));
  assert.match(half.area.missing.join(), /did not answer the checks of open ports/);
  assert.equal(await auditWindows({ id: "w", publicIp: "" }, async () => ({ ok: false, summary: "Could not connect" })), "Could not connect");
});

await test("who talks to whom", async () => {
  const flow = (way, port, remote, by = "host") => ({ way, by, port, remote, process: "", count: 1 });
  const box = (machine, flows, links = [], listening = []) => ({ machine, flows, links, listening, names: [], peers: [], root: true, metrics: true, area: { findings: [], checked: [], missing: [], coverage: [] } });
  const link = (name, scheme, host, port, tls = "plain") => ({ by: "api", name, scheme, host, port, tls });
  const places = [["app", "prod", "10.0.0.4", "52.1.1.1"], ["db", "prod", "10.0.0.5", "52.1.1.2"], ["test", "test", "10.0.0.6", ""], ["dgx", "prod", "100.91.1.1", ""]].map(([id, env, ip, publicIp]) => ({ id, env, publicIp, addresses: [ip, publicIp].filter(Boolean) }));
  const answer = await auditFlows({
    places,
    opened: [
      box("app", [flow("out", 27017, "52.1.1.2"), flow("out", 9200, "10.0.0.5"), flow("out", 443, "140.82.1.1"), flow("out", 3333, "185.1.1.1"), flow("out", 11434, "100.91.1.1")], [link("AZURE", "storage key", "photos.blob.core.windows.net", 443, "tls"), link("OLD", "mongodb", "10.9.9.9", 27017), link("FEED", "http", "feed.example.org", 80), link("PG", "postgresql", "db.example.com", 5432)]),
      box("db", [flow("in", 27017, "10.0.0.6"), flow("in", 27017, "10.0.0.77")], [], [{ port: 27017, address: "0.0.0.0", process: "mongod" }]),
    ],
    services: [{ name: "photos", host: "photos.", kind: "storage", source: "azure" }],
    inner: ["10.0.0.4", "10.0.0.5", "10.0.0.6"].map((privateIp) => ({ machine: privateIp, privateIp, network: "v", open: [[0, 65535]] })),
    resolve: async (host) => ({ "db.example.com": ["52.1.1.2"], "feed.example.org": ["93.1.1.1"] })[host] || [],
  });
  all(rulesOf(answer.findings), ["own-traffic-outside", "plain-inside", "plain-outside", "test-to-prod", "bad-outbound", "unknown-neighbour", "dead-address", "storage-key-used", "db-all-neighbours", "outside-destinations"]);
  const route = (to, port) => answer.routes.find((item) => item.from === "app" && item.to === to && item.port === port);
  assert.equal(route("dgx", 11434).path, "tailscale");
  assert.equal(route("photos", 443).kind, "storage");
  assert.equal(route("db", 5432).crypt, "unknown", "PostgreSQL may encrypt, so nothing is claimed");
  assert.ok(answer.routes.some((item) => item.from === "test" && item.to === "db"));
});

await test("DNS: every kind of record and value", async () => {
  const none = { exists: false, values: [] };
  const deps = {
    lookup: async (name, type) => (/^dead/.test(name) ? none : name === "sub.example.com" ? { exists: true, broken: true, values: [] } : type === "NS" ? { exists: true, values: ["ns1.other.net"] } : name === "old.outside.org" && type === "CNAME" ? { exists: true, values: ["dead.azurewebsites.net"] } : type === "MX" ? { exists: true, values: ["10 mx.example.com"] } : { exists: true, values: [] }),
    open: async (host) => (host === "files.example.com" ? { status: 200, headers: { server: "nginx/1.18.0" }, body: "<title>Index of /</title>", https: false } : host === "es.example.com" ? { status: 200, headers: {}, body: "You Know, for Search", https: true } : host === "staging.example.com" ? { status: 200, headers: {}, body: "", https: true } : null),
    certificate: async () => ({ until: Date.now() + 90 * 86400000, trusted: false, reason: "wrong name", issuer: "x" }),
    names: async () => ["old.outside.org"],
  };
  const rec = (name, type, ...values) => ({ name, type, values });
  const answer = await auditDns({ domains: ["outside.org"], known: { ips: new Set(), complete: false }, zones: [{ zone: "example.com", servers: ["ns1-01.azure-dns.com."], records: [rec("note.example.com", "TXT", "password=PLANTED123"), rec("*.example.com", "A", "52.1.1.1"), rec("example.com", "MX", "10 dead-mail.net"), rec("sso.example.com", "MX", "15 dead-abc.mx-verification.google.com"), rec("coded.example.com", "CNAME", "dead-a9h4efh7brgrekdv.southindia-01.azurewebsites.net"), rec("vny4.example.com", "CNAME", "dead-gv.dv.googlehosted.com"), rec("sub.example.com", "NS", "dead-ns.net"), rec("files.example.com", "A", "52.1.1.1"), rec("es.example.com", "A", "52.1.1.1"), rec("staging.example.com", "A", "52.1.1.1")] }] }, deps);
  const rules = rulesOf(answer.findings);
  all(rules, ["dns-secret", "dns-wildcard", "dead-mail-host", "dead-delegation", "stale-zone", "dangling-cname", "spf", "dmarc", "caa", "dnssec", "mta-sts", "public-names", "open-listing", "tool-open", "test-public", "only-http", "version-header", "hsts", "certificate-wrong"]);
  assert.doesNotMatch(JSON.stringify(answer), /PLANTED123/, "a secret in a record is not repeated");
  assert.equal(answer.findings.find((item) => item.target === "coded.example.com").severity, "medium", "a name with the owner's code cannot be taken over");
  assert.ok(!answer.findings.some((item) => /^(sso|vny4)\./.test(item.target)), "records that only prove who owns a domain are not a danger");
  assert.equal(answer.coverage[0].state, "partly");
});

await test("a start page is not taken for a secret file, and a real one still is", async () => {
  const { SERVER_SCRIPT } = await import("../lib/audit/server-script.ts");
  const awk = /tail -qn 200000[^|]*\| (awk '[\s\S]*?') \| sort/.exec(SERVER_SCRIPT)[1];
  const line = (path, size) => `198.51.100.7 - - [30/Dec/2026:07:00:00 +0000] "GET ${path} HTTP/1.1" 200 ${size} "-" "x"`;
  const log = [["/.env", 512], ["/a/.env", 512], ["/.aws/credentials", 512], ["/backup.sql", 512], ["/old/.env", 91], ["/api/.env", 77], ["/b/.env", 77], ["/c/.env", 77]].map((row) => line(...row)).join("\n");
  const out = execFileSync("bash", ["-c", awk], { input: log + "\n", encoding: "utf8" }).split("\n");
  const of = (word) => out.filter((row) => row.startsWith(`${word} `)).map((row) => row.split(" ")[2]).sort();
  assert.deepEqual(of("samepage"), ["/.aws/credentials", "/.env", "/a/.env", "/backup.sql"]);
  assert.deepEqual(of("served"), ["/api/.env", "/b/.env", "/c/.env", "/old/.env"], "one file under three addresses can be real");
});

await test("monitoring that is open or silent", async () => {
  const answer = await auditMonitoring({ tools: { prometheus: "http://p", jenkins: "http://j" }, machines: [{ id: "a", metrics: false }], alerts: async () => [], addressOf: async () => "10.0.0.1", ask: async (url) => ({ status: 200, headers: new Headers(), json: /rules/.test(url) ? { data: { groups: [] } } : {} }) });
  all(rulesOf(answer.findings), ["no-alert-rules", "servers-unwatched", "jenkins-open"]);
});

await test("every check in the code has been proven above", () => {
  const code = readdirSync("lib/audit").map((file) => readFileSync(`lib/audit/${file}`, "utf8")).join("\n");
  const rules = new Set([...code.matchAll(/rule: (?:free \? )?["`]([a-z0-9:-]+)/g)].map((match) => match[1]));
  for (const extra of ["tool-public", "private-ip"]) rules.add(extra);
  const unproven = [...rules].filter((rule) => ![...fired].some((name) => name === rule || (/[:-]$/.test(rule) && name.startsWith(rule))));
  assert.deepEqual(unproven, []);
  console.log(`   ${rules.size} checks in the engine, each found its planted problem`);
});

await test("an audit that could read nothing never says that all is well", async () => {
  const blind = await securityAudit({ scope: "servers", runId: "R-9" }, deps({ run: async () => ({ ok: false, summary: "Could not connect" }) }));
  assert.equal(blind.ok, blind.findings.length > 0);
  assert.doesNotMatch(blind.summary, /no problems found\./);
  assert.match(blind.summary, /could not read anything|could be read|problems? found/);
});

await test("every kind of problem is explained in plain words", async () => {
  const { PLAIN, plainOf } = await import("../lib/audit/plain.ts");
  const engine = readdirSync("lib/audit").map((file) => readFileSync(`lib/audit/${file}`, "utf8")).join("\n");
  const cloud = ["aws_audit", "aws_audit_more", "gcp_audit"].map((name) => readFileSync(`../app/connectors/${name}.py`, "utf8")).join("\n");
  const rules = new Set([...fired, ...[...engine.matchAll(/rule: (?:free \? )?["`]([a-z0-9:-]+)/g), ...cloud.matchAll(/rule=f?"([a-z0-9:-]+)/g)].map((match) => match[1])]);
  assert.deepEqual([...rules].filter((rule) => !/^open-$/.test(rule) && !plainOf(rule)), []);
  const hard = /\b(nginx|CNAME|NSG|IAM|sudo|cron|socket|kernel|daemon|root|0\.0\.0\.0|SSH|CVE|endpoint|payload|az |chmod|requirepass)\b/;
  for (const [rule, entry] of Object.entries(PLAIN)) for (const text of [entry.title, entry.means, entry.todo]) assert.doesNotMatch(text, hard, `${rule}: ${text}`);
});

await test("the report for everybody: one entry per kind of problem, no commands, every ticket once", async () => {
  const { entriesOf } = await import("../lib/audit/plain.ts");
  const { finding } = await import("../lib/audit/types.ts");
  const { plainReport } = await import("../lib/audit/report.ts");
  const make = (rule, target, severity, more = {}) => finding({ rule, target, severity, source: "aws", area: "Access", title: `${target} title`, evidence: "arn:evidence", risk: "r", solution: ["s"], commands: ["aws iam secret-command"], ...more });
  const list = [make("public-bucket", "files", "critical"), ...["ana", "ben", "cy"].map((name) => make("user-mfa", name, "high")), make("open-data", "db-1", "high", { title: "MongoDB (27017) on db-1 is open to the internet" }), make("open-data", "db-2", "medium", { title: "Redis (6379) on db-2 is open to the internet" }), make("a-new-rule", "x", "low"), make("caa", "example.com", "low")];
  const entries = entriesOf(list);
  assert.deepEqual(entries.map((entry) => [entry.severity, entry.places.length]), [["critical", 1], ["high", 1], ["high", 3], ["medium", 1], ["low", 1], ["low", 1]]);
  assert.equal(entries[1].places[0].detail, "MongoDB");
  assert.match(entries[3].title, /less urgent/);
  assert.equal(entries[3].worse, 2);
  assert.equal(entries[2].who, "team");
  assert.equal(entries.at(-1).title, "x title", "a kind without plain words still shows its own");
  const pdf = plainReport({ about: "Test", day: "1 January 2027", findings: list, coverage: [{ source: "server", part: "db-3", count: 1, state: "not checked", note: "it is offline on Tailscale" }], places: { server: "Machines" }, technical: "t.pdf" }).toString("latin1");
  assert.ok(pdf.startsWith("%PDF-1.4") && pdf.trimEnd().endsWith("%%EOF"));
  assert.doesNotMatch(pdf, /secret-command|arn:evidence/);
  for (const item of list.filter((one) => one.severity !== "low")) assert.equal(pdf.split(`(Ticket ${item.id})`).length, 2);
  assert.match(pdf, /HIGH: Fix this week/);
  assert.match(pdf, /switched off or offline/);
});

await test("the report shows coverage and the map", () => {
  const card = JSON.parse(/<!--report:security_audit ([\s\S]*?)-->/.exec(full.summary)[1]);
  assert.ok(card.coverage.some((row) => row.source === "server" && row.part === "off-1" && row.state === "not checked"));
  assert.ok(card.coverage.some((row) => row.source === "gcp" && row.state === "not checked"));
  assert.ok(Array.isArray(card.routes));
  assert.match(full.summary, /Coverage: \d+ of \d+ parts fully checked/);
});

// The backend test reads these to check that every ready step is one the agent may run after an approval.
if (process.env.AUDIT_FIXES_OUT) writeFileSync(process.env.AUDIT_FIXES_OUT, JSON.stringify([...full.findings, ...proposed.values()]));
console.log(`${n} tests passed`);
