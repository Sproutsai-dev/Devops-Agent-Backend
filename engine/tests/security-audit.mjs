/** The security audit against stand-in clouds, servers and name servers. Run: node --import ./tests/support/resolve-ts.mjs tests/security-audit.mjs */
import assert from "node:assert/strict";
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
  assert.match(card.pdf, /^\/api\/v1\/reports\/security-audit-.*\.pdf$/);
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

// The backend test reads these to check that every ready step is one the agent may run after an approval.
if (process.env.AUDIT_FIXES_OUT) writeFileSync(process.env.AUDIT_FIXES_OUT, JSON.stringify(full.findings));
console.log(`${n} tests passed`);
