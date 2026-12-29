/** Checks the operation scripts: every value is validated and quoted, and each change keeps a backup. Run: node tests/ops-tools.mjs */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
const t = await import("../lib/connectors/ops-tools.ts");

let n = 0;
const check = (name, fn) => { fn(); n += 1; console.log(`ok   ${name}`); };
const bashOk = (script) => { const dir = mkdtempSync(join(tmpdir(), "ops-")); const f = join(dir, "s.sh"); writeFileSync(f, script); execFileSync("bash", ["-n", f]); };

check("nginx add builds a marked block, tests and restores on failure", () => {
  const b = t.nginxScript({ domain: "api.example.com", upstream: "http://127.0.0.1:8080", conf_path: "/etc/nginx/sites-available/default", action: "add" });
  assert.ok(b.ok); bashOk(b.script);
  assert.match(b.script, /nginx -t/); assert.match(b.script, /\.bak-\$TS/);
  const block = Buffer.from(b.script.match(/echo '([A-Za-z0-9+/=]+)' \| base64 -d \| sudo tee -a/)[1], "base64").toString();
  assert.match(block, /server_name api\.example\.com;/); assert.match(block, /ops-console:begin api\.example\.com/);
});
check("nginx without a path asks", () => { const b = t.nginxScript({ domain: "a.example.com", upstream: "http://127.0.0.1:1", action: "add" }); assert.equal(b.ok, false); assert.ok(t.needsInput(b.reason)); });
check("nginx without a port asks", () => { const b = t.nginxScript({ domain: "a.example.com", conf_path: "/etc/nginx/conf.d/a.conf", action: "add" }); assert.equal(b.ok, false); assert.match(t.needsInput(b.reason), /port/); });
check("nginx refuses injection in the domain and paths outside /etc/nginx", () => {
  assert.equal(t.nginxScript({ domain: "a.com; rm -rf /", upstream: "http://127.0.0.1:1", conf_path: "/etc/nginx/x.conf" }).ok, false);
  assert.equal(t.nginxScript({ domain: "a.example.com", upstream: "http://127.0.0.1:1", conf_path: "/etc/passwd" }).ok, false);
  assert.equal(t.nginxScript({ domain: "a.example.com", upstream: "http://127.0.0.1:1", conf_path: "/etc/nginx/../shadow" }).ok, false);
});
check("nginx remove", () => { const b = t.nginxScript({ domain: "a.example.com", conf_path: "/etc/nginx/conf.d/a.conf", action: "remove" }); assert.ok(b.ok); bashOk(b.script); });
check("cron install keeps the pasted script byte for byte and marks the line", () => {
  const pasted = "#!/bin/bash\necho \"it's $(date)\" >> /tmp/x; rm -rf /tmp/old\n";
  const b = t.cronScript({ machine: "m", name: "nightly-backup", schedule: "0 2 * * *", user: "ubuntu", script: pasted, action: "install" });
  assert.ok(b.ok); bashOk(b.script);
  const enc = b.script.match(/echo '([A-Za-z0-9+/=]+)' \| base64 -d \| sudo tee "\$S"/)[1];
  assert.equal(Buffer.from(enc, "base64").toString(), pasted);
  assert.match(b.script, /# ops-cron:nightly-backup/);
});
check("cron refuses a bad schedule, user or name", () => {
  assert.equal(t.cronScript({ name: "x", schedule: "every day", user: "ubuntu", script: "a", action: "install" }).ok, false);
  assert.equal(t.cronScript({ name: "x", schedule: "0 2 * * *", user: "root;id", script: "a", action: "install" }).ok, false);
  assert.equal(t.cronScript({ name: "x y", schedule: "0 2 * * *", user: "ubuntu", script: "a", action: "install" }).ok, false);
});
check("cron remove", () => { const b = t.cronScript({ name: "nightly-backup", user: "ubuntu", action: "remove" }); assert.ok(b.ok); bashOk(b.script); });
check("write file backs up and refuses key files", () => {
  const b = t.writeFileScript({ path: "/opt/app/run.sh", content: "echo hi\n", mode: "0755" }); assert.ok(b.ok); bashOk(b.script);
  assert.equal(t.writeFileScript({ path: "/home/u/.ssh/authorized_keys", content: "x" }).ok, false);
  assert.equal(t.writeFileScript({ path: "/srv/app/.env", content: "x" }).ok, false);
});
check("certbot", () => { const b = t.certbotScript({ domain: "api.example.com", email: "ops@example.com" }); assert.ok(b.ok); bashOk(b.script); assert.equal(t.certbotScript({ domain: "*.example.com" }).ok, false); });
check("jenkins copy replaces script, repo and drops triggers", () => {
  const xml = `<flow-definition><description>old</description><triggers><hudson.triggers.TimerTrigger/></triggers><definition><script>pipeline { old }</script></definition><hudson.plugins.git.UserRemoteConfig><url>https://github.com/o/old.git</url><credentialsId>gh</credentialsId></hudson.plugins.git.UserRemoteConfig></flow-definition>`;
  const r = t.jobFromTemplate(xml, { script: "pipeline { new <x> }", repo_url: "https://github.com/o/new.git", description: "new job" });
  assert.ok(r.ok); assert.match(r.xml, /pipeline \{ new &lt;x&gt; \}/); assert.match(r.xml, /o\/new\.git/); assert.match(r.xml, /<credentialsId>gh<\/credentialsId>/); assert.match(r.xml, /<triggers\/>/);
});
console.log(`${n} passed`);
