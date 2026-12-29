/** Editing a file on a server: the real scripts run here in bash, on temporary files. Run: node --import ./tests/support/resolve-ts.mjs tests/file-edit.mjs */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, realpathSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
const t = await import("../lib/file-edit.ts");
const { releaseScriptProblem, scriptImages } = await import("../lib/release-scripts.ts");

const dir = realpathSync(mkdtempSync(join(tmpdir(), "edit-")));
const at = (name) => join(dir, name);
const bash = (script) => { const ran = spawnSync("bash", ["-c", script], { encoding: "utf8", env: { ...process.env, HOME: dir } }); return { code: ran.status, out: ran.stdout + ran.stderr }; };
let n = 0;
const check = (name, fn) => { fn(); n += 1; console.log(`ok   ${name}`); };

const old = '#!/bin/bash\nTAG="$OLD & \\1"\necho "é ✅ $TAG"\n';
check("reads a file exactly, follows a link, and lists the folder when the file is not there", () => {
  writeFileSync(at("run.sh"), old, { mode: 0o755 });
  assert.deepEqual(t.parseReadFile(bash(t.readFileScript("~/run.sh")).out), { ok: true, path: at("run.sh"), content: old });
  symlinkSync(at("run.sh"), at("link.sh"));
  assert.equal(t.parseReadFile(bash(t.readFileScript(at("link.sh"))).out).path, at("run.sh"));
  assert.match(t.parseReadFile(bash(t.readFileScript("~/runn.sh")).out).reason, /not there\. That folder has: .*run\.sh/);
  writeFileSync(at("bin"), Buffer.from([1, 0, 255]));
  assert.match(t.parseReadFile(bash(t.readFileScript(at("bin"))).out).reason, /not a text file/);
});
check("an edit must fit in exactly one place", () => {
  assert.match(t.applyEdits("a\na\n", [{ find: "a", replace: "b" }]).reason, /2 times/);
  assert.match(t.applyEdits("a", [{ find: "x", replace: "b" }]).reason, /0 times/);
  assert.equal(t.applyEdits("a", [{ find: "a", replace: "$& $1" }]).content, "$& $1");
});
check("writes with a backup, keeps the mode, and stops when the file changed or the syntax is wrong", () => {
  const next = old.replace("$OLD", "$1");
  const built = t.editFileScript(at("run.sh"), next, t.sha256(old));
  const ran = bash(built.script);
  assert.equal(ran.code, 0, ran.out);
  assert.equal(readFileSync(at("run.sh"), "utf8"), next);
  assert.equal(statSync(at("run.sh")).mode & 0o777, 0o755);
  const backup = readdirSync(dir).filter((name) => name.startsWith("run.sh.bak-"));
  assert.equal(readFileSync(at(backup[0]), "utf8"), old);
  const again = bash(built.script);
  assert.equal(again.code, 4);
  assert.match(again.out, /changed by someone/);
  const broken = bash(t.editFileScript(at("run.sh"), "#!/bin/bash\nif then\n", t.sha256(next)).script);
  assert.notEqual(broken.code, 0);
  assert.equal(readFileSync(at("run.sh"), "utf8"), next);
  assert.notEqual(bash(t.checkSyntaxScript("/x/a.json", "{").script).code, 0);
});
check("refuses protected files and odd paths", () => {
  for (const path of ["~/.ssh/config", "/etc/shadow", "/app/.env", "relative.sh", "/a/../etc/x", "/a b", "~/x'; reboot"]) assert.ok(t.editPathProblem(path), path);
  assert.equal(t.editPathProblem("~/release/azure-release.sh"), "");
});
check("shows only the changed lines", () => {
  const lines = Array.from({ length: 30 }, (_, i) => `l${i}`);
  const next = [...lines]; next[15] = "new"; next.push("end");
  assert.equal(t.diffLines(lines.join("\n"), next.join("\n")), "@@ line 13 @@\n l12\n l13\n l14\n-l15\n+new\n l16\n l17\n l18\n@@ line 28 @@\n l27\n l28\n l29\n+end");
});
check("the release scripts as they were ignore their argument; the changed ones read it", () => {
  const edits = JSON.parse(readFileSync("tests/support/release-scripts/edits.json", "utf8"));
  for (const name of Object.keys(edits)) {
    const text = readFileSync(`tests/support/release-scripts/${name}`, "utf8");
    assert.match(releaseScriptProblem(name, text), /always uses release/);
    assert.equal(releaseScriptProblem(name, t.applyEdits(text, edits[name]).content), "");
  }
  assert.match(releaseScriptProblem("a.sh", 'RELEASE_TAG="$X"\nf() {\n  local repo=$1\n}\nf x\n'), /does not read/);
  assert.equal(scriptImages(readFileSync("tests/support/release-scripts/azure-release.sh", "utf8")).length, 25);
});
console.log(`\n${n} passed`);
