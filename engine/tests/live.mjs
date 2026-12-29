/** The live view: what is said while the engine works, who may read it, and how code is shown. Run: node --import ./tests/support/resolve-ts.mjs tests/live.mjs */
import assert from "node:assert/strict";
const live = await import("../lib/live.ts");
const { redactSecrets } = await import("../lib/redact.ts");
const { highlight, diffRows } = await import("../lib/highlight.ts");
const { reportBlocks, blocksToMarkdown, fence } = await import("../lib/report-blocks.ts");
const { investigationWriteup, settledText } = await import("../lib/report-text.ts");
const { diffLines: lineDiff } = await import("../lib/file-edit.ts");
let n = 0;
const check = async (name, fn) => { await fn(); n += 1; console.log(`ok   ${name}`); };
const admin = { userId: "a", role: "admin" };

await check("secrets never reach the live lines, also when they arrive in two parts", () => {
  for (const [raw, secret] of [
    ["Authorization: Bearer abcdef123456", "abcdef123456"],
    ['curl -H "Authorization: Basic dXNlcjpwYXNz"', "dXNlcjpwYXNz"],
    ["AWS_SECRET_ACCESS_KEY=abc/def", "abc/def"],
    ["mongodb://root:hunter2@db/x", "hunter2"],
    ["docker login --password hunter2", "hunter2"],
    ['{"token": "zzz999"}', "zzz999"],
  ]) assert.ok(!redactSecrets(raw).includes(secret), redactSecrets(raw));
  assert.equal(redactSecrets('TAG="$1" # the token of a tag'), 'TAG="$1" # the token of a tag');
  const got = [];
  const sink = { key: "t", line: (line) => got.push(line.text), stage: () => {} };
  live.withSink(sink, () => {
    const out = live.lineReader((text) => live.say("out", text));
    out.push("PASSWORD=hun");
    out.push("ter2\n-----BEGIN RSA PRIVATE KEY-----\nMIIabc");
    out.push("def\n-----END RSA PRIVATE KEY-----\nafter");
    out.end();
  });
  assert.deepEqual(got, ["PASSWORD=(redacted)", "(redacted key)", "after"]);
});

await check("a turn is told live, only its owner and an admin can read it, and the bar never goes back", async () => {
  await live.withTurn({ id: "turn-aaaaaaaa", chat_id: "c1", user_id: "u1" }, async () => {
    live.say("info", "one");
    live.stage("Reading", 40);
    live.stage("Again", 20);
    const own = live.readTurn({ chat_id: "c1" }, { userId: "u1", role: "member" });
    assert.deepEqual([own.id, own.percent, own.stage, own.done, own.lines.length], ["turn-aaaaaaaa", 40, "Again", false, 1]);
    assert.equal(live.readTurn({ id: "turn-aaaaaaaa" }, { userId: "u2", role: "member" }), null);
    assert.equal(live.readTurn({ id: "turn-aaaaaaaa" }, admin, 1).lines.length, 0);
  });
  assert.equal(live.readTurn({ id: "turn-aaaaaaaa" }, admin).done, true);
  assert.equal(live.readTurn({ chat_id: "c1" }, admin), null);
});

await check("two turns at the same time do not mix", async () => {
  const one = (id, chat) => live.withTurn({ id, chat_id: chat, user_id: "u" }, async () => {
    for (let i = 0; i < 3; i++) { live.say("info", chat); await new Promise((done) => setTimeout(done, 2)); }
    return live.readTurn({ id }, admin).lines.map((line) => line.text);
  });
  assert.deepEqual(await Promise.all([one("turn-bbbbbbbb", "x"), one("turn-cccccccc", "y")]), [["x", "x", "x"], ["y", "y", "y"]]);
});

await check("stopping a turn answers at once, and its work ends at the next check", async () => {
  let release;
  let started = false;
  const asked = live.withTurn({ id: "turn-dddddddd", chat_id: "z", user_id: "u1" }, () => live.unlessStopped((async () => {
    await new Promise((done) => (release = done));
    live.haltIfStopped();
    started = true;
  })()));
  assert.equal(live.stopTurn("turn-dddddddd", { userId: "u2", role: "member" }), null);
  assert.equal(live.stopTurn("turn-unknown1", admin), null);
  live.stopTurn("turn-dddddddd", { userId: "u1", role: "member" });
  assert.equal(await asked, null);
  release();
  await new Promise((done) => setTimeout(done, 5));
  assert.equal(started, false);
  await live.withTurn({ id: "turn-eeeeeeee", chat_id: "z", user_id: "u1" }, async () => live.turnBecame("R-1"));
  assert.deepEqual(live.stopTurn("turn-eeeeeeee", admin), { run_id: "R-1" });
  await assert.rejects(live.withTurn({ chat_id: "z", user_id: "u1" }, () => live.unlessStopped(Promise.reject(new Error("other")))), /other/);
});

const script = '#!/bin/bash\n# pull | push\nif [ "$1" = "x" ]; then\n  docker images | grep "a|b" | awk \'{print $1}\'\n  - `date`\nfi\n';
await check("code keeps every character", () => {
  for (const lang of ["bash", "json", "python", "groovy", "yaml", "", "unknown"]) assert.equal(highlight(script, lang).map((token) => token.text).join(""), script);
});

const before = "a\nb | c\n- x\nd\ne\n";
const after = "a\nb | grep c\n- x\nd\ne\nf\n";
await check("a change is shown exactly, with its line numbers", () => {
  const rows = diffRows(lineDiff(before, after)).filter((row) => row.mark !== "@");
  assert.deepEqual(rows.filter((row) => row.mark !== " ").map((row) => [row.mark, row.text, row.before ?? null, row.after ?? null]), [["-", "b | c", 2, null], ["+", "b | grep c", null, 2], ["+", "f", null, 6]]);
  assert.equal(rows.find((row) => row.text === "- x").mark, " ");
});

const edit = (path, status = "succeeded") => ({ tool: "vm.edit_file", status, args: { machine: "sprouts-test-db", path }, summary: `Updated ${path} on sprouts-test-db.\nbackup: ${path}.bak-1\n${lineDiff(before, after)}` });
await check("a file edit is reported as a change, with the exact lines", () => {
  const blocks = reportBlocks(edit("/home/s/release/azure-release.sh"));
  assert.deepEqual(blocks.map((block) => block.t), ["text", "facts", "diff"]);
  assert.ok(blocks[2].text.includes("+b | grep c") && blocks[2].text.includes(" - x"));
  const written = investigationWriteup({ service: "multisourcecandidateenrichment", prompt: "update the two files", steps: [edit("/r/azure-release.sh"), edit("/r/release_branch.sh")] });
  assert.equal(written.lead, "Updated azure-release.sh and release_branch.sh on sprouts-test-db.");
  assert.ok(!written.text.includes("multisourcecandidateenrichment") && !/checks? completed/.test(written.text));
  assert.ok(written.text.includes("+b | grep c") && written.text.includes("```diff"));
  assert.match(written.conclusion, /nothing was run/);
  const half = investigationWriteup({ service: "x", prompt: "p", steps: [edit("/r/a.sh"), { ...edit("/r/b.sh", "failed"), summary: "The syntax check failed." }] });
  assert.equal(half.lead, "Updated a.sh on sprouts-test-db. b.sh could not be updated.");
});

await check("text cannot end the block it is in", () => {
  const text = "echo '```'\n````\nend";
  assert.ok(fence(text, "bash").startsWith("`````bash\n"));
  assert.ok(blocksToMarkdown([{ t: "code", lang: "bash", title: "", text }]).includes(text));
});

await check("an SSH command says when it connects, what it runs and when it closes", async () => {
  const got = [];
  live.withSink({ key: "s", line: (line) => got.push(`${line.kind} ${line.text}`), stage: () => {} }, () => {
    const story = live.sshStory("sprouts-test-db");
    story.connecting(); story.connected(); story.command("ls"); story.output("a\nb"); story.closed();
    const bad = live.sshStory("other");
    bad.connecting(); bad.failed("timed out"); bad.closed();
    live.quietly(() => live.sshStory("poll").connecting());
  });
  assert.deepEqual(got, ["info SSH connection to sprouts-test-db started", "ok SSH connection to sprouts-test-db succeeded", "cmd ls", "out a", "out b", "info SSH connection to sprouts-test-db closed", "info SSH connection to other started", "fail SSH connection to other failed: timed out"]);
});
await check("the sentence above the plan follows the state", () => {
  const draft = "Here's a draft plan for file edit on sprouts-test-db. Nothing runs until you approve it.";
  assert.equal(settledText(draft, "awaiting_approval"), draft);
  assert.equal(settledText(draft, "running"), "The plan for file edit on sprouts-test-db.");
  assert.equal(settledText(draft, "succeeded"), "The plan for file edit on sprouts-test-db.");
  assert.equal(settledText("Checking api in 3 steps. Each step is shown live below, and the report follows when it is done.", "succeeded"), "Checked api in 3 steps.");
});
console.log(`\n${n} passed`);
