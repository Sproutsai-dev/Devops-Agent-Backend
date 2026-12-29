/** The notice about an investigation that ended names the problem and the finding, and is sent once or not at all. */
import assert from "node:assert/strict";

// The backend's answer about a loop, without a backend.
const loops = {};
globalThis.fetch = async (url) => {
  const id = String(url).match(/internal\/remediations\/([^/?]+)/)?.[1];
  return id && loops[id] ? Response.json(loops[id]) : Response.json({}, { status: 503 });
};
const { globalStore, agentEvent, listInbox, loopNotice } = await import("../lib/engine/runtime.ts");
const admin = { userId: "admin-1", role: "admin", name: "Admin", email: "" };
const loop = (id, extra = {}) => ({ id, mode: "investigate", title: "Alert HighCPU on api: investigating", service: "api", status: "stopped", stop_reason: "vm1 has no free memory, so a person must resize it.", incident: { kind: "alert" }, round: 1, commands: 0, rounds: [], ...extra });
const about = (id) => globalStore.notifications.filter((note) => globalStore.runs[note.run_id]?.remediation_id === id);
const ended = async (id) => {
  for (let i = 0; i < 100; i += 1) {
    const run = Object.values(globalStore.runs).find((item) => item.remediation_id === id);
    if (run && run.state !== "running") return;
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  throw new Error(`${id} did not end`);
};

loops["IN-1"] = loop("IN-1");
await agentEvent({ kind: "investigation", remediation_id: "IN-1", title: loops["IN-1"].title, service: "api", summary: "CPU is high" });
await ended("IN-1");
// The backend reports the end after the console saw it.
await new Promise((resolve) => setTimeout(resolve, 200));
await agentEvent({ kind: "loop_finished", remediation_id: "IN-1", mode: "investigate" });
await new Promise((resolve) => setTimeout(resolve, 200));
assert.equal(about("IN-1").length, 1, "one notice for one investigation");
const shown = listInbox(admin).notifications.find((note) => note.id === about("IN-1")[0].id);
assert.equal(shown.title, "Alert HighCPU on api: needs a person");
assert.equal(shown.summary, loops["IN-1"].stop_reason);
assert.match(shown.body, /no free memory/);

loops["IN-2"] = loop("IN-2", { interrupted: true });
await agentEvent({ kind: "loop_finished", remediation_id: "IN-2", mode: "investigate", title: loops["IN-2"].title });
await ended("IN-2");
assert.equal(about("IN-2").length, 0, "an alert that a restart cut off is opened again, so nobody is told");

assert.equal(loopNotice(loop("x", { status: "aborted" })), null, "a person stopped it");
assert.equal(loopNotice(loop("x", { mode: "fix" })), null);
assert.match(loopNotice(loop("x", { interrupted: true, incident: { kind: "build" }, title: "Jenkins prod/api #9 failed: investigating" })).title, /^Jenkins prod\/api #9 failed: needs a person$/);
assert.equal(loopNotice(loop("x", { mode: "watch", status: "rolled_back" })).title, "Deploy watch of api: rolled back");

// Notices stored by earlier versions.
globalStore.notifications.push(
  { id: "N-old-1", title: "Investigation opened on its own", summary: "Investigation opened on its own", body: "Alert X", ts: Date.now(), read: false, readBy: [] },
  { id: "N-old-2", title: "Investigation: stopped", summary: "Investigation: stopped", body: "Alert X on api\n\nStopped: no model", ts: Date.now(), read: false, readBy: [] },
);
const old = listInbox(admin).notifications.filter((note) => note.id.startsWith("N-old"));
assert.deepEqual(old.map((note) => [note.id, note.summary]), [["N-old-2", "Alert X on api Stopped: no model"]]);
console.log("loop notices: ok");
process.exit(0);
