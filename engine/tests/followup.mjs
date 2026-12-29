/** Follow-up loop helpers: when a second look is worth it, and which failures are retried. Run: node --import ./tests/support/resolve-ts.mjs tests/followup.mjs */
import assert from "node:assert/strict";
const { wantsFollowUp, isTransient } = await import("../lib/engine/followup.ts");
assert.equal(wantsFollowUp("show logs", "investigate", [{ id: 1, tool: "logs.search", status: "succeeded", summary: "42 lines, top error X" }]), false);
assert.equal(wantsFollowUp("show logs", "investigate", [{ id: 1, tool: "logs.search", status: "failed", summary: "Loki 500" }]), true);
assert.equal(wantsFollowUp("show logs", "investigate", [{ id: 1, tool: "logs.search", status: "succeeded", summary: "No log lines in that window." }]), true);
assert.equal(wantsFollowUp("why is sprouts backend slow", "investigate", [{ id: 1, tool: "prom.query", status: "succeeded", summary: "p95 2s" }]), true);
assert.equal(wantsFollowUp("deploy x", "staging", [{ id: 1, tool: "jenkins.build", status: "failed", summary: "" }]), false);
assert.equal(isTransient("fetch failed: ECONNRESET"), true);
assert.equal(isTransient("HTTP 503 Service Unavailable"), true);
assert.equal(isTransient("HTTP 403 Forbidden"), false);
console.log("followup ok");
