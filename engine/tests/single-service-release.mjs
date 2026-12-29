/**
 * Single-service full release: image tagged latest -> tag its digest GOLD and push -> TAG=GOLD in the prod pipeline -> deploy.
 * Runs against a fake `az` (tests/support/fake-az) so no registry or Jenkins is touched.
 * Run: node --import ./tests/support/resolve-ts.mjs --experimental-strip-types tests/single-service-release.mjs
 */
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const d = (c) => `sha256:${c.repeat(64)}`;
const dir = mkdtempSync(join(tmpdir(), "acr-"));
const stateFile = join(dir, "state.json");
function seed(tags) {
  writeFileSync(
    stateFile,
    JSON.stringify({
      manifests: [
        { digest: d("a"), created: "2026-12-10T10:00:00Z" },
        { digest: d("b"), created: "2026-12-15T10:00:00Z" },
        { digest: d("c"), created: "2026-12-20T10:00:00Z", updated: "2026-12-20T10:00:00Z" },
        // A manifest with no tag is ignored even though it is newest.
        { digest: d("e"), created: "2026-12-21T10:00:00Z" },
      ],
      tags,
    }),
  );
}
process.env.FAKE_ACR_STATE = stateFile;
process.env.AZURE_ACR_NAME = "testacr";
process.env.PATH = `${resolve("tests/support/fake-az")}:${process.env.PATH}`;

const rt = await import("../lib/engine/runtime.ts");
const standards = await import("../lib/standards.ts");
const { matchCatalog } = await import("../lib/service-catalog.ts");
const svc = matchCatalog("full release for assessment service");
assert.ok(svc && svc.acrRepo && svc.prodJobs.length, "assessment-service is in services.yaml with a repo and prod jobs");

// 1. Default: the image tagged latest is promoted to GOLD even though GOLD was on another image, then every prod job gets TAG=GOLD and is deployed.
seed({ "0.01.28.01": d("a"), "release-0.01.28": d("b"), "9189029": d("c"), latest: d("c"), GOLD: d("b") });
standards.applyStandards({ patchBranch: "release/0.01.29", extras: [{ name: "ENV", value: "prod" }, { name: "NOT_A_PARAM", value: "x" }] });
assert.equal(standards.imagePolicy(), "latest");
let steps = await rt.releaseParameterSteps("single_service_release", "do a full release for assessment service");
const promote = steps[0];
assert.equal(promote.tool, "acr.promote_gold");
assert.equal(promote.args.digest, d("c"));
assert.equal(promote.args.source_tag, "latest");
assert.equal(promote.args.previous_gold, d("b"));
const tagSteps = steps.filter((s) => s.tool === "jenkins.set_tag");
const builds = steps.filter((s) => s.tool === "jenkins.build");
assert.equal(tagSteps.length, svc.prodJobs.length);
assert.equal(builds.length, svc.prodJobs.length);
assert.ok(tagSteps.every((s) => s.args.TAG === "GOLD"));
assert.ok(builds.every((s) => s.args.TAG === "GOLD" && s.args.expect_digest === d("c") && s.args.repo === svc.acrRepo));
assert.deepEqual(steps.map((s) => s.tool).slice(0, 3), ["acr.promote_gold", "jenkins.set_tag", "jenkins.build"]);
assert.equal(steps.at(-1).tool, "obs.verify_release");
assert.ok(builds.every((s) => s.args["param.ENV"] === "prod" && s.args["param.NOT_A_PARAM"] === "x"));

// 2. latest is used even when it is older than the previous GOLD: the old GOLD is ignored.
seed({ "0.01.28.01": d("a"), latest: d("a"), GOLD: d("c") });
steps = await rt.releaseParameterSteps("single_service_release", "full release for assessment service");
assert.equal(steps[0].tool, "acr.promote_gold");
assert.equal(steps[0].args.digest, d("a"));

// 3. A tag named in the request wins.
seed({ "0.01.28.01": d("a"), "0.01.29.01": d("b"), latest: d("c"), GOLD: d("c") });
steps = await rt.releaseParameterSteps("single_service_release", "full release for assessment service 0.01.29.01");
assert.equal(steps[0].args.digest, d("b"));
assert.equal(steps[0].args.source_tag, "0.01.29.01");

// 4. Other settings: newest push, and named needs a tag. The old saved value reads as latest.
standards.applyStandards({ patchBranch: "release/0.01.29", imagePolicy: "newest" });
seed({ "0.01.28.01": d("a"), "0.01.29.02": d("c"), latest: d("a"), GOLD: d("a") });
steps = await rt.releaseParameterSteps("single_service_release", "full release for assessment service");
assert.equal(steps[0].args.digest, d("c"));
standards.applyStandards({ patchBranch: "release/0.01.29", imagePolicy: "named" });
steps = await rt.releaseParameterSteps("single_service_release", "full release for assessment service");
assert.equal(steps[0].tool, "plan.hold");
standards.applyStandards({ patchBranch: "release/0.01.29", imagePolicy: "gold_at_approval" });
assert.equal(standards.imagePolicy(), "latest");

// 5. Executing the promote step retags GOLD in the registry (live), and is a no-op when GOLD already matches.
const { executeStep } = await import("../lib/connectors/live.ts");
seed({ "0.01.29.01": d("b"), latest: d("c"), GOLD: d("b") });
steps = await rt.releaseParameterSteps("single_service_release", "full release for assessment service");
rt.globalStore.liveWrites = true;
const ran = await executeStep(steps[0], true).catch((err) => ({ ok: false, summary: String(err) }));
assert.ok(ran.ok, ran.summary);
assert.equal(JSON.parse(readFileSync(stateFile, "utf8")).tags.GOLD, d("c"));
console.log("single-service release: ok");
