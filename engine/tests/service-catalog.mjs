/**
 * The service list: every production pipeline of services.yaml is read, however its list is indented, and a saved
 * change is used at once.
 * Run: node --import ./tests/support/resolve-ts.mjs tests/service-catalog.mjs
 */
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const { catalogServices } = await import("../lib/service-catalog.ts");

const real = readFileSync(new URL("../../config/services.yaml", import.meta.url), "utf8");
// Every "...-Prod-..." job named in the services block, counted without the parser under test.
const block = real.split(/^services:$/m)[1].split(/^candidate_platform_pairs:/m)[0];
const written = new Set([...block.matchAll(/(?:NLP-prod|production)\/[A-Za-z0-9_-]+/g)].map((match) => match[0]));
assert.deepEqual([...new Set(catalogServices().flatMap((service) => service.prodJobs))].sort(), [...written].sort());

const file = join(mkdtempSync(join(tmpdir(), "catalog-")), "services.yaml");
process.env.OPS_REGISTRY_PATH = file;
writeFileSync(file, "services:\n  one:\n    prod_deploy_jobs:\n    - prod/One\n");
assert.deepEqual(catalogServices().map((service) => [service.name, service.prodJobs]), [["one", ["prod/One"]]]);
writeFileSync(file, "services:\n  one:\n    prod_deploy_jobs:\n      - prod/One\n  two:\n    prod_deploy_jobs: [prod/Two]\n");
assert.deepEqual(catalogServices().map((service) => service.name), ["one", "two"]);
writeFileSync(file, "");
assert.equal(catalogServices().length, 2, "a half-saved file keeps the last good list");
console.log("service-catalog ok");
