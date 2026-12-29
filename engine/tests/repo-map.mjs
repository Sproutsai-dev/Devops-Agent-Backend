/** Which services share a repository, worked out from the pipelines of a fake Jenkins. Run: node --import ./tests/support/resolve-ts.mjs tests/repo-map.mjs */
import assert from "node:assert/strict";
import http from "node:http";

const NLP = "sproutsai-engg/Job_parser-Job_generation-Email_generation-Resume_Parser";
const shell = (repo, image) => `pipeline { agent any\n environment { ACR_LOGIN_SERVER = "acme.azurecr.io"\n IMAGE_NAME = "${image}" }\n stages { stage('c') { steps { git url: '${repo}', branch: 'dev'\n library 'github.com/acme/jenkins-shared-lib' } } } }`;
const scripts = {
  // One repository, several services: neither is called like the repository, and no pipeline is in the registry.
  "software-stack-pipelines/MergeParser-Dev-Deploy": shell(`https://x:secrettoken@github.com/${NLP}.git`, "mergeparser"),
  "software-stack-pipelines/Resume-Things-Dev-Deploy": shell(`git@github.com:${NLP}.git`, "email"),
  "software-stack-pipelines/JobDescGen-Dev-Deploy": `// git url: 'https://github.com/acme/old-place.git'\n${shell(`https://github.com/${NLP}`, "job-desc-gen")}`,
  // The address is built from a variable, so only the builds say it.
  "software-stack-pipelines/Topic-Dev-Deploy": shell("${BASE}/x", "topicsimilarity"),
  "software-stack-pipelines/Waterfall-Dev-Deploy": shell("https://github.com/acme/waterfall", "waterfall"),
  "software-stack-pipelines/Enrichment-Dev-Deploy": shell("git@github.com:Sproutsai-dev/sproutsai-backend.git", "sprouts-enrichment"),
  "software-stack-pipelines/SproutsBackend-Dev-Deploy": shell("git@github.com:Sproutsai-dev/sproutsai-backend.git", "sptsbackend"),
  // Staging and patch disagree: this is said, not settled silently.
  "software-stack-pipelines/Autosourcing-Dev-Deploy": shell("https://github.com/acme/autosourcing", "autosourcing"),
  "Patch Release/PatchRelease-Autosourcing-Build": shell("https://github.com/acme/other-autosourcing", "autosourcing"),
  "NLP-prod/Autoscheduling-Prod-Deploy": "pipeline { echo 'docker pull' }",
  "ops/ACR-Cleanup-Build": shell("https://github.com/acme/never", "question-gen"),
};
const asked = [];
const server = http.createServer((req, res) => {
  const send = (code, value) => { res.writeHead(code); res.end(typeof value === "string" ? value : JSON.stringify(value)); };
  asked.push(`${req.method} ${req.url}`);
  const path = decodeURIComponent(req.url.split("?")[0]);
  const job = [...path.matchAll(/job\/([^/]+)/g)].map((m) => m[1]).join("/");
  if (path.startsWith("/whoAmI")) return send(200, {});
  if (path === "/api/json") return send(200, { jobs: [...new Set(Object.keys(scripts).map((name) => name.split("/")[0]))].map((name) => ({ name, _class: "com.cloudbees.hudson.plugins.folder.Folder" })) });
  if (scripts[job] && path.endsWith("/config.xml")) return send(200, `<flow-definition><definition><script>${scripts[job].replace(/&/g, "&amp;").replace(/"/g, "&quot;")}</script></definition></flow-definition>`);
  if (scripts[job]) return send(200, { builds: job.includes("Topic") ? [{ actions: [{}, { remoteUrls: [`https://github.com/${NLP}.git`, "https://github.com/acme/jenkins-shared-lib"] }] }] : [] });
  const inside = Object.keys(scripts).filter((name) => name.startsWith(`${job}/`));
  return inside.length ? send(200, { jobs: inside.map((name) => ({ name: name.split("/")[1], _class: "WorkflowJob" })) }) : send(404, "");
});
await new Promise((done) => server.listen(0, "127.0.0.1", done));
Object.assign(process.env, { JENKINS_URL: `http://127.0.0.1:${server.address().port}`, JENKINS_USER: "u", JENKINS_ADMIN_TOKEN: "t" });
const { executeStep, pipelineRepoMap } = await import("../lib/connectors/live.ts");
const { githubRepos } = await import("../lib/repo-map.ts");

const map = await pipelineRepoMap();
assert.equal(map.refusal, "");
const row = (name) => map.rows.find((item) => item.service === name);
for (const name of ["mergeparser", "email", "job-desc-gen", "topicsimilarity"]) assert.equal(row(name)?.repo, NLP, name);
for (const name of ["sprouts-enrichment", "sptsbackend"]) assert.equal(row(name)?.repo, "Sproutsai-dev/sproutsai-backend", name);
assert.equal(row("Waterfall")?.repo, "acme/waterfall");
assert.deepEqual([row("autosourcing").repo, row("autosourcing").others], ["acme/autosourcing", ["acme/other-autosourcing"]]);
assert.equal(row("autoscheduling").repo, "");
assert.ok(!row("question-gen"), "a cleanup job says nothing about code");
console.log("ok   services are matched to their repository by the image their pipeline builds");

const before = asked.length;
const all = await executeStep({ id: 1, tool: "jenkins.repos", tier: "T0", args: {} });
assert.equal(asked.length, before, "the second reading comes from the cache");
assert.ok(all.ok);
assert.match(all.summary, new RegExp(`more than one service:\\n- ${NLP}: email, job-desc-gen, mergeparser, topicsimilarity\\n- Sproutsai-dev/sproutsai-backend: sprouts-enrichment, sptsbackend`));
assert.match(all.summary, /different repositories:\n- autosourcing: acme\/autosourcing and acme\/other-autosourcing/);
assert.match(all.summary, /No repository found in the pipelines of: autoscheduling/);
assert.ok(!all.summary.includes("secrettoken"));
const one = await executeStep({ id: 1, tool: "jenkins.repos", tier: "T0", args: { service: "mergeparser" } });
assert.match(one.summary, /Job_parser/);
assert.ok(!one.summary.includes("waterfall"));
assert.ok(asked.every((line) => line.startsWith("GET ")), "nothing is started or changed in Jenkins");
assert.deepEqual(githubRepos("https://github.com/a/b.git git@github.com:c/d"), ["a/b", "c/d"]);
console.log(`ok   the answer names the shared repositories, only reads, and hides the sign-in\n\n${all.summary}\n\n2 passed`);
server.close();
process.exit(0);
