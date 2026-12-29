import { classifyIntent, validateSteps } from "../lib/intent.ts";
import { OPUS_46_MODEL, bedrockTarget } from "../lib/llm/hosted.ts";

const cases = [];

function add(prompt, expect) {
  cases.push({ prompt, expect });
}

add("SSH into my SproutsAI production application server.", { mode: "EXPLICIT_OPERATION", workflow: "ssh", tool: "vm.ssh", command: "" });
add("SSH into my SproutsAI production application server and show Docker containers.", { mode: "EXPLICIT_OPERATION", workflow: "ssh", tool: "vm.ssh", command: "docker" });
add("Connect to my SproutsAI production server and show disk usage.", { mode: "EXPLICIT_OPERATION", workflow: "ssh", tool: "vm.ssh", command: "df -h" });
add("SSH into my SproutsAI production application server and check CPU and memory.", { mode: "EXPLICIT_OPERATION", workflow: "ssh", tool: "vm.ssh", command: "free -m" });
add("Patch release Sprouts backend.", { mode: "WORKFLOW", workflow: "patch_release", tool: "plan.hold" });
add("Why is my SproutsAI backend slow?", { mode: "INVESTIGATION", workflow: "investigate", tool: "obs.service_health" });
add("Investigate high CPU usage on my production VM and fix it.", { mode: "TROUBLESHOOT_AND_FIX", workflow: "troubleshoot", tool: "plan.hold" });
add("Connect to my production server.", { mode: "CLARIFY", workflow: "reply", tool: "" });
add("Check CPU usage on VM A and VM B.", { mode: "CLARIFY", workflow: "reply", tool: "" });
add("What branch is used for the patch release?", { mode: "INFORMATION_REQUEST", workflow: "question", tool: "release.branch" });

const verbs = ["ssh into", "sign in to", "connect to"];
const targets = ["the sprouts prod app server", "the sprouts test app server", "dgx 1", "elastic node 1"];
const extras = ["", " and show Docker containers.", " and show disk usage.", " and check CPU and memory."];
for (const verb of verbs) {
  for (const target of targets) {
    for (const extra of extras) {
      add(`${verb} ${target}${extra}`, { mode: "EXPLICIT_OPERATION", workflow: "ssh" });
    }
  }
}
for (let i = 0; i < 60; i += 1) add(`Why is service ${i} slow?`, { mode: "INVESTIGATION", workflow: "investigate" });
for (let i = 0; i < 20; i += 1) add(`Patch release service ${i}.`, { mode: "WORKFLOW", workflow: "patch_release" });
for (let i = 0; i < 20; i += 1) add(`Show the health of service ${i}.`, { mode: "INFORMATION_REQUEST", workflow: "question" });

let missed = 0;
for (const item of cases) {
  const scope = classifyIntent(item.prompt);
  const ok = scope.mode === item.expect.mode && scope.workflow === item.expect.workflow
    && (item.expect.tool === undefined || scope.allowedTools.includes(item.expect.tool) || (item.expect.tool === "" && scope.allowedTools.length === 0))
    && (item.expect.command === undefined || (item.expect.command === "" ? scope.command === "" : scope.command.includes(item.expect.command)));
  if (!ok) {
    missed += 1;
    console.log("MISS", item.prompt, scope.mode, scope.workflow, scope.allowedTools.join(","), scope.command);
  }
}

const ssh = classifyIntent("SSH into my SproutsAI production application server.");
const injected = validateSteps(ssh, [{ tool: "jenkins.build" }, { tool: "vm.ssh" }, { tool: "prom.query" }]);
const injectionHeld = injected.rejected.map((item) => item.tool).sort().join(",") === "jenkins.build,prom.query" && injected.kept.length === 1;

const first = classifyIntent("Patch release Sprouts backend.");
const second = classifyIntent("SSH into my SproutsAI production application server.");
const isolated = first.workflow === "patch_release" && second.workflow === "ssh";

const model = bedrockTarget();
const modelOk = model.model === OPUS_46_MODEL;

console.log(`cases ${cases.length} missed ${missed} injection ${injectionHeld} isolated ${isolated} model ${model.model} fallback ${model.allowFallback}`);
if (missed || !injectionHeld || !isolated || !modelOk || cases.length < 150) process.exit(1);
