import { dockerSince } from "./log-window";
import { loadMachines, selectMachine, type Machine } from "./machines";

/** One request, frozen before any model or tool runs. Later steps cannot widen it. */
export type RequestScope = {
  mode: "EXPLICIT_OPERATION" | "INVESTIGATION" | "TROUBLESHOOT_AND_FIX" | "INFORMATION_REQUEST" | "WORKFLOW" | "CLARIFY";
  operation: string;
  agent: "operations" | "release";
  workflow: string;
  target: string;
  service: string;
  command: string;
  allowedTools: string[];
  forbiddenWorkflows: string[];
  clarify: string;
};

const RELEASE_FORBIDDEN = [
  "patch_release",
  "full_release",
  "production_deploy",
  "jenkins_build",
  "acr_operations",
  "prometheus_investigation",
  "grafana_investigation",
  "loki_log_analysis",
];

function flat(value: string) {
  return value.toLowerCase().replace(/[^a-z0-9]+/g, "");
}

function isQuestion(text: string) {
  return /\b(what|which|where|who|when|provide|show me the branch|using for)\b/.test(text);
}

/** Machines the words actually name. A bare "production server" is not one machine. */
export function namedMachines(prompt: string): Machine[] {
  const text = prompt.toLowerCase();
  const compact = flat(text);
  const machines = loadMachines();
  return machines.filter((machine) => {
    if (text.includes(machine.id)) return true;
    return (machine.host_hints || []).some((hint) => {
      const token = hint.toLowerCase();
      if (token.length > 6 && text.includes(token)) return true;
      return token.length > 6 && compact.includes(flat(token));
    });
  });
}

function roleNamed(text: string) {
  if (/\b(database|mongo|postgres|redis)\b/.test(text) || /\bdb\b/.test(text)) return "db";
  if (/\bdgx\b/.test(text)) return "dgx";
  if (/\b(windows|elastic)\b/.test(text)) return "windows";
  if (/\b(application|app server)\b/.test(text)) return "app";
  return "";
}

/** SSH command taken from the sentence. Anything else is refused. */
const DOCKER_PS = "docker ps --format '{{.Names}}\\t{{.Status}}'";

export function sshCommand(prompt: string) {
  const text = prompt.toLowerCase();
  // "How many services are running" is the container list on that server.
  if (/\bdocker\b/.test(text) && /\b(containers?|ps|running)\b/.test(text)) return DOCKER_PS;
  if (/\b(services?|containers?)\b/.test(text) && /\b(running|list|show|what|which|how many)\b/.test(text)) return DOCKER_PS;
  if (/\bdisk\b/.test(text)) return "df -h";
  if (/\b(cpu|memory|mem)\b/.test(text)) return "free -m && cat /proc/loadavg";
  return "";
}

/** Staging, patch, production, and single-service Jenkins deploys. Other questions are not deploys. */
export function jenkinsDeployWorkflow(prompt: string) {
  const text = userSentence(prompt).toLowerCase();
  // Asking which branch or pipeline is in use is not a deploy.
  if (isQuestion(text)) return "";
  const kind = releaseWorkflow(text);
  if (
    kind === "staging" ||
    kind === "patch_release" ||
    kind === "full_production_release" ||
    kind === "single_service_release" ||
    kind === "individual_prod_deploy"
  ) {
    return kind;
  }
  return "";
}

function releaseWorkflow(text: string) {
  // "Do not deploy" and "without starting a build" are reads. They are not a release.
  if (/\b(do not|don't|without)\b[\s\S]{0,40}\b(deploy|build|start)\b/.test(text)) return "";
  if (/\brollback\b/.test(text)) return "rollback";
  if (/\bfull production release\b/.test(text) || /\bperform a full\b/.test(text)) return "full_production_release";
  if (/\bgold\b/.test(text) || /\bfull release\b/.test(text)) return "single_service_release";
  if (/\bstaging\b/.test(text) && /\bdeploy\b/.test(text)) return "staging";
  if (/\bpatch release\b/.test(text) || (/\bpatch\b/.test(text) && /\b(release|deploy)\b/.test(text))) return "patch_release";
  // "prod" and "prod namespace" are the production folder. A CP or candidate-platform sentence is not.
  if (/\bdeploy\b/.test(text) && /\b(production|prod)\b/.test(text) && !/\b(cp|candidate platform)\b/.test(text) && !/cp-prod/.test(text)) {
    return "individual_prod_deploy";
  }
  return "";
}

/** A restart loop, or "only if it is exited", is a question. It is not an order to restart. */
function wantsContainerChange(text: string) {
  if (/\brestart loop\b/.test(text) || /\bonly if\b/.test(text)) return false;
  if (/\b(are there|whether|which containers)\b/.test(text)) return false;
  return /\b(restart|stop|start)\b/.test(text) && /\b(container|containers|service|nginx)\b/.test(text);
}

/** A read on a named machine: disk, memory, or the container list. No login word is required. */
function machineObservation(prompt: string) {
  const text = prompt.toLowerCase();
  if (wantsContainerChange(text)) return "";
  if (/\bdocker\s+ps\b/.test(text) || /\brestart loop\b/.test(text) || (/\bcontainers?\b/.test(text) && /\b(running|status)\b/.test(text))) {
    return DOCKER_PS;
  }
  if (namedMachines(prompt).length && /\bservices?\b/.test(text) && /\brunning\b/.test(text)) return DOCKER_PS;
  if (/\bdisk\b/.test(text)) return "df -h";
  if (/\b(memory|mem|load)\b/.test(text) && /\b(dgx|elastic|server|node)\b/.test(text)) return "free -m && cat /proc/loadavg";
  if (/\bhealth of the\b/.test(text) && namedMachines(prompt).length) return "uptime";
  return "";
}

/** The sub-agent action for this sentence. The shell text is chosen here, not taken raw from the user. */
function edgeAsk(prompt: string) {
  const text = prompt.toLowerCase();
  const service = (text.match(/\b(sptsbackend|enrichment|assessment|resume-match|parser|autosourcing|notification|email-worker|scheduler|profile-enrichment)\b/) || [])[0] || "";
  const unit = service.replace(/[^a-z0-9._-]/g, "");
  if (/\bping\b/.test(text)) return { action: "ping", unit: "" };
  if (/\bhealth report\b/.test(text)) return { action: "health_report", unit: "" };
  if (/\bwhy\b/.test(text)) return { action: "investigate", unit: prompt.slice(0, 200) };
  if (/\bdocker\s+ps\b/.test(text)) return { action: "docker_ps", unit };
  if (/\binode\b/.test(text)) return { action: "command", unit: "df -i" };
  if (/\bdisk\b/.test(text)) return { action: "command", unit: "df -h" };
  if (/\b(memory|cpu)\b/.test(text)) return { action: "command", unit: unit ? `docker stats --no-stream ${unit}` : "free -m" };
  if (/\blistening ports\b/.test(text)) return { action: "command", unit: "ss -lnt" };
  if (/\buptime\b/.test(text)) return { action: "command", unit: "uptime" };
  if (/\bdocker networks\b/.test(text)) return { action: "command", unit: "docker network ls" };
  if (/\bdocker stats\b/.test(text)) return { action: "command", unit: unit ? `docker stats --no-stream ${unit}` : "docker stats --no-stream" };
  if (/\bgpu\b/.test(text)) return { action: "command", unit: "nvidia-smi" };
  if (/\bresolve\b/.test(text)) return { action: "command", unit: "getent hosts grafana-metrics.aiflow.net.in" };
  if (/\blogs\b/.test(text)) {
    // The period the person named, else the last 30 minutes. A line count is used only when they gave one.
    const count = text.match(/\b(\d{1,4})\s+(?:log\s+)?lines\b/)?.[1];
    return { action: "command", unit: unit ? `docker logs ${count ? `--tail ${count}` : `${dockerSince(prompt)} --tail 1000`} ${unit}` : "docker ps -a" };
  }
  if (/\brunning\b/.test(text)) return { action: "docker_ps", unit };
  return { action: "investigate", unit: prompt.slice(0, 200) };
}

/** The person's sentence. Text from an attached file is context, not a new request. */
export function userSentence(prompt: string) {
  const cut = (prompt || "").search(/\nAttached file:/);
  return (cut === -1 ? prompt || "" : prompt.slice(0, cut)).trim();
}

/**
 * Classify the sentence in code. A VM name never selects a release.
 * The model may explain this scope. It may not replace it.
 */
export function classifyIntent(prompt: string): RequestScope {
  // Words inside an upload must not turn "explain this file" into a health check.
  const sentence = userSentence(prompt);
  const text = sentence.toLowerCase();
  const empty: RequestScope = {
    mode: "INFORMATION_REQUEST",
    operation: "REPLY",
    agent: "operations",
    workflow: "reply",
    target: "",
    service: "",
    command: "",
    allowedTools: [],
    forbiddenWorkflows: RELEASE_FORBIDDEN,
    clarify: "",
  };
  // "Explain this file" is a reading. It does not open health, logs, Prometheus, or Grafana.
  const explaining = /\b(explain|summarize|summarise|summary|describe|walk me through)\b/.test(text);
  const aboutFile = /\b(file|document|report|attachment|pdf|upload)\b/.test(text) || (prompt || "").includes("\nAttached file:");
  const liveRead = /\b(why|investigate|root cause|health|logs?|metrics|prometheus|grafana)\b/.test(text);
  if (explaining && aboutFile && !liveRead) return empty;
  if (/\bsub-agent\b|\bsubagent\b/.test(text)) {
    // The console queues the instruction. It does not open SSH, and it does not pick a machine the sentence did not name.
    const named = namedMachines(sentence);
    const host = named[0]?.id || (/\b(dgx|elastic|server|node|app)\b/.test(text) ? selectMachine(sentence).id : "");
    const ask = edgeAsk(sentence);
    return {
      ...empty,
      mode: "EXPLICIT_OPERATION",
      operation: "SUB_AGENT",
      workflow: "edge",
      target: host,
      service: ask.action,
      command: ask.unit,
      allowedTools: ["edge.instruct"],
      forbiddenWorkflows: RELEASE_FORBIDDEN,
    };
  }
  const ssh = /\bssh\b|\bsign in to\b|\bconnect to\b/.test(text);
  if (ssh) {
    const named = namedMachines(sentence);
    const role = roleNamed(text);
    const namedProduct = /\bsprouts|\bmetantz|\bdgx\b|\belastic\b/.test(text);
    const prodBare = /\b(production server|prod server)\b/.test(text) && !role && named.length === 0 && !namedProduct;
    if (prodBare || named.length > 1) {
      const choices = (named.length ? named : loadMachines().filter((item) => item.env === "prod")).map((item) => item.id);
      return {
        ...empty,
        mode: "CLARIFY",
        operation: "SSH_CONNECT",
        workflow: "reply",
        clarify: `More than one server matches. Which one should I connect to? ${choices.join(", ")}.`,
        allowedTools: [],
      };
    }
    const machine = named[0] || selectMachine(sentence);
    return {
      ...empty,
      mode: "EXPLICIT_OPERATION",
      operation: "SSH_CONNECT",
      workflow: "ssh",
      target: machine.id,
      command: sshCommand(sentence),
      allowedTools: ["vm.ssh"],
      forbiddenWorkflows: RELEASE_FORBIDDEN,
    };
  }
  const wantsFix = /\b(fix|resolve|repair)\b/.test(text);
  const wantsWhy = /\b(why|investigate|root cause|slow|high cpu)\b/.test(text);
  // A "why is the deploy slow" question is an investigation. It is not the deploy.
  if (wantsWhy && wantsFix) {
    return {
      ...empty,
      mode: "TROUBLESHOOT_AND_FIX",
      operation: "INVESTIGATE_THEN_FIX",
      workflow: "troubleshoot",
      allowedTools: ["obs.service_health", "logs.search", "prom.query", "grafana.query", "plan.hold"],
      forbiddenWorkflows: ["patch_release", "jenkins_build", "production_deploy"],
    };
  }
  if (wantsWhy) {
    return {
      ...empty,
      mode: "INVESTIGATION",
      operation: "INVESTIGATE",
      workflow: "investigate",
      allowedTools: ["obs.service_health", "logs.search", "prom.query", "grafana.query"],
      forbiddenWorkflows: ["patch_release", "jenkins_build", "production_deploy", "acr_operations"],
    };
  }
  const askedRelease = releaseWorkflow(text);
  if (askedRelease && !isQuestion(text)) {
    return {
      ...empty,
      mode: "WORKFLOW",
      operation: askedRelease,
      agent: "release",
      workflow: askedRelease,
      service: "",
      allowedTools:
        askedRelease === "staging"
          ? ["jenkins.build", "obs.verify_release"]
          : askedRelease === "full_production_release"
            ? ["plan.hold", "vm.run_script", "jenkins.set_tag", "jenkins.build", "obs.verify_release"]
            : askedRelease === "single_service_release"
              ? ["plan.hold", "acr.promote_gold", "jenkins.set_tag", "jenkins.build", "obs.verify_release"]
              : askedRelease === "patch_release" || askedRelease === "individual_prod_deploy"
                ? ["plan.hold", "jenkins.set_tag", "jenkins.build", "obs.verify_release"]
                : ["plan.hold"],
      forbiddenWorkflows: ["ssh_connect", "prometheus_investigation"],
    };
  }
  if (/\bvm a\b/.test(text) && /\bvm b\b/.test(text)) {
    return {
      ...empty,
      mode: "CLARIFY",
      operation: "READ_CPU",
      clarify: "VM A and VM B are not names in the inventory. Which servers should I check?",
      allowedTools: [],
    };
  }
  const observed = machineObservation(sentence);
  if (observed) {
    const named = namedMachines(sentence);
    if (named.length > 1) {
      return {
        ...empty,
        mode: "CLARIFY",
        operation: "SSH_CONNECT",
        workflow: "reply",
        clarify: `More than one server matches. Which one should I read? ${named.map((item) => item.id).join(", ")}.`,
        allowedTools: [],
      };
    }
    const machine = named[0] || selectMachine(sentence);
    return {
      ...empty,
      mode: "EXPLICIT_OPERATION",
      operation: "SSH_CONNECT",
      workflow: "ssh",
      target: machine.id,
      command: observed,
      allowedTools: ["vm.ssh"],
      forbiddenWorkflows: RELEASE_FORBIDDEN,
    };
  }
  if (wantsContainerChange(text)) {
    return {
      ...empty,
      mode: "EXPLICIT_OPERATION",
      operation: "CONTAINER_CHANGE",
      workflow: "container_control",
      target: selectMachine(sentence).id,
      allowedTools: ["vm.containers"],
      forbiddenWorkflows: RELEASE_FORBIDDEN,
    };
  }
  if (/\bjenkins\b/.test(text)) {
    return { ...empty, mode: "INFORMATION_REQUEST", operation: "READ_JENKINS", workflow: "question", service: "", allowedTools: ["jenkins.query"] };
  }
  if (/\bacr\b/.test(text)) {
    return { ...empty, mode: "INFORMATION_REQUEST", operation: "READ_ACR", workflow: "question", allowedTools: ["acr.name"] };
  }
  if (/\bgithub\b/.test(text) && /\b(reachable|reach)\b/.test(text)) {
    return { ...empty, mode: "INFORMATION_REQUEST", operation: "READ_GITHUB", workflow: "question", allowedTools: ["github.reach"] };
  }
  if (/\brepo\b/.test(text)) {
    return { ...empty, mode: "INFORMATION_REQUEST", operation: "READ_GITHUB", workflow: "question", allowedTools: ["github.commits"] };
  }
  if (/\bapprovals?\b/.test(text)) {
    return { ...empty, mode: "INFORMATION_REQUEST", operation: "READ_APPROVALS", workflow: "question", allowedTools: ["approvals.list"] };
  }
  if (/\bservices\b/.test(text) && /\bstaging\b/.test(text)) {
    return { ...empty, mode: "INFORMATION_REQUEST", operation: "READ_CATALOG", workflow: "question", allowedTools: ["catalog.staging"] };
  }
  if (/\bazure\b/.test(text)) {
    return { ...empty, mode: "INFORMATION_REQUEST", operation: "READ", workflow: "question", allowedTools: ["azure.health"] };
  }
  if (/\bprometheus\b/.test(text) && /\banswering\b/.test(text)) {
    return { ...empty, mode: "INFORMATION_REQUEST", operation: "READ", workflow: "question", allowedTools: ["prometheus.ready"] };
  }
  if (/\bgrafana\b/.test(text) && /\burl\b/.test(text)) {
    const tool = /\blogs\b/.test(text) ? "grafana.logs_status" : "grafana.metrics_status";
    return { ...empty, mode: "INFORMATION_REQUEST", operation: "READ", workflow: "question", allowedTools: [tool] };
  }
  if (/\b(branch|patch)\b/.test(text)) {
    return { ...empty, mode: "INFORMATION_REQUEST", operation: "READ_BRANCH", workflow: "question", allowedTools: ["release.branch"] };
  }
  if (/\bcost\b/.test(text)) {
    return { ...empty, mode: "INFORMATION_REQUEST", operation: "READ_COST", workflow: "question", allowedTools: ["cost.query"] };
  }
  if (/\b(health|status|logs?|metrics|cpu|memory|prometheus|grafana|azure)\b/.test(text)) {
    const tools = [
      /\b(health|status)\b/.test(text) ? "obs.service_health" : "",
      /\blogs?\b/.test(text) ? "logs.search" : "",
      /\b(metric|metrics|cpu|memory|prometheus)\b/.test(text) ? "prom.query" : "",
      /\bgrafana\b/.test(text) ? "grafana.query" : "",
      /\bazure\b/.test(text) ? "azure.health" : "",
    ].filter(Boolean);
    return { ...empty, mode: "INFORMATION_REQUEST", operation: "READ", workflow: "question", allowedTools: tools };
  }
  return empty;
}

/** Drop any step the request did not authorize. The model cannot bypass this. */
export function validateSteps<T extends { tool: string }>(scope: RequestScope, steps: T[]) {
  const kept: T[] = [];
  const rejected: { tool: string; reason: string }[] = [];
  for (const step of steps) {
    if (scope.allowedTools.includes(step.tool)) kept.push(step);
    else rejected.push({ tool: step.tool, reason: `${step.tool} is outside ${scope.operation}.` });
  }
  return { kept, rejected };
}

/** The container names from a docker listing. Status text stays out of the sentence. */
function runningContainerNames(summary: string) {
  const names: string[] = [];
  for (const line of summary.split("\n")) {
    const match = line.match(/^([A-Za-z0-9][A-Za-z0-9_.-]*)\s+(.+)$/);
    if (!match) continue;
    const status = match[2].toLowerCase();
    if (status.startsWith("up ") || status.includes("running")) names.push(match[1]);
  }
  return names;
}

/** A sign-in answer in ordinary sentences. The intent labels stay off the page. */
/** One name per line, after a count. The chat turns this into a list, not a paragraph. */
function serviceList(where: string, prompt: string, names: string[]) {
  const services = /\bservice/.test(prompt.toLowerCase());
  const noun = names.length === 1 ? (services ? "service" : "container") : services ? "services" : "containers";
  if (!names.length) return services ? `No services are running on ${where}.` : `No containers are running on ${where}.`;
  return `${names.length} ${noun} are running on ${where}.\n${names.join("\n")}`;
}

/** The chat sentence names the reclaimed total. The image list stays in the stored log. */
function pruneReport(where: string, log: string) {
  const space = log.match(/Total reclaimed space:\s*(\S+)/i)?.[1] || "";
  const finished = `I connected to ${where} and finished docker system prune -af.`;
  return space ? `${finished} Total reclaimed space: ${space}.` : `${finished} Docker did not print a reclaimed total.`;
}

function plainSignIn(label: string, command: string, ok: boolean, summary: string, prompt = "") {
  const where = label || "the server";
  const clean = summary.trim();
  // A sentence already written for the operator is shown as it is.
  if (clean.startsWith("I ")) return clean.endsWith(".") ? clean : `${clean}.`;
  // A finished read is the result only. The sign-in path stays out of a successful answer.
  if (clean.startsWith("AZURE_ACCOUNT")) {
    const azureListing = command.split("\n").some((line) => /^docker ps\b/.test(line.trim())) && !/\binspect\b/.test(command);
    if (azureListing) return serviceList(where, prompt, runningContainerNames(clean));
    const body = clean.replace(/^AZURE_ACCOUNT\n?/, "").trim();
    return body ? `${where}\n${body}` : `The check on ${where} finished.`;
  }
  if (!ok) {
    if (/rejected|not accepted|authentication/i.test(summary)) {
      const fallback = /does not list this server/i.test(summary)
        ? " Azure does not list this virtual machine, so I used the address saved on its Sprouts deploy pipeline."
        : "";
      return `I reached ${where}, but the sign-in key was not accepted, so I could not run the command.${fallback} Nothing on the server was changed.`;
    }
    if (/does not list this server/i.test(summary)) return summary.endsWith(".") ? summary : `${summary}.`;
    if (/could not connect|command did not start/i.test(summary) && !/was running/i.test(summary)) {
      return `I could not connect to ${where}. The command did not start.`;
    }
    if (/was running and then stopped/i.test(summary)) {
      return `I connected to ${where} and started the command. It stopped before it finished.`;
    }
    if (/waiting for a browser check/i.test(summary)) {
      return `I could not sign in to ${where} yet. Tailscale is asking for a browser check before that session can open.`;
    }
    return `I could not complete that on ${where}. ${summary}`;
  }
  if (!command) return `I signed in to ${where}. The session is ready. What should I run?`;
  // docker ps inside another script, such as inspect $(docker ps -q), is not a container list.
  const listing = command.split("\n").some((line) => /^docker ps\b/.test(line.trim())) && !/\binspect\b/.test(command);
  if (listing) return serviceList(where, prompt, runningContainerNames(summary));
  if (/df -h/.test(command)) return `I signed in to ${where} and checked the free disk space.`;
  if (/free -m|loadavg/.test(command)) return `I signed in to ${where} and checked the memory and load.`;
  if (command === "uptime") return `I signed in to ${where} and checked how long it has been up.`;
  if (/docker\s+system\s+prune/i.test(command)) return pruneReport(where, clean);
  return `I connected to ${where} and finished the command. The full output is in the terminal.`;
}

/** Report text in plain sentences. It does not add a tool that did not run. */
export function operationReport(input: {
  prompt: string;
  scope: RequestScope;
  targetLabel: string;
  ok: boolean;
  summary: string;
  modelNote: string;
}) {
  if (input.scope.operation === "SSH_CONNECT") {
    return plainSignIn(input.targetLabel, input.scope.command, input.ok, input.summary, input.prompt);
  }
  return input.summary || "That check did not return a result.";
}
