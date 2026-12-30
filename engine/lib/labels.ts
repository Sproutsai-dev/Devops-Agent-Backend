/** Human-readable names for plan steps shown in chat, email, and notifications. */
export const STEP_LABELS: Record<string, string> = {
  "release.branch": "Read the patch release branch",
  "jenkins.build": "Deploy the service",
  "plan.hold": "Stop before deploying",
  "jenkins.set_tag": "Set the deploy tag in Jenkins",
  "acr.promote_gold": "Tag the chosen image GOLD and push it",
  "jenkins.create_job": "Create the Jenkins job",
  "obs.verify_release": "Check the service after the deploy",
  "obs.service_health": "Read live service health",
  "obs.error_rate": "Count error lines in the logs",
  "obs.running_digest": "Read the image digest the service runs",
  "jenkins.recent_failures": "List recently failed Jenkins builds",
  "prom.alerts": "Read firing Prometheus alerts",
  "logs.search": "Read the logs for this question",
  "prom.query": "Query Prometheus metrics",
  "acr.list_tags": "List image tags in Azure Container Registry",
  "acr.get_digest": "Read the image digest",
  "acr.untag": "Remove old image tags",
  "vm.ssh": "Sign in to the named machine",
  "edge.instruct": "Ask the sub-agent on that machine",
  "jenkins.query": "Read Jenkins without starting a build",
  "acr.name": "Read the configured registry name",
  "github.reach": "Check that GitHub answers",
  "github.commits": "Read recent repository commits",
  "approvals.list": "List open approvals",
  "catalog.staging": "List staging services",
  "prometheus.ready": "Check that Prometheus answers",
  "grafana.metrics_status": "Check the Grafana metrics URL",
  "grafana.logs_status": "Check the Grafana logs URL",
  "vm.containers": "Change the named containers",
  "vm.inspect": "Read the container on the VM",
  "vm.clone": "Start a second container from that image",
  "vm.replay": "Start another consumer from the Jenkins command",
  "vm.check": "Check the release VM",
  "vm.read": "Read the release script on the VM",
  "vm.run_script": "Run the release script on the VM",
  "git.find_commits": "Find commits to cherry-pick",
  "git.cherry_pick": "Cherry-pick the commits",
  "git.push_release": "Push the release branch",
  "cost.query": "Query Azure cost",
  "azure.cost_review": "Review Azure cost and VM usage for savings",
  "security.audit": "Check the clouds, servers, DNS and monitoring for security holes",
  "report.render": "Render the cost report",
  "report.answer": "Answer from the figures in this chat",
  "nginx.site": "Change the nginx server block",
  "aws.route53_record": "Change the Route 53 record",
  "aws.call": "Call AWS",
  "az.call": "Run an Azure CLI command",
  "az.cleanup": "Delete what the Azure step created",
  "vm.cron": "Change the cron job",
  "vm.edit_file": "Back up the file and change it",
  "vm.write_file": "Write the file on the server",
  "vm.certbot": "Issue the TLS certificate",
  "dns.check": "Check the DNS name resolves",
  "https.check": "Check the site over HTTPS",
  "jenkins.repos": "Find which repository each service is built from",
  "jenkins.read_config": "Read the Jenkins job's pipeline",
  "jenkins.delete_job": "Delete the Jenkins job",
  "jenkins.stop_build": "Stop the Jenkins build",
};

export function stepLabel(tool: string, args?: { find?: string; query?: string }) {
  // The log step is named by what Claude said to identify, not by a fixed error search.
  if (tool === "logs.search" && args?.find?.trim()) {
    const find = args.find.trim();
    return find.length > 90 ? `${find.slice(0, 87)}…` : find;
  }
  if (tool === "logs.search" && args?.query?.trim()) {
    const query = args.query.trim();
    return `Look in the logs for ${query.length > 60 ? `${query.slice(0, 57)}…` : query}`;
  }
  return STEP_LABELS[tool] || tool.replaceAll(".", " · ").replaceAll("_", " ");
}

const list = (names: string[]) => (names.length > 1 ? `${names.slice(0, -1).join(", ")} and ${names[names.length - 1]}` : names[0] || "");
const fileName = (path = "") => path.split("/").filter(Boolean).pop() || "the file";

/** One step in words, with its real target: the file, the server, the containers or the pipeline it is about. */
export function stepTitle(step: { tool: string; job?: string; args?: Record<string, string> }) {
  const a = step.args || {};
  const on = a.machine ? ` on ${a.machine}` : "";
  switch (step.tool) {
    case "vm.edit_file":
      return `Update ${fileName(a.path)}${on}`;
    case "vm.write_file":
      return `Write ${fileName(a.path)}${on}`;
    case "vm.run_script":
      return `Run ${[a.name || "the release script", a.tag].filter(Boolean).join(" ")}${on}`;
    case "vm.ssh":
      return a.command ? `Run ${a.command.length <= 48 && !a.command.includes("\n") ? a.command : "a command"}${on}` : `Sign in${a.machine ? ` to ${a.machine}` : ""}`;
    case "vm.containers":
      return `${{ start: "Start", restart: "Restart" }[a.action || ""] || "Stop"} ${list((a.targets || a.service || "the containers").split("||").map((name) => name.trim()).filter(Boolean))}${on}`;
    case "vm.cron":
      return `Set the cron job ${a.name || ""}`.trim() + on;
    case "vm.certbot":
      return `Issue the TLS certificate${a.domain ? ` for ${a.domain}` : ""}${on}`;
    case "nginx.site":
      return `Change the nginx site${a.domain ? ` ${a.domain}` : ""}${on}`;
    case "jenkins.build":
      return `Build and deploy ${step.job?.split("/").pop() || a.service || "the service"}`;
    case "jenkins.set_tag":
      return `Set the tag ${a.TAG || a.tag || ""} on ${step.job?.split("/").pop() || "the pipeline"}`.replace(/  +/g, " ");
    case "acr.promote_gold":
      return `Tag ${a.repo || "the image"}:${a.source_tag || "latest"} as GOLD`;
    default: {
      const label = stepLabel(step.tool, a);
      const about = a.service && a.service !== "all" && !label.includes(a.service) ? ` for ${a.service}` : "";
      return `${label}${about}${on && !label.includes(a.machine) ? on : ""}`;
    }
  }
}

/** The kind of work a plan is, as its title. Staging and dev share one workflow; the pipelines it runs say which it is. */
export function workflowTitle(workflow: string, steps: { tool: string; job?: string }[] = []) {
  const jobs = steps.filter((step) => step.tool === "jenkins.build").map((step) => step.job || "");
  if (workflow === "staging" && jobs.length && jobs.every((job) => /dev-deploy/i.test(job))) return "dev deploy";
  return workflow.replaceAll("_", " ");
}

const MACHINE_PHRASES: Record<string, string> = {
  "sprouts-test-app": "sprouts test app server",
  "sprouts-prod-app": "sprouts prod app server",
  "sprouts-test-db": "sprouts test db server",
  "sprouts-prod-db": "sprouts prod db server",
  "metantz-test-app": "metantz test app server",
  "metantz-prod-app": "metantz prod app server",
  "dgx-1": "DGX 1",
  "dgx-2": "DGX 2",
  "elastic-node-1": "elastic node 1",
  "elastic-node-2": "elastic node 2",
};

/** The VM name as an operator would say it. */
export function machinePhrase(id: string) {
  if (MACHINE_PHRASES[id]) return MACHINE_PHRASES[id];
  const cleaned = (id || "").replaceAll("-", " ").trim();
  return cleaned || "selected server";
}

/** Plan chip. The running container is named only when that container is the source. */
export function consumerUseChip(machineId: string, usesContainer: boolean) {
  const where = machinePhrase(machineId);
  return usesContainer ? `Using ${where} and the running container` : `Using ${where}`;
}
