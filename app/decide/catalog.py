"""Every tool the planner may put in a plan: typed args, what it returns, when to use it.

The tier is never the model's call: tier_of() and ssh_tier() set it in code after the plan is drafted.
"""

from __future__ import annotations

from typing import Any

CATALOG: dict[str, dict[str, Any]] = {
    "azure.cost_review": {
        "args": {
            "days": "int, how many days the period has: the period the person names; 90 days only when they name none",
            "from": "first day as YYYY-MM-DD, only for a period that does not end yesterday (a past month, a date range): the period the person names; 90 days only when they name none",
            "to": "last day as YYYY-MM-DD, included; always together with from",
            "group": "optional Azure resource group",
        },
        "required": [],
        "returns": "One deep read of every Azure resource (VMs, disks, storage accounts, key vaults, registries, IPs, everything else): usage over the days (CPU, memory, storage, traffic, calls), cost per resource, service and week, the next 30 days estimated, savings, what was missing, and a PDF.",
        "use": "Any question about Azure usage or cost over a period: a cost or usage report, an estimate or forecast, cost per VM or service, savings, right-sizing, unused resources. It already covers usage, so add no other step for it.",
    },
    "security.audit": {
        "args": {
            "scope": "all | azure | aws | gcp | servers | dns | monitoring; all unless the person names one part",
            "target": "optional: one server or resource the person names",
            "domain": "optional: a domain the person names, for the DNS checks",
            "only": "optional: finding ids such as A-1B2C3D, to see whether they are fixed",
        },
        "required": [],
        "returns": "A read-only security check of every cloud account, the inside of every Linux, Windows and DGX machine (containers, databases, nginx, sign-ins, updates), the traffic between machines, storage and databases, access rights, flood (DDoS) protection, every DNS record, certificates and monitoring: open ports, data leaks, weak settings and signs of an attack, each with a severity and a solution, a table of what was and was not covered, and a PDF.",
        "use": "Any order for a security audit, scan or diagnostic, and questions about loopholes, leaks, attacks or what is open to the internet. It covers everything itself, so add no other step for it. It changes nothing.",
    },
    "azure.health": {
        "args": {"group": "optional Azure resource group"},
        "required": [],
        "returns": "Every Azure resource (name, type, group, location) and its resource health.",
        "use": "List or check Azure resources and services, inventory, what exists in the subscription.",
    },
    "cost.query": {
        "args": {},
        "required": [],
        "returns": "This month's Azure cost so far by service.",
        "use": "Only how much Azure costs so far this month. It cannot read another month: any other period, usage, estimate or savings is azure.cost_review.",
    },
    "prom.query": {
        "args": {"service": "service name", "container": "container label", "instances": "optional comma list of Prometheus hosts"},
        "required": ["service"],
        "returns": "CPU, memory and network of the container alone, and CPU, memory and disk of the whole server, for every server it runs on. For the time the person named, compared with the time before it; the numbers right now when they named none.",
        "use": "Slow, latency, CPU, memory, load for one service. Narrow instances to the host the person named.",
    },
    "obs.service_health": {
        "args": {"service": "service name, or all"},
        "required": ["service"],
        "returns": "Up, degraded or down per service from the Service health board, and the reason it is degraded.",
        "use": "Is it up, health, status, why is it degraded.",
    },
    "logs.search": {
        "args": {"service": "service name", "container": "Loki container label", "query": "optional text filter such as error", "question": "the person's words"},
        "required": ["service", "container"],
        "returns": "Log lines from Loki for the time the person named, however long (30 minutes when they named none) and what they show.",
        "use": "Errors, exceptions, logs. Only for a service whose Loki container exists (loki_logs true or a registry loki label).",
    },
    "jenkins.query": {
        "args": {"job": "Jenkins job path", "build": "optional build number"},
        "required": ["job"],
        "returns": "A build's console, result and failing stage.",
        "use": "Why did a build or pipeline fail, read a build.",
    },
    "vm.status": {
        "args": {"machine": "machine id", "service": "service or unit name"},
        "required": ["machine", "service"],
        "returns": "systemctl is-active, docker ps and the last journal lines for that service on that server.",
        "use": "Is a service running on a server.",
    },
    "vm.ssh": {
        "args": {"machine": "machine id", "command": "one shell command; reads only unless the person asked for a change"},
        "required": ["machine", "command"],
        "returns": "The command's output from that server.",
        "use": "Disk, memory, uptime, docker ps, ports or any command on a named server. Keyless machines sign in through Tailscale SSH.",
    },
    "vm.inspect": {
        "args": {"machine": "machine id", "service": "container name"},
        "required": ["machine", "service"],
        "returns": "docker ps and docker inspect for that container (no environment values).",
        "use": "How a container is configured.",
    },
    "vm.containers": {
        "args": {"machine": "machine id", "action": "start | stop | restart", "targets": "container names joined with ||", "service": "service name"},
        "required": ["machine", "action", "targets"],
        "returns": "The docker command's result. A write: an admin approves a member's request.",
        "use": "Only when the person asks to start, stop or restart containers.",
    },
    "edge.instruct": {
        "args": {"host": "machine id", "action": "investigate", "unit": "optional service"},
        "required": ["host"],
        "returns": "The sub-agent's report from that server.",
        "use": "Ask the sub-agent on a server.",
    },
    # Operations: each change is planned whole, approved once by an admin, and run in order. Every write tool reports how to undo it.
    "vm.write_file": {
        "args": {"machine": "machine id", "path": "absolute file path", "content": "the full file content", "mode": "optional, e.g. 0644", "owner": "optional user:group"},
        "required": ["machine", "path", "content"],
        "returns": "The file written; an existing file is first copied to <path>.bak-<time>.",
        "use": "Put a script, config or unit file on a server. A change: an admin approves it.",
    },
    "vm.edit_file": {
        "args": {"machine": "machine id", "path": "the file: absolute, or ~/... in the sign-in user's home", "instruction": "everything that must change in this file, complete and exact, from the person's words"},
        "required": ["machine", "path", "instruction"],
        "returns": "The file is read, the change is worked out on its real content, the syntax is checked and the difference is shown. The write first copies the old file to <path>.bak-<time>.",
        "use": "Change an existing script, config or unit file. You do not need to know its content, and no read step or backup step is needed. One step per file.",
    },
    "vm.cron": {
        "args": {
            "machine": "machine id",
            "name": "short cron name, letters, digits, - and _",
            "schedule": "five cron fields, e.g. 0 2 * * *",
            "user": "the Linux user whose crontab gets the line",
            "script": "the script the person pasted (written to script_path)",
            "script_path": "optional, default /opt/ops-cron/<name>.sh",
            "action": "install | remove",
        },
        "required": ["machine", "name", "action"],
        "returns": "The script written and the exact crontab line installed (marked with # ops-cron:<name>), then crontab -l.",
        "use": "Create, replace or remove a cron job. Ask for the server, name, schedule and user when they are not given.",
    },
    "nginx.site": {
        "args": {
            "machine": "machine id",
            "domain": "the DNS name for server_name",
            "upstream": "where to proxy, e.g. http://127.0.0.1:8080",
            "conf_path": "the nginx file to add the block to, e.g. /etc/nginx/sites-available/default or /etc/nginx/conf.d/<domain>.conf",
            "action": "add | remove",
            "extra": "optional extra lines inside the location block",
        },
        "required": ["machine", "domain", "conf_path", "action"],
        "returns": "The server block added (or removed), nginx -t, and a reload. A failed nginx -t restores the backup and reloads nothing.",
        "use": "Serve a new DNS name through nginx on a server. Ask for the conf path when nobody gave it and it was not read.",
    },
    "vm.certbot": {
        "args": {"machine": "machine id", "domain": "the DNS name", "email": "optional contact email for Let's Encrypt"},
        "required": ["machine", "domain"],
        "returns": "certbot --nginx issues a certificate for the name and adds the TLS lines to its server block.",
        "use": "HTTPS for a name already served by nginx and already pointing at the server.",
    },
    "dns.check": {
        "args": {"name": "DNS name", "expect": "optional IP or target it should resolve to", "wait_seconds": "optional, up to 300"},
        "required": ["name"],
        "returns": "What the name resolves to now (waiting up to wait_seconds for expect).",
        "use": "Check or wait for a DNS record before certbot.",
    },
    "https.check": {
        "args": {"url": "https URL"},
        "required": ["url"],
        "returns": "HTTP status, the certificate's issuer and expiry.",
        "use": "Verify a site after nginx and certbot.",
    },
    "aws.call": {
        "args": {
            "service": "boto3 service name: s3, ec2, route53, ses, sesv2, cloudwatch, logs, ce, iam, rds, lambda, elbv2, acm, ...",
            "operation": "boto3 operation, e.g. list_buckets, describe_instances, get_send_statistics, put_bucket_policy",
            "params": "JSON object of the call's parameters, {} when none",
            "region": "the resource's region (e.g. ap-south-1); empty for global services (iam, route53, cloudfront, organizations, ce); \"all\" for a read in every enabled region",
        },
        "required": ["service", "operation"],
        "returns": "The AWS API answer. list/describe/get calls are reads; every other call is a change an admin approves; delete-family calls are the highest tier.",
        "use": "Anything in the AWS account: S3, EC2, Route 53, SES, CloudWatch, Cost Explorer (ce get_cost_and_usage), RDS, Lambda.",
    },
    "aws.route53_record": {
        "args": {"action": "upsert | delete", "zone": "hosted zone name or id (empty finds it from the name)", "name": "the DNS name", "type": "A | AAAA | CNAME | TXT | MX", "value": "IP or target, comma separated for several", "ttl": "optional, default 300"},
        "required": ["action", "name", "type", "value"],
        "returns": "The Route 53 change and its status, with the change that undoes it.",
        "use": "Point a DNS name at a server. An A record to the server's public IP, or a CNAME.",
    },
    "az.call": {
        "args": {"command": "one az CLI command, e.g. az vm list -g sprouts -o table, az vm create -g rg -n name --image Ubuntu2204 --size Standard_B2s", "undo": "optional: the az command that reverses a change"},
        "required": ["command"],
        "returns": "The az answer (JSON). list/show/query are reads; create/update/set/start are changes; delete/stop/restart are the highest tier. Commands that read secrets are refused.",
        "use": "Anything in Azure the other Azure tools do not cover: VMs, storage accounts, networks, NSG rules, DNS zones, app services, AKS.",
    },
    "jenkins.delete_job": {
        "args": {"name": "Jenkins job path"},
        "required": ["name"],
        "returns": "The job is deleted (highest tier).",
        "use": "Only when the person orders a job deleted.",
    },
    "jenkins.read_config": {
        "args": {"job": "Jenkins job path"},
        "required": ["job"],
        "returns": "The job's parameters, repository, Jenkinsfile path and pipeline script (credentials removed).",
        "use": "Read an existing job to copy its pattern, before creating a similar one.",
    },
    "jenkins.repos": {
        "args": {"service": "optional service name", "repo": "optional repository name"},
        "required": [],
        "returns": "The GitHub repository of each service, and which services share one, read from the scripts of all staging, patch and production pipelines.",
        "use": "Which repository a service is built from, or which services use the same repository. Never answer that from the registry alone.",
    },
    "jenkins.create_job": {
        "args": {
            "name": "new job path, folder/Name, in an existing folder",
            "template": "an existing job of the same kind to copy (its config.xml is the base)",
            "script": "the new pipeline script, written in the template's style (when the template has an inline script)",
            "repo_url": "the GitHub URL (replaces the template's repository URL)",
            "branch": "optional branch, e.g. */main",
            "script_path": "optional Jenkinsfile path (for a Jenkinsfile-from-SCM template)",
            "description": "one line",
        },
        "required": ["name", "template"],
        "returns": "The job created from the template with the new script, repository and image; nothing is built.",
        "use": "A new pipeline from a GitHub URL and an image name, the same shape as the existing ones (build and push, then deploy per environment).",
    },
    "report.answer": {
        "args": {"answer": "the full answer in plain sentences, with the arithmetic shown", "sources": "which earlier turns or figures it uses"},
        "required": ["answer"],
        "returns": "The answer itself. Nothing is read or run.",
        "use": "A follow-up answered from figures already in this chat (an estimate after the recommended savings, a total, a comparison). Do not re-run a review whose figures are in the chat.",
    },
}

# The intent each tool belongs to, used to check a plan the planner drafted.
PLANNER_TOOLS_BY_INTENT: dict[str, frozenset[str]] = {
    "cost_review": frozenset({"azure.cost_review"}),
    "security": frozenset({"security.audit"}),
    "azure": frozenset({"azure.health", "az.call"}),
    "cost": frozenset({"cost.query"}),
    "metrics": frozenset({"prom.query", "obs.service_health"}),
    "health": frozenset({"obs.service_health", "prom.query"}),
    "logs": frozenset({"logs.search", "prom.query"}),
    "jenkins_read": frozenset({"jenkins.query", "jenkins.repos"}),
    "ssh": frozenset({"vm.ssh", "vm.status", "vm.inspect"}),
    "containers": frozenset({"vm.containers", "vm.status"}),
    "operate": frozenset({"vm.ssh", "vm.status", "vm.inspect", "vm.containers"}),
    "edge": frozenset({"edge.instruct"}),
    "answer": frozenset({"report.answer"}),
    "operation": frozenset(
        {"vm.ssh", "vm.status", "vm.inspect", "vm.containers", "vm.write_file", "vm.edit_file", "vm.cron", "nginx.site", "vm.certbot", "dns.check", "https.check",
         "aws.call", "aws.route53_record", "jenkins.read_config", "jenkins.repos", "jenkins.create_job", "jenkins.query", "az.call", "jenkins.delete_job", "security.audit"}
    ),
    "aws": frozenset({"aws.call", "aws.route53_record", "dns.check"}),
}


def catalog_prompt() -> str:
    rows = []
    for name, spec in CATALOG.items():
        args = ", ".join(f"{k}: {v}" for k, v in spec["args"].items()) or "none"
        rows.append(f"- {name}({args}). Required: {', '.join(spec['required']) or 'none'}. Returns: {spec['returns']} Use: {spec['use']}")
    intents = "; ".join(f"{k}: {', '.join(sorted(v))}" for k, v in PLANNER_TOOLS_BY_INTENT.items())
    return "Tools:\n" + "\n".join(rows) + f"\nTools allowed per intent: {intents}."
