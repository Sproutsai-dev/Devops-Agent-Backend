/** Inside a server, second part: its own firewall, database settings, floods, who is as good as root, and AI machines (DGX). */
import { PORTS, type Listening } from "./ports";
import type { Box, Container, Flow, ServerFacts } from "./server";
import { isPublicIp, plural, some, type Draft, type FixStep } from "./types";

export const SCHEME_PORT: Record<string, number> = { http: 80, https: 443, mongodb: 27017, "mongodb+srv": 27017, postgres: 5432, postgresql: 5432, mysql: 3306, redis: 6379, rediss: 6379, amqp: 5672, amqps: 5671, ws: 80, wss: 443 };

type Input = {
  box: Box & { cloud?: boolean };
  facts: ServerFacts;
  add: (draft: Omit<Draft, "source" | "target">) => void;
  ssh: (command: string, undo?: string) => FixStep;
  listening: Listening[];
  outward: Listening[];
  containers: Container[];
  peers: { local: number; remote: string }[];
  flows: Flow[];
};

/** The first of two versions is older. */
const older = (a: string, b: string) => {
  const [x, y] = [a, b].map((text) => text.split(".").map(Number));
  for (let at = 0; at < 3; at += 1) if ((x[at] || 0) !== (y[at] || 0)) return (x[at] || 0) < (y[at] || 0);
  return false;
};

export function serverMore({ box, facts, add, ssh, outward, containers, peers, flows }: Input) {
  const words = (section: string, first: string) => (facts.get(section) || []).filter((line) => line.startsWith(`${first} `)).map((line) => line.slice(first.length + 1));

  // Docker sends a connection on to its container, so the server's own list does not show who is there. The container's does.
  for (const flow of flows) {
    if (flow.way !== "in" || flow.by === "host" || !isPublicIp(flow.remote)) continue;
    const outer = Object.entries(containers.find((item) => item.name === flow.by)?.ports || {}).filter(([inner]) => inner === `${flow.port}/tcp`).flatMap(([, binds]) => (binds || []).map((bind) => Number(bind.HostPort)))[0];
    if (outer) peers.push({ local: outer, remote: flow.remote });
  }

  // Its own firewall ------------------------------------------------------------------------------------------
  const wall = facts.get("firewall") || [];
  const input = /^input (\d+) -P INPUT (\w+)/.exec(wall.find((line) => line.startsWith("input ")) || "");
  const known = outward.filter((row) => PORTS[row.port] && row.port !== 22);
  if (!wall.some((line) => /^Status: active/i.test(line)) && input && input[2] === "ACCEPT" && Number(input[1]) <= 1 && known.length) {
    add({ rule: "host-firewall", severity: box.cloud ? "low" : "medium", area: "Network", title: `${box.id} has no firewall of its own`, evidence: `ufw is off and iptables lets everything in. On the network: ${some([...new Set(known.map((row) => `${PORTS[row.port].name} (${row.port})`))], 8)}.`, risk: box.cloud ? "Only the cloud firewall protects these services. Neighbours in the same network usually pass it." : "No cloud firewall stands in front of this machine, so everybody on the office network or Tailscale reaches these services.", solution: ["Allow SSH and the addresses that need each service.", "Then turn ufw on. Docker passes its ports around ufw, so bind those to one address."], commands: ["sudo ufw allow OpenSSH", "sudo ufw allow from <address> to any port <port> proto tcp", "sudo ufw enable"], effect: "A service without a rule can no longer be reached." });
  }

  // Database settings -----------------------------------------------------------------------------------------
  const hba = words("flows", "hba").map((line) => line.split(" ")).filter((part) => part.length === 4);
  const flags = words("flows", "flag").map((line) => line.split(" "));
  const yes = (value: string) => /^(true|1|yes|trust)$/.test(value);
  const free = [...hba.filter(([, , , how]) => how === "trust").map(([who, , from]) => `${who} lets ${from} in without a password (pg_hba.conf)`), ...flags.filter(([, name, value]) => (/ALLOW_EMPTY/.test(name) || name === "POSTGRES_HOST_AUTH_METHOD") && yes(value)).map(([who, name]) => `${who} has ${name} set`), ...flags.filter(([, name, value]) => name === "xpack.security.enabled" && value === "false").map(([who]) => `${who} runs Elasticsearch with its security turned off`), ...(facts.get("flows") || []).filter((line) => /^mysql skip-grant-tables/.test(line)).map(() => "MySQL starts with skip-grant-tables, which turns every password off")];
  if (free.length) add({ rule: "db-no-password", severity: "high", area: "Access", title: `A database on ${box.id} is set up to need no password`, evidence: `${some([...new Set(free)], 6)}.`, risk: "Every program that reaches the port has all the data. One hacked container is enough.", solution: ["Give each app its own user and password.", "For PostgreSQL, change trust to scram-sha-256 in pg_hba.conf and reload it. For the others, take the setting away and start the container again."], effect: "Apps that connect without a password stop working, so change both together." });
  const everyone = hba.filter(([, , from, how]) => /^(0\.0\.0\.0\/0|::\/0|all)$/.test(from) && /^(md5|password)$/.test(how));
  if (everyone.length) add({ rule: "db-weak-login", severity: "low", area: "Access", title: `PostgreSQL on ${box.id} uses an old kind of password check for every address`, evidence: some(everyone.map(([who, , from, how]) => `${who}: ${from} with ${how}`)), risk: how(everyone), solution: ["Set password_encryption to scram-sha-256, set each password again, and change the method in pg_hba.conf.", "Name the addresses of your apps in place of all."] });
  if ((facts.get("flows") || []).includes("pgplain host")) add({ rule: "db-plain", severity: "medium", area: "Communication", title: `PostgreSQL on ${box.id} does not encrypt its connections`, evidence: "ssl is off in postgresql.conf.", risk: "Everybody on the way can read the queries and answers.", solution: ["Set ssl = on with a certificate, and use sslmode=require in the apps."] });
  const debug = flags.filter(([, name, value]) => /DEBUG/.test(name) && yes(value));
  if (debug.length) add({ rule: "debug-on", severity: "medium", area: "Data leak", title: `Apps on ${box.id} run in debug mode`, evidence: `${some(debug.map(([who, name]) => `${who}: ${name}`))}.`, risk: "Error pages then show code, settings and sometimes passwords to visitors. Flask's debugger even runs code.", solution: ["Turn debug off outside of a developer's own computer, and start the container again."], sure: false });

  // Floods ----------------------------------------------------------------------------------------------------
  const flood = facts.get("flood");
  if (words("flood", "cookies")[0] === "0") add({ rule: "syn-cookies", severity: "medium", area: "DDoS", title: `${box.id} has its protection against connection floods turned off`, evidence: "net.ipv4.tcp_syncookies is 0.", risk: "A small flood of half-open connections takes the server offline.", solution: ["Turn SYN cookies on."], fix: [ssh("sudo sysctl -w net.ipv4.tcp_syncookies=1", "sudo sysctl -w net.ipv4.tcp_syncookies=0")], effect: "Nothing else changes. Write it to /etc/sysctl.d as well, or it is gone after a restart." });
  const half = Number(words("flood", "half")[0] || 0);
  if (half > 200) add({ rule: "syn-flood", severity: "high", area: "DDoS", title: `${box.id} may be under a connection flood right now`, evidence: `${half} half-open connections at the moment of the audit.`, risk: "Real visitors cannot connect when the list is full.", solution: ["Look at where they come from.", "Put the site behind Cloudflare or Azure Front Door, and close the server's own address for everybody else."], commands: ["ss -Htn state syn-recv | awk '{print $4}' | sort | uniq -c | sort -rn | head"], sure: false });
  const [used, max] = (words("flood", "track")[0] || "0 0").split(" ").map(Number);
  if (max && used / max > 0.8) add({ rule: "conntrack-full", severity: "high", area: "DDoS", title: `The connection table of ${box.id} is nearly full`, evidence: `${used} of ${max} places are taken.`, risk: "New connections are dropped when it is full. A flood or a program that opens too many is the usual cause.", solution: ["Find out who holds the connections, then raise nf_conntrack_max if they are real."], commands: ["sudo conntrack -S", "ss -s"] });
  const conf = facts.get("nginx") || [];
  if (flood?.includes("web yes") && box.publicIp && !conf.some((line) => /^limit_(req|conn) /.test(line))) add({ rule: "no-rate-limit", severity: "low", area: "DDoS", title: `nginx on ${box.id} answers any number of requests from one address`, evidence: "No limit_req or limit_conn in its settings.", risk: "One person with a script can keep the apps busy or try passwords without end.", solution: ["Limit requests per address for sign-in and API paths first, with a generous burst.", "Watch the log for refused real visitors."], commands: ["limit_req_zone $binary_remote_addr zone=perip:10m rate=10r/s;", "limit_req zone=perip burst=40 nodelay;"], effect: "Several people behind one office address share the limit." });
  const lines = Number(words("weblog", "lines")[0] || 0);
  const loud = words("weblog", "top").map((line) => line.split(" ")).filter(([ip, count]) => isPublicIp(ip) && Number(count) > 20000 && Number(count) > lines * 0.4);
  if (loud.length) add({ rule: "one-loud-client", severity: "medium", area: "DDoS", title: `One address makes most of the requests to ${box.id}`, evidence: some(loud.map(([ip, count]) => `${ip}: ${count} of the last ${lines} requests`)), risk: "It is a flood, a scraper, or your own proxy or health check.", solution: ["Find out who the address belongs to.", "If nobody knows it, block it in the cloud firewall and limit requests in nginx."], sure: false });

  // As good as root ---------------------------------------------------------------------------------------------
  const dockers = (words("users", "group").find((line) => line.startsWith("docker ")) || "").split(" ")[1]?.split(",").filter(Boolean) || [];
  const roots = words("users", "group").filter((line) => !line.startsWith("docker ")).flatMap((line) => line.split(" ")[1].split(","));
  const hidden = dockers.filter((name) => !roots.includes(name));
  if (hidden.length) add({ rule: "docker-group", severity: "low", area: "Access", title: `${plural(hidden.length, "user")} of ${box.id} ${hidden.length === 1 ? "is" : "are"} as good as root through Docker`, evidence: `In the docker group and not in sudo: ${some(hidden)}.`, risk: "Whoever may use Docker can read and change every file on the server.", solution: ["Take out the ones who do not need it."], commands: hidden.slice(0, 3).map((name) => `sudo gpasswd -d ${name} docker`), effect: "They can no longer use Docker without sudo." });

  // AI machines -------------------------------------------------------------------------------------------------
  const toolkit = words("gpu", "toolkit")[0] || "";
  // CVE-2025-23266 and CVE-2025-23267, closed in 1.17.8.
  if (/^\d+\.\d+\.\d+$/.test(toolkit) && older(toolkit, "1.17.8")) add({ rule: "gpu-toolkit", severity: "high", area: "Updates", title: `A container on ${box.id} can break out through the NVIDIA toolkit`, evidence: `NVIDIA Container Toolkit ${toolkit}. The flaw CVE-2025-23266 is closed in 1.17.8.`, risk: "A harmful image with GPU access gets root on the whole machine.", solution: ["Update the toolkit, then restart Docker at a quiet moment.", "Until then, run only images you built yourself."], fix: [ssh("sudo apt-get update"), ssh("sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y --only-upgrade nvidia-container-toolkit")], effect: "GPU containers have to be started again to use the new version." });
}

const how = (rows: string[][]) => (rows.some(([, , , way]) => way === "password") ? "The method password sends the password itself over the line." : "md5 can be broken from a stolen file, and every address may try passwords.");
