/** Inside each server: open services, sign-ins, containers, nginx, updates, and signs that somebody got in. One read-only script per server. */
import { SERVER_SCRIPT } from "./server-script";
import { finding, isPublicIp, plural, some, type AreaResult, type Draft, type FixStep } from "./types";
import { SCHEME_PORT, serverMore } from "./server-more";
import { PORTS, type Inside, type Listening } from "./ports";

export type ServerFacts = Map<string, string[]>;
/** One kind of connection that is open now. `port` is the one of the service: here when it comes in, over there when it goes out. */
export type Flow = { way: "in" | "out"; by: string; port: number; remote: string; process: string; count: number };
/** Where a container's settings say it connects. Never with a user or a password. */
export type Link = { by: string; name: string; scheme: string; host: string; port: number; tls: "tls" | "plain" | "?" };
export type AuditedServer = Inside & { area: AreaResult; metrics: boolean; flows: Flow[]; links: Link[]; /** Its containers by address, to name a neighbour on the same server. */ names: { name: string; ip: string }[]; root: boolean; windows?: boolean };
export type Box = { id: string; publicIp: string };

/** The script's sections, by name. Null when it did not get to its end. */
export function readFacts(text: string): { facts: ServerFacts; complete: boolean } {
  const facts: ServerFacts = new Map();
  let at: string[] | null = null;
  for (const raw of text.replace(/\r/g, "").split("\n")) {
    const head = /^@@(\w+)$/.exec(raw.trim());
    if (head) {
      at = [];
      facts.set(head[1], at);
    } else if (at && raw.trim()) at.push(raw.trim());
  }
  return { facts, complete: facts.has("end") };
}

export const portOf = (text: string) => Number(text.slice(text.lastIndexOf(":") + 1));
export const hostOf = (text: string) => text.slice(0, text.lastIndexOf(":")).replace(/^\[|\]$/g, "").replace(/^::ffff:/i, "").replace(/%.*$/, "");
export const words = (lines: string[] | undefined, first: string) => (lines || []).filter((line) => line.startsWith(`${first} `)).map((line) => line.slice(first.length + 1));
export const one = (lines: string[] | undefined, first: string) => words(lines, first)[0] || "";

function listeningOf(facts: ServerFacts, section = "listen"): Listening[] {
  const seen = new Map<string, Listening>();
  for (const line of facts.get(section) || []) {
    const [local, users = ""] = line.split("\t");
    const row = { port: portOf(local), address: hostOf(local), process: /\(\("([^"]+)"/.exec(users)?.[1] || "" };
    if (row.port) seen.set(`${row.address}:${row.port}`, row);
  }
  return [...seen.values()];
}

export type Container = { name: string; image: string; privileged: boolean; net: string; pid: string; user: string; caps: string[] | null; mounts: { from: string; rw: boolean }[]; ports: Record<string, { HostIp?: string; HostPort?: string }[] | null> | null; restarts: number };

function containersOf(facts: ServerFacts): Container[] {
  return (facts.get("docker") || []).filter((line) => line.startsWith("{")).flatMap((line) => {
    try {
      const item = JSON.parse(line) as Container;
      return [{ ...item, name: item.name.replace(/^\//, "") }];
    } catch {
      return [];
    }
  });
}

type Block = { kind: string; args: string; lines: [string, string][]; blocks: Block[] };

/** The nginx configuration the script printed, as nested blocks. */
export function nginxBlocks(lines: string[]): Block {
  const root: Block = { kind: "root", args: "", lines: [], blocks: [] };
  const stack = [root];
  for (const line of lines) {
    const top = stack[stack.length - 1];
    if (line.endsWith("{")) {
      const [, kind = "x", args = ""] = /^(\S+)\s*(.*?)\s*\{$/.exec(line) || [];
      const next: Block = { kind, args, lines: [], blocks: [] };
      top.blocks.push(next);
      stack.push(next);
    } else if (line.startsWith("}")) {
      if (stack.length > 1) stack.pop();
    } else {
      const [, name = "", value = ""] = /^(\S+)\s*(.*?);?$/.exec(line) || [];
      top.lines.push([name, value]);
    }
  }
  return root;
}
const within = (block: Block, kind: string): Block[] => block.blocks.flatMap((item) => [...(item.kind === kind ? [item] : []), ...within(item, kind)]);
const values = (block: Block, name: string) => block.lines.filter(([key]) => key === name).map(([, value]) => value);
const quoted = (text: string) => /^[A-Za-z0-9_.+:~-]+$/.test(text);

/** Data services and tools that answered a request without a login, on Linux and Windows alike. */
export function noLogin(id: string, facts: ServerFacts, outward: Listening[], add: (draft: Omit<Draft, "source" | "target">) => void) {
  const labels: Record<string, string> = { ollama: "Ollama", ray: "The Ray dashboard", jupyter: "Jupyter", models: "A model server", mlflow: "MLflow", clickhouse: "ClickHouse", elasticsearch: "Elasticsearch", qdrant: "Qdrant", prometheus: "Prometheus", loki: "Loki", grafana: "Grafana", kibana: "Kibana", docker: "The Docker API", redis: "Redis", mongodb: "MongoDB" };
  const how: Record<string, string> = { ollama: "Ollama has no login. Set OLLAMA_HOST to the private address, or put a proxy with a login in front.", ray: "Ray has no login and runs any code it is sent. Bind it to 127.0.0.1 and open it through SSH.", jupyter: "Set a token or a password. Jupyter runs any code for whoever opens it.", models: "Start it with an API key, or put a proxy with a login in front.", mlflow: "Start it with --app-name basic-auth, or put a proxy with a login in front.", clickhouse: "Set a password for the user default and limit its networks.", elasticsearch: "Set xpack.security.enabled to true and give the apps a user.", qdrant: "Set an API key (QDRANT__SERVICE__API_KEY) and give it to the apps.", redis: "Set requirepass, or an ACL user, and give it to the apps.", mongodb: "Create an admin user, set security.authorization to enabled, and give each app its own user.", docker: "Remove the tcp:// address from the Docker settings. Use SSH to reach Docker from another machine.", loki: "Put it behind a proxy that asks for a login, or listen only on the private address.", prometheus: "Put it behind a proxy that asks for a login, or listen only on the private address.", kibana: "Turn on Elasticsearch security, which adds a sign-in to Kibana.", grafana: "Turn off anonymous access in grafana.ini." };
  for (const line of facts.get("probes") || []) {
    const [name, port, code, container] = line.split(" ");
    if (code !== "200" || !labels[name]) continue;
    const wide = outward.some((row) => row.port === Number(port));
    const data = !["prometheus", "loki", "grafana", "models", "ollama"].includes(name);
    add({ rule: `no-login:${name}`, severity: name === "docker" || (["ray", "jupyter"].includes(name) && wide) ? "critical" : wide ? (data ? "high" : "medium") : "low", area: "Data leak", title: `${labels[name]} on ${id} answers without a password`, evidence: `${container ? `The container ${container}` : `Port ${port}`} answered a request without a login. ${wide ? "It listens on the network, not only on the server itself." : "It can be reached only on the server itself."}`, risk: wide ? "Every machine that can reach this port can read and usually change the data. If the cloud firewall is opened by mistake, so can the internet." : "Any program or person on this server can read and change the data.", solution: [how[name], ...(wide ? ["Let it listen on the private address only, and close the port in the cloud firewall."] : [])], effect: "Apps that connect without a login stop working until they get one, so change both together.", sure: !["models", "mlflow"].includes(name) });
  }
}

export function serverFindings(box: Box, facts: ServerFacts, now = Date.now()): AuditedServer {
  const area: AreaResult = { findings: [], checked: [], missing: [], coverage: [] };
  const add = (draft: Omit<Draft, "source" | "target"> & { target?: string }) => area.findings.push(finding({ source: "server", target: box.id, ...draft }));
  const ssh = (command: string, undo = ""): FixStep => ({ tool: "vm.ssh", args: { machine: box.id, command, ...(undo ? { undo } : {}) } });
  const self = facts.get("self");
  const root = one(self, "root") === "yes";
  if (!root) area.missing.push(`${box.id}: the agent's login has no sudo there, so firewall, sign-in and nginx checks are incomplete.`);
  if (one(self, "ss") === "no") area.missing.push(`${box.id}: the ss tool is missing, so its open ports could not be listed.`);
  const listening = listeningOf(facts);
  const peers = (facts.get("peers") || []).map((line) => line.split("\t")).map(([local, remote = ""]) => ({ local: portOf(local), remote: hostOf(remote) })).filter((row) => isPublicIp(row.remote));
  const flows: Flow[] = (facts.get("flows") || []).map((line) => line.split(" ")).filter((part) => part.length === 6 && /^(in|out)$/.test(part[0])).map(([way, by, port, remote, process, count]) => ({ way: way as Flow["way"], by, port: Number(port), remote, process: process === "-" ? "" : process, count: Number(count) }));
  const links: Link[] = words(facts.get("flows"), "link").map((line) => line.split(" ")).filter((part) => part.length === 5).map(([by, name, scheme, host, tls]) => ({ by, name, scheme, host: host.replace(/:\d+$/, ""), port: Number(/:(\d+)$/.exec(host)?.[1] || SCHEME_PORT[scheme] || 0), tls: tls as Link["tls"] }));
  links.push(...words(facts.get("flows"), "storage").map((line) => line.split(" ")).filter((part) => part.length === 3).map(([by, name, account]) => ({ by, name, scheme: "storage key", host: `${account}.blob.core.windows.net`, port: 443, tls: "tls" as const })));
  const inside = words(facts.get("flows"), "ip").map((line) => line.split(" ")).filter(([, ip]) => ip).map(([name, ip]) => ({ name, ip }));
  const outward = listening.filter((row) => !/^(127\.|::1$)/.test(row.address));

  serverMore({ box, facts, add, ssh, listening, outward, containers: containersOf(facts), peers, flows });

  // Signs of an attack ----------------------------------------------------------------------------------------
  const procs = facts.get("procs");
  const persist = facts.get("persist");
  const bad = words(procs, "bad");
  if (bad.length) add({ rule: "malware-process", severity: "critical", area: "Attack signs", title: `A known attack tool runs on ${box.id}`, evidence: `Processes: ${some(bad.map((line) => `${line.split(" ")[1]} (pid ${line.split(" ")[0]})`))}.`, risk: "These names belong to crypto miners and scanners. Somebody most likely has control of this server.", solution: ["Do not restart the server yet. Cut it off from the network in the cloud firewall, and keep a snapshot of its disk.", "Find how it got in: the log lines and open ports in this report are the place to start.", "Build a new server from a clean image, and change every password and key that was on this one."], commands: ["ps auxwwf", "sudo ls -l /proc/<pid>/exe", "sudo crontab -l"] });
  const odd = words(procs, "odd").map((line) => /^(\d+) (\S+) (.*)$/.exec(line)).filter((match): match is RegExpExecArray => Boolean(match));
  const fromTmp = odd.filter(([, , , path]) => /^\/(tmp|var\/tmp|dev\/shm)\//.test(path));
  // After an update every program that was not restarted runs from a deleted file. Only a file that was never installed is odd.
  const deleted = odd.filter(([, , , path]) => / \(deleted\)$/.test(path) && !/^\/(usr|bin|sbin|lib|lib64|opt|snap|tmp|var|dev\/shm|app|home)\//.test(path) && !/memfd:(runc|sbx)/.test(path));
  if (fromTmp.length || deleted.length) add({ rule: "odd-process", severity: "high", area: "Attack signs", title: `Programs run from unusual places on ${box.id}`, evidence: some([...fromTmp, ...deleted].map(([, pid, name, path]) => `${name} (pid ${pid}) from ${path}`)), risk: "Attackers start their tools from temporary folders or delete the file after the start. Some installers do the same, so look before you act.", solution: ["Check who started each program and what it talks to.", "If nobody knows it, treat the server as broken into: cut it off, keep a snapshot, and rebuild it."], commands: [`sudo ls -l /proc/${(fromTmp[0] || deleted[0])[1]}/exe`, `ps -o user,lstart,cmd -p ${(fromTmp[0] || deleted[0])[1]}`], sure: false });
  if (one(persist, "preload") === "yes") add({ rule: "ld-preload", severity: "high", area: "Attack signs", title: `Every program on ${box.id} loads an extra library`, evidence: "/etc/ld.so.preload is not empty.", risk: "Rootkits hide themselves this way. A few monitoring tools use it too.", solution: ["Look at which library is listed and which package it belongs to.", "If it belongs to none, treat the server as broken into."], commands: ["cat /etc/ld.so.preload", "dpkg -S <library>"], sure: false });
  const cron = words(persist, "cron");
  if (cron.length) add({ rule: "odd-cron", severity: "high", area: "Attack signs", title: `A scheduled job on ${box.id} downloads or decodes code and runs it`, evidence: `Files: ${some(cron)}.`, risk: "This is how attackers come back after a restart. Some install scripts look the same.", solution: ["Read these files and check that you know each job.", "Remove a job nobody knows, and then look for what else changed that day."], commands: cron.slice(0, 3).map((path) => `sudo cat ${path}`), sure: false });
  const extra = words(facts.get("users"), "uid0").filter((name) => name !== "root");
  if (extra.length) add({ rule: "uid0", severity: "critical", area: "Attack signs", title: `${some(extra)} has full root rights on ${box.id} under another name`, evidence: `User id 0 belongs to root and ${some(extra)}.`, risk: "A second root account is a common back door.", solution: ["Ask your team who made it.", "Remove it if nobody did, and treat the server as broken into."], commands: ["awk -F: '$3==0' /etc/passwd"] });

  // Sign-ins --------------------------------------------------------------------------------------------------
  const sshd = facts.get("sshd") || [];
  const setting = (name: string) => (sshd.find((line) => line.toLowerCase().startsWith(`${name} `)) || "").split(" ")[1]?.toLowerCase() || "";
  const logins = words(facts.get("logins"), "ok").map((line) => line.split(" ")).filter((part) => part.length >= 4);
  const byPassword = logins.filter(([how]) => /password|keyboard/i.test(how));
  const failed = Number(one(facts.get("logins"), "failed") || 0);
  const attackers = words(facts.get("logins"), "from").map((line) => line.split(" ")).filter(([ip]) => isPublicIp(ip));
  const guarded = words(facts.get("guard"), "on");
  const asks = setting("passwordauthentication") === "yes" || setting("kbdinteractiveauthentication") === "yes";
  const files = words(sshd, "file").filter((path) => /^\/etc\/ssh\/[A-Za-z0-9._/-]+$/.test(path));
  const keyed = words(facts.get("users"), "keys").map((line) => line.split(" ")[0]);
  if (asks) {
    // Only when a key works for somebody and nobody used a password lately: otherwise the change locks people out.
    const safe = keyed.length > 0 && !byPassword.length && files.length > 0;
    const undo = files.map((path) => `sudo cp ${path}.bak-audit ${path}`).join(" && ");
    add({ rule: "ssh-password", severity: attackers.length && setting("permitrootlogin") === "yes" ? "high" : "medium", area: "Access", title: `${box.id} lets people sign in with a password`, evidence: `SSH accepts passwords${setting("permitrootlogin") === "yes" ? ", also for root" : ""}. ${plural(failed, "failed sign-in")} in the last 7 days. ${byPassword.length ? `Signed in with a password: ${some(byPassword.map(([, user, ip]) => `${user} from ${ip}`))}.` : "Nobody signed in with a password in that time."}`, risk: "Bots try thousands of passwords a day. One weak password is enough.", solution: ["Check that everybody who needs the server has a key on it.", "Turn password sign-in off.", "Keep one session open while you test a new sign-in."], ...(safe ? { fix: [ssh(`sudo sed -i.bak-audit -E -e 's/^#?[[:space:]]*PasswordAuthentication .*/PasswordAuthentication no/I' -e 's/^#?[[:space:]]*KbdInteractiveAuthentication .*/KbdInteractiveAuthentication no/I' ${files.join(" ")}`, undo), ssh("sudo sshd -t && sudo systemctl reload ssh")] } : { commands: ["sudo sed -i.bak -E 's/^#?PasswordAuthentication .*/PasswordAuthentication no/' /etc/ssh/sshd_config", "sudo sshd -t && sudo systemctl reload ssh"] }), effect: `Only sign-ins with a key work afterwards. Accounts with a key now: ${keyed.length ? some(keyed) : "none that the agent could see"}.` });
  }
  if (setting("permitemptypasswords") === "yes") add({ rule: "ssh-empty", severity: "critical", area: "Access", title: `${box.id} accepts accounts without any password`, evidence: "PermitEmptyPasswords is yes.", risk: "Anyone who knows a user name may get in.", solution: ["Set PermitEmptyPasswords to no and reload SSH."], commands: ["sudo sshd -T | grep -i emptypasswords"] });
  const guessed = byPassword.filter(([, , ip]) => isPublicIp(ip) && attackers.some(([from, count]) => from === ip && Number(count) >= 10));
  if (guessed.length) add({ rule: "ssh-guessed", severity: "critical", area: "Attack signs", title: `Someone may have guessed a password on ${box.id}`, evidence: some(guessed.map(([, user, ip]) => `${user} signed in from ${ip}, after ${attackers.find(([from]) => from === ip)?.[1]} failed tries from the same address`)), risk: "Many failures and then a success is what a guessed password looks like.", solution: ["Ask the person who owns the account whether it was them.", "If not, cut the server off, change its passwords and keys, and rebuild it."], commands: ["sudo last -Fi | head -50"], sure: false });
  if (failed >= 200 && attackers.length) add({ rule: "ssh-attack", severity: "medium", area: "Attack signs", title: `${box.id} is under constant password guessing`, evidence: `${failed} failed sign-ins in 7 days from ${plural(attackers.length, "address", "addresses")}, most from ${some(attackers.slice(0, 4).map(([ip, count]) => `${ip} (${count})`))}. ${logins.length ? `Real sign-ins came from ${some([...new Set(logins.map(([, user, ip]) => `${user} at ${ip}`))])}.` : ""}`.trim(), risk: "The guessing itself does no harm while only keys work, but it shows that the port is found and watched.", solution: ["Close SSH for the internet in the cloud firewall. That ends it at once.", ...(guarded.some((name) => /fail2ban|crowdsec/.test(name)) ? [] : ["Until then, fail2ban blocks an address after a few failures."])], ...(guarded.some((name) => /fail2ban|crowdsec/.test(name)) || !(facts.get("updates") || []).includes("tool apt") ? {} : { fix: [ssh("sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y fail2ban"), ssh("sudo systemctl enable --now fail2ban")] }), effect: "fail2ban also blocks your own address for a while after several wrong tries." });
  const outsideUsers = [...new Set(logins.filter(([, , ip]) => isPublicIp(ip)).map(([, user, ip]) => `${user} from ${ip}`))];
  if (outsideUsers.length) add({ rule: "ssh-from-outside", severity: "info", area: "Access", title: `Sign-ins to ${box.id} from the internet in the last 7 days`, evidence: some(outsideUsers, 15), risk: "Each of these should be a person, a pipeline or this agent.", solution: ["Check that you know every address in this list."] });
  const open = words(facts.get("users"), "shell").filter((line) => line.endsWith(" NP")).map((line) => line.split(" ")[0]);
  if (open.length) add({ rule: "no-password-user", severity: "high", area: "Access", title: `${some(open)} on ${box.id} has an empty password`, evidence: "The account's password field is empty.", risk: "Anyone on the server can become this user, and SSH may let them in.", solution: ["Lock the password. Sign-in with a key keeps working."], ...(open.every(quoted) ? { fix: open.map((user) => ssh(`sudo passwd -l ${user}`)) } : {}) });

  // Data services that answer without a login -------------------------------------------------------------------
  noLogin(box.id, facts, outward, add);

  // Containers ------------------------------------------------------------------------------------------------
  const containers = containersOf(facts);
  const group = (rule: string, list: Container[], draft: Omit<Draft, "source" | "target" | "rule">) => list.length && add({ rule, ...draft });
  const names = (list: Container[]) => some(list.map((item) => item.name), 10);
  const agents = /cadvisor|node-?exporter|promtail|alloy|datadog|portainer|traefik|watchtower|dockerproxy|docker-socket-proxy/i;
  const sock = containers.filter((item) => item.mounts.some((mount) => /docker\.sock$/.test(mount.from)));
  const wide = containers.filter((item) => item.privileged || (item.caps || []).some((cap) => /^(CAP_)?(ALL|SYS_ADMIN|SYS_MODULE|SYS_PTRACE)$/i.test(cap)) || item.pid === "host");
  group("privileged-container", wide, { severity: wide.every((item) => agents.test(item.name + item.image)) ? "low" : "high", area: "Configuration", title: `${plural(wide.length, "container")} on ${box.id} ${wide.length === 1 ? "has" : "have"} full rights over the server`, evidence: `Privileged, or with system rights: ${names(wide)}.`, risk: "Whoever breaks into such a container controls the whole server.", solution: ["Take privileged and cap_add out of the compose file, and give back only the single right it needs.", "Start the container again and test it."], effect: "The container restarts, and a feature that needed the right stops working." });
  group("docker-sock", sock, { severity: sock.every((item) => agents.test(item.name + item.image)) ? "low" : "high", area: "Configuration", title: `${plural(sock.length, "container")} on ${box.id} can control Docker`, evidence: `The Docker socket is mounted in ${names(sock)}.`, risk: "This is the same as root on the server.", solution: ["Remove the mount where it is not needed.", "Where it is needed, put a socket proxy in between that only allows reads."], effect: "The container restarts." });
  const secretMounts = containers.filter((item) => item.mounts.some((mount) => mount.rw && /^\/(etc|root|home)?\/?$/.test(mount.from)));
  group("host-mount", secretMounts, { severity: "high", area: "Configuration", title: `${plural(secretMounts.length, "container")} on ${box.id} can write to the server's own system folders`, evidence: `/, /etc, /root or /home is mounted writable in ${names(secretMounts)}.`, risk: "A flaw in the app is enough to change the server itself.", solution: ["Mount only the folder the app needs, and read-only where possible."], effect: "The container restarts." });
  const published = containers.flatMap((item) => Object.entries(item.ports || {}).flatMap(([inner, binds]) => (binds || []).filter((bind) => /^(0\.0\.0\.0|::|)$/.test(bind.HostIp || "")).map((bind) => ({ name: item.name, inner: Number(inner.split("/")[0]), outer: Number(bind.HostPort) }))));
  const risky = [...new Map(published.filter((row) => ["data", "admin", "metrics"].includes(PORTS[row.inner]?.kind || "")).map((row) => [`${row.name}:${row.outer}`, row])).values()];
  if (risky.length) add({ rule: "published-ports", severity: "medium", area: "Exposure", title: `Docker opens internal services of ${box.id} on every network card`, evidence: some(risky.map((row) => `${row.name}: ${PORTS[row.inner].name} on port ${row.outer}`), 10), risk: "Docker passes its ports around ufw, so only the cloud firewall protects them.", solution: ["In the compose file, write the port as 127.0.0.1:<port>:<port>, or use the private address when other servers need it.", "Start the containers again."], effect: "The containers restart. Other machines that use the public or private address on these ports need the right one." });
  const asRoot = containers.filter((item) => /^(|root|0|0:0|root:root)$/.test(item.user));
  group("root-containers", asRoot, { severity: "low", area: "Configuration", title: `${asRoot.length} of ${plural(containers.length, "container")} on ${box.id} run as root`, evidence: `${names(asRoot)}.`, risk: "A break-in to the app starts with more rights than it needs.", solution: ["Add a USER line to the Dockerfile of your own images. Many public images have a rootless version."] });
  const crashing = containers.filter((item) => item.restarts >= 5);
  group("restarting", crashing, { severity: "medium", area: "Monitoring", title: `${plural(crashing.length, "container")} on ${box.id} keep${crashing.length === 1 ? "s" : ""} crashing`, evidence: some(crashing.map((item) => `${item.name} restarted ${item.restarts} times`)), risk: "A crash loop can be a fault, an attack on the app, or too little memory.", solution: ["Read the last log lines of the container before it stopped.", "Ask this agent to investigate it by name."] });
  const secretEnv = (facts.get("envnames") || []).map((line) => line.replace(/^\//, "").split(/\s+/)).filter((part) => part.length > 1);
  if (secretEnv.length) add({ rule: "env-secrets", severity: "low", area: "Data leak", title: `Passwords are kept in the settings of ${plural(secretEnv.length, "container")} on ${box.id}`, evidence: `${some(secretEnv.map(([name, ...keys]) => `${name}: ${some(keys, 4)}`), 6)}. Only the names were read, not the values.`, risk: "Everyone who may use Docker on this server can read them, and they end up in crash reports.", solution: ["Read them from the key vault when the app starts, or use Docker secrets.", "Change the ones that were shared widely."] });
  if (Number(one(facts.get("docker"), "sock").slice(-1)) >= 6) add({ rule: "sock-world", severity: "critical", area: "Access", title: `Every user on ${box.id} can control Docker`, evidence: "The Docker socket is open to all users.", risk: "Any user or hacked web app on the server becomes root.", solution: ["Give the socket back its normal rights."], fix: [ssh("sudo chmod 660 /var/run/docker.sock")], effect: "Users outside the docker group can no longer use Docker." });

  // nginx -----------------------------------------------------------------------------------------------------
  const web = (conf: string[], where: string) => {
  const host = where === box.id;
  const put: typeof add = (draft) => add({ ...draft, target: where });
  const version = one(conf, "version");
  const tree = nginxBlocks(conf.filter((line) => !/^(version|file) /.test(line)));
  const servers = within(tree, "server").filter((server) => values(server, "listen").length || values(server, "server_name").length);
  if (version && servers.length) {
    const nameOf = (server: Block) => values(server, "server_name")[0]?.split(/\s+/)[0] || "default";
    const list = (hit: Block[]) => some([...new Set(hit.map(nameOf))]);
    const places = (server: Block) => [server, ...within(server, "location")];
    const listing = servers.filter((server) => places(server).some((block) => values(block, "autoindex")[0] === "on"));
    if (listing.length) put({ rule: "nginx-autoindex", severity: "high", area: "Data leak", title: `nginx on ${where} shows lists of files`, evidence: `autoindex is on for ${list(listing)}.`, risk: "Visitors can browse the folder and download everything in it, backups too.", solution: ["Turn autoindex off in these sites, then test and reload nginx."], effect: "Links to the folder itself show an error. Links to files keep working." });
    const old = (value: string) => /SSLv|TLSv1(\s|$)|TLSv1\.1/.test(value);
    // Ubuntu's own nginx.conf still lists TLS 1.0. It only counts for a site that sets nothing itself; certbot's include does.
    const common = [...within(tree, "http"), tree].some((block) => values(block, "ssl_protocols").some(old));
    const weak = servers.filter((server) => {
      if (!values(server, "listen").some((value) => /\bssl\b/.test(value))) return false;
      const own = values(server, "ssl_protocols");
      return own.length ? own.some(old) : common && !values(server, "include").some((value) => /ssl|tls/i.test(value));
    });
    if (weak.length) put({ rule: "nginx-tls", severity: "low", area: "Configuration", title: `nginx on ${where} still accepts old encryption`, evidence: `TLS 1.0 or 1.1 is on for ${list(weak)}.`, risk: "These versions are broken and fail security reviews.", solution: ["Set ssl_protocols to TLSv1.2 TLSv1.3, then test and reload nginx."], effect: "Browsers from before 2014 can no longer connect." });
    const plain = servers.filter((server) => {
      const listens = values(server, "listen");
      const secure = listens.some((value) => /\bssl\b|:?443\b/.test(value));
      const sends = places(server).some((block) => values(block, "return").some((value) => /^30[1278] https/.test(value)));
      return !secure && !sends && places(server).some((block) => values(block, "proxy_pass").length) && !listens.every((value) => /^(127\.|localhost|\[::1\]|unix:)/.test(value)) && values(server, "server_name").some((value) => /[a-z0-9-]+\.[a-z]{2,}/i.test(value));
    });
    if (plain.length) put({ rule: "nginx-http", severity: "medium", area: "Configuration", title: `Sites on ${where} work over plain HTTP`, evidence: `No HTTPS and no redirect to it in the block for ${list(plain)}.`, risk: "Passwords and sessions can be read on the way.", solution: ["Get a certificate for the site and send HTTP on to HTTPS. This agent can do that with certbot."], sure: false });
    const inner = servers.flatMap((server) => places(server).flatMap((block) => values(block, "proxy_pass").flatMap((value) => {
      const port = Number(/^https?:\/\/[^/:]+:(\d+)/.exec(value)?.[1] || 0);
      const kind = PORTS[port]?.kind;
      const locked = [server, block].some((item) => values(item, "auth_basic").some((text) => text !== "off") || values(item, "auth_request").length || values(item, "deny").some((text) => text === "all"));
      return (kind === "data" || kind === "metrics" || port === 5678 || port === 5601) && !locked ? [`${nameOf(server)}${block === server ? "" : ` ${block.args}`} to ${PORTS[port].name}`] : [];
    })));
    if (inner.length) put({ rule: "nginx-inner", severity: "high", area: "Exposure", title: `nginx on ${where} passes the web on to internal services`, evidence: `${some([...new Set(inner)], 8)}, without a login or address list in nginx.`, risk: "Closing the port does not help while the website hands the service out.", solution: ["Allow only your VPN or office addresses in these locations, or add a login.", "Remove the location if nobody uses it."], effect: "Visitors that are not on the list get an error.", sure: false });
    if (!conf.some((line) => /^server_tokens /.test(line)) && conf.some((line) => /^include \/etc\/nginx\/conf\.d\/\*\.conf/.test(line))) put({ rule: "nginx-version", severity: "low", area: "Data leak", title: `nginx on ${where} tells everyone its version`, evidence: `${version} is sent with every answer. Outside scanners match this number with known flaws.`, risk: "It tells an attacker which flaw to try.", solution: ["Turn server_tokens off."], ...(host ? { fix: [{ tool: "vm.write_file", args: { machine: box.id, path: "/etc/nginx/conf.d/00-audit-hardening.conf", content: "# Written by the DevOps agent after the security audit.\nserver_tokens off;\n", mode: "0644" } }, ssh("sudo nginx -t && sudo systemctl reload nginx")] } : {}), effect: "Nothing else changes." });
    area.checked.push(`nginx on ${where} (${plural(servers.length, "site")})`);
  }
  };
  web(facts.get("nginx") || [], box.id);
  const packed = new Map<string, string[]>();
  let packedAt = "";
  for (const line of facts.get("cnginx") || []) {
    if (line.startsWith("container ")) packed.set((packedAt = line.slice(10)), []);
    else packed.get(packedAt)?.push(line);
  }
  for (const [name, lines] of packed) web(lines, `${name} on ${box.id}`);
  for (const line of facts.get("certs") || []) {
    const [path, end = ""] = line.split("\t");
    const days = Math.floor((Date.parse(end) - now) / 86400000);
    if (!end || Number.isNaN(days) || days > 14) continue;
    add({ rule: "cert-file", severity: days < 0 ? "high" : "medium", area: "Configuration", target: `${box.id}: ${path.split("/").slice(-2).join("/")}`, title: days < 0 ? `A certificate on ${box.id} has run out` : `A certificate on ${box.id} runs out in ${plural(days, "day")}`, evidence: `${path}, valid until ${end}.`, risk: "Visitors see a warning and apps refuse the connection.", solution: ["Check why it was not renewed.", "Renew it and reload nginx."], commands: ["sudo certbot certificates", "sudo certbot renew --dry-run"] });
  }

  // The web log -----------------------------------------------------------------------------------------------
  const weblog = facts.get("weblog");
  const served = words(weblog, "served").map((line) => /^(\d+) (.*)$/.exec(line)).filter((match): match is RegExpExecArray => Boolean(match));
  if (served.length) add({ rule: "sensitive-served", severity: "high", area: "Data leak", title: `${box.id} answered requests for secret files`, evidence: `Answered with 200: ${some(served.map(([, count, path]) => `${path.slice(0, 80)} (${count} times)`), 8)}.`, risk: "If the real file was sent, its passwords are known to outsiders. Many single-page apps answer 200 with their start page for every address, which is harmless.", solution: ["Open one of these addresses yourself and look at what comes back.", "If it is the real file, block it, and change every password in it today.", "Add a rule to nginx that refuses files whose name starts with a dot."], commands: ["location ~ /\\.(?!well-known) { deny all; }"], sure: false });
  // One size for /.env, /credentials and /backup.sql alike is one page, not three secret files.
  const same = words(weblog, "samepage").length;
  if (same && !served.length) add({ rule: "start-page-answers", severity: "info", area: "Data leak", title: `${box.id} answers requests for secret files with one and the same page`, evidence: `${plural(same, "such address", "such addresses")} answered 200, each with the size of at least two others.`, risk: "Different files of exactly one size are the site's normal page, so no secret file was sent. It hides a real leak from tools that only look at the 200.", solution: ["Let nginx answer 404 for addresses that start with a dot."], sure: false });
  const probes = Number(one(weblog, "probes") || 0);
  if (probes >= 50) add({ rule: "web-probes", severity: "low", area: "Attack signs", title: `Scanners search the websites of ${box.id} for weak spots`, evidence: `${probes} such requests in the last ${one(weblog, "lines")} log lines, most from ${some(words(weblog, "from").slice(0, 4).map((line) => line.replace(" ", " (") + ")"))}.`, risk: "Every public website sees this. It matters when one of the requests is answered.", solution: ["Limit the number of requests per address in nginx, or put a web firewall such as Cloudflare in front."] });

  // Files -----------------------------------------------------------------------------------------------------
  const readable = words(facts.get("files"), "readable");
  if (readable.length) add({ rule: "readable-secrets", severity: "medium", area: "Data leak", title: `Every user on ${box.id} can read files with passwords`, evidence: some(readable, 8), risk: "A hacked web app or a guest account can read your keys and passwords.", solution: ["Let only the owner read them.", "Check that the app runs as that owner."], commands: readable.slice(0, 8).map((path) => `sudo chmod o-rwx '${path}'`), effect: "An app that runs as another user can no longer read its file. The agent never touches files with passwords, so this one is for you." });
  const webroot = words(facts.get("files"), "webroot");
  if (webroot.length) add({ rule: "webroot-secrets", severity: "high", area: "Data leak", title: `Secret files lie in a public web folder on ${box.id}`, evidence: some(webroot, 8), risk: "Anyone who guesses the address can download them. A .git folder gives the whole source code.", solution: ["Move them out of the web folder.", "Change every password that was in them."], commands: webroot.slice(0, 5).map((path) => `sudo mv '${path}' /root/`) });
  const writable = words(facts.get("files"), "writable");
  if (writable.length) add({ rule: "writable-etc", severity: "high", area: "Access", title: `Every user on ${box.id} can change system settings`, evidence: some(writable, 8), risk: "Any user can give themselves more rights.", solution: ["Take the write right away from everybody but the owner."], commands: writable.slice(0, 8).map((path) => `sudo chmod o-w '${path}'`) });

  // Updates and guards ------------------------------------------------------------------------------------------
  const updates = facts.get("updates") || [];
  const apt = updates.includes("tool apt");
  const security = words(updates, "upd").filter((line) => line.endsWith(" security")).map((line) => line.split(" ")[0]);
  const exposed = security.filter((name) => /^(openssh|openssl|libssl|nginx|docker|containerd|runc|sudo|linux-image|curl|libc6|git|redis|mongodb|postgresql|samba|bind9)/.test(name));
  if (security.length) {
    const wanted = security.filter((name) => quoted(name)).slice(0, 80);
    add({ rule: "security-updates", severity: exposed.length ? "high" : "medium", area: "Updates", title: `${box.id} misses ${plural(security.length, "security update")}`, evidence: `${exposed.length ? `Among them ${some(exposed, 8)}.` : some(security, 8)} ${one(self, "os")}, kernel ${one(self, "kernel")}, running for ${Math.floor(Number(one(self, "up") || 0) / 86400)} days.`, risk: "The flaws these updates close are public, and tools to use them exist.", solution: ["Take a snapshot of the disk.", "Install the security updates at a quiet moment.", "Restart the server if the kernel is among them."], ...(apt ? { fix: [ssh("sudo apt-get update"), ssh(`sudo env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a apt-get -y --only-upgrade install ${wanted.join(" ")}`)] } : { commands: ["sudo dnf upgrade --security -y"] }), effect: `Services whose package is updated restart for a few seconds.${security.some((name) => /^(docker|containerd|runc)/.test(name)) ? " Docker is among them, so every container restarts." : ""} The agent does not restart the server itself.` });
  }
  const refreshed = Number(one(updates, "refreshed") || 0) * 1000;
  if (apt && refreshed && now - refreshed > 14 * 86400000) add({ rule: "stale-lists", severity: "medium", area: "Updates", title: `${box.id} has not looked for updates for ${Math.floor((now - refreshed) / 86400000)} days`, evidence: `The package lists are from ${new Date(refreshed).toISOString().slice(0, 10)}, so this audit cannot see newer security updates either.`, risk: "New flaws stay open and nobody is told.", solution: ["Refresh the lists, then run the audit of this server again."], fix: [ssh("sudo apt-get update")], effect: "Nothing is installed." });
  if (apt && facts.has("guard") && !guarded.includes("unattended-upgrades")) add({ rule: "no-auto-updates", severity: "medium", area: "Updates", title: `${box.id} does not install security updates by itself`, evidence: "The unattended-upgrades service does not run.", risk: "Every new flaw stays open until somebody thinks of it.", solution: ["Turn on automatic security updates."], fix: [ssh("sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y unattended-upgrades"), { tool: "vm.write_file", args: { machine: box.id, path: "/etc/apt/apt.conf.d/20auto-upgrades", content: 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n', mode: "0644" } }, ssh("sudo systemctl enable --now unattended-upgrades")], effect: "Security updates install every night. A service can restart for a few seconds then. The server itself is not restarted." });
  if (one(self, "reboot") === "yes") add({ rule: "needs-reboot", severity: "medium", area: "Updates", title: `${box.id} waits for a restart to finish its updates`, evidence: `The server has been running for ${Math.floor(Number(one(self, "up") || 0) / 86400)} days with kernel ${one(self, "kernel")}.`, risk: "The old kernel, with its known flaws, is still the one that runs.", solution: ["Restart it at a quiet moment, and check that every container comes back."], commands: ["sudo reboot"] });
  const disk = Number((one(self, "disk") || "").replace("%", ""));
  if (disk >= 90) add({ rule: "disk-full", severity: disk >= 95 ? "high" : "medium", area: "Monitoring", title: `The disk of ${box.id} is ${disk}% full`, evidence: "Use of the main disk.", risk: "A full disk stops databases and also the logs that would show an attack.", solution: ["Ask this agent what uses the space, and clean that up."] });
  if (facts.has("guard") && box.publicIp && !guarded.some((name) => /auditd|wazuh|falcon|mdatp|crowdsec|fail2ban/.test(name))) add({ rule: "no-guard", severity: "low", area: "Monitoring", title: `Nothing on ${box.id} would notice a break-in`, evidence: "No auditd, Wazuh, Defender, CrowdSec or fail2ban runs on this public server.", risk: "Attacks are only found by accident.", solution: ["Turn on Defender for Servers in Azure, or install Wazuh or auditd, and send the alerts to your chat."], commands: ["sudo apt-get install -y auditd"] });
  if (containers.length) area.checked.push(`${plural(containers.length, "container")} on ${box.id}`);
  return { machine: box.id, listening, udp: listeningOf(facts, "udp"), peers, area, flows, links, names: inside, root, metrics: guarded.some((name) => /node_exporter|node-exporter|alloy/.test(name)) || containers.some((item) => /node-?exporter|cadvisor/i.test(item.name + item.image)) };
}

export type RunScript = (machine: string, script: string) => Promise<{ ok: boolean; summary: string }>;

/** One server: run the script, read its answer. A server that does not answer is a gap in the report, never an error. */
export async function auditServer(box: Box, run: RunScript, limitMs = 300000): Promise<AuditedServer | string> {
  let timer: NodeJS.Timeout | undefined;
  const late = new Promise<{ ok: boolean; summary: string }>((done) => {
    timer = setTimeout(() => done({ ok: false, summary: "it did not answer within 5 minutes" }), limitMs);
  });
  const ran = await Promise.race([run(box.id, SERVER_SCRIPT), late]).catch((err) => ({ ok: false, summary: err instanceof Error ? err.message : String(err) }));
  clearTimeout(timer);
  const { facts, complete } = readFacts(ran.summary);
  if (!facts.has("self")) return ran.summary.split("\n")[0].slice(0, 400) || "it did not answer";
  const read = serverFindings(box, facts);
  if (!complete) read.area.missing.push(`${box.id}: the checks were stopped after 4 minutes, so the last ones are missing.`);
  return read;
}
