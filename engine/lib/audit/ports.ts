/** What an open port means, and the findings for ports the internet can reach. */
import { finding, plural, some, type Exposure, type Finding, type Severity } from "./types";

type Kind = "data" | "admin" | "sign-in" | "metrics";
type Known = { name: string; kind: Kind; severity: Severity };

export const PORTS: Record<number, Known> = {
  21: { name: "FTP", kind: "sign-in", severity: "high" },
  22: { name: "SSH", kind: "sign-in", severity: "medium" },
  23: { name: "Telnet", kind: "sign-in", severity: "critical" },
  445: { name: "Windows file sharing", kind: "data", severity: "critical" },
  1433: { name: "SQL Server", kind: "data", severity: "critical" },
  2375: { name: "Docker API without TLS", kind: "admin", severity: "critical" },
  2376: { name: "Docker API", kind: "admin", severity: "high" },
  2379: { name: "etcd", kind: "data", severity: "critical" },
  3000: { name: "Grafana or a Node app", kind: "admin", severity: "medium" },
  3100: { name: "Loki logs", kind: "metrics", severity: "high" },
  3306: { name: "MySQL", kind: "data", severity: "critical" },
  3389: { name: "Remote Desktop", kind: "sign-in", severity: "critical" },
  5432: { name: "PostgreSQL", kind: "data", severity: "critical" },
  5601: { name: "Kibana", kind: "admin", severity: "high" },
  5672: { name: "RabbitMQ", kind: "data", severity: "high" },
  5678: { name: "n8n", kind: "admin", severity: "high" },
  5900: { name: "VNC", kind: "sign-in", severity: "critical" },
  6333: { name: "Qdrant", kind: "data", severity: "critical" },
  6334: { name: "Qdrant gRPC", kind: "data", severity: "critical" },
  6379: { name: "Redis", kind: "data", severity: "critical" },
  6443: { name: "Kubernetes API", kind: "admin", severity: "high" },
  8080: { name: "Jenkins or an app server", kind: "admin", severity: "medium" },
  8086: { name: "InfluxDB", kind: "data", severity: "high" },
  9000: { name: "MinIO, Portainer or SonarQube", kind: "admin", severity: "medium" },
  9090: { name: "Prometheus", kind: "metrics", severity: "high" },
  9093: { name: "Alertmanager", kind: "metrics", severity: "high" },
  9100: { name: "Node exporter", kind: "metrics", severity: "medium" },
  9200: { name: "Elasticsearch", kind: "data", severity: "critical" },
  9300: { name: "Elasticsearch nodes", kind: "data", severity: "critical" },
  10250: { name: "Kubelet", kind: "admin", severity: "critical" },
  11211: { name: "Memcached", kind: "data", severity: "critical" },
  15672: { name: "RabbitMQ management", kind: "admin", severity: "high" },
  27017: { name: "MongoDB", kind: "data", severity: "critical" },
  27018: { name: "MongoDB shard", kind: "data", severity: "critical" },
  50000: { name: "Jenkins agents", kind: "admin", severity: "high" },
};

/** AI tools of self-hosted machines. They ship without any sign-in. */
Object.assign(PORTS, {
  1521: { name: "Oracle", kind: "data", severity: "critical" },
  5000: { name: "MLflow or a registry", kind: "admin", severity: "medium" },
  5985: { name: "Windows remote management", kind: "sign-in", severity: "critical" },
  5986: { name: "Windows remote management (TLS)", kind: "sign-in", severity: "high" },
  7474: { name: "Neo4j", kind: "data", severity: "critical" },
  8123: { name: "ClickHouse", kind: "data", severity: "critical" },
  8265: { name: "Ray dashboard", kind: "admin", severity: "critical" },
  8888: { name: "Jupyter", kind: "admin", severity: "critical" },
  9042: { name: "Cassandra", kind: "data", severity: "critical" },
  9092: { name: "Kafka", kind: "data", severity: "high" },
  11434: { name: "Ollama", kind: "admin", severity: "high" },
} satisfies Record<number, Known>);

/** UDP services that answer a small forged question with a large answer. Attackers use them to flood others. */
const LOUD: Record<number, string> = { 19: "chargen", 53: "DNS", 69: "TFTP", 111: "portmapper", 123: "NTP", 137: "NetBIOS", 161: "SNMP", 389: "LDAP", 1900: "SSDP", 5353: "mDNS", 11211: "Memcached" };

export type Listening = { port: number; address: string; process: string };
/** What runs inside a machine, by its id or its public address. */
export type Inside = { machine: string; listening: Listening[]; udp?: Listening[]; peers: { local: number; remote: string }[] };

const lower: Record<Severity, Severity> = { critical: "medium", high: "low", medium: "low", low: "info", info: "info" };
const covers = (open: [number, number][], port: number) => open.some(([from, to]) => port >= from && port <= to);
const everything = (open: [number, number][]) => open.some(([from, to]) => to - from >= 60000);
const spans = (open: [number, number][]) => open.map(([from, to]) => (from === to ? `${from}` : `${from}-${to}`)).join(", ");
const reachable = (address: string) => !/^(127\.|\[?::1|localhost)/.test(address);

const RISK: Record<Kind, string> = {
  data: "Anyone on the internet can try to read, change or delete this data. Bots find an open database within hours, and one without a password is copied or wiped at once.",
  admin: "Anyone can reach the sign-in page of a tool that controls your systems, guess passwords, or use a known flaw in it.",
  "sign-in": "Bots try passwords and stolen keys on it all day, and any new flaw in the service can be used from anywhere.",
  metrics: "Anyone can read your server names, services, traffic or log lines. That is the map an attacker starts with.",
};

/** One finding per machine and kind of port. What listens inside the machine decides how sure and how bad it is. */
export function exposureFindings(list: Exposure[], inside: (exposure: Exposure) => Inside | undefined): Finding[] {
  const out: Finding[] = [];
  for (const item of list) {
    const seen = inside(item);
    const heard = new Map((seen?.listening || []).filter((row) => reachable(row.address)).map((row) => [row.port, row.process]));
    if (everything(item.open)) {
      const live = [...heard].filter(([port]) => port !== 80 && port !== 443).sort(([a], [b]) => a - b);
      out.push(
        finding({
          rule: "all-ports-open",
          severity: "critical",
          source: item.source,
          area: "Exposure",
          target: item.machine,
          title: `Every port of ${item.machine} is open to the internet`,
          evidence: `${item.ip}: ${some(item.rules)}. ${seen ? (live.length ? `Listening now: ${some(live.map(([port, name]) => `${port} (${name || PORTS[port]?.name || "unknown"})`), 12)}.` : "Only web ports listen right now.") : "The server could not be opened, so what listens there is not known."}`,
          risk: "Any service started on this server is public at once, also by mistake.",
          solution: ["List the ports outside users really need, usually 80 and 443.", "Replace the rule that opens everything with one rule for those ports.", "Reach SSH and the internal tools over Tailscale or a private network."],
          commands: item.byHand([]),
          effect: "Anything that connects from outside on another port stops working, so the ports have to be listed first.",
        }),
      );
    }
    const heardUdp = new Set((seen?.udp || []).filter((row) => reachable(row.address)).map((row) => row.port));
    const loud = Object.keys(LOUD).map(Number).filter((port) => covers(item.udp || [], port) && (!seen || heardUdp.has(port)));
    if (loud.length && (seen || !everything(item.udp || []))) out.push(finding({ rule: "open-udp", severity: seen ? "high" : "medium", source: item.source, area: "DDoS", target: item.machine, title: `${item.machine} can be used to flood others`, evidence: `${item.ip}: ${some(loud.map((port) => `${LOUD[port]} (UDP ${port})`))} ${loud.length === 1 ? "is" : "are"} open to the internet. ${seen ? "The service listens on the server." : "The server could not be opened, so whether it listens is not known."}`, risk: "These services send large answers to small forged questions. Your server then attacks others, your traffic bill grows, and your address gets blocked.", solution: ["Close these UDP ports for the internet in the cloud firewall.", "Let the service listen on the private address only."], commands: item.byHand(loud).map((line) => line.replace("--protocol Tcp", "--protocol Udp").replace("--protocol tcp", "--protocol udp")), sure: Boolean(seen) }));
    for (const kind of ["data", "admin", "metrics", "sign-in"] as Kind[]) {
      const ports = Object.keys(PORTS).map(Number).filter((port) => PORTS[port].kind === kind && covers(item.open, port));
      // With every port open, only what really listens is worth its own finding.
      const listed = everything(item.open) ? ports.filter((port) => heard.has(port)) : ports;
      if (!listed.length) continue;
      const live = listed.filter((port) => heard.has(port));
      const closed = Boolean(seen) && !live.length;
      const show = live.length ? live : listed;
      const worst = show.map((port) => PORTS[port].severity).sort((a, b) => ["critical", "high", "medium", "low", "info"].indexOf(a) - ["critical", "high", "medium", "low", "info"].indexOf(b))[0];
      const names = show.map((port) => `${PORTS[port].name} (${port})`);
      const outside = [...new Set((seen?.peers || []).filter((peer) => listed.includes(peer.local)).map((peer) => peer.remote))];
      const allowFirst = kind === "sign-in" || outside.length > 0;
      const steps = item.close(listed, false);
      const keep = allowFirst ? item.close(listed, true) : null;
      out.push(
        finding({
          rule: `open-${kind}`,
          severity: closed ? lower[worst] : worst,
          source: item.source,
          area: "Exposure",
          target: item.machine,
          title: `${some(names)} on ${item.machine} ${show.length === 1 ? "is" : "are"} open to the internet`,
          evidence: `${item.ip}, ports open in the cloud firewall: ${everything(item.open) ? "all" : spans(item.open)}. ${some(item.rules, 4)}. ${
            !seen ? "The server could not be opened, so what listens there is not known." : live.length ? `Listening on the server: ${some(live.map((port) => `${port} ${heard.get(port) || ""}`.trim()))}.` : "Nothing listens on them at the moment."
          }${outside.length ? ` Connected from outside right now: ${some(outside)}.` : ""}`,
          risk: RISK[kind],
          solution: [
            `Close ${listed.length === 1 ? `port ${listed[0]}` : `ports ${listed.join(", ")}`} for the internet in the cloud firewall.`,
            kind === "sign-in" ? "Keep access only for your office or VPN address, or use Tailscale and close it completely." : "Let the apps that need it connect over the private network or Tailscale.",
            ...(kind === "data" ? ["Check that the database asks for a password, and change that password, because it was reachable from anywhere."] : []),
          ],
          commands: item.byHand(listed),
          ...(steps ? { fix: steps } : {}),
          ...(keep ? { keepSome: { ports: listed, seen: outside, steps: keep } } : {}),
          effect: `${outside.length ? `${plural(outside.length, "outside address", "outside addresses")} connected right now would be cut off unless you allow ${outside.length === 1 ? "it" : "them"}. ` : ""}${item.shared.length > 1 ? `The same firewall protects ${some(item.shared)}, so the change reaches all of them. ` : ""}Anything that connects from outside on ${listed.length === 1 ? "this port" : "these ports"} stops working. ${listed.includes(22) ? "This agent and the Jenkins deploys use SSH too: keep their addresses, or check first that they reach the server over Tailscale. " : ""}Private network traffic is not affected.`,
          sure: Boolean(seen) || kind !== "admin",
        }),
      );
    }
  }
  return out;
}
