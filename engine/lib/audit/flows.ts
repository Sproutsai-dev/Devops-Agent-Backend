/**
 * Who talks to whom. Two sources, joined over all machines: the connections that are open while the audit runs, and the
 * addresses in the containers' settings. Both only show what is there now, so the report calls this part "partly".
 */
import { PORTS } from "./ports";
import type { AuditedServer } from "./server";
import { emptyArea, finding, isPrivateIp, isPublicIp, plural, some, type AreaResult, type Draft, type Inner, type Service } from "./types";

export type Place = { id: string; env: string; addresses: string[]; publicIp: string };
export type Route = { from: string; to: string; kind: "machine" | Service["kind"] | "outside"; port: number; what: string; path: "private" | "tailscale" | "internet" | "cloud service"; crypt: "encrypted" | "plain" | "unknown"; seen: "open now" | "in settings" };
export type FlowInput = { opened: AuditedServer[]; places: Place[]; inner: Inner[]; services: Service[]; resolve?: (host: string) => Promise<string[]> };

/** Protocols that never encrypt on this port. PostgreSQL and MySQL may, so nothing is said about them. */
const PLAIN_PORT = new Set([21, 23, 80, 2375, 3100, 5601, 6333, 9090, 9093, 9100, 9200, 11211, 11434, 15672]);
const PLAIN_SCHEME = /^(http|mongodb|redis|amqp|ws)$/;
/** Pools of crypto miners, IRC and Tor. */
const BAD_PORTS: Record<number, string> = { 3333: "mining pool", 4444: "mining pool or remote shell", 5555: "mining pool", 7777: "mining pool", 14433: "mining pool", 14444: "mining pool", 45700: "mining pool", 6667: "IRC", 6697: "IRC", 9001: "Tor", 9050: "Tor" };
const OWNER = { azure: /\.(windows\.net|azure\.com|azure\.net|azurecr\.io)$/, aws: /\.(amazonaws\.com|on\.aws)$/, gcp: /\.googleapis\.com$/ };
const tail = (ip: string) => /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(ip);
const label = (port: number) => PORTS[port]?.name || (port === 443 ? "HTTPS" : port === 80 ? "HTTP" : `port ${port}`);

export async function auditFlows(input: FlowInput): Promise<AreaResult & { routes: Route[] }> {
  const area = emptyArea();
  const add = (draft: Omit<Draft, "source">) => area.findings.push(finding({ source: "server", ...draft }));
  const owner = new Map(input.places.flatMap((place) => place.addresses.map((ip) => [ip, place] as const)));
  const placeOf = new Map(input.places.map((place) => [place.id, place]));
  const routes = new Map<string, Route>();
  const via = (ip: string): Route["path"] => (tail(ip) ? "tailscale" : isPublicIp(ip) ? "internet" : "private");
  const put = (route: Route) => {
    const key = `${route.from}|${route.to}|${route.port}|${route.path}`;
    const old = routes.get(key);
    if (!old) routes.set(key, route);
    else routes.set(key, { ...old, seen: old.seen === "open now" ? old.seen : route.seen, crypt: old.crypt === "unknown" ? route.crypt : old.crypt });
  };
  const serviceOf = (host: string) => input.services.find((item) => host.toLowerCase().startsWith(item.host.toLowerCase()) && OWNER[item.source].test(host.toLowerCase()));
  const outside = new Map<string, Map<number, Set<string>>>();
  const strangers = new Map<string, Set<string>>();
  const odd: string[] = [];

  for (const server of input.opened) {
    const mine = new Set([...(placeOf.get(server.machine)?.addresses || []), ...server.names.map((item) => item.ip)]);
    // The gateway of a Docker network is this server itself.
    const own = (ip: string) => mine.has(ip) || server.names.some((item) => item.ip.split(".").slice(0, 2).join(".") === ip.split(".").slice(0, 2).join(".") && /^172\.|^192\.168\./.test(ip));
    for (const flow of server.flows) {
      if (own(flow.remote)) continue;
      const other = owner.get(flow.remote);
      const crypt: Route["crypt"] = flow.port === 443 || flow.port === 22 ? "encrypted" : PLAIN_PORT.has(flow.port) ? "plain" : "unknown";
      if (other && other.id !== server.machine) {
        const [from, to] = flow.way === "out" ? [server.machine, other.id] : [other.id, server.machine];
        put({ from, to, kind: "machine", port: flow.port, what: label(flow.port), path: via(flow.remote), crypt, seen: "open now" });
      } else if (!other && flow.way === "in" && isPrivateIp(flow.remote) && PORTS[flow.port]?.kind === "data") strangers.set(server.machine, (strangers.get(server.machine) || new Set()).add(`${flow.remote} on ${label(flow.port)}`));
      else if (!other && flow.way === "out" && isPublicIp(flow.remote)) {
        const ports = outside.get(server.machine) || new Map<number, Set<string>>();
        ports.set(flow.port, (ports.get(flow.port) || new Set()).add(flow.remote));
        outside.set(server.machine, ports);
        if (BAD_PORTS[flow.port]) odd.push(`${server.machine}: ${flow.process || (flow.by === "host" ? "a program" : flow.by)} to ${flow.remote}:${flow.port} (${BAD_PORTS[flow.port]})`);
      }
    }
  }

  // What the settings say, also for connections that are closed right now ---------------------------------------
  const asked = new Map<string, Promise<string[]>>();
  const lost: string[] = [];
  const naked: string[] = [];
  const keys = new Map<string, Set<string>>();
  for (const server of input.opened) {
    for (const link of server.links) {
      const crypt: Route["crypt"] = link.tls === "tls" ? "encrypted" : link.tls === "plain" && PLAIN_SCHEME.test(link.scheme) ? "plain" : "unknown";
      const service = serviceOf(link.host);
      if (service) {
        put({ from: server.machine, to: service.name, kind: service.kind, port: link.port || 443, what: `${link.by}: ${link.name}`, path: "cloud service", crypt, seen: "in settings" });
        if (link.scheme === "storage key") keys.set(service.name, (keys.get(service.name) || new Set()).add(`${link.by} on ${server.machine}`));
        continue;
      }
      if (!/\./.test(link.host) || /^(127\.|localhost)|\.(local|internal|svc)$|host\.docker\.internal/.test(link.host)) continue; // Another container on the same server.
      const isIp = /^\d+(\.\d+){3}$/.test(link.host);
      if (!isIp && !asked.has(link.host) && asked.size < 150) asked.set(link.host, input.resolve ? input.resolve(link.host).catch(() => []) : Promise.resolve([]));
      const ips = isIp ? [link.host] : (await asked.get(link.host)) || [];
      const hit = ips.find((ip) => owner.has(ip));
      if (hit) {
        const to = owner.get(hit)!;
        if (to.id === server.machine) continue;
        put({ from: server.machine, to: to.id, kind: "machine", port: link.port || (crypt === "encrypted" ? 443 : 80), what: `${link.by}: ${link.name}`, path: via(hit), crypt, seen: "in settings" });
      } else if (isIp && isPrivateIp(link.host) && !server.names.some((item) => item.ip === link.host)) lost.push(`${link.by} on ${server.machine}: ${link.name} to ${link.host}`);
      else if (crypt === "plain" && ips.some(isPublicIp)) naked.push(`${link.by} on ${server.machine}: ${link.name} to ${link.host} (${link.scheme})`);
    }
  }
  const all = [...routes.values()].sort((a, b) => a.from.localeCompare(b.from) || a.to.localeCompare(b.to) || a.port - b.port);
  const line = (route: Route) => `${route.from} to ${route.to}, ${route.what}${PORTS[route.port] && !route.what.startsWith(PORTS[route.port].name) ? ` (${PORTS[route.port].name})` : ""}`;

  // Findings --------------------------------------------------------------------------------------------------
  const open = all.filter((route) => route.kind === "machine" && route.path === "internet");
  if (open.length) add({ rule: "own-traffic-outside", severity: open.some((route) => route.crypt === "plain" || PORTS[route.port]?.kind === "data") ? "high" : "medium", area: "Communication", target: "Between your servers", title: "Your own servers talk to each other over the internet", evidence: `${some(open.map(line), 10)}.`, risk: "The ports have to stay open to the outside for this, and others can listen on the way.", solution: ["Use the private address in the app's settings when both servers are in one cloud network, or the Tailscale address when they are not.", "Then close the port for the internet."], effect: "The app has to be restarted with the new address. Test it before you close the port." });
  const bare = all.filter((route) => route.kind === "machine" && route.crypt === "plain" && route.path === "private");
  if (bare.length) add({ rule: "plain-inside", severity: "low", area: "Communication", target: "Between your servers", title: "Servers send data to each other without encryption", evidence: `${some(bare.map(line), 10)}.`, risk: "Whoever breaks into one server in the network may read passwords and data of the others.", solution: ["Turn on TLS for the databases first.", "Or send this traffic over Tailscale, which encrypts it."], effect: "Both sides have to change at the same moment." });
  if (naked.length) add({ rule: "plain-outside", severity: "high", area: "Communication", target: "From your servers to the internet", title: "Apps send data over the internet without encryption", evidence: `${some([...new Set(naked)], 8)}.`, risk: "Passwords and data can be read by anybody on the way.", solution: ["Use the encrypted form of each address, such as https, rediss, or tls=true.", "Change the passwords that travelled this way."], effect: "The apps have to be restarted." });
  const mixed = all.filter((route) => {
    const [a, b] = [placeOf.get(route.from)?.env, placeOf.get(route.to)?.env];
    return a && b && a !== b && [a, b].includes("prod") && PORTS[route.port];
  });
  if (mixed.length) add({ rule: "test-to-prod", severity: "medium", area: "Communication", target: "Between test and production", title: "Test and production machines are connected", evidence: `${some(mixed.map(line), 10)}.`, risk: "Test servers are less guarded. A break-in there then reaches the production data.", solution: ["Give the test systems their own database.", "Block test addresses in the firewall of the production database."], effect: "Tests that use production data stop working.", sure: false });
  if (odd.length) add({ rule: "bad-outbound", severity: "high", area: "Attack signs", target: "From your servers to the internet", title: "A server is connected to a port that miners and attackers use", evidence: `${some([...new Set(odd)], 8)}.`, risk: "This can be a crypto miner or somebody's remote control. A few real programs use these ports too.", solution: ["Find the program behind the connection.", "If nobody knows it, cut the server off and treat it as broken into."], commands: ["sudo ss -tnp state established"], sure: false });
  for (const [machine, list] of strangers) add({ rule: "unknown-neighbour", severity: "medium", area: "Communication", target: machine, title: `Unknown machines use a database on ${machine}`, evidence: `${some([...list], 8)}. These private addresses belong to no machine the agent knows.`, risk: "It may be a forgotten server, or somebody who is already inside the network.", solution: ["Find out what has these addresses in the cloud's network view.", "Allow only the servers you know in the database's firewall."], sure: false });
  if (lost.length) add({ rule: "dead-address", severity: "low", area: "Communication", target: "App settings", title: "Apps are set up with private addresses that belong to no known machine", evidence: `${some([...new Set(lost)], 8)}.`, risk: "The next machine that gets the address receives the app's password.", solution: ["Check each one. Remove the setting or correct the address."], sure: false });
  for (const [name, users] of keys) add({ rule: "storage-key-used", severity: "low", area: "Access", target: name, title: `Apps open the storage account ${name} with its master key`, evidence: `${some([...users], 8)}.`, risk: "Whoever gets into one of these containers can read, change and delete everything in the account.", solution: ["Give each server a managed identity with rights on its own containers.", "Then turn key access off for the account."], effect: "Every app that still uses the key loses access." });

  // Which neighbours may reach a database, and which ones do
  for (const box of input.inner) {
    const server = input.opened.find((item) => placeOf.get(item.machine)?.addresses.includes(box.privateIp));
    const near = new Set(input.inner.filter((item) => item.network === box.network && item.machine !== box.machine).map((item) => item.machine));
    if (!server || near.size < 2) continue;
    const ports = [...new Set(server.listening.filter((row) => !/^(127\.|::1$)/.test(row.address) && PORTS[row.port]?.kind === "data" && box.open.some(([from, to]) => row.port >= from && row.port <= to)).map((row) => row.port))];
    if (!ports.length) continue;
    const users = [...new Set(all.filter((route) => route.to === server.machine && ports.includes(route.port)).map((route) => route.from))];
    add({ rule: "db-all-neighbours", severity: "medium", area: "Network", target: server.machine, title: `Every server in the network can reach ${some(ports.map((port) => PORTS[port].name))} on ${server.machine}`, evidence: `${near.size} neighbours may connect to ${ports.length === 1 ? "port" : "ports"} ${ports.join(", ")}. ${users.length ? `Seen using it: ${some(users)}.` : "None was seen using it while the audit ran."}`, risk: "One hacked website server is enough to get to the database.", solution: ["Allow the port only from the servers that use it.", "Then deny it for the rest of the virtual network."], commands: [`az network nsg rule create -g <group> --nsg-name <firewall> -n db-apps --priority 200 --direction Inbound --access Allow --protocol Tcp --source-address-prefixes <app addresses> --destination-port-ranges ${ports.join(" ")}`, `az network nsg rule create -g <group> --nsg-name <firewall> -n db-others --priority 210 --direction Inbound --access Deny --protocol Tcp --source-address-prefixes VirtualNetwork --destination-port-ranges ${ports.join(" ")}`], effect: "A server you forget to list loses its database." });
  }
  const told = [...outside].map(([machine, ports]) => `${machine}: ${[...ports].sort((a, b) => b[1].size - a[1].size).slice(0, 5).map(([port, list]) => `${plural(list.size, "address", "addresses")} on ${label(port)}`).join(", ")}`);
  if (told.length) add({ rule: "outside-destinations", severity: "info", area: "Outside traffic", target: "From your servers to the internet", title: "Where your servers connect on the internet", evidence: `${some(told, 12)}.`, risk: "This is the list to start from when you limit outgoing traffic.", solution: ["Look for ports and servers you did not expect."] });
  if (all.length) area.checked.push(`${plural(all.length, "connection")} between your machines, storage and databases`);
  return { ...area, routes: all };
}
