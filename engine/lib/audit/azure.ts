/** Azure: public addresses, firewall rules, storage, vaults, databases, registries, access, and Azure's own security alerts. Reads only. */
import { pool, type ArmReader, type Read } from "../azure/arm";
import { auditAzureMore } from "./azure-more";
import { ALLOW, emptyArea, finding, inCidr, plural, some, type AreaResult, type Exposure, type FixStep, type Inner, type Known, type Service } from "./types";

export type Item = { id?: string; name?: string; location?: string; kind?: string; sku?: { name?: string }; tags?: Record<string, string>; properties?: Record<string, unknown> };
export type Ref = { id?: string };
type Rule = {
  name?: string;
  properties?: {
    priority?: number;
    direction?: string;
    access?: string;
    protocol?: string;
    sourceAddressPrefix?: string;
    sourceAddressPrefixes?: string[];
    destinationAddressPrefix?: string;
    destinationAddressPrefixes?: string[];
    destinationPortRange?: string;
    destinationPortRanges?: string[];
  };
};
export type Nsg = Ref & { name?: string; properties?: { securityRules?: Rule[]; defaultSecurityRules?: Rule[]; networkInterfaces?: Ref[]; subnets?: Ref[] } };

export const key = (ref?: Ref) => (ref?.id || "").toLowerCase();
export const groupOf = (id = "") => /\/resourceGroups\/([^/]+)/i.exec(id)?.[1] || "";
export const nameOf = (id = "") => id.split("/").pop() || "";
const safe = (text: string) => /^[A-Za-z0-9_.()-]+$/.test(text);

const ANYONE = new Set(["*", "0.0.0.0/0", "internet", "any", "::/0"]);

function toRange(text: string): [number, number] | null {
  if (text === "*") return [0, 65535];
  const [from, to = from] = text.split("-").map(Number);
  return Number.isInteger(from) && Number.isInteger(to) ? [from, to] : null;
}

type Decided = { open: [number, number][]; rules: Rule[] };

/** The TCP ports a firewall lets the whole internet reach, rule by rule in the order Azure uses. */
export function openPorts(nsg: Nsg, privateIp = "", protocol: "tcp" | "udp" = "tcp", from: "internet" | "neighbours" = "internet"): Decided {
  const everyone = from === "internet" ? ANYONE : new Set([...ANYONE, "virtualnetwork"]);
  const rules = [...(nsg.properties?.securityRules || []), ...(nsg.properties?.defaultSecurityRules || [])]
    .filter((rule) => /inbound/i.test(rule.properties?.direction || "") && ["*", protocol].includes((rule.properties?.protocol || "*").toLowerCase()))
    .sort((a, b) => (a.properties?.priority ?? 65535) - (b.properties?.priority ?? 65535));
  const denied: [number, number][] = [];
  const open: [number, number][] = [];
  const used: Rule[] = [];
  for (const rule of rules) {
    const p = rule.properties || {};
    const sources = [p.sourceAddressPrefix || "", ...(p.sourceAddressPrefixes || [])].filter(Boolean).map((item) => item.toLowerCase());
    // 0.0.0.0/1 and 128.0.0.0/1 together are everybody too, written so that it does not look like it.
    const anyone = sources.some((item) => everyone.has(item)) || (sources.includes("0.0.0.0/1") && sources.includes("128.0.0.0/1"));
    if (!anyone) continue;
    const targets = [p.destinationAddressPrefix || "", ...(p.destinationAddressPrefixes || [])].filter(Boolean);
    if (privateIp && targets.length && !targets.some((item) => /^(\*|any|virtualnetwork)$/i.test(item) || inCidr(privateIp, item))) continue;
    const ranges = [p.destinationPortRange || "", ...(p.destinationPortRanges || [])].filter(Boolean).map(toRange).filter((item): item is [number, number] => Boolean(item));
    if (/deny/i.test(p.access || "")) {
      denied.push(...ranges);
      continue;
    }
    const left = ranges.flatMap((range) => minus(range, denied));
    if (left.length) {
      open.push(...left);
      used.push(rule);
    }
  }
  return { open: merge(open), rules: used };
}

function minus(range: [number, number], cuts: [number, number][]): [number, number][] {
  let parts: [number, number][] = [range];
  for (const [from, to] of cuts) {
    parts = parts.flatMap(([a, b]) => (to < a || from > b ? [[a, b] as [number, number]] : ([[a, from - 1], [to + 1, b]] as [number, number][]).filter(([x, y]) => x <= y)));
  }
  return parts;
}

export function merge(ranges: [number, number][]): [number, number][] {
  const out: [number, number][] = [];
  for (const [from, to] of [...ranges].sort((a, b) => a[0] - b[0])) {
    const last = out[out.length - 1];
    if (last && from <= last[1] + 1) last[1] = Math.max(last[1], to);
    else out.push([from, to]);
  }
  return out;
}

const both = (a: [number, number][], b: [number, number][]) => merge(a.flatMap(([x, y]) => b.map(([p, q]) => [Math.max(x, p), Math.min(y, q)] as [number, number])).filter(([x, y]) => x <= y));

/** Two free priorities above the rule that opens the ports: one for the addresses that stay, one for the block. */
export function freePriorities(nsg: Nsg, opened: Rule[]): [number, number] | null {
  const taken = new Set((nsg.properties?.securityRules || []).filter((rule) => /inbound/i.test(rule.properties?.direction || "")).map((rule) => rule.properties?.priority ?? 0));
  const first = Math.min(...opened.map((rule) => rule.properties?.priority ?? 65000), 4097);
  const free: number[] = [];
  for (let at = first - 1; at >= 100 && free.length < 2; at -= 1) if (!taken.has(at)) free.push(at);
  return free.length === 2 ? [free[1], free[0]] : null;
}

function nsgSteps(nsg: Nsg, opened: Rule[], ports: number[], keepSome: boolean): FixStep[] | null {
  const group = groupOf(nsg.id);
  const name = nsg.name || nameOf(nsg.id);
  const priorities = freePriorities(nsg, opened);
  if (!priorities || !ports.length || !safe(group) || !safe(name)) return null;
  const tag = ports.length > 2 ? `${ports[0]}-and-${ports.length - 1}-more` : ports.join("-");
  const rule = (verb: "allow" | "deny", priority: number, from: string) =>
    `az network nsg rule create -g ${group} --nsg-name ${name} -n audit-${verb}-${tag} --priority ${priority} --direction Inbound --access ${verb === "allow" ? "Allow" : "Deny"} --protocol Tcp --source-address-prefixes ${from} --source-port-ranges '*' --destination-address-prefixes '*' --destination-port-ranges ${ports.join(" ")}`;
  return [
    ...(keepSome ? [{ tool: "az.call" as const, args: { command: rule("allow", priorities[0], ALLOW) } }] : []),
    { tool: "az.call", args: { command: rule("deny", priorities[1], "Internet") } },
  ];
}

const update = (command: string, undo: string): FixStep => ({ tool: "az.call", args: { command, undo } });

export type Zone = { zone: string; /** The name servers this account gave the zone. */ servers?: string[]; records: { name: string; type: string; values: string[] }[] };
export type CloudAudit = { area: AreaResult; exposures: Exposure[]; known: Known; zones: Zone[]; inner: Inner[]; services: Service[] };

export type Lister = <T extends Ref = Item>(what: string, path: string) => Promise<T[] | null>;

/** Every subscription the server's logins can see, the configured one first. */
export async function auditAzure(arm: ArmReader): Promise<CloudAudit> {
  if (!arm.identities.length) return auditSubscription(arm, arm.subscription);
  const listed = await arm.list<{ id?: string; subscriptionId?: string; displayName?: string; state?: string }>("/subscriptions?api-version=2022-12-01");
  const others = (listed.ok ? listed.data : []).filter((item) => item.subscriptionId && item.subscriptionId.toLowerCase() !== arm.subscription.toLowerCase() && /enabled|warned/i.test(item.state || "enabled"));
  const all: CloudAudit = { area: emptyArea(), exposures: [], known: { ips: new Set(), complete: true }, zones: [], inner: [], services: [] };
  const wanted = [...(arm.subscription || !others.length ? [{ id: arm.subscription, name: "" }] : []), ...others.slice(0, 20).map((item) => ({ id: item.subscriptionId!, name: item.displayName || item.subscriptionId! }))];
  for (const { id, name } of wanted) {
    const one = await auditSubscription(arm, id);
    if (name) inSubscription(one, id, name);
    all.area.findings.push(...one.area.findings);
    all.area.checked.push(...one.area.checked.map((line) => (name ? `${line} in ${name}` : line)));
    all.area.missing.push(...one.area.missing.map((line) => (name ? `${name}: ${line}` : line)));
    all.area.coverage.push(...one.area.coverage.map((row) => (name ? { ...row, note: [row.note, name].filter(Boolean).join(" ") } : row)));
    all.exposures.push(...one.exposures);
    all.inner.push(...one.inner);
    all.services.push(...one.services);
    all.zones.push(...one.zones);
    for (const ip of one.known.ips) all.known.ips.add(ip);
    all.known.complete &&= one.known.complete;
  }
  return all;
}

/** The Azure CLI works in one subscription. A command for another one has to name it. */
function inSubscription(one: CloudAudit, id: string, name: string) {
  const named = (command: string) => (/^az /.test(command) && !/ --subscription /.test(command) ? `${command} --subscription ${id}` : command);
  const steps = (list: FixStep[] | null) => list?.map((step) => ({ ...step, args: Object.fromEntries(Object.entries(step.args).map(([key, value]) => [key, named(value)])) })) ?? null;
  one.area.findings = one.area.findings.map((item) => ({ ...item, evidence: `${item.evidence} Subscription: ${name}.`, commands: item.commands?.map(named), fix: steps(item.fix || null) || undefined }));
  one.exposures = one.exposures.map((item) => ({ ...item, close: (ports, keepSome) => steps(item.close(ports, keepSome)), byHand: (ports) => item.byHand(ports).map(named) }));
}

async function auditSubscription(arm: ArmReader, subscription: string): Promise<CloudAudit> {
  const area = emptyArea();
  const known: Known = { ips: new Set(), complete: false };
  const exposures: Exposure[] = [];
  const zones: Zone[] = [];
  const inner: Inner[] = [];
  const services: Service[] = [];
  if (!arm.identities.length || !subscription) {
    area.missing.push(!arm.identities.length ? "Azure was not checked: the server could not sign in to Azure." : "Azure was not checked: AZURE_SUBSCRIPTION_ID is not set.");
    area.coverage.push({ source: "azure", part: "Azure subscription", count: 0, state: "not checked", note: "no sign-in" });
    return { area, exposures, known, zones, inner, services };
  }
  const root = `/subscriptions/${subscription}`;
  const add = (draft: Omit<Parameters<typeof finding>[0], "source">) => area.findings.push(finding({ source: "azure", ...draft }));
  const refused: string[] = [];
  const list: Lister = async <T extends Ref = Item>(what: string, path: string): Promise<T[] | null> => {
    const read: Read<T[]> = await arm.list<T>(`${root}/providers/${path}`);
    if (read.ok) return read.data;
    // A provider nobody ever used in this subscription answers 404 or 409. That is "none", not a gap.
    if ([404, 409].includes(read.status) && !/access/i.test(read.error)) return [];
    refused.push(`${what} (${read.error})`);
    return null;
  };

  const [vms, nics, ips, nsgs, vnets, storage, vaults, sql, postgres, mysql, cosmos, redis, registries, sites, clusters, disks, dns, roles, alerts, advice, exported, balancers] = await Promise.all([
    list("virtual machines", "Microsoft.Compute/virtualMachines?api-version=2024-07-01"),
    list("network cards", "Microsoft.Network/networkInterfaces?api-version=2023-05-01"),
    list("public IPs", "Microsoft.Network/publicIPAddresses?api-version=2023-05-01"),
    list<Nsg>("firewall rules", "Microsoft.Network/networkSecurityGroups?api-version=2023-05-01"),
    list("networks", "Microsoft.Network/virtualNetworks?api-version=2023-05-01"),
    list("storage accounts", "Microsoft.Storage/storageAccounts?api-version=2023-01-01"),
    list("key vaults", "Microsoft.KeyVault/vaults?api-version=2023-07-01"),
    list("SQL servers", "Microsoft.Sql/servers?api-version=2021-11-01"),
    list("PostgreSQL servers", "Microsoft.DBforPostgreSQL/flexibleServers?api-version=2022-12-01"),
    list("MySQL servers", "Microsoft.DBforMySQL/flexibleServers?api-version=2021-05-01"),
    list("Cosmos DB accounts", "Microsoft.DocumentDB/databaseAccounts?api-version=2023-04-15"),
    list("Redis caches", "Microsoft.Cache/redis?api-version=2023-08-01"),
    list("container registries", "Microsoft.ContainerRegistry/registries?api-version=2023-07-01"),
    list("web apps", "Microsoft.Web/sites?api-version=2022-03-01"),
    list("Kubernetes clusters", "Microsoft.ContainerService/managedClusters?api-version=2023-08-01"),
    list("disks", "Microsoft.Compute/disks?api-version=2023-04-02"),
    list("DNS zones", "Microsoft.Network/dnszones?api-version=2018-05-01"),
    list("role assignments", "Microsoft.Authorization/roleAssignments?api-version=2022-04-01"),
    list("security alerts", "Microsoft.Security/alerts?api-version=2022-01-01"),
    list("Defender recommendations", "Microsoft.Security/assessments?api-version=2020-01-01"),
    list("activity log export", "Microsoft.Insights/diagnosticSettings?api-version=2021-05-01-preview"),
    list("load balancers", "Microsoft.Network/loadBalancers?api-version=2023-05-01"),
  ]);
  const text = (item: Item, name: string) => String((item.properties || {})[name] ?? "");

  // Public addresses and who holds them --------------------------------------------------------------------
  for (const ip of ips || []) if (text(ip, "ipAddress")) known.ips.add(text(ip, "ipAddress"));
  known.complete = Boolean(ips);
  const nsgById = new Map((nsgs || []).map((item) => [key(item), item]));
  const ipById = new Map((ips || []).map((item) => [key(item), item]));
  const subnetNsg = new Map((vnets || []).flatMap((net) => ((net.properties?.subnets as Item[]) || []).map((subnet) => [key(subnet), nsgById.get(key(subnet.properties?.networkSecurityGroup as Ref))] as const)));
  const nicById = new Map((nics || []).map((item) => [key(item), item]));
  const vmOfNic = new Map((vms || []).flatMap((vm) => (((vm.properties?.networkProfile as { networkInterfaces?: Ref[] })?.networkInterfaces || []).map((nic) => [key(nic), vm.name || ""] as const))));
  const shares = (nsg: Nsg) => {
    const direct = (nsg.properties?.networkInterfaces || []).map((nic) => vmOfNic.get(key(nic)) || nameOf(nic.id));
    const inSubnets = new Set((nsg.properties?.subnets || []).map((subnet) => key(subnet)));
    const through = (nics || []).filter((nic) => ((nic.properties?.ipConfigurations as Item[]) || []).some((conf) => inSubnets.has(key(conf.properties?.subnet as Ref)))).map((nic) => vmOfNic.get(key(nic)) || nic.name || "");
    return [...new Set([...direct, ...through])].filter(Boolean);
  };
  let publicVms = 0;
  const unguarded: string[] = [];
  for (const vm of vms || []) {
    for (const ref of (vm.properties?.networkProfile as { networkInterfaces?: Ref[] })?.networkInterfaces || []) {
      const nic = nicById.get(key(ref));
      for (const conf of (nic?.properties?.ipConfigurations as Item[]) || []) {
        const address = ipById.get(key(conf.properties?.publicIPAddress as Ref));
        const ip = address ? text(address, "ipAddress") : "";
        const privateIp = String(conf.properties?.privateIPAddress || "");
        const guards = [nsgById.get(key(nic?.properties?.networkSecurityGroup as Ref)), subnetNsg.get(key(conf.properties?.subnet as Ref))].filter((item): item is Nsg => Boolean(item));
        if (nsgs && nic && privateIp) {
          const subnet = key(conf.properties?.subnet as Ref);
          const near = guards.map((guard) => openPorts(guard, privateIp, "tcp", "neighbours").open);
          inner.push({ machine: vm.name || "", privateIp, network: subnet.split("/subnets/")[0], open: near.length ? near.reduce(both) : [[0, 65535]] });
          if (!guards.length) unguarded.push(vm.name || "");
        }
        if (!ip || !nic) continue;
        publicVms += 1;
        if (!nsgs) continue; // Without the rules nothing can be said about them.
        const decided = guards.map((guard) => ({ guard, ...openPorts(guard, privateIp) }));
        // A Standard address without a firewall is closed. A Basic one is open to everybody.
        const open: [number, number][] = decided.length ? decided.map((item) => item.open).reduce(both) : /standard/i.test(address?.sku?.name || "") ? [] : [[0, 65535]];
        const udp: [number, number][] = decided.length ? guards.map((guard) => openPorts(guard, privateIp, "udp").open).reduce(both) : open;
        if (!open.length && !udp.length) continue;
        // Closing one of the firewalls is enough: a connection has to pass both.
        const at = [...decided].sort((a, b) => shares(a.guard).length - shares(b.guard).length)[0];
        exposures.push({
          source: "azure",
          machine: vm.name || "",
          ip,
          open,
          udp,
          rules: decided.length ? decided.flatMap((item) => item.rules.map((rule) => `rule ${rule.name} in ${item.guard.name} allows any source`)) : ["there is no firewall (NSG) on this address"],
          shared: at ? shares(at.guard) : [vm.name || ""],
          close: (ports, keepSome) => (at ? nsgSteps(at.guard, at.rules, ports, keepSome) : null),
          byHand: (ports) =>
            at
              ? nsgSteps(at.guard, at.rules, ports, false)?.map((step) => step.args.command) || [`az network nsg rule list -g ${groupOf(at.guard.id)} --nsg-name ${at.guard.name} -o table`]
              : [`az network nsg create -g ${groupOf(vm.id)} -n ${vm.name}-nsg`, `az network nic update -g ${groupOf(nic.id)} -n ${nic.name} --network-security-group ${vm.name}-nsg`],
        });
      }
    }
  }
  if (vms && ips) area.checked.push(`${plural(vms.length, "Azure VM")} (${publicVms} with a public address), ${plural(ips.length, "public IP")}, ${plural(nsgs?.length || 0, "network security group")}${balancers?.length ? `, ${plural(balancers.length, "load balancer")}` : ""}`);
  for (const ip of ips || []) {
    if (ip.properties?.ipConfiguration || ip.properties?.natGateway || !text(ip, "ipAddress")) continue;
    add({ rule: "unused-ip", severity: "low", area: "Exposure", target: ip.name || "", title: `The public IP ${text(ip, "ipAddress")} is attached to nothing`, evidence: `${ip.name} in ${groupOf(ip.id)} has no network card or load balancer.`, risk: "It costs money, and the next machine it is attached to is public at once.", solution: ["Check that no DNS record points at it.", "Delete it."], commands: [`az network public-ip delete -g ${groupOf(ip.id)} -n ${ip.name}`], effect: "The address cannot be got back after it is deleted." });
  }

  // Storage ---------------------------------------------------------------------------------------------------
  const anonymous = await pool(storage || [], 6, async (account) => {
    const base = `${account.id}/blobServices/default`;
    const [containers, service] = await Promise.all([arm.list<Item>(`${base}/containers?api-version=2023-01-01`), arm.get<Item>(`${base}?api-version=2023-01-01`)]);
    return { containers: containers.ok ? containers.data.filter((item) => /^(blob|container)$/i.test(text(item, "publicAccess"))) : null, service: service.ok ? service.data : null };
  });
  (storage || []).forEach((account, at) => {
    const name = account.name || "";
    const group = groupOf(account.id);
    const ref = `-g ${group} -n ${name}`;
    const p = account.properties || {};
    const open = anonymous[at].containers || [];
    // Azure left the setting out on old accounts, and then it means allowed.
    const allowed = p.allowBlobPublicAccess !== false;
    if (allowed && open.length) {
      add({ rule: "public-blobs", severity: "critical", area: "Data leak", target: name, title: `Anyone can read files in the storage account ${name}`, evidence: `Public containers: ${some(open.map((item) => `${item.name} (${/container/i.test(text(item, "publicAccess")) ? "can be listed too" : "read by address"})`))}.`, risk: "Everything in these containers can be downloaded without signing in, and search tools index such containers.", solution: ["Check whether a website uses these files. If so, move only those files to their own account.", "Turn off anonymous access for the whole account.", "Give apps access with a managed identity or a short-lived link."], fix: [update(`az storage account update ${ref} --allow-blob-public-access false`, `az storage account update ${ref} --allow-blob-public-access true`)], effect: "Pages or apps that load these files without signing in stop showing them." });
    } else if (allowed) {
      add({ rule: "public-blobs-allowed", severity: "medium", area: "Data leak", target: name, title: `${name} allows its containers to be made public`, evidence: "Anonymous access is allowed on the account. No container is public now.", risk: "One wrong click makes a container readable by everyone.", solution: ["Turn off anonymous access for the account."], fix: [update(`az storage account update ${ref} --allow-blob-public-access false`, `az storage account update ${ref} --allow-blob-public-access true`)], effect: "Nothing that works today changes, because no container is public." });
    }
    const rules = (p.networkAcls || {}) as { defaultAction?: string };
    if (!/disabled/i.test(String(p.publicNetworkAccess || "")) && !/deny/i.test(rules.defaultAction || "")) {
      add({ rule: "storage-any-network", severity: "medium", area: "Exposure", target: name, title: `${name} accepts connections from every network`, evidence: "Its firewall allows all networks. A key or a signed link is still needed.", risk: "A leaked key works from anywhere in the world.", solution: ["Find out which servers and people use it.", "Allow only those networks, or add a private endpoint, and then set the default to deny."], commands: [`az storage account network-rule add -g ${group} --account-name ${name} --ip-address <address>`, `az storage account update ${ref} --default-action Deny`], effect: "Every app whose network is not on the list loses access." });
    }
    const weak = [p.supportsHttpsTrafficOnly === false ? "it accepts plain HTTP" : "", !/TLS1_[23]/.test(String(p.minimumTlsVersion || "")) ? "it accepts TLS versions older than 1.2" : ""].filter(Boolean);
    if (weak.length) {
      const was = [p.supportsHttpsTrafficOnly === false ? "--https-only false" : "", /^TLS1_[01]$/.test(String(p.minimumTlsVersion || "")) ? `--min-tls-version ${p.minimumTlsVersion}` : "--min-tls-version TLS1_0"].filter(Boolean).join(" ");
      add({ rule: "storage-tls", severity: p.supportsHttpsTrafficOnly === false ? "medium" : "low", area: "Configuration", target: name, title: `${name} allows weak encryption`, evidence: `${weak.join(" and ")}.`, risk: "Files and keys can be read on the way.", solution: ["Require HTTPS and TLS 1.2."], fix: [update(`az storage account update ${ref} --https-only true --min-tls-version TLS1_2`, `az storage account update ${ref} ${was}`)], effect: "Very old clients that cannot use TLS 1.2 stop working." });
    }
    const kept = anonymous[at].service?.properties?.deleteRetentionPolicy as { enabled?: boolean } | undefined;
    if (anonymous[at].service && !kept?.enabled) {
      add({ rule: "storage-soft-delete", severity: "low", area: "Configuration", target: name, title: `Deleted files in ${name} cannot be brought back`, evidence: "Soft delete is off for blobs.", risk: "A mistake or an attacker with a key can delete the data for good.", solution: ["Turn on soft delete for 14 days."], fix: [update(`az storage account blob-service-properties update -g ${group} --account-name ${name} --enable-delete-retention true --delete-retention-days 14`, `az storage account blob-service-properties update -g ${group} --account-name ${name} --enable-delete-retention false`)], effect: "Deleted files are billed for 14 more days." });
    }
    if (!anonymous[at].containers) refused.push(`the containers of ${name}`);
  });
  if (storage) area.checked.push(plural(storage.length, "storage account"));

  // Vaults ----------------------------------------------------------------------------------------------------
  for (const vault of vaults || []) {
    const p = vault.properties || {};
    const ref = `-g ${groupOf(vault.id)} -n ${vault.name}`;
    const acl = (p.networkAcls || {}) as { defaultAction?: string };
    if (!/disabled/i.test(String(p.publicNetworkAccess || "")) && !/deny/i.test(acl.defaultAction || "")) add({ rule: "vault-any-network", severity: "medium", area: "Exposure", target: vault.name || "", title: `The key vault ${vault.name} accepts connections from every network`, evidence: "Its firewall allows all networks. A sign-in with rights is still needed.", risk: "This vault holds your passwords. A leaked app login can read them from anywhere.", solution: ["List the servers that read it, this agent's server included.", "Allow those addresses, then set the default to deny."], commands: [`az keyvault network-rule add ${ref} --ip-address <address>`, `az keyvault update ${ref} --default-action Deny`], effect: "Every server that is not on the list can no longer read its passwords, also this agent." });
    if (p.enablePurgeProtection !== true) add({ rule: "vault-purge", severity: "low", area: "Configuration", target: vault.name || "", title: `Secrets in ${vault.name} can be deleted for good`, evidence: "Purge protection is off.", risk: "Someone with rights can wipe every secret, and nothing brings them back.", solution: ["Turn on purge protection."], fix: [{ tool: "az.call", args: { command: `az keyvault update ${ref} --enable-purge-protection true` } }], effect: "This cannot be turned off again. Deleted secrets stay recoverable until their retention ends." });
  }
  if (vaults) area.checked.push(plural(vaults.length, "key vault"));

  // Databases -------------------------------------------------------------------------------------------------
  const servers = [
    ...(sql || []).map((item) => ({ item, name: "SQL server", api: "2021-11-01", cli: "sql server" })),
    ...(postgres || []).map((item) => ({ item, name: "PostgreSQL server", api: "2022-12-01", cli: "postgres flexible-server" })),
    ...(mysql || []).map((item) => ({ item, name: "MySQL server", api: "2021-05-01", cli: "mysql flexible-server" })),
  ];
  await pool(servers, 6, async ({ item, name, api, cli }) => {
    const rules = await arm.list<Item>(`${item.id}/firewallRules?api-version=${api}`);
    if (!rules.ok) return void refused.push(`the firewall of ${item.name}`);
    const net = (item.properties?.network || {}) as { publicNetworkAccess?: string };
    if (/disabled/i.test(String(item.properties?.publicNetworkAccess || net.publicNetworkAccess || ""))) return;
    for (const rule of rules.data) {
      const [from, to] = [text(rule, "startIpAddress"), text(rule, "endIpAddress")];
      if (from === "0.0.0.0" && to === "0.0.0.0") {
        add({ rule: "db-azure-services", severity: "medium", area: "Exposure", target: item.name || "", title: `The ${name} ${item.name} lets in every Azure customer`, evidence: `The rule ${rule.name} allows all Azure services, also those of other companies.`, risk: "Anyone can rent an Azure server and try passwords on it.", solution: ["Allow only your own servers, or use a private endpoint.", "Remove this rule."], commands: [`az ${cli} firewall-rule delete -g ${groupOf(item.id)} ${cli === "sql server" ? `-s ${item.name} -n` : `-n ${item.name} --rule-name`} ${rule.name}`], effect: "Azure apps that rely on this rule lose the connection." });
      } else if (from.startsWith("0.") && to.startsWith("255.")) {
        add({ rule: "db-everyone", severity: "critical", area: "Exposure", target: item.name || "", title: `The ${name} ${item.name} is open to the internet`, evidence: `The rule ${rule.name} allows ${from} to ${to}.`, risk: "Anyone can try passwords on your database.", solution: ["Add rules for the addresses that need it.", "Remove this rule."], commands: [`az ${cli} firewall-rule delete -g ${groupOf(item.id)} ${cli === "sql server" ? `-s ${item.name} -n` : `-n ${item.name} --rule-name`} ${rule.name}`], effect: "Everything that connects from an address without its own rule is cut off." });
      }
    }
  });
  for (const account of cosmos || []) {
    const p = account.properties || {};
    if (/disabled/i.test(String(p.publicNetworkAccess || "")) || p.isVirtualNetworkFilterEnabled === true || ((p.ipRules as unknown[]) || []).length) continue;
    add({ rule: "cosmos-everyone", severity: "high", area: "Exposure", target: account.name || "", title: `The Cosmos DB account ${account.name} accepts connections from anywhere`, evidence: "It has no address or network filter. A key is still needed.", risk: "A leaked key gives the whole database from anywhere.", solution: ["Allow only the addresses of your apps."], commands: [`az cosmosdb update -g ${groupOf(account.id)} -n ${account.name} --ip-range-filter <address>,<address>`], effect: "Apps whose address is not on the list lose the connection." });
  }
  for (const cache of redis || []) {
    if (cache.properties?.enableNonSslPort === true) add({ rule: "redis-plain", severity: "high", area: "Configuration", target: cache.name || "", title: `The Redis cache ${cache.name} accepts unencrypted connections`, evidence: "Port 6379 without TLS is on.", risk: "The password and the data travel in the clear.", solution: ["Move the apps to port 6380 with TLS.", "Turn the plain port off."], commands: [`az redis update -g ${groupOf(cache.id)} -n ${cache.name} --set enableNonSslPort=false`], effect: "Apps that still use port 6379 lose the connection." });
  }
  const databases = servers.length + (cosmos?.length || 0) + (redis?.length || 0);
  if (sql || postgres || mysql || cosmos || redis) area.checked.push(plural(databases, "managed database"));

  // Registries, apps, clusters, disks ---------------------------------------------------------------------------
  for (const registry of registries || []) {
    const ref = `-g ${groupOf(registry.id)} -n ${registry.name}`;
    if (registry.properties?.anonymousPullEnabled === true) add({ rule: "acr-anonymous", severity: "critical", area: "Data leak", target: registry.name || "", title: `Anyone can download your images from ${registry.name}`, evidence: "Anonymous pull is on.", risk: "Images hold your source code and often passwords.", solution: ["Turn anonymous pull off."], fix: [update(`az acr update ${ref} --anonymous-pull-enabled false`, `az acr update ${ref} --anonymous-pull-enabled true`)], effect: "Machines that pull without signing in stop getting new images." });
    if (registry.properties?.adminUserEnabled === true) add({ rule: "acr-admin", severity: "medium", area: "Access", target: registry.name || "", title: `The registry ${registry.name} has its shared admin login on`, evidence: "The admin user is enabled. It is one password with full rights that everybody shares.", risk: "Whoever has that password can replace the images you deploy.", solution: ["Find what still signs in with it, such as Jenkins or docker login on the servers.", "Give each its own identity, then turn the admin user off."], commands: [`az acr update ${ref} --admin-enabled false`], effect: "Every pipeline or server that still uses this login can no longer push or pull." });
  }
  for (const site of sites || []) if (site.properties?.httpsOnly === false) add({ rule: "app-http", severity: "medium", area: "Configuration", target: site.name || "", title: `The app ${site.name} answers over plain HTTP`, evidence: "HTTPS only is off.", risk: "Passwords and sessions can be read on the way.", solution: ["Turn on HTTPS only."], fix: [update(`az webapp update -g ${groupOf(site.id)} -n ${site.name} --https-only true`, `az webapp update -g ${groupOf(site.id)} -n ${site.name} --https-only false`)], effect: "HTTP requests are sent on to HTTPS." });
  for (const cluster of clusters || []) {
    const api = (cluster.properties?.apiServerAccessProfile || {}) as { enablePrivateCluster?: boolean; authorizedIPRanges?: string[] };
    if (!api.enablePrivateCluster && !api.authorizedIPRanges?.length) add({ rule: "aks-open", severity: "high", area: "Exposure", target: cluster.name || "", title: `The Kubernetes API of ${cluster.name} is open to the internet`, evidence: "It is not private and has no list of allowed addresses.", risk: "A leaked kubeconfig works from anywhere.", solution: ["Allow only your office, VPN and pipeline addresses."], commands: [`az aks update -g ${groupOf(cluster.id)} -n ${cluster.name} --api-server-authorized-ip-ranges <address>/32`], effect: "kubectl and pipelines from other addresses stop working." });
  }
  const openDisks = (disks || []).filter((disk) => /allowall/i.test(text(disk, "networkAccessPolicy")) && /^(activesas|activesasfrozen)$/i.test(text(disk, "diskState")));
  for (const disk of openDisks) add({ rule: "disk-sas", severity: "high", area: "Data leak", target: disk.name || "", title: `The disk ${disk.name} can be downloaded with a link right now`, evidence: "An export link is active.", risk: "Whoever has the link can copy the whole disk.", solution: ["Revoke the link if nobody is exporting the disk."], fix: [{ tool: "az.call", args: { command: `az disk revoke-access -g ${groupOf(disk.id)} -n ${disk.name}` } }], effect: "A download that is running stops." });
  for (const [what, items] of [["container registry", registries], ["web app", sites], ["Kubernetes cluster", clusters], ["disk", disks]] as const) if (items?.length) area.checked.push(plural(items.length, what, what === "container registry" ? "container registries" : undefined));

  // Access ----------------------------------------------------------------------------------------------------
  if (roles) {
    const owner = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635";
    const contributor = "b24988ac-6180-42a0-ab88-20f7382dd24c";
    const whole = roles.filter((role) => new RegExp(`^${root}$`, "i").test(text(role, "scope")));
    const owners = whole.filter((role) => text(role, "roleDefinitionId").toLowerCase().endsWith(owner));
    const apps = whole.filter((role) => /serviceprincipal/i.test(text(role, "principalType")) && [owner, contributor].some((id) => text(role, "roleDefinitionId").toLowerCase().endsWith(id)));
    if (owners.length > 3) add({ rule: "many-owners", severity: "medium", area: "Access", target: "Azure subscription", title: `${owners.length} accounts own the whole subscription`, evidence: `Owner on the subscription: ${owners.length} (${plural(owners.filter((role) => /user/i.test(text(role, "principalType"))).length, "person", "people")}). Azure recommends three at most.`, risk: "One stolen owner account is enough to take or delete everything.", solution: ["Keep two or three owners, each with multi-factor sign-in.", "Give the others Reader or Contributor on the groups they work in."], commands: ["az role assignment list --role Owner --scope /subscriptions/<id> -o table"] });
    if (apps.length) add({ rule: "app-full-rights", severity: "medium", area: "Access", target: "Azure app logins", title: `${plural(apps.length, "app login")} can change the whole subscription`, evidence: `Owner or Contributor on the subscription: ${some(apps.map((role) => text(role, "principalId")))}.`, risk: "An app's secret is a password without a second factor. If it leaks, so does the subscription.", solution: ["Limit each app to the resource groups it works in.", "Renew their secrets, and prefer managed identities."], commands: ["az role assignment list --scope /subscriptions/<id> --query \"[?principalType=='ServicePrincipal']\" -o table"], effect: "An app that needs a group you leave out stops working there. This agent is likely one of them." });
    area.checked.push(plural(roles.length, "role assignment"));
  }

  // What Azure itself reports -----------------------------------------------------------------------------------
  for (const alert of (alerts || []).filter((item) => /^(active|inprogress)$/i.test(text(item, "status"))).slice(0, 40)) {
    const level = text(alert, "severity").toLowerCase();
    add({ rule: `defender-alert:${text(alert, "alertType")}`, severity: level === "high" ? "critical" : level === "medium" ? "high" : level === "low" ? "medium" : "low", area: "Attack signs", target: text(alert, "compromisedEntity") || alert.name || "", title: text(alert, "alertDisplayName") || "Azure reports a security alert", evidence: `${text(alert, "description").slice(0, 400)} Seen ${text(alert, "startTimeUtc").slice(0, 16).replace("T", " ")} UTC.`, risk: "Azure's threat detection saw this happen. It is not only a setting.", solution: ((alert.properties?.remediationSteps as string[]) || []).slice(0, 5).map((line) => line.replace(/<[^>]+>/g, "").replace(/^\s*\d+\.\s*/, "").trim()).filter(Boolean).concat("Close the alert in Defender for Cloud when it is handled.").slice(0, 6) });
  }
  const unwell = (advice || []).filter((item) => /unhealthy/i.test((item.properties?.status as { code?: string })?.code || ""));
  const byName = new Map<string, string[]>();
  for (const item of unwell) {
    const about = (item.properties?.resourceDetails as { Id?: string; id?: string }) || {};
    byName.set(text(item, "displayName"), [...(byName.get(text(item, "displayName")) || []), nameOf(about.Id || about.id || (item.id || "").split("/providers/Microsoft.Security")[0])]);
  }
  if (byName.size) add({ rule: "defender-advice", severity: "medium", area: "Configuration", target: "Defender for Cloud", title: `Defender for Cloud has ${plural(byName.size, "open recommendation")}`, evidence: [...byName].sort((a, b) => b[1].length - a[1].length).slice(0, 12).map(([name, where]) => `${name} (${some([...new Set(where)], 3)})`).join("; "), risk: "These are settings Azure itself calls unsafe.", solution: ["Work through them in Defender for Cloud, the ones with the highest score first.", "Ask this agent about one of them by name to plan the change."], commands: ["az security assessment list --query \"[?status.code=='Unhealthy'].displayName\" -o tsv"] });
  if (alerts) area.checked.push(`Azure security alerts (${alerts.length})`);
  if (exported && !exported.length) add({ rule: "activity-log", severity: "medium", area: "Monitoring", target: "Azure activity log", title: "Azure's activity log is not kept anywhere", evidence: "No diagnostic setting exports it, and Azure deletes it after 90 days.", risk: "After an attack nobody can see who changed what.", solution: ["Send the activity log to a storage account or a Log Analytics workspace, and keep it for a year."], commands: ["az monitor diagnostic-settings subscription create -n activity-log --location global --storage-account <id> --logs '[{\"category\":\"Administrative\",\"enabled\":true},{\"category\":\"Security\",\"enabled\":true}]'"], effect: "It adds a small storage cost." });

  // DNS zones kept in Azure ---------------------------------------------------------------------------------------
  for (const zone of dns || []) {
    const sets = await arm.list<Item>(`${zone.id}/all?api-version=2018-05-01`);
    if (!sets.ok) {
      refused.push(`the DNS records of ${zone.name}`);
      continue;
    }
    zones.push({
      zone: zone.name || "",
      servers: (zone.properties?.nameServers as string[]) || [],
      records: sets.data.map((set) => {
        const p = set.properties || {};
        const rows = <T>(name: string) => ((p[name] as T[]) || []);
        const values = [
          ...rows<{ ipv4Address?: string }>("ARecords").map((row) => row.ipv4Address || ""),
          ...rows<{ ipv6Address?: string }>("AAAARecords").map((row) => row.ipv6Address || ""),
          (p.CNAMERecord as { cname?: string })?.cname || "",
          ...rows<{ exchange?: string }>("MXRecords").map((row) => row.exchange || ""),
          ...rows<{ nsdname?: string }>("NSRecords").map((row) => row.nsdname || ""),
          ...rows<{ value?: string[] }>("TXTRecords").map((row) => (row.value || []).join("")),
          ...rows<{ target?: string }>("SRVRecords").map((row) => row.target || ""),
          ...rows<{ tag?: string; value?: string }>("caaRecords").map((row) => `${row.tag} ${row.value}`),
          (p.targetResource as Ref)?.id ? `resource ${nameOf((p.targetResource as Ref).id)}` : "",
        ].filter(Boolean);
        const id = set.id || "";
        return { name: set.name === "@" ? zone.name || "" : `${set.name}.${zone.name}`, type: (/\/dnszones\/[^/]+\/([^/]+)\//i.exec(id)?.[1] || "").toUpperCase(), values };
      }).filter((row) => row.values.length),
    });
  }
  await auditAzureMore({ arm, root, area, add, list, refused, vms, nics, ips, nsgs, vnets, storage, vaults, sql, postgres, mysql, cosmos, redis, registries, sites, disks, roles, balancers, clusters, dns, alerts, advice, unguarded, publicVms, services });
  if (refused.length) area.missing.push(`Azure did not let the agent read ${some(refused, 5)}. The agent's Azure app needs the Reader role on the subscription, and Security Reader for the alerts.`);
  return { area, exposures, known, zones, inner, services };
}
