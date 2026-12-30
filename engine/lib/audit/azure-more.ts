/**
 * Azure, second part: how the network is built and watched, floods, outgoing traffic, managed databases in depth, key ages,
 * backups, access rights, and an inventory that says which kinds of resources in the account no check looks at. Reads only.
 */
import { pool, type ArmReader } from "../azure/arm";
import { groupOf, key, nameOf, type Item, type Lister, type Nsg, type Ref } from "./azure";
import { PORTS } from "./ports";
import { plural, some, type AreaResult, type CoverState, type Draft, type Service } from "./types";

type List = Item[] | null;
export type AzureContext = {
  arm: ArmReader;
  root: string;
  area: AreaResult;
  add: (draft: Omit<Draft, "source">) => void;
  list: Lister;
  refused: string[];
  vms: List; nics: List; ips: List; nsgs: Nsg[] | null; vnets: List; storage: List; vaults: List; sql: List; postgres: List; mysql: List; cosmos: List; redis: List;
  registries: List; sites: List; disks: List; roles: List; balancers: List; clusters: List; dns: List; alerts: List; advice: List;
  unguarded: string[];
  publicVms: number;
  services: Service[];
};

/** Kinds a check reads. The lists above, and the ones this file asks for. */
const READ = new Set(
  ("microsoft.compute/virtualmachines microsoft.compute/disks microsoft.compute/snapshots microsoft.network/networkinterfaces microsoft.network/publicipaddresses microsoft.network/networksecuritygroups microsoft.network/virtualnetworks " +
    "microsoft.network/loadbalancers microsoft.network/applicationgateways microsoft.network/dnszones microsoft.network/networkwatchers microsoft.network/networkwatchers/flowlogs microsoft.network/ddosprotectionplans microsoft.network/azurefirewalls microsoft.cdn/profiles " +
    "microsoft.storage/storageaccounts microsoft.keyvault/vaults microsoft.sql/servers microsoft.sql/servers/databases microsoft.dbforpostgresql/flexibleservers microsoft.dbformysql/flexibleservers microsoft.documentdb/databaseaccounts microsoft.documentdb/mongoclusters microsoft.cache/redis " +
    "microsoft.containerregistry/registries microsoft.web/sites microsoft.containerservice/managedclusters microsoft.containerinstance/containergroups microsoft.app/containerapps microsoft.cognitiveservices/accounts microsoft.search/searchservices microsoft.servicebus/namespaces microsoft.eventhub/namespaces microsoft.recoveryservices/vaults").split(" "),
);
/** Kinds that hold no data, open nothing and have no security setting of their own. */
const PLAIN = /^microsoft\.(compute\/(sshpublickeys|virtualmachines\/extensions|availabilitysets|proximityplacementgroups|restorepointcollections)|network\/(networkintentpolicies|routetables|privatednszones(\/virtualnetworklinks)?|privateendpoints|natgateways)|operationsmanagement\/solutions|alertsmanagement\/.*|insights\/(actiongroups|metricalerts|activitylogalerts|workbooks|scheduledqueryrules|datacollection.*|components|autoscalesettings)|portal\/dashboards|web\/(serverfarms|certificates)|app\/managedenvironments|devtestlab\/schedules|managedidentity\/userassignedidentities|cdn\/profiles\/.*)$/;

const WIDE_ROLES: Record<string, string> = { "8e3af657-a8ff-443c-a75c-2fe8c4bcb635": "Owner", "b24988ac-6180-42a0-ab88-20f7382dd24c": "Contributor", "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9": "User Access Administrator" };
const YEAR = 365 * 86400000;
const off = (value: unknown) => /disabled/i.test(String(value ?? ""));

export async function auditAzureMore(c: AzureContext): Promise<void> {
  const { arm, add, list, area, root } = c;
  const p = (item: Item) => (item.properties || {}) as Record<string, unknown>;
  const text = (item: Item, name: string) => String(p(item)[name] ?? "");
  const now = Date.now();
  const cover = (part: string, items: unknown[] | null | undefined, note = "", state?: CoverState) => area.coverage.push({ source: "azure", part, count: items?.length || 0, state: items ? state || "checked" : "not checked", note: items ? note : "Azure refused the read" });

  const since = new Date(now - 7 * 86400000).toISOString();
  const [gateways, fronts, firewalls, watchers, groups, apps, mongo, ai, search, bus, hubs, backups, plans, custom, snapshots, events] = await Promise.all([
    list("application gateways", "Microsoft.Network/applicationGateways?api-version=2023-05-01"),
    list("Front Door and CDN", "Microsoft.Cdn/profiles?api-version=2023-05-01"),
    list("Azure firewalls", "Microsoft.Network/azureFirewalls?api-version=2023-05-01"),
    list("network watchers", "Microsoft.Network/networkWatchers?api-version=2023-05-01"),
    list("container instances", "Microsoft.ContainerInstance/containerGroups?api-version=2023-05-01"),
    list("container apps", "Microsoft.App/containerApps?api-version=2023-05-01"),
    list("MongoDB clusters", "Microsoft.DocumentDB/mongoClusters?api-version=2024-07-01"),
    list("AI services", "Microsoft.CognitiveServices/accounts?api-version=2023-05-01"),
    list("search services", "Microsoft.Search/searchServices?api-version=2022-09-01"),
    list("Service Bus", "Microsoft.ServiceBus/namespaces?api-version=2021-11-01"),
    list("Event Hubs", "Microsoft.EventHub/namespaces?api-version=2021-11-01"),
    list("backup vaults", "Microsoft.RecoveryServices/vaults?api-version=2023-04-01"),
    list("Defender plans", "Microsoft.Security/pricings?api-version=2024-01-01"),
    list("role definitions", "Microsoft.Authorization/roleDefinitions?api-version=2022-04-01"),
    list("disk snapshots", "Microsoft.Compute/snapshots?api-version=2023-04-02"),
    list<Item & { caller?: string; operationName?: { value?: string }; eventTimestamp?: string; status?: { value?: string }; resourceId?: string }>("activity log", `Microsoft.Insights/eventtypes/management/values?api-version=2015-04-01&$filter=${encodeURIComponent(`eventTimestamp ge '${since}'`)}&$select=caller,operationName,eventTimestamp,status,resourceId`),
  ]);

  // How the network is built ----------------------------------------------------------------------------------
  if (c.unguarded.length) add({ rule: "no-nsg", severity: "high", area: "Network", target: "Azure networks", title: `${plural(new Set(c.unguarded).size, "server")} ${new Set(c.unguarded).size === 1 ? "has" : "have"} no cloud firewall at all`, evidence: `Neither the network card nor the subnet has a network security group: ${some([...new Set(c.unguarded)], 10)}.`, risk: "Every machine in the network reaches every port of them, and a public address would open them to the world.", solution: ["Make a network security group that allows only what the server needs.", "Attach it to the subnet, so new servers get it too."], commands: ["az network nsg create -g <group> -n <name>", "az network vnet subnet update -g <group> --vnet-name <network> -n <subnet> --network-security-group <name>"], effect: "With a new group the internet is closed out at once. Traffic inside the network keeps working until you add a rule against it." });
  const free = (c.nsgs || []).filter((nsg) => (nsg.properties?.networkInterfaces?.length || nsg.properties?.subnets?.length) && !(nsg.properties?.securityRules || []).some((rule) => /outbound/i.test(rule.properties?.direction || "") && /deny/i.test(rule.properties?.access || "")));
  if (free.length && !firewalls?.length) add({ rule: "outbound-open", severity: "low", area: "Outside traffic", target: "Azure networks", title: "Your servers may connect to any address on the internet", evidence: `No rule limits outgoing traffic in ${some(free.map((nsg) => nsg.name || nameOf(nsg.id)), 8)}, and there is no Azure Firewall.`, risk: "Malware can fetch its tools and send your data out without anything stopping it.", solution: ["Look at the communication map of this audit to see where the servers connect today.", "Allow those destinations and ports, then deny the rest outbound, first on the database servers."], effect: "A destination you forget stops working, such as package updates or a payment provider." });
  const far = (c.vnets || []).flatMap((net) => ((p(net).virtualNetworkPeerings as Item[]) || []).map((peer) => ({ net: net.name || "", to: String((p(peer).remoteVirtualNetwork as Ref)?.id || "") }))).filter((row) => row.to && !row.to.toLowerCase().startsWith(root.toLowerCase()));
  if (far.length) add({ rule: "foreign-peering", severity: "medium", area: "Network", target: "Azure networks", title: "A network of another subscription is joined to yours", evidence: some(far.map((row) => `${row.net} with ${nameOf(row.to)} in subscription ${row.to.split("/")[2]}`)), risk: "Whoever breaks into that network can reach yours.", solution: ["Check that you know the other subscription.", "Remove the peering if you do not need it."], sure: false });
  cover("Networks, subnets and peerings", c.vnets);
  cover("Network security groups (firewall rules)", c.nsgs, "incoming TCP and UDP, outgoing, and between neighbours");

  // Can an attack be seen afterwards
  if (watchers && (c.nsgs?.length || 0) > 0) {
    const logs = (await pool(watchers, 6, (watcher) => arm.list<Item>(`${watcher.id}/flowLogs?api-version=2023-05-01`))).flatMap((read) => (read.ok ? read.data : []));
    if (!logs.some((log) => p(log).enabled === true)) add({ rule: "no-flow-logs", severity: "medium", area: "Monitoring", target: "Azure networks", title: "Nobody records who connects to your Azure network", evidence: "No flow log is on for any network or firewall.", risk: "After an attack you cannot see where it came from or what was copied out. This audit can only see connections that are open while it runs.", solution: ["Turn on virtual network flow logs, keep them 30 days, and add Traffic Analytics if you want charts."], commands: ["az network watcher flow-log create --location <region> --name <name> -g <group> --vnet <network> --storage-account <account> --enabled true --retention 30"], effect: "It adds a storage cost that grows with the traffic." });
  }
  cover("Network flow logs", watchers);

  // Floods (DDoS) ---------------------------------------------------------------------------------------------
  const guarded = (c.vnets || []).filter((net) => p(net).enableDdosProtection === true);
  const taken = (c.ips || []).filter((ip) => p(ip).ipConfiguration && text(ip, "ipAddress"));
  const ownPlan = taken.filter((ip) => /enabled/i.test((p(ip).ddosSettings as { protectionMode?: string })?.protectionMode || ""));
  const wafs = (gateways || []).filter((gate) => /WAF/i.test(String((p(gate).sku as { name?: string })?.name || "")) || p(gate).firewallPolicy);
  if (taken.length && !guarded.length && ownPlan.length < taken.length) add({ rule: "ddos-plan", severity: "medium", area: "DDoS", target: "Azure public addresses", title: `${plural(taken.length - ownPlan.length, "public address", "public addresses")} ${taken.length - ownPlan.length === 1 ? "has" : "have"} only Azure's basic flood protection`, evidence: `No DDoS plan covers ${some(taken.filter((ip) => !ownPlan.includes(ip)).map((ip) => text(ip, "ipAddress")), 8)}. Azure's free layer protects its own network, not one small server.`, risk: "A flood that is small for Azure can still take one server offline.", solution: ["Put the websites behind Cloudflare or Azure Front Door, so attackers never see the servers' own addresses. This is the cheapest strong step.", "Then allow ports 80 and 443 only from that service.", "For an address that must stay public, turn on DDoS IP Protection. It is billed per address each month."], commands: ["az network public-ip update -g <group> -n <address> --ddos-protection-mode Enabled"], effect: "Moving a website behind a proxy changes its DNS record." });
  if (c.publicVms && !wafs.length && !fronts?.length) add({ rule: "no-waf", severity: "medium", area: "DDoS", target: "Azure websites", title: "No web firewall stands in front of your websites in Azure", evidence: `${plural(c.publicVms, "server")} ${c.publicVms === 1 ? "is" : "are"} reached directly. There is no Application Gateway with a web firewall and no Front Door. A proxy outside Azure, such as Cloudflare, is not visible from here.`, risk: "Password guessing, attack requests and request floods reach the apps unfiltered.", solution: ["Put Cloudflare or Front Door with its web firewall in front of the public sites.", "Until then, limit the requests per address in nginx."], sure: false });
  for (const gate of (gateways || []).filter((item) => !wafs.includes(item))) add({ rule: "gateway-no-waf", severity: "medium", area: "DDoS", target: gate.name || "", title: `The application gateway ${gate.name} has no web firewall`, evidence: `Its tier is ${(p(gate).sku as { name?: string })?.name || "unknown"}.`, risk: "Attack requests reach the apps unfiltered.", solution: ["Move it to the WAF_v2 tier and start the rules in detection mode."], effect: "The WAF tier costs more. In detection mode nothing is blocked." });
  cover("DDoS protection and web firewalls", c.ips && gateways ? [...taken, ...gateways] : null, `${plural(taken.length, "address", "addresses")} in use`);

  // Load balancers open ports too
  for (const lb of c.balancers || []) {
    const fronted = new Set(((p(lb).frontendIPConfigurations as Item[]) || []).filter((conf) => p(conf).publicIPAddress).map((conf) => key(conf)));
    const ports = [...((p(lb).loadBalancingRules as Item[]) || []), ...((p(lb).inboundNatRules as Item[]) || [])].filter((rule) => fronted.has(key(p(rule).frontendIPConfiguration as Ref)) && /^(tcp|all)$/i.test(text(rule, "protocol"))).map((rule) => ({ outer: Number(p(rule).frontendPort), inner: Number(p(rule).backendPort) }));
    const risky = ports.filter((row) => PORTS[row.inner] || PORTS[row.outer]);
    if (risky.length) add({ rule: "lb-inner-port", severity: "high", area: "Exposure", target: lb.name || "", title: `The load balancer ${lb.name} passes the internet on to internal services`, evidence: some(risky.map((row) => `port ${row.outer} to ${(PORTS[row.inner] || PORTS[row.outer]).name} (${row.inner})`)), risk: "The service is public even when the server itself has no public address. The server's firewall still decides who gets through.", solution: ["Remove the rule, or let the server's firewall allow only your addresses.", "Reach the service over Tailscale or the private network."], effect: "Anything outside that uses this port stops working." });
  }
  cover("Load balancers and application gateways", c.balancers && gateways ? [...c.balancers, ...gateways] : null);
  cover("Virtual machines, network cards and public addresses", c.vms && c.nics && c.ips ? c.vms : null, "seen from the outside. The inside is listed under Servers");

  // Storage in depth ------------------------------------------------------------------------------------------
  for (const account of c.storage || []) {
    const name = account.name || "";
    c.services.push({ name, host: `${name}.`, kind: "storage", source: "azure" });
    const made = p(account).keyCreationTime as { key1?: string; key2?: string } | undefined;
    const old = [made?.key1, made?.key2].map((at) => (at ? Date.parse(at) : NaN)).filter((at) => now - at > YEAR);
    if (p(account).allowSharedKeyAccess !== false && old.length) add({ rule: "storage-old-key", severity: "medium", area: "Access", target: name, title: `The access keys of ${name} have not been changed for ${Math.floor((now - Math.min(...old)) / YEAR)} year${Math.floor((now - Math.min(...old)) / YEAR) === 1 ? "" : "s"}`, evidence: `Oldest key from ${new Date(Math.min(...old)).toISOString().slice(0, 10)}. A key gives full rights over every file in the account.`, risk: "Old keys sit in settings files, laptops and backups. Whoever finds one has all the data.", solution: ["Find the apps that use a key.", "Move them to the second key, renew the first, and then the other way round.", "Better: give the apps a managed identity and turn key access off."], commands: [`az storage account keys renew -g ${groupOf(account.id)} -n ${name} --key key1`], effect: "An app that still uses the renewed key loses access at once." });
    if (p(account).isSftpEnabled === true) add({ rule: "storage-sftp", severity: "medium", area: "Exposure", target: name, title: `${name} can be reached over SFTP`, evidence: "SFTP is on for the account.", risk: "It adds a sign-in that bots try all day.", solution: ["Turn SFTP off if nobody uses it, or limit the account to known addresses."], commands: [`az storage account update -g ${groupOf(account.id)} -n ${name} --enable-sftp false`] });
  }
  cover("Storage accounts", c.storage, "public access, network, encryption, key age and deleted files. File contents are never read");
  for (const [what, items] of [["disks", c.disks], ["snapshots", snapshots]] as const) if (what === "snapshots") for (const snap of (items || []).filter((item) => /activesas/i.test(text(item, "diskState")))) add({ rule: "snapshot-sas", severity: "high", area: "Data leak", target: snap.name || "", title: `The disk snapshot ${snap.name} can be downloaded with a link right now`, evidence: "An export link is active.", risk: "Whoever has the link can copy the whole disk.", solution: ["Revoke the link if nobody is exporting it."], commands: [`az snapshot revoke-access -g ${groupOf(snap.id)} -n ${snap.name}`], effect: "A download that is running stops." });
  cover("Disks and snapshots", c.disks && snapshots ? [...c.disks, ...snapshots] : null);

  // Vaults: only names and dates of secrets. Azure Resource Manager never returns the values.
  await pool(c.vaults || [], 4, async (vault) => {
    c.services.push({ name: vault.name || "", host: `${vault.name}.vault.`, kind: "vault", source: "azure" });
    const read = await arm.list<Item>(`${vault.id}/secrets?api-version=2023-07-01`);
    if (!read.ok) return void c.refused.push(`the list of secret names in ${vault.name}`);
    const live = read.data.map((item) => ({ name: item.name || "", ...((p(item).attributes || {}) as { enabled?: boolean; exp?: number; created?: number; updated?: number }) })).filter((item) => item.enabled !== false);
    const gone = live.filter((item) => item.exp && item.exp * 1000 < now);
    if (gone.length) add({ rule: "secret-expired", severity: "medium", area: "Access", target: vault.name || "", title: `${plural(gone.length, "secret")} in ${vault.name} ${gone.length === 1 ? "has" : "have"} passed the end date`, evidence: some(gone.map((item) => item.name), 10), risk: "Either an app is about to fail, or the date is ignored and the secret is never renewed.", solution: ["Renew each secret and give it a new end date, or turn it off if nothing uses it."] });
    const stale = live.filter((item) => (item.updated || item.created) && now - (item.updated || item.created)! * 1000 > YEAR);
    if (stale.length) add({ rule: "secret-old", severity: "low", area: "Access", target: vault.name || "", title: `${plural(stale.length, "secret")} in ${vault.name} ${stale.length === 1 ? "is" : "are"} older than a year`, evidence: `${some(stale.map((item) => item.name), 10)}. Only names and dates were read.`, risk: "The longer a password lives, the more people and copies know it.", solution: ["Renew them one at a time, the database and cloud keys first."] });
    const logs = await arm.list<Item>(`${vault.id}/providers/Microsoft.Insights/diagnosticSettings?api-version=2021-05-01-preview`);
    if (logs.ok && !logs.data.length) add({ rule: "vault-no-log", severity: "low", area: "Monitoring", target: vault.name || "", title: `Nobody records who reads the secrets in ${vault.name}`, evidence: "The vault has no diagnostic setting.", risk: "If a password leaks, you cannot see who read it.", solution: ["Send the vault's AuditEvent log to a storage account or Log Analytics."], commands: [`az monitor diagnostic-settings create --name audit --resource ${vault.id} --storage-account <id> --logs '[{"category":"AuditEvent","enabled":true}]'`] });
  });
  cover("Key vaults", c.vaults, "network, names and ages of secrets. Values are never read");

  // Databases in depth ----------------------------------------------------------------------------------------
  const flexible = [...(c.postgres || []).map((item) => ({ item, kind: "PostgreSQL", api: "2022-12-01", cli: "postgres" })), ...(c.mysql || []).map((item) => ({ item, kind: "MySQL", api: "2021-05-01", cli: "mysql" }))];
  await pool(flexible, 6, async ({ item, kind, api, cli }) => {
    c.services.push({ name: item.name || "", host: `${item.name}.`, kind: "database", source: "azure" });
    const tls = await arm.get<Item>(`${item.id}/configurations/require_secure_transport?api-version=${api}`);
    if (tls.ok && /^off$/i.test(text(tls.data, "value"))) add({ rule: "db-plain", severity: "high", area: "Communication", target: item.name || "", title: `The ${kind} server ${item.name} accepts unencrypted connections`, evidence: "require_secure_transport is off.", risk: "The password and every row can be read on the way.", solution: ["Turn on TLS in the apps' connection strings.", "Then require it on the server."], commands: [`az ${cli} flexible-server parameter set -g ${groupOf(item.id)} --server-name ${item.name} --name require_secure_transport --value on`], effect: "Apps that connect without TLS stop working." });
    else if (!tls.ok) c.refused.push(`the settings of ${item.name}`);
    const days = Number((p(item).backup as { backupRetentionDays?: number })?.backupRetentionDays ?? 99);
    if (days < 7) add({ rule: "db-short-backup", severity: "medium", area: "Backups", target: item.name || "", title: `Backups of ${item.name} are kept only ${plural(days, "day")}`, evidence: `Retention is ${days}.`, risk: "Damage found a week later cannot be undone.", solution: ["Keep them at least 7 days, better 14."], commands: [`az ${cli} flexible-server update -g ${groupOf(item.id)} -n ${item.name} --backup-retention 14`] });
  });
  await pool(c.sql || [], 6, async (item) => {
    c.services.push({ name: item.name || "", host: `${item.name}.database.`, kind: "database", source: "azure" });
    if (!/^1\.[23]$/.test(text(item, "minimalTlsVersion"))) add({ rule: "db-old-tls", severity: "medium", area: "Communication", target: item.name || "", title: `The SQL server ${item.name} accepts old encryption`, evidence: `Its lowest TLS version is ${text(item, "minimalTlsVersion") || "not set"}.`, risk: "Old versions can be broken on the way.", solution: ["Set the lowest version to 1.2."], commands: [`az sql server update -g ${groupOf(item.id)} -n ${item.name} --minimal-tls-version 1.2`] });
    const log = await arm.get<Item>(`${item.id}/auditingSettings/default?api-version=2021-11-01`);
    if (log.ok && off(text(log.data, "state"))) add({ rule: "db-no-audit", severity: "low", area: "Monitoring", target: item.name || "", title: `The SQL server ${item.name} keeps no record of who reads it`, evidence: "Auditing is off.", risk: "A data theft leaves no trace.", solution: ["Turn on auditing to a storage account."] });
  });
  await pool(mongo || [], 4, async (item) => {
    c.services.push({ name: item.name || "", host: `${item.name}.`, kind: "database", source: "azure" });
    const rules = await arm.list<Item>(`${item.id}/firewallRules?api-version=2024-07-01`);
    if (!rules.ok) return void c.refused.push(`the firewall of ${item.name}`);
    const wide = rules.data.filter((rule) => text(rule, "startIpAddress").startsWith("0.") && text(rule, "endIpAddress").startsWith("255."));
    if (wide.length && !off(p(item).publicNetworkAccess)) add({ rule: "db-everyone", severity: "critical", area: "Exposure", target: item.name || "", title: `The MongoDB cluster ${item.name} is open to the internet`, evidence: `The rule ${some(wide.map((rule) => rule.name || ""))} allows every address.`, risk: "Anyone can try passwords on your database.", solution: ["Add rules for the addresses that need it, or a private endpoint.", "Remove this rule."], effect: "Everything that connects from an address without its own rule is cut off." });
  });
  for (const item of c.cosmos || []) c.services.push({ name: item.name || "", host: `${item.name}.`, kind: "database", source: "azure" });
  for (const item of c.redis || []) {
    c.services.push({ name: item.name || "", host: `${item.name}.redis.`, kind: "database", source: "azure" });
    if (!off(p(item).publicNetworkAccess) && !p(item).subnetId) {
      const rules = await arm.list<Item>(`${item.id}/firewallRules?api-version=2023-08-01`);
      if (rules.ok && !rules.data.length) add({ rule: "redis-any-network", severity: "medium", area: "Exposure", target: item.name || "", title: `The Redis cache ${item.name} accepts connections from every network`, evidence: "It is public and has no firewall rule. A key is still needed.", risk: "A leaked key works from anywhere.", solution: ["Add rules for your servers' addresses, or use a private endpoint."] });
    }
  }
  const databases = [c.sql, c.postgres, c.mysql, c.cosmos, c.redis, mongo];
  cover("Managed databases", databases.every(Boolean) ? databases.flat() : null, "network, encryption, backups and logs. Rows are never read");

  // Apps, AI, queues ------------------------------------------------------------------------------------------
  for (const item of c.registries || []) c.services.push({ name: item.name || "", host: `${item.name}.azurecr.`, kind: "registry", source: "azure" });
  await pool(c.sites || [], 6, async (site) => {
    const read = await arm.get<Item>(`${site.id}/config/web?api-version=2022-03-01`);
    if (!read.ok) return void c.refused.push(`the settings of the app ${site.name}`);
    const conf = p(read.data);
    const weak = [conf.remoteDebuggingEnabled === true ? "remote debugging is on" : "", /^AllAllowed$/i.test(String(conf.ftpsState || "")) ? "it accepts plain FTP" : "", /^1\.[01]$/.test(String(conf.minTlsVersion || "")) ? `it accepts TLS ${conf.minTlsVersion}` : "", ((conf.cors as { allowedOrigins?: string[] })?.allowedOrigins || []).includes("*") ? "every website may call it (CORS *)" : ""].filter(Boolean);
    if (weak.length) add({ rule: "app-weak", severity: conf.remoteDebuggingEnabled === true ? "high" : "medium", area: "Configuration", target: site.name || "", title: `The app ${site.name} has unsafe settings`, evidence: `${weak.join(", ")}.`, risk: "Each of these gives an attacker one more way in.", solution: ["Turn remote debugging off, allow FTPS only, require TLS 1.2, and list the websites that may call it."], commands: [`az webapp config set -g ${groupOf(site.id)} -n ${site.name} --remote-debugging-enabled false --ftps-state FtpsOnly --min-tls-version 1.2`] });
  });
  cover("Web apps and functions", c.sites);
  for (const group of groups || []) {
    const net = p(group).ipAddress as { type?: string; ip?: string; ports?: { port?: number }[] } | undefined;
    const risky = (net?.ports || []).filter((row) => PORTS[row.port || 0]);
    if (/public/i.test(net?.type || "") && risky.length) add({ rule: "aci-public", severity: "high", area: "Exposure", target: group.name || "", title: `The container ${group.name} opens ${some(risky.map((row) => PORTS[row.port!].name))} to the internet`, evidence: `Public address ${net?.ip || ""}, ports ${risky.map((row) => row.port).join(", ")}. Container instances have no firewall.`, risk: "Anyone can reach the service.", solution: ["Start it inside a private network."] });
  }
  for (const app of apps || []) {
    const door = (p(app).configuration as { ingress?: { external?: boolean; allowInsecure?: boolean } })?.ingress;
    if (door?.external && door.allowInsecure) add({ rule: "aca-http", severity: "medium", area: "Configuration", target: app.name || "", title: `The container app ${app.name} answers over plain HTTP`, evidence: "allowInsecure is on.", risk: "Passwords and sessions can be read on the way.", solution: ["Turn allowInsecure off."], commands: [`az containerapp ingress update -g ${groupOf(app.id)} -n ${app.name} --allow-insecure false`] });
  }
  cover("Containers, container apps and Kubernetes", groups && apps && c.clusters ? [...groups, ...apps, ...c.clusters] : null);
  cover("Container registries", c.registries);
  for (const [kind, items, cost] of [["AI service", ai, "use your paid models and read stored prompts"], ["search service", search, "read or delete the index"], ["Service Bus", bus, "read and send your messages"], ["Event Hub", hubs, "read and send your events"]] as const) {
    const wide = (items || []).filter((item) => !off(p(item).publicNetworkAccess) && !/deny/i.test((p(item).networkAcls as { defaultAction?: string })?.defaultAction || "") && !((p(item).networkRuleSet as { ipRules?: unknown[] })?.ipRules || []).length && p(item).disableLocalAuth !== true);
    if (wide.length) add({ rule: `any-network:${kind}`, severity: "medium", area: "Exposure", target: `${kind}s in Azure`, title: `${plural(wide.length, kind)} ${wide.length === 1 ? "accepts" : "accept"} a key from any network`, evidence: `${some(wide.map((item) => item.name || ""), 8)}: no network limit, and sign-in with a shared key is on.`, risk: `Whoever finds a key can ${cost} from anywhere.`, solution: ["Allow only your servers' addresses, or add a private endpoint.", "Then move the apps to a managed identity and turn shared keys off."], effect: "Apps whose address is not on the list lose access." });
  }
  cover("AI, search and messaging services", ai && search && bus && hubs ? [...ai, ...search, ...bus, ...hubs] : null);

  // Backups ---------------------------------------------------------------------------------------------------
  if (backups && c.vms?.length) {
    const reads = await pool(backups, 4, (vault) => arm.list<Item>(`${vault.id}/backupProtectedItems?api-version=2023-04-01`));
    const bad = reads.some((read) => !read.ok);
    const saved = new Set(reads.flatMap((read) => (read.ok ? read.data : [])).map((item) => (text(item, "sourceResourceId") || text(item, "virtualMachineId")).toLowerCase()));
    const bare = c.vms.filter((vm) => !saved.has(key(vm)));
    if (bad) c.refused.push("what the backup vaults hold");
    else if (bare.length) add({ rule: "vm-no-backup", severity: "medium", area: "Backups", target: "Azure VMs", title: `${plural(bare.length, "server")} ${bare.length === 1 ? "has" : "have"} no Azure backup`, evidence: `${some(bare.map((vm) => vm.name || ""), 12)}. Backups made another way, such as a dump script, are not visible here.`, risk: "After ransomware or a deleted disk the server and its data are gone.", solution: ["Turn on daily backup for the database servers first.", "Restore one backup as a test."], commands: ["az backup protection enable-for-vm -g <group> --vault-name <vault> --vm <name> --policy-name DefaultPolicy"], effect: "It is billed per server and by size.", sure: false });
  }
  cover("Backups of servers", backups && c.vms);

  // Access rights ---------------------------------------------------------------------------------------------
  const scopeAll = new RegExp(`^${root}/?$`, "i");
  const roleOf = (role: Item) => WIDE_ROLES[text(role, "roleDefinitionId").toLowerCase().split("/").pop() || ""];
  const wide = (c.roles || []).filter((role) => scopeAll.test(text(role, "scope")) && roleOf(role));
  for (const vm of c.vms || []) {
    const id = String((vm as { identity?: { principalId?: string } }).identity?.principalId || "");
    const mine = id ? wide.filter((role) => text(role, "principalId") === id) : [];
    if (mine.length) add({ rule: "vm-full-rights", severity: "high", area: "Access", target: vm.name || "", title: `Whoever breaks into ${vm.name} controls the whole Azure subscription`, evidence: `The server's own identity is ${mine.map(roleOf).join(" and ")} on the subscription.`, risk: "Any program on the server can ask for that identity's login without a password.", solution: ["Give the identity only the roles and resource groups its apps need.", "Remove the wide role."], commands: [`az role assignment list --assignee ${id} --all -o table`], effect: "An app that needs a right you leave out stops working." });
  }
  const changers = wide.filter((role) => /user/i.test(text(role, "principalType")) && roleOf(role) !== "Owner");
  if (changers.length > 5) add({ rule: "many-contributors", severity: "medium", area: "Access", target: "Azure subscription", title: `${changers.length} people can change everything in the subscription`, evidence: "Contributor or User Access Administrator on the whole subscription.", risk: "Each account is one more password that can be stolen.", solution: ["Give people rights on the resource groups they work in, and Reader on the rest."] });
  const star = (custom || []).filter((role) => /customrole/i.test(text(role, "type")) && ((p(role).permissions as { actions?: string[] }[]) || []).some((item) => item.actions?.includes("*")));
  if (star.length) add({ rule: "custom-star-role", severity: "medium", area: "Access", target: "Azure roles", title: `${plural(star.length, "own role")} ${star.length === 1 ? "allows" : "allow"} everything`, evidence: some(star.map((role) => text(role, "roleName"))), risk: "The name hides that it is the same as Contributor or Owner.", solution: ["List only the actions the role needs."] });
  cover("Access rights (IAM): roles, servers' identities and own roles", c.roles && custom ? c.roles : null);
  area.coverage.push({ source: "azure", part: "Entra ID: people, second sign-in factor and app passwords", count: 0, state: "not checked", note: "needs Directory.Read.All and AuditLog.Read.All in Microsoft Graph for the agent's app" });

  // Who changed what ------------------------------------------------------------------------------------------
  const telling = /^(microsoft\.authorization\/roleassignments\/write|microsoft\.network\/networksecuritygroups\/(securityrules\/)?(write|delete)|microsoft\.storage\/storageaccounts\/(listkeys|regeneratekey)\/action|microsoft\.compute\/virtualmachines\/(runcommand\/action|delete)|microsoft\.compute\/disks\/begingetaccess\/action|microsoft\.keyvault\/vaults\/(write|accesspolicies\/write|delete)|microsoft\.insights\/diagnosticsettings\/delete|microsoft\.sql\/servers\/firewallrules\/write)$/i;
  const done = (events || []).filter((event) => telling.test(event.operationName?.value || "") && /succeeded/i.test(event.status?.value || ""));
  if (done.length) {
    const rows = new Map<string, number>();
    for (const event of done) {
      const line = `${event.caller || "unknown"}: ${(event.operationName?.value || "").split("/").slice(1).join("/")}`;
      rows.set(line, (rows.get(line) || 0) + 1);
    }
    add({ rule: "sensitive-changes", severity: "info", area: "Attack signs", target: "Azure activity log", title: "Sensitive changes in Azure in the last 7 days", evidence: some([...rows].sort((a, b) => b[1] - a[1]).map(([line, count]) => `${line} (${count})`), 15), risk: "New rights, opened firewalls, read keys and commands on servers are what an intruder does first.", solution: ["Check that you know every name in this list and that each change was planned."] });
  }
  cover("Activity log: sensitive changes of 7 days", events);
  const unpaid = (plans || []).filter((plan) => /free/i.test(text(plan, "pricingTier")) && /^(VirtualMachines|StorageAccounts|SqlServers|KeyVaults|Containers|OpenSourceRelationalDatabases|CosmosDbs)$/i.test(plan.name || ""));
  if (unpaid.length) add({ rule: "defender-off", severity: "medium", area: "Monitoring", target: "Defender for Cloud", title: "Azure does not watch your resources for attacks", evidence: `The Defender plans are off for ${some(unpaid.map((plan) => plan.name || ""), 8)}.`, risk: "Stolen keys, malware and strange sign-ins are not reported.", solution: ["Turn on the plans for servers, storage and key vaults first. Look at the price per resource before you do."], commands: ["az security pricing create -n VirtualMachines --tier standard --subplan P1"], effect: "Each plan is billed per resource and month." });
  cover("Defender for Cloud: alerts, advice and plans", c.alerts && c.advice && plans ? [...c.alerts, ...c.advice] : null);
  cover("DNS zones in Azure", c.dns);

  // What is there that nothing above looks at -------------------------------------------------------------------
  const all = await arm.list<Item & { type?: string }>(`${root}/resources?api-version=2021-04-01`);
  if (!all.ok) return void c.refused.push("the list of all resources");
  const kinds = new Map<string, number>();
  for (const item of all.data) kinds.set((item.type || "").toLowerCase(), (kinds.get((item.type || "").toLowerCase()) || 0) + 1);
  const known = [...kinds].filter(([kind]) => READ.has(kind) || PLAIN.test(kind)).reduce((sum, [, count]) => sum + count, 0);
  const other = [...kinds].filter(([kind]) => kind && !READ.has(kind) && !PLAIN.test(kind)).sort((a, b) => b[1] - a[1]);
  area.coverage.push({ source: "azure", part: "All resources in the subscription", count: all.data.length, state: other.length ? "partly" : "checked", note: other.length ? `${known} of ${all.data.length} are of a kind the audit knows. No check for ${some(other.map(([kind, count]) => `${kind.replace(/^microsoft\./, "")} (${count})`), 12)}` : "every kind of resource here has a check or has nothing to check" });
}
