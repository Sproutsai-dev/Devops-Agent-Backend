/**
 * What the outside world learns from your domains. Only public lookups and one plain request per own host name: no port
 * is scanned and no password is tried.
 */
import tls from "node:tls";
import { pool } from "../azure/arm";
import { emptyArea, finding, isPrivateIp, isPublicIp, plural, some, type AreaResult, type Draft, type Known } from "./types";
import type { Zone } from "./azure";

/** Null when the name servers did not answer. An empty list means there is no such record. */
export type Lookup = (name: string, type: string) => Promise<{ exists: boolean; /** The name servers it is handed to do not answer. */ broken?: boolean; values: string[] } | null>;
export type Page = { status: number; headers: Record<string, string>; body: string; https: boolean };
export type OpenPage = (host: string) => Promise<Page | null>;
export type Certificate = { until: number; trusted: boolean; reason: string; issuer: string };
export type DnsDeps = { lookup?: Lookup; open?: OpenPage; certificate?: (host: string) => Promise<Certificate | null>; names?: (domain: string) => Promise<string[] | null>; now?: number };

const RESOLVERS = ["https://cloudflare-dns.com/dns-query", "https://dns.google/resolve"];
export const lookupPublic: Lookup = async (name, type) => {
  let broken = false;
  for (const url of RESOLVERS) {
    try {
      const res = await fetch(`${url}?name=${encodeURIComponent(name)}&type=${type}`, { headers: { accept: "application/dns-json" }, signal: AbortSignal.timeout(8000) });
      if (!res.ok) continue;
      const body = (await res.json()) as { Status?: number; Answer?: { type?: number; data?: string }[] };
      if (body.Status === 2) broken = true;
      if (body.Status !== 0 && body.Status !== 3) continue;
      const wanted = { A: 1, NS: 2, CNAME: 5, MX: 15, TXT: 16, AAAA: 28, SRV: 33, DS: 43, CAA: 257 }[type];
      return { exists: body.Status === 0, broken: false, values: (body.Answer || []).filter((row) => row.type === wanted).map((row) => String(row.data || "").replace(/^"|"$/g, "").replace(/" "/g, "").replace(/\.$/, "")) };
    } catch {
      continue;
    }
  }
  return broken ? { exists: true, broken: true, values: [] } : null;
};

const openPage: OpenPage = async (host) => {
  for (const scheme of ["https", "http"]) {
    try {
      const res = await fetch(`${scheme}://${host}/`, { redirect: "manual", signal: AbortSignal.timeout(8000), headers: { "user-agent": "Mozilla/5.0 (security audit)" } });
      const reader = res.body?.getReader();
      let body = "";
      while (reader && body.length < 60000) {
        const { done, value } = await reader.read();
        if (done) break;
        body += Buffer.from(value).toString("utf8");
      }
      await reader?.cancel().catch(() => null);
      return { status: res.status, headers: Object.fromEntries(res.headers), body, https: scheme === "https" };
    } catch {
      continue;
    }
  }
  return null;
};

const readCertificate = (host: string) =>
  new Promise<Certificate | null>((done) => {
    const socket = tls.connect({ host, port: 443, servername: host, rejectUnauthorized: false, timeout: 8000 }, () => {
      const cert = socket.getPeerCertificate();
      const reason = socket.authorizationError ? String(socket.authorizationError) : "";
      socket.end();
      const issuer = cert?.issuer?.O;
      done(cert?.valid_to ? { until: Date.parse(cert.valid_to), trusted: socket.authorized, reason, issuer: String((Array.isArray(issuer) ? issuer[0] : issuer) || "") } : null);
    });
    socket.on("error", () => done(null));
    socket.on("timeout", () => {
      socket.destroy();
      done(null);
    });
  });

/** Every certificate is written to a public list. That list is how strangers find host names nobody told them. */
async function publicNames(domain: string): Promise<string[] | null> {
  try {
    const res = await fetch(`https://crt.sh/?q=${encodeURIComponent(`%.${domain}`)}&output=json&exclude=expired`, { signal: AbortSignal.timeout(30000) });
    if (!res.ok) return null;
    const rows = (await res.json()) as { name_value?: string }[];
    return [...new Set(rows.flatMap((row) => String(row.name_value || "").toLowerCase().split("\n")))].filter((name) => name === domain || name.endsWith(`.${domain}`));
  } catch {
    return null;
  }
}

type Tool = { name: string; is: (page: Page) => boolean; open: (page: Page) => boolean; data?: boolean };
const has = (page: Page, text: RegExp) => text.test(page.body);
const TOOLS: Tool[] = [
  { name: "Jenkins", is: (page) => Boolean(page.headers["x-jenkins"]), open: (page) => page.status === 200 && !has(page, /j_spring_security_check|loginLink|\/login\?from/i) },
  { name: "Elasticsearch", is: (page) => has(page, /You Know, for Search/) || /elasticsearch/i.test(page.headers["x-elastic-product"] || ""), open: (page) => page.status === 200, data: true },
  { name: "Kibana", is: (page) => Boolean(page.headers["kbn-name"] || page.headers["kbn-license-sig"]), open: (page) => page.status === 200 || /\/app\//.test(page.headers.location || ""), data: true },
  { name: "Qdrant", is: (page) => has(page, /"title"\s*:\s*"qdrant/i), open: () => false, data: true },
  { name: "Prometheus", is: (page) => has(page, /<title>Prometheus/i) || /^\/(graph|query)\b/.test(page.headers.location || ""), open: () => true },
  { name: "Grafana", is: (page) => has(page, /<title>Grafana<\/title>/i) || (page.status === 302 && /^\/login$/.test(page.headers.location || "") && /grafana/i.test(JSON.stringify(page.headers))), open: (page) => page.status === 200 && has(page, /"isSignedIn"\s*:\s*true|"orgRole"\s*:\s*"(Viewer|Editor|Admin)"/) },
  { name: "Metabase", is: (page) => has(page, /<title>Metabase<\/title>/i), open: () => false },
  { name: "n8n", is: (page) => has(page, /<title>n8n/i), open: () => false },
  { name: "Portainer", is: (page) => has(page, /<title>Portainer/i), open: () => false },
  { name: "phpMyAdmin", is: (page) => has(page, /<title>phpMyAdmin/i), open: () => false, data: true },
  { name: "Adminer", is: (page) => has(page, /<title>[^<]*Adminer/i), open: () => false, data: true },
  { name: "MinIO", is: (page) => has(page, /<title>MinIO/i), open: () => false, data: true },
  { name: "RabbitMQ", is: (page) => has(page, /<title>RabbitMQ/i), open: () => false },
  { name: "Airflow", is: (page) => has(page, /<title>[^<]*Airflow/i), open: () => false },
  { name: "SonarQube", is: (page) => has(page, /<title>SonarQube/i), open: () => false },
  { name: "Argo CD", is: (page) => has(page, /<title>Argo CD/i), open: () => false },
];

/** Names under these can be registered again by anybody once your resource is gone. */
const TAKEABLE = /\.(azurewebsites\.net|cloudapp\.azure\.com|trafficmanager\.net|blob\.core\.windows\.net|azureedge\.net|azurefd\.net|azurecontainer\.io|s3[.-][a-z0-9-]*\.?amazonaws\.com|elasticbeanstalk\.com|github\.io|herokuapp\.com|herokudns\.com|netlify\.app|vercel\.app|pages\.dev|surge\.sh|web\.app|firebaseapp\.com)$/i;
/** Azure adds a code of the owner to newer names, such as shop-a1b2c3d4e5f6g7h8.southindia-01.azurewebsites.net. A stranger cannot get the same one. */
const OWNER_CODE = /-[a-z0-9]{16}\.[a-z0-9]+-\d{2}\.azurewebsites\.net$/i;
const SAFE_NAME = /^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const TEST_NAME = /(^|[.-])(test|testing|dev|develop|staging|stage|stg|qa|uat|demo|sandbox|old|backup|temp|tmp|beta|preprod)\d*([.-]|$)/i;

type Row = { name: string; zone: string; type: string; values: string[] };

/** Records that only prove to Google, Microsoft, Amazon or a certificate seller who owns a domain. Their targets need not exist. */
const PROOF = /(^|\.)(mx-verification\.google\.com|dv\.googlehosted\.com|msv1\.invalid|acm-validations\.aws|dkim\.amazonses\.com|verify\.bing\.com|comodoca\.com|sectigo\.com|dcv\.digicert\.com)$/;

/** The values of the records that are not plain addresses: mail, delegations, texts, wildcards. */
async function recordValues(c: { records: Row[]; zones: Zone[]; lookup: Lookup; add: (draft: Omit<Draft, "source">) => void; clean: (name: string) => string; area: AreaResult }) {
  const { records, lookup, add, clean } = c;
  const texts = records.filter((row) => row.type === "TXT" && row.values.some((value) => /(passw(or)?d|secret|api[_-]?key|private[_ -]?key|token)\s*[=:]\s*\S{6,}|AKIA[0-9A-Z]{16}|BEGIN [A-Z ]*PRIVATE KEY|gh[pousr]_[A-Za-z0-9]{20,}|xox[bp]-/i.test(value) && !/^(v=|google-site|ms=|k=rsa)/i.test(value)));
  if (texts.length) add({ rule: "dns-secret", severity: "high", area: "Data leak", target: texts[0].zone, title: "A DNS text record looks like it holds a password or key", evidence: `Records: ${some(texts.map((row) => row.name))}. The value is not repeated here.`, risk: "Everybody in the world can read DNS records.", solution: ["Take the record away and change that password or key today."], sure: false });
  const wild = records.filter((row) => row.name.startsWith("*.") && ["A", "AAAA", "CNAME", "ALIAS"].includes(row.type));
  if (wild.length) add({ rule: "dns-wildcard", severity: "low", area: "DNS and mail", target: wild[0].zone, title: "Every made-up name under your domain leads to your servers", evidence: some(wild.map((row) => `${row.name} to ${row.values[0]}`)), risk: "Attackers invent names that look real, and a server's default site answers for all of them.", solution: ["List the names you use one by one, and remove the wildcard.", "If you need it, let the default site of nginx refuse unknown names."], effect: "A name you forget to list stops working." });
  await pool(records.filter((row) => row.type === "MX" || (row.type === "SRV" && row.values.length)).slice(0, 100), 8, async (row) => {
    for (const value of row.values) {
      const host = clean(value.split(/\s+/).pop() || "");
      if (!SAFE_NAME.test(host) || PROOF.test(host)) continue;
      const answer = await lookup(host, "A");
      if (answer && !answer.exists) add({ rule: "dead-mail-host", severity: "high", area: "DNS and mail", target: row.name, title: `${row.type === "MX" ? `Mail for ${row.name}` : row.name} goes to a server that does not exist`, evidence: `${row.type} ${value}.`, risk: "Whoever registers that name receives the mail or the connections, password resets too.", solution: ["Remove the record, or correct the name."] });
    }
  });
  await pool(records.filter((row) => row.type === "NS" && clean(row.name) !== row.zone).slice(0, 100), 8, async (row) => {
    const answer = await lookup(row.name, "NS");
    const gone = (await Promise.all(row.values.map((value) => lookup(clean(value), "A")))).filter((one) => one && !one.exists).length;
    if (answer?.broken || gone) add({ rule: "dead-delegation", severity: "high", area: "DNS and mail", target: row.name, title: `A stranger may be able to take over everything under ${row.name}`, evidence: `It is handed to ${some(row.values, 4)}, and ${gone ? `${gone} of these name servers no longer exist` : "they do not answer for it"}.`, risk: "At several providers anybody can create the missing zone and then control every name in it.", solution: ["Remove the NS record if the zone is no longer used.", "Otherwise create the zone again at that provider now."], sure: Boolean(gone) });
  });
  for (const zone of c.zones) {
    if (!zone.servers?.length) continue;
    const live = await lookup(clean(zone.zone), "NS");
    if (!live || live.broken || !live.values.length) continue;
    if (!live.values.some((value) => zone.servers!.map(clean).includes(clean(value)))) {
      c.area.missing.push(`${zone.zone}: the zone in your account is not the one the world uses. Its live name servers are ${some(live.values, 3)}, so the records read here may be old.`);
      add({ rule: "stale-zone", severity: "low", area: "DNS and mail", target: zone.zone, title: `The zone ${zone.zone} in your account is not in use`, evidence: `The world asks ${some(live.values, 3)}. Your account's zone sits on ${some(zone.servers, 2)}.`, risk: "People change records here and nothing happens, or the domain is run from an account nobody remembers.", solution: ["Find out who runs the live zone, and connect that account.", "Delete the unused zone."], sure: false });
    }
  }
}

export async function auditDns(input: { zones: Zone[]; domains: string[]; known: Known }, deps: DnsDeps = {}): Promise<AreaResult> {
  const area = emptyArea();
  const lookup = deps.lookup || lookupPublic;
  const open = deps.open || openPage;
  const certificate = deps.certificate || readCertificate;
  const now = deps.now ?? Date.now();
  const add = (draft: Omit<Draft, "source">) => area.findings.push(finding({ source: "dns", ...draft }));
  const clean = (name: string) => name.toLowerCase().replace(/\.$/, "");
  // A delegated sub-zone has no mail and no CAA rules of its own, so only the top one is asked for those.
  const all = [...new Set([...input.zones.map((zone) => clean(zone.zone)), ...input.domains.map(clean)])].filter((name) => SAFE_NAME.test(name));
  const domains = all.filter((name) => !all.some((other) => other !== name && name.endsWith(`.${other}`)));
  if (!domains.length) {
    area.coverage.push({ source: "dns", part: "Domains and DNS records", count: 0, state: "not checked", note: "no zone in the connected accounts and no domain named" });
    area.missing.push("DNS was not checked: no zone was found in the connected accounts. Name the domain in your question, for example \"audit the DNS of example.com\".");
    return area;
  }

  const outsideNames: { name: string; zone: string }[] = [];
  for (const domain of domains) {
    const [mx, txt, dmarc, caa, ds, sts, rpt] = await Promise.all([lookup(domain, "MX"), lookup(domain, "TXT"), lookup(`_dmarc.${domain}`, "TXT"), lookup(domain, "CAA"), lookup(domain, "DS"), lookup(`_mta-sts.${domain}`, "TXT"), lookup(`_smtp._tls.${domain}`, "TXT")]);
    if (!txt || !dmarc || txt.broken) {
      area.missing.push(`${domain}: the public name servers did not answer, so its mail and DNS rules were not checked.`);
      continue;
    }
    if (!txt.exists) {
      area.missing.push(`${domain} does not exist in public DNS.`);
      continue;
    }
    const mail = Boolean(mx?.values.length);
    const spf = txt.values.find((value) => /^v=spf1/i.test(value)) || "";
    if (!spf) add({ rule: "spf", severity: mail ? "high" : "medium", area: "DNS and mail", target: domain, title: `Anyone can send mail in the name of ${domain}`, evidence: "There is no SPF record.", risk: "Fake invoices and password mails from your name reach your customers.", solution: ["List the services that send mail for you.", mail ? "Add one TXT record with them, ending in -all." : `This domain sends no mail, so add the TXT record "v=spf1 -all".`] });
    else if (/[+?]all\b/i.test(spf)) add({ rule: "spf", severity: "high", area: "DNS and mail", target: domain, title: `The SPF record of ${domain} lets everybody send mail`, evidence: spf.slice(0, 200), risk: "It has the same effect as no record at all.", solution: ["Change the end of the record to -all."] });
    const policy = dmarc.values.find((value) => /^v=DMARC1/i.test(value)) || "";
    if (!policy) add({ rule: "dmarc", severity: "medium", area: "DNS and mail", target: domain, title: `${domain} does not tell others to refuse fake mail`, evidence: "There is no DMARC record.", risk: "Mail servers deliver mail that pretends to be you.", solution: [`Add the TXT record _dmarc.${domain} with "v=DMARC1; p=none; rua=mailto:<your mailbox>".`, "Read the reports for two weeks, then change p to quarantine and later to reject."] });
    else if (/\bp=none\b/i.test(policy)) add({ rule: "dmarc", severity: "low", area: "DNS and mail", target: domain, title: `${domain} only watches fake mail and does not stop it`, evidence: policy.slice(0, 200), risk: "Mail that pretends to be you is still delivered.", solution: ["Check in the DMARC reports that your own mail passes.", "Change p=none to p=quarantine, and later to p=reject."], effect: "Your own mail from a service that is not set up right goes to spam." });
    if (caa && !caa.values.length) add({ rule: "caa", severity: "low", area: "DNS and mail", target: domain, title: `Any certificate company may issue certificates for ${domain}`, evidence: "There is no CAA record.", risk: "Somebody who tricks one of them gets a valid certificate for your name.", solution: ["Find out who issues your certificates now, for example Let's Encrypt or Amazon.", `Add a CAA record for each, for example: 0 issue "letsencrypt.org".`], effect: "A company you leave out can no longer renew your certificates." });
    if (ds && !ds.values.length) add({ rule: "dnssec", severity: "low", area: "DNS and mail", target: domain, title: `Answers for ${domain} are not signed`, evidence: "DNSSEC is off.", risk: "Somebody between a visitor and the name server can send them to a fake site.", solution: ["Turn on DNSSEC at your DNS provider.", "Copy the DS record it shows to the company where you bought the domain."], effect: "A mistake here takes the whole domain offline, so do it in this order and at a quiet moment." });
    if (mail && sts && rpt && !(sts.values.length && rpt.values.length)) add({ rule: "mta-sts", severity: "low", area: "DNS and mail", target: domain, title: `Mail to ${domain} can be sent without encryption`, evidence: `${[sts.values.length ? "" : "MTA-STS", rpt.values.length ? "" : "TLS reporting"].filter(Boolean).join(" and ")} ${sts.values.length || rpt.values.length ? "is" : "are"} missing.`, risk: "Somebody on the way can read mail by blocking the encryption.", solution: [`Add the record _smtp._tls.${domain} to get reports.`, `Publish an MTA-STS policy at mta-sts.${domain}, first in testing mode.`] });
    const listed = await (deps.names || publicNames)(domain);
    if (listed) {
      if (!input.zones.some((zone) => clean(zone.zone) === domain)) outsideNames.push(...listed.filter((name) => !name.includes("*")).map((name) => ({ name, zone: domain })));
      const telling = listed.filter((name) => TEST_NAME.test(name) || /jenkins|grafana|admin|vpn|db|mongo|elastic|kibana|qdrant|n8n|metabase|internal/i.test(name));
      if (listed.length) add({ rule: "public-names", severity: "info", area: "DNS and mail", target: domain, title: `Everyone can list ${plural(listed.length, "host name")} of ${domain}`, evidence: `They are in the public certificate lists${telling.length ? `, among them ${some(telling, 10)}` : ""}.`, risk: "This is how outsiders find your servers: every certificate is published, DNS then gives the address, and scanners such as Shodan list the open ports of that address. None of it needs access to your accounts.", solution: ["You cannot take names off these lists. Make sure that what is behind them is closed.", "Use one wildcard certificate for internal names, so new ones are not published.", "Keep internal names in a private DNS zone or on Tailscale."] });
    } else area.missing.push(`${domain}: the public certificate list (crt.sh) did not answer, so the names outsiders can see were not counted.`);
  }

  // Records ---------------------------------------------------------------------------------------------------
  // A zone the accounts do not hold is read from outside: the names on the public certificate list, one lookup each.
  const guessed = (await pool(outsideNames.slice(0, 400), 12, async ({ name, zone }) => {
    const alias = await lookup(name, "CNAME");
    const list = alias?.values.length ? alias : await lookup(name, "A");
    return list?.values.length ? [{ name, zone, type: alias?.values.length ? "CNAME" : "A", values: list.values }] : [];
  })).flat();
  const records = guessed.concat(input.zones.flatMap((zone) => zone.records.map((row) => ({ ...row, name: clean(row.name), zone: clean(zone.zone) }))));
  const cnames = records.filter((row) => row.type === "CNAME");
  await pool(cnames.slice(0, 600), 12, async (row) => {
    const target = clean(row.values[0] || "");
    // Records that only prove who owns a domain point at names that need not exist.
    if (!SAFE_NAME.test(target) || row.name.startsWith("_") || PROOF.test(target)) return;
    const answer = await lookup(target, "A");
    if (!answer || answer.exists) return;
    const takeable = TAKEABLE.test(target) && !OWNER_CODE.test(target);
    add({ rule: "dangling-cname", severity: takeable ? "high" : "medium", area: "DNS and mail", target: row.name, title: takeable ? `A stranger could take over ${row.name}` : `${row.name} points at a name that no longer exists`, evidence: `It is a CNAME to ${target}, which does not exist.`, risk: takeable ? "Anybody can register that name again and then show their own page under your domain, and collect passwords there." : "If the name is ever registered by somebody else, they control this address of yours.", solution: ["Check that nobody needs this name.", "Delete the record."], commands: [`dig +short ${row.name} CNAME`], effect: "The name stops existing. It does not lead anywhere today." });
  });
  await recordValues({ records, zones: input.zones, lookup, add, clean, area });
  const addresses = records.filter((row) => row.type === "A");
  const inner = addresses.filter((row) => row.values.some(isPrivateIp));
  const byZone = <T extends { zone: string }>(rows: T[]) => [...new Set(rows.map((row) => row.zone))].map((zone) => [zone, rows.filter((row) => row.zone === zone)] as const);
  for (const [zone, rows] of byZone(inner)) add({ rule: "private-ip", severity: "low", area: "DNS and mail", target: zone, title: `Public DNS shows private addresses of ${zone}`, evidence: some(rows.map((row) => `${row.name} (${row.values[0]})`), 10), risk: "Outsiders learn how your network is built.", solution: ["Move these names to a private DNS zone, or to Tailscale's own names."], effect: "Servers have to use the private zone to find these names." });
  if (input.known.complete) {
    const lost = addresses.filter((row) => row.values.some((ip) => isPublicIp(ip) && !input.known.ips.has(ip)));
    for (const [zone, rows] of byZone(lost)) add({ rule: "unknown-ip", severity: "medium", area: "DNS and mail", target: zone, title: `${plural(rows.length, "name")} of ${zone} ${rows.length === 1 ? "leads" : "lead"} to addresses outside your connected accounts`, evidence: some(rows.map((row) => `${row.name} (${row.values.filter((ip) => !input.known.ips.has(ip)).join(", ")})`), 12), risk: "If the address was given back, its next owner receives your visitors and can get a certificate for the name.", solution: ["For each one, check whether it is a service you still use, such as a website host.", "Delete the record if not."], sure: false });
  }

  // One plain request per name ----------------------------------------------------------------------------------
  const hosts = [...new Set([...domains, ...records.filter((row) => ["A", "CNAME", "ALIAS"].includes(row.type) && !row.name.startsWith("_") && !row.name.includes("*") && !(row.type === "A" && row.values.every(isPrivateIp))).map((row) => row.name)])].filter((name) => SAFE_NAME.test(name));
  const LIMIT = 300;
  const seen = (await pool(hosts.slice(0, LIMIT), 12, async (host) => {
    const page = await open(host).catch(() => null);
    return page ? [{ host, page, cert: await certificate(host).catch(() => null) }] : [];
  })).flat();
  if (hosts.length > LIMIT) area.missing.push(`Only the first ${LIMIT} of ${hosts.length} host names were opened.`);
  for (const { host, page } of seen) {
    const tool = TOOLS.find((item) => item.is(page));
    if (!tool) {
      if (page.status === 200 && /<title>(Index of|Directory listing for) \//i.test(page.body)) add({ rule: "open-listing", severity: "high", area: "Data leak", target: host, title: `${host} shows a list of its files to everybody`, evidence: "The start page is a folder list.", risk: "Visitors can download everything in it.", solution: ["Turn the listing off (autoindex off in nginx).", "Look for backups or settings among the files, and change any password in them."] });
      continue;
    }
    const free = tool.open(page);
    add({ rule: free ? "tool-open" : "tool-public", severity: free ? (tool.data || tool.name === "Jenkins" ? "critical" : "high") : tool.data || tool.name === "Jenkins" ? "high" : "medium", area: "Exposure", target: host, title: free ? `${tool.name} at ${host} opens without a login` : `${tool.name} at ${host} can be reached from the whole internet`, evidence: `A plain request from outside answered ${page.status}${page.headers["x-jenkins"] ? `, version ${page.headers["x-jenkins"]}` : ""}.`, risk: free ? "Anyone who finds the address can use it and read what is in it." : "It has a sign-in page, so attackers can guess passwords and use every new flaw in it.", solution: ["Allow only your VPN or office addresses in front of it, or serve it on Tailscale only.", ...(free ? ["Turn on its login today."] : []), "Then remove the public DNS record."], effect: `People and webhooks that use ${host} from elsewhere have to come through the VPN. For Jenkins, keep GitHub's webhook addresses allowed.` });
  }
  const tests = seen.filter(({ host, page }) => TEST_NAME.test(host) && page.status !== 401 && page.status !== 403).map(({ host }) => host);
  if (tests.length) add({ rule: "test-public", severity: "medium", area: "Exposure", target: domains[0], title: `${plural(tests.length, "test system")} can be opened by everybody`, evidence: some(tests, 15), risk: "Test systems have weaker passwords, older code and often a copy of real data.", solution: ["Put them behind the VPN, or allow only your addresses in nginx.", "Remove the names nobody uses."], effect: "Testers outside the VPN lose access." });
  const plain = seen.filter(({ page }) => !page.https).map(({ host }) => host);
  if (plain.length) add({ rule: "only-http", severity: "medium", area: "Configuration", target: domains[0], title: `${plural(plain.length, "host name")} ${plain.length === 1 ? "answers" : "answer"} only without encryption`, evidence: some(plain, 12), risk: "Everything sent there can be read on the way.", solution: ["Get a certificate for each, or remove the name."], sure: false });
  const told = seen.filter(({ page }) => /\/\d/.test(page.headers.server || "") || page.headers["x-powered-by"]);
  if (told.length) add({ rule: "version-header", severity: "low", area: "Data leak", target: domains[0], title: `${plural(told.length, "site")} ${told.length === 1 ? "tells" : "tell"} everybody which software version it runs`, evidence: some(told.map(({ host, page }) => `${host}: ${page.headers.server || ""} ${page.headers["x-powered-by"] || ""}`.trim()), 8), risk: "Outside reports list known flaws from this number alone, and attackers pick their tool with it.", solution: ["Set server_tokens off in nginx, and turn off X-Powered-By in the apps.", "Keep the software itself up to date: hiding the number closes no flaw."] });
  const noHsts = seen.filter(({ page }) => page.https && page.status < 400 && !page.headers["strict-transport-security"]).map(({ host }) => host);
  if (noHsts.length) add({ rule: "hsts", severity: "low", area: "Configuration", target: domains[0], title: `${plural(noHsts.length, "site")} ${noHsts.length === 1 ? "does" : "do"} not insist on encryption`, evidence: `No Strict-Transport-Security header: ${some(noHsts, 10)}.`, risk: "The first visit can be moved to plain HTTP by somebody on the same network.", solution: ["Add the header Strict-Transport-Security with max-age=31536000 in nginx, once every page works over HTTPS."] });
  for (const { host, cert } of seen) {
    if (!cert) continue;
    const days = Math.floor((cert.until - now) / 86400000);
    if (days <= 14) add({ rule: "certificate", severity: days < 0 ? "high" : days <= 3 ? "high" : "medium", area: "Configuration", target: host, title: days < 0 ? `The certificate of ${host} has run out` : `The certificate of ${host} runs out in ${plural(days, "day")}`, evidence: `Valid until ${new Date(cert.until).toISOString().slice(0, 10)}, issued by ${cert.issuer || "an unknown company"}.`, risk: "Visitors see a warning and apps refuse the connection.", solution: ["Renew it, and find out why that did not happen by itself."] });
    else if (!cert.trusted) add({ rule: "certificate-wrong", severity: "medium", area: "Configuration", target: host, title: `The certificate of ${host} is not valid for it`, evidence: cert.reason || "The name or the issuer does not match.", risk: "Visitors learn to click warnings away, and then they also do it on a fake site.", solution: ["Give the name its own certificate, or remove the DNS record."] });
  }
  area.checked.push(`${plural(domains.length, "domain")}, ${plural(records.length, "DNS record")} and ${plural(seen.length, "public host name")} that answered`);
  const kinds = new Map<string, number>();
  for (const row of records) kinds.set(row.type || "?", (kinds.get(row.type || "?") || 0) + 1);
  const unread = domains.filter((name) => !input.zones.some((zone) => clean(zone.zone) === name));
  area.coverage.push({ source: "dns", part: "Domains and every DNS record and value", count: records.length, state: unread.length ? "partly" : "checked", note: `${plural(domains.length, "domain")}: ${[...kinds].sort((a, b) => b[1] - a[1]).map(([kind, count]) => `${count} ${kind}`).join(", ") || "no records"}${unread.length ? `. The zone of ${some(unread)} is not in a connected account, so only names on public certificate lists were read. Connect its DNS provider, or name more hosts` : ""}` });
  area.coverage.push({ source: "dns", part: "Websites and certificates behind the names", count: seen.length, state: hosts.length > LIMIT ? "partly" : "checked", note: "one plain request each. No port is scanned and no password is tried" });
  return area;
}
