/**
 * The audit in words for everybody. A finding is written for the person who repairs it; this is the same problem for
 * somebody who has never opened a server: what is wrong, what it can lead to, and what to do. One entry per kind of
 * problem, so six people without a second sign-in step are one entry with six names.
 */
import { SEVERITIES, type Finding, type Severity } from "./types";

export type Plain = {
  title: string;
  /** What is wrong and what can happen, for somebody without technical knowledge. */
  means: string;
  /** What to do, in one or two sentences. */
  todo: string;
  /** The one detail of a finding that a reader needs beside its name, such as how many updates are missing. */
  detail?: (item: Finding) => string;
};

/** What each level is called, when to act, and what it means. */
export const PRIORITY: Record<Severity, { name: string; when: string; means: string }> = {
  critical: { name: "Critical", when: "Fix today", means: "Strangers can reach your data, or an attack may be going on." },
  high: { name: "High", when: "Fix this week", means: "One stolen password or one known flaw is enough to get in." },
  medium: { name: "Medium", when: "Fix this month", means: "Not dangerous alone, but it makes an attack easier or worse." },
  low: { name: "Low", when: "When there is time", means: "Good housekeeping. It makes your systems harder to attack." },
  info: { name: "Good to know", when: "Nothing to fix", means: "Facts to look over once. Tell your team if something surprises you." },
};

const first = (pattern: RegExp) => (item: Finding) => pattern.exec(item.title)?.[1] || "";
const count = (word: string) => (item: Finding) => {
  const n = /(?:^|\s)(\d+)\s/.exec(item.title.split(item.target).join(" "))?.[1];
  return n ? `${n} ${n === "1" ? word.replace(/^(\S+?)s\b/, "$1").replace(/es$/, "") : word}` : "";
};
/** "Qdrant, MongoDB" of "Qdrant (6333), MongoDB (27017) on db-1 are open to the internet". */
const opened = (item: Finding) => [...item.title.matchAll(/([A-Z][A-Za-z0-9 ,.]*?) \((\d+)\)/g)].map((m) => m[1].replace(/^[, ]+/, "").replace(/ gRPC$/, "")).filter((name, at, all) => all.indexOf(name) === at).join(", ");
const tool = first(/^(\S+(?: \S+)?) (?:at|on) /);

const e = (title: string, means: string, todo: string, detail?: Plain["detail"]): Plain => ({ title, means, todo, ...(detail ? { detail } : {}) });

export const PLAIN: Record<string, Plain> = {
  // Open to the internet
  "all-ports-open": e("Servers that let the whole internet in", "Nothing filters who may connect. Every program on these servers can be reached by anyone in the world.", "Allow only the website traffic, and close everything else."),
  "open-data": e("Databases and data services that anyone on the internet can reach", "These systems hold your data, and strangers can connect to them and try passwords. Attackers search the internet for open databases day and night, and copy or delete what they find.", "Close them to the internet. Let only your own servers and your office connect. Then change the database passwords.", opened),
  "open-admin": e("Control panels that anyone on the internet can open", "These pages control your systems. Anyone can open the sign-in page and try passwords, or use a known flaw to get in without one.", "Close them to the internet, and let your team open them over the company's private network (VPN).", opened),
  "open-metrics": e("Internal monitoring that anyone on the internet can read", "It tells strangers which systems you have and how they are doing. That is a map for an attack.", "Close it to the internet.", opened),
  "open-sign-in": e("Servers whose sign-in is open to the whole internet", "Anyone can try to sign in to these servers. Programs try thousands of passwords every day.", "Allow sign-in only from your office or your private network (VPN).", opened),
  "open-udp": e("Servers that attackers can use to flood others", "Attackers can make these servers send large amounts of traffic to someone else. Your bill grows, and your address can get blocked.", "Close these services to the internet."),
  "db-everyone": e("Databases that accept anyone on the internet", "Anyone in the world can connect and try passwords on your data.", "Allow only the addresses of your own servers and your office."),
  "db-azure-services": e("Databases that accept every Azure customer", "Anyone can rent an Azure server for a few cents and try passwords on your database from there.", "Allow only your own servers."),
  "cosmos-everyone": e("Cloud databases that accept connections from anywhere", "A leaked key is enough to read the whole database from anywhere in the world.", "Allow only the addresses of your own apps."),
  "rds-public": e("Databases with a public address", "The database can be found from the internet. Only its firewall and its password protect it.", "Make the database private, so that only your own servers can reach it."),
  "redshift-public": e("A data warehouse with a public address", "It can be found from the internet. Only its firewall and its password protect it.", "Make it private, so that only your own servers can reach it."),
  "search-public": e("A search database open to the internet", "Anyone can read, and perhaps change, everything in it.", "Allow only your own servers."),
  "aks-open": e("The control centre of your apps is open to the internet", "A leaked access file works from anywhere, and it controls all the apps that run there.", "Allow only your office, your private network and your deployment system."),
  "eks-open": e("The control centre of your apps is open to the internet", "A leaked access file works from anywhere, and it controls all the apps that run there.", "Allow only your office, your private network and your deployment system."),
  "gke-open": e("The control centre of your apps is open to the internet", "A leaked access file works from anywhere, and it controls all the apps that run there.", "Allow only your office, your private network and your deployment system."),
  "lb-inner-port": e("Internal services passed on to the internet", "A traffic distributor sends visitors from the internet to a service that is meant only for your own systems.", "Remove that rule, or allow only your own addresses."),
  "aci-public": e("Internal services opened to the internet", "Anyone can reach a service that is meant only for your own systems.", "Move it into your private network."),
  "no-nsg": e("Servers without any firewall", "Nothing filters who may connect to these servers inside your cloud network.", "Add a firewall that allows only what each server needs."),
  "tool-open": e("Internal tools that open without a password", "Anyone who knows or guesses the web address can use these tools.", "Turn on the sign-in today, and let only your own network reach them.", tool),
  "tool-public": e("Internal tools that the whole internet can open", "These tools are for your team, but anyone can reach them. An attacker can guess passwords or use a newly found flaw.", "Let only your office and your private network (VPN) reach them.", tool),
  "test-public": e("Test websites that anyone can open", "Test systems usually have weaker passwords, older software and sometimes copies of real customer data.", "Put them behind your private network (VPN), and remove the ones nobody uses.", count("test sites")),
  "nginx-inner": e("Websites that lead into internal systems", "The web server passes visitors on to an internal system without asking who they are. That system may have its own sign-in, so please check it first.", "Open the address yourself without signing in. If you see data, add a sign-in or allow only your office."),
  "published-ports": e("Internal services that listen too widely", "Programs on these servers accept connections from every network instead of only from the server itself. If the firewall is opened by mistake, they are public at once.", "Set these programs to listen only on the server itself or on its private address."),
  "open-listing": e("A website that shows a list of its files", "Visitors can see and download every file in it.", "Turn the file list off, and check the files for passwords or backups."),
  "nginx-autoindex": e("Websites that show a list of their files", "Visitors can see and download every file in them.", "Turn the file list off."),

  // Data anyone can read
  "public-bucket": e("Storage folders that anyone can read", "The files in these cloud folders can be opened by anyone in the world, without a password.", "Ask your team if a website needs these files. If not, block public access. If so, keep only those files public."),
  "public-blobs": e("Storage folders that anyone can read", "The files in these cloud folders can be opened by anyone in the world, without a password.", "Ask your team if a website needs these files. If not, turn public access off."),
  "public-blobs-allowed": e("Storage where one wrong click makes files public", "The files are private today, but the setting that keeps them private for good is off.", "Turn off public access for the whole storage account."),
  "bucket-block-off": e("Storage where one wrong click makes files public", "The files are private today, but the setting that keeps them private for good is off.", "Turn on the block for public access."),
  "bucket-acls": e("Storage where single files can be made public", "One file can be made public by mistake, and nobody would notice.", "Manage access for the whole folder instead of for each file."),
  "public-snapshot": e("Disk copies that strangers can take", "Anyone with an AWS account can make their own copy of this disk, with everything on it.", "Make the copy private today, and change the passwords that were on it."),
  "public-image": e("Server copies that strangers can start", "Anyone with an AWS account can start their own copy of this server and look inside.", "Make it private today, and change the passwords that were on it."),
  "public-db-snapshot": e("Database copies that strangers can take", "Anyone with an AWS account can restore your database and read it.", "Make the copy private today."),
  "disk-sas": e("Disks that can be downloaded with a link", "Whoever has the link can copy the whole disk.", "Cancel the link if nobody is copying the disk right now."),
  "snapshot-sas": e("Disk copies that can be downloaded with a link", "Whoever has the link can copy the whole disk.", "Cancel the link if nobody is copying the disk right now."),
  "acr-anonymous": e("Your software can be downloaded by anyone", "Your app packages hold your source code and often passwords.", "Turn off downloads without a sign-in."),
  "ecr-public": e("Your software can be downloaded by anyone", "Your app packages hold your source code and often passwords.", "Allow only your own accounts."),
  "bigquery-public": e("Data tables that anyone can read", "Anyone with a Google account can read this data.", "Take the public access away today."),
  "project-public:": e("Strangers have rights in your Google Cloud project", "Anyone with a Google account can use a part of your project.", "Take this right away today."),
  "queue-public": e("Message queues that anyone can use", "Strangers can read the messages between your apps, or send false ones.", "Allow only your own accounts.", count("queues")),
  "sensitive-served": e("Your website may have handed out secret files", "Attackers asked for files that usually hold passwords, and the website answered \"OK\". Often this is harmless, because some websites answer every request with their normal page. It has to be checked.", "Open one of the addresses listed in the technical file. If you see passwords and not your normal page, change all of them today."),
  "start-page-answers": e("Requests for secret files get your normal page", "Attackers asked for files with passwords, and your website answered with its normal page. No secret was sent.", "Nothing urgent. Your team can let the website answer \"not found\" instead."),
  "webroot-secrets": e("Secret files lie in a public website folder", "Anyone who guesses the address can download files with passwords or source code.", "Move the files away, and change every password in them."),
  "readable-secrets": e("Password files that every user of a server can open", "One hacked app on the server is enough to read these passwords.", "Let only the owner open these files."),
  "dns-secret": e("A password may be visible in your public domain records", "Everyone in the world can read these records.", "Remove the record, and change that password today."),

  // Passwords and people
  "user-mfa": e("People who sign in to AWS with only a password", "If one of these passwords is stolen or guessed, a stranger is inside your cloud account. A second step, such as a code on the phone, stops that.", "Ask each person to turn on two-step sign-in (MFA). Remove the ones who no longer need access."),
  "root-mfa": e("The main AWS account has no two-step sign-in", "Whoever gets this one password owns everything in the account.", "Turn on two-step sign-in (MFA) for the main account today."),
  "root-key": e("The main AWS account has a master key", "Whoever finds this key owns everything in the account.", "Find out which program uses it, give that program its own limited key, and delete the master key."),
  "iam-password-policy": e("AWS accepts short passwords", "Short passwords are easy to guess.", "Require at least 14 characters."),
  "old-key:": e("Access keys that have not been changed for a long time", "A key works like a password for programs. The older it is, the more old laptops, chats and backups it may lie in.", "Make a new key for each program, switch the program over, and then delete the old key.", (item) => { const n = /is (\d+) days/.exec(item.title)?.[1]; return n ? `${n} days old` : ""; }),
  "old-sa-key": e("Google access keys that have not been changed for a long time", "A key works like a password for programs. The older it is, the more places it may lie in.", "Make new keys, switch the programs over, and then delete the old ones.", count("keys")),
  "storage-old-key": e("Storage keys that have not been changed for years", "Whoever finds an old key in a laptop or a backup can open all the files.", "Change the keys one at a time, and switch the apps over."),
  "no-login:": e("Internal systems that need no password", "Any program that can reach them can read the data, and often change it. One hacked app on the same network is enough.", "Turn on a password, and give it to the apps at the same time, so that they keep working.", first(/^(.+?) on /)),
  "db-no-password": e("Databases set up to work without a password", "Any program that can reach the database can read and change everything in it.", "Give each app its own user and password."),
  "db-weak-login": e("Databases that use an old way to check passwords", "The old way is easier to break if somebody can listen on the network.", "Switch the database to the modern way (SCRAM), and set each password again."),
  "no-password-user": e("Accounts that may need no password", "Someone at the machine or on the network may get in without a password. Windows sometimes reports this for accounts that do have one, so please check first.", "Make sure that each account has a password."),
  "ssh-empty": e("Servers that accept empty passwords", "Accounts without a password can sign in.", "Turn this setting off today."),
  "ssh-password": e("Servers that accept a password to sign in", "One guessed or leaked password is enough to get in. Key files are much safer.", "Give each person and program a key file, and then turn password sign-in off."),
  "win-autologon": e("A Windows password is saved in readable form", "Every program and user on the machine can read it.", "Turn automatic sign-in off, and change that password."),
  "win-admins": e("Windows machines with many administrators", "Each of these accounts is enough to take over the machine.", "Keep two administrators, and make the others normal users.", count("administrators")),
  "uid0": e("Extra accounts with full power over a server", "A hidden second master account is a common trick of attackers.", "Ask your team who made it. Remove it if nobody knows."),
  "docker-group": e("Users with more power over a server than it seems", "These users can take full control of the server through the app system (Docker).", "Keep only the users who need this."),
  "many-owners": e("Too many people own your whole Azure account", "One stolen owner account is enough to take or delete everything.", "Keep two or three owners, and give the others only what their work needs.", count("owners")),
  "many-contributors": e("Too many people can change everything in Azure", "Each account is one more password that can be stolen.", "Give people rights only for the systems they work on.", count("people")),
  "many-admins": e("Too many full administrators in AWS", "Each one is enough to take or delete everything.", "Keep two or three, and give the others only what their work needs.", count("administrators")),
  "app-full-rights": e("A program login that can change your whole cloud account", "A program's login has no two-step protection. If it leaks, everything in the account can be changed or deleted.", "Limit the login to the systems it needs."),
  "app-full-rights:": e("Program logins that can change your whole Google project", "If one of these logins leaks, everything in the project can be changed or deleted.", "Limit each login to the systems it needs.", count("logins")),
  "vm-full-rights": e("Servers that hold the keys to your whole cloud account", "Whoever breaks into one of these servers controls everything else too.", "Give the server only the rights its apps need."),
  "custom-star-role": e("Access rights that allow everything", "A right with a harmless name gives full power.", "List only the actions that are needed."),
  "policy-star": e("Access rights that allow everything", "A right with a harmless name gives full power.", "List only the actions that are needed."),
  "role-everyone": e("Strangers can use your AWS access rights", "Every AWS customer in the world can take on these rights in your account.", "Allow only your own accounts, today."),
  "role-foreign": e("Other companies' accounts have access to your AWS", "If one of them is broken into, the attacker reaches you too. It is often a normal service you use.", "Check that you know each account. Remove the ones you do not."),
  "imds-v1": e("Servers that give away their cloud login too easily", "A small flaw in a website is enough to steal the server's cloud login.", "Switch on the newer, protected way (IMDSv2)."),
  "lambda-public": e("Functions that every AWS customer can run", "Strangers can run your code and use your data and your budget.", "Allow only your own accounts."),
  "lambda-open-url": e("Functions that anyone can call", "Anyone with the web address can run this code. That is fine only if it is meant for the public.", "Add a sign-in if it is not meant for the public."),
  "run-public": e("Google services that anyone can call", "Anyone with the web address can use them. That is fine for a public website.", "Check the list, and add a sign-in where it is not meant for the public.", count("services")),
  "jenkins-open": e("Your deployment system opens without a sign-in", "It holds passwords and can change your live systems.", "Turn off access without a sign-in today."),
  "monitoring-open": e("Your monitoring can be read without a password", "It shows your systems, their names and their problems. For an attacker that is a map.", "Add a password, and let only your own network reach it.", tool),
  "acr-admin": e("Your app store of packages uses one shared password", "Whoever has it can replace the software you install.", "Give each program its own login, and turn the shared one off."),
  "env-secrets": e("Passwords kept in app settings", "Whoever gets into the server can read these passwords. This is common, and only dangerous after a break-in.", "Move the passwords into your key vault, the important ones first.", (item) => { const n = /settings of (\d+) container/.exec(item.title)?.[1]; return n ? `${n} ${n === "1" ? "app" : "apps"}` : ""; }),
  "storage-key-used": e("Apps that open storage with the master key", "One hacked app can then read and delete all the files.", "Give each app its own limited access."),
  "secret-old": e("Passwords in the vault older than a year", "The longer a password lives, the more people and copies know it.", "Change them one at a time, the database and cloud passwords first.", count("passwords")),
  "secret-expired": e("Passwords in the vault past their end date", "An app may stop working, or nobody changes the password any more.", "Change each one and give it a new end date.", count("passwords")),
  "vault-any-network": e("Password vaults that can be opened from any network", "The vault still asks for a login. But if a login leaks, it works from anywhere in the world.", "Allow only your own servers and your office."),
  "vault-purge": e("Password vaults that can be wiped for good", "Someone with access could delete every password, and nothing brings them back.", "Turn on protection against final deletion."),
  "vault-no-log": e("Nobody records who reads your passwords", "If a password leaks, you cannot find out who read it.", "Turn on the vault's log."),

  // Signs of an attack
  "defender-alert:": e("Azure reports a security warning", "Microsoft's protection saw something suspicious happen. This is more than a setting.", "Open the warning in Microsoft Defender for Cloud today, and follow its advice."),
  "guardduty:": e("AWS reports a security warning", "Amazon's protection saw something suspicious happen. This is more than a setting.", "Open the warning in AWS GuardDuty today, and follow its advice."),
  "malware-process": e("An attack program is running", "Someone most likely controls this machine.", "Cut the machine off from the network, but leave it on. Call a specialist today."),
  "win-threat": e("Harmful software was found on a Windows machine", "It was found, but it may have done damage before that.", "Look at what was done with it, run a full scan, and change the passwords used on that machine."),
  "odd-process": e("Programs that run from unusual places", "Attackers often start their tools there, but installers do too.", "Ask your team who started them."),
  "ld-preload": e("A hidden add-on is loaded into every program", "Attackers use this to stay hidden. A few normal tools use it too.", "Ask your team if they know it. If not, treat the server as broken into."),
  "odd-cron": e("Code that downloads itself or starts hidden", "This is how attackers come back after a restart. A few normal updaters look the same.", "Look at what it starts. Remove it if nobody knows it."),
  "ssh-guessed": e("Someone may have guessed a password", "After many wrong tries, a sign-in from the same address worked.", "Ask your team if it was one of them. If not, treat the server as broken into."),
  "ssh-attack": e("Someone keeps trying passwords on your servers", "Programs on the internet try passwords around the clock. No successful break-in was seen here.", "Allow sign-in only from your office or private network (VPN). The attempts then stop."),
  "ssh-from-outside": e("Sign-ins from the internet in the last 7 days", "These people or programs signed in from outside your private network.", "Check that you know every address in the list of the technical file."),
  "web-probes": e("Scanners look for weak spots on your websites", "Every public website sees this. It matters only if one of them finds something.", "Limit how many requests one visitor can send, or put a protection service such as Cloudflare in front."),
  "one-loud-client": e("One visitor makes most of the requests", "It can be your own system or a customer, but also someone who copies your site or overloads it.", "Find out who it is, and block or slow it down if you do not know it."),
  "syn-flood": e("A server may be under a flood attack right now", "So many false connections arrive that real visitors may not get through.", "Put a protection service such as Cloudflare in front of the site."),
  "conntrack-full": e("A server is close to its connection limit", "When the limit is reached, new visitors are turned away.", "Find out who holds the connections."),
  "bad-outbound": e("A server talks to an address that attackers often use", "It can be a program that misuses your server, but a few normal programs do this too.", "Find the program behind it. If nobody knows it, cut the server off."),
  "unknown-neighbour": e("Unknown machines use your database", "It may be a forgotten server, or someone who is already inside your network.", "Find out which machines these are, and allow only the ones you know."),
  "win-log-cleared": e("Someone deleted a security log", "Attackers do this to hide what they did.", "Ask your team who did it. If nobody did, treat the machine as broken into."),
  "sensitive-changes": e("Important changes in Azure in the last 7 days", "New access rights, opened firewalls and similar changes. They are normal when your team made them.", "Read the list in the technical file, and check that you know each name."),

  // Domains, mail and certificates
  "dangling-cname": e("Web addresses that lead nowhere", "These names point to a website that no longer exists. In some cases a stranger can take the old place and show their own page under your name.", "Delete these names if nobody needs them."),
  "dead-delegation": e("A part of your domain that a stranger could take over", "You handed this part to a provider where it no longer exists. Someone else may create it there and control it.", "Delete the entry, or create it again at the provider now."),
  "dead-mail-host": e("Mail that is sent to a server that does not exist", "Mail for this name is lost, or a stranger who registers the server's name receives it.", "Delete the entry, or correct it."),
  "unknown-ip": e("Web addresses that lead to servers we do not know", "These names point to addresses outside the cloud accounts we can see. Many are normal website hosts. If an address is no longer yours, its next owner receives your visitors.", "Go through the list in the technical file, and delete the names you no longer use.", count("names")),
  "dns-wildcard": e("Every invented name leads to your servers", "Someone can use a made-up name under your domain that looks real.", "List the names you use, and remove the catch-all entry."),
  "stale-zone": e("Domain settings that are not in use", "People may change settings here and nothing happens.", "Find out where the domain is really managed, and delete the unused copy."),
  "spf": e("Anyone can send mail in your name", "False invoices and password mails that look like yours reach your customers.", "Add a record that lists who may send mail for you (SPF)."),
  "dmarc": e("Fake mail in your name is not stopped", "Other mail systems are not told to refuse mail that only pretends to be from you.", "Set the DMARC record to watch first, and then to refuse."),
  "mta-sts": e("Mail to you may travel without encryption", "Someone on the way could read it. This is rare.", "Publish the mail encryption rule (MTA-STS)."),
  "caa": e("Any company may issue certificates for your domain", "A certificate proves that a website is yours. It is safer to name the companies that may issue one.", "Add a record that names your certificate companies (CAA)."),
  "dnssec": e("Your domain entries are not signed", "In rare cases someone could send visitors to a false site.", "Turn on DNSSEC at your domain provider."),
  "public-names": e("Everyone can list the names of your websites", "This is how outsiders find your servers. It is normal on the internet and needs no break-in. Strangers who send you a report about your security usually start here.", "You cannot hide the names. Make sure that what is behind them is closed.", count("names")),
  "private-ip": e("Your public domain shows internal addresses", "Outsiders learn how your network is built.", "Move these names into a private directory."),
  "only-http": e("Websites without encryption", "Everything sent to these sites, passwords too, can be read on the way.", "Add a certificate, or remove the name.", count("sites")),
  "hsts": e("Websites that do not insist on encryption", "On a public Wi-Fi, a visitor could be moved to an unprotected copy of the site.", "Add the setting that forces encryption (HSTS).", count("sites")),
  "certificate": e("Certificates that have run out or will soon", "Visitors see a warning, and apps stop connecting.", "Renew them, and find out why it did not happen by itself."),
  "cert-file": e("Certificates that have run out or will soon", "Visitors see a warning, and apps stop connecting.", "Renew them, and find out why it did not happen by itself."),
  "certificate-wrong": e("Websites with the wrong certificate", "Visitors see a warning. They learn to click it away, and then also do so on a false site.", "Give each site its own certificate, or remove the name."),
  "version-header": e("Websites that tell everyone their software version", "Attackers use the version to choose their tools.", "Hide the version, and keep the software up to date.", count("sites")),
  "nginx-version": e("Web servers that tell everyone their version", "Attackers use the version to choose their tools.", "Hide the version, and keep the software up to date."),

  // Traffic and encryption
  "own-traffic-outside": e("Your own servers talk to each other over the open internet", "The doors between them have to stay open to the world for this, and others could listen.", "Let them use private addresses, and then close the public doors."),
  "plain-outside": e("Apps send data over the internet without encryption", "Anyone on the way can read the data and the passwords.", "Switch these connections to the encrypted form, and then change the passwords."),
  "plain-inside": e("Servers talk to each other without encryption", "Whoever breaks into one server may read the data of the others.", "Turn on encryption, the databases first."),
  "test-to-prod": e("Test systems are connected to live systems", "Test systems are protected less. A break-in there can reach your live data.", "Separate the two, and give the test systems their own database."),
  "db-all-neighbours": e("Every server can reach the database", "One hacked website server is enough to get to your data.", "Allow only the servers that need the database."),
  "outbound-open": e("Servers may connect to anywhere", "Harmful software could send your data out, and nothing would stop it.", "Allow only the destinations your servers need, the database servers first."),
  "outside-destinations": e("Where your servers connect on the internet", "A list of the places your servers talk to.", "Look it over in the technical file, and ask about names you do not expect."),
  "dead-address": e("App settings that point to machines that do not exist", "The next machine that gets this address would receive the app's password.", "Correct or remove these settings."),
  "foreign-peering": e("A network of another account is joined to yours", "Whoever breaks into that network can reach yours.", "Check that you know it. Remove the link if you do not need it."),
  "default-group": e("Servers that trust each other completely", "One server that is broken into reaches all the others.", "Give each kind of server its own firewall rules."),
  "db-plain": e("Databases that accept connections without encryption", "Someone on the network can read the password and the data.", "Turn on encryption in the apps, and then require it."),
  "rds-plain": e("Databases that are not encrypted on disk", "Whoever gets a copy of the disk can read the data.", "Copy the database into an encrypted one at a quiet time."),
  "db-old-tls": e("Databases that accept outdated encryption", "Old encryption can be broken.", "Require the current version (TLS 1.2)."),
  "redis-plain": e("Fast data stores without encryption", "Someone on the network can read the password and the data.", "Switch the apps to the encrypted connection, and turn the other one off."),
  "redis-any-network": e("Fast data stores that accept every network", "A leaked key works from anywhere in the world.", "Allow only your own servers."),
  "cache-weak": e("Fast data stores that trust everyone in the network", "One hacked server is enough to read the data.", "Turn on a password and encryption."),
  "storage-any-network": e("Storage that can be opened from any network", "The files still need a key. But if a key leaks, it works from anywhere in the world. Some of these hold database backups.", "Find out who uses each one, allow only them, and block the rest. Start with the backups."),
  "any-network:": e("Cloud services that accept a key from any network", "If a key leaks, it works from anywhere in the world.", "Allow only your own servers."),
  "storage-tls": e("Storage that still accepts outdated encryption", "Old encryption can be broken by someone who listens on the way.", "Require the current version (TLS 1.2)."),
  "nginx-tls": e("Web servers that still accept outdated encryption", "Old encryption can be broken by someone who listens on the way.", "Allow only the current versions (TLS 1.2 and 1.3)."),
  "nginx-http": e("Websites that also work without encryption", "Visitors can end up on the unprotected version, where others can read along.", "Send every visitor to the encrypted version."),
  "app-http": e("Apps that answer without encryption", "Passwords can be read on the way.", "Turn on \"HTTPS only\"."),
  "aca-http": e("Apps that answer without encryption", "Passwords can be read on the way.", "Turn off access without encryption."),
  "lb-http": e("Traffic passed on without encryption", "Passwords can be read on the way.", "Send every visitor to the encrypted version."),
  "cdn-http": e("Websites that answer without encryption", "Passwords can be read on the way.", "Send every visitor to the encrypted version.", count("sites")),
  "storage-sftp": e("Storage with an extra sign-in for file transfer", "It is one more door on which passwords and keys can be tried.", "Turn it off if nobody uses it."),
  "ebs-plain": e("Server disks that are not encrypted", "Whoever gets a copy of the disk can read it.", "Turn on encryption for new disks, and replace the old ones over time.", count("disks")),
  "efs-plain": e("Shared drives that are not encrypted", "Whoever gets a copy can read the files.", "Move the files to an encrypted drive.", count("drives")),
  "win-bitlocker": e("Windows machines with unencrypted disks", "Whoever takes the disk out can read everything on it.", "Turn on BitLocker, and keep the recovery key in your vault."),

  // Floods
  "ddos-plan": e("Little protection against flood attacks", "In a flood attack, masses of false visitors take a website offline. Your servers have only the basic protection that every customer gets.", "Put a protection service such as Cloudflare in front of your websites. It also hides your servers' addresses.", (item) => /^(\d+)/.exec(item.title)?.[1]?.concat(" public addresses") || ""),
  "no-waf": e("No filter in front of your websites", "Attack requests and password guessing reach your apps directly.", "Put a web filter such as Cloudflare in front of the public websites."),
  "gateway-no-waf": e("The entrance to your apps has no attack filter", "Attack requests reach your apps directly.", "Switch the entrance to the version with a web filter (WAF)."),
  "no-rate-limit": e("Websites that answer any number of requests", "One person with a script can slow a website down or try passwords without end.", "Limit how many requests one visitor can send."),
  "syn-cookies": e("Protection against connection floods is off", "Even a small flood takes the server offline.", "Turn the protection on."),

  // Updates
  "security-updates": e("Servers with missing security updates", "The flaws are publicly known, and attackers have tools for them.", "Make a backup copy, and then install the updates at a quiet time.", count("updates missing")),
  "stale-lists": e("Servers that have not looked for updates", "New flaws stay open, and nobody notices.", "Let the server look for updates, and install them.", count("days")),
  "no-auto-updates": e("Servers that do not install security updates by themselves", "Each new flaw stays open until someone remembers it.", "Turn on automatic security updates."),
  "needs-reboot": e("Servers that need a restart to finish their updates", "Until the restart, the old version with its known flaws keeps running.", "Restart each one at a quiet time, and check that the apps come back."),
  "win-updates": e("Windows machines with missing updates", "Microsoft closes known flaws every month, and attackers use them within days.", "Install the updates at a quiet time, one machine at a time."),
  "win-old": e("A Windows version that gets no more free updates", "New flaws are never closed.", "Move to a current version of Windows."),
  "jenkins-old": e("Your deployment system (Jenkins) is outdated", "Its known flaws are public, and it holds the keys to your live systems.", "Make a backup copy, and then update it at a quiet time."),
  "gpu-toolkit": e("An app can break out of its box on a GPU server", "A known flaw lets one app take over the whole server.", "Update the NVIDIA container toolkit."),

  // How machines are set up
  "privileged-container": e("Apps with full power over their server", "If one of these apps is hacked, the attacker controls the whole server.", "Take the extra rights away. Some monitoring and AI apps need a few of them, so test afterwards."),
  "root-containers": e("Apps that run with more rights than they need", "If such an app is hacked, the attacker has an easier way to the rest of the server.", "Let each app run as a normal user, step by step.", (item) => /^(\d+ of \d+)/.exec(item.title)?.[1]?.concat(" apps") || ""),
  "docker-sock": e("Apps that can control all other apps", "If one of them is hacked, the attacker controls the whole server.", "Remove this right, or keep it only for tools that need it."),
  "host-mount": e("Apps that can open the server's own files", "If one of these apps is hacked, the attacker reaches the files of the whole server.", "Give each app only the folder it needs."),
  "sock-world": e("Every user of a server can control all apps", "Any user, or one hacked app, can take over the server.", "Allow only administrators."),
  "restarting": e("Apps that keep crashing", "The app does not work as it should, and the repeated starts can hide a real problem.", "Look at the app's messages to see why it stops, or remove it if nobody needs it.", (item) => { const n = /^(\d+) container/.exec(item.title)?.[1]; return n ? `${n} ${n === "1" ? "app" : "apps"}` : ""; }),
  "debug-on": e("Apps that run in test mode", "Error pages then show code and sometimes passwords to visitors.", "Turn test mode off."),
  "app-weak": e("Web apps with unsafe settings", "Each of these settings gives an attacker one more way in.", "Correct the settings listed in the technical file."),
  "writable-etc": e("Any user can change a server's settings", "A normal user can give themselves full power.", "Let only the administrator change these files."),
  "host-firewall": e("Servers without a firewall of their own", "They depend on the outer firewall only. If that is opened by mistake, nothing else stops a visitor.", "Turn on the server's own firewall."),
  "disk-full": e("Disks that are nearly full", "A full disk stops databases and apps.", "Find out what uses the space, and clean it up.", (item) => /(\d+)% full/.exec(item.title)?.[1]?.concat("% full") || ""),
  "win-firewall": e("Windows machines with the firewall off", "Every machine on the network can reach all their services.", "Allow what is needed, and turn the firewall on."),
  "win-defender-off": e("Windows machines without virus protection", "Harmful software runs without being stopped.", "Turn the virus protection on."),
  "win-defender-old": e("Virus protection that is out of date", "New harmful software is not recognised.", "Update it, and find out why it stopped."),
  "win-exclusions": e("Folders that the virus scanner skips", "Harmful software likes to hide there. Databases sometimes need such an exception.", "Check that you know each one, and remove the others."),
  "win-rdp-nla": e("Remote Desktop shows its sign-in to everyone", "Some flaws in it can be used without a password.", "Require the sign-in before the connection opens, and allow it only over your private network."),
  "win-smb1": e("A Windows machine uses very old file sharing", "The WannaCry attack spread this way, without a password.", "Turn the old version (SMB 1) off."),
  "win-uac": e("Programs get full power without asking", "Harmful software needs no second step.", "Turn on the Windows question \"Do you want to allow this?\"."),
  "win-share": e("Shared folders that everyone on the network can open", "Anyone on the network can read the files, and perhaps change them.", "Share each folder only with the people who need it."),

  // Backups and records
  "vm-no-backup": e("Servers without a backup", "After an attack or a mistake, the server and its data may be gone for good.", "Turn on a daily backup, the database servers first, and test one.", count("servers")),
  "rds-no-backup": e("Databases without a backup", "After an attack or a mistake, the data is gone for good.", "Turn on daily backups today."),
  "db-no-backup": e("Databases without a backup", "After an attack or a mistake, the data is gone for good.", "Turn on daily backups today."),
  "table-no-backup": e("Data tables without a backup", "After a mistake or an attack, the data cannot be brought back.", "Turn on the backup for these tables.", count("tables")),
  "db-short-backup": e("Database backups that are kept only a few days", "Damage that is found a week later cannot be undone.", "Keep the backups for 14 days."),
  "storage-soft-delete": e("Storage where deleted files are gone for good", "A mistake or an attacker with a key can delete files, and nothing brings them back.", "Keep deleted files for 14 days."),
  "no-flow-logs": e("Nobody records who connects to your network", "After an attack you cannot see where it came from or what was taken.", "Turn on the network log, and keep it for 30 days."),
  "activity-log": e("The record of changes in Azure is not kept", "After an attack nobody can see who changed what.", "Save this record for a year."),
  "no-cloudtrail": e("AWS keeps no full record of who did what", "After an attack nobody can see who changed what.", "Turn on the record (CloudTrail) for all regions."),
  "db-no-audit": e("Databases that keep no record of who reads them", "A theft of data leaves no trace.", "Turn on the record."),
  "defender-off": e("Azure does not watch your systems for attacks", "Harmful software and strange sign-ins are not reported to you.", "Turn on Microsoft Defender for Cloud for servers, storage and vaults. It costs money, so look at the price first."),
  "defender-advice": e("Microsoft lists more advice for your Azure account", "These are settings that Microsoft itself calls unsafe.", "Go through the list in Microsoft Defender for Cloud, the most important ones first.", count("points")),
  "no-guardduty": e("AWS does not watch your systems for attacks", "Stolen keys and strange activity are not reported to you.", "Turn on AWS GuardDuty."),
  "no-guard": e("Servers where nobody would notice a break-in", "Attacks are found only by accident.", "Install a watcher on these servers that sends warnings to your team."),
  "alerts-firing": e("Warnings that are active right now", "Your monitoring reports problems. A warning that stays on for long is one that people stop reading.", "Look into each one, or remove warnings that say nothing.", count("warnings")),
  "targets-down": e("Your monitoring gets no answer from some systems", "Nobody notices when something goes wrong there.", "Repair the connection, or remove systems that no longer exist."),
  "no-alert-rules": e("Your monitoring never warns anyone", "It collects numbers, but nobody is told when something is wrong.", "Add warnings for: server down, disk nearly full, apps that crash, and many failed sign-ins."),
  "servers-unwatched": e("Servers that nobody watches", "A full disk or an outage there is not noticed.", "Add them to your monitoring.", count("servers")),
  "unused-ip": e("Public addresses that nobody uses", "They cost money, and the next machine that gets one is public at once.", "Delete them after checking that no web address uses them."),
};

/** What a fix changes, in plain words, where the finding says it in technical ones. Empty means nothing worth a line. */
const CUT_OFF = "Whoever connects from outside is cut off, unless you keep their address on the list. Connections inside your own network keep working.";
const CARE: Record<string, string> = {
  "all-ports-open": CUT_OFF,
  "open-data": CUT_OFF,
  "open-admin": CUT_OFF,
  "open-metrics": CUT_OFF,
  "open-udp": CUT_OFF,
  "open-sign-in": `${CUT_OFF} The agent and your deployment system sign in here too, so keep their addresses.`,
  "tool-public": "People who use the tool from elsewhere need the VPN. Services that call it from outside have to stay on the list.",
  "test-public": "Testers need the VPN.",
  "public-bucket": "Websites or apps that show these files without a sign-in stop showing them.",
  "published-ports": "The apps restart once. Other machines have to use the private address.",
  "privileged-container": "The app restarts once.",
  "nginx-inner": "Visitors who are not on the list get an error.",
  "old-key:": "Programs that still use the old key stop working, so switch them over first.",
  "app-full-rights": "An app stops working where you take away a right that it needs. The DevOps agent may be one of these apps.",
  "vault-any-network": "A server that is not on the list can no longer read its passwords. Put the agent's server on the list too.",
  "ssh-attack": "Someone who types a wrong password several times is locked out for a while.",
  "ssh-password": "The agent needs a key file there first, or it loses access.",
  "own-traffic-outside": "The apps have to be restarted once. Test the new address before you close the old way.",
  "ddos-plan": "The websites get a new entry in your domain settings.",
  "security-updates": "Some services restart for a few seconds. The server itself is not restarted.",
  "stale-lists": "",
  "no-auto-updates": "Updates are installed at night. A service can restart for a few seconds.",
  "defender-off": "Microsoft charges for each system and month.",
  "vm-no-backup": "Microsoft charges for each server and for the space.",
  "monitoring-open": "Everything that reads the monitoring, the agent too, needs the password at the same moment.",
};
/** The agent can write a plan for most problems. These need a person: a phone, a decision or a look with their own eyes. */
const PERSON = new Set(["user-mfa", "root-mfa", "root-key", "sensitive-served", "start-page-answers", "nginx-inner", "no-password-user", "odd-process", "one-loud-client", "win-exclusions", "ddos-plan", "no-waf", "role-foreign", "many-owners", "many-contributors", "many-admins", "foreign-peering"]);

/** The entry of a rule. "old-key:AB12" and "no-login:redis" belong to one entry each. */
const keyOf = (rule: string) => (PLAIN[rule] ? rule : rule.includes(":") ? `${rule.split(":")[0]}:` : rule);
export const plainOf = (rule: string): Plain | undefined => PLAIN[keyOf(rule)];

export type Place = { id: string; name: string; detail: string; sure: boolean };
export type Entry = {
  severity: Severity;
  title: string;
  means: string;
  todo: string;
  /** What stops working while it is repaired, when it is the same everywhere. */
  care: string;
  /** The number of the same kind of problem at a more urgent level, or 0. */
  worse: number;
  /** Who can repair it. */
  who: "agent" | "plan" | "team" | "";
  places: Place[];
};

export const WHO: Record<Entry["who"], string> = {
  agent: "The agent can do this for you. It shows you its plan first and waits for your approval.",
  plan: "The agent can prepare a plan for you to approve.",
  team: "Your team has to do this. The steps are in the technical file.",
  "": "",
};

/** Similar findings of one level as one entry, in the order of the findings: the worst first, then the ones that are certain. */
export function entriesOf(findings: Finding[]): Entry[] {
  const groups = new Map<string, Finding[]>();
  for (const item of findings) {
    const key = `${item.severity} ${keyOf(item.rule || item.id)}`;
    groups.set(key, [...(groups.get(key) || []), item]);
  }
  const entries = [...groups.values()].map((items): Entry => {
    const [one] = items;
    const plain = plainOf(one.rule || "");
    const effects = new Set(items.map((item) => item.effect || ""));
    const names = new Map<string, Place>();
    for (const item of items) names.set(item.id, { id: item.id, name: item.target, detail: plain?.detail?.(item) || "", sure: item.sure });
    return {
      severity: one.severity,
      title: plain?.title || one.title,
      means: plain?.means || one.risk,
      todo: plain?.todo || one.solution.join(" "),
      care: CARE[keyOf(one.rule || "")] ?? (effects.size === 1 ? [...effects][0] : ""),
      who: one.severity === "info" ? "" : items.some((item) => item.fix?.length || item.keepSome?.steps.length) ? "agent" : PERSON.has(one.rule) || one.source === "gcp" || one.source === "dns" || one.area === "Attack signs" ? "team" : "plan",
      worse: 0,
      places: [...names.values()],
    };
  });
  // What is only possible comes after what is certain, within its level.
  // Then in the order of the list above: open doors first, records and backups last. An attack that is going on comes before everything.
  const order = Object.keys(PLAIN);
  const place = [...groups.values()].map(([one]) => (one.severity === "critical" && one.area === "Attack signs" ? -1 : (order.indexOf(keyOf(one.rule || "")) + 1 || order.length + 1)));
  const doubt = (entry: Entry) => Number(entry.places.every((item) => !item.sure));
  return entries.map((entry, at) => ({ entry, at: place[at] })).sort((a, b) => SEVERITIES.indexOf(a.entry.severity) - SEVERITIES.indexOf(b.entry.severity) || doubt(a.entry) - doubt(b.entry) || a.at - b.at).map((row, at, all) => {
    const same = all.findIndex((other) => other.entry.title === row.entry.title);
    return same < at ? { ...row.entry, title: `${row.entry.title} (less urgent)`, worse: same + 1 } : row.entry;
  });
}

/** Why a part was not read, without the technical reason. The technical file has the full one. */
export function plainGap(note: string) {
  const reasons: [RegExp, string][] = [
    [/Directory\.Read/i, "The agent needs permission to read your list of people."],
    [/no account is connected|not connected|no sign-in/i, "It is not connected to the agent yet."],
    [/offline/i, "It was switched off or offline."],
    [/did not accept|refused the login|Permission denied/i, "It did not accept the agent's login."],
    [/Could not connect|no answer|timed out|not running|SSH key/i, "The agent could not connect to it."],
    [/no admin rights|no sudo/i, "The agent has no administrator rights there, so some checks were not possible."],
    [/refused|did not let|needs the|Reader/i, "The agent's login is not allowed to read all of this."],
    [/people's own computers/i, "The agent does not open people's own computers."],
    [/open during the audit/i, "The agent sees only the connections that are open while it looks."],
    [/Jobs, plugins/i, "The agent read its version and its sign-in, but not its jobs, add-ons or stored passwords."],
    [/crt\.sh|certificate list/i, "The public list of names did not answer."],
  ];
  return reasons.find(([pattern]) => pattern.test(note))?.[1] || (note ? `${note.charAt(0).toUpperCase()}${note.slice(1).replace(/\.?$/, ".")}` : "The technical file has the details.");
}
