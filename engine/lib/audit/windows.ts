/**
 * Inside a Windows machine. Several short PowerShell scripts, because one Windows command line holds about 8000 characters.
 * They only read (Get-*, Test-*, netstat-like lists), and print names, counts and settings, never a password.
 */
import { finding, isPublicIp, plural, some, type AreaResult, type Draft } from "./types";
import { hostOf, noLogin, one, portOf, readFacts, words, type AuditedServer, type Box, type Flow, type ServerFacts } from "./server";

const HEAD = "$ErrorActionPreference='SilentlyContinue';$ProgressPreference='SilentlyContinue';";
const PARTS = [
  `'@@self'
$a=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if($a){'root yes'}else{'root no'}
$o=Get-CimInstance Win32_OperatingSystem
'os '+$o.Caption+' '+$o.Version
'up '+[int]((Get-Date)-$o.LastBootUpTime).TotalSeconds
$d=Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'"
if($d.Size){'disk '+[int](100-100*$d.FreeSpace/$d.Size)+'%'}
if((Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired') -or (Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending')){'reboot yes'}
'@@updates'
$h=Get-HotFix|Where-Object InstalledOn|Sort-Object InstalledOn -Descending|Select-Object -First 1
if($h){'last '+$h.InstalledOn.ToString('yyyy-MM-dd')+' '+$h.HotFixID}
$n=(Get-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU').NoAutoUpdate
if($n -eq 1){'auto off'}
'@@firewall'
Get-NetFirewallProfile|ForEach-Object{'profile '+$_.Name+' '+$_.Enabled+' '+$_.DefaultInboundAction}
'@@defender'
$m=Get-MpComputerStatus
if($m){'live '+$m.RealTimeProtectionEnabled;'age '+$m.AntivirusSignatureAge;'tamper '+$m.IsTamperProtected}else{'live unknown'}
$x=Get-MpPreference
@($x.ExclusionPath)+@($x.ExclusionProcess)+@($x.ExclusionExtension)|Where-Object{$_ -and $_ -notmatch 'administrator'}|Select-Object -First 20|ForEach-Object{'skip '+$_}
Get-MpThreatDetection|Sort-Object InitialDetectionTime -Descending|Select-Object -First 10|ForEach-Object{$t=Get-MpThreat -ThreatID $_.ThreatID;'threat '+$_.InitialDetectionTime.ToString('yyyy-MM-dd')+' '+$t.ThreatName}`,
  `$p=@{};Get-Process|ForEach-Object{$p[[int]$_.Id]=$_.ProcessName}
'@@listen'
$l=@{}
Get-NetTCPConnection -State Listen|ForEach-Object{$l[[int]$_.LocalPort]=1;$_.LocalAddress+':'+$_.LocalPort+"\`t"+$p[[int]$_.OwningProcess]}|Sort-Object -Unique
'@@udp'
Get-NetUDPEndpoint|Where-Object{$_.LocalPort -lt 12000}|ForEach-Object{$_.LocalAddress+':'+$_.LocalPort+"\`t"+$p[[int]$_.OwningProcess]}|Sort-Object -Unique
'@@flows'
Get-NetTCPConnection -State Established|Where-Object{$_.RemoteAddress -notmatch '^(127\\.|::1)'}|ForEach-Object{$n=($p[[int]$_.OwningProcess]+'') -replace '\\s','_';if(!$n){$n='-'};if($l[[int]$_.LocalPort]){'in host '+$_.LocalPort+' '+$_.RemoteAddress+' '+$n}else{'out host '+$_.RemotePort+' '+$_.RemoteAddress+' '+$n}}|Group-Object|Sort-Object Count -Descending|Select-Object -First 400|ForEach-Object{$_.Name+' '+$_.Count}
'@@probes'
function C($u){try{[int](Invoke-WebRequest $u -UseBasicParsing -TimeoutSec 4).StatusCode}catch{if($_.Exception.Response){[int]$_.Exception.Response.StatusCode}else{0}}}
@(@('elasticsearch',9200,'/_cat/indices'),@('kibana',5601,'/api/spaces/space'),@('qdrant',6333,'/collections'),@('prometheus',9090,'/api/v1/status/buildinfo'),@('ollama',11434,'/api/tags'),@('jupyter',8888,'/api/contents'),@('docker',2375,'/version'))|ForEach-Object{if($l[$_[1]]){$_[0]+' '+$_[1]+' '+(C('http://127.0.0.1:'+$_[1]+$_[2]))}}`,
  `'@@users'
Get-LocalUser|Where-Object Enabled|ForEach-Object{if(!$_.PasswordRequired){'nopass '+$_.Name};if($_.Name -eq 'Guest'){'guest yes'};if($_.PasswordLastSet -and ((Get-Date)-$_.PasswordLastSet).Days -gt 365){'oldpass '+$_.Name}}
Get-LocalGroupMember -SID S-1-5-32-544|ForEach-Object{'admin '+($_.Name -replace '\\s','_')}
$t='HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server'
'@@access'
'rdp '+[int]((Get-ItemProperty $t).fDenyTSConnections -eq 0)+' '+(Get-ItemProperty "$t\\WinStations\\RDP-Tcp").UserAuthentication
'smb1 '+(Get-SmbServerConfiguration).EnableSMB1Protocol
'uac '+(Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System').EnableLUA
if((Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon').DefaultPassword){'autologon yes'}
Get-SmbShare|Where-Object{!$_.Special}|ForEach-Object{$s=$_;Get-SmbShareAccess $s.Name|Where-Object{$_.AccessControlType -eq 'Allow' -and $_.AccountName -match 'Everyone|ANONYMOUS|Guest'}|ForEach-Object{'share '+($s.Name -replace '\\s','_')+' '+$_.AccessRight}}
$b=Get-BitLockerVolume -MountPoint C:
if($b){'bitlocker '+$b.ProtectionStatus}
$f="$env:ProgramData\\ssh\\sshd_config"
if(Test-Path $f){'sshpass '+[int]!(Select-String -Path $f -Pattern '^\\s*PasswordAuthentication\\s+no' -Quiet)}`,
  `'@@logins'
$s=(Get-Date).AddDays(-7)
$e=@(Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625;StartTime=$s} -MaxEvents 5000)
'failed '+$e.Count
$e|ForEach-Object{$_.Properties[19].Value}|Where-Object{$_ -and $_ -ne '-'}|Group-Object|Sort-Object Count -Descending|Select-Object -First 40|ForEach-Object{'from '+$_.Name+' '+$_.Count}
Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624;StartTime=$s} -MaxEvents 5000|Where-Object{$_.Properties[8].Value -in 3,8,10 -and $_.Properties[18].Value -notmatch '^(-|::1|127\\.)'}|ForEach-Object{('ok type'+$_.Properties[8].Value+' '+($_.Properties[5].Value -replace '\\s','_')+' '+$_.Properties[18].Value)}|Group-Object|Sort-Object Count -Descending|Select-Object -First 60|ForEach-Object{$_.Name+' '+$_.Count}
if(Get-WinEvent -FilterHashtable @{LogName='Security';Id=1102;StartTime=$s.AddDays(-83)} -MaxEvents 1){'cleared yes'}`,
  `$bad='(?i)(-enc|frombase64string|downloadstring|downloadfile|invoke-expression|\\biex\\b|\\\\temp\\\\|\\\\users\\\\public\\\\|mshta|bitsadmin)'
'@@persist'
Get-ScheduledTask|Where-Object{$_.TaskPath -notlike '\\Microsoft\\*' -and $_.State -ne 'Disabled'}|ForEach-Object{$t=$_;$t.Actions|Where-Object{($_.Execute+' '+$_.Arguments) -match $bad}|ForEach-Object{'task '+$t.TaskName}}
foreach($k in 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run','HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run'){$r=Get-ItemProperty $k;if($r){$r.PSObject.Properties|Where-Object{$_.Name -notlike 'PS*' -and "$($_.Value)" -match $bad}|ForEach-Object{'run '+$_.Name}}}
Get-CimInstance Win32_Service|Where-Object{$_.PathName -match '(?i)\\\\(temp|users\\\\public)\\\\'}|ForEach-Object{'service '+$_.Name}
'@@procs'
Get-Process|Where-Object{$_.Path -match '(?i)\\\\(windows\\\\temp|users\\\\public|appdata\\\\local\\\\temp)\\\\'}|ForEach-Object{'odd '+$_.Id+' '+$_.ProcessName+' '+$_.Path}
Get-Process|Where-Object{$_.ProcessName -match '(?i)xmrig|minerd|cpuminer|nbminer|kinsing|masscan|mimikatz'}|ForEach-Object{'bad '+$_.Id+' '+$_.ProcessName}
'@@guard'
Get-Service Sysmon*,Sense,WazuhSvc,windows_exporter,CSFalconService|Where-Object Status -eq 'Running'|ForEach-Object{'on '+$_.Name}
'@@end'`,
];
/** One command per part. Encoded, so no quote or line break is changed on the way. */
export const WINDOWS_COMMANDS = PARTS.map((part) => `powershell -NoProfile -NonInteractive -EncodedCommand ${Buffer.from(`${HEAD}\n${part}`, "utf16le").toString("base64")}`);
export const WINDOWS_PARTS = PARTS;

export function windowsFindings(box: Box, facts: ServerFacts, now = Date.now()): AuditedServer {
  const area: AreaResult = { findings: [], checked: [], missing: [], coverage: [] };
  const add = (draft: Omit<Draft, "source" | "target">) => area.findings.push(finding({ source: "server", target: box.id, ...draft }));
  const root = one(facts.get("self"), "root") === "yes";
  if (!root) area.missing.push(`${box.id}: the agent's Windows login is not an administrator, so sign-in, Defender and share checks are incomplete.`);
  const rows = (name: string) => (facts.get(name) || []).map((line) => line.split("\t")).map(([local, process = ""]) => ({ port: portOf(local), address: hostOf(local), process })).filter((row) => row.port);
  const listening = rows("listen");
  const flows: Flow[] = (facts.get("flows") || []).map((line) => line.split(" ")).filter((part) => part.length >= 6).map(([way, by, port, remote, process, count]) => ({ way: way as Flow["way"], by, port: Number(port), remote: remote.replace(/^::ffff:/i, ""), process: process === "-" ? "" : process, count: Number(count) }));
  const wide = listening.filter((row) => !/^(127\.|::1$)/.test(row.address));

  noLogin(box.id, facts, wide, add);
  const shut = words(facts.get("firewall"), "profile").map((line) => line.split(" ")).filter(([, on]) => /false/i.test(on));
  if (shut.length) add({ rule: "win-firewall", severity: "high", area: "Network", title: `The Windows firewall of ${box.id} is off`, evidence: `Off for: ${some(shut.map(([name]) => name))}. ${plural(wide.length, "port")} listen on the network.`, risk: "Every machine that reaches this one, over your office network or Tailscale, reaches all its services.", solution: ["Add rules for the services that others need, such as Elasticsearch from your own servers.", "Turn the firewall on."], commands: ["Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True"], effect: "A service without a rule can no longer be reached. Keep port 22 open for this agent." });
  const defender = facts.get("defender");
  if (/false/i.test(one(defender, "live"))) add({ rule: "win-defender-off", severity: "high", area: "Configuration", title: `Nothing scans ${box.id} for malware`, evidence: "Microsoft Defender's live protection is off.", risk: "Ransomware and miners run without being stopped.", solution: ["Turn live protection on, unless another virus scanner runs there."], commands: ["Set-MpPreference -DisableRealtimeMonitoring $false"], sure: false });
  const age = Number(one(defender, "age") || 0);
  if (age > 7 && age < 60000) add({ rule: "win-defender-old", severity: "medium", area: "Updates", title: `The virus list of ${box.id} is ${age} days old`, evidence: "Defender's signatures were not renewed.", risk: "New malware is not recognised.", solution: ["Renew the list and find out why it stopped."], commands: ["Update-MpSignature"] });
  const threats = words(defender, "threat");
  if (threats.length) add({ rule: "win-threat", severity: "critical", area: "Attack signs", title: `Defender found malware on ${box.id}`, evidence: some(threats, 6), risk: "Something harmful reached this machine. It may have done its work before it was found.", solution: ["Look in Windows Security, Protection history, at what was done with each one.", "Run a full scan. If the malware ran, rebuild the machine and change every password used on it."], commands: ["Get-MpThreatDetection", "Start-MpScan -ScanType FullScan"], sure: false });
  const skipped = words(defender, "skip");
  if (skipped.length) add({ rule: "win-exclusions", severity: "medium", area: "Configuration", title: `Defender skips some places on ${box.id}`, evidence: some(skipped, 8), risk: "Malware often adds such an exception for its own folder. Databases have them for speed.", solution: ["Check that you know each one, and remove the others."], commands: ["Get-MpPreference | Select ExclusionPath,ExclusionProcess"], sure: false });

  const last = one(facts.get("updates"), "last").split(" ")[0];
  const days = last ? Math.floor((now - Date.parse(last)) / 86400000) : -1;
  if (days > 45 || one(facts.get("updates"), "auto") === "off") add({ rule: "win-updates", severity: days > 90 ? "high" : "medium", area: "Updates", title: `${box.id} ${days > 45 ? `got its last Windows update ${days} days ago` : "does not install Windows updates by itself"}`, evidence: `${one(facts.get("self"), "os")}, last update ${last || "unknown"}.${one(facts.get("updates"), "auto") === "off" ? " Automatic updates are turned off." : ""}`, risk: "Microsoft closes known flaws every month, and attackers use them within days.", solution: ["Install the updates at a quiet moment, one node of the cluster at a time.", "Turn automatic updates on, with a fixed hour for restarts."], effect: "Windows restarts. A cluster stays up when only one node is off." });
  if (one(facts.get("self"), "reboot") === "yes") add({ rule: "needs-reboot", severity: "medium", area: "Updates", title: `${box.id} waits for a restart to finish its updates`, evidence: `Running for ${Math.floor(Number(one(facts.get("self"), "up") || 0) / 86400)} days.`, risk: "The flaws stay open until then.", solution: ["Restart it at a quiet moment, one node at a time."] });
  if (/Windows 10|Server 2012|Windows 7|Windows 8/i.test(one(facts.get("self"), "os"))) add({ rule: "win-old", severity: "high", area: "Updates", title: `${box.id} runs a Windows version that gets no more free updates`, evidence: one(facts.get("self"), "os"), risk: "New flaws are never closed.", solution: ["Move to Windows 11 or a current Windows Server, or buy extended updates until then."] });

  const access = facts.get("access");
  const [rdp, nla] = one(access, "rdp").split(" ");
  if (rdp === "1" && nla === "0") add({ rule: "win-rdp-nla", severity: "high", area: "Access", title: `Remote Desktop on ${box.id} shows its sign-in screen to everybody`, evidence: "Network Level Authentication is off.", risk: "Flaws in Remote Desktop can be used without any password.", solution: ["Require Network Level Authentication.", "Allow Remote Desktop only over Tailscale."], commands: ["Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' UserAuthentication 1"] });
  if (/true/i.test(one(access, "smb1"))) add({ rule: "win-smb1", severity: "high", area: "Configuration", title: `${box.id} still speaks the file sharing version WannaCry used`, evidence: "SMB 1 is on.", risk: "Worms spread over it without a password.", solution: ["Turn SMB 1 off."], commands: ["Set-SmbServerConfiguration -EnableSMB1Protocol $false"], effect: "Devices from before 2008 can no longer open the shares." });
  if (one(access, "uac") === "0") add({ rule: "win-uac", severity: "medium", area: "Access", title: `Every program an administrator starts on ${box.id} has full rights`, evidence: "User Account Control is off.", risk: "Malware needs no second step.", solution: ["Turn User Account Control on and restart."] });
  if (one(access, "autologon") === "yes") add({ rule: "win-autologon", severity: "high", area: "Data leak", title: `${box.id} keeps a Windows password in plain text`, evidence: "Automatic sign-in is set up with a stored password. Its value was not read out.", risk: "Every program and user on the machine can read it.", solution: ["Turn automatic sign-in off, and change that password."] });
  const shares = words(access, "share");
  if (shares.length) add({ rule: "win-share", severity: "high", area: "Data leak", title: `Everybody on the network can open shared folders of ${box.id}`, evidence: some(shares.map((line) => line.replace(" ", " (") + ")")), risk: "Anyone on the network can read the files, and with change rights encrypt them.", solution: ["Give each share only to the people who need it."], commands: ["Get-SmbShare | Get-SmbShareAccess"] });
  if (one(access, "sshpass") === "1") add({ rule: "ssh-password", severity: "medium", area: "Access", title: `${box.id} lets people sign in with a password`, evidence: `OpenSSH accepts passwords. ${plural(Number(one(facts.get("logins"), "failed") || 0), "failed sign-in")} in 7 days.`, risk: "One guessed or leaked password is enough. This agent signs in this way too.", solution: ["Give the agent and each person a key.", "Then set PasswordAuthentication no in sshd_config."], effect: "The agent loses access until it has a key there." });
  const bare = words(facts.get("users"), "nopass");
  if (bare.length || one(facts.get("users"), "guest") === "yes") add({ rule: "no-password-user", severity: "high", area: "Access", title: `${box.id} has accounts that need no password`, evidence: some([...bare, ...(one(facts.get("users"), "guest") === "yes" ? ["Guest is on"] : [])]), risk: "Anyone at the machine or on the network may get in.", solution: ["Set a password for each, and turn Guest off."], sure: false });
  const admins = words(facts.get("users"), "admin");
  if (admins.length > 3) add({ rule: "win-admins", severity: "low", area: "Access", title: `${admins.length} accounts are administrators of ${box.id}`, evidence: some(admins, 10), risk: "Each one is enough to take the machine.", solution: ["Keep two, and make the others normal users."] });

  const failed = Number(one(facts.get("logins"), "failed") || 0);
  const from = words(facts.get("logins"), "from").map((line) => line.split(" "));
  if (failed >= 100) add({ rule: "ssh-attack", severity: from.some(([ip]) => isPublicIp(ip)) ? "high" : "medium", area: "Attack signs", title: `Someone keeps trying passwords on ${box.id}`, evidence: `${failed} failed sign-ins in 7 days${from.length ? `, most from ${some(from.slice(0, 4).map(([ip, count]) => `${ip} (${count})`))}` : ""}.`, risk: "One weak password is enough. A forgotten program with an old password looks the same.", solution: ["Find the machine behind these addresses.", "Close Remote Desktop, SSH and file sharing for every address that does not need them."], sure: false });
  if (one(facts.get("logins"), "cleared") === "yes") add({ rule: "win-log-cleared", severity: "high", area: "Attack signs", title: `Someone wiped the security log of ${box.id}`, evidence: "Event 1102 was written in the last 90 days.", risk: "Attackers do this to hide what they did.", solution: ["Ask your team who did it and why.", "If nobody did, treat the machine as broken into."], commands: ["Get-WinEvent -FilterHashtable @{LogName='Security';Id=1102} | Format-List"], sure: false });
  const jobs = [...words(facts.get("persist"), "task").map((name) => `task ${name}`), ...words(facts.get("persist"), "run").map((name) => `start-up entry ${name}`), ...words(facts.get("persist"), "service").map((name) => `service ${name}`)];
  if (jobs.length) add({ rule: "odd-cron", severity: "high", area: "Attack signs", title: `Hidden or downloaded code starts by itself on ${box.id}`, evidence: some(jobs, 8), risk: "This is how attackers come back after a restart. Some updaters look the same.", solution: ["Look at what each one starts.", "Remove what nobody knows, and then treat the machine as broken into."], commands: ["Get-ScheduledTask | Where TaskPath -notlike '\\Microsoft\\*' | Select TaskName,@{n='Runs';e={$_.Actions.Execute+' '+$_.Actions.Arguments}}"], sure: false });
  const bad = words(facts.get("procs"), "bad");
  if (bad.length) add({ rule: "malware-process", severity: "critical", area: "Attack signs", title: `A known attack tool runs on ${box.id}`, evidence: some(bad), risk: "Somebody most likely has control of this machine.", solution: ["Cut it off from the network, but leave it on.", "Find how it got in, then build the machine new and change every password used on it."] });
  const odd = words(facts.get("procs"), "odd");
  if (odd.length) add({ rule: "odd-process", severity: "medium", area: "Attack signs", title: `Programs run from temporary folders on ${box.id}`, evidence: some(odd, 6), risk: "Attackers start their tools there. Installers do too.", solution: ["Check who started each one."], sure: false });
  if (one(access, "bitlocker") === "Off") add({ rule: "win-bitlocker", severity: "low", area: "Configuration", title: `The disk of ${box.id} is not encrypted`, evidence: "BitLocker is off for C:.", risk: "Whoever takes the disk out can read everything.", solution: ["Turn BitLocker on and keep the recovery key in your key vault."], effect: "The machine is a little slower while it encrypts." });
  const disk = Number(one(facts.get("self"), "disk").replace("%", ""));
  if (disk >= 90) add({ rule: "disk-full", severity: disk >= 95 ? "high" : "medium", area: "Monitoring", title: `The disk of ${box.id} is ${disk}% full`, evidence: "Use of drive C.", risk: "A full disk stops databases and also the logs that would show an attack.", solution: ["Ask this agent what uses the space, and clean that up."] });
  return { machine: box.id, listening, udp: rows("udp"), peers: flows.filter((flow) => flow.way === "in" && isPublicIp(flow.remote)).map((flow) => ({ local: flow.port, remote: flow.remote })), area, flows, links: [], names: [], root, windows: true, metrics: words(facts.get("guard"), "on").some((name) => /exporter/i.test(name)) || listening.some((row) => row.port === 9182) };
}

export type RunWindows = (machine: string, commands: string[]) => Promise<{ ok: boolean; summary: string }>;

/** One Windows machine. The parts come back as one text. A part that failed leaves its sections out, and that is said. */
export async function auditWindows(box: Box, run: RunWindows): Promise<AuditedServer | string> {
  const ran = await run(box.id, WINDOWS_COMMANDS).catch((err) => ({ ok: false, summary: err instanceof Error ? err.message : String(err) }));
  const { facts } = readFacts(ran.summary);
  if (!facts.has("self")) return ran.summary.split("\n")[0].slice(0, 200) || "it did not answer";
  const read = windowsFindings(box, facts);
  const gone = [["listen", "open ports and connections"], ["access", "accounts, Remote Desktop and shares"], ["logins", "sign-ins"], ["guard", "start-up entries and programs"]].filter(([name]) => !facts.has(name)).map(([, what]) => what);
  if (gone.length) read.area.missing.push(`${box.id}: Windows did not answer the checks of ${gone.join(", ")}.`);
  return read;
}
