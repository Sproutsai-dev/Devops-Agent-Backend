/**
 * Shell scripts for the operation tools (write a file, cron, nginx site, certbot) and the Jenkins job copy.
 *
 * Every value that came from a person or the planner is checked here again and passed to the shell only
 * base64-encoded or inside single quotes, so it is never read as shell. Each change keeps a backup and says
 * how to undo it. A line starting with NEEDS_INPUT: means the server is missing something only the person can
 * settle (a path, a package): the run stops there and asks, and the answer resumes it.
 */

export const NEEDS_INPUT = "NEEDS_INPUT:";

const ABS_PATH = /^\/[A-Za-z0-9._/@+-]{1,250}$/;
const PROTECTED = /(^\/etc\/(passwd|shadow|sudoers|ssh\/)|\/\.ssh\/|\.pem$|\.key$|keyfile\.json|\/\.env$|^\/boot\/|^\/proc\/|^\/sys\/)/i;
const DNS_NAME = /^(?=.{1,253}$)(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const NAME = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$/;
const USER = /^[a-z_][a-z0-9_-]{0,31}$/;
const UPSTREAM = /^https?:\/\/[A-Za-z0-9._-]+(:\d{1,5})?(\/[A-Za-z0-9._/-]*)?$/;
const CRON_FIELD = String.raw`(\*|\d{1,2}(-\d{1,2})?)(\/\d{1,2})?(,(\*|\d{1,2}(-\d{1,2})?)(\/\d{1,2})?)*`;
const CRON = new RegExp(String.raw`^(${CRON_FIELD}\s+){4}${CRON_FIELD}$|^@(reboot|hourly|daily|weekly|monthly|yearly)$`);
const MODE = /^0?[0-7]{3}$/;
const OWNER = /^[a-z_][a-z0-9_-]{0,31}(:[a-z_][a-z0-9_-]{0,31})?$/;
const EMAIL = /^[^\s@'"]+@[^\s@'"]+\.[a-z]{2,}$/i;

/** awk: print the file without any server { } block that redirects $host = d (the block certbot --redirect adds). */
const DROP_CERTBOT_BLOCK = [
  "{ buf[++n] = $0 }",
  "END {",
  "  i = 1",
  "  while (i <= n) {",
  "    if (buf[i] ~ /^[[:space:]]*server[[:space:]]*[{]/) {",
  "      depth = 0; j = i; hit = 0",
  "      do { line = buf[j]; o = gsub(/[{]/, \"{\", line); c = gsub(/[}]/, \"}\", line); depth += o - c; if (index(buf[j], \"$host = \" d)) hit = 1; j++ } while (depth > 0 && j <= n)",
  "      if (!hit) for (k = i; k < j; k++) print buf[k]",
  "      i = j",
  "    } else { print buf[i]; i++ }",
  "  }",
  "}",
].join("\n");

export type Built = { ok: true; script: string; undo: string } | { ok: false; reason: string };

const b64 = (text: string) => Buffer.from(text, "utf8").toString("base64");
const q = (text: string) => `'${text.replace(/'/g, "'\\''")}'`;

export function checkPath(path: string): string {
  if (!ABS_PATH.test(path) || path.includes("..")) return `${path || "(empty)"} is not an absolute file path`;
  if (PROTECTED.test(path)) return `${path} is a protected system or key file; it is never written`;
  return "";
}

/** Write a whole file. An existing file is copied to <path>.bak-<time> first. */
export function writeFileScript(args: Record<string, string>): Built {
  const path = (args.path || "").trim();
  const bad = checkPath(path);
  if (bad) return { ok: false, reason: bad };
  if ((args.action || "").toLowerCase() === "restore") {
    // Undo of a write: the newest backup goes back; a file that was new (no backup) is moved aside, not deleted.
    return {
      ok: true,
      script: [
        "set -e",
        `P=${q(path)}`,
        'B=$(sudo ls -1t "$P".bak-* 2>/dev/null | head -1 || true)',
        'if [ -n "$B" ]; then sudo cp -p "$B" "$P"; echo "restored $P from $B"; elif sudo test -f "$P"; then sudo mv "$P" "$P.removed-$(date +%Y%m%d%H%M%S)"; echo "$P was new; moved it aside"; else echo "$P is not there; nothing to restore"; fi',
      ].join("\n"),
      undo: `Write ${path} again.`,
    };
  }
  if (!args.content) return { ok: false, reason: "There is no file content to write." };
  if (args.mode && !MODE.test(args.mode)) return { ok: false, reason: `${args.mode} is not a file mode such as 0644.` };
  if (args.owner && !OWNER.test(args.owner)) return { ok: false, reason: `${args.owner} is not user or user:group.` };
  const script = [
    "set -e",
    `P=${q(path)}`,
    'TS=$(date +%Y%m%d%H%M%S)',
    'D=$(dirname "$P")',
    'sudo mkdir -p "$D"',
    'if sudo test -f "$P"; then sudo cp -p "$P" "$P.bak-$TS"; echo "backup: $P.bak-$TS"; fi',
    `echo ${q(b64(args.content))} | base64 -d | sudo tee "$P" >/dev/null`,
    args.mode ? `sudo chmod ${args.mode} "$P"` : "",
    args.owner ? `sudo chown ${args.owner} "$P"` : "",
    'echo "written: $P ($(sudo wc -c < "$P") bytes)"',
  ].filter(Boolean);
  return { ok: true, script: script.join("\n"), undo: `Restore ${path} from ${path}.bak-<time> (or delete it if it was new).` };
}

/** Install or remove one cron job, marked "# ops-cron:<name>" so it is found again. */
export function cronScript(args: Record<string, string>): Built {
  const name = (args.name || "").trim();
  const action = (args.action || "install").toLowerCase();
  const user = (args.user || "root").trim();
  if (!NAME.test(name)) return { ok: false, reason: "The cron job needs a short name (letters, digits, - and _)." };
  if (!USER.test(user)) return { ok: false, reason: `${user} is not a Linux user name.` };
  const marker = `# ops-cron:${name}`;
  const scriptPath = (args.script_path || `/opt/ops-cron/${name}.sh`).trim();
  const bad = checkPath(scriptPath);
  if (bad) return { ok: false, reason: bad };
  if (action === "remove") {
    return {
      ok: true,
      script: [
        "set -e",
        `U=${q(user)}`,
        `M=${q(marker)}`,
        'BEFORE=$(sudo crontab -u "$U" -l 2>/dev/null || true)',
        'echo "$BEFORE" | grep -F "$M" >/dev/null || { echo "No cron job named that is installed for $U."; exit 0; }',
        'echo "$BEFORE" | grep -vF "$M" | sudo crontab -u "$U" -',
        'echo "removed: $(echo "$BEFORE" | grep -F "$M")"',
        'sudo crontab -u "$U" -l 2>/dev/null || true',
      ].join("\n"),
      undo: "Install the same cron job again.",
    };
  }
  const schedule = (args.schedule || "").trim().replace(/\s+/g, " ");
  if (!CRON.test(schedule)) return { ok: false, reason: `${schedule || "(empty)"} is not a cron schedule (five fields, e.g. 0 2 * * *).` };
  const body = (args.script || "").replace(/\r\n/g, "\n");
  const line = `${schedule} ${scriptPath} >> /var/log/ops-cron-${name}.log 2>&1 ${marker}`;
  const script = [
    "set -e",
    `U=${q(user)}`,
    `S=${q(scriptPath)}`,
    `M=${q(marker)}`,
    `LINE=${q(line)}`,
    "id \"$U\" >/dev/null 2>&1 || { echo \"" + NEEDS_INPUT + " the user $U does not exist on this server. Which user should run the cron job?\"; exit 3; }",
    'TS=$(date +%Y%m%d%H%M%S)',
    body
      ? [
          'sudo mkdir -p "$(dirname "$S")"',
          'if sudo test -f "$S"; then sudo cp -p "$S" "$S.bak-$TS"; echo "backup: $S.bak-$TS"; fi',
          `echo ${q(b64(body.endsWith("\n") ? body : `${body}\n`))} | base64 -d | sudo tee "$S" >/dev/null`,
          'sudo chmod 755 "$S"',
          'sudo chown "$U" "$S"',
          'echo "script: $S"',
        ].join("\n")
      : 'sudo test -f "$S" || { echo "' + NEEDS_INPUT + ' $S does not exist on this server. Paste the script, or give the path of an existing one."; exit 3; }',
    'sudo touch "/var/log/ops-cron-' + name + '.log" && sudo chown "$U" "/var/log/ops-cron-' + name + '.log"',
    '{ sudo crontab -u "$U" -l 2>/dev/null | grep -vF "$M" || true; echo "$LINE"; } | sudo crontab -u "$U" -',
    'echo "installed for $U:"',
    'sudo crontab -u "$U" -l | grep -F "$M"',
  ];
  return { ok: true, script: script.join("\n"), undo: `Remove the cron job ${name} (crontab line marked ${marker}).` };
}

function serverBlock(domain: string, upstream: string, extra: string[]) {
  return [
    "",
    `# ops-console:begin ${domain}`,
    "server {",
    "    listen 80;",
    "    listen [::]:80;",
    `    server_name ${domain};`,
    "",
    "    location / {",
    `        proxy_pass ${upstream};`,
    "        proxy_http_version 1.1;",
    "        proxy_set_header Host $host;",
    "        proxy_set_header X-Real-IP $remote_addr;",
    "        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;",
    "        proxy_set_header X-Forwarded-Proto $scheme;",
    "        proxy_set_header Upgrade $http_upgrade;",
    '        proxy_set_header Connection "upgrade";',
    "        proxy_read_timeout 300;",
    ...extra.map((line) => `        ${line}`),
    "    }",
    "}",
    `# ops-console:end ${domain}`,
    "",
  ].join("\n");
}

/** Add or remove a marked server block, test the config, reload; a failed test puts the backup back. */
export function nginxScript(args: Record<string, string>): Built {
  const domain = (args.domain || "").trim().toLowerCase().replace(/\.$/, "");
  const conf = (args.conf_path || "").trim();
  const action = (args.action || "add").toLowerCase();
  if (!DNS_NAME.test(domain)) return { ok: false, reason: `${domain || "(empty)"} is not a DNS name.` };
  if (!conf) return { ok: false, reason: `${NEEDS_INPUT} Which nginx file should the server block go in (for example /etc/nginx/sites-available/default)?` };
  const bad = checkPath(conf);
  if (bad) return { ok: false, reason: bad };
  if (!conf.startsWith("/etc/nginx/")) return { ok: false, reason: `${conf} is outside /etc/nginx; give the nginx file path.` };
  const head = [
    "set -e",
    `F=${q(conf)}`,
    `D=${q(domain)}`,
    'TS=$(date +%Y%m%d%H%M%S)',
    "command -v nginx >/dev/null 2>&1 || { echo \"" + NEEDS_INPUT + " nginx is not installed on this server. Pick the server that runs nginx, or ask me to install it.\"; exit 3; }",
    'sudo test -d "$(dirname "$F")" || { echo "' + NEEDS_INPUT + ' the folder $(dirname "$F") does not exist on this server. Which nginx file path should I use (for example /etc/nginx/sites-available/default)?"; exit 3; }',
  ];
  const test = [
    'if sudo nginx -t 2>&1; then',
    "  sudo systemctl reload nginx 2>/dev/null || sudo nginx -s reload",
    '  echo "nginx reloaded"',
    "else",
    '  echo "nginx -t failed: putting the previous file back; nothing was reloaded."',
    '  if [ -n "$NEW" ]; then sudo rm -f "$F"; else sudo cp -p "$F.bak-$TS" "$F"; fi',
    "  exit 1",
    "fi",
  ];
  if (action === "remove") {
    return {
      ok: true,
      script: [
        ...head,
        'sudo grep -qF "# ops-console:begin $D" "$F" || { echo "No block added by this console for $D in $F."; exit 0; }',
        'sudo cp -p "$F" "$F.bak-$TS"; echo "backup: $F.bak-$TS"',
        'sudo sed -i "\\|# ops-console:begin $D\\$|,\\|# ops-console:end $D\\$|d" "$F"',
        // certbot --redirect adds its own port-80 block for the name outside the marked block: it goes too.
        `if sudo grep -qF "\\$host = $D" "$F"; then sudo awk -v d="$D" "$(echo ${b64(DROP_CERTBOT_BLOCK)} | base64 -d)" "$F" > /tmp/ops-nginx-$$ && sudo cp /tmp/ops-nginx-$$ "$F" && rm -f /tmp/ops-nginx-$$; echo "removed certbot's redirect block for $D"; fi`,
        ...test,
      ].join("\n"),
      undo: `Restore ${conf} from its .bak file and reload nginx.`,
    };
  }
  const upstream = (args.upstream || "").trim();
  if (!UPSTREAM.test(upstream)) return { ok: false, reason: `${NEEDS_INPUT} Which port (or URL) does the service for ${domain} listen on, e.g. http://127.0.0.1:8080?` };
  const extra = (args.extra || "")
    .split(/\n/)
    .map((line) => line.trim())
    .filter(Boolean);
  if (extra.some((line) => !/^[a-z_]+\s[^{};`$]*;$/i.test(line))) {
    return { ok: false, reason: "Extra nginx lines must be single directives ending in ; (no braces or variables)." };
  }
  const block = serverBlock(domain, upstream, extra);
  const script = [
    ...head,
    'NEW=""',
    'if sudo test -f "$F"; then sudo cp -p "$F" "$F.bak-$TS"; echo "backup: $F.bak-$TS"; else NEW=1; fi',
    // A name already served anywhere in nginx is not added twice.
    'if sudo grep -rEq "server_name[^;]*[[:space:]]$D([[:space:];]|$)" /etc/nginx/ 2>/dev/null; then echo "' +
      NEEDS_INPUT +
      ' nginx already has a server block for $D: $(sudo grep -rlE "server_name[^;]*[[:space:]]$D([[:space:];]|$)" /etc/nginx/ | head -3 | tr "\\n" " "). Should I leave it, or replace it?"; exit 3; fi',
    `echo ${q(b64(block))} | base64 -d | sudo tee -a "$F" >/dev/null`,
    'echo "added a server block for $D to $F"',
    // A new file in sites-available is enabled the way Debian nginx expects.
    'case "$F" in /etc/nginx/sites-available/*) L="/etc/nginx/sites-enabled/$(basename "$F")"; if sudo test -d /etc/nginx/sites-enabled && ! sudo test -e "$L"; then sudo ln -s "$F" "$L"; echo "enabled: $L"; fi;; esac',
    ...test,
  ];
  return { ok: true, script: script.join("\n"), undo: `Remove the block between "# ops-console:begin ${domain}" and "# ops-console:end ${domain}" from ${conf}, or restore ${conf}.bak-<time>, then reload nginx.` };
}

/** Let's Encrypt for a name nginx already serves; certbot adds the TLS lines to that block. */
export function certbotScript(args: Record<string, string>): Built {
  const domain = (args.domain || "").trim().toLowerCase().replace(/\.$/, "");
  if (!DNS_NAME.test(domain) || domain.startsWith("*.")) return { ok: false, reason: `${domain || "(empty)"} is not a single DNS name.` };
  if ((args.action || "").toLowerCase() === "delete") {
    // Undo of an issue: the certificate goes, and the nginx block gets back its plain-HTTP form (certbot's backup).
    return {
      ok: true,
      script: [
        "set -e",
        `D=${q(domain)}`,
        'if sudo certbot certificates --cert-name "$D" 2>/dev/null | grep -q "Certificate Name: $D"; then sudo certbot delete --cert-name "$D" --non-interactive; echo "deleted the certificate for $D"; else echo "no certificate named $D; nothing to delete"; fi',
        'sudo nginx -t && sudo systemctl reload nginx || echo "nginx -t failed after removing the certificate; the server block still names it"',
      ].join("\n"),
      undo: `Issue the certificate for ${domain} again with certbot.`,
    };
  }
  const email = (args.email || "").trim();
  if (email && !EMAIL.test(email)) return { ok: false, reason: `${email} is not an email address.` };
  const contact = email ? `--email ${q(email)}` : "--register-unsafely-without-email";
  return {
    ok: true,
    script: [
      "set -e",
      `D=${q(domain)}`,
      "command -v certbot >/dev/null 2>&1 || { echo \"" + NEEDS_INPUT + " certbot is not installed on this server. Should I install it (apt-get install certbot python3-certbot-nginx), or will you?\"; exit 3; }",
      `sudo certbot --nginx -d "$D" --non-interactive --agree-tos ${contact} --redirect --keep-until-expiring`,
      'sudo certbot certificates -d "$D" 2>/dev/null | grep -E "Certificate Name|Domains|Expiry" || true',
    ].join("\n"),
    undo: `sudo certbot delete --cert-name ${domain} and remove the TLS lines certbot added to the ${domain} block.`,
  };
}

/** The template's config.xml with the new script, repository, branch and Jenkinsfile path. Credentials ids stay as they are. */
export function jobFromTemplate(xml: string, args: Record<string, string>): { ok: true; xml: string } | { ok: false; reason: string } {
  if (!xml.trim().startsWith("<")) return { ok: false, reason: "The template's config.xml could not be read." };
  let next = xml;
  const escape = (text: string) => text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  if (args.script) {
    if (!/<script>/.test(next)) return { ok: false, reason: "The template has no inline pipeline script; give repo_url and script_path instead." };
    next = next.includes("<script><![CDATA[")
      ? next.replace(/<script><!\[CDATA\[[\s\S]*?\]\]><\/script>/, () => `<script>${escape(args.script)}</script>`)
      : next.replace(/<script>[\s\S]*?<\/script>/, () => `<script>${escape(args.script)}</script>`);
  }
  if (args.repo_url) {
    if (!/^(https:\/\/|git@)[A-Za-z0-9._/:@-]+$/.test(args.repo_url)) return { ok: false, reason: `${args.repo_url} is not a repository URL.` };
    if (/<hudson\.plugins\.git\.UserRemoteConfig>/.test(next)) {
      next = next.replace(/(<hudson\.plugins\.git\.UserRemoteConfig>[\s\S]*?<url>)[\s\S]*?(<\/url>)/, (_m, a, b) => `${a}${escape(args.repo_url)}${b}`);
    } else if (!args.script) {
      return { ok: false, reason: "The template has no Git repository to replace; pick a template that checks out a repository." };
    }
  }
  if (args.branch && /<hudson\.plugins\.git\.BranchSpec>/.test(next)) {
    next = next.replace(/(<hudson\.plugins\.git\.BranchSpec>\s*<name>)[\s\S]*?(<\/name>)/, (_m, a, b) => `${a}${escape(args.branch)}${b}`);
  }
  if (args.script_path && /<scriptPath>/.test(next)) {
    next = next.replace(/<scriptPath>[\s\S]*?<\/scriptPath>/, () => `<scriptPath>${escape(args.script_path)}</scriptPath>`);
  }
  if (args.description) {
    next = /<description>[\s\S]*?<\/description>|<description\/>/.test(next)
      ? next.replace(/<description>[\s\S]*?<\/description>|<description\/>/, () => `<description>${escape(args.description)}</description>`)
      : next;
  }
  // A copy never starts on its own: timers and SCM polling from the template are dropped.
  next = next.replace(/<triggers>[\s\S]*?<\/triggers>/, "<triggers/>");
  return { ok: true, xml: next };
}

/** The first NEEDS_INPUT line of a step's output: the question to put to the person. */
export function needsInput(output: string): string {
  const line = (output || "").split("\n").find((item) => item.includes(NEEDS_INPUT));
  return line ? line.slice(line.indexOf(NEEDS_INPUT) + NEEDS_INPUT.length).trim() : "";
}
