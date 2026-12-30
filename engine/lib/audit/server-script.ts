/**
 * The one script the audit runs on a server. It only reads, and it prints names, counts and settings, never a value that
 * could be a password: environment variables are cut to their names on the server, key files are only counted, and of the
 * nginx configuration only the lines the checks need are printed.
 */
const SCRIPT = String.raw`export LC_ALL=C PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin"
S=""
if [ "$(id -u)" != 0 ]; then sudo -n true 2>/dev/null && S="sudo -n"; fi
sec() { printf '\n@@%s\n' "$1"; }
have() { command -v "$1" >/dev/null 2>&1; }
root() { timeout 25 $S "$@" 2>/dev/null; }

sec self
if [ "$(id -u)" = 0 ] || [ -n "$S" ]; then echo "root yes"; else echo "root no"; fi
echo "kernel $(uname -r)"
( . /etc/os-release 2>/dev/null; echo "os $PRETTY_NAME" )
echo "up $(cut -d. -f1 /proc/uptime)"
have ss || echo "ss no"
[ -f /var/run/reboot-required ] && echo "reboot yes"
df -P / | awk 'NR==2{print "disk " $5}'

sec updates
if have apt-get; then
  echo "tool apt"
  find /var/lib/apt/periodic/update-success-stamp /var/lib/apt/lists -maxdepth 0 -printf 'refreshed %T@\n' 2>/dev/null | sort | tail -1
  timeout 60 apt-get -s -o Debug::NoLocking=1 dist-upgrade 2>/dev/null | awk '/^Inst /{print "upd " $2 " " $3 " " ($0 ~ /[Ss]ecurity/ ? "security" : "normal")}' | head -400
elif have dnf; then
  echo "tool dnf"
  timeout 90 dnf -q -C updateinfo list --security 2>/dev/null | awk 'NF>=3{print "upd " $3 " - security"}' | head -400
fi

sec listen
root ss -Htlnp | awk '{print $4 "\t" $6}'
sec peers
ss -Htn state established 2>/dev/null | awk '{print $3 "\t" $4}' | head -3000

sec sshd
root sshd -T | grep -Ei '^(permitrootlogin|passwordauthentication|permitemptypasswords|kbdinteractiveauthentication|maxauthtries|port) '
root grep -lEis '^#?[[:space:]]*PasswordAuthentication' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf | sed 's/^/file /'

sec firewall
root ufw status | head -1
echo "input $(root iptables -S INPUT | wc -l) $(root iptables -S INPUT | head -1)"

sec users
awk -F: '$3==0{print "uid0 " $1}' /etc/passwd
awk -F: '$7 !~ /(nologin|false|sync|halt|shutdown)$/{print $1}' /etc/passwd | while read -r u; do echo "shell $u $(root passwd -S "$u" | awk '{print $2}')"; done
root grep -rhE '^[^#]*NOPASSWD' /etc/sudoers /etc/sudoers.d | awk '{print "nopasswd " $1}' | sort -u
awk -F: '$7 !~ /(nologin|false)$/{print $1 " " $6}' /etc/passwd | while read -r u h; do
  f="$h/.ssh/authorized_keys"
  n=$(root grep -cE '^[^#]*(ssh-|ecdsa-|sk-)' "$f") && [ -n "$n" ] && echo "keys $u $n $(root stat -c '%Y %a' "$f")"
done

sec logins
( root journalctl -q _COMM=sshd _COMM=sshd-session --since -7d -o cat || root cat /var/log/auth.log /var/log/auth.log.1 /var/log/secure ) | awk '
  /Failed password|Invalid user|authentication failure/ { fail++; for (i=1;i<NF;i++) if ($i=="from") ip[$(i+1)]++ }
  /Accepted / { for (i=1;i<=NF;i++) if ($i=="Accepted") { m=$(i+1); u=$(i+3); a=$(i+5) } ok[m " " u " " a]++ }
  END { print "failed " fail+0; for (x in ip) print "from " x " " ip[x]; for (x in ok) print "ok " x " " ok[x] }' | sort -k1,1 -k3,3nr | head -300

sec docker
if have docker; then
  D="docker"; docker ps >/dev/null 2>&1 || D="$S docker"
  echo "version $(timeout 20 $D version --format '{{.Server.Version}}' 2>/dev/null)"
  echo "sock $(stat -Lc '%a' /var/run/docker.sock 2>/dev/null)"
  ids=$(timeout 20 $D ps -q 2>/dev/null)
  [ -n "$ids" ] && timeout 60 $D inspect --format '{"name":{{json .Name}},"image":{{json .Config.Image}},"privileged":{{.HostConfig.Privileged}},"net":{{json .HostConfig.NetworkMode}},"pid":{{json .HostConfig.PidMode}},"user":{{json .Config.User}},"caps":{{json .HostConfig.CapAdd}},"mounts":[{{range $i, $m := .Mounts}}{{if $i}},{{end}}{"from":{{json $m.Source}},"rw":{{$m.RW}}}{{end}}],"ports":{{json .NetworkSettings.Ports}},"restarts":{{.RestartCount}},"memory":{{.HostConfig.Memory}},"created":{{json .Created}}}' $ids 2>/dev/null
  sec envnames
  for id in $ids; do
    printf '%s ' "$(timeout 10 $D inspect --format '{{.Name}}' "$id" 2>/dev/null)"
    timeout 10 $D inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$id" 2>/dev/null | grep -E '^[A-Za-z_][A-Za-z0-9_]*=.' | cut -d= -f1 | grep -Ei 'passw|secret|token|api_?key|access_?key|private|credential|conn(ection)?_?str|_uri$|_auth' | sort -u | head -40 | tr '\n' ' '
    echo
  done
fi

sec nginx
if have nginx; then
  nginx -v 2>&1 | sed 's/^nginx version: /version /'
  root nginx -T | awk '
    /^# configuration file /{ sub(/:$/, "", $4); print "file " $4; next }
    { sub(/(^|[ \t])#.*/, ""); gsub(/[{;]/, "&\n"); gsub(/}/, "\n}\n"); print }' | awk '
    { sub(/^[ \t]+/, ""); sub(/[ \t]+$/, "") } $0=="" { next }
    /^(file |(server|http|location|upstream)[ \t{])/ { print; next }
    /^return[ \t]/ { print $1 " " $2 ($3 ~ /^(https?:|\/|\$)/ ? " " $3 : ""); next }
    /^(server_name|listen|ssl_protocols|server_tokens|autoindex|root|alias|proxy_pass|auth_basic|auth_basic_user_file|auth_request|allow|deny|ssl_certificate|limit_req|include)[ \t]/ { gsub(/:\/\/[^\/@]*@/, "://"); print; next }
    /^add_header[ \t]/ { print $1 " " $2 ";"; next }
    /{$/ { print "x {"; next }
    /^}/ { print "}" }' | head -8000
fi
sec certs
if have openssl && have nginx; then
  root nginx -T | awk '$1=="ssl_certificate"{gsub(/;/,"",$2); print $2}' | sort -u | head -200 | while read -r c; do
    echo "$c	$(root openssl x509 -noout -enddate -in "$c" | cut -d= -f2)"
  done
fi

sec weblog
if [ -d /var/log/nginx ]; then
  root sh -c 'tail -qn 200000 /var/log/nginx/*access*.log' | awk '
    { n++; if (match($0, /"[A-Z]+ [^" ]+[^"]*" [0-9][0-9][0-9]/)) { r=substr($0,RSTART,RLENGTH); split(r,p," "); path=p[2]; code=substr(r,length(r)-2); sub(/\?.*/,"",path); low=tolower(path)
      if (low ~ /(\/\.env|\/\.git\/|\/\.aws\/|\/\.ssh\/|id_rsa|wp-config|\.sql(\.gz)?$|\/backup[^\/]*\.(zip|tar|gz)|phpinfo|\/actuator\/(env|heapdump)|\/server-status|\/vendor\/phpunit|\/cgi-bin\/|\.\.\/|%2e%2e|\/etc\/passwd)/) { bad++; from[$1]++; if (code=="200" || code=="206") hit[path]++ } } }
    END { print "lines " n+0; print "probes " bad+0; for (x in from) print "from " x " " from[x]; for (x in hit) print "served " hit[x] " " x }' | sort -k1,1 -k3,3nr | head -200
fi

sec procs
for p in /proc/[0-9]*; do
  e=$(root readlink "$p/exe") || continue
  case "$e" in
    /tmp/*|/var/tmp/*|/dev/shm/*|*" (deleted)") echo "odd $(basename "$p") $(cat "$p/comm" 2>/dev/null) $e" ;;
  esac
done | head -60
ps -eo pid=,user=,pcpu=,comm= --sort=-pcpu | head -8 | awk '{print "top " $1 " " $2 " " $3 " " $4}'
ps -eo pid=,comm= | grep -Ei 'xmrig|kinsing|kdevtmpfsi|minerd|cpuminer|cryptonight|ddgs|watchbog|sysrv|perfctl|masscan|zgrab' | awk '{print "bad " $1 " " $2}'

sec persist
[ -s /etc/ld.so.preload ] && echo "preload yes"
root grep -lErs '(curl|wget)[^|]*\|[^|]*(ba)?sh|base64 +(-d|--decode)|/dev/shm/|/tmp/\.' /etc/crontab /etc/cron.d /etc/cron.hourly /etc/cron.daily /var/spool/cron /etc/systemd/system /etc/rc.local | sed 's/^/cron /'
root find /etc/systemd/system /etc/cron.d /var/spool/cron -type f -mtime -14 | sed 's/^/new /' | head -30
root find /tmp /var/tmp /dev/shm -xdev -type f -perm /111 -size +20k | sed 's/^/exec /' | head -30

sec files
root find /etc -xdev -type f -perm -0002 | sed 's/^/writable /' | head -20
timeout 40 $S find /home /opt /srv /var/www /app /data -xdev -maxdepth 6 \( -name node_modules -o -name overlay2 \) -prune -o -type f \( -name '.env' -o -name '.env.*' -o -name '*.pem' -o -name '*.key' -o -name '*credentials*.json' -o -name 'keyfile*.json' \) ! -name '*.example' ! -name '*cert*.pem' ! -name '*chain*.pem' -perm /0004 -print 2>/dev/null | head -60 | while IFS= read -r f; do root runuser -u nobody -- test -r "$f" && echo "readable $f"; done
timeout 40 $S find /var/www /usr/share/nginx/html -xdev -maxdepth 4 \( -name .git -o -name '.env*' -o -name '*.sql' \) 2>/dev/null | sed 's/^/webroot /' | head -20

sec probes
code() { curl -s -o /dev/null -m 4 -w '%{http_code}' "$1" 2>/dev/null; }
ports=$(ss -Htln | awk '{n=split($4,a,":"); print a[n]}' | sort -un)
on() { echo "$ports" | grep -qx "$1"; }
if have curl; then
  on 9200 && echo "elasticsearch 9200 $(code http://127.0.0.1:9200/_cat/indices)"
  on 6333 && echo "qdrant 6333 $(code http://127.0.0.1:6333/collections)"
  on 9090 && echo "prometheus 9090 $(code http://127.0.0.1:9090/api/v1/status/buildinfo)"
  on 3100 && echo "loki 3100 $(code http://127.0.0.1:3100/loki/api/v1/labels)"
  on 3000 && echo "grafana 3000 $(code http://127.0.0.1:3000/api/search)"
  on 5601 && echo "kibana 5601 $(code http://127.0.0.1:5601/api/spaces/space)"
  on 2375 && echo "docker 2375 $(code http://127.0.0.1:2375/version)"
fi
if on 6379; then
  exec 3<>/dev/tcp/127.0.0.1/6379 2>/dev/null && { printf 'PING\r\n' >&3; read -r -t 3 a <&3; case "$a" in *PONG*) echo "redis 6379 200";; *) echo "redis 6379 401";; esac; exec 3>&-; }
fi 2>/dev/null
if on 27017; then
  m=$(command -v mongosh || command -v mongo)
  [ -n "$m" ] && { timeout 12 "$m" --quiet --eval 'db.adminCommand({listDatabases:1,nameOnly:true}).ok' 2>&1 | grep -qx 1 && echo "mongodb 27017 200" || echo "mongodb 27017 401"; }
  root grep -hE '^[[:space:]]*authorization[[:space:]]*:' /etc/mongod.conf | grep -q enabled && echo 'mongoconf login on'
fi

sec guard
for u in fail2ban crowdsec auditd unattended-upgrades wazuh-agent falcon-sensor mdatp node_exporter prometheus-node-exporter promtail alloy; do
  [ "$(systemctl is-active "$u" 2>/dev/null)" = active ] && echo "on $u"
done
sec end
`;

/** Four minutes at most, and nothing to read from: a tool that asks a question gets no answer instead of waiting. */
export const SERVER_SCRIPT = `timeout 240 bash -c "$(cat <<'AUDIT_EOF'\n${SCRIPT}AUDIT_EOF\n)" </dev/null 2>/dev/null; true`;
