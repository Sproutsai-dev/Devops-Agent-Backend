/**
 * Which server commands the console runs without an approval. It must never be more than the backend allows.
 * Run: node --import ./tests/support/resolve-ts.mjs --experimental-strip-types tests/ssh-reads.mjs
 */
import assert from "node:assert/strict";
const { isReadSshCommand } = await import("../lib/ssh-reads.ts");

const reads = [
  "docker logs --tail 200 api 2>&1 | grep -E 'error|fail'",
  "docker logs api | grep -iE \"error|exception\" | tail -50",
  "docker logs api | awk '{print $1}' | sort | uniq -c | sort -rn | head",
  "sudo dmesg -T | grep -i oom",
  "sudo -n docker ps",
  "ping -c 3 10.0.0.4",
  "docker ps -q | xargs docker inspect",
  "openssl x509 -enddate -noout -in /etc/letsencrypt/live/x/fullchain.pem",
  "cat /etc/nginx/conf.d/*.conf",
  "df -h && free -m",
];
const others = [
  "ps aux | awk 'BEGIN{system(\"reboot\")}'",
  "ps aux | awk '{print | \"sh\"}'",
  "ps aux | sort -o /etc/passwd",
  "docker ps | uniq a b",
  "docker ps | grep 'a' | sh",
  "docker ps | grep 'a | sh",
  "docker image ls | xargs docker rmi",
  "ss -K dst 10.0.0.1",
  "dmesg -C",
  "date -s 2020-01-01",
  "find / -fprint /etc/passwd",
  "journalctl -f",
  "docker logs -f api",
  "ping 10.0.0.4",
  "cat /etc/shadow",
  "cat /etc/shad*",
  "cat /proc/1/environ",
  "cat /root/.s*/id*",
  "docker ps | grep x --file=/etc/shadow",
  "cat /home/a/app/.env",
  "cat /etc/letsencrypt/live/x/privkey.pem",
  "docker restart api",
];
for (const command of reads) assert.equal(isReadSshCommand(command), true, command);
for (const command of others) assert.equal(isReadSshCommand(command), false, command);
console.log(`${reads.length + others.length} commands sorted as expected`);
