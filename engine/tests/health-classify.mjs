import { classifyHealth } from "../lib/health-classify.ts";

const up = { promAnswered: true, lastSeenAgeSec: 10 };
const cases = [
  ["prometheus silent", { promAnswered: false }, "unmonitored"],
  ["no cadvisor series", { promAnswered: true }, "unmonitored"],
  ["gone 10 min", { promAnswered: true, lastSeenAgeSec: 600 }, "down"],
  ["seen 90 s ago is still up", { ...up, lastSeenAgeSec: 90 }, "healthy"],
  ["quiet and steady", { ...up, errors1h: 4, baselinePerHour: 3 }, "healthy"],
  ["noisy but normal for it", { ...up, errors1h: 1200, baselinePerHour: 1000 }, "healthy"],
  ["spike above baseline", { ...up, errors1h: 400, baselinePerHour: 20 }, "degraded"],
  ["spike from zero", { ...up, errors1h: 60, baselinePerHour: 0 }, "degraded"],
  ["small spike under floor", { ...up, errors1h: 20, baselinePerHour: 0 }, "healthy"],
  ["just 3x is not enough", { ...up, errors1h: 60, baselinePerHour: 20 }, "healthy"],
  ["no baseline, moderate", { ...up, errors1h: 120 }, "healthy"],
  ["no baseline, heavy", { ...up, errors1h: 600 }, "degraded"],
  ["logs unknown", { ...up }, "healthy"],
  ["restarted once, by a deploy", { ...up, restarts30m: 1 }, "healthy"],
  ["deployed twice", { ...up, restarts30m: 2 }, "healthy"],
  ["restarting again and again", { ...up, restarts30m: 3 }, "degraded"],
  ["a deploy does not hide an error spike", { ...up, restarts30m: 1, errors1h: 400, baselinePerHour: 20 }, "degraded"],
  ["oom kill", { ...up, oomKills1h: 2 }, "degraded"],
  ["memory 95% of limit", { ...up, memOfLimitPct: 95 }, "degraded"],
  ["cpu 92% of limit", { ...up, cpuOfLimitPct: 92 }, "degraded"],
  ["cpu 60% of limit", { ...up, cpuOfLimitPct: 60 }, "healthy"],
  ["down beats errors", { promAnswered: true, lastSeenAgeSec: 900, errors1h: 9999 }, "down"],
];

let failed = 0;
for (const [name, input, want] of cases) {
  const got = classifyHealth(input);
  const ok = got.status === want;
  if (!ok) failed++;
  console.log(`${ok ? "ok  " : "FAIL"} ${name}: ${got.status}${got.reason ? ` (${got.reason})` : ""}`);
}
const reason = classifyHealth({ ...up, errors1h: 400, baselinePerHour: 20 }).reason;
if (!/errors\/min/.test(reason)) {
  failed++;
  console.log(`FAIL reason text: ${reason}`);
}
console.log(`${cases.length - failed}/${cases.length} passed`);
process.exit(failed ? 1 : 0);
