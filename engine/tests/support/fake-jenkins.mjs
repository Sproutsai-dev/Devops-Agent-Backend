/** A Jenkins and a Prometheus on one port. deploys(leaf) returns "" for a build that works, or the console of one that fails. */
import http from "node:http";

export async function fakeJenkins({ port = 0, console: consoleOf = () => "", takes = () => 0 } = {}) {
  const jobs = new Map();
  const builds = [];
  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (chunk) => (body += chunk));
    req.on("end", () => {
      const send = (code, value) => { res.writeHead(code); res.end(typeof value === "string" ? value : JSON.stringify(value)); };
      const path = decodeURI(req.url.split("?")[0]);
      if (path.startsWith("/api/v1/query")) return send(200, { data: { result: [{ metric: { instance: "sprouts-test-app", name: "x" }, value: [Date.now() / 1000, "1"] }] } });
      if (path.startsWith("/api/v1/label")) return send(200, { data: [] });
      if (path.startsWith("/whoAmI")) return send(200, {});
      const job = [...path.matchAll(/job\/([^/]+)/g)].map((m) => m[1]).join("/");
      if (!job) return send(404, "");
      if (!jobs.has(job)) jobs.set(job, { last: 40, results: {}, until: {}, script: "pipeline { agent any\n parameters { string(name: 'TAG', defaultValue: 'latest') } }" });
      const state = jobs.get(job);
      if (path.endsWith("/config.xml")) {
        if (req.method === "POST") state.script = body.match(/<script>([\s\S]*?)<\/script>/)[1].replace(/&apos;/g, "'").replace(/&quot;/g, '"').replace(/&amp;/g, "&");
        return send(200, `<flow><script>${state.script}</script></flow>`);
      }
      if (req.method === "POST" && /\/build(WithParameters)?$/.test(path)) {
        state.last += 1;
        builds.push(job);
        state.results[state.last] = consoleOf(job.split("/").pop());
        state.until[state.last] = Date.now() + takes(job.split("/").pop());
        return send(201, "");
      }
      const number = Number(path.match(/\/(\d+)\//)?.[1] || 0);
      if (path.endsWith("/consoleText")) return send(200, state.results[number] || "");
      if (number && Date.now() < (state.until[number] || 0)) return send(200, { building: true, result: null, estimatedDuration: 5000, timestamp: Date.now() });
      if (number) return send(200, { building: false, result: state.results[number] ? "FAILURE" : "SUCCESS" });
      if (path.includes("/lastBuild/")) return send(200, { number: state.last, building: false });
      return send(200, { name: job, lastBuild: { number: state.last, result: "SUCCESS" }, property: [{ parameterDefinitions: [{ name: "TAG", defaultParameterValue: { value: "latest" } }] }] });
    });
  });
  await new Promise((done) => server.listen(port, "127.0.0.1", done));
  return { url: `http://127.0.0.1:${server.address().port}`, builds, close: () => server.close() };
}

export const FAILED_CONSOLE = `Started by user ci
[Pipeline] { (Build)
+ docker build -t sprouts-enrichment .
+ python -m app.check
Traceback (most recent call last):
  File "/srv/app/check.py", line 12, in <module>
    import redis
ModuleNotFoundError: No module named 'redis'
+ echo MONGO_PASSWORD=hunter2secret
[Pipeline] }
Stage "Deploy" skipped due to earlier failure(s)
ERROR: script returned exit code 1
Finished: FAILURE`;
