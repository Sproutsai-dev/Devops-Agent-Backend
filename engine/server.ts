/**
 * The engine: chats, plans, runs, releases and every connector (Jenkins, Grafana, Azure, servers, the model).
 * It holds the credentials, so it belongs to the backend. FastAPI (app/engine_process.py) starts it on 127.0.0.1 and
 * passes the calls of the frontend, of the SDLC agent and of the sub-agents to it (app/api/gateway.py).
 */
import http from "node:http";
import { existsSync } from "node:fs";
import { resolve } from "node:path";
import { Readable } from "node:stream";

// Started by hand, the engine reads the backend's .env. Started by FastAPI, the values are already in the environment, which wins.
// OPS_ENV_FILE="" means no file, as in app/config.py.
const envFile = resolve(process.cwd(), "..", process.env.OPS_ENV_FILE ?? ".env");
if (process.env.OPS_ENV_FILE !== "" && existsSync(envFile)) process.loadEnvFile(envFile);

const { handle } = await import("./route");

const HOST = "127.0.0.1";
const PORT = Number(process.env.ENGINE_PORT || 8848);
const MAX_BODY = 25 * 1024 * 1024;

function answer(res: http.ServerResponse, status: number, detail: string) {
  res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store" });
  res.end(JSON.stringify({ detail }));
}

async function serve(req: http.IncomingMessage, res: http.ServerResponse) {
  const url = new URL(req.url || "/", `http://${HOST}:${PORT}`);
  if (url.pathname === "/health") return void res.writeHead(200, { "content-type": "application/json" }).end('{"ok":true}');
  if (!url.pathname.startsWith("/api/v1/")) return answer(res, 404, "not found");

  let path: string[];
  try {
    path = url.pathname.slice("/api/v1/".length).split("/").filter(Boolean).map(decodeURIComponent);
  } catch {
    return answer(res, 400, "invalid path");
  }
  if (path.some((part) => part.includes("/"))) return answer(res, 400, "invalid path");

  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_BODY) return answer(res, 413, "The request is too large.");
    chunks.push(chunk);
  }
  const headers = new Headers();
  for (const [name, value] of Object.entries(req.headers)) if (value !== undefined) headers.set(name, Array.isArray(value) ? value.join(", ") : value);
  const method = req.method || "GET";
  const request = new Request(url, { method, headers, body: method === "GET" || method === "HEAD" ? undefined : Buffer.concat(chunks) });
  const response = await handle(request, { params: Promise.resolve({ path }) });

  res.writeHead(response.status, Object.fromEntries(response.headers));
  if (!response.body) return void res.end();
  Readable.fromWeb(response.body as import("node:stream/web").ReadableStream).on("error", () => res.destroy()).pipe(res);
}

const server = http.createServer((req, res) => {
  serve(req, res).catch((error) => {
    console.error(`${req.method} ${(req.url || "").split("?")[0]} failed:`, error);
    if (res.headersSent) res.destroy();
    else answer(res, 500, "The backend could not finish this request.");
  });
});
// A chat answer or a deployment can take many minutes.
server.requestTimeout = 0;
server.listen(PORT, HOST, () => console.info(`engine: listening on ${HOST}:${PORT}`));
server.on("error", (error) => {
  console.error("engine: could not start:", error.message);
  process.exit(1);
});

// A background task that fails must not end every chat and release that is running.
process.on("unhandledRejection", (error) => console.error("engine: unhandled rejection:", error));
for (const signal of ["SIGTERM", "SIGINT"] as const) process.on(signal, () => process.exit(0));
// FastAPI holds the other end of stdin. When it is gone, a left-over engine would keep the port and work twice.
if (process.env.ENGINE_PARENT) process.stdin.on("end", () => process.exit(0)).on("error", () => process.exit(0)).resume();
