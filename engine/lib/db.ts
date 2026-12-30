/**
 * Console rows live in the operations API.
 * This process does not open MongoDB and does not read Key Vault.
 */

import { saveError } from "./durable-save.js";

export type Row = Record<string, unknown>;

type DataBody = {
  op: "find" | "insert" | "patch" | "remove" | "count";
  collection: string;
  filter?: Row;
  doc?: Row;
  fields?: Row;
  sort?: Record<string, 1 | -1>;
  limit?: number;
};

const base = () => (process.env.OPS_AGENT_API_URL || "http://127.0.0.1:8847").replace(/\/$/, "");

function adminHeaders() {
  const headers: Record<string, string> = {
    "content-type": "application/json",
    "x-ops-role": "admin",
    "x-ops-user": "console",
    "x-ops-email": "console@sproutsai.dev",
    "x-ops-name": "Console",
  };
  if (process.env.OPS_INTERNAL_TOKEN) headers["x-ops-token"] = process.env.OPS_INTERNAL_TOKEN;
  return headers;
}

async function data(body: DataBody): Promise<Row> {
  const res = await fetch(`${base()}/api/v1/internal/data`, {
    method: "POST",
    headers: adminHeaders(),
    body: JSON.stringify(body),
    cache: "no-store",
  });
  if (!res.ok) {
    const answer = (await res.json().catch(() => null)) as { detail?: unknown } | null;
    throw saveError(res.status, typeof answer?.detail === "string" ? answer.detail : "");
  }
  return (await res.json()) as Row;
}

/** One report file with its bytes. The API reads it from iDrive. */
export async function reportFile(name: string): Promise<Response> {
  return fetch(`${base()}/api/v1/internal/files/${encodeURIComponent(name)}`, { headers: adminHeaders(), cache: "no-store" });
}

export async function find(collection: string, filter: Row = {}, sort?: Record<string, 1 | -1>, limit?: number): Promise<Row[]> {
  const result = await data({ op: "find", collection, filter, sort, limit: limit || 0 });
  return Array.isArray(result.docs) ? (result.docs as Row[]) : [];
}

export async function insert(collection: string, doc: Row): Promise<void> {
  await data({ op: "insert", collection, doc });
}

/** One record and every record connected to it, as the operations API answers it. */
export async function relatedRecords(id: string, collection: string, brief: boolean): Promise<Response> {
  const query = new URLSearchParams({ collection, brief: String(brief) });
  return fetch(`${base()}/api/v1/records/${encodeURIComponent(id)}?${query}`, { headers: adminHeaders(), cache: "no-store" });
}

/** Insert the row, or change it when it is there. Safe to repeat after an answer that never arrived. */
export async function put(collection: string, filter: Row, doc: Row): Promise<void> {
  if (!(await patch(collection, filter, doc))) await insert(collection, doc);
}

export async function patch(collection: string, filter: Row, fields: Row): Promise<number> {
  const result = await data({ op: "patch", collection, filter, fields });
  return Number(result.matched || 0);
}

export async function remove(collection: string, filter: Row): Promise<void> {
  await data({ op: "remove", collection, filter });
}

export async function count(collection: string, filter: Row = {}): Promise<number> {
  const result = await data({ op: "count", collection, filter });
  return Number(result.n || 0);
}
