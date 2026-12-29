import { readdir, readFile } from "node:fs/promises";
import path from "node:path";

export const DOCUMENT_FOLDERS = [
  { id: "console", title: "Console code", dir: "content/documents/console" },
  { id: "agents", title: "Agent code", dir: "content/documents/agents" },
] as const;

const FILE = /^[a-zA-Z0-9._-]+$/;

export function folderById(id: string) {
  return DOCUMENT_FOLDERS.find((f) => f.id === id);
}

export async function listDocuments() {
  const out = [];
  for (const folder of DOCUMENT_FOLDERS) {
    const files = (await readdir(path.join(process.cwd(), folder.dir)).catch(() => [])).filter((f) => FILE.test(f));
    out.push({ ...folder, files });
  }
  return out;
}

export async function readDocument(folderId: string, file: string) {
  const folder = folderById(folderId);
  if (!folder || !FILE.test(file) || file.includes("..")) return null;
  const full = path.join(process.cwd(), folder.dir, file);
  const root = path.join(process.cwd(), folder.dir);
  if (!full.startsWith(root + path.sep) && full !== root) return null;
  try {
    return await readFile(full, "utf8");
  } catch {
    return null;
  }
}
