import { storeGet, storeList, storeUpsert } from "./core.js";
import { EMAIL_TEMPLATES, fillTemplate, NOTIFY_TEMPLATES, type MessageTemplate } from "./message-templates";

export type NotifyTemplate = {
  id: string;
  workflow: string;
  title: string;
  body: string;
  kind?: string;
};

/** Write notification, email, and success or error templates into the connected database. */
export async function seedTemplates() {
  try {
    return await writeTemplates();
  } catch {
    // The chat still gets a local template when the document store is down.
    const { noticeTemplateList } = await import("./notice-templates");
    return [...NOTIFY_TEMPLATES, ...EMAIL_TEMPLATES, ...noticeTemplateList().map((item) => ({
      id: item.id,
      workflow: item.kind,
      kind: "result",
      title: item.title,
      body: `${item.summary}\n${item.body}`,
    }))];
  }
}

async function writeTemplates() {
  const { noticeTemplateList } = await import("./notice-templates");
  const notices: NotifyTemplate[] = noticeTemplateList().map((item) => ({
    id: item.id,
    workflow: item.kind,
    kind: "result",
    title: item.title,
    body: `${item.summary}\n${item.body}`,
  }));
  const existing = (await storeList("templates")) as NotifyTemplate[];
  const known = new Set(existing.map((item) => item.id));
  // Approval copy is inserted once. A later edit in the database is left in place.
  for (const tpl of NOTIFY_TEMPLATES) {
    if (!known.has(tpl.id)) await storeUpsert("templates", tpl.id, tpl).catch(() => false);
  }
  // Email and result copy stay in step with the file.
  for (const tpl of [...EMAIL_TEMPLATES, ...notices]) await storeUpsert("templates", tpl.id, tpl).catch(() => false);
  const stored = (await storeList("templates")) as NotifyTemplate[];
  return stored.length ? stored : [...NOTIFY_TEMPLATES, ...EMAIL_TEMPLATES, ...notices];
}

export async function renderTemplate(
  workflow: string,
  vars: { requester: string; service: string; jobs: string; prompt: string; workflow: string },
) {
  const list = await seedTemplates();
  const tpl =
    list.find((item) => item.workflow === workflow && item.kind !== "email" && item.kind !== "result") ||
    ((await storeGet("templates", "tpl-default")) as NotifyTemplate | null) ||
    NOTIFY_TEMPLATES[NOTIFY_TEMPLATES.length - 1];
  const blanks = vars;
  return { title: fillTemplate(tpl.title, blanks), body: fillTemplate(tpl.body, blanks) };
}

export function renderEmail(workflow: string, blanks: Record<string, string>) {
  const tpl = EMAIL_TEMPLATES.find((item) => item.workflow === workflow) || EMAIL_TEMPLATES[0];
  return { subject: fillTemplate(tpl.title, blanks), body: fillTemplate(tpl.body, blanks) };
}

export type { MessageTemplate };
