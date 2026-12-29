import { randomBytes } from "node:crypto";
import { find, insert, patch, put } from "./db";
import { saveDurably } from "./durable-save.js";
import { adminEmails, operatorEmails, teamEmails } from "./operators";
import { sendMail } from "./core.js";
import { renderEmail } from "./templates";

export type MailRelated = {
  run_id: string;
  workflow: string;
  service: string;
  requester: string;
  jobs: string[];
  plan_hash: string;
  prompt: string;
};

async function mintToken(runId: string, planHash: string) {
  const token = randomBytes(24).toString("hex");
  await insert("approval_tokens", { id: token, token, run_id: runId, plan_hash: planHash, used_at: null });
  return token;
}

export async function peekApprovalToken(token: string) {
  const rows = await find("approval_tokens", { token });
  const row = rows[0];
  if (!row) return null;
  return {
    token: String(row.token || ""),
    run_id: String(row.run_id || ""),
    plan_hash: String(row.plan_hash || ""),
    used_at: row.used_at ? String(row.used_at) : null,
  };
}

/** Claim the token once. A second claim (email or console) is refused. */
export async function consumeApprovalToken(token: string) {
  const existing = await peekApprovalToken(token);
  if (!existing) return null;
  if (existing.used_at) return { ...existing, already: true as const };
  const claimed = await patch("approval_tokens", { token, used_at: null }, { used_at: new Date().toISOString() });
  if (!claimed) return { ...existing, already: true as const };
  return { ...existing, already: false as const };
}

export async function markRunTokensUsed(runId: string) {
  await patch("approval_tokens", { run_id: runId, used_at: null }, { used_at: new Date().toISOString() });
}

function relatedBlock(related: MailRelated) {
  return [
    `What: ${related.workflow.replaceAll("_", " ")}`,
    `Service: ${related.service}`,
    `Requested by: ${related.requester}`,
    related.jobs.length ? `Jobs: ${related.jobs.join(", ")}` : "",
    `Prompt: ${related.prompt.slice(0, 400)}`,
    `Plan: ${related.plan_hash.slice(0, 18)}…`,
  ]
    .filter(Boolean)
    .join("\n");
}

/** Amazon SES. The backend reads Key Vault and sends. This process never sees the password. */
async function sendSes(to: string, subject: string, text: string) {
  await sendMail(to, subject, text);
}

async function deliver(recipients: string[], subject: string, body: string, relatedId: string, noticeIds: string[] = []) {
  for (const to of recipients) {
    const id = `mail-${randomBytes(6).toString("hex")}`;
    let status = "queued";
    try {
      await sendSes(to, subject, body);
      status = "sent";
    } catch {
      status = "failed";
    }
    // The record is only history. A database that is away must not stop the mail to the next person.
    await saveDurably(`emails:${id}`, () => put("emails", { id }, { id, to_email: to, subject, body, related_run_id: relatedId, notification_ids: noticeIds, status }));
  }
}

/** Queue an admin approval email. Only admin addresses receive it. */
export async function notifyAdminsOfApproval(origin: string, related: MailRelated) {
  const token = await mintToken(related.run_id, related.plan_hash);
  const link = `${origin.replace(/\/$/, "")}/approvals/${token}`;
  const rendered = renderEmail("approval", {
    workflow: related.workflow.replaceAll("_", " "),
    service: related.service,
    related: relatedBlock(related),
    link,
  });
  const subject = rendered.subject;
  const body = rendered.body;
  const recipients = await adminEmails();
  await deliver(recipients, subject, body, related.run_id);
  return { token, link };
}

/** User create/update requests also email admins with related payload. */
export async function notifyAdminsOfUserChange(
  origin: string,
  related: { request_id: string; email: string; name: string; role: string; requester: string },
) {
  const rendered = renderEmail("user_change", {
    email: related.email,
    name: related.name,
    role: related.role,
    requester: related.requester,
    console: origin ? `Console: ${origin.replace(/\/$/, "")}/inbox` : "",
  });
  const subject = rendered.subject;
  const body = rendered.body;
  await deliver(await adminEmails(), subject, body, related.request_id);
}

/** Mail every operator when sources drop. This is not an approval. */
export async function notifyAdminsOfSources(down: { name: string; status: string; detail: string }[], total: number, noticeId = "") {
  const rendered = renderEmail("sources", {
    count: String(down.length),
    total: String(total),
    lines: down.map((source) => `${source.name}: ${source.status}. ${source.detail}`).join("\n"),
  });
  const subject = rendered.subject;
  const body = rendered.body;
  await deliver(await operatorEmails(), subject, body, "sources", noticeId ? [noticeId] : []);
}

/** Mail the team when measured services go down or degrade. One mail per check, however many services changed. */
export async function notifyTeamOfUnhealthy(services: { name: string; status: string; reason?: string }[], noticeIds: string[] = []) {
  if (!services.length) return;
  const { subject, body } = renderEmail("health", {
    headline: services.length === 1 ? `${services[0].name} is ${services[0].status}` : `${services.length} services are down or degraded`,
    lines: services.map((item) => `${item.name} is ${item.status}${item.reason ? `: ${item.reason}` : ""}`).join("\n"),
  });
  await deliver(await teamEmails(), subject, body, services.length === 1 ? `health-${services[0].name}` : "health", noticeIds);
}

/** Mail the team when a release left a service failing, rolled back, or not deployed. */
export async function notifyTeamOfRelease(release: { run_id: string; workflow: string; problems: string[]; running: string[] }) {
  const { subject, body } = renderEmail("release_problem", {
    count: release.problems.length === 1 ? "1 service" : `${release.problems.length} services`,
    workflow: release.workflow.replaceAll("_", " "),
    lines: release.problems.join("\n\n"),
    running: release.running.length ? `Running successfully: ${release.running.join(", ")}` : "",
  });
  await deliver(await teamEmails(), subject, body, release.run_id);
}

export async function listEmails() {
  return find("emails", {}, { created_at: -1 }, 50);
}
