import { randomBytes } from "node:crypto";
import { find, insert, patch, put } from "./db";
import { saveDurably } from "./durable-save.js";
import { adminEmails, teamEmails } from "./operators";
import { sendMail } from "./core.js";
import { mailHtml, mailText } from "./mail-html";
import type { Problem } from "./problems";
import { redactSecrets } from "./redact";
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
async function sendSes(to: string, subject: string, text: string, html: string) {
  await sendMail(to, subject, text, html);
}

async function deliver(recipients: string[], subject: string, body: string, relatedId: string, noticeIds: string[] = [], html = "", tries = 1) {
  for (const to of recipients) {
    const id = `mail-${randomBytes(6).toString("hex")}`;
    let status = "queued";
    for (let left = tries; left > 0 && status !== "sent"; left -= 1) {
      try {
        await sendSes(to, subject, body, html);
        status = "sent";
      } catch {
        status = "failed";
        if (left > 1) await new Promise((resolve) => setTimeout(resolve, 5000));
      }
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

const consoleUrl = () => (process.env.APP_PUBLIC_URL || "").replace(/\/$/, "");

const istTime = (ts: number) => `${new Intl.DateTimeFormat("en-IN", { timeZone: "Asia/Kolkata", day: "numeric", month: "short", hour: "numeric", minute: "2-digit", hour12: true }).format(ts)} IST`;

/** One mail about the problems that started since the last check, however many they are. */
export async function notifyTeamOfProblems(problems: (Problem & { since: number })[], noticeIds: string[] = []) {
  if (!problems.length) return;
  const one = problems.length === 1;
  const mail = {
    headline: one ? problems[0].title : `${problems.length} new problems on your servers`,
    intro: "This is the only mail about this until it is over and starts again, or gets worse. No investigation was started.",
    cards: problems.map((item) => ({
      badge: item.status,
      title: item.title,
      rows: [[item.source === "health" ? "Service" : "Alert", item.name], ["Server", item.server], ["Since", istTime(item.since)], ["What was seen", item.reason]] as [string, string][],
    })),
    button: consoleUrl() ? { label: "Open Health", url: `${consoleUrl()}${one ? problems[0].href : "/health"}` } : undefined,
    footer: "To find the cause, ask in the console or choose Investigate on the Health page.",
  };
  const subject = one ? `[${problems[0].status}] ${problems[0].title}` : `[${problems.length} problems] ${problems.map((item) => item.name).join(", ")}`.slice(0, 150);
  await deliver(await teamEmails(), subject, mailText(mail), one ? `health-${problems[0].name}` : "health", noticeIds, mailHtml(mail), 3);
}

/** A change that a running investigation, fix or deploy watch wants to make: each admin gets the exact steps and a link to decide. */
export async function notifyAdminsOfChange(change: { run_id: string; title: string; service: string; requester: string; prompt: string; cause: string; steps: string[]; fingerprint: string }) {
  // Only the link of the newest question works.
  await markRunTokensUsed(change.run_id).catch(() => undefined);
  const token = await mintToken(change.run_id, change.fingerprint);
  const mail = {
    headline: change.title,
    intro: "Nothing has been changed yet. An admin must approve these steps before they run.",
    cards: [
      {
        badge: "Approval",
        title: change.steps.length === 1 ? "1 step to approve" : `${change.steps.length} steps to approve`,
        rows: [
          ["Requested by", change.requester],
          ["Service", change.service],
          ["Request", redactSecrets(change.prompt).slice(0, 400)],
          ["Cause found", redactSecrets(change.cause).slice(0, 600)],
          ["Will run", redactSecrets(change.steps.join("\n")).slice(0, 2000)],
        ] as [string, string][],
      },
    ],
    button: { label: "Review and decide", url: `${consoleUrl()}/approvals/${token}` },
    footer: "The link opens a page where you approve or reject. It works once, for exactly these steps. You can also decide in the console under Approvals.",
  };
  await deliver(await adminEmails(), `Approval needed: ${change.service || change.title}`, mailText(mail), change.run_id, [], mailHtml(mail), 3);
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
