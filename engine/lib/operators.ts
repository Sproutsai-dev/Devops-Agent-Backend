import { randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import bcrypt from "bcryptjs";
import { find, insert, patch, remove } from "./db";
import type { Role } from "./engine/runtime";
import { signSessionJwt, verifySessionJwt } from "./jwt";

export type Operator = {
  id: string;
  email: string;
  name: string;
  username: string;
  role: Role;
  passwordSet: boolean;
  created_at?: string;
};

/** Sample admin for this console. The password is stored only as a hash. */
export const SAMPLE_ADMIN = {
  username: "admin",
  password: "sprouts-admin",
  email: "admin@sproutsai.dev",
  name: "Sprouts Admin",
};

/** Same shape as sproutsai-backend core.generateHash: bcrypt with cost 10. The plain password is never stored. */
function hashPassword(password: string) {
  return bcrypt.hashSync(password, 10);
}

function verifyScrypt(password: string, stored: string) {
  const [salt, hash] = stored.split(":");
  if (!salt || !hash) return false;
  const next = scryptSync(password, salt, 64);
  const prev = Buffer.from(hash, "hex");
  if (next.length !== prev.length) return false;
  return timingSafeEqual(next, prev);
}

/** Same check as sproutsai-backend core.isValidPassword. Older scrypt rows still match until the next sign-in. */
export function verifyPassword(password: string, stored: string) {
  if (stored.startsWith("$2")) return bcrypt.compareSync(password, stored);
  return verifyScrypt(password, stored);
}

function row(r: Record<string, unknown>): Operator {
  return {
    id: String(r.id),
    email: String(r.email),
    name: String(r.name),
    username: String(r.username || ""),
    role: r.role === "admin" ? "admin" : "member",
    passwordSet: Boolean(r.password_hash),
    created_at: r.created_at ? String(r.created_at) : undefined,
  };
}

/** Create the sample admin once. A later password change is left alone. */
export async function ensureSampleAdmin() {
  const found = await find("operators", { username: SAMPLE_ADMIN.username }).catch(() => []);
  if (found[0]) return;
  await upsertOperator({
    email: SAMPLE_ADMIN.email,
    name: SAMPLE_ADMIN.name,
    username: SAMPLE_ADMIN.username,
    role: "admin",
    password: SAMPLE_ADMIN.password,
  });
}

export async function listOperators(): Promise<Operator[]> {
  await ensureSampleAdmin();
  const rows = await find("operators", {}, { name: 1 });
  return rows.map(row);
}

export async function upsertOperator(input: { id?: string; email: string; name: string; username?: string; role: Role; password?: string }) {
  const email = input.email.trim().toLowerCase();
  const username = input.username?.trim().toLowerCase() || "";
  const id = input.id || `op-${randomBytes(6).toString("hex")}`;
  const plain = input.password?.trim() || "";
  if (plain && plain.length < 8) throw new Error("Password must be at least 8 characters");
  // Store the bcrypt hash only. The request password is not written to the row.
  const passwordHash = plain ? hashPassword(plain) : null;
  const byId = await find("operators", { id });
  const byEmail = email ? await find("operators", { email }) : [];
  const existing = byId[0] || byEmail[0];
  const nextUsername = username || String(existing?.username || "");
  if (nextUsername) {
    const clash = await find("operators", { username: nextUsername });
    if (clash.some((item) => item.id !== (existing?.id || id))) throw new Error("That username is already used");
  }
  if (existing) {
    const keepHash = passwordHash || existing.password_hash;
    await patch("operators", { id: existing.id }, {
      email,
      name: input.name.trim(),
      role: input.role,
      password_hash: keepHash,
      username: nextUsername,
    });
    const saved = row((await find("operators", { id: existing.id }))[0]);
    const { storeUpsert } = await import("./core.js");
    await storeUpsert("users", saved.id, saved).catch(() => undefined);
    return saved;
  }
  await insert("operators", {
    id,
    email,
    name: input.name.trim(),
    role: input.role,
    password_hash: passwordHash,
    username: nextUsername,
  });
  const saved = row((await find("operators", { id }))[0]);
  const { storeUpsert } = await import("./core.js");
  await storeUpsert("users", saved.id, saved).catch(() => undefined);
  return saved;
}

export async function deleteOperator(id: string) {
  await remove("operators", { id });
}

export async function setPassword(id: string, password: string) {
  if (!password.trim() || password.length < 8) throw new Error("password must be at least 8 characters");
  await patch("operators", { id }, { password_hash: hashPassword(password) });
}

/** Check the username and password, then open a browser session. The password is never returned. */
export async function openSession(username: string, password: string) {
  await ensureSampleAdmin();
  const name = username.trim().toLowerCase();
  if (!name || !password) return null;
  const rows = await find("operators", { username: name });
  const record = rows[0];
  const stored = String(record?.password_hash || "");
  if (!stored || !verifyPassword(password, stored)) return null;
  // A matching older hash is replaced with bcrypt so later sign-ins use the product hash.
  if (!stored.startsWith("$2")) {
    await patch("operators", { id: record.id }, { password_hash: hashPassword(password) });
  }
  // The person gets a JWT. The database stores only the id inside it, so logout can revoke it.
  const operator = row(record);
  const jti = randomBytes(24).toString("hex");
  const token = signSessionJwt({
    sub: operator.id,
    role: operator.role,
    name: operator.name,
    email: operator.email,
    jti,
  });
  await insert("sessions", { id: jti, token: jti, operator_id: record.id });
  return { token, operator };
}

export async function operatorFromSession(token: string) {
  if (!token) return null;
  // Expired or altered tokens stop here. A valid token still needs its session row.
  const claims = verifySessionJwt(token);
  if (!claims) return null;
  const sessions = await find("sessions", { token: claims.jti, operator_id: claims.sub });
  if (!sessions[0]) return null;
  const rows = await find("operators", { id: claims.sub });
  return rows[0] ? row(rows[0]) : null;
}

export async function closeSession(token: string) {
  if (!token) return;
  const claims = verifySessionJwt(token);
  const sessionId = claims?.jti || token;
  await remove("sessions", { token: sessionId }).catch(() => undefined);
}

/** The JWT of the signed-in person. The frontend keeps it in an HttpOnly cookie and sends it as a bearer token. */
export function readSessionToken(request: Request) {
  return (request.headers.get("authorization") || "").match(/^Bearer\s+(\S+)$/i)?.[1] || "";
}

export type OperatorRequest = {
  id: string;
  email: string;
  name: string;
  role: Role;
  requested_by: string;
  status: string;
  created_at?: string;
};

export async function requestOperatorChange(input: {
  email: string;
  name: string;
  role: Role;
  requested_by: string;
}): Promise<OperatorRequest> {
  const id = `req-${randomBytes(6).toString("hex")}`;
  await insert("operator_requests", {
    id,
    email: input.email.trim().toLowerCase(),
    name: input.name.trim(),
    role: input.role,
    requested_by: input.requested_by,
    status: "pending",
  });
  return {
    id,
    email: input.email.trim().toLowerCase(),
    name: input.name.trim(),
    role: input.role,
    requested_by: input.requested_by,
    status: "pending",
  };
}

export async function listOperatorRequests() {
  return find("operator_requests", {}, { created_at: -1 }) as Promise<OperatorRequest[]>;
}

/** One-shot: a pending request can be approved or rejected only once. */
export async function decideOperatorRequest(id: string, decision: "approved" | "rejected", adminId: string) {
  const rows = await find("operator_requests", { id });
  const req = rows[0];
  if (!req) throw new Error("missing request");
  if (req.status !== "pending") throw new Error("already decided");
  const claimed = await patch("operator_requests", { id, status: "pending" }, { status: decision, decided_by: adminId });
  if (!claimed) throw new Error("already decided");
  if (decision === "approved") {
    await upsertOperator({
      email: String(req.email),
      name: String(req.name),
      role: req.role === "admin" ? "admin" : "member",
    });
  }
  return { ...req, status: decision, decided_by: adminId };
}

/** Approval mail always includes this admin, even when the operator row uses another address. */
const APPROVAL_ADMIN_EMAIL = "sandeep@sproutsai.dev";

export async function adminEmails(): Promise<string[]> {
  // A database that is briefly away must not stop an approval mail; the fixed approver still gets it.
  const rows = await find("operators", { role: "admin" }).catch(() => [] as Awaited<ReturnType<typeof find>>);
  const extra = process.env.ADMIN_NOTIFY_EMAIL?.trim();
  const set = new Set(rows.map((r) => String(r.email || "").toLowerCase()).filter(Boolean));
  set.add(APPROVAL_ADMIN_EMAIL);
  if (extra) set.add(extra.toLowerCase());
  return [...set];
}

/**
 * Who is mailed when a service is down: only the team's group address (TEAM_ALERT_EMAIL, comma-separated for more than
 * one), so an admin in that group gets one copy. Until it is set, every operator and the admins. Approvals never use
 * this list.
 */
export async function teamEmails(): Promise<string[]> {
  const set = new Set((process.env.TEAM_ALERT_EMAIL || "").split(",").map((item) => item.trim().toLowerCase()).filter((item) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(item)));
  if (set.size) return [...set];
  return [...new Set([...(await operatorEmails().catch(() => [] as string[])), ...(await adminEmails())])];
}

/** Every operator. Service-down mail uses this list. Approvals do not. */
export async function operatorEmails(): Promise<string[]> {
  const rows = await find("operators");
  const set = new Set(rows.map((r) => String(r.email || "").toLowerCase()).filter(Boolean));
  if (!set.size) return adminEmails();
  return [...set];
}
