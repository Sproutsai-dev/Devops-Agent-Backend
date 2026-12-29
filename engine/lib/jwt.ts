import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

/** Sign-in stays valid for one week. The frontend gives its cookie the same lifetime. */
export const SESSION_SECONDS = 7 * 24 * 60 * 60;

export type SessionClaims = {
  sub: string;
  role: "admin" | "member";
  name: string;
  email: string;
  jti: string;
  iat: number;
  exp: number;
};

function signingKey(): string {
  // An explicit secret wins. Otherwise one local file keeps tokens valid across restarts.
  const fromEnv = process.env.OPS_JWT_SECRET?.trim();
  if (fromEnv) return fromEnv;
  const file = resolve(process.cwd(), ".ops-jwt-secret");
  if (existsSync(file)) {
    const stored = readFileSync(file, "utf8").trim();
    if (stored) return stored;
  }
  const created = randomBytes(32).toString("base64url");
  writeFileSync(file, `${created}\n`, { mode: 0o600 });
  return created;
}

function encode(value: unknown): string {
  return Buffer.from(JSON.stringify(value)).toString("base64url");
}

function sign(header: string, body: string): string {
  return createHmac("sha256", signingKey()).update(`${header}.${body}`).digest("base64url");
}

/** HS256 session token. The password is never a claim. */
export function signSessionJwt(input: { sub: string; role: "admin" | "member"; name: string; email: string; jti: string }): string {
  const now = Math.floor(Date.now() / 1000);
  const header = encode({ alg: "HS256", typ: "JWT" });
  const body = encode({ ...input, iat: now, exp: now + SESSION_SECONDS });
  return `${header}.${body}.${sign(header, body)}`;
}

/** Null when the signature, shape, or expiry is wrong. */
export function verifySessionJwt(token: string): SessionClaims | null {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const expected = sign(parts[0], parts[1]);
  const left = Buffer.from(expected);
  const right = Buffer.from(parts[2]);
  if (left.length !== right.length || !timingSafeEqual(left, right)) return null;
  try {
    const claims = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8")) as SessionClaims;
    const roleOk = claims.role === "admin" || claims.role === "member";
    if (!claims.sub || !claims.jti || !roleOk) return null;
    if (typeof claims.exp !== "number" || claims.exp <= Math.floor(Date.now() / 1000)) return null;
    return claims;
  } catch {
    return null;
  }
}
