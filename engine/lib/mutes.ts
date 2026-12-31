/**
 * Mute switches. Email is one switch for the whole console, because down mails go to a group address; only an admin turns it.
 * In app is per person: it quiets that person's bell. Saved in settings, so a deploy does not turn alerts back on.
 */
import { find, put, type Row } from "./db";

const EMAIL_KEY = "mute:email";
const appKey = (userId: string) => `mute:app:${userId}`;

/** muted_at: when it was muted, in ms. Null: not muted. */
export type Mute = { muted_at: number | null; by: string };

// The last known answer, for a moment when the database is away.
const holder = globalThis as unknown as { __opsMutes?: Map<string, Mute> };
const known = () => (holder.__opsMutes ??= new Map());

async function read(key: string): Promise<Mute> {
  try {
    const value = (await find("settings", { key }))[0]?.value as Row | undefined;
    known().set(key, { muted_at: Number(value?.muted_at) || null, by: String(value?.by || "") });
  } catch {
    // Never read before: not muted. An alert too many is better than one that is lost.
  }
  return known().get(key) || { muted_at: null, by: "" };
}

async function write(key: string, muted: boolean, by: string) {
  const value: Mute = { muted_at: muted ? Date.now() : null, by };
  // Saved first. A switch that was not saved must not look as if it was.
  await put("settings", { key }, { id: key, key, value });
  known().set(key, value);
  return value;
}

export const emailMute = () => read(EMAIL_KEY);
export const setEmailMute = (muted: boolean, by: string) => write(EMAIL_KEY, muted, by);
export const appMute = (userId: string) => read(appKey(userId));
export const setAppMute = (userId: string, muted: boolean) => write(appKey(userId), muted, userId);
