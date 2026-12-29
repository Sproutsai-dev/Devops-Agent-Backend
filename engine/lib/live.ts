/**
 * What the engine is doing right now, for the live terminal in the chat.
 *
 * The code that does the work says it (an SSH connection opened, a file was read, a line of output arrived), so nothing
 * on the screen is simulated. A line goes to every place that listens in this call: the turn while the question is being
 * planned, and the run once it exists. Code outside a turn or a run says it to nobody. Secrets are removed here, once,
 * for every line.
 */
import { AsyncLocalStorage } from "node:async_hooks";
import { redactSecrets } from "./redact";

/** info: something started. ok / fail: how it ended. cmd: a command that is run. out: a line the command printed. */
export type LiveKind = "info" | "ok" | "fail" | "cmd" | "out";
export type LiveLine = { kind: LiveKind; text: string };

export type Sink = {
  /** Two sinks with the same key are the same listener: the inner one replaces the outer one. */
  key: string;
  line: (line: LiveLine) => void;
  /** What is going on, and how far this turn or this step is, from 0 to 100. */
  stage: (text: string, percent: number) => void;
};

export type LiveTurn = {
  id: string;
  chat_id: string;
  user_id: string;
  lines: (LiveLine & { seq: number; ts: number })[];
  stage: string;
  percent: number;
  started_at: number;
  ended_at: number;
  /** The run that came out of it. */
  run_id: string;
  /** The person pressed stop. Work that is still going on for this turn ends at its next check. */
  stopped: boolean;
  stop: () => void;
  untilStopped: Promise<void>;
};

type Context = { sinks: Sink[]; quiet: boolean; turn?: LiveTurn };
// One copy for the whole process: next dev can load this module more than once.
const shared = globalThis as unknown as { __liveContext?: AsyncLocalStorage<Context>; __liveTurns?: Map<string, LiveTurn> };
const context = (shared.__liveContext ||= new AsyncLocalStorage<Context>());
const turns = (shared.__liveTurns ||= new Map<string, LiveTurn>());

const MAX_LINE = 600;
/** A command can be a whole script. */
const MAX_COMMAND = 4000;
const MAX_TURN_LINES = 1000;
const KEEP_MS = 10 * 60_000;

const clean = (text: string, most = MAX_LINE) => {
  const plain = redactSecrets(text).replace(/\u001b\[[0-9;?]*[A-Za-z]/g, "").trimEnd();
  return plain.length > most ? `${plain.slice(0, most)}…` : plain;
};

export function say(kind: LiveKind, text: string) {
  const at = context.getStore();
  if (!at?.sinks.length) return;
  const line = { kind, text: clean(text, kind === "cmd" ? MAX_COMMAND : MAX_LINE) };
  if (line.text.trim()) for (const sink of at.sinks) sink.line(line);
}

export function stage(text: string, percent: number) {
  for (const sink of context.getStore()?.sinks || []) sink.stage(clean(text), Math.max(0, Math.min(100, Math.round(percent))));
}

/** True when somebody is watching, so extra work that only serves the live view can be left out. */
export const isLive = () => Boolean(context.getStore()?.sinks.length);

/** Everything said inside `work` also goes to this sink. */
export function withSink<T>(sink: Sink, work: () => T): T {
  const at = context.getStore();
  return context.run({ quiet: false, ...at, sinks: [...(at?.sinks || []).filter((item) => item.key !== sink.key), sink] }, work);
}

/** Connections that repeat every few seconds (a poll, the release monitoring) are not listed one by one. */
export function quietly<T>(work: () => T): T {
  const at = context.getStore();
  return at ? context.run({ ...at, quiet: true }, work) : work();
}

/** One SSH session, told as it happens. The functions keep the listeners of the moment the session was opened. */
export function sshStory(where: string) {
  const at = context.getStore();
  if (!at?.sinks.length || at.quiet) return { on: false, connecting: () => undefined, connected: () => undefined, command: () => undefined, failed: () => undefined, closed: () => undefined, output: () => undefined };
  const tell = (kind: LiveKind, text: string) => context.run(at, () => say(kind, text));
  const out = lineReader((line) => tell("out", line));
  let open = false;
  return {
    on: true,
    connecting: () => tell("info", `SSH connection to ${where} started`),
    connected: () => {
      open = true;
      tell("ok", `SSH connection to ${where} succeeded`);
    },
    command: (text: string) => tell("cmd", text),
    output: (chunk: string) => out.push(chunk),
    failed: (why: string) => {
      out.end();
      tell("fail", open ? `SSH connection to ${where} was lost: ${why}` : `SSH connection to ${where} failed: ${why}`);
      open = false;
    },
    closed: () => {
      out.end();
      if (open) tell("info", `SSH connection to ${where} closed`);
      open = false;
    },
  };
}

const MAX_OUTPUT_LINES = 400;

/**
 * Cuts a stream into whole lines, so a secret is never missed because it arrived in two parts. A private key spans many
 * lines and is replaced as one. A very long output stops here; the report has all of it.
 */
export function lineReader(give: (line: string) => void, most = MAX_OUTPUT_LINES) {
  let rest = "";
  let inKey = false;
  let given = 0;
  const line = (text: string) => {
    // How our own scripts report their exit code. The line after it says how the step ended.
    if (/^OPS_EXIT=\d+$/.test(text)) return;
    if (inKey) {
      if (/-----END [A-Z ]*PRIVATE KEY-----/.test(text)) inKey = false;
      return;
    }
    if (/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(text)) {
      inKey = !/-----END [A-Z ]*PRIVATE KEY-----/.test(text);
      text = "(redacted key)";
    }
    given += 1;
    if (given === most + 1) give("… more output follows. The report has all of it.");
    if (given <= most) give(text);
  };
  return {
    push(chunk: string) {
      const parts = (rest + chunk).split(/\r\n|\n|\r/);
      rest = parts.pop() || "";
      for (const part of parts) line(part);
    },
    end() {
      if (rest) line(rest);
      rest = "";
    },
  };
}

const TURN_ID = /^[A-Za-z0-9-]{8,64}$/;

/** Answer one message of a chat, and keep what is being done until the answer is there. */
export async function withTurn<T>(input: { id?: string; chat_id: string; user_id: string }, work: () => Promise<T>): Promise<T> {
  for (const [id, old] of turns) if (old.ended_at && Date.now() - old.ended_at > KEEP_MS) turns.delete(id);
  const asked = input.id && TURN_ID.test(input.id) && !turns.has(input.id) ? input.id : crypto.randomUUID();
  let release = () => {};
  const untilStopped = new Promise<void>((done) => {
    release = done;
  });
  const turn: LiveTurn = {
    id: asked, chat_id: input.chat_id, user_id: input.user_id, lines: [], stage: "Reading the question", percent: 2, started_at: Date.now(), ended_at: 0,
    run_id: "", stopped: false, untilStopped,
    stop: () => {
      turn.stopped = true;
      release();
    },
  };
  turns.set(turn.id, turn);
  const sink: Sink = {
    key: "turn",
    line: (line) => {
      // The run goes on in the background after the answer. From there on it has its own list.
      if (!turn.ended_at && turn.lines.length < MAX_TURN_LINES) turn.lines.push({ ...line, seq: turn.lines.length + 1, ts: Date.now() });
    },
    stage: (text, percent) => {
      if (turn.ended_at) return;
      turn.stage = text;
      // Two files are worked on at once, and a draft can be tried again. The bar never goes back.
      turn.percent = Math.max(turn.percent, Math.min(99, percent));
    },
  };
  try {
    return await context.run({ sinks: [sink], quiet: false, turn }, work);
  } finally {
    turn.ended_at = Date.now();
  }
}

/** Thrown inside a turn that was stopped, so nothing is started for it any more. */
export class TurnStopped extends Error {
  constructor() {
    super("Stopped before anything ran.");
  }
}

export const turnStopped = () => Boolean(context.getStore()?.turn?.stopped);

export function haltIfStopped() {
  if (turnStopped()) throw new TurnStopped();
}

/** The work of this turn, or null as soon as the person stops it. A call that is under way is left to end on its own. */
export async function unlessStopped<T>(work: Promise<T>): Promise<T | null> {
  const turn = context.getStore()?.turn;
  if (!turn) return work;
  try {
    return await Promise.race([work, turn.untilStopped.then(() => null)]);
  } catch (err) {
    if (err instanceof TurnStopped) return null;
    throw err;
  }
}

/** From here on, stopping this turn means aborting this run. */
export function turnBecame(runId: string) {
  const turn = context.getStore()?.turn;
  if (turn) turn.run_id = runId;
}

/** Stop a turn. Null when it is unknown or somebody else's. When it was already answered, the run that came out of it. */
export function stopTurn(id: string, who: { userId: string; role: string }): { run_id: string } | null {
  const turn = turns.get(id);
  if (!turn || (who.role !== "admin" && turn.user_id !== who.userId)) return null;
  if (turn.ended_at) return { run_id: turn.run_id };
  turn.stop();
  return { run_id: "" };
}

/** What was said so far in this turn, for the run that comes out of it. */
export function turnSoFar() {
  const turn = context.getStore()?.turn;
  return turn && !turn.ended_at ? [...turn.lines] : [];
}

/** One turn, by its id or the open one of a chat. Only for the person who asked, or an admin. */
export function readTurn(find: { id?: string; chat_id?: string }, who: { userId: string; role: string }, after = 0) {
  const turn = find.id ? turns.get(find.id) : [...turns.values()].reverse().find((item) => item.chat_id === find.chat_id && !item.ended_at);
  if (!turn || (who.role !== "admin" && turn.user_id !== who.userId)) return null;
  const { id, chat_id, stage: now, percent, started_at, ended_at } = turn;
  return { id, chat_id, stage: now, percent, started_at, done: Boolean(ended_at), lines: turn.lines.filter((line) => line.seq > after) };
}
