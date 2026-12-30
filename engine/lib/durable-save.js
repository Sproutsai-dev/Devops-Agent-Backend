/**
 * Saves that must reach MongoDB. A save that fails is tried again until it lands, so a short outage of the API or the
 * database loses nothing. Nothing is written to a file.
 *
 * One save per key runs at a time, and a newer one replaces a waiting older one, so an old state never lands last.
 */
const FIRST_WAIT_MS = 2000;
const LONGEST_WAIT_MS = 60_000;
/** The API refused the content itself. Sending the same again cannot help. */
const REFUSED = new Set([400, 404, 413, 422]);

const shared = /** @type {{ __opsSaves?: Map<string, any> }} */ (globalThis);
/** One copy for the whole process: next dev can load this module more than once. */
const waiting = (shared.__opsSaves ||= new Map());

/** An answer of the API that is not OK, with its status and its reason when it gave one. */
export function saveError(status, reason = "") {
  return Object.assign(new Error(reason || `data ${status}`), { status });
}

/**
 * @param {string} key what is saved, such as "runs:R-0001"
 * @param {() => Promise<unknown>} save reads the state when it runs, and throws when it did not work
 * @returns {Promise<boolean>} true once it is stored. false: not yet, it is tried again in the background
 */
export function saveDurably(key, save) {
  const entry = waiting.get(key) || { next: null, busy: null, timer: null, tries: 0 };
  waiting.set(key, entry);
  entry.next = save;
  return run(key, entry);
}

/** How many saves have not reached the database yet. */
export function unsavedCount() {
  return waiting.size;
}

function run(key, entry) {
  if (entry.busy) return entry.busy;
  if (entry.timer) clearTimeout(entry.timer);
  entry.timer = null;
  entry.busy = (async () => {
    // Let the caller store the promise first, so a save that finishes at once still clears it.
    await null;
    while (entry.next) {
      const save = entry.next;
      entry.next = null;
      try {
        await save();
        if (entry.tries) console.info(`saved after ${entry.tries} failed tries: ${key}`);
        entry.tries = 0;
      } catch (error) {
        const detail = error instanceof Error ? error.message : String(error);
        if (REFUSED.has(error?.status)) {
          console.error(`NOT SAVED, the API refused it: ${key} (${detail})`);
          entry.tries = 0;
          if (entry.next) continue;
          entry.busy = null;
          waiting.delete(key);
          return false;
        }
        entry.next ||= save;
        entry.tries += 1;
        if (entry.tries === 1 || entry.tries % 10 === 0) console.warn(`not saved yet, trying again: ${key} (${detail})`);
        entry.timer = setTimeout(() => void run(key, entry), Math.min(LONGEST_WAIT_MS, FIRST_WAIT_MS * 2 ** (entry.tries - 1)));
        entry.timer.unref?.();
        entry.busy = null;
        return false;
      }
    }
    entry.busy = null;
    waiting.delete(key);
    return true;
  })();
  return entry.busy;
}
