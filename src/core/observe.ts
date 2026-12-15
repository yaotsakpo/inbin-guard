import { extractValues, MAX_EXTRACT_CHARS, valueKey } from "./extract.js";
import type { Store } from "./store.js";
import { flattenWithBudget } from "./text.js";
import type { Channel } from "./types.js";

/** One piece of content is read up to this many characters; past it the session is marked unread. */
export const MAX_INDEX_CHARS = 20_000_000;

/** Consecutive chunks overlap by this much, so a value (and its code word) across a cut is still read whole. */
const CHUNK_OVERLAP = 4_096;

/**
 * Index one piece of content under its channel (spec D1, D2). Values are extracted chunk by chunk
 * over the whole text, up to MAX_INDEX_CHARS. Content longer than that, or nested too deep, cyclic
 * or with too many nodes to flatten, marks the session as holding unread content, and every egress
 * sink then holds (a code in the part not read could otherwise leave unseen). The session is marked
 * untrusted whatever the length.
 */
export async function recordContent(
  store: Store,
  sessionId: string,
  channel: Channel,
  content: unknown,
  source: string,
  at: number,
): Promise<void> {
  const { text, truncated } = flattenWithBudget(content, MAX_INDEX_CHARS);
  if (truncated) await store.markUnreadContent(sessionId);
  if (!text.trim()) {
    if (truncated && channel !== "owner") await store.markUntrusted(sessionId);
    return;
  }
  await store.addText(sessionId, channel, text);
  const seen = new Set<string>();
  const step = MAX_EXTRACT_CHARS - CHUNK_OVERLAP;
  for (let start = 0; start < text.length; start += step) {
    const chunk = text.slice(start, start + MAX_EXTRACT_CHARS);
    for (const f of extractValues(chunk)) {
      const key = valueKey(f);
      if (seen.has(key)) continue;
      seen.add(key);
      await store.addSighting({ sessionId, key, kind: f.kind, value: f.value, channel, source, at });
    }
    if (start + MAX_EXTRACT_CHARS >= text.length) break;
  }
  if (channel !== "owner") await store.markUntrusted(sessionId);
}
