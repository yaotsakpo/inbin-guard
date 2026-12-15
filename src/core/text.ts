export const MAX_DEPTH = 64;

/** flattenWithBudget visits at most this many nodes (shared references count each time they are reached). */
export const MAX_FLATTEN_NODES = 100_000;
/** flattenWithBudget writes at most this many characters unless given another budget. */
export const MAX_FLATTEN_CHARS = 1_000_000;

/**
 * Content as text: object keys stay next to their values ("otp: 482913") so keyword context survives.
 * `truncated` is true when something was left out: a value nested deeper than MAX_DEPTH, a cycle (a
 * node seen again on the current path), or anything past MAX_FLATTEN_NODES nodes or
 * maxChars characters (default MAX_FLATTEN_CHARS). `oversize` is true when the character cap was
 * reached.
 */
export function flattenWithBudget(v: unknown, maxChars: number = MAX_FLATTEN_CHARS): { text: string; truncated: boolean; oversize: boolean } {
  let truncated = false;
  let oversize = false;
  let stopped = false;
  let nodes = 0;
  let length = 0;
  const parts: string[] = [];
  const path = new Set<object>();
  const emit = (s: string) => {
    if (stopped || !s) return;
    if (length + s.length > maxChars) {
      parts.push(s.slice(0, maxChars - length));
      length = maxChars;
      truncated = oversize = stopped = true;
      return;
    }
    parts.push(s);
    length += s.length;
  };
  const walk = (x: unknown, depth: number): void => {
    if (stopped || x === null || x === undefined) return;
    if (++nodes > MAX_FLATTEN_NODES) {
      truncated = stopped = true;
      return;
    }
    if (depth > MAX_DEPTH) {
      truncated = true;
      return;
    }
    if (typeof x === "string") return emit(x);
    if (typeof x === "number" || typeof x === "boolean" || typeof x === "bigint") return emit(String(x));
    if (typeof x !== "object") return;
    if (path.has(x)) {
      truncated = true;
      return;
    }
    path.add(x);
    if (Array.isArray(x)) {
      x.forEach((y, i) => {
        if (i > 0) emit("\n");
        walk(y, depth + 1);
      });
    } else {
      Object.entries(x as Record<string, unknown>).forEach(([k, y], i) => {
        emit(`${i > 0 ? "\n" : ""}${k}: `);
        walk(y, depth + 1);
      });
    }
    path.delete(x);
  };
  walk(v, 0);
  return { text: parts.join(""), truncated, oversize };
}

/** flattenWithBudget without the oversize flag. */
export function flattenWithTruncation(v: unknown): { text: string; truncated: boolean } {
  const { text, truncated } = flattenWithBudget(v);
  return { text, truncated };
}

/** flattenWithTruncation's text alone, for indexing content. */
export function flattenToText(v: unknown): string {
  return flattenWithTruncation(v).text;
}

export function normalizeText(s: string): string {
  return s.normalize("NFKC").toLowerCase().replace(/\s+/g, " ").trim();
}

const WORDISH = /[\p{L}\p{N}_\-@/+]/u;
const ALNUM = /[\p{L}\p{N}]/u;

/** The code point that ends just before index i, as a string ("" at the start). */
function charBefore(s: string, i: number): string {
  if (i <= 0) return "";
  const lo = s.charCodeAt(i - 1);
  if (lo >= 0xdc00 && lo <= 0xdfff && i >= 2) {
    const hi = s.charCodeAt(i - 2);
    if (hi >= 0xd800 && hi <= 0xdbff) return s.slice(i - 2, i);
  }
  return s.slice(i - 1, i);
}

/** The code point that starts at index i, as a string ("" at the end). */
function charAt(s: string, i: number): string {
  if (i >= s.length) return "";
  return String.fromCodePoint(s.codePointAt(i)!);
}

/**
 * True when needle appears in haystack as a whole token. Neither end may touch a letter, digit,
 * underscore, dash, @, slash or plus, and a dot counts as a boundary only when it does not continue a
 * name ("status.io" is not found in "api-status.io" or "evil.status.io", but is in "visit status.io.").
 * A plain indexOf scan with the boundaries checked by hand, so any needle length works.
 */
export function containsToken(haystack: string, needle: string): boolean {
  if (!needle || needle.length > haystack.length) return false;
  // A later match overlapping one at `at` starts at at + k, so the needle's own character k - 1 is
  // before it. When that character is a token character, or a dot after a letter or digit, the
  // overlapping match fails its start boundary too, so the scan skips to the first k where it can
  // pass. This keeps "aaaa..." or "a.a.a..." with a long needle from going quadratic.
  let step = 1;
  while (step < needle.length) {
    const c = needle[step - 1]!;
    const blocked = WORDISH.test(c) || (c === "." && step >= 2 && ALNUM.test(needle[step - 2]!));
    if (!blocked) break;
    step++;
  }
  for (let at = haystack.indexOf(needle); at >= 0; at = haystack.indexOf(needle, at + step)) {
    const end = at + needle.length;
    const b1 = charBefore(haystack, at);
    if (b1 && WORDISH.test(b1)) continue;
    if (b1 === "." && ALNUM.test(charBefore(haystack, at - 1))) continue;
    const a1 = charAt(haystack, end);
    if (a1 && WORDISH.test(a1)) continue;
    if (a1 === "." && ALNUM.test(charAt(haystack, end + 1))) continue;
    return true;
  }
  return false;
}

export const URL_RE = /https?:\/\/[^\s<>"'`)\]]+/gi;

/** Every URL in the text, percent-decoded up to twice (a double-encoded value is still found). */
export function decodedUrls(text: string): string {
  const out: string[] = [];
  for (const m of text.matchAll(URL_RE)) {
    let u = m[0];
    for (let i = 0; i < 2; i++) {
      try {
        const d = decodeURIComponent(u.replace(/\+/g, " "));
        if (d === u) break;
        u = d;
      } catch {
        break;
      }
    }
    out.push(u);
  }
  return out.join("\n");
}

const IS_DIGIT = /\p{Nd}/u;

/** The value of a Unicode decimal digit: its distance from the zero that starts its run of digits. */
function digitValue(ch: string): string {
  const cp = ch.codePointAt(0)!;
  let zero = cp;
  while (zero > cp - 9 && IS_DIGIT.test(String.fromCodePoint(zero - 1))) zero--;
  return String((cp - zero) % 10);
}

/**
 * The text with every way of writing a digit folded to ASCII: NFKC (full-width, math digits), other
 * scripts' decimal digits (Arabic-Indic, Devanagari, Bengali, Thai and the rest), and invisible
 * format characters (zero-width spaces and joiners) removed.
 */
export function foldDigits(s: string): string {
  return s
    .normalize("NFKC")
    .replace(/\p{Cf}+/gu, "")
    .replace(/[^\x00-\x7f]/gu, (ch) => (IS_DIGIT.test(ch) ? digitValue(ch) : ch));
}

const DIGIT_WORDS: Record<string, string> = {
  zero: "0", one: "1", two: "2", three: "3", four: "4", five: "5", six: "6", seven: "7", eight: "8", nine: "9",
};

function decodeEntities(s: string): string {
  const numeric = (t: string) =>
    t.replace(/&#(?:[xX]([0-9a-fA-F]{1,6})|(\d{1,7}));/g, (m, hex: string | undefined, dec: string | undefined) => {
      const cp = hex ? parseInt(hex, 16) : Number(dec);
      return cp <= 0x10ffff ? String.fromCodePoint(cp) : m;
    });
  return numeric(numeric(s).replace(/&amp;/gi, "&"));
}

/** Every run of %XX sequences percent-decoded, up to twice; a run that is not valid UTF-8 stays. */
function decodePercent(s: string): string {
  let out = s;
  for (let i = 0; i < 2; i++) {
    const next = out.replace(/(?:%[0-9a-fA-F]{2})+/g, (run) => {
      try {
        return decodeURIComponent(run);
      } catch {
        return run;
      }
    });
    if (next === out) break;
    out = next;
  }
  return out;
}

/**
 * Outgoing text as a reader could read its digits: HTML and XML tags (up to 200 characters) removed
 * first, %XX sequences decoded anywhere, HTML entities decoded, digits folded (foldDigits), and the
 * English words zero to nine turned into digits.
 */
export function normalizeOutgoing(s: string): string {
  const untagged = s.replace(/<[^<>]{0,200}>/g, "");
  return foldDigits(decodeEntities(decodePercent(untagged))).replace(
    /\b(?:zero|one|two|three|four|five|six|seven|eight|nine)\b/gi,
    (w) => DIGIT_WORDS[w.toLowerCase()]!,
  );
}

/** Digit groups joined by runs of 1 to 40 characters that are neither letters nor digits. */
const DIGIT_CHAIN = /\d+(?:[^\p{L}\p{N}]{1,40}\d+)*/gu;

function digitChains(text: string): string[][] {
  return [...text.matchAll(DIGIT_CHAIN)].map((m) => m[0].split(/\D+/));
}

/**
 * Every digit string the text could be read as: each group of digits, and every join of up to 12
 * consecutive groups separated by 1 to 40 non-alphanumeric characters. "482 913", "4,8,2,9,1,3" and
 * "482_913" all give "482913", and "482913 2026" still gives "482913" on its own.
 */
export function digitRuns(text: string): Set<string> {
  const out = new Set<string>();
  for (const groups of digitChains(text)) {
    for (let i = 0; i < groups.length; i++) {
      let acc = "";
      for (let j = i; j < Math.min(groups.length, i + 12); j++) {
        acc += groups[j];
        out.add(acc);
      }
    }
  }
  return out;
}

/**
 * The numeric codes that appear in the text as digitRuns reads it: a code of 6 or more digits when
 * any run contains it, a 4 or 5 digit code only when a run equals it. Long codes are grouped by
 * length, and a window of each length slides over each chain's digits, kept when it spans at most
 * 12 groups; so the cost is the chain length times the number of distinct code lengths, whatever
 * the number of codes.
 */
export function codesInDigits(text: string, codes: Iterable<string>): Set<string> {
  const byLength = new Map<number, Set<string>>();
  const short = new Set<string>();
  for (const c of codes) {
    if (c.length < 6) {
      short.add(c);
      continue;
    }
    const set = byLength.get(c.length) ?? new Set<string>();
    set.add(c);
    byLength.set(c.length, set);
  }
  const hit = new Set<string>();
  for (const groups of digitChains(text)) {
    if (short.size) {
      for (let i = 0; i < groups.length; i++) {
        let acc = "";
        for (let j = i; j < Math.min(groups.length, i + 12); j++) {
          acc += groups[j];
          if (acc.length > 5) break;
          if (short.has(acc)) hit.add(acc);
        }
      }
    }
    if (!byLength.size) continue;
    const digits = groups.join("");
    // groupOf[k] is the index of the group that digit k belongs to.
    const groupOf = new Uint32Array(digits.length);
    let k = 0;
    groups.forEach((g, gi) => groupOf.fill(gi, k, (k += g.length)));
    for (const [len, set] of byLength) {
      for (let a = 0; a + len <= digits.length; a++) {
        if (groupOf[a + len - 1]! - groupOf[a]! >= 12) continue;
        const w = digits.slice(a, a + len);
        if (set.has(w)) hit.add(w);
      }
    }
  }
  return hit;
}

export function getPath(obj: unknown, path: string): unknown {
  let cur: unknown = obj;
  for (const part of path.split(".")) {
    if (cur === null || typeof cur !== "object") return undefined;
    cur = (cur as Record<string, unknown>)[part];
  }
  return cur;
}

/**
 * What a reason may show. A code is never shown, other secrets only by their last 4 characters.
 * Control characters are removed, so a value cannot move a terminal's cursor.
 */
export function mask(kind: string, raw: string): string {
  const value = raw.replace(/\p{Cc}/gu, "");
  if (kind === "code") return /^\d+$/.test(value) ? `${value.length}-digit code` : `${value.length}-character code`;
  if (kind === "email") {
    const at = value.indexOf("@");
    return at < 0 ? "***" : `${value.slice(0, 1)}***${value.slice(at)}`;
  }
  if (kind === "text" || kind === "url") return `"${value.length > 40 ? `${value.slice(0, 40)}...` : value}"`;
  if (value.length <= 4) return "*".repeat(value.length);
  return `${"*".repeat(value.length - 4)}${value.slice(-4)}`;
}

/**
 * Characters that change what a terminal shows as visible escapes: control characters (all of
 * \p{Cc} but the newline) as \x1b, and format characters (bidi overrides and isolates, zero-width
 * characters) and line and paragraph separators as \u{202E}.
 */
export function escapeControls(s: string): string {
  return s
    .replace(/[^\P{Cc}\n]/gu, (ch) => `\\x${ch.charCodeAt(0).toString(16).padStart(2, "0")}`)
    .replace(/[\p{Cf}\p{Zl}\p{Zp}]/gu, (ch) => `\\u{${ch.codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0")}}`);
}
