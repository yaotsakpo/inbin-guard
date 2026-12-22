import type { FoundValue, ValueKind } from "./types.js";
import { decodedUrls, foldDigits, URL_RE } from "./text.js";

export function valueKey(v: FoundValue): string {
  return `${v.kind}:${v.value}`;
}

/**
 * An address: a local part of 1 to 64 characters that does not start inside a longer local-part run
 * (the lookbehind keeps the scan linear), up to 8 domain labels of 1 to 63 characters, and a
 * 2 to 24 letter TLD. Letters and digits in any script.
 */
const EMAIL_RE =
  /(?<![\p{L}\p{N}._%+-])[\p{L}\p{N}._%+-]{1,64}@(?:[\p{L}\p{N}-]{1,63}\.){1,8}\p{L}{2,24}(?![\p{L}\p{N}-])/gu;

/** Extraction reads at most this many characters of one text, so its cost has a ceiling. */
export const MAX_EXTRACT_CHARS = 1_000_000;

function urls(text: string): string[] {
  const out: string[] = [];
  for (const m of text.matchAll(URL_RE)) {
    const raw = m[0].replace(/[.,;:!?]+$/, "");
    try {
      const u = new URL(raw);
      const userinfo = u.username || u.password ? `${u.username}${u.password ? `:${u.password}` : ""}@` : "";
      out.push(`${u.protocol}//${userinfo}${u.host.toLowerCase()}${u.pathname}${u.search}${u.hash}`);
    } catch {
      out.push(raw);
    }
  }
  return out;
}

/** IBAN length per country (SWIFT IBAN registry, plus the BCEAO countries that use 28). */
const IBAN_LENGTHS: Record<string, number> = {
  AD: 24, AE: 23, AL: 28, AT: 20, AZ: 28, BA: 20, BE: 16, BF: 28, BG: 22, BH: 22, BJ: 28, BR: 29,
  BY: 28, CH: 21, CI: 28, CR: 22, CY: 28, CZ: 24, DE: 22, DK: 18, DO: 28, EE: 20, EG: 29, ES: 24,
  FI: 18, FO: 18, FR: 27, GB: 22, GE: 22, GI: 23, GL: 18, GR: 27, GT: 28, HR: 21, HU: 28, IE: 22,
  IL: 23, IQ: 23, IS: 26, IT: 27, JO: 30, KW: 30, KZ: 20, LB: 28, LC: 32, LI: 21, LT: 20, LU: 20,
  LV: 21, MC: 27, MD: 24, ME: 22, MK: 19, ML: 28, MR: 27, MT: 31, MU: 30, NE: 28, NL: 18, NO: 15,
  PK: 24, PL: 28, PS: 29, PT: 25, QA: 29, RO: 24, RS: 22, SA: 24, SC: 31, SE: 24, SI: 19, SK: 24,
  SM: 27, SN: 28, ST: 25, SV: 28, TG: 28, TL: 23, TN: 24, TR: 26, UA: 29, VA: 22, VG: 24, XK: 20,
};

export function isValidIban(compact: string): boolean {
  const len = IBAN_LENGTHS[compact.slice(0, 2)];
  if (!len || compact.length !== len || !/^[A-Z]{2}\d{2}[A-Z0-9]+$/.test(compact)) return false;
  let r = 0;
  for (const ch of compact.slice(4) + compact.slice(0, 4)) {
    const digits = ch >= "A" && ch <= "Z" ? String(ch.charCodeAt(0) - 55) : ch;
    for (const d of digits) r = (r * 10 + Number(d)) % 97;
  }
  return r === 1;
}

/** Any case, with 1 to 3 of space, dot, dash, underscore or slash allowed between characters; checked uppercase. */
function ibans(text: string): string[] {
  const out: string[] = [];
  for (const m of text.matchAll(/(?<![A-Za-z0-9])([A-Za-z]{2})[ ._/-]{0,3}(\d{2})((?:[ ._/-]{0,3}[A-Za-z0-9]){10,32})/g)) {
    const compact = m[0].replace(/[ ._/-]/g, "").toUpperCase();
    const len = IBAN_LENGTHS[m[1]!.toUpperCase()];
    if (!len || compact.length < len) continue;
    const cand = compact.slice(0, len);
    if (isValidIban(cand)) out.push(cand);
  }
  return out;
}

function luhn(digits: string): boolean {
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = Number(digits[i]);
    if (double) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    double = !double;
  }
  return sum % 10 === 0;
}

function cards(text: string): string[] {
  const out: string[] = [];
  for (const m of text.matchAll(/(?<!\d)(?:\d[ ._/-]{0,3}){12,18}\d(?!\d)/g)) {
    const d = m[0].replace(/\D/g, "");
    if (d.length >= 13 && d.length <= 19 && !/^(\d)\1+$/.test(d) && luhn(d)) out.push(d);
  }
  return out;
}

function validSsn(area: string, group: string, serial: string): boolean {
  return !(area === "000" || area === "666" || area >= "900" || group === "00" || serial === "0000");
}

/** Separated always (1 to 3 of space, dot, dash, underscore or slash); nine bare digits only with "ssn" or "social security" up to 40 characters before. */
function ssns(text: string): string[] {
  const out: string[] = [];
  for (const m of text.matchAll(/(?<!\d)(\d{3})[ ._/-]{1,3}(\d{2})[ ._/-]{1,3}(\d{4})(?!\d)/g)) {
    if (validSsn(m[1]!, m[2]!, m[3]!)) out.push(m[1]! + m[2]! + m[3]!);
  }
  for (const m of text.matchAll(/(?<!\d)(\d{3})(\d{2})(\d{4})(?!\d)/g)) {
    const at = m.index ?? 0;
    if (!/ssn|social security/i.test(text.slice(Math.max(0, at - 40), at))) continue;
    if (validSsn(m[1]!, m[2]!, m[3]!)) out.push(m[1]! + m[2]! + m[3]!);
  }
  return out;
}

const API_KEY_RE =
  /(?<![A-Za-z0-9_-])(?:sk-ant-[A-Za-z0-9_-]{20,}|sk-(?:proj-)?[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,}|xox[abps]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|glpat-[A-Za-z0-9_-]{20,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,}|whsec_[A-Za-z0-9]{20,}|xoxe-[A-Za-z0-9-]{10,}|npm_[A-Za-z0-9]{36}|pypi-[A-Za-z0-9_-]{50,})/g;

/**
 * Also read with all whitespace removed, so a key split by a space or a line break is still found.
 * A compact match that only extends a key already found whole ("sk-...thanks") is not a new key.
 */
function apiKeys(text: string): string[] {
  const plain = [...text.matchAll(API_KEY_RE)].map((m) => m[0]);
  const joined = [...text.replace(/\s+/g, "").matchAll(API_KEY_RE)].map((m) => m[0]);
  return [...plain, ...joined.filter((k) => !plain.some((p) => k.startsWith(p)))];
}

/**
 * Words that announce a code. "code" needs only a word end, so compounds ("Bestätigungscode")
 * match; "pin" and "token" are whole words ("shipping", "opinion" and "tokenized" are not).
 */
const CODE_WORD =
  /(?:code\b|otp|passcode|\bpin\b|verif|one[- ]time|2fa|mfa|\btoken\b|sign[- ]?in|log[- ]?in|c[oó]digo|kode|mot de passe|password)/i;

/**
 * A number right after one of these labels is an address, order or phone detail, not a code. The
 * label is a whole word ("Intel code" is not "tel code"), and only label punctuation may lie
 * between it and the number.
 */
const NOT_A_CODE_LABEL =
  /\b(?:zip|postal|post|area|country|order|invoice|tracking|ref|reference|account|acct|phone|tel|fax|room|suite|apt|flight)\s*(?:code|number|no\.?|#)?\s*[:#]?\s*$/i;

/** Nouns that name a code. "code" may end a compound ("Bestätigungscode"). */
const CODE_NOUN = /(?:code\b|\botp\b|\bpasscode\b|\bpin\b|\btoken\b|c[oó]digo)/i;

/**
 * True when the number at `at` is the value of a label, so not a code. A label that a code noun
 * earlier in the same sentence points at ("the login code for your account: 482913", "this code on
 * your phone: 482913") names where the code goes, not what the number is, so it does not count.
 */
function labelled(text: string, at: number): boolean {
  const window = text.slice(Math.max(0, at - 25), at);
  const m = NOT_A_CODE_LABEL.exec(window);
  if (!m) return false;
  const labelAt = Math.max(0, at - 25) + m.index;
  const before = text.slice(Math.max(0, labelAt - 60), labelAt);
  const sentence = before.slice(Math.max(before.lastIndexOf("\n"), before.search(/[.!?]\s[^.!?]*$/)) + 1);
  return !CODE_NOUN.test(sentence);
}

function nearCodeWord(text: string, at: number, end: number): boolean {
  return CODE_WORD.test(text.slice(Math.max(0, at - 80), at)) || CODE_WORD.test(text.slice(end, end + 40));
}

/** Dates: YYYY-MM-DD, YYYY/MM/DD, DD-MM-YYYY, DD/MM/YYYY, DD.MM.YYYY. */
const DATE_RE = /(?<!\d)(?:\d{4}([-/])\d{1,2}\1\d{1,2}|\d{1,2}([-/.])\d{1,2}\2\d{4})(?!\d)/g;

/**
 * True when a run of digit groups reads as a phone number: a leading +, groups of 3-3-4 or 3-4,
 * or 10 or more digits written with separators.
 */
function phoneShaped(text: string, at: number, groups: string[]): boolean {
  if (/\+\s?$/.test(text.slice(Math.max(0, at - 2), at))) return true;
  if (groups.length < 2) return false;
  const lens = groups.map((g) => g.length).join("-");
  return lens === "3-3-4" || lens === "3-4" || groups.join("").length >= 10;
}

/**
 * Codes near a code word (80 characters before, 40 after), read after folding other scripts'
 * digits and invisible characters. A number is its whole run of digit groups joined by single
 * spaces or dashes: 4 to 10 digits written contiguously, or 4 to 8 with separators. A year, a date,
 * a phone shape or a number after a label like "zip code" or "order" is not a code. A token of 6 to
 * 10 letters and digits with at most one dash ("K7Q-29X") is stored uppercase without the dash.
 */
function codes(raw: string): string[] {
  const text = foldDigits(raw);
  const out: string[] = [];
  const dates = [...text.matchAll(DATE_RE)].map((m) => [m.index ?? 0, (m.index ?? 0) + m[0].length] as const);
  for (const m of text.matchAll(/(?<!\d)\d+(?:[ -]\d+)*(?!\d)/g)) {
    const at = m.index ?? 0;
    const end = at + m[0].length;
    const groups = m[0].split(/\D+/);
    const digits = groups.join("");
    const max = groups.length > 1 ? 8 : 10;
    if (digits.length < 4 || digits.length > max) continue;
    if (/^(?:19|20)\d{2}$/.test(digits)) continue;
    if (dates.some(([a, b]) => at < b && end > a)) continue;
    if (phoneShaped(text, at, groups)) continue;
    if (labelled(text, at)) continue;
    if (nearCodeWord(text, at, end)) out.push(digits);
  }
  for (const m of text.matchAll(/(?<![A-Za-z0-9-])[A-Za-z0-9]+(?:-[A-Za-z0-9]+)?(?![A-Za-z0-9-])/g)) {
    const token = m[0].replace("-", "").toUpperCase();
    if (token.length < 6 || token.length > 10 || !/[A-Z]/.test(token) || !/\d/.test(token)) continue;
    const at = m.index ?? 0;
    if (nearCodeWord(text, at, at + m[0].length)) out.push(token);
  }
  return out;
}

/** Keyed by every digit written, the country code included when it is there. */
function phones(text: string): string[] {
  const out: string[] = [];
  for (const m of text.matchAll(/(?<![\w\d])\+?\d[\d ().-]{8,18}\d(?!\d)/g)) {
    const d = m[0].replace(/\D/g, "");
    if (d.length >= 10 && d.length <= 15) out.push(d);
  }
  return out;
}

/**
 * Every value the guard tracks in a text, including inside its URLs once decoded. Deduplicated.
 * Only the first MAX_EXTRACT_CHARS characters are read.
 */
export function extractValues(input: string): FoundValue[] {
  const text = input.length > MAX_EXTRACT_CHARS ? input.slice(0, MAX_EXTRACT_CHARS) : input;
  const all = `${text}\n${decodedUrls(text)}`;
  const found: FoundValue[] = [];
  const add = (kind: ValueKind, values: string[]) => {
    for (const value of values) found.push({ kind, value });
  };
  add("email", [...all.matchAll(EMAIL_RE)].map((m) => m[0].toLowerCase()));
  add("url", urls(text));
  add("iban", ibans(all));
  add("card", cards(all));
  add("ssn", ssns(all));
  add("apikey", apiKeys(all));
  add("code", codes(all));
  add("phone", phones(all));
  const seen = new Set<string>();
  const unique = found.filter((v) => {
    const k = valueKey(v);
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
  // One physical string can match more than one pattern: the digit groups of an IBAN also look like a
  // phone number, so "GB82 WEST 1234 5698 7654 32" is read as both an iban and a phone. Keeping both
  // reports one value twice, with two different masks. Drop a phone whose digits sit entirely inside a
  // structured secret already found here (iban, card, ssn), since the secret is the real value and it
  // is still indexed and still held. Only phone is dropped, never a code: a code (an OTP, a login
  // code) is a distinct detection with egress consequences, so a coincidental digit overlap must not
  // remove it. Compare phones against secrets alone, both sets tiny, so no O(n^2) over a long digit
  // run.
  const SECRET: ReadonlySet<ValueKind> = new Set(["iban", "card", "ssn"]);
  const digits = (s: string) => s.replace(/\D+/g, "");
  const secretDigits = unique.filter((v) => SECRET.has(v.kind)).map((v) => digits(v.value)).filter(Boolean);
  if (!secretDigits.length) return unique;
  return unique.filter((v) => {
    if (v.kind !== "phone") return true;
    const d = digits(v.value);
    return !(d && secretDigits.some((s) => s.includes(d)));
  });
}
