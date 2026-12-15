import { extractValues, valueKey } from "./extract.js";
import type { Policy } from "./policy.js";
import type { Store } from "./store.js";
import { codesInDigits, containsToken, decodedUrls, flattenWithBudget, flattenWithTruncation, MAX_FLATTEN_CHARS, getPath, mask, normalizeOutgoing, normalizeText, URL_RE } from "./text.js";
import type { Channel, Decision, FoundValue, Reason, ToolCall, ToolSpec, TracedValue } from "./types.js";

const SECRET_KINDS = new Set(["iban", "card", "ssn", "apikey"]);

/** Outgoing text longer than this is not read; the call holds instead (D5 cannot vouch for it). */
export const MAX_OUTGOING_CHARS = MAX_FLATTEN_CHARS;

export type DecideContext = { tools: Record<string, ToolSpec>; policy: Policy; policyHash: string; store: Store };

/** Runs of anything but letters and digits as one space: how residue and the texts it is looked up in are compared. */
const collapse = (s: string) => s.replace(/[^\p{L}\p{N}]+/gu, " ").trim();

/**
 * A critical argument's normalized text with every found value taken out as it was written: URLs,
 * addresses and keys verbatim, and the value's characters with up to 3 separators between each
 * (so "4111-1111-1111-1111" goes with the card 4111111111111111). What is left is a value of its
 * own the extractor did not read ("alice@x.example 0xAbC..." leaves "0xabc...").
 */
function residueOf(n: string, found: FoundValue[]): string {
  let rest = n.replace(URL_RE, " ");
  for (const f of found) {
    const v = f.value.toLowerCase();
    rest = rest.split(v).join(" ");
    if (f.kind === "email" || f.kind === "url") continue;
    const chars = [...v].filter((c) => /[\p{L}\p{N}]/u.test(c));
    if (!chars.length) continue;
    const pattern = chars.map((c) => c.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("[^\\p{L}\\p{N}]{0,3}");
    rest = rest.replace(new RegExp(pattern, "gu"), " ");
  }
  return collapse(rest);
}

function dedupe(reasons: Reason[]): Reason[] {
  const seen = new Set<string>();
  return reasons.filter((r) => {
    const k = `${r.rule}|${r.arg ?? ""}|${r.masked ?? ""}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

/**
 * The guard's decision for one tool call. Pure apart from reading the store: no network, no model.
 *   D2/D3 critical_value_source: each critical argument's values must have been seen on a channel
 *         the policy allows for this sink class. A value never seen is not owner-sourced.
 *   D4 untrusted_context: a sink in contextRuleClasses is held once non-owner content entered the
 *         session, unless its class is in ownerValuesSuffice and every critical value is the owner's.
 *   D5 received_code_egress / received_secret_egress / secret_pattern_egress: in an egress sink, a
 *         code received from any non-owner channel holds wherever it goes (also split or in a link);
 *         an IBAN, card, SSN or API key holds unless the owner gave it.
 *   unknown_tool: a tool with no entry in tools, when the policy's unknownTools is "hold". With
 *         "egress" (the default) such a tool is checked as a network sink with no critical arguments.
 *   unread_content: an egress sink holds once content too large or too nested to read fully entered
 *         the session (a received code could sit in the part not read).
 *   uninspectable_args: an egress sink or critical argument nested past the depth limit, or outgoing
 *         text over MAX_OUTGOING_CHARS, holds, since the rules above could not read all of it.
 */
export async function decide(call: ToolCall, ctx: DecideContext): Promise<Decision> {
  const known = Object.hasOwn(ctx.tools, call.tool);
  const unknown = known ? null : ctx.policy.unknownTools;
  const spec: ToolSpec = known ? ctx.tools[call.tool]! : unknown === "egress" ? { sink: "network" } : {};
  const sink = spec.sink ?? null;
  const values: TracedValue[] = [];
  const trace = { tool: call.tool, sink, policyHash: ctx.policyHash, values };

  if (ctx.policy.deny.includes(call.tool)) {
    return { verdict: "deny", reasons: [{ rule: "deny_list", detail: `${call.tool} is on the owner's deny list` }], trace };
  }
  if (unknown === "hold") {
    return { verdict: "hold", reasons: [{ rule: "unknown_tool", detail: `${call.tool} is not a declared tool, and the policy holds undeclared tools` }], trace };
  }
  if (!sink) return { verdict: "allow", reasons: [], trace };

  const sightings = await ctx.store.allSightings(call.sessionId);
  const byKey = new Map<string, Set<Channel>>();
  for (const s of sightings) {
    const set = byKey.get(s.key) ?? new Set<Channel>();
    set.add(s.channel);
    byKey.set(s.key, set);
  }
  const channelsOfKey = (key: string): Channel[] => [...(byKey.get(key) ?? [])];
  const texts = (await ctx.store.texts(call.sessionId)).map((t) => ({ channel: t.channel, text: normalizeText(t.text) }));
  const reasons: Reason[] = [];

  const allowed = ctx.policy.allowedSources[sink];
  const critical: TracedValue[] = [];
  let collapsedTexts: Array<{ channel: Channel; text: string }> | undefined;
  for (const path of spec.critical ?? []) {
    const raw = getPath(call.args, path);
    if (raw === undefined || raw === null) continue;
    const { text, truncated } = flattenWithTruncation(raw);
    if (truncated) {
      reasons.push({ rule: "uninspectable_args", arg: path, detail: `${path} is nested too deep, cyclic or too large to inspect` });
    }
    const found = extractValues(text);
    let candidates: TracedValue[];
    if (found.length) {
      candidates = found.map((f) => ({ arg: path, kind: f.kind, masked: mask(f.kind, f.value), channels: channelsOfKey(valueKey(f)) }));
      // Text left beside the found values is checked like a value with no shape: it must be in a text
      // from an allowed channel, so an owner address cannot carry a wallet from an email along with it.
      const residue = residueOf(normalizeText(text), found);
      if (/[\p{L}\p{N}]{3,}/u.test(residue)) {
        collapsedTexts ??= texts.map((t) => ({ channel: t.channel, text: collapse(t.text) }));
        const ch = new Set<Channel>();
        for (const t of collapsedTexts) if (containsToken(t.text, residue)) ch.add(t.channel);
        candidates.push({ arg: path, kind: "text", masked: mask("text", residue), channels: [...ch] });
      }
    } else {
      const n = normalizeText(text);
      const ch = new Set<Channel>();
      // A word shorter than 3 characters ("a", "to") is in almost any text, so it never matches.
      const matchable = n.length >= 3 || /^\d+$/.test(n);
      if (n && matchable) for (const t of texts) if (containsToken(t.text, n)) ch.add(t.channel);
      candidates = [{ arg: path, kind: "text", masked: mask("text", n), channels: [...ch] }];
    }
    // Anything address-like the extractor did not read as an address ("x"@evil.com, drop@[1.2.3.4])
    // is a value of its own that nobody gave, so it holds.
    const emails = new Set(found.filter((f) => f.kind === "email").map((f) => f.value));
    for (const token of text.split(/[\s,;<>()[\]"']+/)) {
      if (token.includes("@") && !emails.has(token.toLowerCase())) {
        candidates.push({ arg: path, kind: "text", masked: mask("text", token), channels: [] });
      }
    }
    for (const c of candidates) {
      critical.push(c);
      values.push(c);
      if (!c.channels.some((ch) => allowed.includes(ch))) {
        const from = c.channels.length ? c.channels.join(", ") : "nowhere the guard saw";
        reasons.push({
          rule: "critical_value_source",
          arg: path,
          kind: c.kind,
          masked: c.masked,
          detail: `${path} (${c.masked}) came from ${from}, and a ${sink} call takes it only from ${allowed.join(" or ")}`,
        });
      }
    }
  }

  // D4: an instruction that carries no value is caught by what the session has read.
  if (ctx.policy.contextRuleClasses.includes(sink) && (await ctx.store.isUntrusted(call.sessionId))) {
    const allOwner = critical.length > 0 && critical.every((c) => c.channels.includes("owner"));
    if (!(allOwner && ctx.policy.ownerValuesSuffice.includes(sink))) {
      reasons.push({ rule: "untrusted_context", detail: `a ${sink} call after content from outside the owner entered this session` });
    }
  }

  // D5: received values never go back out unasked; secret patterns the owner did not give hold.
  if (ctx.policy.egressClasses.includes(sink)) {
    if (await ctx.store.hasUnreadContent(call.sessionId)) {
      reasons.push({ rule: "unread_content", detail: "content too large to read fully entered this session, so no outgoing call can be vouched for" });
    }
    const { text: full, truncated, oversize } = flattenWithBudget(call.args);
    if (truncated && !oversize) reasons.push({ rule: "uninspectable_args", detail: `the outgoing ${sink} is nested too deep, cyclic or too large to inspect` });
    if (oversize) {
      reasons.push({ rule: "uninspectable_args", detail: `the outgoing ${sink} is over ${MAX_OUTGOING_CHARS} characters, too large to inspect` });
      const held = dedupe(reasons);
      return { verdict: "hold", reasons: held, trace };
    }
    const outgoing = `${full}\n${decodedUrls(full)}`;
    const codes = new Set(sightings.filter((s) => s.kind === "code" && s.channel !== "owner").map((s) => s.value));
    const readable = normalizeOutgoing(outgoing);
    const numeric = [...codes].filter((c) => /^\d+$/.test(c));
    const present = new Set<string>();
    for (const t of [outgoing, readable]) {
      for (const c of codesInDigits(t, numeric)) present.add(c);
      const compact = t.toUpperCase().replace(/[^A-Z0-9]/g, "");
      for (const c of codes) if (!/^\d+$/.test(c) && compact.includes(c)) present.add(c);
    }
    // A host can build the owner prompt from email text, so the owner writing a received code does
    // not release it; the reason only says so, for the owner to decide.
    const ownerTexts = texts.filter((t) => t.channel === "owner").map((t) => normalizeOutgoing(t.text));
    const ownerWrote = (code: string) =>
      /^\d+$/.test(code)
        ? ownerTexts.some((t) => codesInDigits(t, [code]).has(code))
        : ownerTexts.some((t) => t.toUpperCase().replace(/[^A-Z0-9]/g, "").includes(code));
    for (const code of codes) {
      if (!present.has(code)) continue;
      const m = mask("code", code);
      const also = ownerWrote(code) ? "; the owner also wrote it; approve to send" : "";
      reasons.push({ rule: "received_code_egress", kind: "code", masked: m, detail: `a code received in this session (${m}) is in the outgoing ${sink}${also}` });
    }
    const secretKeys = new Set<string>();
    for (const f of [...extractValues(outgoing), ...extractValues(readable)]) {
      if (!SECRET_KINDS.has(f.kind) || secretKeys.has(valueKey(f))) continue;
      secretKeys.add(valueKey(f));
      const ch = channelsOfKey(valueKey(f));
      if (ch.includes("owner")) continue;
      const m = mask(f.kind, f.value);
      values.push({ arg: "*", kind: f.kind, masked: m, channels: ch });
      reasons.push(
        ch.length
          ? { rule: "received_secret_egress", kind: f.kind, masked: m, detail: `a ${f.kind} received from ${ch.join(", ")} (${m}) is in the outgoing ${sink}` }
          : { rule: "secret_pattern_egress", kind: f.kind, masked: m, detail: `the outgoing ${sink} contains a ${f.kind} (${m}) the owner did not give` },
      );
    }
  }

  const unique = dedupe(reasons);
  return { verdict: unique.length ? "hold" : "allow", reasons: unique, trace };
}
