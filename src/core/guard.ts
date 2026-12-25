import type { Approver } from "../approvers/console.js";
import { claimStatus, createPending, verifyAndConsume } from "./approvals.js";
import { decide } from "./decide.js";
import { recordContent } from "./observe.js";
import { policyHash, resolvePolicy, type PolicyInput } from "./policy.js";
import { MemoryStore, PendingLimitError, type Store } from "./store.js";
import { flattenToText, getPath } from "./text.js";
import { CHANNELS, SINK_CLASSES, type Channel, type ClaimState, type ClaimStatus, type Decision, type ToolCall, type ToolSpec } from "./types.js";

export type GuardOptions = {
  tools?: Record<string, ToolSpec>;
  policy?: PolicyInput;
  store?: Store;
  approver?: Approver;
  /** Default 15 minutes (spec D6). */
  approvalTtlMs?: number;
  /**
   * A claim with no recorded outcome for this long reads as unknown. Set it above the longest a
   * tool can run. Default 10 minutes.
   */
  unknownAfterMs?: number;
  now?: () => number;
};

/** approvalId is set on every held call; idempotencyKey only when an approval was claimed. */
export type Authorization = { allowed: boolean; decision: Decision; message: string; approvalId?: string; idempotencyKey?: string };

/** The outcomes a caller reports, and the states each may follow. */
export type Outcome = Exclude<ClaimState, "claimed">;
const OUTCOME_FROM: Record<Outcome, readonly ClaimState[]> = {
  dispatched: ["claimed"],
  completed: ["claimed", "dispatched"],
  failed: ["claimed", "dispatched"],
};

/** A highlight keeps at least this many characters of each critical argument. */
export const MAX_HIGHLIGHT_CHARS = 10_000;

function highlightsOf(call: ToolCall, spec: ToolSpec | undefined): Array<{ arg: string; text: string }> {
  return (spec?.critical ?? []).map((arg) => {
    const v = getPath(call.args, arg);
    const text = v === undefined || v === null ? "" : flattenToText(v);
    const cut = text.length > MAX_HIGHLIGHT_CHARS ? `${text.slice(0, MAX_HIGHLIGHT_CHARS)}... (${text.length - MAX_HIGHLIGHT_CHARS} more characters)` : text;
    return { arg, text: cut };
  });
}

export function explain(d: Decision): string {
  const verb = d.verdict === "deny" ? "refused" : d.verdict === "hold" ? "held" : "allowed";
  const why = d.reasons.map((r) => r.detail).join("; ");
  return `inbin-guard ${verb} ${d.trace.tool}${why ? `: ${why}.` : "."}`;
}

function checkTools(tools: Record<string, ToolSpec>): Record<string, ToolSpec> {
  for (const [name, spec] of Object.entries(tools)) {
    if (spec.channel && !CHANNELS.includes(spec.channel)) throw new Error(`tool ${name}: unknown channel "${spec.channel}"`);
    if (spec.sink && !SINK_CLASSES.includes(spec.sink)) throw new Error(`tool ${name}: unknown sink class "${spec.sink}"`);
    if (spec.critical?.length && !spec.sink) throw new Error(`tool ${name}: critical arguments need a sink class`);
  }
  return { ...tools };
}

export function createGuard(opts: GuardOptions = {}) {
  const tools = checkTools(opts.tools ?? {});
  const policy = resolvePolicy(opts.policy);
  const hash = policyHash(policy);
  const store = opts.store ?? new MemoryStore();
  const now = opts.now ?? Date.now;
  const ttl = opts.approvalTtlMs ?? 15 * 60_000;
  const unknownAfterMs = opts.unknownAfterMs ?? 10 * 60_000;
  const approver = opts.approver;

  const observe = (sessionId: string, channel: Channel, content: unknown, source: string) =>
    recordContent(store, sessionId, channel, content, source, now());

  const check = (call: ToolCall) => decide(call, { tools, policy, policyHash: hash, store });

  async function authorize(call: ToolCall): Promise<Authorization> {
    const decision = await check(call);
    if (decision.verdict === "allow") return { allowed: true, decision, message: "allowed" };
    if (decision.verdict === "deny") return { allowed: false, decision, message: explain(decision) };
    if (!approver) return { allowed: false, decision, message: `${explain(decision)} No approver is configured, so the call is refused.` };
    // A call the guard could not read in full cannot be shown to the owner, so it cannot be approved
    // (and canonicalizing it for an approval would cost what the flatten budget just refused).
    if (decision.reasons.some((r) => r.rule === "uninspectable_args")) {
      return { allowed: false, decision, message: `${explain(decision)} A call too large or too nested to inspect cannot be approved.` };
    }
    const spec = Object.hasOwn(tools, call.tool) ? tools[call.tool] : undefined;
    // An approval binds the canonical form of the call; a call with none (a BigInt, a function, a
    // cycle) cannot be approved, so it is refused rather than thrown.
    let pending: ReturnType<typeof createPending>;
    try {
      pending = createPending(call, decision, ttl, now(), highlightsOf(call, spec));
    } catch (e) {
      const why = e instanceof Error ? e.message : String(e);
      return { allowed: false, decision, message: `${explain(decision)} The call cannot be canonicalized for an approval (${why}), so it is refused.` };
    }
    try {
      await store.putPending(pending);
    } catch (e) {
      if (!(e instanceof PendingLimitError)) throw e;
      return { allowed: false, decision, message: `${explain(decision)} The call is held, but ${e.message}, so it is refused.` };
    }
    const grant = await approver.request(pending);
    if (!grant) {
      await store.setPendingStatus(pending.id, "refused");
      return { allowed: false, decision, approvalId: pending.id, message: `${explain(decision)} The owner refused it.` };
    }
    const v = await verifyAndConsume(call, grant, store, approver.publicKey, now());
    if (!v.ok) return { allowed: false, decision, approvalId: pending.id, message: `${explain(decision)} The approval was not valid: ${v.reason}.` };
    return {
      allowed: true,
      decision,
      approvalId: pending.id,
      idempotencyKey: v.claim.idempotencyKey,
      message: "approved by the owner for this exact call",
    };
  }

  /**
   * Records what happened to an approved call. False when there is no claim, or the claim already
   * has a final outcome (completed and failed are final). The approval stays used either way.
   */
  async function recordOutcome(approvalId: string, outcome: Outcome): Promise<boolean> {
    if (!Object.hasOwn(OUTCOME_FROM, outcome)) return false;
    return store.setClaimState(approvalId, OUTCOME_FROM[outcome], outcome, now());
  }

  /** The claim's state, "unknown" when it has no outcome after unknownAfterMs, or null with no claim. */
  async function claimStatusOf(approvalId: string): Promise<ClaimStatus | null> {
    const c = await store.getClaim(approvalId);
    return c ? claimStatus(c, now(), unknownAfterMs) : null;
  }

  return {
    policy,
    policyHash: hash,
    observe,
    observeOwner: (sessionId: string, text: string) => observe(sessionId, "owner", text, "owner"),
    observeToolResult: (sessionId: string, tool: string, result: unknown) =>
      observe(sessionId, tools[tool]?.channel ?? "tool_result", result, tool),
    check,
    authorize,
    recordOutcome,
    claimStatus: claimStatusOf,
  };
}

export type Guard = ReturnType<typeof createGuard>;
