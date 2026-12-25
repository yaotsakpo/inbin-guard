import { randomBytes, sign, verify, type KeyObject } from "node:crypto";
import { canonicalize, sha256Hex } from "./jcs.js";
import type { Store } from "./store.js";
import { DIGEST_SCHEME, type Claim, type ClaimStatus, type Decision, type Grant, type PendingApproval, type ToolCall } from "./types.js";

/** The exact call an approval is bound to: tool name and canonical args (spec D6). */
export function callDigest(call: Pick<ToolCall, "tool" | "args">): { jcs: string; sha256: string } {
  const jcs = canonicalize({ tool: call.tool, args: call.args ?? null });
  return { jcs, sha256: sha256Hex(jcs) };
}

export function createPending(
  call: ToolCall,
  decision: Decision,
  ttlMs: number,
  now: number,
  highlights: PendingApproval["highlights"] = [],
): PendingApproval {
  const d = callDigest(call);
  return {
    id: `apr_${randomBytes(12).toString("hex")}`,
    nonce: randomBytes(16).toString("hex"),
    tool: call.tool,
    argsJcs: d.jcs,
    argsSha256: d.sha256,
    reasons: decision.reasons,
    highlights,
    policyHash: decision.trace.policyHash,
    sessionId: call.sessionId,
    createdAt: now,
    expiresAt: now + ttlMs,
    status: "pending",
  };
}

function grantPayload(p: { approvalId: string; tool: string; argsSha256: string; nonce: string }): Buffer {
  return Buffer.from(canonicalize({ approvalId: p.approvalId, argsSha256: p.argsSha256, nonce: p.nonce, tool: p.tool }), "utf8");
}

/** Called by an approver, with a key the agent process does not hold in webhook or Inbin mode. */
export function signGrant(p: PendingApproval, privateKey: KeyObject): Grant {
  const payload = grantPayload({ approvalId: p.id, tool: p.tool, argsSha256: p.argsSha256, nonce: p.nonce });
  return { approvalId: p.id, argsSha256: p.argsSha256, nonce: p.nonce, signature: sign(null, payload, privateKey).toString("base64") };
}

/**
 * A key for the downstream system (a payment API, a mail provider) to deduplicate on. It depends on
 * the session, the call id and the exact call, not on the approval, so a retry re-approved after an
 * unknown outcome presents the same key and the downstream system can refuse a second run.
 * Without a call id, two identical calls in one session share a key.
 */
export function idempotencyKey(sessionId: string, callId: string | undefined, argsSha256: string): string {
  return `ig_${sha256Hex(canonicalize({ argsSha256, callId: callId ?? null, sessionId })).slice(0, 32)}`;
}

/** A claim still claimed or dispatched longer than unknownAfterMs reads as unknown. */
export function claimStatus(c: Pick<Claim, "state" | "updatedAt">, now: number, unknownAfterMs: number): ClaimStatus {
  if ((c.state === "claimed" || c.state === "dispatched") && now - c.updatedAt > unknownAfterMs) return "unknown";
  return c.state;
}

export type VerifyResult = { ok: true; claim: Claim } | { ok: false; reason: string };

/**
 * Checks a grant against the call about to run and claims it. Any change in tool or args, an
 * expired or already used approval, or a signature from another key refuses. Every check runs
 * before the claim, so a refused call does not spend the approval.
 */
export async function verifyAndConsume(call: ToolCall, grant: Grant, store: Store, publicKey: KeyObject, now: number): Promise<VerifyResult> {
  const p = await store.getPending(grant.approvalId);
  if (!p) return { ok: false, reason: "unknown approval" };
  if (p.status !== "pending") return { ok: false, reason: `approval is not pending (${p.status})` };
  if (p.sessionId !== call.sessionId) return { ok: false, reason: "approval belongs to another session" };
  if (now > p.expiresAt) return { ok: false, reason: "approval expired" };
  if (callDigest(call).sha256 !== p.argsSha256) return { ok: false, reason: "the call changed after approval" };
  if (grant.argsSha256 !== p.argsSha256 || grant.nonce !== p.nonce) return { ok: false, reason: "grant does not match the approval" };
  const payload = grantPayload({ approvalId: p.id, tool: p.tool, argsSha256: p.argsSha256, nonce: p.nonce });
  let valid = false;
  try {
    valid = verify(null, payload, publicKey, Buffer.from(grant.signature, "base64"));
  } catch {
    valid = false;
  }
  if (!valid) return { ok: false, reason: "bad signature" };
  const claim: Claim = {
    approvalId: p.id,
    nonce: p.nonce,
    tool: p.tool,
    sessionId: p.sessionId,
    ...(call.callId !== undefined ? { callId: call.callId } : {}),
    argsSha256: p.argsSha256,
    digestScheme: DIGEST_SCHEME,
    idempotencyKey: idempotencyKey(p.sessionId, call.callId, p.argsSha256),
    claimedAt: now,
    updatedAt: now,
    state: "claimed",
  };
  if (!(await store.claim(claim))) return { ok: false, reason: "approval already used" };
  await store.setPendingStatus(p.id, "consumed");
  return { ok: true, claim };
}
