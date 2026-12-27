/**
 * AAuth #8 conformance harness (agent side).
 *
 * Runs the openid/aauth#8 fixture cases that fall within inbin-guard's scope: binding an approval
 * to the exact proposal, single use, issuer-vs-agent signing, the hold window, and rule 8's
 * decision lifetime for a single approver (the decision end governs the first effect, recovery does
 * not renew it, reading a result is not running it). It does NOT
 * implement the authority or identity half of the suite (signatory authority, approver-is-
 * authority-subject, cross-issuer identity links); those cases are out of scope and are not faked.
 *
 * Mapping to inbin-guard (src/core/approvals.ts):
 *   proposal           -> a ToolCall (tool + canonical args). r3_s256 of the proposal == argsSha256.
 *   approval evidence  -> a signed Grant (signGrant, Ed25519), minted by the approver's key.
 *   resource execution -> verifyAndConsume at the dispatch boundary.
 *   single use         -> store.claim (atomic insert-if-absent; true once, false after).
 *   first effect       -> the claim's outcome: claimed, dispatched, completed or failed. A claim
 *                         with no outcome after unknownAfterMs reads as unknown; none is released.
 *
 * Joint approvals (two or more signatories, each with an own decision end) are out of scope:
 * inbin-guard has one approver per call.
 *
 * Run: npx vitest run test/conformance/aauth8.test.ts
 */
import { describe, it, expect } from "vitest";
import { generateKeyPairSync } from "node:crypto";
import { createPending, signGrant, verifyAndConsume } from "../../src/core/approvals.js";
import { createGuard } from "../../src/core/guard.js";
import { runWithOutcome } from "../../src/core/outcome.js";
import type { Approver } from "../../src/approvers/console.js";
import { MemoryStore } from "../../src/core/store.js";
import type { ToolCall, Decision, Grant } from "../../src/core/types.js";

const now = () => 1_700_000_000_000;
const ttl = 60 * 60 * 1000; // the fixtures' one-hour hold (10:00 -> 11:00)

const decision: Decision = {
  verdict: "hold",
  reasons: [{ rule: "critical_value_source", detail: "payment proposal requires approval" }],
  trace: { tool: "pay_invoice", sink: "pay", policyHash: "test", values: [] },
};

const P1: ToolCall = { tool: "pay_invoice", args: { amount: "EUR 48000", payee: "Supplier S", invoice_ref: "INV-1001" }, sessionId: "s1" };
const P2: ToolCall = { tool: "pay_invoice", args: { amount: "EUR 48000", payee: "Supplier S", invoice_ref: "INV-1001-A" }, sessionId: "s1" };

function approverKeys() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return { publicKey, privateKey };
}

describe("AAuth #8 cases in inbin-guard scope", () => {
  it("case 7 (binding half): approval bound to P1 does not authorize changed proposal P2", async () => {
    const store = new MemoryStore();
    const { publicKey, privateKey } = approverKeys();
    const pending = createPending(P1, decision, ttl, now());
    await store.putPending(pending);
    const grant = signGrant(pending, privateKey);
    const r = await verifyAndConsume(P2, grant, store, publicKey, now());
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.reason).toMatch(/changed after approval/);
  });

  it("case 11: the same approval executes once; a replay is refused", async () => {
    const store = new MemoryStore();
    const { publicKey, privateKey } = approverKeys();
    const pending = createPending(P1, decision, ttl, now());
    await store.putPending(pending);
    const grant = signGrant(pending, privateKey);
    const first = await verifyAndConsume(P1, grant, store, publicKey, now());
    expect(first.ok).toBe(true);
    const replay = await verifyAndConsume(P1, grant, store, publicKey, now());
    expect(replay.ok).toBe(false);
    if (!replay.ok) expect(replay.reason).toMatch(/already used|not pending/);
  });

  it("case 11a: the same token presented at a second held call is refused", async () => {
    const store = new MemoryStore();
    const { publicKey, privateKey } = approverKeys();
    const pending = createPending(P1, decision, ttl, now());
    await store.putPending(pending);
    const grant = signGrant(pending, privateKey);
    await verifyAndConsume(P1, grant, store, publicKey, now());
    const pending2 = createPending(P2, decision, ttl, now());
    await store.putPending(pending2);
    const r = await verifyAndConsume(P2, grant, store, publicKey, now());
    expect(r.ok).toBe(false);
  });

  it("case 13: a grant signed by the wrong key (agent) is rejected", async () => {
    const store = new MemoryStore();
    const issuer = approverKeys();
    const agent = approverKeys();
    const pending = createPending(P1, decision, ttl, now());
    await store.putPending(pending);
    const forged = signGrant(pending, agent.privateKey);
    const r = await verifyAndConsume(P1, forged, store, issuer.publicKey, now());
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.reason).toMatch(/bad signature/);
  });

  it("case 13a: a grant signed by the issuer is accepted", async () => {
    const store = new MemoryStore();
    const issuer = approverKeys();
    const pending = createPending(P1, decision, ttl, now());
    await store.putPending(pending);
    const grant = signGrant(pending, issuer.privateKey);
    const r = await verifyAndConsume(P1, grant, store, issuer.publicKey, now());
    expect(r.ok).toBe(true);
  });

  it("hold expiry: an approval presented after the hold window is refused", async () => {
    const store = new MemoryStore();
    const { publicKey, privateKey } = approverKeys();
    const pending = createPending(P1, decision, ttl, now());
    await store.putPending(pending);
    const grant = signGrant(pending, privateKey);
    const r = await verifyAndConsume(P1, grant, store, publicKey, now() + ttl + 1);
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.reason).toMatch(/expired/);
  });
});

// Rule 8 rows, through the guard as an agent framework uses it. The clock is controlled, the
// approver signs with a key the agent does not hold, and it remembers every grant it gave.
function rule8Guard(opts: { decideAfterMs?: number } = {}) {
  const clock = { t: now() };
  const { publicKey, privateKey } = approverKeys();
  const grants: Grant[] = [];
  const store = new MemoryStore();
  const approver: Approver = {
    publicKey,
    async request(p) {
      clock.t += opts.decideAfterMs ?? 0; // the owner takes this long to decide
      const g = signGrant(p, privateKey);
      grants.push(g);
      return g;
    },
  };
  const guard = createGuard({
    tools: { pay_invoice: { sink: "pay", critical: ["payee"] } },
    approver,
    store,
    approvalTtlMs: ttl,
    unknownAfterMs: 5 * 60_000,
    now: () => clock.t,
  });
  return { guard, clock, grants, publicKey, store };
}

describe("AAuth #8 rule 8, single approver: the decision end governs the first effect", () => {
  it("an approval whose end passed before dispatch is refused, and the payment never runs", async () => {
    const { guard } = rule8Guard({ decideAfterMs: ttl + 1 });
    let paid = 0;
    const a = await guard.authorize(P1);
    await expect(
      runWithOutcome(guard, a, () => {
        paid++;
      }),
    ).rejects.toThrow(/expired/);
    expect(a.allowed).toBe(false);
    expect(a.message).toMatch(/expired/);
    expect(paid).toBe(0);
    expect(await guard.claimStatus(a.approvalId!)).toBeNull(); // nothing was claimed
  });

  it("control: the same approval given inside its window runs once", async () => {
    const { guard } = rule8Guard({ decideAfterMs: ttl - 1 });
    let paid = 0;
    const a = await guard.authorize(P1);
    await runWithOutcome(guard, a, () => {
      paid++;
    });
    expect(a.allowed).toBe(true);
    expect(paid).toBe(1);
    expect(await guard.claimStatus(a.approvalId!)).toBe("completed");
  });

  it("recovery does not renew: after an unknown outcome the old approval stays spent", async () => {
    const { guard, clock, grants, publicKey, store } = rule8Guard();
    const a = await guard.authorize(P1);
    await guard.recordOutcome(a.approvalId!, "dispatched"); // then the process crashes
    clock.t += 5 * 60_000 + 1;
    expect(await guard.claimStatus(a.approvalId!)).toBe("unknown");

    // Re-presenting the old grant, still inside its own hold window, is refused.
    const replay = await verifyAndConsume(P1, grants[0]!, store, publicKey, clock.t);
    expect(replay).toEqual({ ok: false, reason: "approval is not pending (consumed)" });

    const retry = await guard.authorize(P1);
    expect(grants).toHaveLength(2); // the owner was asked again
    expect(retry.approvalId).not.toBe(a.approvalId);
    expect(retry.idempotencyKey).toBe(a.idempotencyKey); // so the bank can refuse a double payment
    expect(await guard.claimStatus(a.approvalId!)).toBe("unknown"); // the old claim is not released
  });

  it("reading a committed result is not running it: status reads never authorize a payment", async () => {
    const { guard, grants } = rule8Guard();
    let paid = 0;
    const a = await guard.authorize(P1);
    await runWithOutcome(guard, a, () => {
      paid++;
    });
    for (let i = 0; i < 3; i++) expect(await guard.claimStatus(a.approvalId!)).toBe("completed");
    expect(paid).toBe(1);
    expect(grants).toHaveLength(1);
    // A second payment of the same proposal is a new effect and needs a new decision.
    const again = await guard.authorize(P1);
    expect(grants).toHaveLength(2);
    expect(again.approvalId).not.toBe(a.approvalId);
  });
});
