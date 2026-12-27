/**
 * AAuth #8 conformance harness (agent side).
 *
 * Runs the openid/aauth#8 fixture cases that fall within inbin-guard's scope: binding an approval
 * to the exact proposal, single use, issuer-vs-agent signing, and the hold window. It does NOT
 * implement the authority or identity half of the suite (signatory authority, approver-is-
 * authority-subject, cross-issuer identity links); those cases are out of scope and are not faked.
 *
 * Mapping to inbin-guard (src/core/approvals.ts):
 *   proposal           -> a ToolCall (tool + canonical args). r3_s256 of the proposal == argsSha256.
 *   approval evidence  -> a signed Grant (signGrant, Ed25519), minted by the approver's key.
 *   resource execution -> verifyAndConsume at the dispatch boundary.
 *   single use         -> store.consumeNonce (atomic; true once, false after).
 *
 * Run: npx vitest run test/conformance/aauth8.test.ts
 */
import { describe, it, expect } from "vitest";
import { generateKeyPairSync } from "node:crypto";
import { createPending, signGrant, verifyAndConsume } from "../../src/core/approvals.js";
import { MemoryStore } from "../../src/core/store.js";
import type { ToolCall, Decision } from "../../src/core/types.js";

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
