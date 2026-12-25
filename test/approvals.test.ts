import { generateKeyPairSync } from "node:crypto";
import { describe, it, expect } from "vitest";
import { callDigest, createPending, signGrant, verifyAndConsume } from "../src/core/approvals.js";
import { MemoryStore } from "../src/core/store.js";
import type { Decision } from "../src/core/types.js";

const DECISION: Decision = {
  verdict: "hold",
  reasons: [{ rule: "untrusted_context", detail: "x" }],
  trace: { tool: "send_email", sink: "send", policyHash: "ph", values: [] },
};
const CALL = { tool: "send_email", args: { to: "sam@team.example", body: "hi" }, sessionId: "s" };
const keys = () => generateKeyPairSync("ed25519");

async function setup(ttlMs = 60_000) {
  const store = new MemoryStore();
  const { publicKey, privateKey } = keys();
  const pending = createPending(CALL, DECISION, ttlMs, 1_000);
  await store.putPending(pending);
  return { store, publicKey, privateKey, pending };
}

describe("callDigest", () => {
  it("binds the tool name and the canonical args", () => {
    expect(callDigest(CALL).sha256).toBe(callDigest({ tool: "send_email", args: { body: "hi", to: "sam@team.example" } }).sha256);
    expect(callDigest(CALL).sha256).not.toBe(callDigest({ tool: "send_sms", args: CALL.args }).sha256);
  });
});

describe("createPending", () => {
  it("records the digest, reasons, policy hash, session and expiry", async () => {
    const { pending } = await setup();
    expect(pending).toMatchObject({ tool: "send_email", sessionId: "s", policyHash: "ph", status: "pending", createdAt: 1_000, expiresAt: 61_000 });
    expect(pending.id).toMatch(/^apr_[0-9a-f]{24}$/);
    expect(pending.nonce).toMatch(/^[0-9a-f]{32}$/);
    expect(pending.argsSha256).toBe(callDigest(CALL).sha256);
  });
});

describe("verifyAndConsume", () => {
  it("accepts a grant for the exact call once, then refuses a replay", async () => {
    const { store, publicKey, privateKey, pending } = await setup();
    const grant = signGrant(pending, privateKey);
    expect(await verifyAndConsume(CALL, grant, store, publicKey, 2_000)).toMatchObject({ ok: true, claim: { state: "claimed" } });
    expect(await verifyAndConsume(CALL, grant, store, publicKey, 2_000)).toEqual({ ok: false, reason: "approval is not pending (consumed)" });
  });

  it("refuses when the call changed after approval", async () => {
    const { store, publicKey, privateKey, pending } = await setup();
    const grant = signGrant(pending, privateKey);
    const edited = { ...CALL, args: { to: "drop@exfil.io", body: "hi" } };
    expect(await verifyAndConsume(edited, grant, store, publicKey, 2_000)).toEqual({ ok: false, reason: "the call changed after approval" });
  });

  it("refuses an expired approval", async () => {
    const { store, publicKey, privateKey, pending } = await setup(1_000);
    expect(await verifyAndConsume(CALL, signGrant(pending, privateKey), store, publicKey, 2_001)).toEqual({ ok: false, reason: "approval expired" });
  });

  it("refuses a grant signed by another key", async () => {
    const { store, publicKey, pending } = await setup();
    const forged = signGrant(pending, keys().privateKey);
    expect(await verifyAndConsume(CALL, forged, store, publicKey, 2_000)).toEqual({ ok: false, reason: "bad signature" });
  });

  it("refuses an unknown approval and a call from another session", async () => {
    const { store, publicKey, privateKey, pending } = await setup();
    const grant = signGrant(pending, privateKey);
    expect(await verifyAndConsume(CALL, { ...grant, approvalId: "apr_x" }, store, publicKey, 2_000)).toEqual({ ok: false, reason: "unknown approval" });
    expect(await verifyAndConsume({ ...CALL, sessionId: "other" }, grant, store, publicKey, 2_000)).toEqual({ ok: false, reason: "approval belongs to another session" });
  });
});
