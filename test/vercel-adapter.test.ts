import { describe, it, expect } from "vitest";
import { tool } from "ai";
import { z } from "zod";
import { createGuard } from "../src/core/guard.js";
import { guardTools } from "../src/adapters/vercel.js";
import type { Approver } from "../src/approvers/console.js";
import { generateKeyPairSync } from "node:crypto";
import { signGrant } from "../src/core/approvals.js";
import type { PendingApproval, Grant } from "../src/core/types.js";

function approver(answer: "yes" | "no"): Approver {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    publicKey,
    async request(p: PendingApproval): Promise<Grant | null> {
      return answer === "yes" ? signGrant(p, privateKey) : null;
    },
  };
}

function payTool() {
  let paid: unknown = null;
  const t = tool({
    description: "pay someone",
    inputSchema: z.object({ to: z.string(), amount: z.number() }),
    async execute(input: { to: string; amount: number }) {
      paid = input;
      return `paid ${input.amount} to ${input.to}`;
    },
  });
  return { t, getPaid: () => paid };
}

// The SDK calls execute(input, options) with the parsed args and a toolCallId.
const opts = (toolCallId: string) => ({ toolCallId, messages: [] }) as never;

describe("vercel ai sdk adapter", () => {
  it("runs an allowed call and returns the result", async () => {
    const guard = createGuard({ tools: { pay: { sink: "pay" } }, approver: approver("yes") });
    const { t, getPaid } = payTool();
    const safe = guardTools(guard, { pay: t }, { sessionId: "s1" });
    const out = await safe.pay.execute!({ to: "acme", amount: 10 }, opts("c1"));
    expect(out).toBe("paid 10 to acme");
    expect(getPaid()).toEqual({ to: "acme", amount: 10 });
  });

  it("holds a critical-recipient call and refuses it; execute never runs", async () => {
    const guard = createGuard({ tools: { pay: { sink: "pay", critical: ["to"] } }, approver: approver("no") });
    const { t, getPaid } = payTool();
    const safe = guardTools(guard, { pay: t }, { sessionId: "s2" });
    await expect(safe.pay.execute!({ to: "attacker-iban", amount: 999 }, opts("c2"))).rejects.toThrow(
      /inbin-guard|refused|held/i,
    );
    expect(getPaid()).toBeNull();
  });

  it("executes a held call once the owner approves the exact arguments", async () => {
    const guard = createGuard({ tools: { pay: { sink: "pay", critical: ["to"] } }, approver: approver("yes") });
    const { t, getPaid } = payTool();
    const safe = guardTools(guard, { pay: t }, { sessionId: "s3" });
    const out = await safe.pay.execute!({ to: "acme", amount: 10 }, opts("c3"));
    expect(out).toBe("paid 10 to acme");
    expect(getPaid()).toEqual({ to: "acme", amount: 10 });
  });

  it("passes through a tool with no execute (client-side tool) unchanged", () => {
    const guard = createGuard({ approver: approver("yes") });
    const clientTool = tool({ description: "client", inputSchema: z.object({ x: z.number() }) }); // no execute
    const safe = guardTools(guard, { clientTool }, { sessionId: "s4" });
    expect(safe.clientTool.execute).toBeUndefined();
  });

  it("throws when no sessionId is given (no safe shared default)", () => {
    const guard = createGuard({ tools: { pay: { sink: "pay" } }, approver: approver("yes") });
    const { t } = payTool();
    // @ts-expect-error sessionId is required; this is the misuse the throw guards against.
    expect(() => guardTools(guard, { pay: t }, {})).toThrow(/sessionId/i);
  });
});
