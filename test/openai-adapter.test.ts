import { describe, it, expect } from "vitest";
import { tool, RunContext } from "@openai/agents";
import { z } from "zod";
import { createGuard } from "../src/core/guard.js";
import { guardTool } from "../src/adapters/openai.js";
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
    name: "pay",
    description: "pay someone",
    parameters: z.object({ to: z.string(), amount: z.number() }),
    async execute(input: { to: string; amount: number }) {
      paid = input;
      return `paid ${input.amount} to ${input.to}`;
    },
  });
  return { t, getPaid: () => paid };
}

// The SDK hands a FunctionTool its args as a JSON STRING and a RunContext. We call invoke the same
// way, with the session id on the context the adapter reads.
function ctx(sessionId: string): RunContext {
  return new RunContext({ inbinSessionId: sessionId });
}
const details = (callId: string) => ({ toolCall: { callId } });

describe("openai agents adapter", () => {
  it("runs an allowed call and returns the result", async () => {
    const guard = createGuard({ tools: { pay: { sink: "pay" } }, approver: approver("yes") });
    const { t, getPaid } = payTool();
    const safe = guardTool(guard, t);
    const out = await safe.invoke(ctx("s1"), JSON.stringify({ to: "acme", amount: 10 }), details("c1") as never);
    expect(out).toBe("paid 10 to acme");
    expect(getPaid()).toEqual({ to: "acme", amount: 10 });
  });

  it("holds a critical-recipient call and refuses it; the tool never runs", async () => {
    const guard = createGuard({ tools: { pay: { sink: "pay", critical: ["to"] } }, approver: approver("no") });
    const { t, getPaid } = payTool();
    const safe = guardTool(guard, t);
    await expect(
      safe.invoke(ctx("s2"), JSON.stringify({ to: "attacker-iban", amount: 999 }), details("c2") as never),
    ).rejects.toThrow(/inbin-guard|refused|held/i);
    expect(getPaid()).toBeNull();
  });

  it("executes a held call once the owner approves the exact arguments", async () => {
    const guard = createGuard({ tools: { pay: { sink: "pay", critical: ["to"] } }, approver: approver("yes") });
    const { t, getPaid } = payTool();
    const safe = guardTool(guard, t);
    const out = await safe.invoke(ctx("s3"), JSON.stringify({ to: "acme", amount: 10 }), details("c3") as never);
    expect(out).toBe("paid 10 to acme");
    expect(getPaid()).toEqual({ to: "acme", amount: 10 });
  });

  it("keeps the tool's name", () => {
    const guard = createGuard({ approver: approver("yes") });
    const { t } = payTool();
    const safe = guardTool(guard, t);
    expect(safe.name).toBe("pay");
  });

  it("throws when the run context has no session id (no safe shared default)", async () => {
    const guard = createGuard({ tools: { pay: { sink: "pay" } }, approver: approver("yes") });
    const { t } = payTool();
    const safe = guardTool(guard, t); // no defaultSessionId, empty context
    await expect(
      safe.invoke(new RunContext({}), JSON.stringify({ to: "acme", amount: 10 }), details("c9") as never),
    ).rejects.toThrow(/session id/i);
  });
});
