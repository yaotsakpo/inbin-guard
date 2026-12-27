import { generateKeyPairSync } from "node:crypto";
import { describe, it, expect } from "vitest";
import { tool as lcTool } from "@langchain/core/tools";
import { tool as oaTool, RunContext } from "@openai/agents";
import { tool as aiTool } from "ai";
import { z } from "zod";
import { createGuard, type Guard } from "../src/core/guard.js";
import { signGrant } from "../src/core/approvals.js";
import { currentApproval, runWithOutcome } from "../src/core/outcome.js";
import { guardTool as guardLangChain } from "../src/adapters/langchain.js";
import { guardTool as guardOpenAI } from "../src/adapters/openai.js";
import { guardTools as guardVercel } from "../src/adapters/vercel.js";
import type { Approver } from "../src/approvers/console.js";

const SCHEMA = z.object({ to: z.string(), amount: z.number() });
type Pay = z.infer<typeof SCHEMA>;

// Approves every held call and remembers the approval ids it saw.
function approveAll(): Approver & { ids: string[] } {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const ids: string[] = [];
  return {
    publicKey,
    ids,
    async request(p) {
      ids.push(p.id);
      return signGrant(p, privateKey);
    },
  };
}

function setup() {
  const approver = approveAll();
  // "to" must come from the owner; nothing is observed, so every call is held and approved.
  const guard = createGuard({ tools: { pay: { sink: "pay", critical: ["to"] } }, approver });
  return { guard, approver };
}

// The body every adapter's tool runs: it reads the approval it runs under, then succeeds or throws.
function body(seen: { key?: string }, fail: boolean) {
  return async (input: Pay) => {
    seen.key = currentApproval()?.idempotencyKey;
    if (fail) throw new Error("bank said no");
    return `paid ${input.amount} to ${input.to}`;
  };
}

type Runner = (guard: Guard, seen: { key?: string }, fail: boolean) => unknown;

const runners: Record<string, Runner> = {
  langchain: (guard, seen, fail) => {
    const t = lcTool(body(seen, fail), { name: "pay", description: "pay", schema: SCHEMA });
    return guardLangChain(guard, t, { sessionIdKey: "sid" }).invoke({ to: "acme", amount: 10 }, { configurable: { sid: "s1" } });
  },
  openai: (guard, seen, fail) => {
    const t = oaTool({ name: "pay", description: "pay", parameters: SCHEMA, execute: body(seen, fail), errorFunction: null });
    const ctx = new RunContext({ inbinSessionId: "s1" });
    return guardOpenAI(guard, t).invoke(ctx, JSON.stringify({ to: "acme", amount: 10 }), { toolCall: { callId: "c1" } } as never);
  },
  vercel: (guard, seen, fail) => {
    const t = aiTool({ description: "pay", inputSchema: SCHEMA, execute: body(seen, fail) });
    return guardVercel(guard, { pay: t }, { sessionId: "s1" }).pay.execute!({ to: "acme", amount: 10 }, { toolCallId: "c1", messages: [] } as never);
  },
};

describe.each(Object.keys(runners))("%s adapter outcomes", (name) => {
  const run = async (...args: Parameters<Runner>) => await runners[name]!(...args);

  it("records completed after the tool returns, and gives the tool the idempotency key", async () => {
    const { guard, approver } = setup();
    const seen: { key?: string } = {};
    expect(await run(guard, seen, false)).toBe("paid 10 to acme");
    const id = approver.ids[0]!;
    expect(await guard.claimStatus(id)).toBe("completed");
    expect(seen.key).toMatch(/^ig_[0-9a-f]{32}$/);
  });

  it("records failed when the tool throws, and still throws", async () => {
    const { guard, approver } = setup();
    await expect(run(guard, {}, true)).rejects.toThrow("bank said no");
    expect(await guard.claimStatus(approver.ids[0]!)).toBe("failed");
  });
});

describe("runWithOutcome", () => {
  it("throws for a refused call and never runs the tool", async () => {
    const guard = createGuard({ tools: { pay: { sink: "pay", critical: ["to"] } } }); // no approver: held calls are refused
    const a = await guard.authorize({ tool: "pay", args: { to: "acme" }, sessionId: "s1" });
    expect(a.allowed).toBe(false);
    let ran = false;
    await expect(
      runWithOutcome(guard, a, () => {
        ran = true;
      }),
    ).rejects.toThrow(a.message);
    expect(ran).toBe(false);
  });

  it("runs a call allowed without an approval, with no approval in context", async () => {
    const guard = createGuard({ tools: { pay: { sink: "pay", critical: ["to"] } } });
    await guard.observeOwner("s1", "pay acme");
    const a = await guard.authorize({ tool: "pay", args: { to: "acme" }, sessionId: "s1" });
    expect(a.allowed).toBe(true);
    expect(await runWithOutcome(guard, a, () => currentApproval())).toBeUndefined();
  });
});

describe("currentApproval", () => {
  it("is undefined outside an approved call", () => {
    expect(currentApproval()).toBeUndefined();
  });
});
