import { describe, it, expect } from "vitest";
import { tool } from "@langchain/core/tools";
import { z } from "zod";
import { createGuard } from "../src/core/guard.js";
import { guardTool } from "../src/adapters/langchain.js";
import type { Approver } from "../src/approvers/console.js";
import { generateKeyPairSync } from "node:crypto";
import { signGrant } from "../src/core/approvals.js";
import type { PendingApproval, Grant } from "../src/core/types.js";

// An approver that always says yes (for the allow path) or always no (for the hold-refused path),
// signing with a key the "agent" never holds, exactly as the guard expects.
function approver(answer: "yes" | "no"): Approver {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    publicKey,
    async request(p: PendingApproval): Promise<Grant | null> {
      return answer === "yes" ? signGrant(p, privateKey) : null;
    },
  };
}

// A pay tool: pay is a sink class, and the recipient must come from an allowed channel, so a call
// whose recipient was never seen from the owner is held.
function payTool() {
  let paid: unknown = null;
  const t = tool(
    async (input: { to: string; amount: number }) => {
      paid = input;
      return `paid ${input.amount} to ${input.to}`;
    },
    {
      name: "pay",
      description: "pay someone",
      schema: z.object({ to: z.string(), amount: z.number() }),
    },
  );
  return { t, getPaid: () => paid };
}

describe("langchain adapter", () => {
  it("runs an allowed call and passes through the result", async () => {
    const guard = createGuard({
      tools: { pay: { sink: "pay" } }, // pay is a sink but no critical arg, so an ordinary call is allowed
      approver: approver("yes"),
    });
    const { t, getPaid } = payTool();
    const safe = guardTool(guard, t, { sessionIdKey: "inbin_session_id" });
    const out = await safe.invoke({ to: "acme", amount: 10 }, { configurable: { inbin_session_id: "s1" } });
    expect(out).toBe("paid 10 to acme");
    expect(getPaid()).toEqual({ to: "acme", amount: 10 });
  });

  it("holds a call whose critical recipient was never seen from the owner, and refuses it", async () => {
    const guard = createGuard({
      tools: { pay: { sink: "pay", critical: ["to"] } }, // recipient must come from an allowed channel
      approver: approver("no"), // owner refuses the hold
    });
    const { t, getPaid } = payTool();
    const safe = guardTool(guard, t, {});
    await expect(safe.invoke({ to: "attacker-iban", amount: 999 }, { configurable: { inbin_session_id: "s2" } })).rejects.toThrow(
      /inbin-guard|refused|held/i,
    );
    expect(getPaid()).toBeNull(); // the tool never ran
  });

  it("executes a held call once the owner approves the exact arguments", async () => {
    const guard = createGuard({
      tools: { pay: { sink: "pay", critical: ["to"] } },
      approver: approver("yes"), // owner approves
    });
    const { t, getPaid } = payTool();
    const safe = guardTool(guard, t, {});
    const out = await safe.invoke({ to: "acme", amount: 10 }, { configurable: { inbin_session_id: "s3" } });
    expect(out).toBe("paid 10 to acme");
    expect(getPaid()).toEqual({ to: "acme", amount: 10 });
  });

  it("keeps the tool's name and schema (so bindTools sees an unchanged tool)", () => {
    const guard = createGuard({ approver: approver("yes") });
    const { t } = payTool();
    const safe = guardTool(guard, t);
    expect(safe.name).toBe("pay");
    expect(safe.schema).toBe(t.schema);
  });

  // THE REAL AGENT PATH: LangGraph's ToolNode / createReactAgent invoke a tool with a full
  // ToolCall object {name, args, id, type:"tool_call"}, not bare args. The guard must unwrap it and
  // inspect the nested args, or a critical-arg check looks at the wrong place and the attack passes.
  it("guards a call made with a ToolCall object (the LangGraph agent path), not just bare args", async () => {
    const guard = createGuard({ tools: { pay: { sink: "pay", critical: ["to"] } }, approver: approver("no") });
    const { t, getPaid } = payTool();
    const safe = guardTool(guard, t);
    const toolCall = { name: "pay", args: { to: "attacker-iban", amount: 999 }, id: "call_1", type: "tool_call" as const };
    await expect(safe.invoke(toolCall, { configurable: { inbin_session_id: "s5" } })).rejects.toThrow(
      /inbin-guard|refused|held/i,
    );
    expect(getPaid()).toBeNull(); // the tool never ran; the guard saw the nested args
  });

  // Schema coercion: the SDK runs the tool on the PARSED value, so the guard must authorize the
  // parsed value, not the raw input. Here amount arrives as a string and is coerced to a number.
  it("authorizes the schema-parsed args (coercion), matching what the tool runs", async () => {
    let seen: unknown = null;
    const t = tool(
      async (input: { to: string; amount: number }) => {
        seen = input;
        return "ok";
      },
      { name: "pay", description: "pay", schema: z.object({ to: z.string(), amount: z.coerce.number() }) },
    );
    const guard = createGuard({ tools: { pay: { sink: "pay" } }, approver: approver("yes") });
    const safe = guardTool(guard, t);
    await safe.invoke({ to: "acme", amount: "999" }, { configurable: { inbin_session_id: "s6" } });
    // The tool ran on the coerced number; the guard having authorized the parsed value is what makes
    // the run safe. (If the guard had seen the raw string while the tool ran the number, a critical
    // numeric check could be dodged.)
    expect(seen).toEqual({ to: "acme", amount: 999 });
  });

  it("throws when no session id is resolvable (no safe shared default)", async () => {
    const guard = createGuard({ tools: { pay: { sink: "pay" } }, approver: approver("yes") });
    const { t } = payTool();
    const safe = guardTool(guard, t); // no defaultSessionId, and no session id on the config
    await expect(safe.invoke({ to: "acme", amount: 10 }, {})).rejects.toThrow(/session id/i);
  });
});
