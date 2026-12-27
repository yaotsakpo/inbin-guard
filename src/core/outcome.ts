import { AsyncLocalStorage } from "node:async_hooks";
import type { Authorization, Guard } from "./guard.js";

/** The approval an approved call runs under, readable from inside the tool. */
export type CurrentApproval = { approvalId: string; idempotencyKey: string };

const storage = new AsyncLocalStorage<CurrentApproval>();

/**
 * Inside a tool running under an owner's approval, the approval id and the idempotency key to pass
 * to the downstream system (for example as a payment API's Idempotency-Key header). Undefined for a
 * call allowed without an approval.
 */
export function currentApproval(): CurrentApproval | undefined {
  return storage.getStore();
}

/**
 * Runs a tool for an allowed call, and throws without running it for a refused one. When the call
 * ran under an approval, records dispatched before it, then completed when it returns or failed
 * when it throws (the error is thrown on). A crash in between leaves the claim without an outcome,
 * and it reads as unknown after the timeout.
 */
export async function runWithOutcome<T>(guard: Guard, a: Authorization, run: () => T | Promise<T>): Promise<T> {
  if (!a.allowed) throw new Error(a.message);
  if (!a.approvalId || !a.idempotencyKey) return await run();
  const current = { approvalId: a.approvalId, idempotencyKey: a.idempotencyKey };
  await guard.recordOutcome(current.approvalId, "dispatched");
  let out: T;
  try {
    out = await storage.run(current, run);
  } catch (e) {
    await guard.recordOutcome(current.approvalId, "failed");
    throw e;
  }
  await guard.recordOutcome(current.approvalId, "completed");
  return out;
}
