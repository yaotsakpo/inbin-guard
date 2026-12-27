export const VERSION = "0.1.1";
export { createGuard, explain, type Guard, type GuardOptions, type Authorization } from "./core/guard.js";
export { ConsoleApprover, type Approver } from "./approvers/console.js";
export { MemoryStore, PendingLimitError, MAX_PENDING, type Store, type Sighting } from "./core/store.js";
export { DEFAULT_POLICY, resolvePolicy, policyHash, type Policy, type PolicyInput } from "./core/policy.js";
export { callDigest, createPending, signGrant, verifyAndConsume } from "./core/approvals.js";
export { extractValues } from "./core/extract.js";
export type * from "./core/types.js";
