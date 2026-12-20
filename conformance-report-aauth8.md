# AAuth #8: agent-side implementation report (inbin-guard)

Status: prepared for Yao's review. Not submitted anywhere. The runnable harness is at
`test/conformance/aauth8.test.ts` and passes 6 of 6 against the real code (`npx vitest run test/conformance/aauth8.test.ts`).

## What this is

openid/aauth#8 has a written fixture suite (frostyhand's write-up, 15 cases) but, as of Dec 20,
no running implementation. agulaya24 said plainly that hands-on implementation is not their lane,
and steph8x is looking for a proof of concept. This report runs the subset of the #8 cases that an
agent-side guard can verify, against a working open-source TypeScript implementation (inbin-guard,
Apache-2.0, on npm), and states clearly where that subset ends.

## Scope, stated honestly

The #8 suite spans two halves. inbin-guard implements one of them.

**In scope (verified here):** binding an approval to the exact proposal, single use, who signed the
approval, and the hold window. These map directly to inbin-guard's `createPending` / `signGrant` /
`verifyAndConsume` (src/core/approvals.ts) and the atomic `consumeNonce` in the store.

**Out of scope (not implemented, not faked):** the authority and identity half. inbin-guard has no
concept of signatory authority (scope, limits, validity, revocation) and no concept of approver
identity or cross-issuer identity links. So cases 1, 3, 4, 5, 8, 9, 10, 14, 15 are not runnable
here, and the multi-signatory quorum of cases 6 and 14 is not modelled (the guard requests one
approver and consumes one grant per call). Only the binding behaviour inside case 7 is in scope.

## Mapping

| AAuth #8 concept | inbin-guard |
|---|---|
| proposal, bound by its own r3_s256 | a `ToolCall` (tool + canonical args); `callDigest` is the SHA-256 over canonical JCS; `argsSha256` is the r3_s256 |
| approval evidence | a signed `Grant` (`signGrant`, Ed25519), minted with a key the agent process does not hold |
| resource executes the held call | `verifyAndConsume` at the dispatch boundary: recomputes the digest from the call as presented, checks the signature, consumes the nonce |
| single use (rule 7, R3 10.2) | `store.consumeNonce` (atomic: true once, false after); the pending row flips to `consumed` |
| the hold window (10:00 to 11:00) | the pending's `expiresAt`; a grant presented after it is refused |

## Results

Run `npx vitest run test/conformance/aauth8.test.ts`. 6 of 6 pass.

| Case | What it checks | Result |
|---|---|---|
| 7 (binding half) | an approval bound to proposal P1 does not authorize the changed proposal P2 (invoice INV-1001 to INV-1001-A) | refused, reason "the call changed after approval" |
| 11 | one approval executes once; the same token presented again is refused | first executes, replay refused ("already used") |
| 11a | the same token presented at a second held call does not carry over | refused |
| 13 | an approval the agent self-signed is rejected | refused, "bad signature" |
| 13a | an approval signed by the issuer (the key the agent does not hold) is accepted | executed |
| hold expiry | a grant presented after the hold window is refused | refused, "expired" |

## The one design point worth stating

christopherohit made the right point on the LangChain thread: a digest alone is only drift
detection if the approved value and the pending call are both writable through the same state.
inbin-guard answers that the way #8 rule 3 and case 13 require. The approval is signed by the
approver with a key the agent process does not hold (the report's console approver generates it; the
webhook and Inbin approvers keep it off the agent entirely), and it is verified at the dispatch
boundary against the call as actually presented. A changed call fails the digest check; a tampered
or self-signed approval fails the signature. The integrity does not come from the digest sitting in
state, it comes from a signature that state cannot forge.

## What inbin-guard does not answer, and where it would need the rest of #8

inbin-guard binds and consumes; it does not decide who is allowed to approve. The approver-is-the-
authority-subject check, the cross-issuer identity link rules (the contested cases 9 and 10), and
authority revocation at execution (case 3) are the resource's and the authority issuer's job, not
the agent-side guard's. A full #8 pass needs that half too. This report covers the half an agent
can carry on its own.
