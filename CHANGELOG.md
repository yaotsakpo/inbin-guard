# Changelog

## Unreleased

- **Fix:** `runWithOutcome` ran the tool for a refused call. It now throws the guard's message and
  never runs it. The LangChain, OpenAI and Vercel wrappers were not affected (they refuse before
  calling it); code calling `runWithOutcome` directly on 0.2.0 was.
- AAuth #8 conformance: rule 8 rows for a single approver (an ended decision is refused at dispatch,
  recovery after `unknown` does not renew the approval, reading a completed result never runs it).

## 0.2.0

Claims and outcomes after an approval is used.

- Using an approval writes a claim with the approval id, nonce, call id, digest and its scheme
  (`jcs-sha256/v1`), the claim time and an idempotency key. All checks run before the claim, so a
  changed call does not spend the approval.
- Claim states `claimed`, `dispatched`, `completed`, `failed`. A claim with no final outcome after
  `unknownAfterMs` (new option, default 10 minutes) reads as `unknown`. Claims are never released.
- `guard.recordOutcome(approvalId, outcome)` and `guard.claimStatus(approvalId)`.
- The LangChain, OpenAI and Vercel wrappers record dispatched, then completed or failed, around the
  tool run.
- `authorize` returns `idempotencyKey` for an approved call; inside the tool, `currentApproval()`
  returns it. The key is stable for the same call in the same session, so a re-approved retry reuses it.
- **Breaking for custom stores:** `Store.consumeNonce(nonce)` is replaced by `claim(c)` (atomic
  insert-if-absent), `getClaim(approvalId)` and `setClaimState(approvalId, from, to, at)` (atomic
  compare-and-set). `verifyAndConsume` now returns `{ ok: true, claim }`.

## 0.1.0

Adapters for three more agent frameworks, each wrapping a tool so the guard authorizes the exact
call before it runs.

- **LangChain / LangGraph** (`inbin-guard/langchain`): `guardTool` / `guardTools`. Unwraps the
  ToolCall object that LangGraph's ToolNode and createReactAgent pass, and parses the args with the
  tool's schema, so it authorizes the value the tool actually runs.
- **OpenAI Agents SDK** (`inbin-guard/openai`): `guardTool` / `guardTools`. Wraps a FunctionTool's
  invoke. Authorizes the JSON the model sent; a critical argument whose schema coerces or transforms
  is called out as a limit.
- **Vercel AI SDK** (`inbin-guard/vercel`): `guardTool` / `guardTools`. Wraps a tool's execute. The
  AI SDK parses the input once and runs execute on that same object, so the authorized value is the
  executed value. Use it instead of, or beneath, `toolApproval`.

All three require a session id, one value per agent run, and throw when none is resolvable: the guard
tracks provenance per session, so a shared session id would let one run's authority reach another
run's call.

Also: a runnable mapping of the approval binding to the OpenID AAuth #8 conformance cases that fall
in scope (`test/conformance/aauth8.test.ts`), and a README section mapping the binding to AAuth R3
(`r3_s256`, per-call).

## 0.0.1

First developer preview: core guard, Claude Agent SDK adapter, console approver.
