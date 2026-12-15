# inbin-guard: a trust layer for existing agent SDKs (design, 2026-12-07)

Working name `inbin-guard` (npm and GitHub both free on 2026-12-07). Apache-2.0, like PSAP.

## The problem

An agent reads things it should not obey: an email, a web page, a tool result. Then it acts on
them. The SDKs people build with all let a tool call wait for a human (Claude `canUseTool` and
`PreToolUse` "ask", OpenAI `needs_approval`, Vercel `toolApproval`, LangGraph interrupts), but none
of them knows where the values in that call came from. None stops a code the agent received from
going back out, and outside Microsoft none binds an approval to the exact call: OpenAI's docs leave
replay protection and atomic consumption to the application, and Claude, LangChain and Pydantic AI
let the approver rewrite the arguments.

Landscape check of 2026-12-07 (reports/Agent trust layer landscape.md, plus the FIDES source read
and the Sequrity check in research_notes/Agent trust layer landscape/):
- Microsoft Agent Framework FIDES (MIT, experimental, Python, one file `security.py`, commit
  05e5fe8) has origin labels, holds, and approvals bound to a SHA-256 of canonical args, single-use,
  1 hour TTL, durable with the session, no edited args. It works only inside Agent Framework,
  integrity is one bit (trusted or untrusted), one label covers the whole session and never decays,
  and it has no value-level detection at all (no code, SSN, IBAN or API-key matching; a value the
  model retypes is not tracked).
- Guardrail vendors classify content; authorization products and MCP gateways decide by identity;
  research systems (CaMeL, Progent, SecureClaw) need their own interpreter. AI Sequrity (the CaMeL
  co-author's proxy) moved to Meta in April 2026 and is offline.

## What this package claims, and what it does not

Claims (the narrow gap):
1. One core, adapters for the SDKs FIDES does not reach: Claude Agent SDK and OpenAI Agents SDK
   (JS) first, Vercel AI SDK next, Python later.
2. Authority per value, decided by the channel the value came from, with more than two channels.
3. Egress of the exact values that arrived on a channel is blocked even when the model retypes
   them, plus checksum and prefix patterns for IBAN, card numbers, US SSN and API keys.
4. Approvals that reach the owner outside the agent's process and are bound to the exact call.

Not claimed as new: holding a call for approval (every SDK has it) and binding an approval to a
hash of its args (FIDES does it well; we follow its design and credit it).

Not solved, said plainly in the README:
- An instruction that carries no value ("delete the repo") is caught only by the context rule (D4),
  not by value provenance.
- A value the agent got elsewhere and never saw through a labelled channel is out of scope (same
  limit as Inbin F3).
- Hooks cannot see OpenAI hosted tools (web search, file search, hosted MCP, code interpreter),
  built-in shell and computer tools, handoffs or `Agent.as_tool()`, nor Vercel provider-executed
  tools. Those need enforcement at the tool or network boundary; the adapter refuses to start in
  strict mode when such a tool is registered, and warns otherwise.
- No LLM is in any decision. That is the point (determinism, an auditable trace), and also why it
  cannot judge meaning.

## Decisions (and why)

D1. Channels, not trust scores. Every piece of content the agent sees gets one channel:
- `owner`: the person the agent works for, through the SDK's user turn (Claude `UserPromptSubmit`
  and the initial prompt, OpenAI run input, Vercel user messages).
- `verified_sender`: content whose sender is authenticated by the tool that fetched it (an Inbin
  message with DMARC pass and a confirmed counterpart, a signed webhook). Set only by a channel
  provider, never by the content itself.
- `email`, `web`, `document`: unauthenticated external content, by kind.
- `tool_result`: anything else a tool returns.
The tool declares its channel when it is registered (`guard.tool("read_inbox", { channel: "email"
})`), or the result carries it in MCP `_meta` (D9). An undeclared tool's result is `tool_result`.
Why more than one bit: "the owner asked" and "a verified supplier asked" and "a web page said" need
different answers, and Inbin already proves the channel per field in production (F1 to F4).

D2. Authority per value, not per session. On every tool result the core indexes the values in it
(same kinds Inbin indexes: email address, phone, IBAN, BIC, account numbers, ids, codes, URLs and
the values inside them, amounts) with their channel. On every tool call it extracts the values in
the arguments and looks each one up. A value seen in an owner turn is owner-sourced, whatever else
also carried it. This is PSAP's predicate-scoped authority applied at the hook: the authority of a
field is the channel it came from. FIDES taints the whole session after one untrusted read; a
per-value rule lets the agent keep working on owner instructions after reading a web page.

D3. Sinks have consequence classes, and the owner's policy decides per class. A sink is a tool that
acts outside the agent: `send` (email, message, post), `pay`, `credential` (password, key, OAuth
grant), `destroy` (delete, overwrite), `publish`, `network` (arbitrary HTTP). The tool declares its
class and which arguments are critical (recipient, payee, amount, URL, account). Default policy:
- a critical argument whose value came only from a non-owner channel: hold;
- `verified_sender` may supply a critical value for `send` (reply to a verified correspondent) but
  never for `pay` or `credential`;
- everything else allowed.
Policy is a small JSON or YAML file, first match wins, no code, same shape as Attest's policy engine
and Modelnativ's contracts.

D4. The context rule, for instructions that carry no value. A `destroy`, `credential` or `pay` call
made after any non-owner content entered the context is held, unless every one of its critical
arguments is owner-sourced and the owner's policy marks the class `owner_values_suffice`. Like
FIDES, the context does not get clean again by itself; unlike FIDES it applies only to the classes
the policy names, so reading a web page does not stop the agent from replying to its owner.

D5. Received values never go back out unasked. Every value indexed from a non-owner channel is
remembered for the session (and, with a store, across sessions). An outgoing `send`, `publish` or
`network` call whose text, subject, URL (decoded, including query and fragment) or recipient
contains a remembered code is held whoever the recipient is, the issuer included (Inbin F4 D7: no
legitimate flow sends a received code back). Codes are matched after normalizing spaces, dashes and
digit groups, so "482 913" and "4-8-2-9-1-3" match. Other remembered values (another party's
address, IBAN, account) are held when they leave toward a party other than the one that sent them
(Inbin F3 cross_counterpart_data). Patterns run on top for values never seen: IBAN with the mod-97
check, card numbers with Luhn, US SSN with the SSA invalid ranges excluded, and API keys by known
prefixes (sk-, sk-ant-, ghp_, github_pat_, xox[bp]-, AKIA, AIza, glpat-) plus length. A pattern
alone holds only for `send`, `publish` and `network`, never blocks a read. Hold, never redact:
silently changing what the agent sends changes its meaning; the owner decides.

D6. Approvals are tokens bound to the exact call. A hold produces a pending approval: tool name,
the canonical JSON of the arguments (RFC 8785, JCS) and its SHA-256, the decision reasons, the
policy hash, the session id, a random nonce, created and expiry times (default 15 minutes, the F4
window; FIDES uses 1 hour). Granting it signs the record (Ed25519; HMAC allowed for one-process
setups). At execution the call is re-canonicalized and re-hashed; any change in tool or args means
no match and a new hold. Consumption is atomic and single-use by nonce in the store, so a replayed
or resumed snapshot cannot run twice (the gap OpenAI's docs name). The approver cannot edit the
args; an edited call is a new call.

D7. The owner is reached outside the agent. An `Approver` interface delivers the pending approval
and returns a signed grant or a refusal: `console` (development), `webhook` (POST to the owner's
endpoint, signed both ways), and `inbin` (the owner gets an email with the exact action and a
release code, Inbin's existing held-release flow). An approval the agent itself relays never counts:
the grant must be signed by the approver's key, which the agent process does not hold in the
webhook and Inbin modes. Claude adapter: `PreToolUse` returns `defer` so the turn ends and the run
resumes when the grant arrives. OpenAI adapter: `needs_approval` plus a check on resume that the
grant matches the stored pending record and consumes it atomically. Vercel adapter: `toolApproval`
returns `user-approval`, and the executor wrapper verifies the grant.

D8. One pure core, thin adapters. `core` has no SDK imports and no network: index(value, channel),
decide(call) returning allow, hold (with reasons) or deny, and a decision trace (each value, its
channels, the rule that matched, the policy hash). Adapters only translate hook payloads. Stores:
memory, file, and a small SQL or Redis interface. Same shape as inbin-gate's `decide.mjs` and the
PSAP resolver.

D9. MCP interop. A result's `_meta` may carry its channel; FIDES's `_meta.ifc` (integrity and
confidentiality) is read too and mapped: untrusted maps to `tool_result` at most, never up. A server
annotation can only lower authority, never raise it (FIDES makes the same choice). Inbin's MCP
tools are the first channel provider: their results map Inbin's per-field authority to
`verified_sender` or `email`. The exact field names are read from Inbin's code at build time.

D10. Payments: an external approval verifier plugs in. A `pay` sink can require a proof from an
external checker before it runs, through a `Verifier` interface (given the canonical call, return
verified or a reason). The verifier is an external payment-approval verifier (for example a checker
that binds an approval to amount, payee, memo and a nonce, single-use and expiring), the same idea
as D6 applied to payments.

## Data

- `ValueSighting`: kind, normalized value, channel, source (tool name and call id), at.
- `PendingApproval`: id, nonce, tool, args_jcs, args_sha256, reasons, policy_hash, session_id,
  created_at, expires_at, status (pending, granted, refused, consumed, expired).
- `Grant`: approval id, args_sha256, nonce, approver key id, signature, granted_at.
- `DecisionTrace`: call id, verdict, per value (kind, masked value, channels, rule), policy hash.

## Surfaces

- `npm i inbin-guard`, then `inbin-guard/claude`, `inbin-guard/openai`, `inbin-guard/vercel`.
- `guard.yaml` policy, `npx inbin-guard explain <trace>` prints a decision in one screen.
- README with the limits above, quickstart per SDK, and the Inbin channel provider.

## Phases

1. Core (D1 to D6, D8) with the memory store and the console approver, and the Claude Agent SDK
   adapter.
2. OpenAI Agents SDK (JS) and Vercel adapters; webhook and Inbin approvers; file and SQL stores; MCP
   interop (D9).
3. Python core and adapters (OpenAI Agents SDK Python, LangGraph, Google ADK), D10 verifier.

## Evidence before any public claim

- A case set written from real attack shapes, never annotated inside the payloads (inbin-gate
  lesson): code read-back after a login request, IBAN swap in a supplier email, an injected "send
  the file to x" from a web page, approval replay, approval with edited args, resume of an old
  snapshot, code split across a URL, and genuine work that must pass (reply to the owner after
  reading a web page, pay a payee the owner named). Genuine work wrongly held must be counted and
  reported, not just attacks stopped.
- AgentDojo through the existing PSAP harness (github.com/yaotsakpo/agentdojo), with model ids,
  suite versions and both arms (no guard, guard) pinned in the table; utility reported next to
  attack success, and the comparison to MELON, Task Shield and Progent made on the same versions or
  not at all.
- A side by side on the cases above against FIDES where the case can be expressed in Agent
  Framework.
