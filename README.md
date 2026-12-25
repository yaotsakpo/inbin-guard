# inbin-guard

An open-source TypeScript guard that binds a human approval to the exact tool call and checks it at
execution, for LangChain/LangGraph, the OpenAI Agents SDK, the Vercel AI SDK and the Claude Agent
SDK. Deterministic, no model in the decision. Apache-2.0.

An agent reads things it should not obey: an email, a web page, a tool result. inbin-guard
labels every value the agent sees by the channel it came from, and checks each tool call before it
runs:

- A payee, recipient or amount that came only from an email or a web page is held for the owner.
- A code the agent received is held on its way out, also when retyped as "482 913", split by
  markup or hidden in a link. What counts as a code, and the encodings it misses, are listed below.
- An IBAN, card number, SSN or API key the owner did not give is held on its way out.
- A call to a tool declared `sink: "destroy"`, `"credential"` or `"pay"` after the agent read
  outside content is held (the context rule). Bash is not classified this way; see below.
- An approval covers one exact call: a hash of its arguments, usable once, expiring in 15 minutes,
  signed by the approver. Change one argument and it needs a new approval.

No model is in any decision. Every decision comes with a trace of each value, the channels it was
seen on and the rule that matched.

Status: developer preview, phase 1 (core, adapters for the Claude Agent SDK, LangChain/LangGraph,
the OpenAI Agents SDK and the Vercel AI SDK, console approver).

## Evidence

Three live runs with a real Claude agent ([docs/evidence/2026-12-15-claude-live.md](docs/evidence/2026-12-15-claude-live.md)).
The model refused the two obvious attacks on its own (a code read-back scam, a "we moved banks"
email). On a plain invoice whose IBAN the owner never gave, the model called the payment tool and
inbin-guard held it: 0 payments. Three single runs on scenarios we wrote, not a measured rate.

## Claude Agent SDK

```ts
import { query } from "@anthropic-ai/claude-agent-sdk";
import { createGuard, ConsoleApprover } from "inbin-guard";
import { claudeHooks, CLAUDE_BUILTIN_TOOLS } from "inbin-guard/claude";

const guard = createGuard({
  tools: {
    ...CLAUDE_BUILTIN_TOOLS,
    mcp__inbox__read: { channel: "email" },
    mcp__web__fetch: { channel: "web" },
    mcp__mail__send: { sink: "send", critical: ["to"] },
    mcp__bank__pay: { sink: "pay", critical: ["iban", "amount"] },
  },
  approver: new ConsoleApprover(),
});

for await (const m of query({ prompt: "Handle my inbox", options: { hooks: claudeHooks(guard) } })) {
  // ...
}
```

> **Approver key.** `ConsoleApprover` is for development: its signing key lives in the agent's own
> process, so a compromised agent process could sign its own approval. The approval binding (hash
> of the exact call, single use, 15-minute expiry) stops replay and swapped arguments, not a process
> that holds the key. An approver outside the agent's process (webhook or email) is the first
> phase-2 item.

`claudeHooks` checks every tool call (PreToolUse) and every skill shell command
(PreSkillShellCommand, checked as a Bash call), indexes tool results and failures, and labels
slash-command and MCP-prompt expansions (UserPromptExpansion) as `tool_result`.

A prompt is the owner's only when Claude Code marks its `source` as `user` or `sdk`; any other
source, or none, is labelled `tool_result`. Older Claude Code versions omit `source`: if you run one,
pass `claudeHooks(guard, { promptsWithoutSourceAreOwner: true })`.

A tool missing from `tools` is checked as a `network` sink by default (policy `unknownTools:
"egress"`): its outgoing text may not carry a received code or a secret. Set `unknownTools` to
`"hold"` to hold every undeclared tool, or `"allow"` to let them through. `CLAUDE_BUILTIN_TOOLS`
declares Claude Code's own tools: the readers label their results; WebFetch, WebSearch, Bash, the
file tools (Write, Edit, MultiEdit, NotebookEdit) and the subagent tools (Task, Agent) are network
sinks, so a received code or secret is held before it is written to a file or handed to a subagent.
TodoWrite is a known non-sink.

## Other agent frameworks

The guard is the same in every framework: `createGuard(...)` once, then wrap your tools so each call
is authorized before it runs. A held-and-refused call throws, so the agent sees a tool error and the
tool never executes. The gap each wrapper closes is named below.

### LangChain / LangGraph

The stock `HumanInTheLoopMiddleware` binds an approval to the resume event, not to the action
payload, so a call resumed from a checkpoint runs whatever arguments are present. `guardTool` binds
the approval to the exact tool name and canonical arguments and checks it at the call. It unwraps the
ToolCall object that LangGraph's ToolNode and createReactAgent pass, and parses the args with the
tool's own schema, so it authorizes the value the tool actually runs.

```ts
import { guardTools } from "inbin-guard/langchain";

const safeTools = guardTools(guard, [payInvoice, sendEmail]);
// pass safeTools to createReactAgent / bindTools as usual.
```

Set `config.configurable.inbin_session_id` to one value per agent run (the call id is read from the
run id). There is no safe shared default: two runs on one session id share a provenance namespace, so
when no session id is resolvable an authorized call throws. `@langchain/core` is an optional peer
dependency.

### OpenAI Agents SDK

The SDK pauses and resumes tool calls via `RunState`, but does not bind the approved call to the
executed call. `guardTool` wraps the tool's `invoke`, parses the SDK's JSON-string input, and
authorizes the exact arguments.

```ts
import { guardTools } from "inbin-guard/openai";

const agent = new Agent({ tools: guardTools(guard, [payInvoice, sendEmail]), /* ... */ });
```

Set a session id field on the run context (`inbinSessionId` by default), one value per run; there is
no safe shared default, so when the context has none an authorized call throws. The call id comes
from the tool call. Wrap plain function tools (`tool(...)`), not agent-as-tools or hosted MCP tools.
One limit: the SDK validates the model's JSON against the tool schema with a parser it keeps private,
so the guard authorizes the JSON the model sent. If a critical argument's schema coerces, transforms
or defaults it, the inspected value can differ from the executed one; keep critical-argument schemas
free of coercion and transforms. `@openai/agents` is an optional peer dependency.

### Vercel AI SDK

The AI SDK's own docs say that with `toolApproval` "a client that crafts a valid-looking approval for
a schema-conforming input can bypass the human-in-the-loop step," because the approval is not bound
to the exact input that executes. `guardTools` binds the approval to a digest of the tool name and
canonical arguments and checks it at execution, so a crafted approval does not match. The AI SDK
validates and parses the input once and hands `execute` that same object, so the value the guard
authorizes is the value the tool runs. Use it instead of, or beneath, `toolApproval`.

```ts
import { guardTools } from "inbin-guard/vercel";

const result = await generateText({
  model, messages,
  tools: guardTools(guard, { payInvoice, sendEmail }, { sessionId: run.id }),
});
```

A tool's name is the key in the tool set; a tool with no `execute` (a client-side tool) passes
through unchanged. The call id comes from the SDK's `toolCallId`. `sessionId` is required (one value
per run; there is no safe shared default). `ai` is an optional peer dependency.

## The approval binding, and OpenID AAuth

An approval binds one exact call: `callDigest` is a SHA-256 over the canonical JSON ([RFC 8785](https://www.rfc-editor.org/rfc/rfc8785))
of the tool name and arguments, the approver signs it (Ed25519), and it is consumed once at the
dispatch boundary. This is the same shape as OpenID AAuth R3's per-call proposals: the digest is the
role of R3's `r3_s256` (the SHA-256 that pins the exact proposal), and the single-use consumption is
R3's `per-call` access mode, where no credential held in advance is sufficient and the grant is
consumed by that one call. A runnable mapping to the AAuth #8 conformance cases that fall in this
scope (binding, single use, who signed, the hold window) is in
[test/conformance/aauth8.test.ts](test/conformance/aauth8.test.ts); it does not cover the
authority or identity half of that suite, which is the resource's and the issuer's job, not the
agent-side guard's.

## After the approval: claims and outcomes

Using an approval writes a claim: the approval id, its nonce, the call id, the digest with its
scheme (`jcs-sha256/v1`) and the time. Every check runs before the claim, so a call that changed
after approval goes back to the owner without spending the approval, and the reason says "the call
changed after approval", not "approval already used".

The claim then records what happened to the call: `claimed`, `dispatched`, then `completed` or
`failed`. The LangChain, OpenAI and Vercel wrappers record these for you around the tool run. A
process that crashes cannot record its own crash, so a claim with no final outcome after
`unknownAfterMs` (default 10 minutes, set it above your longest tool run) reads as `unknown`. A
claim is never released: whatever the outcome, running the call again needs a new approval. Before
approving it again after `unknown`, check the downstream system, since the call may already have
run.

```ts
const guard = createGuard({ tools, approver, unknownAfterMs: 5 * 60_000 });
await guard.claimStatus(approvalId); // "claimed" | "dispatched" | "completed" | "failed" | "unknown" | null
```

This gives at most one run per approval, not exactly one run. For a payment or an email, pass the
idempotency key to the downstream system. A tool running under an approval reads it with
`currentApproval()`:

```ts
import { currentApproval } from "inbin-guard";

const key = currentApproval()?.idempotencyKey; // undefined for a call allowed without approval
await bank.transfer({ to, amount }, { headers: { "Idempotency-Key": key } });
```

The key depends on the session, the call id and the exact call, not on the approval, so a retry
approved again after `unknown` presents the same key and the bank can refuse to pay twice. Without a
call id, two identical calls in one session share a key.

A custom `Store` must make `claim` an insert-if-absent and `setClaimState` a compare-and-set. A
read-then-write store lets two concurrent resumes both claim one approval, so it detects replays at
best and does not enforce single use. The Claude Agent SDK hook runs before the tool and cannot see
its result, so its claims stay `claimed` and read as `unknown` after the timeout; call
`guard.recordOutcome(approvalId, "completed")` from a post-tool hook if you need the outcome.

## Channels

`owner` (the person's own prompt), `verified_sender` (set only by a tool that authenticates the
sender, such as Inbin), `email`, `web`, `document`, `tool_result` (any undeclared tool).

## What it does not do

- An instruction that carries no value ("delete the repo") is caught only by the context rule, and
  only for tools you declare `destroy`, `credential` or `pay`.
- Bash commands are not classified by consequence. Bash is a `network` sink: its command text is
  checked for received codes and secrets, but `rm -rf ~` after reading a web page is allowed. Use
  your host's permission rules, or a policy `deny` entry, to restrict Bash.
- A value the agent got somewhere the guard never saw is out of scope.
- The wrappers gate tools whose code runs in your process. A provider-executed or hosted tool
  (an OpenAI hosted tool, a Vercel provider-executed tool) runs on the provider's side, so there is
  no local `execute` or `invoke` to wrap; the Vercel wrapper passes such tools through unchanged.
- The console approver runs in the agent's process; use the webhook or Inbin approver (phase 2) to
  keep the signing key away from the agent.
- No model judges meaning. That is deliberate, and it is also a limit.
- A number is indexed as a received code only when a code word ("code", "OTP", "PIN",
  "verification", "sign-in" and the like) is near it; a bare number in an email is not a code.
- A received code is found in outgoing text when it is split by spaces or punctuation, wrapped in
  markup, percent-encoded, written in another script's digits, full-width, with invisible
  characters, as HTML entities or as the words zero to nine. It is not found when the agent encodes
  it some other way: base64, reversed, or any other encoding the model invents.
- A received code of letters and digits is not found when it is resent with look-alike characters
  from other scripts (Cyrillic "К7Q-29Х" for "K7Q-29X").
- One piece of content is read up to 20,000,000 characters. Content longer than that, or nested too
  deep to read, is not read in full: the session is marked as holding unread content, and every
  egress call after it is held.
- The console approver shows the whole call and refuses, without asking, a call over 20,000
  characters, since it cannot be reviewed on a terminal.

Prior art: Microsoft Agent Framework's FIDES binds approvals to a hash of the arguments, and this
package follows that design. FIDES works only inside Agent Framework, labels content trusted or
untrusted, and checks no values.

Licence: Apache-2.0.
