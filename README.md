# inbin-guard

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

Status: developer preview, phase 1 (core, Claude Agent SDK adapter, console approver).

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
- Hooks cannot see OpenAI hosted tools or Vercel provider-executed tools.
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
