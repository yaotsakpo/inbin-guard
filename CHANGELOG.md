# Changelog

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
