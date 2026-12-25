import type { StructuredToolInterface } from "@langchain/core/tools";
import type { RunnableConfig } from "@langchain/core/runnables";
import type { Guard } from "../core/guard.js";
import { runWithOutcome } from "../core/outcome.js";

/**
 * LangChain / LangGraph adapter.
 *
 * Wraps a LangChain tool so inbin-guard decides each call before the tool runs. The guard holds a
 * consequential call for the owner, binds the approval to the exact tool name and canonical
 * arguments, and consumes it once; a held-and-refused call never reaches the tool. This closes the
 * gap the stock HumanInTheLoopMiddleware leaves, where the approval binds to the resume event, not
 * to the action payload.
 *
 * The guard authorizes the arguments the tool will actually run. The SDK's own `invoke` accepts
 * either bare args or a full ToolCall object `{name, args, id, type}` (LangGraph's ToolNode and
 * createReactAgent pass the ToolCall), and then validates the args against the tool's schema before
 * running `_call(parsed)`. So the wrapper unwraps the ToolCall and parses with the tool's schema
 * exactly as the SDK does, authorizes that parsed value, and only then forwards the original input
 * to the SDK (which parses once more, identically). If a schema is not idempotent under its own
 * transform, that is called out below; for ordinary schemas the authorized value is the executed
 * value.
 *
 * Usage:
 *   import { guardTool, guardTools } from "inbin-guard/langchain";
 *   const safeTools = guardTools(guard, [payInvoice, sendEmail]);
 *   // pass safeTools to createReactAgent / bindTools as usual.
 *
 * The session and call ids come from `config.configurable` when present
 * (`inbin_session_id`, and the run's id as the call id), so one agent run is one guard session.
 */

export type GuardToolOptions = {
  /** Reads the session id from config.configurable. Default "inbin_session_id". */
  sessionIdKey?: string;
  /**
   * Session id when none is on the config. The guard tracks provenance per session, so two agent
   * runs that share a session id share a provenance namespace: one run's owner-channel value could
   * then authorize another run's call. There is therefore NO safe constant default. Set this ONLY
   * when a single run uses the guard at a time. When it is unset and the config carries no session
   * id, an authorized call throws, rather than silently sharing one namespace.
   */
  defaultSessionId?: string;
  /** Observe each tool's RESULT back into the guard (so a later call sees where a value came from). */
  observeResults?: boolean;
};

type AnyTool = StructuredToolInterface;

function sessionIdOf(config: RunnableConfig | undefined, opts: GuardToolOptions): string {
  const key = opts.sessionIdKey ?? "inbin_session_id";
  const fromConfig = config?.configurable?.[key];
  if (typeof fromConfig === "string" && fromConfig) return fromConfig;
  if (opts.defaultSessionId) return opts.defaultSessionId;
  throw new Error(
    `inbin-guard: no session id. Set config.configurable.${key} to one value per agent run, or pass ` +
      `defaultSessionId when a single run uses the guard at a time. A shared session id lets one run's ` +
      `authority reach another run's call, so there is no safe default.`,
  );
}

function callIdOf(config: RunnableConfig | undefined): string | undefined {
  const c = config?.configurable?.["inbin_call_id"] ?? config?.runId;
  return typeof c === "string" && c ? c : undefined;
}

/** The SDK treats an input as a ToolCall when it is an object with type === "tool_call". */
function isToolCall(input: unknown): input is { args: unknown; id?: string; type: "tool_call" } {
  return !!input && typeof input === "object" && (input as { type?: unknown }).type === "tool_call";
}

/**
 * Reduce the input to the value the tool will actually run on: unwrap a ToolCall to its `args`, then
 * parse with the tool's own schema (which is what the SDK does before `_call`). A zod-ish schema
 * exposes parseAsync/parse; anything else is left as the unwrapped args. Parse failures are left to
 * the SDK to raise, so the guard does not change which inputs are accepted, only what it inspects.
 */
async function executedArgs(tool: AnyTool, input: unknown): Promise<unknown> {
  const raw = isToolCall(input) ? input.args : input;
  const schema = (tool as { schema?: unknown }).schema as
    | { parseAsync?: (v: unknown) => Promise<unknown>; parse?: (v: unknown) => unknown }
    | undefined;
  try {
    if (schema && typeof schema.parseAsync === "function") return await schema.parseAsync(raw);
    if (schema && typeof schema.parse === "function") return schema.parse(raw);
  } catch {
    // Not parseable by the schema: authorize the unwrapped value; the SDK will raise the same error.
    return raw;
  }
  return raw;
}

/**
 * Wrap one tool. The returned tool has the same name and schema; its invoke first asks the guard,
 * and throws (so the agent sees a tool error, not a silent allow) when the call is not permitted.
 */
export function guardTool<T extends AnyTool>(guard: Guard, tool: T, opts: GuardToolOptions = {}): T {
  const originalInvoke = tool.invoke.bind(tool);

  const guardedInvoke = async (input: unknown, config?: RunnableConfig): Promise<unknown> => {
    const sessionId = sessionIdOf(config, opts);
    const callId = callIdOf(config);
    // Authorize the args the tool will actually run: unwrap a ToolCall and parse with the schema,
    // the same reduction the SDK applies before `_call`.
    const args = await executedArgs(tool, input);
    const a = await guard.authorize({ tool: tool.name, args, sessionId, callId });
    if (!a.allowed) {
      // Throwing surfaces as a ToolMessage error to the agent, which is the honest outcome: the
      // call did not run. The message carries the guard's reason.
      throw new Error(a.message);
    }
    const result = await runWithOutcome(guard, a, () => originalInvoke(input as never, config));
    if (opts.observeResults) {
      await guard.observeToolResult(sessionId, tool.name, result);
    }
    return result;
  };

  // Keep the original tool object (name, schema, description) and only swap invoke, so bindTools and
  // the agent see an unchanged tool.
  return new Proxy(tool, {
    get(target, prop, receiver) {
      if (prop === "invoke") return guardedInvoke;
      return Reflect.get(target, prop, receiver);
    },
  });
}

/** Wrap several tools. */
export function guardTools(guard: Guard, tools: AnyTool[], opts: GuardToolOptions = {}): AnyTool[] {
  return tools.map((t) => guardTool(guard, t, opts));
}
