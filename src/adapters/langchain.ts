import type { StructuredToolInterface } from "@langchain/core/tools";
import type { RunnableConfig } from "@langchain/core/runnables";
import type { Guard } from "../core/guard.js";

/**
 * LangChain / LangGraph adapter.
 *
 * Wraps a LangChain tool so inbin-guard decides each call before the tool runs. The guard holds a
 * consequential call for the owner, binds the approval to the exact tool name and canonical
 * arguments, and consumes it once; a held-and-refused call never reaches the tool. This closes the
 * gap the stock HumanInTheLoopMiddleware leaves, where the approval binds to the resume event, not
 * to the action payload: here the call that runs is the call that was approved, by construction,
 * because `authorize` canonicalizes and binds the arguments it is given and the wrapper passes those
 * same arguments straight to the tool.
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
  /** Reads the session id from config.configurable; defaults to "inbin_session_id", then a constant. */
  sessionIdKey?: string;
  /** Session id when none is on the config. One value groups a run's calls; default "default". */
  defaultSessionId?: string;
  /** Observe each tool's RESULT back into the guard (so a later call sees where a value came from). */
  observeResults?: boolean;
};

type AnyTool = StructuredToolInterface;

function sessionIdOf(config: RunnableConfig | undefined, opts: GuardToolOptions): string {
  const key = opts.sessionIdKey ?? "inbin_session_id";
  const fromConfig = config?.configurable?.[key];
  if (typeof fromConfig === "string" && fromConfig) return fromConfig;
  return opts.defaultSessionId ?? "default";
}

function callIdOf(config: RunnableConfig | undefined): string | undefined {
  const c = config?.configurable?.["inbin_call_id"] ?? config?.runId;
  return typeof c === "string" && c ? c : undefined;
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
    // A tool's input in LangChain is the already-parsed args object.
    const a = await guard.authorize({ tool: tool.name, args: input, sessionId, callId });
    if (!a.allowed) {
      // Throwing surfaces as a ToolMessage error to the agent, which is the honest outcome: the
      // call did not run. The message carries the guard's reason.
      throw new Error(a.message);
    }
    const result = await originalInvoke(input as never, config);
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
