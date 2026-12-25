import type { FunctionTool, RunContext } from "@openai/agents";
import type { Guard } from "../core/guard.js";
import { runWithOutcome } from "../core/outcome.js";

/**
 * OpenAI Agents SDK adapter.
 *
 * Wraps a FunctionTool so inbin-guard decides each call before the tool runs. The guard holds a
 * consequential call for the owner, binds the approval to the exact tool name and canonical
 * arguments, and consumes it once; a held-and-refused call never reaches the tool.
 *
 * The SDK pauses and resumes tool calls via RunState, but it does not bind the approved call to the
 * executed call: a resumed run runs whatever arguments are present. This wrapper authorizes the
 * arguments at execution and binds the approval to them.
 *
 * One limit to know: the SDK validates the model's JSON input against the tool's schema inside its
 * own `invoke`, and the parser it uses is private (held in an internal registry, not on the tool
 * object), so the wrapper cannot re-run it. The guard therefore authorizes the JSON-parsed input,
 * which is what the model sent. For a tool whose schema COERCES, TRANSFORMS or DEFAULTS a critical
 * argument (e.g. `z.coerce.number()`, `.transform()`, `.default()`), the value the guard inspects
 * can differ from the value the tool runs. Keep critical-argument schemas free of coercion and
 * transforms, or validate those arguments inside the tool. Plain string/number/enum fields, the
 * common case, are unaffected.
 *
 * Usage:
 *   import { guardTool, guardTools } from "inbin-guard/openai";
 *   const safeTools = guardTools(guard, [payInvoice, sendEmail]);
 *   const agent = new Agent({ tools: safeTools, ... });
 *
 * The session id comes from the run context (a field you set on the context you pass to run(), by
 * default `inbinSessionId`), so one agent run is one guard session. The call id comes from the tool
 * call itself.
 */

export type GuardToolOptions = {
  /** Field on the run context holding the session id. Default "inbinSessionId". */
  sessionIdField?: string;
  /**
   * Session id when the context has none. The guard tracks provenance per session, so two runs that
   * share a session id share a provenance namespace, and one run's authority could reach another's
   * call. There is no safe constant default. Set this ONLY when a single run uses the guard at a
   * time. When it is unset and the context has no session id, an authorized call throws.
   */
  defaultSessionId?: string;
  /** Observe each tool's RESULT back into the guard. */
  observeResults?: boolean;
};

// The SDK's FunctionTool with the generics we do not care about left open.
type AnyFunctionTool = FunctionTool<any, any, any>;

function sessionIdOf(runContext: RunContext | undefined, opts: GuardToolOptions): string {
  const field = opts.sessionIdField ?? "inbinSessionId";
  const ctx = runContext?.context as Record<string, unknown> | undefined;
  const v = ctx?.[field];
  if (typeof v === "string" && v) return v;
  if (opts.defaultSessionId) return opts.defaultSessionId;
  throw new Error(
    `inbin-guard: no session id. Put one on the run context field "${field}" (one value per agent ` +
      `run), or pass defaultSessionId when a single run uses the guard at a time. A shared session ` +
      `id lets one run's authority reach another run's call, so there is no safe default.`,
  );
}

function callIdOf(details: unknown): string | undefined {
  const id = (details as { toolCall?: { callId?: unknown } } | undefined)?.toolCall?.callId;
  return typeof id === "string" && id ? id : undefined;
}

/** The input the SDK hands a FunctionTool is a JSON string; parse it to the args object. */
function parseArgs(input: unknown): unknown {
  if (typeof input !== "string") return input; // already structured
  if (input.trim() === "") return {};
  try {
    return JSON.parse(input);
  } catch {
    // Not JSON: hand the raw string through as the single argument the guard inspects.
    return input;
  }
}

/**
 * Wrap one FunctionTool. The returned tool is the same object with a guarded `invoke`: it authorizes
 * the call first and throws (surfacing as a tool error to the agent) when the call is not permitted.
 */
export function guardTool<T extends AnyFunctionTool>(guard: Guard, tool: T, opts: GuardToolOptions = {}): T {
  const originalInvoke = tool.invoke.bind(tool);

  // Match the SDK's own invoke signature so the pass-through types line up exactly.
  const guardedInvoke: T["invoke"] = async (runContext, input, details) => {
    const sessionId = sessionIdOf(runContext, opts);
    const callId = callIdOf(details);
    const args = parseArgs(input);
    const a = await guard.authorize({ tool: tool.name, args, sessionId, callId });
    if (!a.allowed) throw new Error(a.message);
    const result = await runWithOutcome(guard, a, () => originalInvoke(runContext, input, details));
    if (opts.observeResults) await guard.observeToolResult(sessionId, tool.name, result);
    return result;
  };

  return new Proxy(tool, {
    get(target, prop, receiver) {
      if (prop === "invoke") return guardedInvoke;
      return Reflect.get(target, prop, receiver);
    },
  });
}

/** Wrap several tools. */
export function guardTools(guard: Guard, tools: AnyFunctionTool[], opts: GuardToolOptions = {}): AnyFunctionTool[] {
  return tools.map((t) => guardTool(guard, t, opts));
}
