import type { Tool, ToolExecutionOptions, ToolSet } from "ai";
import type { Guard } from "../core/guard.js";
import { runWithOutcome } from "../core/outcome.js";

/**
 * Vercel AI SDK adapter.
 *
 * Wraps a tool (or a whole tool set) so inbin-guard decides each call before `execute` runs. The
 * guard holds a consequential call for the owner, binds the approval to the exact tool name and
 * canonical arguments, and consumes it once; a held-and-refused call never reaches `execute`.
 *
 * This is the gap the AI SDK's own docs describe: with `toolApproval`, "a client that crafts a
 * valid-looking approval for a schema-conforming input can bypass the human-in-the-loop step,"
 * because the approval is not bound to the exact input that executes. inbin-guard binds the approval
 * to a digest of the tool name and canonical arguments and checks it at execution, so the call that
 * runs is the call that was approved. Use this instead of, or beneath, `toolApproval`.
 *
 * Usage:
 *   import { guardTools } from "inbin-guard/vercel";
 *   const result = await generateText({
 *     model, messages,
 *     tools: guardTools(guard, { pay, sendEmail }, { sessionId: run.id }),
 *   });
 *
 * In the AI SDK a tool's name is the key in the tool set, not a field on the tool, so wrap the set
 * (or pass the name explicitly to `guardTool`). The session id is passed in options (one run, one
 * session); the call id comes from the SDK's `toolCallId`.
 */

export type GuardToolsOptions = {
  /**
   * The guard session id for this run. One run, one session. The guard tracks provenance per
   * session, so two runs that share a session id share a provenance namespace, and one run's
   * authority could reach another's call. Pass a distinct id per run (e.g. the run/request id).
   * Required: omitting it throws, because there is no safe constant default.
   */
  sessionId: string;
  /** Observe each tool's RESULT back into the guard. */
  observeResults?: boolean;
};

// Any tool whose execute we can wrap. Tools without an execute (client-side tools) are passed
// through unchanged, since there is nothing to gate here.
type AnyTool = Tool<any, any>;

function callIdOf(options: ToolExecutionOptions<unknown> | undefined): string | undefined {
  const id = options?.toolCallId;
  return typeof id === "string" && id ? id : undefined;
}

/** Wrap one named tool. The returned tool runs the guard before its own execute. */
export function guardTool<T extends AnyTool>(guard: Guard, name: string, tool: T, opts: GuardToolsOptions): T {
  const execute = tool.execute;
  if (typeof execute !== "function") return tool; // nothing to gate (client-side / provider tool)

  const sessionId = opts.sessionId;
  if (!sessionId) {
    throw new Error(
      "inbin-guard: guardTools requires a sessionId (one distinct value per agent run). A shared " +
        "session id lets one run's authority reach another run's call, so there is no safe default.",
    );
  }

  const guardedExecute = async (input: unknown, options: ToolExecutionOptions<unknown>) => {
    const callId = callIdOf(options);
    // In the AI SDK the tool input is the already-parsed, schema-validated args object.
    const a = await guard.authorize({ tool: name, args: input, sessionId, callId });
    if (!a.allowed) throw new Error(a.message);
    const result = await runWithOutcome(guard, a, () => (execute as (i: unknown, o: ToolExecutionOptions<unknown>) => unknown)(input, options));
    if (opts.observeResults) await guard.observeToolResult(sessionId, name, result);
    return result;
  };

  return { ...tool, execute: guardedExecute } as T;
}

/** Wrap every tool in a tool set, keyed by name. Tools without an execute pass through unchanged. */
export function guardTools<T extends ToolSet>(guard: Guard, tools: T, opts: GuardToolsOptions): T {
  const out: Record<string, AnyTool> = {};
  for (const [name, tool] of Object.entries(tools)) {
    out[name] = guardTool(guard, name, tool as AnyTool, opts);
  }
  return out as T;
}
