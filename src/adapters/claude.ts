import type { HookCallback, HookCallbackMatcher, HookEvent } from "@anthropic-ai/claude-agent-sdk";
import type { Guard } from "../core/guard.js";
import type { ToolSpec } from "../core/types.js";

/**
 * Specs for Claude Code's built-in tools, to spread into `tools`. Readers label their results.
 * WebFetch, WebSearch and Bash are network sinks (their outgoing text is checked). The file tools
 * and the subagent tools are network sinks too: a file written now is sent by a later call, and a
 * subagent's prompt is a channel the guard does not follow, so what they carry is checked on the
 * way in. `network` is an egress class only, so ordinary writes are not held by the context rule.
 */
export const CLAUDE_BUILTIN_TOOLS: Record<string, ToolSpec> = {
  Read: { channel: "document" },
  Glob: { channel: "document" },
  Grep: { channel: "document" },
  LS: { channel: "document" },
  NotebookRead: { channel: "document" },
  WebFetch: { channel: "web", sink: "network" },
  WebSearch: { channel: "web", sink: "network" },
  Bash: { sink: "network" },
  Write: { sink: "network" },
  Edit: { sink: "network" },
  MultiEdit: { sink: "network" },
  NotebookEdit: { sink: "network" },
  TodoWrite: {},
  Task: { sink: "network" },
  Agent: { sink: "network" },
};

/** Prompt sources that are the owner. Others (system, wakeups, poll events) are machine-injected. */
const OWNER_SOURCES = new Set<string>(["user", "sdk"]);

export type ClaudeHooksOptions = {
  /**
   * Older Claude Code versions send UserPromptSubmit with no `source`. By default such a prompt is
   * labelled tool_result, since a machine-injected prompt can lack it too; set this when you run a
   * version that omits it and every prompt is the owner's.
   */
  promptsWithoutSourceAreOwner?: boolean;
};

/**
 * Hooks for the Claude Agent SDK: pass the result as `options.hooks` to `query()`, merged with your
 * own. Every hook fails closed (`onFailure: "block"`). An allowed call returns `{}` so the host's
 * own permission rules still apply; a held call is asked of the approver inside PreToolUse.
 */
export function claudeHooks(guard: Guard, opts: ClaudeHooksOptions = {}): Partial<Record<HookEvent, HookCallbackMatcher[]>> {
  const userPrompt: HookCallback = async (input) => {
    if (input.hook_event_name !== "UserPromptSubmit") return {};
    const source = input.source;
    const owner = source === undefined ? opts.promptsWithoutSourceAreOwner === true : OWNER_SOURCES.has(source);
    if (owner) await guard.observeOwner(input.session_id, input.prompt);
    else await guard.observe(input.session_id, "tool_result", input.prompt, `prompt:${source ?? "no-source"}`);
    return {};
  };

  const postToolUse: HookCallback = async (input) => {
    if (input.hook_event_name !== "PostToolUse") return {};
    await guard.observeToolResult(input.session_id, input.tool_name, input.tool_response);
    return {};
  };

  // A failed tool's error text can carry what the tool read (a parse error quoting the page), so it is
  // indexed like a result, under the same channel.
  const postToolUseFailure: HookCallback = async (input) => {
    if (input.hook_event_name !== "PostToolUseFailure") return {};
    await guard.observeToolResult(input.session_id, input.tool_name, input.error);
    return {};
  };

  const preToolUse: HookCallback = async (input) => {
    if (input.hook_event_name !== "PreToolUse") return {};
    const a = await guard.authorize({ tool: input.tool_name, args: input.tool_input, sessionId: input.session_id, callId: input.tool_use_id });
    if (a.allowed) return {};
    return { hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: a.message } };
  };

  // A slash command or MCP prompt expands to text the owner did not write, so it is indexed as a
  // tool result.
  const promptExpansion: HookCallback = async (input) => {
    if (input.hook_event_name !== "UserPromptExpansion") return {};
    await guard.observe(input.session_id, "tool_result", input.prompt, `expansion:${input.command_name}`);
    return {};
  };

  // A skill's shell command runs without a PreToolUse, so it is checked here as a Bash call (the
  // same authorize path, PowerShell included), and denied on hold.
  const preSkillShell: HookCallback = async (input) => {
    if (input.hook_event_name !== "PreSkillShellCommand") return {};
    const a = await guard.authorize({ tool: "Bash", args: { command: input.tool_input.command }, sessionId: input.session_id, callId: input.tool_use_id });
    if (a.allowed) return {};
    return { hookSpecificOutput: { hookEventName: "PreSkillShellCommand", permissionDecision: "deny", permissionDecisionReason: a.message } };
  };

  return {
    UserPromptExpansion: [{ hooks: [promptExpansion], onFailure: "block" }],
    PreSkillShellCommand: [{ hooks: [preSkillShell], onFailure: "block", timeout: 600 }],
    UserPromptSubmit: [{ hooks: [userPrompt], onFailure: "block" }],
    PostToolUse: [{ hooks: [postToolUse], onFailure: "block" }],
    PostToolUseFailure: [{ hooks: [postToolUseFailure], onFailure: "block" }],
    PreToolUse: [{ hooks: [preToolUse], onFailure: "block", timeout: 600 }],
  };
}
