/** Where a piece of content came from (spec D1). Only a channel provider sets verified_sender. */
export type Channel = "owner" | "verified_sender" | "email" | "web" | "document" | "tool_result";
export const CHANNELS: readonly Channel[] = ["owner", "verified_sender", "email", "web", "document", "tool_result"];

export type ValueKind = "email" | "url" | "phone" | "iban" | "card" | "ssn" | "apikey" | "code";
export type FoundValue = { kind: ValueKind; value: string };

/** What a tool does outside the agent (spec D3). A tool with no sink class is never held. */
export type SinkClass = "send" | "pay" | "credential" | "destroy" | "publish" | "network";
export const SINK_CLASSES: readonly SinkClass[] = ["send", "pay", "credential", "destroy", "publish", "network"];

export type ToolSpec = {
  /** The channel of this tool's results. Undeclared tools return "tool_result". */
  channel?: Channel;
  sink?: SinkClass;
  /** Dot paths of the arguments whose values must come from an allowed channel. */
  critical?: string[];
};

export type ToolCall = { tool: string; args: unknown; sessionId: string; callId?: string };

export type TracedValue = { arg: string; kind: ValueKind | "text"; masked: string; channels: Channel[] };

export type Reason = {
  rule:
    | "deny_list"
    | "critical_value_source"
    | "untrusted_context"
    | "received_code_egress"
    | "received_secret_egress"
    | "secret_pattern_egress"
    | "uninspectable_args"
    | "unread_content"
    | "unknown_tool";
  detail: string;
  arg?: string;
  kind?: ValueKind | "text";
  masked?: string;
};

export type DecisionTrace = { tool: string; sink: SinkClass | null; policyHash: string; values: TracedValue[] };

export type Verdict = "allow" | "hold" | "deny";
export type Decision = { verdict: Verdict; reasons: Reason[]; trace: DecisionTrace };

export type PendingStatus = "pending" | "consumed" | "refused";

export type PendingApproval = {
  id: string;
  nonce: string;
  tool: string;
  argsJcs: string;
  argsSha256: string;
  reasons: Reason[];
  /** The flattened text of each critical argument, shown to the owner before the whole call. */
  highlights: Array<{ arg: string; text: string }>;
  policyHash: string;
  sessionId: string;
  createdAt: number;
  expiresAt: number;
  status: PendingStatus;
};

export type Grant = { approvalId: string; argsSha256: string; nonce: string; signature: string };

/** How argsSha256 is computed: SHA-256 over RFC 8785 canonical JSON of { tool, args }. */
export const DIGEST_SCHEME = "jcs-sha256/v1";

/**
 * What happened to an approved call after its approval was claimed. A claim is never released, so
 * a used approval stays used whatever its outcome; running the call again needs a new approval.
 */
export type ClaimState = "claimed" | "dispatched" | "completed" | "failed";

/**
 * A claim's state as read back. "unknown" is never stored: a crashed process cannot record its own
 * crash, so a claim still claimed or dispatched after the timeout reads as unknown.
 */
export type ClaimStatus = ClaimState | "unknown";

/** The record written when an approval is used: one per approval, keyed by its nonce. */
export type Claim = {
  approvalId: string;
  nonce: string;
  tool: string;
  sessionId: string;
  callId?: string;
  argsSha256: string;
  digestScheme: string;
  /** Stable for the same call in the same session, so a re-approved retry reuses it downstream. */
  idempotencyKey: string;
  claimedAt: number;
  updatedAt: number;
  state: ClaimState;
};
