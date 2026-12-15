import { generateKeyPairSync, type KeyObject } from "node:crypto";
import { createInterface } from "node:readline/promises";
import { signGrant } from "../core/approvals.js";
import { escapeControls } from "../core/text.js";
import type { Grant, PendingApproval } from "../core/types.js";

/** A call whose canonical form is longer than this is refused by the console approver, not shown in part. */
export const MAX_CONSOLE_CALL_CHARS = 20_000;

export interface Approver {
  /** Verifies grants. The matching private key stays with the approver. */
  readonly publicKey: KeyObject;
  /** Shows the owner the exact call; returns a signed grant, or null for a refusal. */
  request(p: PendingApproval): Promise<Grant | null>;
}

/**
 * For development: asks on a terminal. The agent runs in the same process, so this mode does not
 * keep the signing key away from it; the webhook and Inbin approvers (phase 2) do.
 */
export class ConsoleApprover implements Approver {
  readonly publicKey: KeyObject;
  readonly #privateKey: KeyObject;
  readonly #io: { input: NodeJS.ReadableStream; output: NodeJS.WritableStream };

  constructor(io: { input: NodeJS.ReadableStream; output: NodeJS.WritableStream } = { input: process.stdin, output: process.stderr }) {
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    this.publicKey = publicKey;
    this.#privateKey = privateKey;
    this.#io = io;
  }

  async request(p: PendingApproval): Promise<Grant | null> {
    const head = ["", `inbin-guard held a call: ${p.tool}`, ...p.reasons.map((r) => `  - ${r.detail}`)];
    const n = p.argsJcs.length;
    // The owner approves exactly what is shown, so the call is never cut. One too long to read on a
    // terminal is refused instead of shown in part.
    if (n > MAX_CONSOLE_CALL_CHARS) {
      const lines = [...head, `  the exact call is ${n} characters, over ${MAX_CONSOLE_CALL_CHARS}: too large to review in the console; refuse`, ""];
      this.#io.output.write(lines.map(escapeControls).join("\n"));
      return null;
    }
    const lines = [
      ...head,
      ...(p.highlights ?? []).map((h) => `  ${h.arg}: ${h.text}`),
      `  exact call: ${p.argsJcs}`,
      `  expires: ${new Date(p.expiresAt).toISOString()}`,
      "",
    ].map(escapeControls);
    this.#io.output.write(lines.join("\n"));
    const rl = createInterface({ input: this.#io.input, output: this.#io.output, terminal: false });
    try {
      const answer = await rl.question("Approve this exact call? [y/N] ");
      return /^y(es)?$/i.test(answer.trim()) ? signGrant(p, this.#privateKey) : null;
    } finally {
      rl.close();
    }
  }
}
