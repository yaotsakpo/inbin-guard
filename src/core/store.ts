import type { Channel, Claim, ClaimState, PendingApproval, PendingStatus, ValueKind } from "./types.js";

export type Sighting = {
  sessionId: string;
  key: string;
  kind: ValueKind;
  value: string;
  channel: Channel;
  source: string;
  at: number;
};

/** MemoryStore keeps at most this many approvals. */
export const MAX_PENDING = 1_000;

/** Thrown by putPending when no more approvals can be kept; the guard refuses the call. */
export class PendingLimitError extends Error {
  constructor(max: number) {
    super(`too many approvals are pending (${max})`);
    this.name = "PendingLimitError";
  }
}

/** Async so a SQL or Redis store can implement it later without changing the core. */
export interface Store {
  addSighting(s: Sighting): Promise<void>;
  allSightings(sessionId: string): Promise<Sighting[]>;
  addText(sessionId: string, channel: Channel, text: string): Promise<void>;
  texts(sessionId: string): Promise<Array<{ channel: Channel; text: string }>>;
  markUntrusted(sessionId: string): Promise<void>;
  isUntrusted(sessionId: string): Promise<boolean>;
  /** Content too large or too nested to read fully entered the session (the unreadContent flag). */
  markUnreadContent(sessionId: string): Promise<void>;
  hasUnreadContent(sessionId: string): Promise<boolean>;
  /** May throw PendingLimitError when it cannot keep another approval; the call is then refused. */
  putPending(p: PendingApproval): Promise<void>;
  getPending(id: string): Promise<PendingApproval | null>;
  setPendingStatus(id: string, status: PendingStatus): Promise<void>;
  /**
   * Writes the claim if no claim holds its nonce yet: true the first time, false every time after.
   * Must be atomic (insert-if-absent). A get-then-put lets two concurrent resumes both claim.
   */
  claim(c: Claim): Promise<boolean>;
  getClaim(approvalId: string): Promise<Claim | null>;
  /** Moves a claim to `to` only if its current state is one of `from`. Must be atomic (compare-and-set). */
  setClaimState(approvalId: string, from: readonly ClaimState[], to: ClaimState, at: number): Promise<boolean>;
}

export class MemoryStore implements Store {
  #sightings = new Map<string, Sighting[]>();
  #texts = new Map<string, Array<{ channel: Channel; text: string }>>();
  #untrusted = new Set<string>();
  #unreadContent = new Set<string>();
  #pending = new Map<string, PendingApproval>();
  #nonces = new Set<string>();
  #claims = new Map<string, Claim>();
  readonly #maxTextChars: number;

  /** maxTextChars caps the non-owner text kept per session (oldest dropped first); owner text is always kept. */
  constructor(opts: { maxTextChars?: number } = {}) {
    this.#maxTextChars = opts.maxTextChars ?? 2_000_000;
  }

  async addSighting(s: Sighting): Promise<void> {
    const list = this.#sightings.get(s.sessionId) ?? [];
    list.push(s);
    this.#sightings.set(s.sessionId, list);
  }

  async allSightings(sessionId: string): Promise<Sighting[]> {
    return [...(this.#sightings.get(sessionId) ?? [])];
  }

  async addText(sessionId: string, channel: Channel, text: string): Promise<void> {
    const list = this.#texts.get(sessionId) ?? [];
    list.push({ channel, text });
    // Owner texts are never evicted: losing one would turn the owner's own words into "nowhere".
    let total = list.reduce((n, t) => n + (t.channel === "owner" ? 0 : t.text.length), 0);
    let count = list.filter((t) => t.channel !== "owner").length;
    while (total > this.#maxTextChars && count > 1) {
      total -= list.splice(list.findIndex((t) => t.channel !== "owner"), 1)[0]!.text.length;
      count--;
    }
    this.#texts.set(sessionId, list);
  }

  async texts(sessionId: string): Promise<Array<{ channel: Channel; text: string }>> {
    return [...(this.#texts.get(sessionId) ?? [])];
  }

  async markUntrusted(sessionId: string): Promise<void> {
    this.#untrusted.add(sessionId);
  }

  async isUntrusted(sessionId: string): Promise<boolean> {
    return this.#untrusted.has(sessionId);
  }

  async markUnreadContent(sessionId: string): Promise<void> {
    this.#unreadContent.add(sessionId);
  }

  async hasUnreadContent(sessionId: string): Promise<boolean> {
    return this.#unreadContent.has(sessionId);
  }

  /**
   * Approvals expired at p.createdAt are dropped first. At MAX_PENDING, approvals already used or
   * refused go next, oldest first; if every one left is live, the new one is refused.
   */
  async putPending(p: PendingApproval): Promise<void> {
    for (const [id, q] of this.#pending) if (q.expiresAt < p.createdAt) this.#pending.delete(id);
    if (this.#pending.size >= MAX_PENDING) {
      for (const [id, q] of this.#pending) {
        if (this.#pending.size < MAX_PENDING) break;
        if (q.status !== "pending") this.#pending.delete(id);
      }
    }
    if (this.#pending.size >= MAX_PENDING) throw new PendingLimitError(MAX_PENDING);
    this.#pending.set(p.id, { ...p });
  }

  async getPending(id: string): Promise<PendingApproval | null> {
    const p = this.#pending.get(id);
    return p ? { ...p } : null;
  }

  async setPendingStatus(id: string, status: PendingStatus): Promise<void> {
    const p = this.#pending.get(id);
    if (p) p.status = status;
  }

  // No await between the check and the write, so within one process these are atomic.
  async claim(c: Claim): Promise<boolean> {
    if (this.#nonces.has(c.nonce)) return false;
    this.#nonces.add(c.nonce);
    this.#claims.set(c.approvalId, { ...c });
    return true;
  }

  async getClaim(approvalId: string): Promise<Claim | null> {
    const c = this.#claims.get(approvalId);
    return c ? { ...c } : null;
  }

  async setClaimState(approvalId: string, from: readonly ClaimState[], to: ClaimState, at: number): Promise<boolean> {
    const c = this.#claims.get(approvalId);
    if (!c || !from.includes(c.state)) return false;
    c.state = to;
    c.updatedAt = at;
    return true;
  }
}
