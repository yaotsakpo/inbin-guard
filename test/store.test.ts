import { describe, it, expect } from "vitest";
import { MemoryStore } from "../src/core/store.js";
import { recordContent } from "../src/core/observe.js";
import type { PendingApproval } from "../src/core/types.js";

describe("recordContent", () => {
  it("indexes values under the channel and marks the session untrusted for non-owner content", async () => {
    const s = new MemoryStore();
    await recordContent(s, "s1", "owner", "email sam@team.example", "owner", 1);
    expect(await s.isUntrusted("s1")).toBe(false);
    await recordContent(s, "s1", "email", { from: "x@evil.io", body: "Your code is 482913" }, "read_inbox", 2);
    expect(await s.isUntrusted("s1")).toBe(true);
    const sightings = await s.allSightings("s1");
    expect(sightings.map((x) => `${x.channel}:${x.key}`).sort()).toEqual(
      ["email:code:482913", "email:email:x@evil.io", "owner:email:sam@team.example"].sort(),
    );
    expect((await s.texts("s1")).map((t) => t.channel)).toEqual(["owner", "email"]);
  });

  it("keeps sessions apart and ignores empty content", async () => {
    const s = new MemoryStore();
    await recordContent(s, "a", "web", "  ", "fetch", 1);
    expect(await s.isUntrusted("a")).toBe(false);
    await recordContent(s, "a", "web", "hello", "fetch", 1);
    expect(await s.isUntrusted("b")).toBe(false);
  });
});

describe("MemoryStore", () => {
  it("drops the oldest texts past the per-session character cap", async () => {
    const s = new MemoryStore({ maxTextChars: 10 });
    await s.addText("s", "web", "aaaaaa");
    await s.addText("s", "web", "bbbbbb");
    expect((await s.texts("s")).map((t) => t.text)).toEqual(["bbbbbb"]);
  });

  it("consumes a nonce once", async () => {
    const s = new MemoryStore();
    expect(await s.consumeNonce("n1")).toBe(true);
    expect(await s.consumeNonce("n1")).toBe(false);
  });

  it("stores pending approvals and their status", async () => {
    const s = new MemoryStore();
    const p = { id: "apr_1", status: "pending" } as PendingApproval;
    await s.putPending(p);
    await s.setPendingStatus("apr_1", "refused");
    expect((await s.getPending("apr_1"))?.status).toBe("refused");
    expect(await s.getPending("nope")).toBeNull();
  });
});
