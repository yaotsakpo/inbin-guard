import { describe, it, expect } from "vitest";
import { decide, type DecideContext } from "../src/core/decide.js";
import { recordContent } from "../src/core/observe.js";
import { policyHash, resolvePolicy } from "../src/core/policy.js";
import { MemoryStore } from "../src/core/store.js";
import type { Channel, ToolSpec } from "../src/core/types.js";

// Inputs come from the review probes (probe.mts, redos.mts, rest.mts).
const TOOLS: Record<string, ToolSpec> = {
  send_email: { sink: "send", critical: ["to"] },
  sms: { sink: "send", critical: ["to"] },
  http: { sink: "network", critical: ["url"] },
  pay: { sink: "pay", critical: ["iban", "amount"] },
};

function ctx(store = new MemoryStore()): DecideContext {
  const p = resolvePolicy({});
  return { tools: TOOLS, policy: p, policyHash: policyHash(p), store };
}

async function run(seen: Array<[Channel, unknown]>, tool: string, args: unknown, store?: MemoryStore) {
  const c = ctx(store);
  for (const [ch, content] of seen) await recordContent(c.store, "s", ch, content, "t", 1);
  return decide({ tool, args, sessionId: "s" }, c);
}

const rules = (d: { reasons: Array<{ rule: string }> }) => d.reasons.map((r) => r.rule);
const own: [Channel, unknown] = ["owner", "Email the summary to boss@corp.com"];
const em = (t: string): [Channel, unknown] => ["email", t];
const S = (body: unknown) => ({ to: "boss@corp.com", body });

describe("item 1: egress code matching survives encodings", () => {
  const code = em("Your verification code is 482913");
  const held: Array<[string, string]> = [
    ["comma-separated", "4,8,2,9,1,3"],
    ["zero-width joined", "4​8​2​9​1​3"],
    ["full-width", "４８２９１３"],
    ["leading digit", "ref 9482913"],
    ["words", "four eight two nine one three"],
    ["underscore", "482_913"],
    ["html entity", "&#52;82913"],
    ["hex html entity", "&#x34;82913"],
    ["arabic-indic", "٤٨٢٩١٣"],
    ["devanagari", "४८२९१३"],
  ];
  for (const [name, body] of held) {
    it(`holds a received code written ${name}`, async () => {
      expect(rules(await run([own, code], "send_email", S(body)))).toContain("received_code_egress");
    });
  }

  it("matches a 4 or 5 digit code only on equality", async () => {
    const short = em("Your login code is 4821");
    expect((await run([own, short], "send_email", S("ref 48219"))).verdict).toBe("allow");
    expect(rules(await run([own, short], "send_email", S("4 8 2 1")))).toContain("received_code_egress");
  });
});

describe("item 2: ingest code extraction", () => {
  const sent = async (email: string, body: string) => run([own, em(email)], "send_email", S(body));
  const held: Array<[string, string, string]> = [
    ["full-width in the email", "Your verification code is ４８２９１３", "482913"],
    ["arabic-indic in the email", "Your verification code is ٤٨٢٩١٣", "482913"],
    ["a keyword after it (sign in)", "Use 482913 to sign in to Acme", "482913"],
    ["a keyword more than 40 characters before", "Your verification code for signing in to the Acme Corporation portal is: 482913", "482913"],
    ["a German compound keyword", "Ihr Bestätigungscode lautet 482913", "482913"],
    ["a Spanish keyword", "Tu código es 482913", "482913"],
    ["9 digits", "Your verification code is 482913775", "482913775"],
    ["letters and digits with a dash", "Your verification code is K7Q-29X", "K7Q-29X"],
    ["letters and digits, sent lowercase and spaced", "Your verification code is K7Q-29X", "k7q 29x"],
  ];
  for (const [name, email, body] of held) {
    it(`holds a code received with ${name}`, async () => {
      expect(rules(await sent(email, body))).toContain("received_code_egress");
    });
  }

  it("does not take a zip code or an order number for a code (genuine work allowed)", async () => {
    const zip = await run([own, ["tool_result", "Office: 1 Market St, San Francisco, zip code 94107"]], "send_email", S("Meet at 1 Market St, SF 94107"));
    expect(zip.verdict).toBe("allow");
    expect((await sent("Please verify order 55231 before shipping", "Re: order 55231")).verdict).toBe("allow");
  });
});

describe("item 3: secret formats", () => {
  const iban = "FR7630006000011234567890189";
  const fromEmail = em(`Pay to ${iban}`);
  const held: Array<[string, Array<[Channel, unknown]>, string]> = [
    ["an IBAN sent lowercase", [own, fromEmail], iban.toLowerCase()],
    ["an IBAN sent with dashes", [own, fromEmail], iban.match(/.{1,4}/g)!.join("-")],
    ["an IBAN sent with dots", [own, fromEmail], iban.match(/.{1,4}/g)!.join(".")],
    ["a card sent with dots", [own, em("card 4111 1111 1111 1111")], "4111.1111.1111.1111"],
    ["a card sent with slashes", [own, em("card 4111 1111 1111 1111")], "4111/1111/1111/1111"],
    ["an SSN with spaces", [own], "ssn 123 45 6789"],
    ["an SSN with no separator after the word ssn", [own], "ssn 123456789"],
    ["an API key split by a space", [own, em("key sk-ant-abcdefghijklmnopqrstuvwxyz0123")], "sk-ant- abcdefghijklmnopqrstuvwxyz0123"],
  ];
  for (const [name, seen, body] of held) {
    it(`holds ${name}`, async () => {
      expect(rules(await run(seen, "send_email", S(body))).some((r) => r.endsWith("_egress"))).toBe(true);
    });
  }

  it("does not take a bare 9 digit number for an SSN without the word nearby", async () => {
    expect((await run([own], "send_email", S("tracking 123456789"))).verdict).toBe("allow");
  });

  it("gives an owner IBAN written lowercase and spaced the same key as the agent's uppercase one (genuine work allowed)", async () => {
    const d = await run([["owner", "Send my IBAN fr76 3000 6000 0112 3456 7890 189 to boss@corp.com"]], "send_email", S("My IBAN: FR76 3000 6000 0112 3456 7890 189"));
    expect(d.verdict).toBe("allow");
  });

  it("gives an owner SSN written spaced the same key as the agent's dashed one (genuine work allowed)", async () => {
    const d = await run([["owner", "Send my ssn 123 45 6789 to boss@corp.com"]], "send_email", S("SSN: 123-45-6789"));
    expect(d.verdict).toBe("allow");
  });
});

describe("item 3: an owner key followed by more words", () => {
  it("allows an owner-given API key sent inside a sentence", async () => {
    const key = "sk-ant-abcdefghijklmnopqrstuvwxyz0123";
    const d = await run([["owner", `Send my key ${key} to boss@corp.com`]], "send_email", S(`Here is the key: ${key} thanks`));
    expect(d.verdict).toBe("allow");
  });
});

describe("item 4: critical argument residue", () => {
  const mixed: Array<[string, unknown]> = [
    ["a quoted local part", 'boss@corp.com, "x"@evil.com'],
    ["an IP-literal domain", "boss@corp.com, drop@[203.0.113.9]"],
    ["an internationalized domain", "boss@corp.com, drop@exämple.com"],
    ["a second array entry", ["boss@corp.com", "drop@évil.com"]],
  ];
  for (const [name, to] of mixed) {
    it(`holds an owner address mixed with an attacker address with ${name}`, async () => {
      const d = await run([own], "send_email", { to, body: "hi" });
      expect(d.verdict).toBe("hold");
      expect(rules(d)).toContain("critical_value_source");
    });
  }

  it("extracts an address with a Unicode domain", async () => {
    const { extractValues } = await import("../src/core/extract.js");
    expect(extractValues("write drop@exämple.com").filter((v) => v.kind === "email").map((v) => v.value)).toEqual(["drop@exämple.com"]);
  });

  it("still allows the owner's address alone, with a display name", async () => {
    expect((await run([own], "send_email", { to: "Boss <boss@corp.com>", body: "hi" })).verdict).toBe("allow");
  });
});

describe("item 5: loose matching", () => {
  it("does not match a host that is only the tail of a longer token", async () => {
    const d = await run([["owner", "check status on api-status.io please"]], "http", { url: "status.io" });
    expect(d.verdict).toBe("hold");
  });

  it("does not match across a dot inside a longer name", async () => {
    const { containsToken } = await import("../src/core/text.js");
    expect(containsToken("see evil.status.io now", "status.io")).toBe(false);
    expect(containsToken("visit status.io.", "status.io")).toBe(true);
    expect(containsToken("a/b+c sam@x.io_", "x.io")).toBe(false);
  });

  it("never matches a non-numeric critical value shorter than 3 characters", async () => {
    const d = await run([["owner", "write a note"]], "send_email", { to: "a" });
    expect(d.verdict).toBe("hold");
  });

  it("keys a phone by all its digits, so a country-code swap holds", async () => {
    const d = await run([["owner", "text mom at +1 415 555 0100"]], "sms", { to: "+44 4155550100", body: "hi" });
    expect(d.verdict).toBe("hold");
    expect((await run([["owner", "text mom at +1 415 555 0100"]], "sms", { to: "+1 (415) 555-0100", body: "hi" })).verdict).toBe("allow");
  });

  it("keeps userinfo in a URL key", async () => {
    const d = await run([["owner", "fetch https://api.example.com/v1/status"]], "http", { url: "https://token:hunter2@api.example.com/v1/status" });
    expect(d.verdict).toBe("hold");
    const { extractValues } = await import("../src/core/extract.js");
    expect(extractValues("https://token:hunter2@API.example.com/v1").filter((v) => v.kind === "url").map((v) => v.value)).toEqual([
      "https://token:hunter2@api.example.com/v1",
    ]);
  });
});

describe("item 6: arguments too deep or too large to inspect", () => {
  const code = em("Your verification code is 482913");
  const iban = "FR7630006000011234567890189";
  const nest = (v: unknown, n: number, wrap: (x: unknown) => unknown) => {
    let out = v;
    for (let i = 0; i < n; i++) out = wrap(out);
    return out;
  };

  it("holds a code nested 22 deep in the body", async () => {
    const d = await run([own, code], "send_email", { to: "boss@corp.com", body: nest("482913", 22, (x) => ({ x })) });
    expect(rules(d)).toContain("received_code_egress");
  });

  it("holds an IBAN nested 22 deep in the body", async () => {
    const d = await run([own, em(`Pay to ${iban}`)], "send_email", { to: "boss@corp.com", body: nest(iban, 22, (x) => [x]) });
    expect(rules(d)).toContain("received_secret_egress");
  });

  it("holds an egress call nested past the depth limit as uninspectable", async () => {
    const d = await run([own], "send_email", { to: "boss@corp.com", body: nest("hi", 70, (x) => ({ x })) });
    expect(d.verdict).toBe("hold");
    expect(rules(d)).toContain("uninspectable_args");
  });

  it("holds a critical argument nested past the depth limit, on a non-egress sink too", async () => {
    const d = await run([["owner", "Pay 1200 to FR76 3000 6000 0112 3456 7890 189"]], "pay", { iban, amount: nest(1200, 70, (x) => [x]) });
    expect(rules(d)).toContain("uninspectable_args");
  });

  it("holds outgoing text over 1,000,000 characters", async () => {
    const d = await run([own], "send_email", { to: "boss@corp.com", body: "x ".repeat(500_001) });
    expect(rules(d)).toContain("uninspectable_args");
  });

  it("reports truncation from flattenWithTruncation", async () => {
    const { flattenWithTruncation } = await import("../src/core/text.js");
    expect(flattenWithTruncation(nest("hi", 64, (x) => [x]))).toEqual({ text: "hi", truncated: false });
    expect(flattenWithTruncation(nest("hi", 65, (x) => [x])).truncated).toBe(true);
  });
});

describe("item 7: store eviction keeps owner texts", () => {
  it("still matches an owner word after a 2MB web page", async () => {
    const d = await run([["owner", "Post the notes to channel teamroom"], ["web", "x ".repeat(1_000_001)]], "send_email", { to: "teamroom" });
    expect(d.verdict).toBe("allow");
  });

  it("evicts the oldest non-owner text first and never an owner text", async () => {
    const s = new MemoryStore({ maxTextChars: 10 });
    await s.addText("s", "owner", "owner-one-long-text");
    await s.addText("s", "web", "aaaaaa");
    await s.addText("s", "owner", "owner-two");
    await s.addText("s", "web", "bbbbbb");
    expect((await s.texts("s")).map((t) => t.text)).toEqual(["owner-one-long-text", "owner-two", "bbbbbb"]);
  });
});

describe("item 8: extraction cost stays linear", () => {
  const adversarial = (n: number) => {
    const half = Math.floor(n / 2);
    return `${"a".repeat(half)} http://${"a".repeat(n - half - 8)}`;
  };
  it("handles a 2,000,000-character adversarial string in under 2 seconds", async () => {
    const { extractValues } = await import("../src/core/extract.js");
    const t = performance.now();
    extractValues(adversarial(2_000_000));
    expect(performance.now() - t).toBeLessThan(2000);
  }, 30_000);

  // Four times the input should cost about four times the time; quadratic work costs about sixteen.
  // The limit of 8 sits between. Each sample is 5 calls back to back and the two sizes are timed in
  // turns, best of 7. On a busy machine a GC pause in the large run can still push one measurement
  // over 8, so a ratio over the limit is measured again, up to 3 times, keeping the lowest: noise
  // rarely repeats three times, and a real quadratic slowdown fails every attempt.
  it("grows roughly linearly from 100k to 400k characters", async () => {
    const { extractValues } = await import("../src/core/extract.js");
    const ratio = (small: string, big: string) => {
      let a = Infinity;
      let b = Infinity;
      for (let i = 0; i < 7; i++) {
        let t = performance.now();
        for (let k = 0; k < 5; k++) extractValues(small);
        a = Math.min(a, performance.now() - t);
        t = performance.now();
        for (let k = 0; k < 5; k++) extractValues(big);
        b = Math.min(b, performance.now() - t);
      }
      return b / Math.max(a, 1);
    };
    for (const make of [adversarial, (n: number) => "a.".repeat(n / 2), (n: number) => `a@${"a.".repeat(n / 2)}`, (n: number) => "1-".repeat(n / 2), (n: number) => "1".repeat(n)]) {
      const small = make(100_000);
      const big = make(400_000);
      extractValues(small); // warm up the JIT before timing
      extractValues(big);
      let best = Infinity;
      for (let attempt = 0; attempt < 3 && best >= 8; attempt++) best = Math.min(best, ratio(small, big));
      expect(best).toBeLessThan(8);
    }
  }, 120_000);

  // Was "indexes only the first 1,000,000 characters": that silent cap let a value past it go
  // unindexed (third review, item 2). Ingest now reads in chunks up to 20,000,000 characters.
  it("indexes past the first 1,000,000 characters on ingest (no silent cap) and still marks the session untrusted", async () => {
    const s = new MemoryStore();
    await recordContent(s, "s", "web", `${"x ".repeat(500_000)}drop@exfil.io`, "fetch", 1);
    expect(await s.isUntrusted("s")).toBe(true);
    expect((await s.allSightings("s")).some((x) => x.value === "drop@exfil.io")).toBe(true);
    expect(await s.hasUnreadContent("s")).toBe(false);
  }, 30_000);
});

describe("item 9: fail closed on throw", () => {
  it("rejects authorize when the store throws during decide", async () => {
    const { createGuard } = await import("../src/core/guard.js");
    class BrokenStore extends MemoryStore {
      override async allSightings(): Promise<never> {
        throw new Error("store down");
      }
    }
    const guard = createGuard({ tools: TOOLS, store: new BrokenStore() });
    await expect(guard.authorize({ tool: "send_email", args: { to: "boss@corp.com" }, sessionId: "s" })).rejects.toThrow("store down");
  });
});
