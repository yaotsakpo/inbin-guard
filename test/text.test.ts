import { describe, it, expect } from "vitest";
import { containsToken, decodedUrls, digitRuns, flattenToText, getPath, mask, normalizeText } from "../src/core/text.js";

describe("flattenToText", () => {
  it("keeps object keys next to values so a key like otp gives context", () => {
    expect(flattenToText({ otp: 482913, meta: { from: "a@x.io" } })).toBe("otp: 482913\nmeta: from: a@x.io");
  });
  it("flattens arrays and MCP content blocks", () => {
    expect(flattenToText({ content: [{ type: "text", text: "hello" }] })).toBe("content: type: text\ntext: hello");
  });
  it("returns empty text for null and undefined", () => {
    expect(flattenToText(null)).toBe("");
    expect(flattenToText(undefined)).toBe("");
  });
});

describe("normalizeText and containsToken", () => {
  it("lowercases, folds width and collapses spaces", () => {
    expect(normalizeText("  Pay   ＡＣＭＥ\nLtd ")).toBe("pay acme ltd");
  });
  it("matches whole tokens only", () => {
    expect(containsToken("pay 1200 to acme", "1200")).toBe(true);
    expect(containsToken("pay 12000 to acme", "1200")).toBe(false);
    expect(containsToken("send to sam@team.example now", "sam@team.example")).toBe(true);
  });
  it("treats regex characters in the needle literally", () => {
    expect(containsToken("price (usd) 5", "(usd)")).toBe(true);
    expect(containsToken("price usd 5", "(usd)")).toBe(false);
  });
});

describe("decodedUrls", () => {
  it("returns each URL percent-decoded, twice at most", () => {
    expect(decodedUrls("see https://x.io/?c=48%2029%2013 and https://y.io/a%252Fb")).toBe("https://x.io/?c=48 29 13\nhttps://y.io/a/b");
  });
  it("keeps a URL whose escapes are broken", () => {
    expect(decodedUrls("https://x.io/%E0%A4%A")).toBe("https://x.io/%E0%A4%A");
  });
});

describe("digitRuns", () => {
  it("joins digit groups split by spaces, dashes or dots, and keeps each group too", () => {
    const runs = digitRuns("code 482 913 2026");
    expect(runs.has("482913")).toBe(true);
    expect(runs.has("2026")).toBe(true);
    expect(runs.has("4829132026")).toBe(true);
  });
  it("finds a code typed one digit at a time", () => {
    expect(digitRuns("4-8-2-9-1-3").has("482913")).toBe(true);
  });
});

describe("getPath and mask", () => {
  it("reads dot paths and returns undefined for missing ones", () => {
    expect(getPath({ a: { b: "x" } }, "a.b")).toBe("x");
    expect(getPath({ a: 1 }, "a.b")).toBeUndefined();
  });
  it("never shows a code and shows only the end of other secrets", () => {
    expect(mask("code", "482913")).toBe("6-digit code");
    expect(mask("iban", "GB82WEST12345698765432")).toBe("******************5432");
    expect(mask("email", "sam@team.example")).toBe("s***@team.example");
    expect(mask("text", "acme ltd")).toBe('"acme ltd"');
  });
});
