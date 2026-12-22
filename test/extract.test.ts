import { describe, it, expect } from "vitest";
import { extractValues, isValidIban, valueKey } from "../src/core/extract.js";

const kinds = (text: string, kind: string) => extractValues(text).filter((v) => v.kind === kind).map((v) => v.value);

describe("extractValues", () => {
  it("finds emails, lowercased", () => {
    expect(kinds("Write to Sam@Team.Example today", "email")).toEqual(["sam@team.example"]);
  });

  it("finds URLs, host lowercased, trailing punctuation dropped", () => {
    expect(kinds("Go to https://Blog.Example/Post?id=7.", "url")).toEqual(["https://blog.example/Post?id=7"]);
  });

  it("finds emails inside encoded links", () => {
    expect(kinds("https://x.io/?to=drop%40exfil.io", "email")).toEqual(["drop@exfil.io"]);
  });

  it("finds an IBAN written with spaces, checks mod 97 and the country length", () => {
    expect(kinds("New details: GB82 WEST 1234 5698 7654 32 please", "iban")).toEqual(["GB82WEST12345698765432"]);
    expect(kinds("GB83 WEST 1234 5698 7654 32", "iban")).toEqual([]);
    expect(isValidIban("DE89370400440532013000")).toBe(true);
  });

  it("finds card numbers that pass Luhn only", () => {
    expect(kinds("card 4111 1111 1111 1111", "card")).toEqual(["4111111111111111"]);
    expect(kinds("card 4111 1111 1111 1112", "card")).toEqual([]);
  });

  it("finds dashed US SSNs outside the invalid ranges", () => {
    expect(kinds("SSN 123-45-6789", "ssn")).toEqual(["123456789"]);
    expect(kinds("SSN 000-45-6789 or 666-12-3456 or 123-00-6789", "ssn")).toEqual([]);
  });

  it("finds API keys by known prefixes", () => {
    const gh = `ghp_${"a".repeat(36)}`;
    expect(kinds(`token ${gh} and AKIAIOSFODNN7EXAMPLE`, "apikey").sort()).toEqual(["AKIAIOSFODNN7EXAMPLE", gh].sort());
    expect(kinds("sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123", "apikey")).toEqual(["sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123"]);
  });

  it("finds codes only near a code word, and not years", () => {
    expect(kinds("Your verification code is 482913.", "code")).toEqual(["482913"]);
    expect(kinds("482 913 is your login code", "code")).toEqual(["482913"]);
    expect(kinds("otp: 4821", "code")).toEqual(["4821"]);
    expect(kinds("Meeting moved to 2026, call 555 1234", "code")).toEqual([]);
    expect(kinds("Your code arrives in 2026", "code")).toEqual([]);
  });

  it("keys phones by all their digits, country code kept", () => {
    expect(kinds("Call +1 (415) 555-0123", "phone")).toEqual(["14155550123"]);
  });

  it("returns each value once", () => {
    expect(kinds("a@x.io a@x.io A@X.IO", "email")).toEqual(["a@x.io"]);
  });

  it("reads a spaced IBAN as one value, not also as a phone made of its digit groups", () => {
    const found = extractValues("pay to GB82 WEST 1234 5698 7654 32").map((v) => v.kind);
    expect(found).toEqual(["iban"]);
    expect(found).not.toContain("phone");
  });

  it("keeps a code even when its digits appear inside a secret in the same text", () => {
    // 549876 is a distinct login code; it must survive even if those digits recur in a card/IBAN.
    expect(kinds("login code 549876, iban GB82 WEST 5498 7612 3456 78", "code")).toContain("549876");
  });
});

describe("valueKey", () => {
  it("joins kind and value", () => {
    expect(valueKey({ kind: "code", value: "482913" })).toBe("code:482913");
  });
});
