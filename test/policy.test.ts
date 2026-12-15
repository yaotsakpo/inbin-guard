import { describe, it, expect } from "vitest";
import { DEFAULT_POLICY, policyHash, resolvePolicy } from "../src/core/policy.js";

describe("resolvePolicy", () => {
  it("returns the defaults when given nothing", () => {
    expect(resolvePolicy()).toEqual(DEFAULT_POLICY);
    expect(DEFAULT_POLICY.allowedSources.send).toEqual(["owner", "verified_sender"]);
    expect(DEFAULT_POLICY.allowedSources.pay).toEqual(["owner"]);
  });

  it("merges allowedSources per sink class and replaces lists", () => {
    const p = resolvePolicy({ allowedSources: { send: ["owner", "verified_sender", "email"] }, deny: ["drop_db"] });
    expect(p.allowedSources.send).toEqual(["owner", "verified_sender", "email"]);
    expect(p.allowedSources.pay).toEqual(["owner"]);
    expect(p.deny).toEqual(["drop_db"]);
  });

  it("refuses unknown channels and sink classes", () => {
    expect(() => resolvePolicy({ allowedSources: { send: ["boss" as never] } })).toThrow(/unknown channel/);
    expect(() => resolvePolicy({ contextRuleClasses: ["teleport" as never] })).toThrow(/unknown sink class/);
  });
});

describe("policyHash", () => {
  it("is stable for equal policies and changes when the policy changes", () => {
    expect(policyHash(resolvePolicy())).toBe(policyHash(resolvePolicy({})));
    expect(policyHash(resolvePolicy({ deny: ["x"] }))).not.toBe(policyHash(resolvePolicy()));
  });
});
