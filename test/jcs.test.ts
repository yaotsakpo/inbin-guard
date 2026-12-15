import { describe, it, expect } from "vitest";
import { canonicalize, sha256Hex } from "../src/core/jcs.js";

describe("canonicalize", () => {
  it("sorts object keys at every depth and drops undefined members", () => {
    expect(canonicalize({ b: 1, a: { d: true, c: null }, z: undefined })).toBe('{"a":{"c":null,"d":true},"b":1}');
  });

  it("keeps array order and turns undefined array items into null", () => {
    expect(canonicalize([3, undefined, "x"])).toBe('[3,null,"x"]');
  });

  it("writes numbers the way JSON.stringify does, -0 as 0", () => {
    expect(canonicalize({ n: -0, f: 1.5, e: 1e21 })).toBe('{"e":1e+21,"f":1.5,"n":0}');
  });

  it("refuses non-finite numbers and functions", () => {
    expect(() => canonicalize({ n: Infinity })).toThrow(TypeError);
    expect(() => canonicalize({ f: () => 1 })).toThrow(TypeError);
  });

  it("gives the same text for the same value built in a different key order", () => {
    expect(canonicalize({ to: "a@x.io", body: "hi" })).toBe(canonicalize({ body: "hi", to: "a@x.io" }));
  });
});

describe("sha256Hex", () => {
  it("hashes UTF-8 text", () => {
    expect(sha256Hex("abc")).toBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  });
});
