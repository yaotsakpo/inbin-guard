import { describe, it, expect } from "vitest";
import { VERSION } from "../src/index.js";

describe("package", () => {
  it("loads", () => {
    expect(VERSION).toBe("0.0.1");
  });
});
