import { describe, expect, it } from "vitest";
import { shannonEntropy } from "../src/index.js";

describe("shannonEntropy", () => {
  it("is 0 for empty and uniform strings", () => {
    expect(shannonEntropy("")).toBe(0);
    expect(shannonEntropy("aaaaaaaa")).toBe(0);
  });

  it("is log2(n) for n distinct characters", () => {
    expect(shannonEntropy("ab")).toBeCloseTo(1);
    expect(shannonEntropy("abcd")).toBeCloseTo(2);
    expect(shannonEntropy("0123456789abcdef")).toBeCloseTo(4);
  });

  it("counts Unicode code points, not UTF-16 units", () => {
    expect(shannonEntropy("😀😃")).toBeCloseTo(1);
  });
});
