import { describe, expect, it } from "vitest";
import { formatSats, parseBtc } from "./amount";

describe("parseBtc", () => {
  it.each([
    ["1", 100_000_000],
    ["0.1", 10_000_000],
    ["0.00000001", 1],
    ["  0.0015 ", 150_000],
    ["21000000", 2_100_000_000_000_000],
    ["1.", 100_000_000],
  ])("%s -> %d sats", (input, sats) => {
    expect(parseBtc(input)).toBe(sats);
  });

  it.each(["", "-1", "0.000000001", "1e3", "1,5", "abc", ".5", "21000000.00000001"])(
    "rejects %j",
    (input) => {
      expect(() => parseBtc(input)).toThrow();
    },
  );

  it("does not drift like float arithmetic", () => {
    // 0.29 * 1e8 is 28999999.999999996 in floating point.
    expect(parseBtc("0.29")).toBe(29_000_000);
  });
});

describe("formatSats", () => {
  it.each([
    [0, "0.00000000"],
    [1, "0.00000001"],
    [150_000, "0.00150000"],
    [100_000_000, "1.00000000"],
    [-2_500, "-0.00002500"],
  ])("%d -> %s", (sats, text) => {
    expect(formatSats(sats)).toBe(text);
  });

  it("round-trips with parseBtc", () => {
    for (const sats of [1, 99, 123_456_789, 2_100_000_000_000_000]) {
      expect(parseBtc(formatSats(sats))).toBe(sats);
    }
  });

  it("refuses fractional sats", () => {
    expect(() => formatSats(1.5)).toThrow();
  });
});
