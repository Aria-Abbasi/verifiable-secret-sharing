import { describe, expect, it } from "vitest";
import { VssError } from "vss-sdk";

import {
  decodeSecret,
  describeError,
  encodeSecretText,
  formatBytes,
  formatPercent,
  shortChecksum,
  toHex,
  truncateMiddle,
} from "./format";

describe("truncateMiddle", () => {
  it("keeps short values intact", () => {
    expect(truncateMiddle("abc")).toBe("abc");
  });

  it("elides the middle of long values", () => {
    const value = "1234567890abcdefghijklmnopqrstuvwxyz";
    const truncated = truncateMiddle(value, 6, 4);
    expect(truncated).toBe("123456...wxyz");
    expect(truncated.length).toBeLessThan(value.length);
  });
});

describe("format helpers", () => {
  it("formats byte sizes", () => {
    expect(formatBytes(12)).toBe("12 B");
    expect(formatBytes(2048)).toBe("2.0 KiB");
    expect(formatBytes(3 * 1024 * 1024)).toBe("3.00 MiB");
  });

  it("shortens checksums and formats percentages", () => {
    expect(shortChecksum("abcdef0123456789", 6)).toBe("abcdef");
    expect(formatPercent(3, 5)).toBe("60%");
    expect(formatPercent(0, 0)).toBe("0%");
  });
});

describe("secret encoding", () => {
  it("roundtrips UTF-8 text", () => {
    const bytes = encodeSecretText("threshold \u2713");
    const decoded = decodeSecret(bytes);
    expect(decoded.validUtf8).toBe(true);
    expect(decoded.text).toBe("threshold \u2713");
    expect(decoded.hex).toBe("7468726573686f6c6420e29c93");
  });

  it("reports invalid UTF-8 without throwing", () => {
    const decoded = decodeSecret(new Uint8Array([0xff, 0xfe, 0x00]));
    expect(decoded.validUtf8).toBe(false);
    expect(decoded.text).toBe("");
    expect(decoded.hex).toBe("fffe00");
  });

  it("encodes binary data to hex", () => {
    expect(toHex(new Uint8Array([0, 1, 255]))).toBe("0001ff");
  });
});

describe("describeError", () => {
  it("renders SDK errors with their code", () => {
    const message = describeError(new VssError("invalid_threshold", "too small", { threshold: 0 }));
    expect(message).toContain("invalid_threshold");
    expect(message).toContain("too small");
    expect(message).toContain("threshold");
  });

  it("renders plain errors and unknown values", () => {
    expect(describeError(new Error("boom"))).toBe("boom");
    expect(describeError("nope")).toBe("nope");
  });
});
