import { describe, expect, it } from "vitest";

import {
  ErrorCodes,
  bytesToHex,
  combineSecret,
  getGroup,
  hexToBytes,
  isVssError,
  modPow,
  parseSplit,
  serializeSplit,
  splitSecret,
  verifyShares,
} from "../src/index.js";
import {
  loadFixture,
  type InteropFixture,
  type TsSplitFixture,
} from "./helpers.js";

const fixtures = loadFixture<InteropFixture>("interop.json");

describe("python -> typescript", () => {
  for (const vector of fixtures.splits) {
    it("reproduces python shares, commitments and canonical bytes: " + vector.name, () => {
      const secret = hexToBytes(vector.secretHex);
      const coefficients = vector.coefficients.map((value) => BigInt(value));
      const result = splitSecret(secret, vector.threshold, vector.total, {
        group: vector.group,
        coefficients,
      });
      expect(result.commitments.map((value) => value.toString())).toEqual([...vector.commitments]);
      expect(result.shares.map((share) => share.value.toString())).toEqual(
        vector.shares.map((share) => share.value),
      );
      expect(serializeSplit(result)).toBe(vector.payload);
      const combined = combineSecret(result.shares.slice(0, vector.threshold), {
        group: result.group,
        minimum: vector.threshold,
        expectedLength: vector.secretLength,
      });
      expect(bytesToHex(combined)).toBe(vector.secretHex);
    });
  }
});

describe("typescript -> python", () => {
  const emitted = loadFixture<TsSplitFixture>("ts-split.json");

  it("verifies and combines the payload emitted from TypeScript", () => {
    const parsed = parseSplit(emitted.payload);
    expect(parsed.checksum).toBe(emitted.checksum);
    expect(parsed.group.name).toBe(emitted.group);
    expect(parsed.threshold).toBe(emitted.threshold);
    expect(parsed.total).toBe(emitted.total);
    expect(parsed.commitments.map((value) => value.toString())).toEqual([...emitted.commitments]);
    const results = verifyShares(parsed.shares, parsed.commitments, parsed.group, parsed.threshold);
    expect(results.every((result) => result.ok)).toBe(true);
    const secret = combineSecret(parsed.shares.slice(0, parsed.threshold), {
      group: parsed.group,
      minimum: parsed.threshold,
      expectedLength: parsed.secretLength,
    });
    expect(bytesToHex(secret)).toBe(emitted.secretHex);
  });

  it("re-serializes the TypeScript payload byte for byte", () => {
    const parsed = parseSplit(emitted.payload);
    expect(serializeSplit(parsed)).toBe(emitted.payload);
  });
});

describe("cross-language invariants", () => {
  it("uses a generator of the documented order", () => {
    const group = getGroup("demo-256");
    expect(modPow(group.g, group.q, group.p)).toBe(1n);
    expect(modPow(group.g, group.q - 1n, group.p)).not.toBe(1n);
  });

  it("exposes every stable error code used by the fixtures", () => {
    const codes = new Set<string>(Object.values(ErrorCodes));
    for (const expected of fixtures.expectedErrorCodes) {
      expect(codes.has(expected)).toBe(true);
    }
  });

  it("rejects out-of-range shares before verification", () => {
    const vector = fixtures.splits[0];
    if (vector === undefined) {
      return;
    }
    const parsed = parseSplit(vector.payload);
    const group = parsed.group;
    try {
      combineSecret([{ index: 1, value: group.q }], { group });
      throw new Error("expected a VssError");
    } catch (error) {
      expect(isVssError(error)).toBe(true);
      if (isVssError(error)) {
        expect(error.code).toBe("share_out_of_range");
      }
    }
  });
});

function modPowFromFixture(vector: { base: string; exponent: string; modulus: string }): string {
  const result = BigInt(vector.base) ** BigInt(vector.exponent);
  return (result % BigInt(vector.modulus)).toString();
}