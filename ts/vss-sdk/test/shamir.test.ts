import { describe, expect, it } from "vitest";

import {
  bytesToHex,
  combineInt,
  combineSecret,
  encodeSecret,
  getGroup,
  hexToBytes,
  interpolateAt,
  isVssError,
  lagrangeCoefficients,
  parseSplit,
  splitSecret,
  verifyShares,
} from "../src/index.js";
import type { Share } from "../src/index.js";
import { expectVssError, loadFixture, type InteropFixture } from "./helpers.js";

const fixtures = loadFixture<InteropFixture>("interop.json");

function sharesOf(values: ReadonlyArray<readonly [number, bigint]>): Share[] {
  return values.map(([index, value]) => ({ index, value }));
}

describe("python-generated split payloads", () => {
  for (const vector of fixtures.splits) {
    it("reconstructs and verifies " + vector.name, () => {
      const parsed = parseSplit(vector.payload);
      const secret = combineSecret(parsed.shares.slice(0, vector.threshold), {
        group: parsed.group,
        minimum: vector.threshold,
        expectedLength: vector.secretLength,
      });
      expect(bytesToHex(secret)).toBe(vector.secretHex);
      const results = verifyShares(parsed.shares, parsed.commitments, parsed.group, vector.threshold);
      expect(results.every((result) => result.ok)).toBe(true);
      expect(parsed.shares.map((share) => share.index)).toEqual(
        Array.from({ length: vector.total }, (_, position) => position + 1),
      );
    });
  }
});

describe("threshold behaviour", () => {
  it("roundtrips every 1 <= t <= n <= 5", () => {
    for (let total = 1; total <= 5; total += 1) {
      for (let threshold = 1; threshold <= total; threshold += 1) {
        const secret = new TextEncoder().encode("t=" + threshold + ",n=" + total);
        const result = splitSecret(secret, threshold, total, { group: "demo-256" });
        const combined = combineSecret(result.shares.slice(0, threshold), {
          group: result.group,
          minimum: threshold,
          expectedLength: secret.length,
        });
        expect(bytesToHex(combined)).toBe(bytesToHex(secret));
        expect(combineInt(result.shares.slice(0, threshold), result.group)).toBe(
          encodeSecret(secret, result.group),
        );
      }
    }
  });

  it("does not reveal the secret from t-1 shares", () => {
    const vector = fixtures.splits.find((candidate) => candidate.threshold >= 3);
    expect(vector).toBeDefined();
    if (vector === undefined) {
      return;
    }
    const parsed = parseSplit(vector.payload);
    const group = parsed.group;
    const partial = parsed.shares.slice(0, vector.threshold - 1);
    const secretValue = encodeSecret(hexToBytes(vector.secretHex), group);
    expect(combineInt(partial, group)).not.toBe(secretValue);
    let leaked = false;
    try {
      const candidate = combineSecret(partial, {
        group,
        minimum: vector.threshold - 1,
        expectedLength: vector.secretLength,
      });
      leaked = bytesToHex(candidate) === vector.secretHex;
    } catch (error) {
      expect(isVssError(error)).toBe(true);
    }
    expect(leaked).toBe(false);
  });
});

describe("edge cases", () => {
  it("handles empty secrets", () => {
    const result = splitSecret(new Uint8Array(0), 2, 3, { group: "demo-256" });
    const combined = combineSecret(result.shares.slice(0, 2), {
      group: result.group,
      minimum: 2,
      expectedLength: 0,
    });
    expect(combined.length).toBe(0);
  });

  it("handles 1-of-1 sharing", () => {
    const secret = new TextEncoder().encode("single");
    const result = splitSecret(secret, 1, 1, { group: "demo-256" });
    expect(result.shares.length).toBe(1);
    expect(bytesToHex(combineSecret(result.shares, { group: result.group }))).toBe(
      bytesToHex(secret),
    );
  });

  it("fills the group capacity exactly", () => {
    const group = getGroup("demo-256");
    const secret = new Uint8Array(group.maxSecretBytes).fill(0xab);
    const result = splitSecret(secret, 3, 5, { group });
    const combined = combineSecret(result.shares.slice(0, 3), {
      group,
      minimum: 3,
      expectedLength: secret.length,
    });
    expect(bytesToHex(combined)).toBe(bytesToHex(secret));
  });

  it("interpolates at arbitrary points", () => {
    const vector = fixtures.splits[0];
    expect(vector).toBeDefined();
    if (vector === undefined) {
      return;
    }
    const parsed = parseSplit(vector.payload);
    const encoded = encodeSecret(hexToBytes(vector.secretHex), parsed.group);
    expect(interpolateAt(parsed.shares, 0n, parsed.group)).toBe(encoded);
    const target = parsed.shares[parsed.threshold];
    expect(target).toBeDefined();
    if (target !== undefined) {
      expect(interpolateAt(parsed.shares.slice(0, parsed.threshold), BigInt(target.index), parsed.group)).toBe(target.value);
    }
    const basis = lagrangeCoefficients(
      parsed.shares.slice(0, parsed.threshold).map((share) => share.index),
      parsed.group.q,
    );
    expect(basis.length).toBe(parsed.threshold);
    expect(basis.every((coefficient) => coefficient > 0n && coefficient < parsed.group.q)).toBe(true);
  });
});

describe("validation errors", () => {
  const secret = new TextEncoder().encode("validation");

  it("rejects bad parameters", () => {
    expectVssError(() => splitSecret(secret, 0, 3, { group: "demo-256" }), "invalid_threshold");
    expectVssError(() => splitSecret(secret, 4, 3, { group: "demo-256" }), "invalid_threshold");
    expectVssError(() => splitSecret(secret, 2, 0, { group: "demo-256" }), "invalid_total");
    expectVssError(() => splitSecret(secret, 2, 256, { group: "demo-256" }), "invalid_total");
    expectVssError(() => splitSecret("nope" as unknown as Uint8Array, 2, 3), "invalid_payload");
    expectVssError(
      () => splitSecret(new Uint8Array(28), 2, 3, { group: "demo-256" }),
      "secret_too_large",
    );
  });

  it("rejects mismatched explicit coefficients", () => {
    expectVssError(
      () => splitSecret(secret, 2, 3, { group: "demo-256", coefficients: [1n] }),
      "invalid_threshold",
    );
    expectVssError(
      () => splitSecret(secret, 2, 3, { group: "demo-256", coefficients: [1n, 2n] }),
      "invalid_field_element",
    );
  });

  it("rejects invalid share sets", () => {
    expectVssError(() => combineInt([]), "insufficient_shares");
    expectVssError(() => combineInt(sharesOf([[0, 1n]])), "invalid_share_index");
    expectVssError(() => combineInt(sharesOf([[256, 1n]])), "invalid_share_index");
    expectVssError(() => combineInt(sharesOf([[1, 1n], [1, 2n]])), "duplicate_share_index");
    const group = getGroup("demo-256");
    expectVssError(() => combineInt(sharesOf([[1, group.q]]), group), "share_out_of_range");
  });

  it("rejects forged group parameters", () => {
    const canonical = getGroup("demo-256");
    const forged = { ...canonical, p: canonical.p + 2n };
    expectVssError(
      () => splitSecret(new Uint8Array([1, 2, 3]), 2, 3, { group: forged }),
      "invalid_field_element",
    );
  });

  it("rejects insufficient shares for a threshold", () => {
    const result = splitSecret(secret, 3, 5, { group: "demo-256" });
    expectVssError(
      () => combineSecret(result.shares.slice(0, 2), { group: result.group, minimum: 3 }),
      "insufficient_shares",
    );
  });
});