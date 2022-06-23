import { describe, expect, it } from "vitest";

import {
  batchVerify,
  commit,
  encodeSecret,
  findFaultyShares,
  getGroup,
  hexToBytes,
  parseSplit,
  reconstructVerified,
  splitSecret,
  validateCommitments,
  verifyShare,
  verifyShares,
} from "../src/index.js";
import { expectVssError, loadFixture, type InteropFixture } from "./helpers.js";

const fixtures = loadFixture<InteropFixture>("interop.json");

describe("commitments", () => {
  it("matches the Python known-answer vectors", () => {
    for (const vector of fixtures.vectors.commitments) {
      const commitments = commit(vector.coefficients.map((value) => BigInt(value)), vector.group);
      expect(commitments.map((value) => value.toString())).toEqual([...vector.commitments]);
    }
  });

  it("computes C_k = g^{a_k} mod p", () => {
    const group = getGroup("demo-256");
    const commitments = commit([0n, 1n, 2n], group);
    expect(commitments[0]).toBe(1n);
    expect(commitments[1]).toBe(group.g);
    expect(commitments[2]).toBe((group.g * group.g) % group.p);
  });

  it("rejects invalid commitments", () => {
    const group = getGroup("demo-256");
    expectVssError(() => validateCommitments([], group), "invalid_payload");
    expectVssError(() => validateCommitments([1n, 2n], group, 3), "commitment_mismatch");
    expectVssError(() => validateCommitments([group.p - 1n], group), "invalid_field_element");
    expectVssError(() => validateCommitments([0n], group), "invalid_field_element");
  });
});

describe("share verification", () => {
  it("accepts every honest share from the fixtures", () => {
    for (const vector of fixtures.splits) {
      const parsed = parseSplit(vector.payload);
      for (const share of parsed.shares) {
        const result = verifyShare(share, parsed.commitments, parsed.group, parsed.threshold);
        expect(result.ok).toBe(true);
        expect(result.reason).toBeNull();
      }
    }
  });

  it("rejects a single flipped bit", () => {
    const vector = fixtures.splits[0];
    expect(vector).toBeDefined();
    if (vector === undefined) {
      return;
    }
    const parsed = parseSplit(vector.payload);
    const share = parsed.shares[1];
    expect(share).toBeDefined();
    if (share === undefined) {
      return;
    }
    const corrupted = { index: share.index, value: share.value ^ 1n };
    const result = verifyShare(corrupted, parsed.commitments, parsed.group, parsed.threshold);
    expect(result.ok).toBe(false);
    expect(result.reason).toBe("share_verification_failed");
    const mixed = parsed.shares.map((candidate, position) => (position === 1 ? corrupted : candidate));
    expect(findFaultyShares(mixed, parsed.commitments, parsed.group, parsed.threshold)).toEqual([share.index]);
  });

  it("rejects a share bound to the wrong index", () => {
    const vector = fixtures.splits[0];
    expect(vector).toBeDefined();
    if (vector === undefined) {
      return;
    }
    const parsed = parseSplit(vector.payload);
    const first = parsed.shares[0];
    expect(first).toBeDefined();
    if (first === undefined) {
      return;
    }
    const mislabelled = { index: 2, value: first.value };
    expect(verifyShare(mislabelled, parsed.commitments, parsed.group).ok).toBe(false);
  });

  it("rejects shares against a tampered commitment", () => {
    const group = getGroup("demo-256");
    const secret = new TextEncoder().encode("tamper");
    const encoded = encodeSecret(secret, group);
    const result = splitSecret(secret, 3, 5, {
      group,
      coefficients: [encoded, 2n, 3n],
    });
    const tampered = commit([encoded, 2n, 4n], group);
    expect(verifyShares(result.shares, tampered, group, 3).every((item) => !item.ok)).toBe(true);
  });

  it("verifies a whole set in one batch but detects corruption", () => {
    const group = getGroup("demo-256");
    const result = splitSecret(new TextEncoder().encode("batch"), 3, 5, { group });
    expect(batchVerify(result.shares, result.commitments, group)).toBe(true);
    const corrupted = result.shares.map((share, position) =>
      position === 2 ? { index: share.index, value: share.value ^ 4n } : share,
    );
    expect(batchVerify(corrupted, result.commitments, group)).toBe(false);
  });
});

describe("verified reconstruction", () => {
  it("reconstructs after verification", () => {
    const vector = fixtures.splits[0];
    expect(vector).toBeDefined();
    if (vector === undefined) {
      return;
    }
    const parsed = parseSplit(vector.payload);
    const secret = reconstructVerified(
      parsed.shares.slice(0, parsed.threshold),
      parsed.commitments,
      parsed.threshold,
      { group: parsed.group, expectedLength: parsed.secretLength },
    );
    expect(Buffer.from(secret).toString("hex")).toBe(vector.secretHex);
  });

  it("refuses to reconstruct when one share is corrupted", () => {
    const vector = fixtures.splits[0];
    expect(vector).toBeDefined();
    if (vector === undefined) {
      return;
    }
    const parsed = parseSplit(vector.payload);
    const corrupted = parsed.shares.map((share, position) =>
      position === 0 ? { index: share.index, value: share.value ^ 2n } : share,
    );
    expectVssError(
      () =>
        reconstructVerified(corrupted.slice(0, parsed.threshold + 1), parsed.commitments, parsed.threshold, {
          group: parsed.group,
        }),
      "verification_failed",
    );
  });

  it("requires the full threshold", () => {
    const vector = fixtures.splits[0];
    expect(vector).toBeDefined();
    if (vector === undefined) {
      return;
    }
    const parsed = parseSplit(vector.payload);
    expectVssError(
      () =>
        reconstructVerified(parsed.shares.slice(0, 1), parsed.commitments, parsed.threshold, {
          group: parsed.group,
        }),
      "insufficient_shares",
    );
  });

  it("rejects a threshold that does not match the commitments", () => {
    const vector = fixtures.splits[0];
    expect(vector).toBeDefined();
    if (vector === undefined) {
      return;
    }
    const parsed = parseSplit(vector.payload);
    expectVssError(
      () => reconstructVerified(parsed.shares, parsed.commitments, parsed.threshold + 1, { group: parsed.group }),
      "commitment_mismatch",
    );
  });
});

describe("binary secret interoperability", () => {
  it("verifies a split of arbitrary binary data", () => {
    const group = getGroup("demo-256");
    const secret = hexToBytes("00ff10deadbeef");
    const result = splitSecret(secret, 2, 3, { group });
    expect(verifyShares(result.shares, result.commitments, group, 2).every((item) => item.ok)).toBe(true);
    const combined = reconstructVerified(result.shares.slice(0, 2), result.commitments, 2, { group });
    expect(Buffer.from(combined).toString("hex")).toBe("00ff10deadbeef");
  });
});