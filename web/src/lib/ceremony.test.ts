import { describe, expect, it } from "vitest";
import { VssError, bytesToHex, commit, encodeSecret } from "vss-sdk";

import {
  DEFAULT_SECRET,
  createCeremony,
  flipShareBit,
  reconstructSelected,
  restoreAllShares,
  restoreShare,
  selectFirstShares,
  selectedShares,
  toggleSelected,
  type CeremonyInput,
} from "./ceremony";
import { encodeSecretText } from "./format";

const BASE_INPUT: CeremonyInput = {
  secretText: "threshold demo",
  threshold: 3,
  total: 5,
  groupName: "demo-256",
};

describe("createCeremony", () => {
  it("produces verified shares, commitments and a signed payload", () => {
    const state = createCeremony(BASE_INPUT);
    expect(state.group.name).toBe("demo-256");
    expect(state.shares).toHaveLength(5);
    expect(state.commitments).toHaveLength(3);
    expect(state.coefficients).toHaveLength(3);
    expect(state.coefficients[0]).toBe(
      encodeSecret(encodeSecretText(BASE_INPUT.secretText), state.group),
    );
    expect(commit(state.coefficients, state.group)).toEqual([...state.commitments]);
    expect(state.shares.every((entry) => entry.ok)).toBe(true);
    expect(state.tampered).toHaveLength(0);
    expect(state.selected).toEqual([1, 2, 3]);
    expect(state.secretLength).toBe(14);
    expect(state.checksum).toMatch(/^[0-9a-f]{64}$/);
    expect(state.currentChecksum).toBe(state.checksum);
    expect(JSON.parse(state.payloadJson).checksum).toBe(state.checksum);
    expect(JSON.parse(state.payloadJson).shares).toHaveLength(5);
  });

  it("ships a default secret that fits the default group", () => {
    const state = createCeremony({ ...BASE_INPUT, secretText: DEFAULT_SECRET });
    expect(state.coefficients[0]).toBe(
      encodeSecret(encodeSecretText(DEFAULT_SECRET), state.group),
    );
    expect(reconstructSelected(state).secretText).toBe(DEFAULT_SECRET);
  });

  it("supports 1-of-1 ceremonies", () => {
    const state = createCeremony({ ...BASE_INPUT, threshold: 1, total: 1 });
    expect(state.shares).toHaveLength(1);
    const outcome = reconstructSelected(state);
    expect(outcome.ok).toBe(true);
    expect(outcome.secretText).toBe("threshold demo");
  });

  it("rejects invalid input", () => {
    expect(() => createCeremony({ ...BASE_INPUT, threshold: 6 })).toThrow(/threshold/);
    expect(() => createCeremony({ ...BASE_INPUT, total: 0 })).toThrow(/total/);
    expect(() => createCeremony({ ...BASE_INPUT, secretText: "x".repeat(64) })).toThrow(/can hold/);
    expect(() => createCeremony({ ...BASE_INPUT, groupName: "nope" })).toThrow(VssError);
  });
});

describe("tamper detection", () => {
  it("detects a single flipped bit and breaks the checksum", () => {
    const state = createCeremony(BASE_INPUT);
    const tampered = flipShareBit(state, 2);
    const entry = tampered.shares.find((candidate) => candidate.share.index === 2);
    expect(entry?.ok).toBe(false);
    expect(entry?.reason).toBe("share_verification_failed");
    expect(tampered.tampered).toEqual([2]);
    expect(tampered.currentChecksum).not.toBe(tampered.checksum);
    expect(tampered.shares.filter((candidate) => candidate.ok)).toHaveLength(4);
  });

  it("refuses reconstruction when a selected share is corrupt", () => {
    const state = flipShareBit(createCeremony(BASE_INPUT), 2);
    const outcome = reconstructSelected(state);
    expect(outcome.ok).toBe(false);
    expect(outcome.error).toContain("2");
    expect(outcome.error).toContain("Feldman verification");
  });

  it("still reconstructs when only an unselected share is corrupt", () => {
    const state = flipShareBit(createCeremony(BASE_INPUT), 5);
    expect(state.selected).toEqual([1, 2, 3]);
    const outcome = reconstructSelected(state);
    expect(outcome.ok).toBe(true);
    expect(outcome.secretText).toBe("threshold demo");
  });

  it("restores a share and the original checksum", () => {
    const state = createCeremony(BASE_INPUT);
    const tampered = flipShareBit(state, 4);
    const restored = restoreShare(tampered, 4);
    expect(restored.shares.every((entry) => entry.ok)).toBe(true);
    expect(restored.tampered).toHaveLength(0);
    expect(restored.currentChecksum).toBe(restored.checksum);
    expect(restoreAllShares(tampered).shares.every((entry) => entry.ok)).toBe(true);
  });
});

describe("selection and interpolation", () => {
  it("reconstructs with exactly t shares", () => {
    const state = createCeremony(BASE_INPUT);
    const trimmed = toggleSelected(toggleSelected(state, 3), 4);
    expect(trimmed.selected).toEqual([1, 2, 4]);
    const outcome = reconstructSelected(trimmed);
    expect(outcome.ok).toBe(true);
    expect(outcome.secretText).toBe("threshold demo");
    expect(outcome.lagrange).toHaveLength(3);
    for (const term of outcome.lagrange) {
      expect(term.coefficient).toMatch(/^[0-9]+$/);
    }
  });

  it("explains why fewer than t shares cannot reconstruct", () => {
    const state = createCeremony(BASE_INPUT);
    const two = toggleSelected(toggleSelected(toggleSelected(state, 3), 2), 1);
    expect(two.selected).toEqual([]);
    const outcome = reconstructSelected(two);
    expect(outcome.ok).toBe(false);
    expect(outcome.error).toContain("at least 3");
  });

  it("uses extra shares as an over-determined check", () => {
    const state = createCeremony(BASE_INPUT);
    let current = state;
    for (const index of [4, 5]) {
      current = toggleSelected(current, index);
    }
    expect(current.selected).toEqual([1, 2, 3, 4, 5]);
    const outcome = reconstructSelected(current);
    expect(outcome.ok).toBe(true);
    expect(outcome.secretText).toBe("threshold demo");
    expect(outcome.lagrange).toHaveLength(5);
  });

  it("keeps selections sorted and materialises shares in order", () => {
    const state = createCeremony(BASE_INPUT);
    const toggled = toggleSelected(toggleSelected(state, 5), 2);
    expect(toggled.selected).toEqual([1, 3, 5]);
    expect(selectedShares(toggled).map((share) => share.index)).toEqual([1, 3, 5]);
    expect(selectFirstShares(toggled).selected).toEqual([1, 2, 3]);
  });
});

describe("secret round trips", () => {
  it("recovers UTF-8 text exactly", () => {
    const text = "caf\u00e9 \u2713 threshold";
    const state = createCeremony({ ...BASE_INPUT, secretText: text, threshold: 2, total: 4 });
    const outcome = reconstructSelected(state);
    expect(outcome.ok).toBe(true);
    expect(outcome.secretText).toBe(text);
    expect(outcome.validUtf8).toBe(true);
    expect(outcome.secretHex).toBe(bytesToHex(encodeSecretText(text)));
  });

  it("recovers a binary-safe maximum-size secret", () => {
    const secret = "a".repeat(27);
    const state = createCeremony({ ...BASE_INPUT, secretText: secret, threshold: 3, total: 4 });
    const outcome = reconstructSelected(state);
    expect(outcome.ok).toBe(true);
    expect(outcome.secretText).toBe(secret);
  });
});