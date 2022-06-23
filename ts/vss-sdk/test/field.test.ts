import { describe, expect, it } from "vitest";

import {
  bigIntToBytes,
  browserRandomBytes,
  bytesToBigInt,
  bytesToHex,
  ctEq,
  ctSelect,
  egcd,
  getGroup,
  hexToBytes,
  listGroups,
  modInverse,
  modInverseFermat,
  modPow,
  modPowCt,
  randomBelow,
  sha256Hex,
  sha256Utf8,
} from "../src/index.js";
import { expectVssError, loadFixture, type InteropFixture } from "./helpers.js";

const fixtures = loadFixture<InteropFixture>("interop.json");

describe("group registry", () => {
  it("exposes the RFC 3526 and demo groups with matching parameters", () => {
    const groups = listGroups();
    expect(groups.map((group) => group.name)).toEqual(["rfc3526-2048", "demo-256"]);
    for (const group of groups) {
      const fixture = fixtures.groups[group.name];
      expect(fixture).toBeDefined();
      if (fixture === undefined) {
        continue;
      }
      expect(group.p.toString()).toBe(fixture.p);
      expect(group.q.toString()).toBe(fixture.q);
      expect(group.g.toString()).toBe(fixture.g);
      expect(group.maxSecretBytes).toBe(fixture.maxSecretBytes);
      expect(group.p).toBe(2n * group.q + 1n);
      expect(modPow(group.g, group.q, group.p)).toBe(1n);
      expect(group.production).toBe(group.name === "rfc3526-2048");
    }
  });

  it("rejects unknown group names with a stable code", () => {
    expectVssError(() => getGroup("nope"), "unknown_group");
  });
});

describe("extended euclidean algorithm", () => {
  it("returns Bezout coefficients that reconstruct the gcd", () => {
    const [divisor, left, right] = egcd(240n, 46n);
    expect(divisor).toBe(2n);
    expect(240n * left + 46n * right).toBe(divisor);
  });

  it("inverts every known-answer vector", () => {
    for (const vector of fixtures.vectors.modInverse) {
      const inverse = modInverse(BigInt(vector.value), BigInt(vector.modulus));
      expect(inverse.toString()).toBe(vector.inverse);
      expect((inverse * BigInt(vector.value)) % BigInt(vector.modulus)).toBe(1n);
    }
  });

  it("agrees with the Fermat inverse for prime moduli", () => {
    for (const vector of fixtures.vectors.modInverse) {
      const modulus = BigInt(vector.modulus);
      const value = BigInt(vector.value);
      if (modulus === BigInt(fixtures.groups["demo-256"]?.q ?? "0")) {
        expect(modInverseFermat(value, modulus)).toBe(modInverse(value, modulus));
      }
    }
  });

  it("rejects zero and non-invertible values", () => {
    expectVssError(() => modInverse(0n, 97n), "invalid_field_element");
    expectVssError(() => modInverse(6n, 9n), "invalid_field_element");
    expectVssError(() => modInverse(1n, 1n), "invalid_field_element");
  });
});

describe("modular exponentiation", () => {
  it("matches the known-answer vectors", () => {
    for (const vector of fixtures.vectors.modPow) {
      const result = modPow(BigInt(vector.base), BigInt(vector.exponent), BigInt(vector.modulus));
      expect(result.toString()).toBe(vector.result);
    }
  });

  it("matches the constant-time ladder on every vector and small cases", () => {
    for (const vector of fixtures.vectors.modPow) {
      const base = BigInt(vector.base);
      const exponent = BigInt(vector.exponent);
      const modulus = BigInt(vector.modulus);
      expect(modPowCt(base, exponent, modulus)).toBe(modPow(base, exponent, modulus));
    }
    for (let exponent = 0; exponent < 40; exponent += 1) {
      expect(modPowCt(7n, BigInt(exponent), 1000003n)).toBe(modPow(7n, BigInt(exponent), 1000003n));
    }
  });

  it("validates its inputs", () => {
    expectVssError(() => modPow(2n, 3n, 1n), "invalid_field_element");
    expectVssError(() => modPow(2n, -1n, 7n), "invalid_field_element");
    expectVssError(() => modPowCt(2n, -1n, 7n), "invalid_field_element");
  });
});

describe("constant-time helpers", () => {
  it("selects and compares without early exit", () => {
    expect(ctSelect(0, 11n, 22n)).toBe(11n);
    expect(ctSelect(1, 11n, 22n)).toBe(22n);
    expect(ctEq(123n, 123n)).toBe(true);
    expect(ctEq(123n, 124n)).toBe(false);
    expectVssError(() => ctSelect(2 as 0 | 1, 1n, 2n), "invalid_field_element");
  });
});

describe("byte helpers", () => {
  it("roundtrips big integers", () => {
    const samples = [0n, 1n, 255n, 256n, 65535n, BigInt("0x" + "ab".repeat(32))];
    for (const sample of samples) {
      const encoded = bigIntToBytes(sample);
      expect(bytesToBigInt(encoded)).toBe(sample);
    }
  });

  it("rejects negative values and narrow buffers", () => {
    expectVssError(() => bigIntToBytes(-1n), "invalid_field_element");
    expectVssError(() => bigIntToBytes(65536n, 2), "invalid_field_element");
    expectVssError(() => hexToBytes("abc"), "invalid_payload");
  });

  it("encodes hex deterministically", () => {
    expect(bytesToHex(new Uint8Array([0, 15, 16, 255]))).toBe("000f10ff");
    expect(bytesToHex(hexToBytes("00ff10"))).toBe("00ff10");
  });
});

describe("sha256", () => {
  it("matches the Python digests from the fixture", () => {
    for (const vector of fixtures.vectors.sha256) {
      expect(sha256Utf8(vector.input)).toBe(vector.utf8Hex);
    }
  });

  it("hashes empty and binary input", () => {
    expect(sha256Hex(new Uint8Array(0))).toBe(
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    );
    expect(sha256Hex(new Uint8Array([0x61, 0x62, 0x63]))).toBe(
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    );
  });
});

describe("random sampling", () => {
  it("returns values below the limit", () => {
    for (const limit of [1n, 7n, 1000n, getGroup("demo-256").q - 1n]) {
      for (let sample = 0; sample < 5; sample += 1) {
        const value = randomBelow(limit);
        expect(value >= 0n).toBe(true);
        expect(value < limit).toBe(true);
      }
    }
  });

  it("uses the injected byte source", () => {
    const source = (length: number) => new Uint8Array(length).fill(0);
    expect(randomBelow(1000n, source)).toBe(0n);
    expect(browserRandomBytes(8).length).toBe(8);
  });
});
