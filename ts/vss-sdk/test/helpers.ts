import { readFileSync } from "node:fs";
import { expect } from "vitest";
import { isVssError } from "../src/index.js";

export interface FixtureSplit {
  readonly name: string;
  readonly group: string;
  readonly threshold: number;
  readonly total: number;
  readonly secretHex: string;
  readonly secretUtf8: string;
  readonly secretLength: number;
  readonly coefficients: readonly string[];
  readonly commitments: readonly string[];
  readonly shares: ReadonlyArray<{ readonly index: number; readonly value: string }>;
  readonly checksum: string;
  readonly payload: string;
}

export interface InteropFixture {
  readonly version: number;
  readonly groups: Readonly<Record<string, { p: string; q: string; g: string; maxSecretBytes: number }>>;
  readonly vectors: {
    readonly modInverse: ReadonlyArray<{ modulus: string; value: string; inverse: string }>;
    readonly modPow: ReadonlyArray<{ base: string; exponent: string; modulus: string; result: string }>;
    readonly polynomial: ReadonlyArray<{
      group: string;
      coefficients: readonly string[];
      x: string;
      value: string;
    }>;
    readonly commitments: ReadonlyArray<{
      group: string;
      coefficients: readonly string[];
      commitments: readonly string[];
    }>;
    readonly sha256: ReadonlyArray<{ input: string; utf8Hex: string }>;
  };
  readonly splits: readonly FixtureSplit[];
  readonly canonical: ReadonlyArray<{ object: unknown; json: string }>;
  readonly expectedErrorCodes: readonly string[];
}

export interface TsSplitFixture {
  readonly version: number;
  readonly generator: string;
  readonly group: string;
  readonly threshold: number;
  readonly total: number;
  readonly secretHex: string;
  readonly secretUtf8: string;
  readonly coefficients: readonly string[];
  readonly commitments: readonly string[];
  readonly shares: ReadonlyArray<{ readonly index: number; readonly value: string }>;
  readonly payload: string;
  readonly checksum: string;
}

export function loadFixture<T>(name: string): T {
  const url = new URL("./fixtures/" + name, import.meta.url);
  return JSON.parse(readFileSync(url, "utf8")) as T;
}

export function expectVssError(action: () => unknown, code: string): void {
  try {
    action();
  } catch (error) {
    expect(isVssError(error)).toBe(true);
    if (isVssError(error)) {
      expect(error.code).toBe(code);
    }
    return;
  }
  throw new Error("expected VssError with code " + code);
}
