import { ErrorCodes, VssError } from "./errors.js";
import type { RandomBytes } from "./types.js";

export function mod(value: bigint, modulus: bigint): bigint {
  const reduced = value % modulus;
  return reduced < 0n ? reduced + modulus : reduced;
}

function requireModulus(modulus: bigint): void {
  if (typeof modulus !== "bigint" || modulus <= 1n) {
    throw new VssError(ErrorCodes.field, "modulus must be an integer greater than 1", {
      modulus: modulus.toString(),
    });
  }
}

export function modPow(base: bigint, exponent: bigint, modulus: bigint): bigint {
  requireModulus(modulus);
  if (exponent < 0n) {
    throw new VssError(ErrorCodes.field, "exponent must be a non-negative integer");
  }
  let result = 1n % modulus;
  let factor = mod(base, modulus);
  let remaining = exponent;
  while (remaining > 0n) {
    if ((remaining & 1n) === 1n) {
      result = (result * factor) % modulus;
    }
    factor = (factor * factor) % modulus;
    remaining >>= 1n;
  }
  return result;
}

export function ctSelect(bit: 0 | 1, ifZero: bigint, ifOne: bigint): bigint {
  if (bit !== 0 && bit !== 1) {
    throw new VssError(ErrorCodes.field, "selector bit must be 0 or 1");
  }
  if (ifZero < 0n || ifOne < 0n) {
    throw new VssError(ErrorCodes.field, "ctSelect operates on non-negative integers");
  }
  const mask = -BigInt(bit);
  return (ifZero & ~mask) | (ifOne & mask);
}

export function modPowCt(base: bigint, exponent: bigint, modulus: bigint): bigint {
  requireModulus(modulus);
  if (exponent < 0n) {
    throw new VssError(ErrorCodes.field, "exponent must be a non-negative integer");
  }
  let result = 1n % modulus;
  const reducedBase = mod(base, modulus);
  if (exponent === 0n) {
    return result;
  }
  const bits = exponent.toString(2);
  for (const character of bits) {
    const squared = (result * result) % modulus;
    const multiplied = (squared * reducedBase) % modulus;
    result = ctSelect(character === "1" ? 1 : 0, squared, multiplied);
  }
  return result;
}

export function egcd(a: bigint, b: bigint): [bigint, bigint, bigint] {
  let oldR = a < 0n ? -a : a;
  let r = b < 0n ? -b : b;
  let oldS = 1n;
  let s = 0n;
  let oldT = 0n;
  let t = 1n;
  while (r !== 0n) {
    const quotient = oldR / r;
    [oldR, r] = [r, oldR - quotient * r];
    [oldS, s] = [s, oldS - quotient * s];
    [oldT, t] = [t, oldT - quotient * t];
  }
  if (a < 0n) {
    oldS = -oldS;
  }
  if (b < 0n) {
    oldT = -oldT;
  }
  return [oldR, oldS, oldT];
}

export function modInverse(value: bigint, modulus: bigint): bigint {
  if (typeof modulus !== "bigint" || modulus <= 1n) {
    throw new VssError(ErrorCodes.field, "modulus must be an integer greater than 1");
  }
  if (typeof value !== "bigint") {
    throw new VssError(ErrorCodes.field, "value must be an integer");
  }
  const reduced = mod(value, modulus);
  if (reduced === 0n) {
    throw new VssError(ErrorCodes.field, "zero has no multiplicative inverse");
  }
  const [divisor, coefficient] = egcd(reduced, modulus);
  if (divisor !== 1n) {
    throw new VssError(ErrorCodes.field, "value is not invertible modulo the given modulus", {
      gcd: divisor.toString(),
    });
  }
  return mod(coefficient, modulus);
}

export function modInverseFermat(value: bigint, prime: bigint): bigint {
  if (prime <= 2n) {
    throw new VssError(ErrorCodes.field, "prime modulus must be greater than 2");
  }
  const reduced = mod(value, prime);
  if (reduced === 0n) {
    throw new VssError(ErrorCodes.field, "zero has no multiplicative inverse");
  }
  const inverse = modPow(reduced, prime - 2n, prime);
  if ((reduced * inverse) % prime !== 1n) {
    throw new VssError(ErrorCodes.field, "Fermat inverse failed: modulus is not prime");
  }
  return inverse;
}

export function ctEq(left: bigint, right: bigint): boolean {
  return (left ^ right) === 0n;
}

export function bitLength(value: bigint): number {
  if (value < 0n) {
    throw new VssError(ErrorCodes.field, "bitLength expects a non-negative integer");
  }
  return value === 0n ? 0 : value.toString(2).length;
}

export function bytesToBigInt(bytes: Uint8Array): bigint {
  if (bytes.length === 0) {
    return 0n;
  }
  let hex = "";
  for (const byte of bytes) {
    hex += byte.toString(16).padStart(2, "0");
  }
  return BigInt("0x" + hex);
}

export function bigIntToBytes(value: bigint, length?: number): Uint8Array {
  if (value < 0n) {
    throw new VssError(ErrorCodes.field, "cannot encode a negative integer");
  }
  let hex = value.toString(16);
  if (hex.length % 2 === 1) {
    hex = "0" + hex;
  }
  const natural = hex === "00" ? 0 : hex.length / 2;
  const width = length === undefined ? natural : length;
  if (width < natural) {
    throw new VssError(ErrorCodes.field, "integer does not fit in the requested width", {
      width,
      required: natural,
    });
  }
  const output = new Uint8Array(width);
  if (width === 0) {
    return output;
  }
  const padded = hex.padStart(width * 2, "0");
  for (let index = 0; index < width; index += 1) {
    output[index] = Number.parseInt(padded.slice(index * 2, index * 2 + 2), 16);
  }
  return output;
}

export function bytesToHex(bytes: Uint8Array): string {
  let hex = "";
  for (const byte of bytes) {
    hex += byte.toString(16).padStart(2, "0");
  }
  return hex;
}

export function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0 || /[^0-9a-fA-F]/.test(hex)) {
    throw new VssError(ErrorCodes.payload, "invalid hex string");
  }
  const output = new Uint8Array(hex.length / 2);
  for (let index = 0; index < output.length; index += 1) {
    output[index] = Number.parseInt(hex.slice(index * 2, index * 2 + 2), 16);
  }
  return output;
}

/**
 * Draw bytes from Web Crypto. Both browsers and Node 18+ provide
 * crypto.getRandomValues; if it is unavailable the SDK refuses to continue
 * rather than falling back to a weak source.
 */
export function browserRandomBytes(length: number): Uint8Array {
  const provider = globalThis.crypto;
  if (provider === undefined || typeof provider.getRandomValues !== "function") {
    throw new VssError(
      ErrorCodes.random,
      "no cryptographically secure random source is available",
    );
  }
  const buffer = new Uint8Array(length);
  provider.getRandomValues(buffer);
  return buffer;
}

export function randomBelow(limit: bigint, randomBytes: RandomBytes = browserRandomBytes): bigint {
  if (limit <= 0n) {
    throw new VssError(ErrorCodes.field, "limit must be a positive integer");
  }
  const byteLength = Math.max(1, Math.ceil(bitLength(limit) / 8));
  const space = 1n << BigInt(byteLength * 8);
  const cutoff = space - (space % limit);
  for (let attempt = 0; attempt < 1000; attempt += 1) {
    const candidate = bytesToBigInt(randomBytes(byteLength));
    if (candidate < cutoff) {
      return candidate % limit;
    }
  }
  throw new VssError(ErrorCodes.random, "random source failed to produce an in-range value");
}