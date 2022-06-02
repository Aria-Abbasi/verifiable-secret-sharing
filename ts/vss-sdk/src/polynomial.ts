import { ErrorCodes, VssError } from "./errors.js";
import { mod, randomBelow } from "./field.js";
import type { RandomBytes } from "./types.js";

export function evaluatePolynomial(
  coefficients: readonly bigint[],
  x: bigint,
  modulus: bigint,
): bigint {
  if (coefficients.length === 0) {
    throw new VssError(ErrorCodes.payload, "a polynomial needs at least one coefficient");
  }
  if (typeof x !== "bigint") {
    throw new VssError(ErrorCodes.field, "evaluation point must be an integer");
  }
  let accumulator = 0n;
  const reducedX = mod(x, modulus);
  for (const coefficient of coefficients.slice().reverse()) {
    if (coefficient < 0n) {
      throw new VssError(ErrorCodes.field, "polynomial coefficients must be non-negative");
    }
    accumulator = (accumulator * reducedX + coefficient) % modulus;
  }
  return accumulator;
}

export function randomNonZeroCoefficients(
  secret: bigint,
  threshold: number,
  modulus: bigint,
  randomBytes?: RandomBytes,
): bigint[] {
  if (!Number.isInteger(threshold) || threshold < 1) {
    throw new VssError(ErrorCodes.threshold, "threshold must be at least 1", { threshold });
  }
  if (secret < 0n || secret >= modulus) {
    throw new VssError(ErrorCodes.field, "secret does not fit in the field");
  }
  const coefficients: bigint[] = [secret];
  while (coefficients.length < threshold) {
    coefficients.push(randomBelow(modulus - 1n, randomBytes) + 1n);
  }
  return coefficients;
}
