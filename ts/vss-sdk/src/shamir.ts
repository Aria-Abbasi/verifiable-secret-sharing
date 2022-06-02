import { ErrorCodes, VssError } from "./errors.js";
import { bigIntToBytes, bitLength, bytesToBigInt, mod, modInverse } from "./field.js";
import type { Group } from "./groups.js";
import { evaluatePolynomial, randomNonZeroCoefficients } from "./polynomial.js";
import { commit } from "./commitments.js";
import type { CombineOptions, Share, SplitOptions, SplitResult } from "./types.js";
import { resolveGroup, validateParameters, validateShares } from "./validation.js";

const LENGTH_PREFIX_BYTES = 4;
const LENGTH_SENTINEL = 0x80000000n;

export function encodeSecret(secret: Uint8Array, group: Group): bigint {
  if (!(secret instanceof Uint8Array)) {
    throw new VssError(ErrorCodes.payload, "secret must be a Uint8Array");
  }
  if (secret.length > group.maxSecretBytes) {
    throw new VssError(ErrorCodes.secretTooLarge, "secret does not fit in one field element", {
      length: secret.length,
      maximum: group.maxSecretBytes,
      group: group.name,
    });
  }
  const encoded = new Uint8Array(LENGTH_PREFIX_BYTES + secret.length);
  const header = BigInt(secret.length) | LENGTH_SENTINEL;
  encoded.set(bigIntToBytes(header, LENGTH_PREFIX_BYTES), 0);
  encoded.set(secret, LENGTH_PREFIX_BYTES);
  return bytesToBigInt(encoded);
}

export function decodeSecret(value: bigint, group: Group, expectedLength?: number): Uint8Array {
  if (typeof value !== "bigint" || value < 0n || value >= group.q) {
    throw new VssError(ErrorCodes.decode, "field element out of range", { group: group.name });
  }
  const width = Math.max(LENGTH_PREFIX_BYTES, Math.ceil(bitLength(value) / 8));
  const encoded = bigIntToBytes(value, width);
  const header = bytesToBigInt(encoded.slice(0, LENGTH_PREFIX_BYTES));
  if ((header & LENGTH_SENTINEL) === 0n) {
    throw new VssError(ErrorCodes.decode, "length prefix sentinel bit is missing");
  }
  const length = Number(header & ~LENGTH_SENTINEL);
  const body = encoded.slice(LENGTH_PREFIX_BYTES);
  if (length !== body.length) {
    throw new VssError(ErrorCodes.decode, "length prefix does not match the reconstructed payload", {
      declared: length,
      actual: body.length,
    });
  }
  if (expectedLength !== undefined && length !== expectedLength) {
    throw new VssError(
      ErrorCodes.decode,
      "reconstructed secret length differs from the expected length",
      { declared: length, expected: expectedLength },
    );
  }
  return body;
}

export function splitSecret(
  secret: Uint8Array,
  threshold: number,
  total: number,
  options: SplitOptions = {},
): SplitResult {
  validateParameters(threshold, total);
  const group = resolveGroup(options.group);
  const encoded = encodeSecret(secret, group);
  let coefficients: readonly bigint[];
  if (options.coefficients !== undefined) {
    if (options.coefficients.length !== threshold) {
      throw new VssError(ErrorCodes.threshold, "coefficient count must equal the threshold", {
        coefficients: options.coefficients.length,
        threshold,
      });
    }
    for (const coefficient of options.coefficients) {
      if (typeof coefficient !== "bigint" || coefficient < 0n || coefficient >= group.q) {
        throw new VssError(ErrorCodes.field, "coefficient must be an element of Z_q");
      }
    }
    if (options.coefficients[0] !== encoded) {
      throw new VssError(ErrorCodes.field, "first coefficient must equal the encoded secret");
    }
    coefficients = options.coefficients.slice();
  } else {
    coefficients = randomNonZeroCoefficients(encoded, threshold, group.q, options.randomBytes);
  }
  const shares: Share[] = [];
  for (let index = 1; index <= total; index += 1) {
    shares.push({
      index,
      value: evaluatePolynomial(coefficients, BigInt(index), group.q),
    });
  }
  return {
    group,
    threshold,
    total,
    secretLength: secret.length,
    commitments: commit(coefficients, group),
    shares,
  };
}

export function lagrangeCoefficients(indices: readonly number[], modulus: bigint): bigint[] {
  if (new Set(indices).size !== indices.length) {
    throw new VssError(ErrorCodes.duplicateIndex, "duplicate share index", { indices });
  }
  const coefficients: bigint[] = [];
  for (const index of indices) {
    let numerator = 1n;
    let denominator = 1n;
    for (const other of indices) {
      if (other === index) {
        continue;
      }
      numerator = (numerator * (BigInt(other) % modulus)) % modulus;
      const difference = mod(BigInt(other) - BigInt(index), modulus);
      if (difference === 0n) {
        throw new VssError(ErrorCodes.field, "interpolation points must be distinct");
      }
      denominator = (denominator * difference) % modulus;
    }
    coefficients.push((numerator * modInverse(denominator, modulus)) % modulus);
  }
  return coefficients;
}

export function combineInt(
  shares: readonly Share[],
  groupOrName?: string | Group,
  minimum = 1,
): bigint {
  const group = resolveGroup(groupOrName);
  const validated = validateShares(shares, group, minimum);
  const basis = lagrangeCoefficients(
    validated.map((share) => share.index),
    group.q,
  );
  let accumulator = 0n;
  for (let position = 0; position < validated.length; position += 1) {
    const share = validated[position] as Share;
    const coefficient = basis[position] as bigint;
    accumulator = (accumulator + coefficient * share.value) % group.q;
  }
  return accumulator;
}

export function combineSecret(shares: readonly Share[], options: CombineOptions = {}): Uint8Array {
  const group = resolveGroup(options.group);
  const minimum = options.minimum ?? 1;
  const value = combineInt(shares, group, minimum);
  return decodeSecret(value, group, options.expectedLength);
}

export function interpolateAt(
  shares: readonly Share[],
  x: bigint,
  groupOrName?: string | Group,
): bigint {
  const group = resolveGroup(groupOrName);
  if (typeof x !== "bigint" || x < 0n) {
    throw new VssError(ErrorCodes.field, "evaluation point must be a non-negative integer");
  }
  const validated = validateShares(shares, group);
  let accumulator = 0n;
  for (const share of validated) {
    let numerator = 1n;
    let denominator = 1n;
    for (const other of validated) {
      if (other.index === share.index) {
        continue;
      }
      numerator = (numerator * mod(x - BigInt(other.index), group.q)) % group.q;
      denominator =
        (denominator * mod(BigInt(share.index) - BigInt(other.index), group.q)) % group.q;
    }
    const weight = (numerator * modInverse(denominator, group.q)) % group.q;
    accumulator = (accumulator + weight * share.value) % group.q;
  }
  return accumulator;
}
