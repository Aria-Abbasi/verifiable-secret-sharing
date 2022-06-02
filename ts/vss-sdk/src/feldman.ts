/**
 * Feldman verifiable secret sharing.
 *
 * The dealer publishes C_k = g^{a_k} mod p for every polynomial coefficient.
 * A share (x_i, y_i) is valid exactly when
 *
 *   g^{y_i} == prod_{k=0}^{t-1} C_k^{x_i^k}   (mod p)
 *
 * Verification uses only public values, so a corrupted dealer or a tampered
 * share is detected without revealing the secret.
 */

import { ErrorCodes, VssError } from "./errors.js";
import { validateCommitments } from "./commitments.js";
import { ctEq, modPow, modPowCt, randomBelow } from "./field.js";
import type { Group } from "./groups.js";
import { combineSecret } from "./shamir.js";
import type { RandomBytes, Share, VerificationResult } from "./types.js";
import { resolveGroup, validateShares } from "./validation.js";

export function verifyShare(
  share: Share,
  commitments: readonly bigint[],
  groupOrName?: string | Group,
  threshold?: number,
): VerificationResult {
  const group = resolveGroup(groupOrName);
  const validatedCommitments = validateCommitments(commitments, group, threshold);
  const validatedShare = validateShares([share], group)[0] as Share;
  let right = 1n;
  for (let power = 0; power < validatedCommitments.length; power += 1) {
    const exponent = modPow(BigInt(validatedShare.index), BigInt(power), group.q);
    right = (right * modPow(validatedCommitments[power] as bigint, exponent, group.p)) % group.p;
  }
  const left = modPowCt(group.g, validatedShare.value, group.p);
  const ok = ctEq(left, right);
  return {
    index: validatedShare.index,
    ok,
    reason: ok ? null : "share_verification_failed",
  };
}

export function verifyShares(
  shares: readonly Share[],
  commitments: readonly bigint[],
  groupOrName?: string | Group,
  threshold?: number,
): VerificationResult[] {
  const group = resolveGroup(groupOrName);
  const validatedCommitments = validateCommitments(commitments, group, threshold);
  const validatedShares = validateShares(shares, group);
  return validatedShares.map((share) =>
    verifyShare(share, validatedCommitments, group, threshold),
  );
}

export function findFaultyShares(
  shares: readonly Share[],
  commitments: readonly bigint[],
  groupOrName?: string | Group,
  threshold?: number,
): number[] {
  return verifyShares(shares, commitments, groupOrName, threshold)
    .filter((result) => !result.ok)
    .map((result) => result.index)
    .sort((left, right) => left - right);
}

export function batchVerify(
  shares: readonly Share[],
  commitments: readonly bigint[],
  groupOrName?: string | Group,
  randomBytes?: RandomBytes,
): boolean {
  const group = resolveGroup(groupOrName);
  const validatedCommitments = validateCommitments(commitments, group);
  const validatedShares = validateShares(shares, group);
  const weights = validatedShares.map(() => randomBelow(group.q - 1n, randomBytes) + 1n);
  let combinedShare = 0n;
  const commitmentExponents = new Array<bigint>(validatedCommitments.length).fill(0n);
  for (let position = 0; position < validatedShares.length; position += 1) {
    const share = validatedShares[position] as Share;
    const weight = weights[position] as bigint;
    combinedShare = (combinedShare + weight * share.value) % group.q;
    let indexPower = 1n;
    for (let power = 0; power < validatedCommitments.length; power += 1) {
      commitmentExponents[power] =
        ((commitmentExponents[power] as bigint) + weight * indexPower) % group.q;
      indexPower = (indexPower * BigInt(share.index)) % group.q;
    }
  }
  const left = modPowCt(group.g, combinedShare, group.p);
  let right = 1n;
  for (let power = 0; power < validatedCommitments.length; power += 1) {
    right =
      (right *
        modPow(validatedCommitments[power] as bigint, commitmentExponents[power] as bigint, group.p)) %
      group.p;
  }
  return ctEq(left, right);
}

export function reconstructVerified(
  shares: readonly Share[],
  commitments: readonly bigint[],
  threshold: number,
  options: { group?: string | Group; expectedLength?: number } = {},
): Uint8Array {
  if (!Number.isInteger(threshold) || threshold < 1) {
    throw new VssError(ErrorCodes.threshold, "threshold must be a positive integer", {
      threshold,
    });
  }
  const group = resolveGroup(options.group);
  const validatedCommitments = validateCommitments(commitments, group, threshold);
  const validatedShares = validateShares(shares, group, threshold);
  const results = verifiedResults(validatedShares, validatedCommitments, group, threshold);
  const faulty = results.filter((result) => !result.ok).map((result) => result.index);
  if (faulty.length > 0) {
    throw new VssError(ErrorCodes.verification, "share verification failed; refusing to reconstruct", {
      faultyIndices: faulty,
    });
  }
  return combineSecret(validatedShares, {
    group,
    minimum: threshold,
    expectedLength: options.expectedLength,
  });
}

function verifiedResults(
  shares: readonly Share[],
  commitments: readonly bigint[],
  group: Group,
  threshold: number,
): VerificationResult[] {
  return shares.map((share) => verifyShare(share, commitments, group, threshold));
}