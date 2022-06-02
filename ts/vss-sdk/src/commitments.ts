import { ErrorCodes, VssError } from "./errors.js";
import { modPow } from "./field.js";
import type { Group } from "./groups.js";
import { resolveGroup } from "./validation.js";

const MAX_COMMITMENTS = 255;

export function validateCommitments(
  commitments: readonly bigint[],
  group: Group,
  threshold?: number,
): bigint[] {
  if (!Array.isArray(commitments) || commitments.length === 0) {
    throw new VssError(ErrorCodes.payload, "at least one commitment is required");
  }
  if (commitments.length > MAX_COMMITMENTS) {
    throw new VssError(ErrorCodes.payload, "too many commitments", {
      count: commitments.length,
      maximum: MAX_COMMITMENTS,
    });
  }
  if (threshold !== undefined && commitments.length !== threshold) {
    throw new VssError(ErrorCodes.commitmentMismatch, "commitment count must equal the threshold", {
      commitments: commitments.length,
      threshold,
    });
  }
  const validated: bigint[] = [];
  for (let position = 0; position < commitments.length; position += 1) {
    const commitment = commitments[position] as bigint;
    if (typeof commitment !== "bigint" || commitment < 1n || commitment >= group.p) {
      throw new VssError(ErrorCodes.field, "commitment must be an element of Z_p", {
        position,
        group: group.name,
      });
    }
    if (modPow(commitment, group.q, group.p) !== 1n) {
      throw new VssError(ErrorCodes.field, "commitment is not in the order-q subgroup", {
        position,
        group: group.name,
      });
    }
    validated.push(commitment);
  }
  return validated;
}

export function commit(
  coefficients: readonly bigint[],
  groupOrName?: string | Group,
): bigint[] {
  const group = resolveGroup(groupOrName);
  if (!Array.isArray(coefficients) || coefficients.length === 0) {
    throw new VssError(ErrorCodes.payload, "at least one coefficient is required");
  }
  if (coefficients.length > MAX_COMMITMENTS) {
    throw new VssError(ErrorCodes.payload, "too many coefficients", {
      count: coefficients.length,
      maximum: MAX_COMMITMENTS,
    });
  }
  const commitments: bigint[] = [];
  for (let position = 0; position < coefficients.length; position += 1) {
    const coefficient = coefficients[position] as bigint;
    if (typeof coefficient !== "bigint" || coefficient < 0n || coefficient >= group.q) {
      throw new VssError(ErrorCodes.field, "coefficient must be an element of Z_q", {
        position,
        group: group.name,
      });
    }
    commitments.push(modPow(group.g, coefficient, group.p));
  }
  return commitments;
}
