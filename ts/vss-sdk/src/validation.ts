import { ErrorCodes, VssError } from "./errors.js";
import { getGroup } from "./groups.js";
import type { Group } from "./groups.js";
import type { Share } from "./types.js";
import { MAX_SHARE_INDEX } from "./types.js";

export function resolveGroup(group?: string | Group): Group {
  if (group === undefined) {
    return getGroup();
  }
  if (typeof group === "string") {
    return getGroup(group);
  }
  const canonical = getGroup(group.name);
  if (canonical.p !== group.p || canonical.q !== group.q || canonical.g !== group.g) {
    throw new VssError(
      ErrorCodes.field,
      "group parameters do not match the registered group",
      { group: group.name },
    );
  }
  return canonical;
}

export function validateParameters(threshold: number, total: number): void {
  if (!Number.isInteger(threshold) || threshold < 1 || threshold > MAX_SHARE_INDEX) {
    throw new VssError(ErrorCodes.threshold, "threshold must be an integer between 1 and 255", {
      threshold,
    });
  }
  if (!Number.isInteger(total) || total < 1 || total > MAX_SHARE_INDEX) {
    throw new VssError(ErrorCodes.total, "total must be an integer between 1 and 255", { total });
  }
  if (threshold > total) {
    throw new VssError(ErrorCodes.threshold, "threshold must not exceed total", {
      threshold,
      total,
    });
  }
}

export function validateShares(shares: readonly Share[], group: Group, minimum = 1): Share[] {
  if (!Array.isArray(shares) || shares.length === 0) {
    throw new VssError(ErrorCodes.insufficientShares, "at least one share is required", {
      minimum,
    });
  }
  if (shares.length < minimum) {
    throw new VssError(ErrorCodes.insufficientShares, "not enough shares to reconstruct the secret", {
      provided: shares.length,
      required: minimum,
    });
  }
  const seen = new Set<number>();
  const validated: Share[] = [];
  for (const share of shares) {
    if (share === null || typeof share !== "object") {
      throw new VssError(ErrorCodes.payload, "shares must be objects");
    }
    const index = share.index;
    if (!Number.isInteger(index) || index < 1 || index > MAX_SHARE_INDEX) {
      throw new VssError(ErrorCodes.shareIndex, "share index must be an integer between 1 and 255", {
        index,
      });
    }
    if (seen.has(index)) {
      throw new VssError(ErrorCodes.duplicateIndex, "duplicate share index", { index });
    }
    seen.add(index);
    const value = share.value;
    if (typeof value !== "bigint" || value < 0n || value >= group.q) {
      throw new VssError(ErrorCodes.shareOutOfRange, "share value must be an element of Z_q", {
        index,
        group: group.name,
      });
    }
    validated.push({ index, value });
  }
  return validated;
}