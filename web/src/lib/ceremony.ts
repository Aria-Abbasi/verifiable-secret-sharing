/**
 * Pure ceremony state machine used by the playground.
 *
 * All cryptography is performed locally by the zero-dependency TypeScript SDK;
 * nothing is sent anywhere. Keeping the transitions pure makes them unit
 * testable without a DOM or a React renderer.
 */

import {
  combineSecret,
  computeChecksum,
  encodeSecret,
  getGroup,
  lagrangeCoefficients,
  randomNonZeroCoefficients,
  serializeSplit,
  splitBody,
  splitSecret,
  verifyShares,
  type Group,
  type Share,
} from "vss-sdk";

import { decodeSecret, describeError, encodeSecretText } from "./format";

export interface ShareState {
  readonly share: Share;
  readonly ok: boolean;
  readonly reason: string | null;
}

export interface CeremonyState {
  readonly group: Group;
  readonly threshold: number;
  readonly total: number;
  readonly secretText: string;
  readonly secretLength: number;
  readonly commitments: readonly bigint[];
  readonly coefficients: readonly bigint[];
  readonly shares: readonly ShareState[];
  readonly originalShares: readonly Share[];
  readonly selected: readonly number[];
  readonly checksum: string;
  readonly payloadJson: string;
  readonly currentChecksum: string;
  readonly tampered: readonly number[];
}

export interface CeremonyInput {
  readonly secretText: string;
  readonly threshold: number;
  readonly total: number;
  readonly groupName: string;
}

export interface LagrangeTerm {
  readonly index: number;
  readonly coefficient: string;
}

export interface ReconstructionOutcome {
  readonly ok: boolean;
  readonly secretText: string;
  readonly secretHex: string;
  readonly validUtf8: boolean;
  readonly error: string | null;
  readonly lagrange: readonly LagrangeTerm[];
}

export const DEFAULT_SECRET = "correct horse battery";

function validateInput(input: CeremonyInput): void {
  if (!Number.isInteger(input.threshold) || !Number.isInteger(input.total)) {
    throw new Error("threshold and total must be integers");
  }
  if (input.threshold < 1 || input.threshold > 255) {
    throw new Error("threshold must be between 1 and 255");
  }
  if (input.total < 1 || input.total > 255) {
    throw new Error("total must be between 1 and 255");
  }
  if (input.threshold > input.total) {
    throw new Error("threshold cannot exceed the number of shares");
  }
  const secretBytes = encodeSecretText(input.secretText);
  const group = getGroup(input.groupName);
  if (secretBytes.length > group.maxSecretBytes) {
    throw new Error(
      "secret is " +
        secretBytes.length +
        " bytes but " +
        group.name +
        " can hold " +
        group.maxSecretBytes +
        " bytes; shorten it or choose the 2048-bit group",
    );
  }
}

function toShareStates(
  shares: readonly Share[],
  commitments: readonly bigint[],
  group: Group,
  threshold: number,
): ShareState[] {
  const results = verifyShares(shares, commitments, group, threshold);
  return shares.map((share, position) => {
    const result = results[position];
    return {
      share,
      ok: result?.ok ?? false,
      reason: result?.reason ?? "not_verified",
    };
  });
}

function currentChecksumFor(
  group: Group,
  threshold: number,
  total: number,
  secretLength: number,
  commitments: readonly bigint[],
  shares: readonly Share[],
): string {
  const body = splitBody({
    group,
    threshold,
    total,
    secretLength,
    commitments,
    shares,
  });
  return computeChecksum(body);
}

export function createCeremony(input: CeremonyInput): CeremonyState {
  validateInput(input);
  const group = getGroup(input.groupName);
  const secretBytes = encodeSecretText(input.secretText);
  // The playground is also a dealer, so it keeps the sampled coefficients in
  // memory to show how the polynomial relates to the commitments. They are
  // never persisted or sent to the ledger.
  const coefficients = randomNonZeroCoefficients(
    encodeSecret(secretBytes, group),
    input.threshold,
    group.q,
  );
  const result = splitSecret(secretBytes, input.threshold, input.total, {
    group,
    coefficients,
  });
  const payloadJson = serializeSplit(result);
  const shareStates = toShareStates(result.shares, result.commitments, group, input.threshold);
  const checksum = computeChecksum(splitBody(result));
  return {
    group,
    threshold: input.threshold,
    total: input.total,
    secretText: input.secretText,
    secretLength: secretBytes.length,
    commitments: result.commitments,
    coefficients,
    shares: shareStates,
    originalShares: result.shares,
    selected: result.shares.slice(0, input.threshold).map((share) => share.index),
    checksum,
    payloadJson,
    currentChecksum: checksum,
    tampered: [],
  };
}

export function withShares(state: CeremonyState, shares: readonly Share[]): CeremonyState {
  const shareStates = toShareStates(shares, state.commitments, state.group, state.threshold);
  const tampered = shareStates
    .filter((entry) => !entry.ok)
    .map((entry) => entry.share.index)
    .sort((left, right) => left - right);
  return {
    ...state,
    shares: shareStates,
    tampered,
    currentChecksum: currentChecksumFor(
      state.group,
      state.threshold,
      state.total,
      state.secretLength,
      state.commitments,
      shares,
    ),
  };
}

export function flipShareBit(state: CeremonyState, index: number, bit = 0): CeremonyState {
  if (bit < 0 || bit >= state.group.q.toString(2).length) {
    throw new Error("bit position is outside the share value");
  }
  const updated = state.shares.map((entry) => {
    if (entry.share.index !== index) {
      return entry.share;
    }
    const flipped = entry.share.value ^ (1n << BigInt(bit));
    return { index: entry.share.index, value: flipped % state.group.q };
  });
  return withShares(state, updated);
}

export function restoreShare(state: CeremonyState, index: number): CeremonyState {
  const original = state.originalShares.find((share) => share.index === index);
  if (original === undefined) {
    return state;
  }
  const updated = state.shares.map((entry) =>
    entry.share.index === index ? original : entry.share,
  );
  return withShares(state, updated);
}

export function restoreAllShares(state: CeremonyState): CeremonyState {
  return withShares(state, state.originalShares);
}

export function toggleSelected(state: CeremonyState, index: number): CeremonyState {
  const selected = new Set(state.selected);
  if (selected.has(index)) {
    selected.delete(index);
  } else {
    selected.add(index);
  }
  return { ...state, selected: [...selected].sort((left, right) => left - right) };
}

export function selectFirstShares(state: CeremonyState): CeremonyState {
  return {
    ...state,
    selected: state.shares.slice(0, state.threshold).map((entry) => entry.share.index),
  };
}

export function selectedShares(state: CeremonyState): Share[] {
  const byIndex = new Map(state.shares.map((entry) => [entry.share.index, entry.share]));
  const shares: Share[] = [];
  for (const index of state.selected) {
    const share = byIndex.get(index);
    if (share !== undefined) {
      shares.push(share);
    }
  }
  return shares;
}

export function reconstructSelected(state: CeremonyState): ReconstructionOutcome {
  const shares = selectedShares(state);
  const lagrange = shares.map((share, position) => {
    const coefficients = lagrangeCoefficients(
      shares.map((item) => item.index),
      state.group.q,
    );
    return {
      index: share.index,
      coefficient: (coefficients[position] ?? 0n).toString(),
    };
  });
  if (shares.length < state.threshold) {
    return {
      ok: false,
      secretText: "",
      secretHex: "",
      validUtf8: false,
      error:
        "Selected " +
        shares.length +
        " of " +
        state.threshold +
        " required shares. Lagrange interpolation needs at least " +
        state.threshold +
        " points to recover the constant term.",
      lagrange,
    };
  }
  const faulty = shares
    .map((share) => state.shares.find((entry) => entry.share.index === share.index))
    .filter((entry) => entry !== undefined && !entry.ok)
    .map((entry) => entry?.share.index ?? -1);
  if (faulty.length > 0) {
    return {
      ok: false,
      secretText: "",
      secretHex: "",
      validUtf8: false,
      error:
        "Share(s) " +
        faulty.join(", ") +
        " fail Feldman verification. Reconstruction would silently produce garbage, so it is refused.",
      lagrange,
    };
  }
  try {
    const secret = combineSecret(shares, {
      group: state.group,
      minimum: state.threshold,
      expectedLength: state.secretLength,
    });
    const decoded = decodeSecret(secret);
    return {
      ok: true,
      secretText: decoded.text,
      secretHex: decoded.hex,
      validUtf8: decoded.validUtf8,
      error: null,
      lagrange,
    };
  } catch (error) {
    return {
      ok: false,
      secretText: "",
      secretHex: "",
      validUtf8: false,
      error: describeError(error),
      lagrange,
    };
  }
}