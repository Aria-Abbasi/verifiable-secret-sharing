import type { Group } from "./groups.js";

export interface Share {
  readonly index: number;
  readonly value: bigint;
}

export interface SplitResult {
  readonly group: Group;
  readonly threshold: number;
  readonly total: number;
  readonly secretLength: number;
  readonly commitments: readonly bigint[];
  readonly shares: readonly Share[];
  readonly checksum?: string;
}

export interface VerificationResult {
  readonly index: number;
  readonly ok: boolean;
  readonly reason: string | null;
}

export interface SplitOptions {
  /** Registered group name or a Group instance; defaults to rfc3526-2048. */
  readonly group?: string | Group;
  /** Explicit coefficients for reproducible ceremonies and test vectors. */
  readonly coefficients?: readonly bigint[];
  /** Injectable randomness source (used by tests and fixtures). */
  readonly randomBytes?: RandomBytes;
}

export interface CombineOptions {
  readonly group?: string | Group;
  readonly expectedLength?: number;
  readonly minimum?: number;
}

export type RandomBytes = (length: number) => Uint8Array;

export const MAX_SHARE_INDEX = 255;