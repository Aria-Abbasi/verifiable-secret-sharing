/**
 * Stable error codes shared with the Python SDK.
 *
 * The TypeScript package uses a single error class carrying a machine-readable
 * code so that callers can switch on failures exactly like they do in Python,
 * where each code has its own exception subclass.
 */

export class VssError extends Error {
  readonly code: string;
  readonly details: Record<string, unknown>;

  constructor(code: string, message: string, details: Record<string, unknown> = {}) {
    super(message);
    this.name = "VssError";
    this.code = code;
    this.details = details;
    Object.setPrototypeOf(this, VssError.prototype);
  }

  toJSON(): { code: string; message: string; details: Record<string, unknown> } {
    return { code: this.code, message: this.message, details: this.details };
  }
}

export const ErrorCodes = {
  field: "invalid_field_element",
  threshold: "invalid_threshold",
  total: "invalid_total",
  shareIndex: "invalid_share_index",
  duplicateIndex: "duplicate_share_index",
  insufficientShares: "insufficient_shares",
  shareOutOfRange: "share_out_of_range",
  secretTooLarge: "secret_too_large",
  decode: "decode_error",
  unknownGroup: "unknown_group",
  checksum: "checksum_mismatch",
  version: "unsupported_version",
  payload: "invalid_payload",
  unknownField: "unknown_field",
  commitmentMismatch: "commitment_mismatch",
  verification: "verification_failed",
  random: "random_source_unavailable",
} as const;

export type ErrorCode = (typeof ErrorCodes)[keyof typeof ErrorCodes];

export function fail(code: ErrorCode | string, message: string, details: Record<string, unknown> = {}) {
  throw new VssError(code, message, details);
}

export function isVssError(error: unknown): error is VssError {
  return error instanceof VssError;
}
