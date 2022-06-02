/**
 * Canonical JSON serialization and strict payload validation.
 *
 * Byte-for-byte compatibility with the Python SDK is a hard requirement:
 *
 *   canonical JSON = UTF-8 of JSON with lexicographically sorted keys, no
 *   insignificant whitespace, decimal strings for every big integer, and a
 *   SHA-256 checksum over the body appended under "checksum".
 */

import { ErrorCodes, VssError } from "./errors.js";
import { validateCommitments } from "./commitments.js";
import type { Group } from "./groups.js";
import { getGroup } from "./groups.js";
import { sha256Utf8 } from "./sha256.js";
import type { Share, SplitResult, VerificationResult } from "./types.js";
import { validateShares } from "./validation.js";

export const VERSION = 1;

const SPLIT_FIELDS = [
  "checksum",
  "commitments",
  "group",
  "secretLength",
  "shares",
  "threshold",
  "total",
  "version",
].sort();

const SHARE_FIELDS = ["index", "value"];
const DECIMAL_PATTERN = /^(0|[1-9][0-9]*)$/;
const CHECKSUM_PATTERN = /^[0-9a-f]{64}$/;
const MAX_DEPTH = 32;

export type JsonValue =
  | null
  | boolean
  | number
  | string
  | JsonValue[]
  | { [key: string]: JsonValue };

export function canonicalJson(value: unknown): string {
  return encode(value, 0);
}

function encode(value: unknown, depth: number): string {
  if (depth > MAX_DEPTH) {
    throw new VssError(ErrorCodes.payload, "canonical JSON nesting is too deep");
  }
  if (value === null) {
    return "null";
  }
  switch (typeof value) {
    case "boolean":
      return value ? "true" : "false";
    case "number":
      if (!Number.isFinite(value) || !Number.isInteger(value)) {
        throw new VssError(ErrorCodes.payload, "canonical JSON only supports finite integers");
      }
      if (!Number.isSafeInteger(value)) {
        throw new VssError(ErrorCodes.payload, "canonical JSON integers must be safe integers");
      }
      return String(value);
    case "string":
      return JSON.stringify(value);
    case "object": {
      if (Array.isArray(value)) {
        return "[" + value.map((item) => encode(item, depth + 1)).join(",") + "]";
      }
      const record = value as Record<string, unknown>;
      const keys = Object.keys(record).sort();
      const parts: string[] = [];
      for (const key of keys) {
        const encoded = encode(record[key], depth + 1);
        parts.push(JSON.stringify(key) + ":" + encoded);
      }
      return "{" + parts.join(",") + "}";
    }
    default:
      throw new VssError(ErrorCodes.payload, "unsupported canonical JSON value");
  }
}

export function splitBody(result: SplitResult): Record<string, unknown> {
  return {
    version: VERSION,
    group: result.group.name,
    threshold: result.threshold,
    total: result.total,
    secretLength: result.secretLength,
    commitments: result.commitments.map((commitment) => commitment.toString()),
    shares: result.shares.map((share) => ({ index: share.index, value: share.value.toString() })),
  };
}

export function computeChecksum(body: Record<string, unknown>): string {
  const checksummed: Record<string, unknown> = {};
  for (const key of Object.keys(body).sort()) {
    if (key !== "checksum") {
      checksummed[key] = body[key];
    }
  }
  return sha256Utf8(canonicalJson(checksummed));
}

export function serializeSplit(result: SplitResult): string {
  const body = splitBody(result);
  const payload: Record<string, unknown> = { ...body, checksum: computeChecksum(body) };
  return canonicalJson(payload);
}

function parseInput(input: string | Uint8Array | Record<string, unknown>): Record<string, unknown> {
  let document: unknown;
  if (typeof input === "string") {
    try {
      document = JSON.parse(input);
    } catch (error) {
      throw new VssError(ErrorCodes.payload, "payload is not valid JSON", {
        error: error instanceof Error ? error.message : String(error),
      });
    }
  } else if (input instanceof Uint8Array) {
    const text = new TextDecoder().decode(input);
    try {
      document = JSON.parse(text);
    } catch (error) {
      throw new VssError(ErrorCodes.payload, "payload is not valid JSON", {
        error: error instanceof Error ? error.message : String(error),
      });
    }
  } else {
    document = input;
  }
  if (document === null || typeof document !== "object" || Array.isArray(document)) {
    throw new VssError(ErrorCodes.payload, "payload must be a JSON object");
  }
  return document as Record<string, unknown>;
}

function requireKeys(
  record: Record<string, unknown>,
  allowed: readonly string[],
  context: string,
): void {
  const unknown = Object.keys(record)
    .filter((key) => !allowed.includes(key))
    .sort();
  if (unknown.length > 0) {
    throw new VssError(ErrorCodes.unknownField, "payload contains unknown fields", {
      context,
      fields: unknown,
    });
  }
  const missing = allowed
    .filter((key) => !Object.prototype.hasOwnProperty.call(record, key))
    .sort();
  if (missing.length > 0) {
    throw new VssError(ErrorCodes.payload, "payload is missing required fields", {
      context,
      fields: missing,
    });
  }
}

function requireInt(
  record: Record<string, unknown>,
  field: string,
  minimum: number,
  maximum: number,
): number {
  const value = record[field];
  if (typeof value !== "number" || !Number.isInteger(value)) {
    throw new VssError(ErrorCodes.payload, "field must be an integer", { field });
  }
  if (value < minimum || value > maximum) {
    throw new VssError(ErrorCodes.payload, "field is out of range", { field, minimum, maximum });
  }
  return value;
}

function requireString(record: Record<string, unknown>, field: string): string {
  const value = record[field];
  if (typeof value !== "string") {
    throw new VssError(ErrorCodes.payload, "field must be a string", { field });
  }
  return value;
}

function requireList(record: Record<string, unknown>, field: string): unknown[] {
  const value = record[field];
  if (!Array.isArray(value)) {
    throw new VssError(ErrorCodes.payload, "field must be a list", { field });
  }
  return value;
}

function requireDecimal(value: unknown, field: string, maximum: bigint): bigint {
  if (typeof value !== "string" || !DECIMAL_PATTERN.test(value)) {
    throw new VssError(ErrorCodes.payload, "field must be a canonical decimal string", { field });
  }
  const parsed = BigInt(value);
  if (parsed > maximum) {
    throw new VssError(ErrorCodes.payload, "field is out of range", { field });
  }
  return parsed;
}

export function parseSplit(
  input: string | Uint8Array | Record<string, unknown>,
): SplitResult {
  const document = parseInput(input);
  requireKeys(document, SPLIT_FIELDS, "split");
  const version = requireInt(document, "version", 0, 2 ** 31 - 1);
  if (version !== VERSION) {
    throw new VssError(ErrorCodes.version, "unsupported payload version", { version });
  }
  const group: Group = getGroup(requireString(document, "group"));
  const threshold = requireInt(document, "threshold", 1, 255);
  const total = requireInt(document, "total", 1, 255);
  if (threshold > total) {
    throw new VssError(ErrorCodes.payload, "threshold must not exceed total", {
      threshold,
      total,
    });
  }
  const secretLength = requireInt(document, "secretLength", 0, group.maxSecretBytes);

  const commitmentValues = requireList(document, "commitments");
  if (commitmentValues.length !== threshold) {
    throw new VssError(ErrorCodes.payload, "commitment count must equal the threshold", {
      commitments: commitmentValues.length,
      threshold,
    });
  }
  const commitments = commitmentValues.map((raw, position) => {
    if (typeof raw !== "string" || !DECIMAL_PATTERN.test(raw)) {
      throw new VssError(ErrorCodes.payload, "commitment must be a canonical decimal string", {
        position,
      });
    }
    return BigInt(raw);
  });
  validateCommitments(commitments, group, threshold);

  const shareValues = requireList(document, "shares");
  if (shareValues.length !== total) {
    throw new VssError(ErrorCodes.payload, "share count must equal total", {
      shares: shareValues.length,
      total,
    });
  }
  const shares: Share[] = shareValues.map((raw) => {
    if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
      throw new VssError(ErrorCodes.payload, "share must be a JSON object");
    }
    const record = raw as Record<string, unknown>;
    requireKeys(record, SHARE_FIELDS, "share");
    const index = requireInt(record, "index", 1, 255);
    const value = requireDecimal(record.value, "value", group.q - 1n);
    return { index, value };
  });
  const validatedShares = validateShares(shares, group);
  const expectedIndices = Array.from({ length: total }, (_, position) => position + 1);
  const actualIndices = validatedShares.map((share) => share.index).sort((left, right) => left - right);
  if (actualIndices.join(",") !== expectedIndices.join(",")) {
    throw new VssError(ErrorCodes.payload, "shares must carry consecutive indices 1..total");
  }

  const checksum = requireString(document, "checksum");
  if (!CHECKSUM_PATTERN.test(checksum)) {
    throw new VssError(ErrorCodes.payload, "checksum must be a lowercase hex SHA-256 digest");
  }
  const body: Record<string, unknown> = {};
  for (const key of Object.keys(document)) {
    if (key !== "checksum") {
      body[key] = document[key];
    }
  }
  if (computeChecksum(body) !== checksum) {
    throw new VssError(ErrorCodes.checksum, "payload checksum does not match its contents");
  }

  return {
    group,
    threshold,
    total,
    secretLength,
    commitments,
    shares: validatedShares,
    checksum,
  };
}

export function serializeVerification(results: readonly VerificationResult[]): string {
  return canonicalJson({
    version: VERSION,
    results: results.map((result) => ({
      index: result.index,
      ok: result.ok,
      reason: result.reason,
    })),
  });
}
