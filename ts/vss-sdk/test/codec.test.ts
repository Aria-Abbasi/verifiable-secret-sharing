import { describe, expect, it } from "vitest";

import {
  canonicalJson,
  computeChecksum,
  parseSplit,
  serializeSplit,
  serializeVerification,
  splitBody,
  verifyShare,
} from "../src/index.js";
import { expectVssError, loadFixture, type InteropFixture } from "./helpers.js";

const fixtures = loadFixture<InteropFixture>("interop.json");
const sample = fixtures.splits[0];

function samplePayload(): Record<string, unknown> {
  if (sample === undefined) {
    throw new Error("fixture missing");
  }
  return JSON.parse(sample.payload) as Record<string, unknown>;
}

function clonePayload(): Record<string, unknown> {
  return JSON.parse(JSON.stringify(samplePayload())) as Record<string, unknown>;
}

function shareRecords(document: Record<string, unknown>): Array<Record<string, unknown>> {
  return document.shares as Array<Record<string, unknown>>;
}

describe("canonical json", () => {
  it("matches the Python canonical serializer", () => {
    for (const vector of fixtures.canonical) {
      expect(canonicalJson(vector.object)).toBe(vector.json);
    }
  });

  it("sorts keys, omits whitespace and preserves unicode", () => {
    expect(canonicalJson({ b: 1, a: { d: [1, 2], c: "x" } })).toBe('{"a":{"c":"x","d":[1,2]},"b":1}');
    expect(canonicalJson("caf\u00e9")).toBe('"caf\u00e9"');
  });

  it("rejects unsupported values", () => {
    expectVssError(() => canonicalJson(1.5), "invalid_payload");
    expectVssError(() => canonicalJson(Number.NaN), "invalid_payload");
    expectVssError(() => canonicalJson(undefined), "invalid_payload");
    expectVssError(() => canonicalJson(2 ** 60), "invalid_payload");
  });
});

describe("split payloads", () => {
  it("roundtrips the python payload byte for byte", () => {
    const parsed = parseSplit(samplePayload());
    const serialized = serializeSplit(parsed);
    expect(serialized).toBe(sample?.payload);
    const reparsed = parseSplit(serialized);
    expect(reparsed.checksum).toBe(parsed.checksum);
  });

  it("accepts utf-8 bytes as input", () => {
    const bytes = new TextEncoder().encode(sample?.payload ?? "");
    expect(parseSplit(bytes).checksum).toBe(sample?.checksum);
  });

  it("computes the checksum over the canonical body", () => {
    const parsed = parseSplit(samplePayload());
    const body = splitBody(parsed);
    expect(computeChecksum(body)).toBe(parsed.checksum);
  });

  it("rejects a tampered share value via the checksum", () => {
    const document = clonePayload();
    const shares = shareRecords(document);
    const first = shares[0];
    expect(first).toBeDefined();
    if (first === undefined) {
      return;
    }
    first.value = "0";
    expectVssError(() => parseSplit(document), "checksum_mismatch");
  });

  it("rejects unknown fields", () => {
    const document = clonePayload();
    document.extra = 1;
    expectVssError(() => parseSplit(document), "unknown_field");
  });

  it("rejects unknown share fields", () => {
    const document = clonePayload();
    const shares = shareRecords(document);
    const first = shares[0];
    if (first !== undefined) {
      first.note = "extra";
    }
    expectVssError(() => parseSplit(document), "unknown_field");
  });

  it("rejects unsupported versions", () => {
    const document = clonePayload();
    document.version = 2;
    expectVssError(() => parseSplit(document), "unsupported_version");
  });

  it("rejects inconsistent thresholds", () => {
    const document = clonePayload();
    document.threshold = 4;
    expectVssError(() => parseSplit(document), "invalid_payload");
    const impossible = clonePayload();
    impossible.threshold = 9;
    expectVssError(() => parseSplit(impossible), "invalid_payload");
  });

  it("rejects non-canonical decimal strings", () => {
    const document = clonePayload();
    const commitments = document.commitments as string[];
    commitments[0] = "0x10";
    expectVssError(() => parseSplit(document), "invalid_payload");
    const shares = clonePayload();
    const first = shareRecords(shares)[0];
    if (first !== undefined) {
      first.value = "01";
    }
    expectVssError(() => parseSplit(shares), "invalid_payload");
  });

  it("rejects duplicate or non-consecutive share indices", () => {
    const duplicate = clonePayload();
    const duplicateShares = shareRecords(duplicate);
    if (duplicateShares[1] !== undefined) {
      duplicateShares[1].index = 1;
    }
    expectVssError(() => parseSplit(duplicate), "duplicate_share_index");
    const skipped = clonePayload();
    const skippedShares = shareRecords(skipped);
    if (skippedShares[0] !== undefined) {
      skippedShares[0].index = 6;
    }
    expectVssError(() => parseSplit(skipped), "invalid_payload");
  });

  it("rejects malformed checksums", () => {
    const document = clonePayload();
    document.checksum = String(document.checksum).toUpperCase();
    expectVssError(() => parseSplit(document), "invalid_payload");
    const missing = clonePayload();
    delete missing.checksum;
    expectVssError(() => parseSplit(missing), "invalid_payload");
  });

  it("rejects missing required fields", () => {
    const document = clonePayload();
    delete document.total;
    expectVssError(() => parseSplit(document), "invalid_payload");
  });

  it("rejects malformed json input", () => {
    expectVssError(() => parseSplit("{"), "invalid_payload");
    expectVssError(() => parseSplit("[]"), "invalid_payload");
    expectVssError(() => parseSplit({ invalid: true }), "unknown_field");
  });
});

describe("verification serialization", () => {
  it("produces canonical json for verification results", () => {
    const parsed = parseSplit(samplePayload());
    const results = parsed.shares.map((share) => verifyShare(share, parsed.commitments, parsed.group));
    const encoded = serializeVerification(results);
    const decoded = JSON.parse(encoded) as { version: number; results: Array<{ ok: boolean }> };
    expect(decoded.version).toBe(1);
    expect(decoded.results.every((result) => result.ok)).toBe(true);
  });
});
