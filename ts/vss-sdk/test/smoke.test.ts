import { describe, expect, it } from "vitest";

import {
  combineSecret,
  encodeSecret,
  getGroup,
  serializeSplit,
  splitSecret,
} from "../src/index.js";

describe("sdk smoke", () => {
  it("evaluates a known polynomial and reconstructs its secret", () => {
    const group = getGroup("demo-256");
    const secret = new TextEncoder().encode("smoke");
    const encoded = encodeSecret(secret, group);
    const coefficients = [encoded, 7n];
    const result = splitSecret(secret, 2, 3, {
      group: "demo-256",
      coefficients,
    });
    const expected = [1n, 2n, 3n].map((index) => (encoded + 7n * index) % group.q);
    expect(result.shares.map((share) => share.value)).toEqual(expected);
    expect(serializeSplit(result)).toContain('"threshold":2');
    const recovered = combineSecret(result.shares.slice(0, 2), {
      group: result.group,
      minimum: 2,
      expectedLength: secret.length,
    });
    expect(new TextDecoder().decode(recovered)).toBe("smoke");
  });
});
