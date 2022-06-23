/**
 * Emit the TypeScript-dealer interoperability fixture consumed by the pytest
 * suite. Requires a build: run "npm run build" first.
 *
 *   node scripts/emit-interop.mjs
 */
import { writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  encodeSecret,
  getGroup,
  serializeSplit,
  sha256Hex,
  splitSecret,
} from "../dist/index.js";

const here = dirname(fileURLToPath(import.meta.url));
const groupName = "demo-256";
const group = getGroup(groupName);
const secret = new TextEncoder().encode("TS dealer -> Py \u2713");
const threshold = 3;
const total = 4;

const coefficients = [encodeSecret(secret, group)];
let counter = 0;
while (coefficients.length < threshold) {
  const label = "ts-interop|" + coefficients.length + "|" + counter;
  const digest = sha256Hex(new TextEncoder().encode(label));
  coefficients.push((BigInt("0x" + digest) % (group.q - 1n)) + 1n);
  counter += 1;
}

const result = splitSecret(secret, threshold, total, {
  group: groupName,
  coefficients,
});
const payload = serializeSplit(result);
const document = {
  version: 1,
  generator: "ts/vss-sdk/scripts/emit-interop.mjs",
  group: groupName,
  threshold,
  total,
  secretHex: Buffer.from(secret).toString("hex"),
  secretUtf8: new TextDecoder().decode(secret),
  coefficients: coefficients.map((value) => value.toString()),
  commitments: result.commitments.map((value) => value.toString()),
  shares: result.shares.map((share) => ({
    index: share.index,
    value: share.value.toString(),
  })),
  payload,
  checksum: JSON.parse(payload).checksum,
};

const target = resolve(here, "../test/fixtures/ts-split.json");
writeFileSync(target, JSON.stringify(document, null, 2) + "\n", "utf8");
console.log("wrote " + target);