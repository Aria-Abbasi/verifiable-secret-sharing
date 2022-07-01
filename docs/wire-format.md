# Canonical wire format (version 1)

This document is the byte-level contract between the Python package and the
TypeScript SDK. Both implementations must produce and accept exactly this
format. The reference implementation lives in `python/vss_core/codec.py` and
`ts/vss-sdk/src/codec.ts`; both are covered by the same committed fixtures.

## Canonical JSON rules

1. UTF-8 encoding, no byte-order mark.
2. Object keys sorted lexicographically (code point order). Payload keys are
   ASCII, so JavaScript and Python sorting agree.
3. Separators are `,` and `:` with no insignificant whitespace.
4. Strings use standard JSON escaping with non-ASCII characters emitted as
   literal UTF-8, matching `ensure_ascii=False`.
5. Numbers are finite safe integers; all field elements are decimal strings.
   A decimal string matches `^(0|[1-9][0-9]*)$`: no sign, no `0x` prefix, no
   leading zeros.
6. Arrays preserve order. Shares are ordered by index; indices are exactly
   `1..total`.
7. Unknown fields are rejected, not ignored.

Canonical bytes are therefore `UTF-8(canonical_json(payload))`, and the checksum
is `SHA-256(canonical_json(body))` in lowercase hex, where `body` is the payload
without its `checksum` field.

## Split payload schema

| Field | JSON type | Constraint |
| --- | --- | --- |
| `version` | number | exactly `1` |
| `group` | string | one of `rfc3526-2048`, `demo-256` |
| `threshold` | number | integer `1 <= threshold <= 255` |
| `total` | number | integer `1 <= total <= 255`, `threshold <= total` |
| `secretLength` | number | integer `0 <= secretLength <= group.maxSecretBytes` |
| `commitments` | array of decimal strings | length equals `threshold`; each value in the order-`q` subgroup of `Z_p^*` |
| `shares` | array of share objects | length equals `total`; indices `1..total` |
| `checksum` | string | 64 lowercase hex characters, SHA-256 of the canonical body |

Share object:

| Field | JSON type | Constraint |
| --- | --- | --- |
| `index` | number | integer `1 <= index <= 255` |
| `value` | decimal string | `0 <= value < q` |

Validation order (both SDKs): parse JSON, reject unknown top-level fields, check
`version`, resolve `group`, validate `threshold`/`total`/`secretLength`, check
commitment count and subgroup membership, check share count and shape, validate
share uniqueness and ranges, require consecutive indices, then verify the
checksum last. Semantic errors therefore take precedence over a bad checksum,
which makes diagnostics precise.

## Real example

This payload was produced with the demo group, threshold 2 of 3, secret
`"hi"`, and explicit coefficients `[encode_secret("hi"), 42]`:

```json
{"checksum":"4dc0b225d9d59c1f30265414061b1166c6155775d8d28026861426a8b818b0c8","commitments":["29610428875573083102909978089280981195536216810023246559350751009324926790977","19342813113834066795298816"],"group":"demo-256","secretLength":2,"shares":[{"index":1,"value":"140737488513171"},{"index":2,"value":"140737488513213"},{"index":3,"value":"140737488513255"}],"threshold":2,"total":3,"version":1}
```

Python reproduction:

```python
import json

from vss_core import encode_secret, get_group, serialize_split, split_secret

group = get_group("demo-256")
coefficients = (encode_secret(b"hi", group), 42)
result = split_secret(b"hi", 2, 3, group, coefficients=coefficients)
wire = serialize_split(result)
assert json.loads(wire)["checksum"] == "4dc0b225d9d59c1f30265414061b1166c6155775d8d28026861426a8b818b0c8"
```

TypeScript reproduction:

```ts
import { encodeSecret, getGroup, serializeSplit, splitSecret } from "vss-sdk";

const group = getGroup("demo-256");
const coefficients = [encodeSecret(new TextEncoder().encode("hi"), group), 42n];
const result = splitSecret(new TextEncoder().encode("hi"), 2, 3, {
  group: group.name,
  coefficients,
});
const wire = serializeSplit(result); // byte-identical to the payload above
```

## Share verification results

The verify endpoint and `serializeVerification` use:

```json
{"results":[{"index":1,"ok":true,"reason":null}],"version":1}
```

A failing share always uses the reason `share_verification_failed`. When the
commitment list does not match the threshold, verification fails before any
share is checked.

## Shared error codes

Both SDKs expose the same stable codes. Python raises a subclass of `VssError`
with the code as a class attribute; TypeScript throws `VssError` with a `code`
field.

| Code | Meaning |
| --- | --- |
| `invalid_field_element` | value outside its field, non-invertible value, bad generator or commitment |
| `invalid_threshold` | threshold outside 1..255, greater than total, or an explicit coefficient count mismatch |
| `invalid_total` | total outside 1..255 |
| `invalid_share_index` | share index outside 1..255 |
| `duplicate_share_index` | the same index appears twice |
| `insufficient_shares` | fewer shares than the requested minimum or threshold |
| `share_out_of_range` | share value outside `Z_q` |
| `secret_too_large` | secret exceeds the group capacity after the length prefix |
| `decode_error` | reconstructed integer does not decode to the declared secret length |
| `unknown_group` | group name not in the registry |
| `checksum_mismatch` | payload body does not hash to the declared checksum |
| `unsupported_version` | payload version is not 1 |
| `invalid_payload` | malformed JSON, wrong type, missing field, bad decimal string or non-consecutive indices |
| `unknown_field` | unknown key in the payload or a share object |
| `commitment_mismatch` | commitment count differs from the threshold |
| `verification_failed` | one or more shares failed Feldman verification during reconstruction |
| `random_source_unavailable` | no cryptographically secure random source is available (TypeScript only) |

## Interoperability fixtures

Committed fixtures make the contract executable:

- `tests/fixtures/interop.json` and `ts/vss-sdk/test/fixtures/interop.json` are
  byte-identical copies generated by `scripts/generate_fixtures.py`.
- `ts/vss-sdk/test/fixtures/ts-split.json` is generated by
  `ts/vss-sdk/scripts/emit-interop.mjs` from the built SDK.
- pytest re-runs the Python generator and compares the result with the committed
  fixture, then parses, verifies and combines the TypeScript-dealer payload.
- Vitest parses the Python payloads, combines and verifies them, and re-splits
  the same secrets with the same coefficients to assert byte-identical canonical
  JSON.

## Versioning

`version` is 1. A breaking change to field names, canonicalisation, integer
encoding, checksum coverage or validation order requires a new version and a
parser that rejects the old one. Additive metadata must go through a new
optional field and a version bump; silently accepting unknown fields would make
the two SDKs disagree.