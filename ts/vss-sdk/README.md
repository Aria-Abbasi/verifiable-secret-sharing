# vss-sdk

Zero-dependency Shamir secret sharing and Feldman VSS for browsers and Node,
using native BigInt. It is the exact TypeScript mirror of the Python
`vss_core` package and shares its canonical JSON wire format.

```bash
npm install vss-sdk
```

```ts
import {
  combineSecret,
  getGroup,
  parseSplit,
  serializeSplit,
  splitSecret,
  verifyShares,
} from "vss-sdk";

const group = getGroup("demo-256");
const secret = new TextEncoder().encode("hello shares");
const result = splitSecret(secret, 3, 5, { group: group.name });

const wire = serializeSplit(result);
const parsed = parseSplit(wire);
const reports = verifyShares(parsed.shares, parsed.commitments, parsed.group, parsed.threshold);
const recovered = combineSecret(parsed.shares.slice(0, 3), {
  group: parsed.group,
  minimum: parsed.threshold,
  expectedLength: parsed.secretLength,
});
```

Exports: `split`, `combine`, `commit`, `verify`, `parse`, `serialize` plus the
long-form functions, group registry, field helpers and typed errors. See the
repository README and `docs/wire-format.md` for the protocol, security model and
serialization contract.

MIT licensed. Copyright (c) 2024 Aria Abbasi.
