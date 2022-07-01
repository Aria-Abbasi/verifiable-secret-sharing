# VSS playground

React + Vite front end for the verifiable secret sharing SDK. Every share,
commitment, tamper check and Lagrange interpolation runs locally; the optional
ledger panel talks to the FastAPI service when it is reachable.

```bash
npm install
npm run dev       # http://127.0.0.1:5173
npm run test
npm run typecheck
npm run build
```

The SDK is consumed from source through a Vite alias, so changes in
`../ts/vss-sdk/src` are picked up immediately. Set `VITE_VSS_API_BASE` to point
the ledger panel at a different API (default `http://127.0.0.1:8000`).

MIT licensed. Copyright (c) 2024 Aria Abbasi.
