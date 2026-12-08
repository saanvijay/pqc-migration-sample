# pqc-migration-sample

A small, runnable demonstration of the three capabilities described in
[DESIGN.md](DESIGN.md):

1. **Hybrid TLS 1.3** using the `X25519MLKEM768` key-exchange group.
2. **Document signing** using ML-DSA-65 with a detached CBOR envelope.
3. **A crypto-provider abstraction** so KEM and signature backends can be
   swapped without touching call sites.

Requires **Go 1.24 or newer** (uses `crypto/mlkem` and the `X25519MLKEM768`
TLS group from the standard library). Pure Go — no CGo, no system libraries.

## Quickstart

```sh
make build
make test            # unit + conformance tests
make tls-demo        # hybrid-TLS handshake end-to-end
make sign-demo       # ML-DSA-65 sign/verify round-trip
make bench           # per-primitive microbenchmarks
```

## Binaries

| Binary            | Purpose                                                       |
|-------------------|---------------------------------------------------------------|
| `pqc-tls-server`  | TLS 1.3 server advertising `X25519MLKEM768`.                  |
| `pqc-tls-client`  | TLS 1.3 client offering `X25519MLKEM768`.                     |
| `pqc-sign`        | Produce a detached ML-DSA-65 signature envelope for a file.   |
| `pqc-verify`      | Verify a signature against a key-id → public-key keyring.     |
| `providerctl`     | `list`, `selftest`, `bench` across registered providers.      |

Every binary that uses the abstraction honors `PQC_PROVIDER=stdlib|circl`
(defaulting to `stdlib`).

## Providers shipped

- **`stdlib`** — `crypto/mlkem` (ML-KEM-768) + `cloudflare/circl` (ML-DSA-65).
  Go 1.24 has no stdlib ML-DSA yet, so the signature side falls back to CIRCL.
- **`circl`** — `cloudflare/circl` for both ML-KEM-768 and ML-DSA-65.

A liboqs backend is called out in [DESIGN.md §7](DESIGN.md) and is
deferred — see [internal/providers/liboqs/README.md](internal/providers/liboqs/README.md).

## Hybrid TLS — how the demo proves the hybrid group was used

Go 1.24's `tls.ConnectionState` does **not** expose the negotiated
`CurveID` in exported form (`testingOnlyCurveID` is unexported). The demo
works around this by running the end-to-end check with `--hybrid-only` on
both sides: neither peer offers any other group, so a successful handshake
proves `X25519MLKEM768` was used.

```sh
./bin/pqc-tls-server --hybrid-only &
./bin/pqc-tls-client --hybrid-only
```

`TestHybridTLSHandshake` in `test/handshake/` runs that same check in CI.
`TestNoDowngrade` confirms a hybrid-only client against a classical-only
server fails cleanly rather than downgrading silently.

## Signing — envelope format

See [DESIGN.md §6](DESIGN.md). The envelope is a CBOR map:

```
{v: 1, alg: "ML-DSA-65", kid: <sha256(pubkey) hex>, ts: <RFC3339>,
 sig: <3309-byte binary>, ctx: "pqc-migration-sample/v1"}
```

`ctx` is bound into the signature using FIPS 204's context argument so a
signature made for this project cannot be replayed into another one that
also accepts ML-DSA-65.

## Repository layout

```
.
├── DESIGN.md                    ← the design this code implements
├── Makefile                     ← build + end-to-end demos
├── cmd/
│   ├── pqc-tls-server/
│   ├── pqc-tls-client/
│   ├── pqc-sign/
│   ├── pqc-verify/
│   └── providerctl/
├── internal/
│   ├── pqc/                     ← KEM, Signature, Provider, registry
│   ├── providers/
│   │   ├── stdlib/              ← crypto/mlkem + circl mldsa
│   │   ├── circl/               ← circl mlkem + circl mldsa
│   │   └── liboqs/              ← README only (see DESIGN.md §7)
│   ├── envelope/                ← CBOR signature envelope
│   └── tlsconfig/               ← hybrid-TLS helpers + demo cert
└── test/
    ├── conformance/             ← cross-backend KEM + signature tests
    └── handshake/               ← end-to-end hybrid-TLS test
```

## Security note

The TLS demo uses a self-signed ECDSA P-256 server certificate generated
in memory at startup, and the client is configured with
`InsecureSkipVerify: true`. Both are specific to the loopback demo; do
not reuse these configs in production.
