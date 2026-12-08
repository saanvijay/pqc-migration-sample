# pqc-migration-sample

A small, runnable demonstration of **migrating an enterprise service from
classical (RSA/ECC) cryptography to NIST-standardized post-quantum
algorithms**. Details in [DESIGN.md](DESIGN.md). The sample ships:

1. **Hybrid TLS 1.3** using `X25519MLKEM768` — with an `--cert-type`
   switch so you can also see what changes (and what doesn't) when the
   server certificate itself moves from RSA to ECDSA.
2. **Document signing** that produces **multi-signature envelopes**, so a
   document can be RSA-only (phase 0), dual-signed (phase 1 cutover), or
   ML-DSA-only (phase 2); a verifier picks the policy (`any` / `all` /
   `pqc-required`) that matches the phase.
3. **A crypto-provider abstraction** that treats classical algorithms
   (RSA-PSS-3072, Ed25519) and PQC ones (ML-KEM-768, ML-DSA-65) through
   the same two interfaces, so call sites switch algorithm by name.

Pure Go — no CGo, no system libraries. `go.mod` declares Go 1.25 (CIRCL's
requirement); Go's auto-toolchain picks it up for anyone with 1.24 installed.

## Quickstart

```sh
make build
make test            # unit + conformance + migration tests
make tls-demo        # hybrid-TLS handshake end-to-end
make sign-demo       # ML-DSA-65 sign/verify round-trip
make migrate-demo    # walk phases 0 → 1 → 2 with the verifier policies
make bench           # per-primitive microbenchmarks
```

## Binaries

| Binary            | Purpose                                                            |
|-------------------|--------------------------------------------------------------------|
| `pqc-tls-server`  | TLS 1.3 server; `--cert-type ecdsa-p256\|rsa-3072`, `--hybrid-only`. |
| `pqc-tls-client`  | TLS 1.3 client offering `X25519MLKEM768`, `--hybrid-only`.         |
| `pqc-sign`        | Sign a file with `--alg`; `--append` adds a signature to an envelope. |
| `pqc-verify`      | Verify an envelope under `--policy any\|all\|pqc-required`.        |
| `providerctl`     | `list`, `selftest`, `bench` across every provider × algorithm.     |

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

## Signing — the migration story in one terminal

```sh
make migrate-demo
```

walks through, in order:

| Phase | What happens                           | policy=any | policy=all | policy=pqc-required |
|-------|----------------------------------------|------------|------------|---------------------|
| 0     | Document is signed with RSA-PSS-3072   | OK         | OK         | **FAIL (expected)** |
| 1     | ML-DSA-65 signature appended (cosign)  | OK         | OK (dual)  | OK                  |
| 2     | Fresh envelope with only ML-DSA-65     | OK         | OK         | OK                  |

The envelope is a CBOR v2 map with a `sigs` array; each entry carries
`{alg, kid, sig, ctx}`. `ctx` is bound into the signature natively for
ML-DSA-65 (FIPS 204 ctx argument), and via a FIPS-204-shaped prefix
(`0x00 || len(ctx) || ctx || msg`) for the classical algorithms — so the
same `ctx = "pqc-migration-sample/v1"` has the same semantics across
every supported algorithm. See [DESIGN.md §6](DESIGN.md).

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
    ├── handshake/               ← end-to-end hybrid-TLS test
    └── migration/               ← phase 0 → 1 → 2 policy tests
```

## Security note

The TLS demo uses a self-signed ECDSA P-256 server certificate generated
in memory at startup, and the client is configured with
`InsecureSkipVerify: true`. Both are specific to the loopback demo; do
not reuse these configs in production.
