# Design: RSA-to-PQC Migration Sample

**Status:** Draft · **Owner:** saanvijay · **Last updated:** 2026-12-07

## 1. Summary

A small, end-to-end sample showing how an enterprise service migrates **from**
classical RSA/ECC cryptography **to** NIST-standardized post-quantum algorithms,
keeping classical algorithms in place through the cutover for interoperability
and defense in depth. The three capabilities map directly to the three things a
real migration has to move:

1. **Hybrid TLS 1.3** using the `X25519MLKEM768` key-exchange group — migration
   of the *confidentiality* path. The sample also lets the server present an
   **RSA-3072** or **ECDSA-P256** cert so a reviewer can see that *server
   authentication* is still classical even when the KEM is hybrid.
2. **Document signing** that produces multi-signature envelopes, so one document
   can be signed with RSA-PSS-3072 (phase 0), co-signed with ML-DSA-65 (phase 1
   dual), or signed with ML-DSA-65 alone (phase 2) — and a verifier chooses the
   policy (`any` / `all` / `pqc-required`) that matches the phase it is in.
3. **A crypto-provider abstraction** that treats classical algorithms
   (RSA-PSS-3072, Ed25519) and post-quantum ones (ML-KEM-768, ML-DSA-65) as
   interchangeable through the same interface, so a call site changes
   algorithm without changing shape.

The motivating scenarios are financial applications subject to long-dated
confidentiality requirements and confidential-computing workloads where the
threat model already assumes adversarial network and partial host access. Both
make "harvest now, decrypt later" (HNDL) a concrete, near-term risk.

### Migration phases this sample walks

| Phase | Document signing            | Verifier policy       | TLS KEM             | TLS cert    |
|-------|-----------------------------|-----------------------|---------------------|-------------|
| 0     | RSA-PSS-3072 only           | `any`                 | X25519 only         | RSA-3072    |
| 1     | RSA-PSS-3072 **+** ML-DSA-65 | `all` (strict dual)   | hybrid, X25519 fb   | RSA or ECDSA |
| 2     | ML-DSA-65 only              | `pqc-required`        | hybrid only         | ECDSA-P256  |

Phase 0 is the "before" state everyone is in today. Phase 2 is the end state.
Phase 1 is where every running production system spends 1–3 years during the
transition — and is the hardest to get right, which is why the sample makes
that phase a first-class, testable thing.

## 2. Goals and non-goals

### Goals

- Demonstrate, with runnable code, each of the three capabilities above.
- Use only **NIST-standardized** PQC algorithms:
  [ML-KEM](https://csrc.nist.gov/pubs/fips/203/final) (FIPS 203) and
  [ML-DSA](https://csrc.nist.gov/pubs/fips/204/final) (FIPS 204).
- Make the hybrid TLS handshake interoperable with mainstream browsers and
  servers that already ship `X25519MLKEM768` (Chrome, Firefox, OpenSSL ≥ 3.5,
  Go ≥ 1.24, BoringSSL).
- Keep the provider abstraction narrow enough that a reader can hold it in their
  head: two interfaces (KEM, Signature) and a registry.
- Produce artifacts that are **inspectable by a reviewer**: a captured TLS
  handshake, a signed document plus a separate verification transcript, and a
  provider-swap test that proves the two backends agree.

### Non-goals

- A production cryptographic library. We wrap vetted implementations; we do not
  implement ML-KEM or ML-DSA ourselves.
- X.509 / CA tooling for ML-DSA certificates. Hybrid certificates are out of
  scope; the TLS demo uses a classical ECDSA server cert and PQC only in key
  exchange. Document signatures use raw ML-DSA public keys with a key-id, not
  certificates.
- Performance tuning. We report measured numbers but do not optimize.
- Stateful signature schemes (XMSS, LMS) and SLH-DSA. They are reasonable
  choices for firmware signing but are outside the three capabilities.

## 3. Background and threat model

### The migration driver

A classical TLS session or RSA signature produced today can be recorded and
broken later once a cryptographically relevant quantum computer exists. For
sessions carrying data that stays sensitive for 10–30 years (financial
positions, loan books, KYC records, remote-attestation reports from
confidential VMs), the practical deadline is *now*, not "when the quantum
computer ships".

NIST finalized the first PQC standards in August 2024:

| Purpose           | Standard | Spec                      | Classical analog |
|-------------------|----------|---------------------------|------------------|
| Key encapsulation | ML-KEM   | FIPS 203 (from Kyber)     | ECDH / RSA-OAEP  |
| Signatures        | ML-DSA   | FIPS 204 (from Dilithium) | ECDSA / RSA-PSS  |
| Signatures (hash) | SLH-DSA  | FIPS 205 (from SPHINCS+)  | —                |

We pick **parameter sets at NIST Level 3** throughout (ML-KEM-768 and
ML-DSA-65). Level 3 is the common enterprise default: comparable to AES-192 in
classical strength, and matches the parameter sets that browsers and servers
have already settled on for hybrid TLS.

### Why hybrid, not pure PQC

- ML-KEM is new enough that it has not accumulated decades of cryptanalysis.
  Chaining it with X25519 means the session stays confidential as long as
  *either* primitive holds.
- Hybrid is what the deployed ecosystem speaks today. Pure-PQC key exchange is
  not interoperable with anything in the field.
- The cost is a handful of extra kilobytes in the ClientHello and one extra
  scalar-mult-plus-KEM per handshake.

For signatures we go **pure ML-DSA**, not hybrid. Hybrid signatures double
every verification cost and solve a weaker problem (forgery) than hybrid KEM
solves (HNDL). The industry consensus has been shifting that way; we follow it.

## 4. Architecture

```
          ┌──────────────────────────────────────────────┐
          │                   caller                      │
          │   (TLS server, signing CLI, verifier CLI)    │
          └───────────────────┬──────────────────────────┘
                              │ provider.KEM, provider.Signature
                              ▼
          ┌──────────────────────────────────────────────┐
          │              crypto-provider                  │
          │   registry: name → backend implementation     │
          └──┬─────────────────┬──────────────────┬──────┘
             │                 │                  │
             ▼                 ▼                  ▼
       ┌──────────┐      ┌──────────┐      ┌──────────────┐
       │ liboqs   │      │ openssl  │      │ kms / hsm    │
       │ (sw)     │      │  3.5+    │      │ (stub)       │
       └──────────┘      └──────────┘      └──────────────┘
```

Three binaries live on top of that stack:

- `pqc-tls-server` / `pqc-tls-client` — hybrid TLS 1.3 demo.
- `pqc-sign` / `pqc-verify` — ML-DSA document signing.
- `providerctl` — list available providers, run a self-test, benchmark.

### Language and dependencies

Primary implementation: **Go 1.24 or newer**. Rationale:

- `crypto/tls` in Go 1.24 negotiates `X25519MLKEM768` out of the box; we do not
  need a C-library shim just to get a handshake on the wire.
- Single static binary is easy to drop into a sample.
- The provider abstraction maps naturally to Go interfaces.

For the second provider backend we use [`liboqs`](https://github.com/open-quantum-safe/liboqs)
via its Go bindings (CGo). This keeps us honest: if the abstraction only works
when both backends happen to be pure Go, it is not really an abstraction.

The signing CLIs use `crypto/mlkem` and `crypto/mldsa` from Go's standard
library where available (added in 1.24) and fall back to liboqs otherwise.

## 5. Capability 1 — Hybrid TLS (X25519 + ML-KEM-768)

### What we build

Two binaries: `pqc-tls-server` and `pqc-tls-client`. The server presents a
classical ECDSA P-256 certificate (we are not solving PKI here) and accepts
TLS 1.3 only. The client is configured to offer `X25519MLKEM768` *first* in its
supported groups, with plain `X25519` as a fallback.

### Wire-level behavior

The key-exchange group `X25519MLKEM768` is IANA codepoint **0x11EC**
(see [draft-kwiatkowski-tls-ecdhe-mlkem](https://datatracker.ietf.org/doc/draft-kwiatkowski-tls-ecdhe-mlkem/)).
The client's `key_share` entry for this group contains the concatenation
`X25519_public_key || ML-KEM-768_public_key` (32 + 1184 = 1216 bytes). The
server replies with `X25519_public_key || ML-KEM-768_ciphertext`
(32 + 1088 = 1120 bytes). Both sides derive the TLS handshake secret from
`X25519_shared || ML-KEM_shared_secret`, fed into the normal TLS 1.3 HKDF
schedule — no changes to the key schedule itself.

### Demonstration artifacts

1. A `make tls-demo` target that starts the server, runs the client, and prints
   the negotiated group.
2. A captured handshake (`handshake.pcap` plus a `tshark` summary committed as
   text) showing the `X25519MLKEM768` codepoint in the ClientHello and
   ServerHello, and the oversized `key_share` extensions.
3. An interop check against `openssl s_client -groups X25519MLKEM768` and
   against a public endpoint known to support the group (e.g. Cloudflare's
   `pq.cloudflareresearch.com`), gated behind an env var so offline runs still
   pass.

### Failure modes we exercise

- Client offers only `X25519MLKEM768`, server supports only classical groups →
  must fail cleanly with `HelloRetryRequest` logic exercised, no silent
  downgrade.
- MTU / amplification: the oversized ClientHello spans multiple TCP segments.
  The server must not assume one-read-one-record. A unit test forces a
  fragmented read.
- Malformed PQC key_share (wrong length, zero bytes) must surface as a TLS
  alert, not a panic.

## 6. Capability 2 — Document signing across the migration

### What we build

- `pqc-sign --alg {RSA-PSS-3072|Ed25519|ML-DSA-65} [--append] ... FILE`
- `pqc-verify --policy {any|all|pqc-required} --pubkeys DIR ... FILE`

`pqc-sign` writes a new envelope with one signature, or (with `--append`)
adds a signature to an existing envelope at `--out`. The latter is how
phase-1 cosigning works: the classical signer runs first, then the PQC
signer re-opens the envelope and appends.

### Envelope format (v2, multi-signature)

```
{
  v:    2,                          ; envelope version
  ts:   "<RFC 3339 UTC timestamp>",
  sigs: [
    {
      alg: "ML-DSA-65" | "RSA-PSS-3072" | "Ed25519",
      kid: "<sha256(public-key-bytes) hex>",
      sig: <binary signature>,
      ctx: "pqc-migration-sample/v1",
    },
    ... (more records; one per co-signer)
  ],
}
```

`ctx` is a domain-separation context. For ML-DSA-65 it is passed natively
(FIPS 204 ctx argument). For RSA-PSS and Ed25519 the stdlib provider
binds ctx via a FIPS-204-shaped prefix (`0x00 || len(ctx) || ctx || msg`),
so every algorithm agrees on what "ctx = pqc-migration-sample/v1" means.

### Verification policies

The policy flag mirrors the migration phase the deployment is in:

- `any` — at least one signature must validate against a trusted key.
  Phase 0 → 1 rollout: deployments that have not finished rolling out the
  PQC cosigner yet still accept classical-only documents.
- `all` — every signature in the envelope must validate, and every `kid`
  must be in the keyring. Strict dual-trust mode for high-value documents
  during the cutover.
- `pqc-required` — at least one PQC signature must validate. Phase 2
  onward: a document whose only valid signature is RSA is rejected,
  even if that RSA key is trusted. This is the lever that turns off
  classical acceptance without needing a flag day.

### Key management

Trust is expressed as a directory of public-key files, filename = `kid`.
A verifier trusts every file in it. No revocation list, no PKI — those
are production concerns called out in §10, not what this sample shows.

### Demonstration artifacts

- `make sign-demo` round-trips a sample document with ML-DSA-65 and
  cross-verifies through both providers.
- `make migrate-demo` walks the three phases above with actual commands,
  producing each envelope and running each policy. Phase 0 under
  `pqc-required` **fails** (and the demo asserts that failure); phase 1
  under `all` passes with both signatures validating; phase 2 passes
  under `pqc-required` with ML-DSA alone.
- `test/migration/migration_test.go` runs the same three phases as a unit
  test, plus two negative cases (tampered document, untrusted key).

## 7. Capability 3 — Crypto-provider abstraction

### Interfaces

Two interfaces, deliberately small. The same ones serve classical and
post-quantum algorithms — that is what makes the abstraction a *migration*
lever and not just a PQC wrapper. In Go:

```go
package pqc

type KEM interface {
    Name() string                                  // "ML-KEM-768"
    GenerateKey() (pub, priv []byte, err error)
    Encapsulate(pub []byte) (ct, ss []byte, err error)
    Decapsulate(priv, ct []byte) (ss []byte, err error)
}

type Signature interface {
    Name() string                                  // "ML-DSA-65"
    GenerateKey() (pub, priv []byte, err error)
    Sign(priv, msg, ctx []byte) (sig []byte, err error)
    Verify(pub, msg, ctx, sig []byte) error
}

type Provider interface {
    KEM(name string) (KEM, error)
    Signature(name string) (Signature, error)
}
```

Algorithm names are first-class strings, covering both halves of the
migration:

```go
const (
    AlgMLKEM768   = "ML-KEM-768"
    AlgMLDSA65    = "ML-DSA-65"
    AlgRSAPSS3072 = "RSA-PSS-3072"
    AlgEd25519    = "Ed25519"
)

func IsPQC(alg string) bool // used by the pqc-required verifier policy
```

A global registry maps provider names to constructors:

```go
pqc.Register("stdlib", newStdlibProvider)   // crypto/mlkem + classical + CIRCL mldsa
pqc.Register("circl",  newCirclProvider)    // CIRCL for both PQC algs
pqc.Register("kms",    newKMSProvider)      // stub that returns NotImplemented
```

Selection is by environment variable (`PQC_PROVIDER=liboqs`) with `stdlib` as
the default. The TLS and signing binaries never import a concrete backend.

### Conformance test

The hardest part of any crypto abstraction is proving the backends actually
behave the same way. We ship a conformance suite:

- **Cross-backend KEM:** generate a keypair with backend A, encapsulate with
  backend B, decapsulate with backend A, assert shared secrets match. Run both
  directions and both backends.
- **Cross-backend signature:** sign with A, verify with B; sign with B, verify
  with A. Include the empty message, a 1-byte message, a 1 MiB message, and a
  random `ctx` string.
- **Known-answer tests:** parse the NIST ACVP vectors for ML-KEM-768 and
  ML-DSA-65 and run each backend against them.

The conformance suite runs in CI for every provider that the build
environment supports. A new backend is not considered mergeable until it
passes.

### What the abstraction does *not* do

- It does not try to unify key serialization across backends. Public and private
  keys are opaque `[]byte` whose format is the provider's business. The TLS and
  signing code only ever round-trips keys through the same provider that
  generated them.
- It does not expose algorithm agility beyond the two names above. Adding
  ML-KEM-1024 or ML-DSA-87 is a matter of registering new names, not of adding
  a new abstraction layer.
- It does not try to look like PKCS#11. A real HSM backend will need extra
  calls (session management, PIN entry); that is the provider's problem, not
  the interface's.

## 8. Repository layout

```
pqc-migration-sample/
├── DESIGN.md                    ← this file
├── README.md                    ← how to build and run the three demos
├── Makefile                     ← tls-demo, sign-demo, conformance, bench
├── go.mod
├── cmd/
│   ├── pqc-tls-server/
│   ├── pqc-tls-client/
│   ├── pqc-sign/
│   ├── pqc-verify/
│   └── providerctl/
├── internal/
│   ├── pqc/                     ← interfaces + registry
│   ├── providers/
│   │   ├── stdlib/              ← Go crypto/mlkem, crypto/mldsa
│   │   └── liboqs/              ← CGo bindings
│   ├── envelope/                ← CBOR signature envelope
│   └── tlsconfig/               ← hybrid-TLS config helpers
├── test/
│   ├── conformance/             ← cross-backend + ACVP vectors
│   ├── vectors/                 ← NIST ACVP JSON (vendored)
│   └── handshake/               ← captured pcap + text summary
└── .github/workflows/ci.yml
```

## 9. Testing and CI

- **Unit tests** for the envelope parser, provider registry, and TLS config
  builder.
- **Conformance tests** as described in §7, run with each registered provider.
- **End-to-end tests** that start the TLS server on a loopback port and run the
  client against it; one test asserts `ConnectionState.CurveID` equals the
  hybrid group's IANA codepoint.
- **Interop smoke test** (opt-in, env-gated) against a public PQC-enabled
  endpoint and against `openssl s_client`.
- CI matrix: `{linux/amd64, linux/arm64, macOS/arm64}` × `{go 1.24, go
  1.25}`. liboqs is built in a separate job that pulls a pinned commit; the
  rest of the suite does not depend on it.

## 10. Migration and rollout considerations (for the enterprise reader)

Reviewers of this sample will often be weighing it against their own
production migration. This section captures what the sample *does not* solve
but what a real migration must:

1. **Inventory first.** You cannot migrate what you cannot enumerate. Catalog
   every TLS endpoint, every signature producer and verifier, every long-lived
   key, every embedded CA bundle.
2. **Hybrid everything that is externally observable, for now.** Pure PQC
   deployments are a one-way door; hybrid preserves the option to disable
   either half if a flaw is found.
3. **Key management.** ML-DSA private keys are ~4 KiB, ML-KEM private keys are
   ~2.4 KiB. Most HSM vendors are still adding native support. Plan for
   wrapped-key storage in the interim and for larger KMS payloads.
4. **Compliance.** FIPS 140-3 modules that include ML-KEM/ML-DSA are only now
   appearing (late 2025 onward). If your regulator requires FIPS-validated
   crypto, the provider abstraction in §7 is the lever: swap the software
   backend for a validated module without rewriting call sites.
5. **Observability.** Log the negotiated TLS group and the signature algorithm
   on every connection and verification. You need this to prove the migration
   is actually taking effect before you can turn classical algorithms off.
6. **Revocation and timestamping** for PQC signatures. Out of scope for this
   sample; essential in production.

## 11. Open questions

- Should the provider abstraction grow a **hybrid signature** type for the
  (small) set of use cases where hybrid signing is justified (long-lived
  firmware, code-signing roots)? Current answer: no, keep it out until a real
  caller needs it.
- Is CBOR the right envelope format, or should we use COSE (RFC 9052) so the
  sample aligns with existing signing ecosystems? Leaning COSE if it does not
  balloon the sample's dependency footprint.
- Do we add an **attestation** demo (signing a confidential-VM attestation
  report with ML-DSA) as a fourth capability, or keep the sample tight at
  three? Current answer: defer.

## 12. Implementation notes (deltas from the design)

Three things shifted during implementation, worth calling out so a reader can
reconcile the running code with this document:

1. **Second backend is `circl`, not `liboqs`.** liboqs requires CGo and a
   system install, which would have forced every reader to install a C library
   before `go build` worked. We ship `cloudflare/circl` as the second backend
   instead — still a genuinely independent ML-KEM-768 implementation (so the
   cross-backend KEM test is real), still uses CIRCL for ML-DSA-65 in both
   backends (so cross-backend signature tests are trivial by construction).
   See `internal/providers/liboqs/README.md` for what adding a real liboqs
   backend would look like; the abstraction is ready for it.

2. **Go toolchain bumped to 1.25.** CIRCL v1.6.5 declares `go 1.25.0`, so
   `go mod tidy` promoted the module from 1.24 to 1.25. Go's auto-toolchain
   handles this transparently for anyone with 1.24 installed. All features we
   rely on (`crypto/mlkem`, `tls.X25519MLKEM768`) still come from 1.24.

3. **`tls.ConnectionState` does not expose the negotiated `CurveID`** in
   Go 1.24/1.25 — the field is `testingOnlyCurveID`, unexported. The demo and
   the e2e test work around this with `--hybrid-only` on both peers: if the
   handshake succeeds when nothing else is on offer, the hybrid group was
   necessarily used. This is honest and deterministic; it also means we cannot
   log the negotiated group in the general-purpose server, which the code
   notes inline.

## 13. References

- NIST FIPS 203 (ML-KEM): <https://csrc.nist.gov/pubs/fips/203/final>
- NIST FIPS 204 (ML-DSA): <https://csrc.nist.gov/pubs/fips/204/final>
- `draft-kwiatkowski-tls-ecdhe-mlkem` — IANA codepoint for `X25519MLKEM768`
- Go 1.24 release notes — `crypto/mlkem`, `crypto/mldsa`, TLS group support
- Open Quantum Safe — <https://openquantumsafe.org/>
- Cloudflare, *The state of the post-quantum Internet* (ongoing series)
