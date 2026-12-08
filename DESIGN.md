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
       │ stdlib   │      │ circl    │      │ kms / hsm    │
       │          │      │          │      │ (extension)  │
       └──────────┘      └──────────┘      └──────────────┘
```

Two binaries live on top of that stack:

- `webapp` — the deployed service: TLS 1.3 server with `/healthz`,
  `/info`, `/sign`, `/pubkeys/{kid}`. `MODE=classical|hybrid|pqc-only`
  picks the migration phase.
- `democli` — a client used by `deploy/demo.sh` that drives the demo
  (connects, fetches `/info`, requests a signature, verifies locally).

### Language and dependencies

Primary implementation: **Go 1.24 or newer** (go.mod declares 1.25 via
CIRCL; Go's auto-toolchain picks it up). Rationale:

- `crypto/tls` in Go 1.24 negotiates `X25519MLKEM768` out of the box; we do not
  need a C-library shim just to get a handshake on the wire.
- A single static binary slots cleanly into a distroless container image.
- The provider abstraction maps naturally to Go interfaces.

Two backends ship: a `stdlib` backend using `crypto/mlkem` plus
[`cloudflare/circl`](https://github.com/cloudflare/circl) for ML-DSA-65
(no stdlib ML-DSA in 1.24/1.25), and a `circl` backend that uses CIRCL
for both. Having two keeps the abstraction honest — the cross-backend
conformance suite in `test/conformance` moves KEM public keys and
ciphertexts between them, and FIPS 203 says both sides must agree.

## 5. Capability 1 — Hybrid TLS (X25519 + ML-KEM-768)

### What we build

The `webapp` binary (`internal/webapp`, `cmd/webapp`) serves TLS 1.3 over
whichever groups its `MODE` selects:

- `classical` → `X25519`, `P-256` only (the "before" state).
- `hybrid`    → `X25519MLKEM768` preferred, `X25519` as fallback.
- `pqc-only`  → `X25519MLKEM768` only; a client that cannot offer it
  fails cleanly rather than downgrading.

The server presents a classical self-signed RSA-3072 (or ECDSA-P256)
cert generated in memory at startup. Server-certificate migration is a
separate project — see [MIGRATION.md §7.3](MIGRATION.md).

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

1. `make deploy && make demo` — three webapps in one Kubernetes
   namespace, one per MODE, and a demo script that connects to each.
2. `democli --hybrid-only` against each deployment: against the
   classical webapp it fails cleanly (no shared group); against the
   hybrid and pqc-only webapps it succeeds — a positive assertion that
   `X25519MLKEM768` was negotiated, since Go 1.24/1.25 does not expose
   the negotiated group through `tls.ConnectionState` (§12.3).

### Failure modes we exercise

- Client offers only `X25519MLKEM768`, server supports only classical groups →
  must fail cleanly, no silent downgrade. (`demo.sh` phase 0 covers this.)
- Server presents a non-RSA cert while client requires RSA auth, or vice
  versa — out of scope here; cert migration is its own project.

## 6. Capability 2 — Document signing across the migration

### What we build

The webapp's `POST /sign` endpoint takes the request body as the document
and returns a CBOR envelope carrying one or two signatures, depending on
the mode:

- `classical` → RSA-PSS-3072 only.
- `hybrid`    → RSA-PSS-3072 **and** ML-DSA-65 (dual-signed in one envelope).
- `pqc-only`  → ML-DSA-65 only.

A caller fetches the matching public keys from `GET /pubkeys/{kid}` and
verifies locally under whatever policy matches the phase it is in
(see below). `democli` is the reference implementation of that flow.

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

- `deploy/demo.sh` walks the three phases against the live Kubernetes
  deployment: phase 0 under `pqc-required` **fails** (and the demo
  asserts that failure); phase 1 under `all` passes with both
  signatures validating; phase 2 passes under `pqc-required` with
  ML-DSA alone.
- `test/migration/migration_test.go` runs the same three phases as a
  unit test, plus two negative cases (tampered document, untrusted key).
- `internal/webapp/server_test.go` exercises each mode through the HTTP
  surface and includes a "keys persist across restarts" test.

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
// kms/hsm would register here too: pqc.Register("kms", newKMSProvider)
```

Selection is by environment variable (`PROVIDER=stdlib|circl`, default
`stdlib`). The webapp and democli never import a concrete backend —
they take whatever the registry gives them.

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
├── DESIGN.md                    ← this file: crypto design
├── MIGRATION.md                 ← migration playbook for a running service
├── DEPLOYMENT.md                ← Kubernetes deployment detail
├── README.md                    ← orientation and quickstart
├── Dockerfile                   ← multi-stage, distroless, nonroot
├── Makefile
├── go.mod / go.sum
├── cmd/
│   ├── webapp/                  ← the deployed binary (MODE env picks phase)
│   └── democli/                 ← client used by deploy/demo.sh
├── internal/
│   ├── pqc/                     ← KEM + Signature interfaces + registry
│   ├── providers/
│   │   ├── stdlib/              ← crypto/mlkem + classical + circl mldsa
│   │   └── circl/               ← circl for both PQC algs
│   ├── envelope/                ← CBOR v2 multi-signature envelope
│   ├── tlsconfig/               ← TLS mode + self-signed cert helpers
│   └── webapp/                  ← HTTP server, tested independently
├── deploy/
│   ├── 00-namespace.yaml
│   ├── 10-webapp-classical.yaml
│   ├── 20-webapp-hybrid.yaml
│   ├── 30-webapp-pqc.yaml
│   ├── deploy.sh                ← minikube up → build → load → apply
│   └── demo.sh                  ← three-phase end-to-end check
└── test/
    ├── conformance/             ← cross-backend KEM + signature matrix
    └── migration/               ← phase 0→1→2 policy unit tests
```

## 9. Testing

- **Unit tests** for the envelope parser, provider registry, TLS config
  helpers, and every webapp handler (per mode).
- **Conformance tests** as described in §7, run against every
  registered provider.
- **Migration tests** that build each phase's envelope through the public
  API and check `any` / `all` / `pqc-required` decide as expected,
  including negative cases (tampered doc, untrusted key).
- **End-to-end** via `deploy/demo.sh` against the live cluster — not a
  `go test`, but the deploy script exits non-zero if any phase misbehaves.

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

Two things worth calling out so a reader can reconcile the running code
with this document:

1. **Go toolchain bumped to 1.25.** CIRCL v1.6.5 declares `go 1.25.0`, so
   `go mod tidy` promoted the module from 1.24 to 1.25. Go's auto-toolchain
   handles this transparently for anyone with 1.24 installed. All features we
   rely on (`crypto/mlkem`, `tls.X25519MLKEM768`) still come from 1.24.

2. **`tls.ConnectionState` does not expose the negotiated `CurveID`** in
   Go 1.24/1.25 — the field is `testingOnlyCurveID`, unexported. The webapp
   and `democli` work around this with `--hybrid-only` on the client: if
   the handshake succeeds when nothing else is on offer, the hybrid group
   was necessarily used. The webapp therefore cannot log the negotiated
   group on a per-connection basis; it logs the mode and cipher instead.

## 13. References

- NIST FIPS 203 (ML-KEM): <https://csrc.nist.gov/pubs/fips/203/final>
- NIST FIPS 204 (ML-DSA): <https://csrc.nist.gov/pubs/fips/204/final>
- `draft-kwiatkowski-tls-ecdhe-mlkem` — IANA codepoint for `X25519MLKEM768`
- Go 1.24 release notes — `crypto/mlkem`, `crypto/mldsa`, TLS group support
- Open Quantum Safe — <https://openquantumsafe.org/>
- Cloudflare, *The state of the post-quantum Internet* (ongoing series)
