# Design: classical → PQC migration of an HTTPS REST service

**Status:** Draft · **Owner:** saanvijay · **Last updated:** 2026-12-08

## 1. Summary

A single webapp binary serves a two-endpoint REST API over TLS 1.3. The
same binary runs in two modes, one deployment per mode:

- **classical** — the pre-migration state: classical TLS 1.3 key exchange
  (`X25519`, `P-256`), RSA-3072 self-signed server cert.
- **pqc**       — the post-migration state: hybrid PQC key exchange
  (`X25519MLKEM768`, no classical fallback), *the same* RSA-3072
  self-signed server cert.

The **API behaviour is byte-identical** in both modes. The migration
changes one thing on the wire — the TLS key-exchange group — and
nothing above it.

## 2. Scope and non-goals

### Scope

- Show that migrating the TLS 1.3 KEM to `X25519MLKEM768` (FIPS 203) is
  (a) sufficient to defend against harvest-now-decrypt-later, and
  (b) transparent to every caller of the REST API.
- Make the migration a standard Kubernetes rolling update: `kubectl set
  env deploy/webapp MODE=pqc`, no image rebuild, no downtime.
- Honestly document the second cryptographic axis — the server
  certificate's signature algorithm — and why this sample does not move it.

### Non-goals

- A PQC-signed (ML-DSA) server certificate. Go's stdlib `crypto/tls`
  does not negotiate ML-DSA signature algorithms in handshakes as of
  Go 1.25, and no public CA issues ML-DSA certs today. Cert migration
  is a distinct project; §3.2 below explains why that is fine.
- Mutual TLS, PKI, revocation, HSM/KMS integration. Out of scope.
- Application-layer signing or hashing. [MIGRATION.md](MIGRATION.md)
  covers those axes for a general service; this sample is strictly TLS.

## 3. Threat model and why the KEM is what moves

### 3.1 HNDL — the thing you actually migrate against

A passive attacker captures a TLS 1.3 handshake today. The ClientHello
and ServerHello carry the ephemeral key-exchange public values; the
rest of the connection is encrypted under a key derived from those. If,
years from now, a cryptographically-relevant quantum computer breaks
the classical key exchange (ECDH-X25519 or ECDH-P-256), the attacker
recovers the session key *retroactively* and decrypts the captured
ciphertext.

For a financial, healthcare, government, or confidential-computing
workload, "ciphertext made today is readable in 2035" is the risk that
drives the migration decision. Hybrid PQC KEM
(`X25519MLKEM768`, IANA codepoint `0x11EC`) is the defence: the session
key is secure as long as *either* X25519 or ML-KEM-768 holds, so even
a full break of X25519 leaves the session confidential.

### 3.2 What the server certificate actually does

In TLS 1.3 the server cert is used for:

1. Proving to the client that the server possesses a particular private
   key, via a signature in the CertificateVerify message.
2. Establishing trust via the issuing CA's own signature on the cert.

Neither of these touches the key-exchange output. A quantum attacker
who breaks RSA tomorrow can forge *new* signatures and impersonate the
server in *new* handshakes — but cannot decrypt a handshake recorded
today. Cert migration is therefore about **future impersonation**, not
HNDL.

That reshapes the priorities:

| Axis                     | Attack it enables when broken | Urgency today |
|--------------------------|-------------------------------|----------------|
| TLS KEM                  | Retroactive decryption (HNDL) | Act now        |
| Server cert signature    | Future impersonation           | When the ecosystem is ready |

This sample migrates the first axis because that is both the urgent one
and the one Go's stdlib already supports.

### 3.3 What a cert migration would need

- A CA that issues ML-DSA (FIPS 204) certs. None of the public TLS
  CAs do as of late 2026. Internal CAs can.
- A TLS stack that negotiates ML-DSA signature algorithms in the
  handshake. Go 1.24/1.25 does not. OpenSSL 3.5 does (partially), and
  BoringSSL has experimental support.
- Updated clients that trust the new issuing CA.

When all three line up, the migration is: generate ML-DSA key material,
have the CA issue a new cert on it, rotate. This sample's TLS config
helper (`internal/tlsconfig/tlsconfig.go`) already selects the cert
type via `CertType`; adding `CertType("ml-dsa-65")` would be a one-
package change when stdlib Go lets us.

## 4. Architecture

```
            ┌────────────────────────────────────────────┐
            │     caller (curl, democli, any HTTPS      │
            │     client)                                │
            └──────────────────┬────────────────────────┘
                               │ HTTPS (TLS 1.3)
                               ▼
            ┌────────────────────────────────────────────┐
            │     webapp binary                          │
            │   ┌──────────────────────────────────┐    │
            │   │  cmd/webapp (env → Config)       │    │
            │   └──────────────┬───────────────────┘    │
            │                  │                         │
            │   ┌──────────────▼───────────────────┐    │
            │   │  internal/webapp.Server          │    │
            │   │   GET  /info    GET  /healthz    │    │
            │   │   POST /setinfo                   │    │
            │   └──────────────┬───────────────────┘    │
            │                  │ TLSConfig()            │
            │   ┌──────────────▼───────────────────┐    │
            │   │  internal/tlsconfig              │    │
            │   │   groups per Mode, self-signed    │    │
            │   │   cert per CertType               │    │
            │   └───────────────────────────────────┘    │
            └────────────────────────────────────────────┘
                               │
                               │   Kubernetes Deployment, replicas=1,
                               │   image pqc-migration-sample:dev,
                               │   env MODE={classical|pqc}
                               ▼
```

Two deployments live in the `pqc-migration` namespace with the same
image and manifests, differing only in `MODE`.

## 5. The TLS mode knob

Modes are selected at startup from the `MODE` env var. The relevant code:

```go
// internal/tlsconfig/tlsconfig.go
func groupsForMode(m Mode) []tls.CurveID {
    switch m {
    case ModePQC:
        return []tls.CurveID{tls.X25519MLKEM768}  // hybrid-only
    default:
        return []tls.CurveID{tls.X25519, tls.CurveP256}
    }
}
```

**classical** offers `X25519` and `P-256`. Any TLS 1.3 client that can
reach a Chrome tab from 2018 can connect.

**pqc** offers *only* `X25519MLKEM768`. A client that cannot advertise
the hybrid group fails cleanly with a TLS alert — no silent downgrade.
In Go 1.24/1.25 clients, `X25519MLKEM768` is on by default and is
advertised ahead of `X25519`, so a default Go client connects without
any configuration. OpenSSL ≥ 3.5, Chrome ≥ 124, Firefox ≥ 132, and
BoringSSL all do the same.

### Why hybrid-only in PQC mode (and not hybrid-with-fallback)?

This sample demonstrates the *end state* of the TLS migration, not the
cutover window. A real rollout keeps `X25519` as a fallback until
observability shows the hybrid group being negotiated on >99% of
connections, then removes the fallback. See
[MIGRATION.md §7.4](MIGRATION.md) for that gate.

The hybrid-only end state is also what makes the demo honest: Go
1.24/1.25 does not expose the negotiated `CurveID` on
`tls.ConnectionState` (the field is `testingOnlyCurveID`, unexported),
so the only way to *assert* hybrid KEM negotiation from the application
is to have nothing else on offer. `demo.sh` does exactly that.

## 6. The API

Two handlers, both under TLS 1.3.

### `GET /info`

Returns the country facts plus the current TLS and cert configuration
the deployment is serving with:

```json
{
  "country": "India",
  "capital": "New Delhi",
  "largest_city": "Mumbai",
  "population": 1430000000,
  "tls_mode": "pqc",
  "tls_groups": ["X25519MLKEM768"],
  "cert_type": "rsa-3072"
}
```

The `tls_mode`, `tls_groups`, and `cert_type` fields let a caller or
dashboard observe what the deployment is actually doing without
inspecting the handshake or reading pod env vars. They are the primary
affordance the migration project needs during a rollout.

### `POST /setinfo`

Mutates the in-memory population counter by a bounded delta:

```json
POST /setinfo
Content-Type: application/json

{"delta": 15}
```

Validation: `10 ≤ delta ≤ 20` (constants `webapp.MinDelta` and
`webapp.MaxDelta`). Updates use `atomic.Int64`, so concurrent setinfo
calls are well-defined without a mutex. Negative values and values
outside the range return HTTP 400. Unknown JSON fields are rejected,
so a client that adds a new field in a future revision gets a hard
error and cannot drift silently.

### Why this specific shape?

Two endpoints are enough to exercise:

- A read path where the response advertises the server's crypto state
  (migration-observability).
- A write path with input validation (demonstrates that a real request
  is processed, not just a probe).

A richer app would add more endpoints; it would not add new migration
axes. The TLS mode knob is orthogonal to the handler count.

## 7. Deployment model

Two Deployments, each `replicas: 1`, each pointing at the same image
with `imagePullPolicy: IfNotPresent` (image is `minikube image load`-ed,
not pulled from a registry). Each has a NodePort Service:

| Deployment         | NodePort |
|--------------------|----------|
| webapp-classical   | 30443    |
| webapp-pqc         | 30445    |

On Linux (or macOS with a non-docker minikube driver) the NodePort is
directly reachable; on macOS with the docker driver the demo wraps the
services with `kubectl port-forward`. See
[DEPLOYMENT.md §3](DEPLOYMENT.md).

An in-place migration is a `kubectl set env deploy/webapp-classical
MODE=pqc` followed by the standard rolling update. See
[DEPLOYMENT.md §5](DEPLOYMENT.md).

## 8. Repository layout

```
pqc-migration-sample/
├── DESIGN.md                   ← this file: TLS crypto design
├── MIGRATION.md                ← broader migration playbook
├── DEPLOYMENT.md               ← Kubernetes deployment detail
├── README.md                   ← orientation and quickstart
├── Dockerfile                  ← multi-stage, distroless, nonroot
├── Makefile
├── go.mod                      ← zero third-party deps
├── cmd/
│   ├── webapp/                 ← the deployed binary
│   └── democli/                ← REST client used by demo.sh
├── internal/
│   ├── tlsconfig/              ← TLS mode + self-signed cert helpers
│   └── webapp/                 ← HTTP server, tested independently
└── deploy/
    ├── 00-namespace.yaml
    ├── 10-webapp-classical.yaml
    ├── 30-webapp-pqc.yaml
    ├── deploy.sh
    └── demo.sh
```

## 9. Testing

- **Unit tests** in `internal/webapp` cover both modes through the HTTP
  surface, both endpoints, bounds-checking on `delta`, and rejection
  of unknown JSON fields.
- **End-to-end** via `deploy/demo.sh` against the live cluster. The
  script exits non-zero if any of the following fail:
  - `democli --url $CLASSICAL --delta 15` succeeds.
  - `democli --url $CLASSICAL --hybrid-only` fails (no shared KEM).
  - `democli --url $PQC --hybrid-only --delta 15` succeeds.
  - `/info` on the PQC deployment reports `tls_mode: pqc` and
    `tls_groups: [X25519MLKEM768]`.

## 10. Implementation notes (deltas from the spec)

- **Go toolchain:** `go.mod` declares `go 1.25`. Go's auto-toolchain
  handles this transparently for anyone with 1.24 installed. We rely
  on `tls.X25519MLKEM768` (added in 1.24) and `crypto/mlkem` (added
  in 1.24).
- **Zero third-party Go deps.** The scope reduction to "just the TLS
  axis" made the provider abstraction and CBOR envelope vestigial;
  they were removed with the signing code. Pure stdlib keeps the
  Dockerfile small and the dependency story simple.
- **Negotiated group is not observable from Go.**
  `tls.ConnectionState` exposes version and cipher but not the chosen
  curve/KEM (`testingOnlyCurveID` is unexported). The webapp's `/info`
  reports what the server *offered* based on its MODE; the client-side
  assertion that hybrid was actually used is made by the
  `--hybrid-only` demo check.

## 11. References

- NIST FIPS 203 (ML-KEM): <https://csrc.nist.gov/pubs/fips/203/final>
- `draft-kwiatkowski-tls-ecdhe-mlkem` — IANA codepoint for `X25519MLKEM768`
- Go 1.24 release notes — `crypto/mlkem`, `tls.X25519MLKEM768`
- Chrome PQC status: <https://blog.chromium.org/2024/05/advancing-our-amazing-bet-on-asymmetric.html>
- Cloudflare: <https://blog.cloudflare.com/post-quantum-for-all/>
