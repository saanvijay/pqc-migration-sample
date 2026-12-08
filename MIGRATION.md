# Migrating a running application to PQC without downtime

**Status:** Draft · **Owner:** saanvijay · **Last updated:** 2026-12-08

**Companion to [DESIGN.md](DESIGN.md).** DESIGN describes the sample
*codebase*; this document describes the *process* an existing production
application follows to migrate from classical crypto (RSA, ECDSA, ECDH)
to NIST-standardized post-quantum algorithms (ML-KEM, ML-DSA), keeping
every component serving traffic throughout.

## 1. Summary

You have a running service. It already uses:

- **TLS** for transport — inbound to the service, outbound to dependencies,
  and (perhaps) mTLS for service-to-service.
- **Digital signatures** — for signed documents, release artifacts, JWTs,
  software bills of materials, audit logs, or anything else whose integrity
  outlives one session.
- **Hashing** — for integrity, HMACs, password storage, content addressing,
  Merkle trees, token binding.

You want to migrate all three to PQC without a flag day, without a user-
visible outage, and with a safe rollback at every step. This is a *process*
problem, not a crypto problem: the primitives exist and are standardized
(FIPS 203/204, August 2024). The hard part is replacing them under live
traffic while preserving compatibility with everything you don't control.

### What "no downtime" means in this document

1. **No availability gap.** The service continues to accept and serve requests
   at every stage. No scheduled maintenance window is required.
2. **No compatibility gap.** Peers that have not yet migrated continue to
   interoperate. External artifacts signed under the old scheme remain
   verifiable for their useful life.
3. **Every step is reversible for at least one phase.** A rollback of a
   phase-N change is allowed until phase N+1 removes the old path.

### What this document is NOT

- A primer on ML-KEM or ML-DSA — [DESIGN.md §3](DESIGN.md) covers that.
- A recommendation to migrate hashing to anything exotic. **SHA-2 and SHA-3
  are already PQC-safe.** The interesting question is what, if anything, in
  your hashing surface is SHA-1 or MD5 — see §10.
- A procurement document for HSM/KMS vendors.

## 2. The three surfaces and what each needs

| Surface                 | Classical today        | PQC target                           | Hybrid possible? | Hard constraint                            |
|-------------------------|------------------------|--------------------------------------|------------------|--------------------------------------------|
| TLS key exchange        | X25519 / P-256 ECDH    | ML-KEM-768 (hybrid: `X25519MLKEM768`) | Yes, standard    | Peers on both sides must support the group |
| TLS server auth (certs) | RSA-2048/ECDSA-P256    | ML-DSA-65 certs (future)              | Via composite    | CA, OS trust store, TLS stack support      |
| Digital signatures      | RSA-PSS / ECDSA / Ed25519 | ML-DSA-65 (and SLH-DSA where state-free hash sigs fit) | Dual-sign | Verifiers must accept both during cutover  |
| Hashing (integrity/HMAC)| SHA-256, HMAC-SHA-256  | **Keep as-is** (Grover halves to 128-bit; still strong) | n/a | Replace SHA-1 / MD5 if any remain          |
| Password storage        | Argon2 / bcrypt / scrypt | **Keep as-is** (not asymmetric)      | n/a              | None                                       |
| KEM for at-rest encryption | RSA-OAEP, ECIES     | ML-KEM-768                            | Hybrid KEM combiner | Re-encryption or re-wrapping of existing data |

The three capabilities the sample codebase exercises
([hybrid TLS, ML-DSA signing, provider abstraction](DESIGN.md)) map directly
onto the first three rows. The rest of this document explains how a real
service drives each row through its migration under live traffic.

## 3. The core invariant: write two, read many

The single idea that makes every phase reversible is this:

> At any point during the migration, every artifact the service produces
> must be **verifiable by both the old and new verifier populations**, and
> every artifact the service is asked to verify may come from **either**
> population.

Concretely:

- A signed document carries **both** an RSA signature and an ML-DSA signature
  for the entire cutover window.
- A TLS handshake negotiates a **hybrid** group that is secure if *either*
  X25519 or ML-KEM holds.
- A verifier accepts a document when **the current policy** says enough
  signatures of the right kinds are valid — see the `any` / `all` /
  `pqc-required` policies in [DESIGN.md §6](DESIGN.md).

Rollback then reduces to **changing policy, not changing artifacts**.
Every artifact the service has issued since phase 1 is still accepted at
every later phase, and issuance is never where a rollback bites.

## 4. Before anything else: inventory and instrumentation (phase 0)

You cannot migrate what you cannot see. Phase 0 changes no algorithm; it
makes the status quo observable.

### 4.1 Static inventory — the crypto bill of materials

Scan the service and its deployed dependencies for crypto call sites.
Produce a table with one row per call site:

| Call site       | Direction | Algorithm | Key size | Artifact lifetime | Peer control |
|-----------------|-----------|-----------|----------|-------------------|--------------|
| `edge/tls.go`   | inbound   | TLS 1.2+1.3, X25519/P-256 | — | session | external |
| `signing/release.go` | out  | RSA-PSS 2048 | 2048 | **10 years** | our verifiers + partners |
| `jwt/mint.go`   | out       | RS256     | 2048     | 15 min            | our APIs |
| `webhook/sign.go` | out     | HMAC-SHA-256 | 256   | 24 h              | partners |
| `db/column.go`  | at-rest   | AES-256-GCM | 256     | **indefinite**    | ours       |

Artifact lifetime and peer control are the two columns that determine
migration order:

- **Long lifetime + external peer** → migrate first. These are HNDL-vulnerable
  for the longest, and every day the peer hasn't rolled out their verifier
  is a day you must emit the classical signature alongside the PQC one.
- **Short lifetime + internal peer** → migrate last. A 15-minute JWT signed
  under RS256 today is irrelevant to a quantum adversary; swapping it is
  cheap but low-value and can wait until the hard cases are done.

### 4.2 Dynamic inventory — what's actually on the wire

Static scanning misses:

- Algorithms a dependency chose at runtime (library defaults that changed).
- Peers that negotiated an older cipher suite that you still accept.
- Dead code paths you plan to delete.

Add logging at every call site *for 30 days* before writing any migration
code:

- TLS: log the negotiated version, cipher suite, and (where exposed) the
  key-exchange group, per connection.
- Signatures: log algorithm and key id on every sign and verify.
- At-rest: log the KEM id on every unwrap.

Feed to a dashboard with one line per surface. **You are not ready to
migrate a surface until its traffic for the chosen algorithm is >99%**.

### 4.3 Deliverable at end of phase 0

- A CBOM (crypto bill of materials) for the service.
- 30 days of traffic by algorithm, with a tail analysis for the bottom 1%.
- A written migration order, by surface, agreed with the dependencies that
  will receive your migrated artifacts.

## 5. Phase 1: introduce the provider abstraction (algorithm-neutral)

The migration begins with an algorithm-neutral refactor. Replace every
crypto call site with a call through a crypto-provider shim — see
[DESIGN.md §7](DESIGN.md) for the exact interface shape. At this phase:

- The default algorithm is **still the classical one** (`RSA-PSS-2048`,
  `ECDSA-P256`, …).
- The shim adds one function call per operation. That's it. No new
  algorithms, no new wire formats, no new keys.
- Every CI job, every integration test, and every canary passes **because
  nothing functional changed**.

Why this is its own phase: it isolates the structural change from the
cryptographic change. A regression caught now is a regression in the shim,
not in the algorithm.

### Gate to phase 2

- Shim is on every call site (grep enforces this as a lint rule).
- Shim's conformance test suite passes (see [DESIGN.md §7](DESIGN.md)).
- One full release cycle has elapsed with the shim in production, with no
  elevated error rate on any surface.

## 6. Phase 2: dual-sign new artifacts (signatures)

The signature surface moves first because it is both the most load-bearing
for HNDL and the one where producer and consumer can be rolled out
independently.

### 6.1 Rollout

Enable dual signing on the **issuers** first, with a feature flag per
artifact type. An issuer running with the flag on:

1. Generates the classical signature (as today).
2. Generates the ML-DSA signature over the same message and ctx.
3. Emits **both** inside the artifact's envelope. For a new envelope
   format, use the multi-signature CBOR shape shown in
   [DESIGN.md §6](DESIGN.md); for a legacy format that carries a single
   signature field, add the ML-DSA signature in a sidecar field or a
   companion artifact.

The verifier population stays on `policy=any` throughout phase 2. New
artifacts have both signatures; old artifacts have only the classical
one. Both are accepted.

### 6.2 Hard constraint: the envelope format

If the existing format is RSA-signed PKCS#7 or a bespoke `{data, sig}`
pair, you need to either:

- Add a new, versioned envelope and migrate issuers + verifiers to it
  (preferred; see the CBOR v2 envelope in [DESIGN.md §6](DESIGN.md)); or
- Keep the old envelope for RSA and ship the ML-DSA signature as a sibling
  file / separate field, documenting the binding (same `kid`, same `ts`,
  same canonical message).

Either way, **do not conflate the two signatures into a single opaque
blob**. Verifiers in later phases need to inspect "is there a PQC
signature here" without parsing-and-re-verifying.

### 6.3 Gate to phase 3

- 100% of new artifacts carry both signatures for ≥ 30 days.
- A sample verifier has validated the ML-DSA half of 1000 artifacts
  end-to-end (shadow verification; failures are logged but do not reject).
- Key material is in place: ML-DSA private keys exist in production
  storage with the same operational posture (backups, access controls,
  rotation ceremony) as the classical keys.

## 7. Phase 3: hybrid TLS

TLS moves next. The plan differs for inbound and outbound.

### 7.1 Inbound TLS

Enable `X25519MLKEM768` in the server's supported groups, **keeping**
`X25519` and `P-256` as fallbacks. Every modern client (Chrome, Firefox,
OpenSSL ≥ 3.5, Go ≥ 1.24, BoringSSL) will negotiate the hybrid group
automatically; older clients continue to use their best classical group.

Risks to watch:

- **ClientHello size.** The hybrid `key_share` is ~1.2 KiB, pushing the
  ClientHello past 1500 bytes. Some middleboxes misbehave on multi-record
  TLS handshakes. Observability from §4.2 tells you whether your traffic
  is clean before you enable it widely.
- **Downgrade in load balancers.** If a layer-4 LB fronts TLS, the hybrid
  group is transparent. If a layer-7 LB *terminates* TLS, that LB is the
  surface being migrated — the backend sees only HTTP. Treat that LB as
  the TLS endpoint and run phase 3 against it.

### 7.2 Outbound TLS (service calling a dependency)

Enable the hybrid group in the client config, with classical fallback.
Nothing changes for peers that don't support it yet. Record the negotiated
group per connection; use it as a dashboard to drive peer-migration
conversations with the dependencies that haven't moved.

### 7.3 TLS server certificates are a separate migration

The sample deliberately uses classical server certs
([DESIGN.md §2 non-goals](DESIGN.md)). In production the certificate
migration is bounded by:

- Your CA supporting PQC signature algorithms (not generally available in
  public CAs as of late 2026).
- The OS and TLS stack accepting such certs.
- Code that pins or inspects cert chains.

Keep classical server certs through the window where hybrid KEM has been
deployed but PQC certs aren't yet practical. This is explicit and safe:
the KEM half defends against HNDL today, which is the acute risk.

### 7.4 Gate to phase 4

- >99% of inbound TLS connections negotiate the hybrid group for ≥ 30 days.
- Outbound: every strategic dependency negotiates the hybrid group, or has
  a migration schedule you have agreed to.

## 8. Phase 4: raise the bar on verification

This is the quiet phase that makes the whole migration real.

### 8.1 Signatures: flip policy from `any` to `all` (or `pqc-required`)

Verifiers stop accepting classical-only artifacts.

- Internal verifiers flip first — you control them. Move to
  `policy=pqc-required` for artifacts whose issuers are known to have
  completed phase 2.
- For artifacts from external issuers, stay on `policy=any` (or tighten
  to `all`) until those issuers confirm phase 2 complete on their end.

Observability from §4.2 is what makes this safe. You know, per issuer,
whether PQC signatures are reliably present *before* the verifier refuses
their absence. The flip is a one-line config change.

### 8.2 TLS: remove the classical fallback at the edges you control

Server-side, drop `X25519` from `CurvePreferences` so only
`X25519MLKEM768` remains. Clients that cannot negotiate the hybrid group
now fail cleanly instead of silently downgrading. Do this **only** after
§7.4's gate is met with margin — a few 9s of margin.

**Do not** remove the classical fallback from the server if any inbound
traffic comes from clients outside your control that have not migrated.
The sample's `--hybrid-only` flag and
[`TestNoDowngrade`](test/handshake/handshake_test.go) exist to make this
configuration a first-class option; whether to use it in production is a
risk conversation, not a code conversation.

### 8.3 Gate to phase 5

- All internal verifier populations are on `pqc-required` for the
  artifact types whose issuers are internal.
- No elevated error rate for 30 days.
- Externally-sourced artifact types still accept classical — called out
  explicitly in a document, with a sunset date tied to the external
  issuer's own migration.

## 9. Phase 5: sunset the classical path

The service stops *producing* classical signatures. It still *verifies*
them, because old artifacts are still in flight.

- Issuers stop emitting the classical half of dual signatures — the
  envelope now has one `sigs` entry, ML-DSA-65.
- Classical signing keys stop being exercised in production but are
  **retained** for emergency re-signing during the sunset window.
- Classical verification stays on for as long as the **longest-lived
  outstanding artifact** might still be presented. For a 10-year
  release-signing certificate, that is 10 years from the last classical
  issuance.

The end state (phase 6) is classical verification off. Most services
reach it by attrition rather than by ceremony — at some point no caller
has presented a classical signature for N months, and the code path is
deleted during a routine cleanup.

## 10. Hashing: what to migrate, and what not to

A reader expecting a "hash function upgrade" section will be disappointed,
because there is largely not one.

### 10.1 What stays as-is

- **SHA-256, SHA-384, SHA-512.** Grover's algorithm gives a quadratic
  speedup against preimage search, effectively halving the preimage
  security. SHA-256 at ~128-bit post-Grover security is still above the
  NIST floor for symmetric-equivalent strength. No action required.
- **HMAC-SHA-256 and HMAC-SHA-512.** The HMAC construction is PQC-safe
  for the same reason.
- **Password hashing (Argon2, scrypt, bcrypt).** Not affected by quantum
  attacks any more than by classical ones; memory-hard functions resist
  both.
- **AES-256.** Grover halves it to 128-bit effective; still strong. AES-128
  is marginal post-Grover; migrate to AES-256 if you have not already.

### 10.2 What to migrate

- **MD5 and SHA-1.** Not a PQC issue — a pre-PQC hygiene issue. If your
  CBOM found either, replace with SHA-256 or SHA-384 now; the migration
  is cheaper when batched with the PQC work.
- **Truncated SHA-2 under 128 bits of output** used for anything other
  than non-security integrity checks.
- **Hash-based signatures with classical parameters** if you build code
  signing on XMSS/LMS/SLH-DSA — pick parameter sets whose output size
  gives at least 128 bits post-Grover; this is a parameter choice, not a
  construction change.

### 10.3 What people sometimes propose, and shouldn't

- "Switch everything to SHA-512 or SHA-3 for PQC." No. SHA-2 at 256 bits
  is already fine. Switching costs compatibility and buys nothing.
- "Use a PQC 'hash function'." Hash functions are not asymmetric; there
  is no PQC analogue. If someone proposes this, the discussion has gone
  off the rails.

## 11. Key management during the window

The dual-stack period introduces real operational weight:

- **Twice as many signing keys.** Every issuer now has a classical key
  and an ML-DSA key. Access control, rotation ceremony, backups, HSM
  slot count — all double. Budget accordingly.
- **Key sizes grow.** ML-DSA-65 public keys are ~1.9 KiB and private keys
  are ~4 KiB, versus ~0.3 KiB for an RSA-3072 private key. Column widths,
  HSM slot sizes, serialization buffers all need checking.
- **HSMs and cloud KMSes are catching up.** FIPS 140-3 modules with
  native ML-KEM / ML-DSA support are only now being certified (late
  2025–2026). Interim pattern: keep PQC private keys software-wrapped
  under a classical HSM key — the private key only ever decrypts
  in-memory inside a confidential VM or an attested enclave. The
  provider abstraction accommodates this with a "kms" backend — a new
  package under `internal/providers/` that calls `pqc.Register("kms", …)`
  in its `init()`. No call site in the webapp would need to change.
- **Rotation ceremony needs re-rehearsing.** The classical ceremony
  moved 2–3 KiB; the PQC ceremony moves 6 KiB. The mechanics are the
  same but every script that assumed a certain byte count needs checking.

## 12. Rollback strategy

Rollback is not a separate plan — it is a property of phases 1 through 4.
Here is what reversal looks like at each phase:

| Phase ending                   | Reversal                                                              |
|--------------------------------|-----------------------------------------------------------------------|
| 1 — abstraction shipped        | Revert the shim release. Zero-functional change still applies.        |
| 2 — dual-signing enabled       | Disable the dual-signing flag. Issuers go back to classical-only. Artifacts from the dual window remain valid under `policy=any`. |
| 3 — hybrid TLS at the edges    | Remove `X25519MLKEM768` from `CurvePreferences`. Clients fall back to classical with no action on their side. |
| 4 — verifier on `pqc-required` | Lower policy back to `any`. Already-issued dual artifacts still verify. |
| 5 — classical signing off      | Re-enable dual-signing flag; let the classical keys do a run of emergency re-signs. **Keys must still exist** — this is why they are retained. |

Phase 5 rollback is the one that requires forethought: you must retain
the classical keys for the length of the longest reasonable rollback
window (6 months is a defensible default). Phase 6 (classical verify
off) is **not** reversible — it is the end of migration and assumes no
rollback is needed because no classical artifacts remain in flight.

## 13. Externally-exposed surfaces

The hard problems are at the boundaries you don't own:

- **Partner webhooks you sign.** The partner is your verifier. They
  migrate at their own pace. Your issuer stays dual-signing until
  every partner has confirmed phase 2 complete *on their side*. The
  verifier policy they run is their choice; your only levers are
  staying dual and publishing a clear sunset date.
- **Partner APIs you call.** They are the issuer; you are the verifier.
  Run `policy=any` and log the algorithm per received artifact; use the
  log to drive the conversation with partners whose issuance is still
  classical-only.
- **Standards-bound protocols.** SAML, OIDC, JWT, CMS/CAdES, X.509 — all
  acquire PQC profiles on standards-body timelines, not yours. Track the
  draft status; implement when the profile stabilises; expect a long
  "both in production" window.
- **Firmware and embedded devices.** Devices in the field that cannot be
  updated are the end-of-life boundary of your migration. Document the
  device cohorts whose classical-only crypto will outlive your sunset
  plan, and decide whether you accept that risk or carve them out of
  scope.

## 14. Observability

Across every phase, the same three questions drive every decision:

1. **What algorithm is actually being used, by whom, how often?**
   One dashboard per surface, with per-call-site breakdown and a 30-day
   tail view. Without this, "we're at >99% hybrid" is a guess.
2. **What is the error rate on the new path, and how does it compare to
   the classical path?** A regression in ML-DSA verification that
   affects 0.1% of traffic is invisible in aggregate but is a real
   bug; per-algorithm error metrics catch it.
3. **How much time do we have before the next phase gate?** Every phase
   has an entry gate and an exit gate from §4 through §9. The dashboard
   shows progress against both.

Specific metrics worth adding:

- TLS: `tls_handshakes_by_group{group=...}` counter per listener and
  per outbound target.
- Signatures: `signatures_by_alg{alg=..., surface=...}` counter on both
  sides of each boundary.
- Verification failures: break down by algorithm and by failure reason
  (unknown key, invalid signature, format error) — the three have
  different causes and need different fixes.

## 15. What this codebase proves and what it does not

This repo demonstrates the **TLS slice** of the migration only:

- A tiny HTTPS REST API (`/info` + `/setinfo`) served over TLS 1.3.
- A classical deployment (`X25519`, `P-256` KEM; RSA-3072 cert) and a
  PQC deployment (`X25519MLKEM768` KEM only; **same** RSA-3072 cert).
- A demo that asserts (i) the API is byte-identical on both, (ii) a
  hybrid-only client is cleanly rejected by the classical deployment,
  and (iii) the PQC deployment accepts it. See
  [DESIGN.md](DESIGN.md) for the TLS design and
  [DEPLOYMENT.md](DEPLOYMENT.md) for the Kubernetes mechanics.

What the sample *does not* carry, but what a real migration project
must still address — this whole document is the playbook for:

- The signature axis (§6) — document signing, JWTs, release artifacts,
  anything that uses digital signatures. Separate from TLS.
- The hashing axis (§10) — mostly a "keep SHA-2, kill SHA-1" story.
- A PQC server-certificate migration (§7.3) — blocked on PQC-capable
  CAs and stdlib TLS stacks accepting ML-DSA handshake signatures.
- PKI/X.509 and revocation for PQC keys.
- HSM / cloud-KMS integration.
- The CBOM tooling and dashboards described in §4.
- Standards-bound protocol profiles (CMS, JWS, SAML).
- Change-management for the 2–3 year cutover window.

## 16. Open questions

1. **Hybrid signatures for the long-tail case.** Code-signing roots
   whose outputs outlive the issuer's lifetime are the one place the
   DESIGN's "pure PQC signatures, hybrid KEM only" line breaks down.
   A composite signature (RSA-PSS + ML-DSA combined by a canonical
   concatenation) adds one factor of cost for one factor of hedge.
   Worth adopting for release signing specifically; probably not for
   JWTs.
2. **When to delete classical code.** Phase 6 is attrition in theory,
   ceremony in practice. A written "classical verify off" date, even
   one five years out, forces the operational conversation (what breaks
   if we delete `crypto/rsa` tomorrow?).
3. **Attestation.** Confidential-VM attestation reports signed with
   ML-DSA are an obvious adjacent capability. They do not fit the three
   capabilities but share the same primitives and the same key-
   management story. Treat as a candidate for a fourth capability if
   and when confidential workloads become a strategic axis.
