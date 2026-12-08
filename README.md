# pqc-migration-sample

A classical HTTPS web API, a Kubernetes deployment, and a post-quantum
migration of the running service — all in one repo.

The application is deliberately small: **two REST endpoints**,
`GET /info` and `POST /setinfo`, served over TLS 1.3 with a self-signed
RSA-3072 server certificate. The migration is a single axis change —
the TLS key-exchange group — and the API behaviour is byte-identical
before and after.

## The two deployments

| Deployment         | TLS key-exchange                | Server cert           | API           |
|--------------------|---------------------------------|------------------------|---------------|
| **webapp-classical** (`MODE=classical`) | `X25519`, `P-256`      | self-signed RSA-3072   | `/info`, `/setinfo` |
| **webapp-pqc**       (`MODE=pqc`)       | `X25519MLKEM768` only  | self-signed RSA-3072   | `/info`, `/setinfo` |

The RSA cert is **the same key type in both deployments**. See the
section below on why.

## Why only the KEM, not the cert?

In TLS 1.3 there are two cryptographic halves worth asking about:

1. **The key-exchange / KEM**  — produces the per-session shared secret.
   This is what a passive attacker records today and tries to break
   later. If quantum arrives, yesterday's recorded handshakes become
   yesterday's recorded plaintext. **This is the "harvest now, decrypt
   later" (HNDL) half.** Migrating it to a hybrid PQC KEM protects every
   handshake made from the moment of rollout onward.
2. **The server certificate's signature algorithm** — proves the server
   owns its private key during the handshake. Breaking this retroactively
   does not help a quantum attacker read old traffic; they still need
   the session key. Cert migration matters for *future* impersonation,
   not for HNDL, and it depends on a PQC-capable CA and TLS stack.

So moving "only the cert" would migrate the lower-risk axis and leave
the HNDL-vulnerable one classical. This sample migrates the right axis:
**the KEM, with the cert untouched**. That matches what Chrome,
Cloudflare, Google, and Go's own `crypto/tls` default have been doing
since 2024.

For the full phase-by-phase treatment including what cert migration
*would* look like when the ecosystem catches up, see
[MIGRATION.md §7.3](MIGRATION.md).

## The API

```
GET  /info
  →  {"country":"India","capital":"New Delhi","largest_city":"Mumbai",
      "population":1430000000,
      "tls_mode":"classical" | "pqc",
      "tls_groups":[…],
      "cert_type":"rsa-3072"}

POST /setinfo
  Body:    {"delta": N}          where 10 ≤ N ≤ 20
  →  200:  {"before": …, "delta": N, "after": …}
  →  400:  delta out of range or bad JSON
```

Each pod starts with `population = 1_430_000_000` and accumulates
updates in memory. The population counter is per-pod; this is a demo,
not a database.

## Quickstart (minikube)

```sh
make deploy          # start minikube, build image, apply manifests
make demo            # exercise both deployments end-to-end
make teardown        # kubectl delete namespace pqc-migration
```

See [DEPLOYMENT.md](DEPLOYMENT.md) for detail, including the macOS
docker-driver NodePort caveat and how to roll a running deployment
from classical to PQC with a single `kubectl set env`.

## Documents

- **[README.md](README.md)** — this file.
- **[DEPLOYMENT.md](DEPLOYMENT.md)** — Kubernetes deployment: manifests,
  services, port-forward note, in-place migration recipe.
- **[DESIGN.md](DESIGN.md)** — the TLS design: KEM groups, cert axis,
  what Go's stdlib does and does not support, honest limitations.
- **[MIGRATION.md](MIGRATION.md)** — a broader migration playbook for
  services that also use digital signatures and hashing. This sample is
  the TLS slice; MIGRATION covers the rest.

## Repository layout

```
.
├── cmd/
│   ├── webapp/           the deployed binary (MODE env picks the phase)
│   └── democli/          REST client used by demo.sh
├── internal/
│   ├── tlsconfig/        TLS mode + self-signed cert helpers
│   └── webapp/           HTTP handlers + state, tested independently
├── deploy/
│   ├── 00-namespace.yaml
│   ├── 10-webapp-classical.yaml
│   ├── 30-webapp-pqc.yaml
│   ├── deploy.sh         minikube up + image build + apply
│   └── demo.sh           exercise both deployments
├── Dockerfile            multi-stage, distroless, nonroot
├── Makefile
├── DESIGN.md
├── MIGRATION.md
└── DEPLOYMENT.md
```

Zero external Go dependencies — everything uses `crypto/tls`,
`crypto/rsa`, and `crypto/mlkem` from the standard library.

## Requirements

- Go 1.24+ (for `tls.X25519MLKEM768` in `crypto/tls`)
- Docker 20+
- minikube 1.30+
- kubectl matching your cluster version
