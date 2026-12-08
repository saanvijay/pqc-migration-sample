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

## Trying the API

`make demo` runs everything for you. The sections below are what it
does under the hood, in case you want to poke the endpoints by hand.

### Option 1 — in a browser (easiest)

Each pod serves a tiny single-page UI at `/`, embedded in the binary
via `//go:embed` ([internal/webapp/demo.html](internal/webapp/demo.html)).
The browser fetches it same-origin, so `POST /setinfo` works without
any CORS setup.

**Modern browsers handshake with the PQC pod by default** — Chrome 131+,
Firefox 132+, and Safari 18.2+ all negotiate `X25519MLKEM768` on their
own, no flags needed.

#### 1. Port-forward the two services

NodePort isn't reachable from macOS with the docker driver. Forward
both services to local ports (background them in one shell):

```sh
kubectl -n pqc-migration port-forward svc/webapp-classical 18443:8443 >/dev/null 2>&1 &
kubectl -n pqc-migration port-forward svc/webapp-pqc       18445:8443 >/dev/null 2>&1 &
```

#### 2. Open the two deployments side-by-side

Open each URL in its own tab:

- <https://localhost:18443/> — classical deployment (badge: **classical**)
- <https://localhost:18445/> — pqc deployment (badge: **pqc**)

The first time you visit each port, the browser warns that the cert is
not trusted — that is expected (it's self-signed, generated in-pod at
startup). Click **Advanced → Proceed to localhost (unsafe)** once per
port. The warning doesn't come back.

#### 3. Use the page

The UI shows three cards:

```
┌───────────────────────────────────────────────────────┐
│  pqc-migration-sample   [ pqc ]                       │
│  connected to  https://localhost:18445                │
│                                                       │
│  READ                                                 │
│  [ GET /info ]   [ GET /healthz ]                     │
│                                                       │
│  WRITE                                                │
│  delta  [15]  ├───────●────────┤          bounds 10-20 │
│  [ POST /setinfo ]                                    │
│                                                       │
│  RESPONSE                                             │
│  GET /info → 200 OK                                   │
│  {                                                    │
│    "country": "India",                                │
│    "population": 1430000000,                          │
│    "tls_mode": "pqc",                                 │
│    "tls_groups": ["X25519MLKEM768"],                  │
│    ...                                                │
│  }                                                    │
└───────────────────────────────────────────────────────┘
```

- **GET /info** — refreshes the badge and prints the current server
  state. Confirms the deployment's TLS mode.
- **GET /healthz** — one-liner `ok`, useful as a liveness check.
- **delta slider** — drag between 10 and 20, then click **POST
  /setinfo**. The response shows `before`, `delta`, `after`; successive
  POSTs accumulate on the same pod (state is in-memory).
- **badge** — flips between **classical** (amber) and **pqc** (green)
  based on what `/info` returns. Load both tabs and the colors
  immediately tell you which deployment you're looking at.

#### 4. See the negotiated KEM at the TLS layer

To confirm the browser is really using ML-KEM-768 on the pqc tab:

- **Chrome / Edge:** click the ⚠️/🔒 icon in the address bar →
  *Connection is secure* → *Certificate is not valid* → *More
  information* → under **Technical details**, read the key-exchange
  group. On port 18445 it is `X25519MLKEM768`; on port 18443 it is
  `X25519` or `P-256`.
- **Firefox:** Cmd+I → **Security** → **View Certificate** or
  **More Information** shows the same under *Technical Details*.
- **Safari:** Develop menu → **Show Web Inspector** → **Security**
  tab after a request.

This is the visual proof that the PQC pod really does negotiate a
post-quantum KEM.

### Option 2 — with curl

#### 1. Port-forward the two services

NodePort isn't reachable from macOS when minikube uses the docker
driver, so forward each service to a local port. Run these in two
terminals and leave them up, or background them in one shell:

```sh
kubectl -n pqc-migration port-forward svc/webapp-classical 18443:8443 >/dev/null 2>&1 &
kubectl -n pqc-migration port-forward svc/webapp-pqc       18445:8443 >/dev/null 2>&1 &
```

#### 2. Hit the endpoints

The cert is self-signed, so curl needs `-k`.

```sh
# classical deployment (RSA cert, X25519/P-256 KEM)
curl -k https://localhost:18443/healthz
curl -k https://localhost:18443/info | jq
curl -k -X POST https://localhost:18443/setinfo \
     -H 'content-type: application/json' \
     -d '{"delta": 15}' | jq

# pqc deployment (same RSA cert, X25519MLKEM768 KEM)
curl -k https://localhost:18445/healthz
curl -k https://localhost:18445/info | jq
curl -k -X POST https://localhost:18445/setinfo \
     -H 'content-type: application/json' \
     -d '{"delta": 20}' | jq
```

Expected shapes:

```json
// GET /info
{
  "country": "India",
  "capital": "New Delhi",
  "largest_city": "Mumbai",
  "population": 1430000000,
  "tls_mode": "pqc",
  "tls_groups": ["X25519MLKEM768"],
  "cert_type": "rsa-3072"
}

// POST /setinfo
{ "before": 1430000000, "delta": 20, "after": 1430000020 }
```

#### 3. Negative tests

```sh
# delta out of range -> 400
curl -k -i -X POST https://localhost:18445/setinfo \
     -H 'content-type: application/json' -d '{"delta": 5}'

curl -k -i -X POST https://localhost:18445/setinfo \
     -H 'content-type: application/json' -d '{"delta": 100}'

# unknown JSON field -> 400 (strict decoding)
curl -k -i -X POST https://localhost:18445/setinfo \
     -H 'content-type: application/json' -d '{"delta": 15, "oops": true}'

# wrong method -> 405
curl -k -i -X GET https://localhost:18445/setinfo
```

#### 4. Prove the KEM at the TLS layer (optional)

curl can negotiate `X25519MLKEM768` only if it was built against a TLS
library that knows the codepoint (OpenSSL 3.5+ or BoringSSL). To check:

```sh
curl --curves X25519MLKEM768 -k https://localhost:18445/info   # should succeed
curl --curves X25519MLKEM768 -k https://localhost:18443/info   # should FAIL
```

A classical server offering only `X25519` and `P-256` cannot handshake
with a hybrid-only client — that failure is the live proof that the
PQC pod really is doing ML-KEM-768.

If your curl rejects `X25519MLKEM768` with `Unknown curve`, use the
project's own client, which goes through Go's `crypto/mlkem`:

```sh
go run ./cmd/democli --url https://localhost:18445 --hybrid-only   # succeeds
go run ./cmd/democli --url https://localhost:18443 --hybrid-only   # fails as expected
```

#### 5. Tear the port-forwards down

```sh
pkill -f 'kubectl.*port-forward.*webapp-'
```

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
│       └── demo.html     served at GET / , embedded via //go:embed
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
