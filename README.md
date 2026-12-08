# pqc-migration-sample

A classical webapp, a Kubernetes deployment, and a post-quantum migration
of the running service — all in one repo. The webapp is deliberately
small (a few REST endpoints behind TLS) so the migration, not the
application, is what is being demonstrated.

## The two deployments

**Classical** (the "before" state most services are in today):

- TLS 1.3 with `X25519` only, RSA-3072 self-signed server cert
- Signatures with RSA-PSS-3072
- Deployed as `webapp-classical` in the `pqc-migration` namespace

**PQC-migrated** (the "after" state):

- TLS 1.3 with hybrid `X25519MLKEM768`
- Signatures with ML-DSA-65 (FIPS 204)
- Same binary, same image, same manifests — only the `MODE` env var changes
- Deployed as `webapp-pqc` alongside `webapp-classical`

A third deployment, `webapp-hybrid`, runs the cutover state (hybrid TLS
with classical fallback, dual-signing RSA + ML-DSA) so all three phases
of [MIGRATION.md](MIGRATION.md) are live and curl-able at the same time.

## Quickstart (minikube)

```sh
make deploy            # start minikube, build image, apply manifests
make demo              # walk the three migration phases end-to-end
make teardown          # kubectl delete namespace pqc-migration
```

See [DEPLOYMENT.md](DEPLOYMENT.md) for detail: what each manifest does,
what the demo script checks, and how to roll from one phase to the next
with `kubectl set env`.

## Documents

- **[README.md](README.md)** — this file: what is deployed, how to run it.
- **[DEPLOYMENT.md](DEPLOYMENT.md)** — the Kubernetes deployment: manifests,
  services, scripts, how to roll between migration phases.
- **[DESIGN.md](DESIGN.md)** — the crypto design the webapp is built on:
  hybrid TLS, ML-DSA signing, provider abstraction.
- **[MIGRATION.md](MIGRATION.md)** — the migration playbook for a running
  service that already uses TLS, digital signatures and hashing, to PQC
  without downtime.

## What is in the repo

```
.
├── cmd/
│   ├── webapp/            the deployed binary; MODE env picks phase
│   └── democli/           client used by demo.sh (local verify loop)
├── internal/
│   ├── pqc/               the two-interface provider abstraction
│   ├── providers/         stdlib + circl backends, same shape
│   ├── envelope/          CBOR v2 multi-signature envelope
│   ├── tlsconfig/         TLS mode + self-signed cert helpers
│   └── webapp/            the HTTP server, tested independently
├── deploy/
│   ├── 00-namespace.yaml
│   ├── 10-webapp-classical.yaml   phase 0
│   ├── 20-webapp-hybrid.yaml      phase 1
│   ├── 30-webapp-pqc.yaml         phase 2
│   ├── deploy.sh                  minikube up + build + apply
│   └── demo.sh                    three-phase end-to-end check
├── test/
│   ├── conformance/     cross-backend KEM + signature matrix
│   └── migration/       phase 0→1→2 policy unit tests
├── Dockerfile             multi-stage, distroless, nonroot
├── Makefile
├── DESIGN.md
├── MIGRATION.md
└── DEPLOYMENT.md
```

## What migration looks like in `kubectl`

The three deployments live in the same namespace so a reviewer can see
the migration literally as rows in `kubectl get pods`:

```
NAME                               READY   STATUS    AGE
webapp-classical-xxxxxxxxx-xxxxx   1/1     Running   2m
webapp-hybrid-xxxxxxxxx-xxxxx      1/1     Running   2m
webapp-pqc-xxxxxxxxx-xxxxx         1/1     Running   2m
```

To migrate an existing deployment in place, change its `MODE` env var:

```sh
kubectl -n pqc-migration set env deploy/webapp-classical MODE=hybrid
# wait for rollout
kubectl -n pqc-migration set env deploy/webapp-classical MODE=pqc-only
```

Each step is a standard Kubernetes rolling update. No downtime, no
image rebuild — the whole migration is a config change.

## Local-only mode

If you don't want to touch Kubernetes you can still run the webapp
directly on your host:

```sh
make build
MODE=hybrid KEY_DIR=./keys ./bin/webapp &
./bin/democli --url https://localhost:8443 --policy all
```

## Requirements

- Go 1.24+ (go.mod declares 1.25 via CIRCL; Go's auto-toolchain handles it)
- Docker 20+
- minikube 1.30+
- kubectl matching your cluster version
