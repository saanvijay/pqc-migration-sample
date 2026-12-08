# Deployment: classical webapp → PQC on Kubernetes

**Audience:** someone who has the repo cloned, a working Docker, and a
machine that can run minikube. Target end state: three live webapps in
one namespace, each one in a different migration phase, all reachable
from the host with `curl -k`.

## 1. What gets deployed

```
Namespace:  pqc-migration
┌─────────────────────────────────────────────────────────────────┐
│  webapp-classical   (phase 0)   X25519 only       RSA-PSS-3072  │
│  webapp-hybrid      (phase 1)   X25519MLKEM768+   RSA + ML-DSA  │
│  webapp-pqc         (phase 2)   X25519MLKEM768!   ML-DSA-65     │
└─────────────────────────────────────────────────────────────────┘
      NodePort 30443        NodePort 30444        NodePort 30445
```

One image (`pqc-migration-sample:dev`), one binary (`/webapp`). Three
Deployments differ only in the `MODE` env var:

| Deployment         | `MODE`      | TLS groups                      | Signing algs                       |
|--------------------|-------------|---------------------------------|------------------------------------|
| webapp-classical   | `classical` | X25519, P-256                   | RSA-PSS-3072                       |
| webapp-hybrid      | `hybrid`    | X25519MLKEM768, X25519          | RSA-PSS-3072 **+** ML-DSA-65       |
| webapp-pqc         | `pqc-only`  | X25519MLKEM768 only             | ML-DSA-65                          |

All three present a classical self-signed RSA-3072 server certificate.
Per [MIGRATION.md §7.3](MIGRATION.md), server-cert migration is a
separate project — PQC-capable public CAs do not exist yet.

## 2. Bring it up

```sh
make deploy
```

That script, in order:

1. `minikube start --driver=docker` (idempotent).
2. `eval $(minikube docker-env)` and `docker build -t pqc-migration-sample:dev .`
   inside minikube's Docker daemon, so no `kind load` / `imagePullPolicy`
   dance is needed.
3. `kubectl apply -f deploy/*.yaml`.
4. `kubectl rollout status` for each deployment.
5. Prints `minikube ip` and the three NodePort URLs.

Expected time: ~90 seconds on a cold minikube, ~20 seconds after that.

## 3. Verify the deployment

On **Linux** or on **macOS with a non-docker driver** (hyperkit, vfkit,
qemu, parallels…), the NodePort IP is routable from the host:

```sh
curl -k https://$(minikube ip):30443/info | jq
```

On **macOS with the docker driver**, the minikube VM runs inside a Docker
container whose IP is not routable from the host network stack. Use
`kubectl port-forward`:

```sh
kubectl -n pqc-migration port-forward svc/webapp-classical 18443:8443 &
curl -sk https://127.0.0.1:18443/info | jq
```

`deploy/demo.sh` sets up the three port-forwards automatically (and tears
them down on exit), so if you ran `make demo` you have already seen each
response.

A successful `/info` on `webapp-classical` shows `"mode": "classical"`,
`"tls_groups": ["X25519","P-256"]`, and one `RSA-PSS-3072` public key.
`webapp-hybrid` returns two public keys (RSA + ML-DSA); `webapp-pqc`
returns one ML-DSA-65 public key.

## 4. Run the migration demo

```sh
make demo
```

For each phase, demo.sh runs the local `democli`:

- **Phase 0 (classical)** — confirms:
  - `policy=any` passes with the RSA signature;
  - a hybrid-only TLS client **fails** to connect (classical server does
    not offer the hybrid group);
  - `policy=pqc-required` **fails** because no PQC signature exists.
- **Phase 1 (hybrid)** — confirms:
  - hybrid-only TLS client connects successfully;
  - `policy=all` passes (both RSA and ML-DSA signatures validate);
  - `policy=pqc-required` also passes.
- **Phase 2 (pqc-only)** — confirms:
  - hybrid-only TLS client connects;
  - `policy=pqc-required` passes with the ML-DSA signature.

If any phase does not behave as expected, demo.sh exits non-zero.

## 5. Migrating in place (rolling update)

A real migration moves one deployment forward through phases, not three
parallel deployments. The same effect, phase by phase:

```sh
# Start where we are: classical.
kubectl -n pqc-migration set env deploy/webapp-classical MODE=hybrid
kubectl -n pqc-migration rollout status deploy/webapp-classical
# Phase 1: dual-signing is live. Verifiers on policy=any are unaffected.

kubectl -n pqc-migration set env deploy/webapp-classical MODE=pqc-only
kubectl -n pqc-migration rollout status deploy/webapp-classical
# Phase 2: classical TLS fallback is off; RSA signatures stop being minted.
```

Each `set env` triggers a rolling pod replacement with no availability
gap. The Deployment's default `RollingUpdate` strategy keeps old pods up
until new ones pass their readiness probe.

Rollback is `kubectl rollout undo deploy/webapp-classical`.

## 6. What the manifests do, line by line

Every deployment uses:

- **`image: pqc-migration-sample:dev`, `imagePullPolicy: IfNotPresent`** —
  the image was built in minikube's local daemon. There is no registry.
- **`emptyDir: /keys`** — the webapp generates signing keys on first
  start and persists them for the pod's lifetime. A pod restart
  regenerates; a Deployment rollout generates new keys in the new pod
  (clients fetch the pubkeys from `/info` anyway, so this is fine for
  the demo). In production this would be a `PersistentVolumeClaim` or
  a mounted `Secret` wrapping an HSM key.
- **`readinessProbe: tcpSocket:8443`** — a TLS readiness probe would
  need the cluster to trust the self-signed cert; a TCP probe sidesteps
  that without weakening the test.
- **`resources.requests/limits: 50m–500m CPU, 64–256 MiB RAM`** — the
  webapp is tiny. Limits here mostly document intent.
- **`securityContext: nonroot:nonroot`** (inherited from the distroless
  base) — nothing in the image runs as root.

Services are `NodePort` so a host-side `curl` reaches them without an
Ingress controller. In a real cluster use `ClusterIP` plus an Ingress or
a LoadBalancer.

## 7. Key management notes (sample vs. production)

- **Sample:** each pod generates keys at boot into an `emptyDir`.
  Convenient; wrong for production.
- **Production:** keys live in a `Secret` provisioned by an operator,
  or ideally stay wrapped inside an HSM / cloud KMS, with the pod
  holding only the handle. The provider abstraction
  ([DESIGN.md §7](DESIGN.md)) is the extension point: a `kms` provider
  would implement `Sign` by delegating to the HSM/KMS and would never
  expose raw private-key bytes. The manifests would then mount a
  Secret with the HSM handle configuration rather than key material.

## 8. Teardown

```sh
make teardown
minikube stop     # optional
```

## 9. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `make deploy` hangs at `rollout status` | `kubectl -n pqc-migration describe pod` — usually an `ImagePullBackOff` because the build didn't go into minikube's daemon. Re-run `make image` after `eval $(minikube docker-env)`. |
| `democli: ... tls: handshake failure` on the classical URL with `--hybrid-only` | Expected. That's the test: classical doesn't offer the hybrid group. |
| `democli: ... tls: handshake failure` on the pqc-only URL without `--hybrid-only` | Not expected — Go 1.24+ clients offer hybrid by default. Check `kubectl logs` for cert-generation errors. |
| `minikube ip` returns nothing | `minikube start` first. On Mac the IP is usually `192.168.49.2` or similar. |
