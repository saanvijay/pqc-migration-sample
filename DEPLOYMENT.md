# Deployment: classical webapp → PQC on Kubernetes

**Audience:** someone who has the repo cloned, a working Docker, and a
machine that can run minikube. Target end state: two live webapps in
one namespace, one serving classical TLS and one serving PQC TLS,
both exposing the same `/info` and `/setinfo` API.

## 1. What gets deployed

```
Namespace:  pqc-migration
┌──────────────────────────────────────────────────────────────────┐
│  webapp-classical   TLS: X25519, P-256       Cert: RSA-3072      │
│  webapp-pqc         TLS: X25519MLKEM768 only Cert: RSA-3072      │
└──────────────────────────────────────────────────────────────────┘
      NodePort 30443                           NodePort 30445
```

One image (`pqc-migration-sample:dev`), one binary (`/webapp`). Two
Deployments differ only in the `MODE` env var (`classical` vs `pqc`).
The server certificate is RSA-3072 in both — see
[DESIGN.md §3.2](DESIGN.md) for why the cert does not need to move
for HNDL defence.

### Env vars the container reads

| Env var       | Default                                | What it controls                    |
|---------------|----------------------------------------|-------------------------------------|
| `MODE`        | *(required)*                           | `classical` or `pqc`                |
| `CERT_TYPE`   | `rsa-3072`                             | `rsa-3072` or `ecdsa-p256`           |
| `LISTEN`      | `:8443`                                | listen address                       |
| `SERVER_NAME` | `webapp.pqc-migration-sample.local`    | DNS SAN on the self-signed cert     |

## 2. Bring it up

```sh
make deploy
```

That script, in order:

1. `minikube start --driver=docker` (idempotent).
2. `docker build -t pqc-migration-sample:dev .` on the host.
3. `minikube image load pqc-migration-sample:dev` so the image is
   visible to the cluster without a registry push. (The older
   `eval $(minikube docker-env)` path is unreliable with minikube's
   default containerd runtime.)
4. `kubectl apply -f deploy/*.yaml`.
5. `kubectl rollout status` for each deployment.
6. Prints `minikube ip` and the NodePort URLs.

Expected time: ~90 seconds on a cold minikube, ~15 seconds after that.

## 3. Verify the deployment

On **Linux** or on **macOS with a non-docker driver** (hyperkit, vfkit,
qemu, parallels), the NodePort IP is routable from the host:

```sh
curl -sk https://$(minikube ip):30443/info | jq
curl -sk https://$(minikube ip):30445/info | jq
```

On **macOS with the docker driver** the NodePort IP lives inside a
Docker container's network namespace and is not reachable from the
host. Use `kubectl port-forward`:

```sh
kubectl -n pqc-migration port-forward svc/webapp-classical 18443:8443 &
curl -sk https://127.0.0.1:18443/info | jq
```

`deploy/demo.sh` sets up both port-forwards automatically and tears them
down on exit, so if you ran `make demo` you have already seen each
response.

A successful `/info` on `webapp-classical` shows:
```json
{
  "tls_mode": "classical",
  "tls_groups": ["X25519", "P-256"],
  "cert_type": "rsa-3072",
  "population": 1430000000,
  …
}
```

On `webapp-pqc`:
```json
{
  "tls_mode": "pqc",
  "tls_groups": ["X25519MLKEM768"],
  "cert_type": "rsa-3072",
  …
}
```

## 4. Run the migration demo

```sh
make demo
```

For each deployment, `demo.sh` runs the local `democli`, which:

1. GETs `/info`, prints the TLS mode and current population.
2. POSTs `/setinfo` with `delta=15` and prints the before/after.
3. GETs `/info` again and confirms the population changed accordingly.

The demo asserts three migration-specific properties:

- `democli --url $CLASSICAL --delta 15` **succeeds** (classical TLS
  works with a default Go client).
- `democli --url $CLASSICAL --hybrid-only` **fails** (the classical
  server does not offer `X25519MLKEM768`, so a hybrid-only client has
  no shared group and the handshake aborts).
- `democli --url $PQC --hybrid-only --delta 15` **succeeds** (the PQC
  server offers `X25519MLKEM768`, same API behaviour as classical).

If any phase does not behave as expected, demo.sh exits non-zero.

## 5. Migrating in place (rolling update)

A real migration moves one running Deployment through the phases rather
than standing up two in parallel. The effect is the same:

```sh
# Before: webapp-classical is in classical mode.
kubectl -n pqc-migration set env deploy/webapp-classical MODE=pqc
kubectl -n pqc-migration rollout status deploy/webapp-classical
# After: the same Deployment is now PQC. Callers see no API change.
```

The `kubectl set env` triggers a standard `RollingUpdate`: Kubernetes
starts the new pod, waits for its readiness probe to pass, then
terminates the old one. There is no availability gap.

Rollback is:

```sh
kubectl -n pqc-migration rollout undo deploy/webapp-classical
```

which goes back to the previous ReplicaSet (the classical one), again
as a rolling update.

## 6. What the manifests do, briefly

Every Deployment uses:

- **`image: pqc-migration-sample:dev`** with `imagePullPolicy:
  IfNotPresent` — the image was loaded into minikube's runtime; there
  is no registry.
- **No volumes.** The webapp is stateless modulo the in-memory
  population counter; cert material is generated at startup inside
  the pod.
- **`readinessProbe: tcpSocket:8443`** — a TLS probe would need the
  cluster to trust the self-signed cert; a TCP probe sidesteps that
  without weakening the test.
- **`resources.requests/limits`** — modest, since the webapp is tiny.
  The limits mostly document intent.
- **`nonroot:nonroot`** security context — inherited from the
  distroless base image.

Services are `NodePort` so a host-side `curl` reaches them without an
Ingress controller. In a real cluster use `ClusterIP` plus an Ingress
or a LoadBalancer.

## 7. Teardown

```sh
make teardown     # kubectl delete namespace pqc-migration
minikube stop     # stop the VM (optional)
```

## 8. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `make deploy` hangs at `rollout status` | `kubectl -n pqc-migration describe pod` — usually `ImagePullBackOff`. Re-run `make image` (which does `minikube image load`). |
| `democli: tls: handshake failure` on classical URL with `--hybrid-only` | Expected. That is the test: classical does not offer the hybrid group. |
| `democli: tls: handshake failure` on PQC URL without `--hybrid-only` | Not expected — Go 1.24+ clients offer `X25519MLKEM768` by default. Check `kubectl logs` for cert-generation errors. |
| `make demo` reports `delta out of range` | Pass `--delta N` where `10 ≤ N ≤ 20`. Default is 15. |
| `curl -k https://$(minikube ip):30443/...` hangs | macOS docker-driver NodePort is not routable from host. Use port-forward (§3) or `make demo`. |
