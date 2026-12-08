#!/usr/bin/env bash
# deploy.sh — bring up a local minikube cluster and deploy the three
# migration-phase webapps side by side. Idempotent: safe to re-run.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE="pqc-migration-sample:dev"
NS="pqc-migration"

say() { printf '\n>>> %s\n' "$*"; }

for tool in minikube kubectl docker; do
  command -v "$tool" >/dev/null || { echo "missing: $tool"; exit 2; }
done

say "1. minikube up"
if ! minikube status >/dev/null 2>&1; then
  minikube start --driver=docker
else
  echo "minikube already running"
fi

say "2. build image with host Docker, then load into minikube"
# minikube ≥1.30 defaults to the containerd runtime, where `docker-env`
# is experimental; the two-step build-then-load path works for every
# driver and runtime combination.
docker build -t "$IMAGE" "$REPO_ROOT"
minikube image load "$IMAGE"

say "3. apply manifests"
kubectl apply -f "$REPO_ROOT/deploy/00-namespace.yaml"
kubectl apply -f "$REPO_ROOT/deploy/10-webapp-classical.yaml"
kubectl apply -f "$REPO_ROOT/deploy/20-webapp-hybrid.yaml"
kubectl apply -f "$REPO_ROOT/deploy/30-webapp-pqc.yaml"

say "4. wait for rollouts"
kubectl -n "$NS" rollout status deploy/webapp-classical --timeout=120s
kubectl -n "$NS" rollout status deploy/webapp-hybrid    --timeout=120s
kubectl -n "$NS" rollout status deploy/webapp-pqc       --timeout=120s

say "5. pods and services"
kubectl -n "$NS" get pods,svc -o wide

MK_IP="$(minikube ip)"
cat <<EOF

The three deployments are live. Reach them at:

  classical:  https://${MK_IP}:30443   (X25519 only, RSA-PSS-3072 signing)
  hybrid:     https://${MK_IP}:30444   (X25519MLKEM768 + fallback, dual-signing)
  pqc-only:   https://${MK_IP}:30445   (X25519MLKEM768 only, ML-DSA-65 signing)

Run the demo:
  deploy/demo.sh

EOF
