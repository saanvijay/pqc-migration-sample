#!/usr/bin/env bash
# demo.sh — walk the three migration phases against the deployed services
# and prove each one is in the expected state.
#
# On macOS with the Docker-driver minikube the NodePort IP is not routable
# from the host, so this script sets up three `kubectl port-forward`s
# (one per phase) and tears them down on exit. The forwarded ports are
# 18443/18444/18445 on the host.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NS="pqc-migration"

CLASSICAL_PORT=18443
HYBRID_PORT=18444
PQC_PORT=18445

say() { printf '\n========== %s ==========\n' "$*"; }
chk() { printf '  → %s\n' "$*"; }

# Build democli locally.
(cd "$REPO_ROOT" && go build -o ./bin/democli ./cmd/democli)
DEMOCLI="$REPO_ROOT/bin/democli"

# Start three port-forwards in the background; make sure they die with us.
PF_PIDS=()
cleanup() {
  for pid in "${PF_PIDS[@]:-}"; do
    kill "$pid" 2>/dev/null || true
  done
}
trap cleanup EXIT

start_pf() {
  local svc="$1" port="$2"
  kubectl -n "$NS" port-forward "svc/$svc" "$port:8443" \
      >/tmp/pf-$svc.log 2>&1 &
  PF_PIDS+=($!)
}

start_pf webapp-classical "$CLASSICAL_PORT"
start_pf webapp-hybrid    "$HYBRID_PORT"
start_pf webapp-pqc       "$PQC_PORT"

# Wait for all three to be reachable.
for port in "$CLASSICAL_PORT" "$HYBRID_PORT" "$PQC_PORT"; do
  for i in $(seq 1 20); do
    if curl -sk "https://127.0.0.1:$port/healthz" >/dev/null 2>&1; then
      break
    fi
    sleep 0.2
  done
done

CLASSICAL="https://127.0.0.1:$CLASSICAL_PORT"
HYBRID="https://127.0.0.1:$HYBRID_PORT"
PQC="https://127.0.0.1:$PQC_PORT"

say "phase 0 (classical) — expect: any OK, pqc-required FAIL, hybrid-only FAIL"
chk "handshake with classical TLS, policy=any"
"$DEMOCLI" --url "$CLASSICAL" --policy any

chk "hybrid-only client against classical server — must fail"
if "$DEMOCLI" --url "$CLASSICAL" --hybrid-only --policy any >/dev/null 2>&1; then
  echo "    FAIL: classical webapp accepted a hybrid-only client"
  exit 1
else
  echo "    OK: rejected as expected (no shared KEM group)"
fi

chk "policy=pqc-required against classical envelope — must fail"
if "$DEMOCLI" --url "$CLASSICAL" --policy pqc-required >/dev/null 2>&1; then
  echo "    FAIL: pqc-required passed in classical mode"
  exit 1
else
  echo "    OK: rejected as expected (no PQC signature in envelope)"
fi

say "phase 1 (hybrid) — expect: hybrid-only client works, all policies pass"
chk "hybrid-only handshake, policy=all (both signatures must verify)"
"$DEMOCLI" --url "$HYBRID" --hybrid-only --policy all

chk "same deployment also satisfies policy=pqc-required"
"$DEMOCLI" --url "$HYBRID" --policy pqc-required >/dev/null && echo "    OK"

say "phase 2 (pqc-only) — the strict end state"
chk "hybrid-only handshake, policy=pqc-required"
"$DEMOCLI" --url "$PQC" --hybrid-only --policy pqc-required

say "summary"
cat <<EOF
  classical webapp @ $CLASSICAL  (phase 0)  — RSA-PSS-3072, classical TLS
  hybrid    webapp @ $HYBRID  (phase 1)  — dual-signing, hybrid TLS + fallback
  pqc-only  webapp @ $PQC  (phase 2)  — ML-DSA-65 only, hybrid-only TLS

  Migration demonstrated: same binary and the same source tree, three MODE
  env values, three live deployments in one Kubernetes namespace. A rolling
  migration in place is just \`kubectl set env deploy/<name> MODE=<next>\`.
EOF
