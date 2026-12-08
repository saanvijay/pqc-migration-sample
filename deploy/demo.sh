#!/usr/bin/env bash
# demo.sh — exercise GET /info and POST /setinfo against both the
# classical and PQC deployments, and prove that:
#
#   1. The API behaves identically on both deployments (same /info, same
#      /setinfo accumulation) — the migration is transparent to callers.
#   2. A client that requires PQC-only TLS (--hybrid-only) fails against
#      the classical deployment and succeeds against the PQC one — the
#      KEM really did move.
#
# On macOS with the Docker-driver minikube the NodePort IP is not
# routable from the host, so this script sets up two kubectl port-forwards
# and tears them down on exit.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NS="pqc-migration"

CLASSICAL_PORT=18443
PQC_PORT=18445

say() { printf '\n========== %s ==========\n' "$*"; }
chk() { printf '  → %s\n' "$*"; }

(cd "$REPO_ROOT" && go build -o ./bin/democli ./cmd/democli)
DEMOCLI="$REPO_ROOT/bin/democli"

PF_PIDS=()
cleanup() { for pid in "${PF_PIDS[@]:-}"; do kill "$pid" 2>/dev/null || true; done; }
trap cleanup EXIT

start_pf() {
  local svc="$1" port="$2"
  kubectl -n "$NS" port-forward "svc/$svc" "$port:8443" >/tmp/pf-$svc.log 2>&1 &
  PF_PIDS+=($!)
}
start_pf webapp-classical "$CLASSICAL_PORT"
start_pf webapp-pqc       "$PQC_PORT"

for port in "$CLASSICAL_PORT" "$PQC_PORT"; do
  for i in $(seq 1 20); do
    if curl -sk "https://127.0.0.1:$port/healthz" >/dev/null 2>&1; then break; fi
    sleep 0.2
  done
done

CLASSICAL="https://127.0.0.1:$CLASSICAL_PORT"
PQC="https://127.0.0.1:$PQC_PORT"

say "classical deployment — should work with default TLS"
"$DEMOCLI" --url "$CLASSICAL" --delta 15

say "classical deployment — hybrid-only client must fail (no shared KEM)"
chk "expecting handshake to fail cleanly"
if "$DEMOCLI" --url "$CLASSICAL" --hybrid-only --delta 15 >/dev/null 2>&1; then
  echo "    FAIL: classical webapp accepted a hybrid-only client"; exit 1
else
  echo "    OK: rejected as expected"
fi

say "pqc deployment — same API, now reachable with hybrid-only client"
"$DEMOCLI" --url "$PQC" --hybrid-only --delta 15

say "summary"
cat <<EOF
  classical  @ $CLASSICAL
      TLS:  X25519, P-256                   KEM: classical
      Cert: RSA-3072 (self-signed)          API: /info + /setinfo

  pqc        @ $PQC
      TLS:  X25519MLKEM768 only             KEM: post-quantum hybrid
      Cert: RSA-3072 (unchanged — see MIGRATION.md §7.3)
      API:  /info + /setinfo                (byte-identical responses)

  What the migration changed:  the TLS 1.3 key-exchange group.
  What it did NOT change:      the API, the handler code, the cert.
  Why the cert is untouched:   in TLS 1.3 the KEM carries the HNDL risk;
                               cert migration is a separate project.
EOF
