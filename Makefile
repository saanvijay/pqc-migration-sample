GO      ?= go
BIN     ?= ./bin
PKG     := ./...

.PHONY: build test tls-demo sign-demo migrate-demo conformance bench clean fmt vet

build:
	mkdir -p $(BIN)
	$(GO) build -o $(BIN)/pqc-tls-server ./cmd/pqc-tls-server
	$(GO) build -o $(BIN)/pqc-tls-client ./cmd/pqc-tls-client
	$(GO) build -o $(BIN)/pqc-sign       ./cmd/pqc-sign
	$(GO) build -o $(BIN)/pqc-verify     ./cmd/pqc-verify
	$(GO) build -o $(BIN)/providerctl    ./cmd/providerctl

test:
	$(GO) test $(PKG)

conformance:
	$(GO) test ./test/conformance -v

bench: build
	$(BIN)/providerctl bench

fmt:
	$(GO) fmt $(PKG)

vet:
	$(GO) vet $(PKG)

clean:
	rm -rf $(BIN) tls-demo-output sign-demo-output migrate-demo-output

# --- End-to-end demos ---

# tls-demo: start server, run client against it in --hybrid-only mode,
# then kill the server. A successful connection proves X25519MLKEM768
# was negotiated (nothing else is on offer).
tls-demo: build
	@mkdir -p tls-demo-output
	@echo ">>> starting pqc-tls-server (hybrid-only) on 127.0.0.1:18443"
	@$(BIN)/pqc-tls-server --addr 127.0.0.1:18443 --hybrid-only \
	    > tls-demo-output/server.log 2>&1 & echo $$! > tls-demo-output/server.pid
	@sleep 0.5
	@echo ">>> running pqc-tls-client (hybrid-only)"
	@$(BIN)/pqc-tls-client --addr 127.0.0.1:18443 --hybrid-only \
	    | tee tls-demo-output/client.out
	@kill $$(cat tls-demo-output/server.pid) 2>/dev/null || true
	@echo ">>> server log:"
	@cat tls-demo-output/server.log

# sign-demo: generate a keypair with the default provider, sign a sample
# file, build a keyring directory from the public key, verify through
# both providers, and run a negative test on a tampered document.
sign-demo: build
	@mkdir -p sign-demo-output/keyring
	@echo "this document carries financial instructions as of $$(date -u)" > sign-demo-output/doc.txt
	@$(BIN)/pqc-sign --gen-key \
	    --key sign-demo-output/signer.key \
	    --pub sign-demo-output/signer.pub \
	    --out sign-demo-output/doc.txt.sig \
	    sign-demo-output/doc.txt
	@# Put the public key in the keyring under its kid.
	@KID=$$(openssl dgst -sha256 -hex sign-demo-output/signer.pub | awk '{print $$NF}') && \
	    cp sign-demo-output/signer.pub sign-demo-output/keyring/$$KID
	@echo ">>> verify (stdlib):"
	@PQC_PROVIDER=stdlib $(BIN)/pqc-verify \
	    --sig sign-demo-output/doc.txt.sig \
	    --pubkeys sign-demo-output/keyring \
	    sign-demo-output/doc.txt
	@echo ">>> verify (circl — cross-backend):"
	@PQC_PROVIDER=circl $(BIN)/pqc-verify \
	    --sig sign-demo-output/doc.txt.sig \
	    --pubkeys sign-demo-output/keyring \
	    sign-demo-output/doc.txt
	@echo ">>> negative: tampered document (expect non-zero exit)"
	@cp sign-demo-output/doc.txt sign-demo-output/doc.tampered.txt
	@printf '!' >> sign-demo-output/doc.tampered.txt
	@$(BIN)/pqc-verify \
	    --sig sign-demo-output/doc.txt.sig \
	    --pubkeys sign-demo-output/keyring \
	    sign-demo-output/doc.tampered.txt \
	    && (echo "FAIL: tampered doc verified"; exit 1) \
	    || echo "OK: tampered document rejected as expected"

# migrate-demo: walk the three migration phases for document signing.
#
#   Phase 0 (RSA-only)       — sign with RSA-PSS-3072.
#                              policy=any           PASSES.
#                              policy=pqc-required  FAILS  (expected).
#   Phase 1 (dual-signed)    — cosign with ML-DSA-65.
#                              policy=all           PASSES.
#                              policy=pqc-required  PASSES.
#   Phase 2 (PQC-only)       — fresh envelope with only ML-DSA-65.
#                              policy=pqc-required  PASSES.
migrate-demo: build
	@rm -rf migrate-demo-output && mkdir -p migrate-demo-output/keyring
	@echo "wire transfer: USD 1,000,000 to account 0xdead — at $$(date -u)" > migrate-demo-output/doc.txt
	@echo
	@echo "===== Phase 0: RSA-only signature (the classical baseline) ====="
	@$(BIN)/pqc-sign --alg RSA-PSS-3072 --gen-key \
	    --key migrate-demo-output/rsa.key \
	    --pub migrate-demo-output/rsa.pub \
	    --out migrate-demo-output/doc.txt.sig \
	    migrate-demo-output/doc.txt
	@KID=$$(shasum -a 256 migrate-demo-output/rsa.pub | awk '{print $$1}') && \
	    cp migrate-demo-output/rsa.pub migrate-demo-output/keyring/$$KID
	@echo "-- verify --policy=any (expect OK):"
	@$(BIN)/pqc-verify --policy any --sig migrate-demo-output/doc.txt.sig \
	    --pubkeys migrate-demo-output/keyring migrate-demo-output/doc.txt
	@echo "-- verify --policy=pqc-required (expect FAIL):"
	@$(BIN)/pqc-verify --policy pqc-required --sig migrate-demo-output/doc.txt.sig \
	    --pubkeys migrate-demo-output/keyring migrate-demo-output/doc.txt \
	    && (echo "FAIL: pqc-required passed in phase 0"; exit 1) \
	    || echo "   (rejection is correct — no PQC signature yet)"
	@echo
	@echo "===== Phase 1: cosign with ML-DSA-65 (dual-signed cutover) ====="
	@$(BIN)/pqc-sign --alg ML-DSA-65 --gen-key --append \
	    --key migrate-demo-output/mldsa.key \
	    --pub migrate-demo-output/mldsa.pub \
	    --out migrate-demo-output/doc.txt.sig \
	    migrate-demo-output/doc.txt
	@KID=$$(shasum -a 256 migrate-demo-output/mldsa.pub | awk '{print $$1}') && \
	    cp migrate-demo-output/mldsa.pub migrate-demo-output/keyring/$$KID
	@echo "-- verify --policy=all (expect OK, both sigs must validate):"
	@$(BIN)/pqc-verify --policy all --sig migrate-demo-output/doc.txt.sig \
	    --pubkeys migrate-demo-output/keyring migrate-demo-output/doc.txt
	@echo "-- verify --policy=pqc-required (expect OK):"
	@$(BIN)/pqc-verify --policy pqc-required --sig migrate-demo-output/doc.txt.sig \
	    --pubkeys migrate-demo-output/keyring migrate-demo-output/doc.txt
	@echo
	@echo "===== Phase 2: PQC-only (the end state) ====="
	@$(BIN)/pqc-sign --alg ML-DSA-65 \
	    --key migrate-demo-output/mldsa.key \
	    --pub migrate-demo-output/mldsa.pub \
	    --out migrate-demo-output/doc.pqc.sig \
	    migrate-demo-output/doc.txt
	@echo "-- verify --policy=pqc-required (expect OK):"
	@$(BIN)/pqc-verify --policy pqc-required --sig migrate-demo-output/doc.pqc.sig \
	    --pubkeys migrate-demo-output/keyring migrate-demo-output/doc.txt
