GO      ?= go
BIN     ?= ./bin
PKG     := ./...

.PHONY: build test tls-demo sign-demo conformance bench clean fmt vet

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
	rm -rf $(BIN) tls-demo-output sign-demo-output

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
