GO       ?= go
BIN      ?= ./bin
IMAGE    ?= pqc-migration-sample:dev
NS       ?= pqc-migration

.PHONY: help build test vet fmt image deploy demo teardown minikube-up minikube-down clean

help:
	@echo "targets:"
	@echo "  build           compile webapp and democli into ./bin"
	@echo "  test            go test ./..."
	@echo "  image           docker build -t $(IMAGE) . (uses minikube's daemon if up)"
	@echo "  deploy          bring up minikube, build image, apply manifests"
	@echo "  demo            run the three-phase migration demo against the deployment"
	@echo "  teardown        kubectl delete ns $(NS)"
	@echo "  minikube-up     start minikube"
	@echo "  minikube-down   stop minikube"
	@echo "  clean           rm -rf $(BIN)"

build:
	@mkdir -p $(BIN)
	$(GO) build -o $(BIN)/webapp   ./cmd/webapp
	$(GO) build -o $(BIN)/democli  ./cmd/democli

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

fmt:
	$(GO) fmt ./...

image:
	docker build -t $(IMAGE) .
	@if minikube status >/dev/null 2>&1; then \
	    echo ">>> loading image into minikube"; \
	    minikube image load $(IMAGE); \
	fi

deploy:
	./deploy/deploy.sh

demo:
	./deploy/demo.sh

teardown:
	-kubectl delete namespace $(NS)

minikube-up:
	minikube start --driver=docker

minikube-down:
	minikube stop

clean:
	rm -rf $(BIN)
