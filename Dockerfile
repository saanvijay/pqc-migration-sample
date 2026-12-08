# syntax=docker/dockerfile:1.7

# ---- build stage ---------------------------------------------------
# Use a Go version new enough for CIRCL (go.mod declares 1.25) plus stdlib
# crypto/mlkem and tls.X25519MLKEM768 (Go 1.24+).
FROM golang:1.25 AS build
WORKDIR /src

# Copy go.mod first for layer caching. No go.sum: this module has zero
# third-party dependencies (all crypto comes from the stdlib).
COPY go.mod ./
RUN go mod download

COPY . .

# Build a static binary so the distroless-static base is enough to run it.
ENV CGO_ENABLED=0 GOOS=linux
RUN --mount=type=cache,target=/root/.cache/go-build \
    go build -trimpath -ldflags="-s -w" -o /out/webapp ./cmd/webapp

# ---- runtime stage -------------------------------------------------
# distroless/static is ~2 MB and contains the CA bundle and nothing else.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/webapp /webapp
# The webapp writes generated keys here; the K8s manifests mount an
# emptyDir at /keys which the nonroot user (uid 65532) owns.
VOLUME /keys
EXPOSE 8443
USER nonroot:nonroot
ENTRYPOINT ["/webapp"]
