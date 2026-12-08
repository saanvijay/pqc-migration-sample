# liboqs provider — deferred

The design doc (§7) calls for a liboqs-backed provider as a second backend
for the conformance suite. Building it requires CGo and a system install of
[liboqs](https://github.com/open-quantum-safe/liboqs), so to keep this
sample buildable with a plain `go build`, we ship a pure-Go second backend
(`internal/providers/circl`) instead.

A real liboqs backend would:

1. Live in this package behind a `//go:build liboqs` build tag.
2. Wrap `OQS_KEM_new("ML-KEM-768")` and `OQS_SIG_new("ML-DSA-65")`.
3. Register itself as `"liboqs"` via `pqc.Register` in `init()`.

Because the abstraction is already generic over backends, adding this is
purely an integration task — no interface changes required.
