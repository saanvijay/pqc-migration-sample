// Package pqc defines the small crypto-provider abstraction used across
// the sample: two interfaces (KEM, Signature), a provider that groups them,
// and a registry so that callers can select a backend by name without
// importing it directly.
//
// Keys are opaque []byte whose format is the provider's business. Values
// produced by one provider must only be consumed by the same provider,
// except for KEM public keys and ciphertexts, which are standardized
// (FIPS 203) and therefore interoperable across providers that implement
// the same algorithm.
package pqc

import (
	"fmt"
	"sort"
	"sync"
)

// Algorithm names used across the project. Classical algorithms sit
// behind the same interface as the PQC ones — that is the point of a
// migration sample, not an incidental convenience.
const (
	AlgMLKEM768   = "ML-KEM-768"
	AlgMLDSA65    = "ML-DSA-65"
	AlgRSAPSS3072 = "RSA-PSS-3072"
	AlgEd25519    = "Ed25519"
)

// IsPQC reports whether an algorithm name is post-quantum. Used by the
// pqc-required verification policy.
func IsPQC(alg string) bool {
	switch alg {
	case AlgMLKEM768, AlgMLDSA65:
		return true
	default:
		return false
	}
}

// KEM is a NIST-style key-encapsulation mechanism.
type KEM interface {
	Name() string
	GenerateKey() (pub, priv []byte, err error)
	Encapsulate(pub []byte) (ct, ss []byte, err error)
	Decapsulate(priv, ct []byte) (ss []byte, err error)
}

// Signature is a digital-signature scheme with a domain-separation context.
// FIPS 204 specifies the ctx argument; callers must pass the same ctx on
// Sign and Verify or verification fails.
type Signature interface {
	Name() string
	GenerateKey() (pub, priv []byte, err error)
	Sign(priv, msg, ctx []byte) (sig []byte, err error)
	Verify(pub, msg, ctx, sig []byte) error
}

// Provider bundles the primitives offered by one backend.
type Provider interface {
	Name() string
	KEM(name string) (KEM, error)
	Signature(name string) (Signature, error)
}

var (
	mu        sync.RWMutex
	providers = map[string]func() Provider{}
)

// Register makes a provider constructor available under the given name.
// It panics if the name is already taken, since registration is init-time.
func Register(name string, ctor func() Provider) {
	mu.Lock()
	defer mu.Unlock()
	if _, dup := providers[name]; dup {
		panic("pqc: provider " + name + " registered twice")
	}
	providers[name] = ctor
}

// Get returns a fresh provider instance by name.
func Get(name string) (Provider, error) {
	mu.RLock()
	ctor, ok := providers[name]
	mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("pqc: no provider named %q (available: %v)", name, List())
	}
	return ctor(), nil
}

// List returns the registered provider names, sorted.
func List() []string {
	mu.RLock()
	defer mu.RUnlock()
	names := make([]string, 0, len(providers))
	for n := range providers {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}
