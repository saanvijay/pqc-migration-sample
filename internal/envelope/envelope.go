// Package envelope defines the CBOR signature envelope used by pqc-sign
// and pqc-verify. The format is described in DESIGN.md §6.
package envelope

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// Version is the only envelope version this build understands.
const Version = 1

// DefaultCtx is the domain-separation context bound into every signature
// made by this project (FIPS 204 ctx argument). Changing this string
// invalidates every existing signature.
const DefaultCtx = "pqc-migration-sample/v1"

// Envelope is the on-disk representation of a detached signature.
type Envelope struct {
	V   int    `cbor:"v"`
	Alg string `cbor:"alg"`
	Kid string `cbor:"kid"`
	Ts  string `cbor:"ts"`
	Sig []byte `cbor:"sig"`
	Ctx string `cbor:"ctx"`
}

// KeyID returns the hex-encoded SHA-256 of a public key.
func KeyID(pub []byte) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

// New builds an envelope for a freshly made signature.
func New(alg string, pub, sig []byte, ctx string) *Envelope {
	return &Envelope{
		V:   Version,
		Alg: alg,
		Kid: KeyID(pub),
		Ts:  time.Now().UTC().Format(time.RFC3339),
		Sig: sig,
		Ctx: ctx,
	}
}

// Marshal serializes the envelope to CBOR bytes suitable for writing to disk.
func (e *Envelope) Marshal() ([]byte, error) {
	return cbor.Marshal(e)
}

// Unmarshal parses a CBOR-encoded envelope and validates required fields.
func Unmarshal(data []byte) (*Envelope, error) {
	var e Envelope
	if err := cbor.Unmarshal(data, &e); err != nil {
		return nil, fmt.Errorf("envelope: parse: %w", err)
	}
	if e.V != Version {
		return nil, fmt.Errorf("envelope: unsupported version %d (want %d)", e.V, Version)
	}
	if e.Alg == "" {
		return nil, errors.New("envelope: missing alg")
	}
	if e.Kid == "" {
		return nil, errors.New("envelope: missing kid")
	}
	if len(e.Sig) == 0 {
		return nil, errors.New("envelope: missing signature bytes")
	}
	return &e, nil
}
