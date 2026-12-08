// Package envelope defines the CBOR signature envelope used by pqc-sign
// and pqc-verify. Each envelope carries N signatures over the same document:
// one signature expresses "signed by X with algorithm A", and N signatures
// let a document be verified under several migration policies — belt-and-
// braces, strict dual, or PQC-required-at-least-one. See DESIGN.md §6.
package envelope

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// Version is the envelope format version. v2 added the Sigs array;
// v1 (single-signature) envelopes are no longer accepted.
const Version = 2

// DefaultCtx is the domain-separation context bound into every signature
// made by this project. For ML-DSA-65 it is passed as the FIPS 204 ctx
// argument natively; for classical algorithms the stdlib provider binds
// it via a FIPS-204-shaped prefix. Changing this string invalidates every
// existing signature.
const DefaultCtx = "pqc-migration-sample/v1"

// SigRecord is one signature inside an envelope.
type SigRecord struct {
	Alg string `cbor:"alg"`
	Kid string `cbor:"kid"`
	Sig []byte `cbor:"sig"`
	Ctx string `cbor:"ctx"`
}

// Envelope is the on-disk CBOR representation of a detached signature set.
type Envelope struct {
	V    int         `cbor:"v"`
	Ts   string      `cbor:"ts"`
	Sigs []SigRecord `cbor:"sigs"`
}

// KeyID returns the hex-encoded SHA-256 of a public-key encoding. It is
// stable for one serialization format; keys that round-trip through a
// different format (e.g. PKCS#1 vs SPKI) will have different kids.
func KeyID(pub []byte) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

// NewRecord builds a SigRecord for a freshly made signature.
func NewRecord(alg string, pub, sig []byte, ctx string) SigRecord {
	return SigRecord{
		Alg: alg,
		Kid: KeyID(pub),
		Sig: sig,
		Ctx: ctx,
	}
}

// New builds a single-signature envelope. Call Append to add more.
func New(rec SigRecord) *Envelope {
	return &Envelope{
		V:    Version,
		Ts:   time.Now().UTC().Format(time.RFC3339),
		Sigs: []SigRecord{rec},
	}
}

// Append adds a SigRecord to the envelope, refusing a duplicate kid.
// It also refreshes the timestamp.
func (e *Envelope) Append(rec SigRecord) error {
	for _, s := range e.Sigs {
		if s.Kid == rec.Kid && s.Alg == rec.Alg {
			return fmt.Errorf("envelope: already contains a %s signature for kid %s", rec.Alg, rec.Kid)
		}
	}
	e.Sigs = append(e.Sigs, rec)
	e.Ts = time.Now().UTC().Format(time.RFC3339)
	return nil
}

// Marshal serializes the envelope.
func (e *Envelope) Marshal() ([]byte, error) {
	if len(e.Sigs) == 0 {
		return nil, errors.New("envelope: must contain at least one signature")
	}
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
	if len(e.Sigs) == 0 {
		return nil, errors.New("envelope: no signatures")
	}
	for i, s := range e.Sigs {
		if s.Alg == "" {
			return nil, fmt.Errorf("envelope: sig[%d]: missing alg", i)
		}
		if s.Kid == "" {
			return nil, fmt.Errorf("envelope: sig[%d]: missing kid", i)
		}
		if len(s.Sig) == 0 {
			return nil, fmt.Errorf("envelope: sig[%d]: missing signature bytes", i)
		}
	}
	return &e, nil
}
