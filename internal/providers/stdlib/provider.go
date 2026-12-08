// Package stdlib implements a pqc.Provider using Go's standard-library
// ML-KEM-768 and the cloudflare/circl implementation of ML-DSA-65.
// (ML-DSA has no stdlib implementation in Go 1.24.)
package stdlib

import (
	"crypto/mlkem"
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/saanvijay/pqc-migration-sample/internal/pqc"
)

func init() {
	pqc.Register("stdlib", New)
}

type provider struct{}

func New() pqc.Provider { return &provider{} }

func (*provider) Name() string { return "stdlib" }

func (*provider) KEM(name string) (pqc.KEM, error) {
	if name != pqc.AlgMLKEM768 {
		return nil, fmt.Errorf("stdlib: unsupported KEM %q", name)
	}
	return mlkemAdapter{}, nil
}

func (*provider) Signature(name string) (pqc.Signature, error) {
	if name != pqc.AlgMLDSA65 {
		return nil, fmt.Errorf("stdlib: unsupported signature %q", name)
	}
	return mldsaAdapter{}, nil
}

// ML-KEM-768 via crypto/mlkem.
//
// Private keys are serialized as the 64-byte seed (what dk.Bytes() returns).
// Public keys are serialized as the 1184-byte FIPS 203 encoding.
type mlkemAdapter struct{}

func (mlkemAdapter) Name() string { return pqc.AlgMLKEM768 }

func (mlkemAdapter) GenerateKey() (pub, priv []byte, err error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, nil, err
	}
	return dk.EncapsulationKey().Bytes(), dk.Bytes(), nil
}

func (mlkemAdapter) Encapsulate(pub []byte) (ct, ss []byte, err error) {
	ek, err := mlkem.NewEncapsulationKey768(pub)
	if err != nil {
		return nil, nil, err
	}
	ss, ct = ek.Encapsulate()
	return ct, ss, nil
}

func (mlkemAdapter) Decapsulate(priv, ct []byte) ([]byte, error) {
	dk, err := mlkem.NewDecapsulationKey768(priv)
	if err != nil {
		return nil, err
	}
	return dk.Decapsulate(ct)
}

// ML-DSA-65 via cloudflare/circl.
type mldsaAdapter struct{}

func (mldsaAdapter) Name() string { return pqc.AlgMLDSA65 }

func (mldsaAdapter) GenerateKey() (pub, priv []byte, err error) {
	pk, sk, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	pubB, err := pk.MarshalBinary()
	if err != nil {
		return nil, nil, err
	}
	privB, err := sk.MarshalBinary()
	if err != nil {
		return nil, nil, err
	}
	return pubB, privB, nil
}

func (mldsaAdapter) Sign(priv, msg, ctx []byte) ([]byte, error) {
	var sk mldsa65.PrivateKey
	if err := sk.UnmarshalBinary(priv); err != nil {
		return nil, fmt.Errorf("stdlib: parse ML-DSA-65 private key: %w", err)
	}
	sig := make([]byte, mldsa65.SignatureSize)
	// randomized=true produces a hedged signature per FIPS 204 Alg 2.
	if err := mldsa65.SignTo(&sk, msg, ctx, true, sig); err != nil {
		return nil, err
	}
	return sig, nil
}

func (mldsaAdapter) Verify(pub, msg, ctx, sig []byte) error {
	var pk mldsa65.PublicKey
	if err := pk.UnmarshalBinary(pub); err != nil {
		return fmt.Errorf("stdlib: parse ML-DSA-65 public key: %w", err)
	}
	if !mldsa65.Verify(&pk, msg, ctx, sig) {
		return errors.New("stdlib: ML-DSA-65 signature verification failed")
	}
	return nil
}
