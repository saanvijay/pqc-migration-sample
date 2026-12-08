// Package circl implements a pqc.Provider using cloudflare/circl for both
// ML-KEM-768 and ML-DSA-65. Its purpose is to be a second, independent
// backend so the conformance suite can verify that the abstraction is not
// accidentally bound to a single implementation.
//
// ML-KEM-768 is standardized (FIPS 203), so the public key and ciphertext
// encodings are interoperable with the stdlib provider — the cross-backend
// KEM test in test/conformance relies on that.
package circl

import (
	"crypto/rand"
	"errors"
	"fmt"

	mlkem768 "github.com/cloudflare/circl/kem/mlkem/mlkem768"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/saanvijay/pqc-migration-sample/internal/pqc"
)

func init() {
	pqc.Register("circl", New)
}

type provider struct{}

func New() pqc.Provider { return &provider{} }

func (*provider) Name() string { return "circl" }

func (*provider) KEM(name string) (pqc.KEM, error) {
	if name != pqc.AlgMLKEM768 {
		return nil, fmt.Errorf("circl: unsupported KEM %q", name)
	}
	return mlkemAdapter{}, nil
}

func (*provider) Signature(name string) (pqc.Signature, error) {
	if name != pqc.AlgMLDSA65 {
		return nil, fmt.Errorf("circl: unsupported signature %q", name)
	}
	return mldsaAdapter{}, nil
}

type mlkemAdapter struct{}

func (mlkemAdapter) Name() string { return pqc.AlgMLKEM768 }

func (mlkemAdapter) GenerateKey() (pub, priv []byte, err error) {
	pk, sk, err := mlkem768.GenerateKeyPair(rand.Reader)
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

func (mlkemAdapter) Encapsulate(pub []byte) (ct, ss []byte, err error) {
	var pk mlkem768.PublicKey
	if err := pk.Unpack(pub); err != nil {
		return nil, nil, fmt.Errorf("circl: parse ML-KEM-768 public key: %w", err)
	}
	ct, ss, err = mlkem768.Scheme().Encapsulate(&pk)
	return ct, ss, err
}

func (mlkemAdapter) Decapsulate(priv, ct []byte) ([]byte, error) {
	var sk mlkem768.PrivateKey
	if err := sk.Unpack(priv); err != nil {
		return nil, fmt.Errorf("circl: parse ML-KEM-768 private key: %w", err)
	}
	return mlkem768.Scheme().Decapsulate(&sk, ct)
}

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
		return nil, fmt.Errorf("circl: parse ML-DSA-65 private key: %w", err)
	}
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(&sk, msg, ctx, true, sig); err != nil {
		return nil, err
	}
	return sig, nil
}

func (mldsaAdapter) Verify(pub, msg, ctx, sig []byte) error {
	var pk mldsa65.PublicKey
	if err := pk.UnmarshalBinary(pub); err != nil {
		return fmt.Errorf("circl: parse ML-DSA-65 public key: %w", err)
	}
	if !mldsa65.Verify(&pk, msg, ctx, sig) {
		return errors.New("circl: ML-DSA-65 signature verification failed")
	}
	return nil
}
