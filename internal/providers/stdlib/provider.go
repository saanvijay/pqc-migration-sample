// Package stdlib implements a pqc.Provider using Go's standard library for
// every algorithm it can, falling back to cloudflare/circl for ML-DSA-65
// (which has no stdlib implementation in Go 1.24/1.25).
//
// It deliberately exposes classical algorithms (RSA-PSS-3072, Ed25519)
// alongside the PQC ones, because the point of the migration sample is to
// show one call site switching from the "before" algorithm to the "after"
// algorithm without rewiring.
package stdlib

import (
	"crypto"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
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
	switch name {
	case pqc.AlgMLDSA65:
		return mldsaAdapter{}, nil
	case pqc.AlgRSAPSS3072:
		return rsaPSSAdapter{}, nil
	case pqc.AlgEd25519:
		return ed25519Adapter{}, nil
	default:
		return nil, fmt.Errorf("stdlib: unsupported signature %q", name)
	}
}

// applyCtx binds the ctx into the message for algorithms that do not
// take a native context argument. The construction mirrors FIPS 204 §5.2:
//
//	M' = 0x00 || byte(len(ctx)) || ctx || msg
//
// so ML-DSA-65 (native ctx) and the classical algorithms agree on what
// "ctx = pqc-migration-sample/v1" means semantically. ctx is capped at
// 255 bytes, matching FIPS 204.
func applyCtx(ctx, msg []byte) ([]byte, error) {
	if len(ctx) > 255 {
		return nil, fmt.Errorf("ctx too long: %d > 255", len(ctx))
	}
	out := make([]byte, 0, 2+len(ctx)+len(msg))
	out = append(out, 0x00, byte(len(ctx)))
	out = append(out, ctx...)
	out = append(out, msg...)
	return out, nil
}

// --- ML-KEM-768 via crypto/mlkem ---
//
// Private keys are serialized as the 64-byte seed. Public keys are the
// 1184-byte FIPS 203 encoding.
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

// --- ML-DSA-65 via cloudflare/circl (native ctx) ---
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

// --- RSA-PSS-3072 via crypto/rsa ---
//
// Pub is SPKI DER, priv is PKCS#8 DER. SaltLength = hash length (32).
// ctx is bound in via applyCtx so the same ctx semantics apply as to ML-DSA.
type rsaPSSAdapter struct{}

func (rsaPSSAdapter) Name() string { return pqc.AlgRSAPSS3072 }

func (rsaPSSAdapter) GenerateKey() (pub, priv []byte, err error) {
	sk, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return nil, nil, err
	}
	privB, err := x509.MarshalPKCS8PrivateKey(sk)
	if err != nil {
		return nil, nil, err
	}
	pubB, err := x509.MarshalPKIXPublicKey(&sk.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	return pubB, privB, nil
}

func (rsaPSSAdapter) Sign(priv, msg, ctx []byte) ([]byte, error) {
	k, err := x509.ParsePKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("stdlib: parse RSA private key: %w", err)
	}
	sk, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("stdlib: expected RSA private key, got %T", k)
	}
	if sk.N.BitLen() != 3072 {
		return nil, fmt.Errorf("stdlib: RSA key is %d bits, want 3072", sk.N.BitLen())
	}
	m, err := applyCtx(ctx, msg)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(m)
	return rsa.SignPSS(rand.Reader, sk, crypto.SHA256, h[:], &rsa.PSSOptions{
		SaltLength: rsa.PSSSaltLengthEqualsHash,
	})
}

func (rsaPSSAdapter) Verify(pub, msg, ctx, sig []byte) error {
	k, err := x509.ParsePKIXPublicKey(pub)
	if err != nil {
		return fmt.Errorf("stdlib: parse RSA public key: %w", err)
	}
	pk, ok := k.(*rsa.PublicKey)
	if !ok {
		return fmt.Errorf("stdlib: expected RSA public key, got %T", k)
	}
	m, err := applyCtx(ctx, msg)
	if err != nil {
		return err
	}
	h := sha256.Sum256(m)
	if err := rsa.VerifyPSS(pk, crypto.SHA256, h[:], sig, &rsa.PSSOptions{
		SaltLength: rsa.PSSSaltLengthEqualsHash,
	}); err != nil {
		return fmt.Errorf("stdlib: RSA-PSS verify: %w", err)
	}
	return nil
}

// --- Ed25519 via crypto/ed25519 ---
//
// Same SPKI / PKCS#8 serialization for symmetry with RSA.
type ed25519Adapter struct{}

func (ed25519Adapter) Name() string { return pqc.AlgEd25519 }

func (ed25519Adapter) GenerateKey() (pub, priv []byte, err error) {
	pk, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	privB, err := x509.MarshalPKCS8PrivateKey(sk)
	if err != nil {
		return nil, nil, err
	}
	pubB, err := x509.MarshalPKIXPublicKey(pk)
	if err != nil {
		return nil, nil, err
	}
	return pubB, privB, nil
}

func (ed25519Adapter) Sign(priv, msg, ctx []byte) ([]byte, error) {
	k, err := x509.ParsePKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("stdlib: parse Ed25519 private key: %w", err)
	}
	sk, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("stdlib: expected Ed25519 private key, got %T", k)
	}
	m, err := applyCtx(ctx, msg)
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(sk, m), nil
}

func (ed25519Adapter) Verify(pub, msg, ctx, sig []byte) error {
	k, err := x509.ParsePKIXPublicKey(pub)
	if err != nil {
		return fmt.Errorf("stdlib: parse Ed25519 public key: %w", err)
	}
	pk, ok := k.(ed25519.PublicKey)
	if !ok {
		return fmt.Errorf("stdlib: expected Ed25519 public key, got %T", k)
	}
	m, err := applyCtx(ctx, msg)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pk, m, sig) {
		return errors.New("stdlib: Ed25519 signature verification failed")
	}
	return nil
}
