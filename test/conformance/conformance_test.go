// Package conformance runs cross-backend tests that prove two
// independently implemented providers interoperate for the standardized
// pieces of each algorithm:
//
//   - ML-KEM-768: public key and ciphertext encodings (FIPS 203) must be
//     interchangeable, and encaps/decaps across backends must yield the
//     same shared secret.
//   - ML-DSA-65:  signatures made by one backend must verify under the
//     other, with the same (msg, ctx) and over the serialized public key.
//
// The suite runs over the Cartesian product of registered providers that
// expose each algorithm, so adding a new backend lights up new tests
// automatically.
package conformance

import (
	"bytes"
	"testing"

	"github.com/saanvijay/pqc-migration-sample/internal/pqc"
	_ "github.com/saanvijay/pqc-migration-sample/internal/providers"
)

func allKEMs(t *testing.T) map[string]pqc.KEM {
	t.Helper()
	m := map[string]pqc.KEM{}
	for _, name := range pqc.List() {
		p, err := pqc.Get(name)
		if err != nil {
			t.Fatalf("get %s: %v", name, err)
		}
		k, err := p.KEM(pqc.AlgMLKEM768)
		if err != nil {
			t.Fatalf("%s.KEM: %v", name, err)
		}
		m[name] = k
	}
	return m
}

func allSigs(t *testing.T) map[string]pqc.Signature {
	t.Helper()
	m := map[string]pqc.Signature{}
	for _, name := range pqc.List() {
		p, err := pqc.Get(name)
		if err != nil {
			t.Fatalf("get %s: %v", name, err)
		}
		s, err := p.Signature(pqc.AlgMLDSA65)
		if err != nil {
			t.Fatalf("%s.Signature: %v", name, err)
		}
		m[name] = s
	}
	return m
}

// TestKEM_CrossBackend: for every (A, B) pair, generate a keypair with A,
// encapsulate with B, decapsulate with A, and assert shared secrets match.
// Because ML-KEM-768 keys and ciphertexts are standardized, this must
// work for every pair.
func TestKEM_CrossBackend(t *testing.T) {
	kems := allKEMs(t)
	for aName, a := range kems {
		for bName, b := range kems {
			t.Run(aName+"_gen+decaps__"+bName+"_encaps", func(t *testing.T) {
				pub, priv, err := a.GenerateKey()
				if err != nil {
					t.Fatalf("A.GenerateKey: %v", err)
				}
				ct, ss1, err := b.Encapsulate(pub)
				if err != nil {
					t.Fatalf("B.Encapsulate: %v", err)
				}
				ss2, err := a.Decapsulate(priv, ct)
				if err != nil {
					t.Fatalf("A.Decapsulate: %v", err)
				}
				if !bytes.Equal(ss1, ss2) {
					t.Fatalf("shared secret mismatch across backends")
				}
			})
		}
	}
}

// TestSignature_CrossBackend: sign with A, verify with B, and vice versa.
// Covers empty message, 1-byte, 1 MiB, and a non-default context.
func TestSignature_CrossBackend(t *testing.T) {
	sigs := allSigs(t)
	cases := []struct {
		name string
		msg  []byte
		ctx  []byte
	}{
		{"empty", []byte{}, []byte("conformance")},
		{"one-byte", []byte{0x5a}, []byte("conformance")},
		{"1MiB", bytes.Repeat([]byte{0x42}, 1<<20), []byte("conformance")},
		{"different-ctx", []byte("hello"), []byte("alt-context")},
	}
	for aName, a := range sigs {
		for bName, b := range sigs {
			for _, tc := range cases {
				t.Run(aName+"_sign__"+bName+"_verify__"+tc.name, func(t *testing.T) {
					pub, priv, err := a.GenerateKey()
					if err != nil {
						t.Fatalf("A.GenerateKey: %v", err)
					}
					sig, err := a.Sign(priv, tc.msg, tc.ctx)
					if err != nil {
						t.Fatalf("A.Sign: %v", err)
					}
					if err := b.Verify(pub, tc.msg, tc.ctx, sig); err != nil {
						t.Fatalf("B.Verify: %v", err)
					}
				})
			}
		}
	}
}

// TestSignature_RejectTampering confirms every backend rejects:
// - a flipped byte in the message
// - a flipped byte in the signature
// - a mismatched context
func TestSignature_RejectTampering(t *testing.T) {
	for name, s := range allSigs(t) {
		t.Run(name, func(t *testing.T) {
			pub, priv, err := s.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			msg := []byte("original message")
			ctx := []byte("ctx")
			sig, err := s.Sign(priv, msg, ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Verify(pub, msg, ctx, sig); err != nil {
				t.Fatalf("baseline Verify failed: %v", err)
			}
			tamperedMsg := append([]byte{}, msg...)
			tamperedMsg[0] ^= 1
			if err := s.Verify(pub, tamperedMsg, ctx, sig); err == nil {
				t.Errorf("tampered msg verified")
			}
			tamperedSig := append([]byte{}, sig...)
			tamperedSig[0] ^= 1
			if err := s.Verify(pub, msg, ctx, tamperedSig); err == nil {
				t.Errorf("tampered sig verified")
			}
			if err := s.Verify(pub, msg, []byte("other-ctx"), sig); err == nil {
				t.Errorf("wrong ctx verified")
			}
		})
	}
}

// TestKEM_RejectBadInputs confirms every backend rejects malformed public
// keys and ciphertexts.
func TestKEM_RejectBadInputs(t *testing.T) {
	for name, k := range allKEMs(t) {
		t.Run(name, func(t *testing.T) {
			if _, _, err := k.Encapsulate([]byte{0x00}); err == nil {
				t.Errorf("Encapsulate accepted 1-byte pubkey")
			}
			if _, err := k.Decapsulate([]byte{0x00}, []byte{0x00}); err == nil {
				t.Errorf("Decapsulate accepted 1-byte inputs")
			}
		})
	}
}
