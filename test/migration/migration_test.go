// Package migration tests the three cutover phases end-to-end as a unit
// test, independent of the Makefile. Each phase builds an envelope through
// the public API, then exercises the policy decisions a verifier would
// make.
package migration

import (
	"testing"

	"github.com/saanvijay/pqc-migration-sample/internal/envelope"
	"github.com/saanvijay/pqc-migration-sample/internal/pqc"
	_ "github.com/saanvijay/pqc-migration-sample/internal/providers"
)

type signer struct {
	alg  string
	pub  []byte
	priv []byte
	s    pqc.Signature
}

func newSigner(t *testing.T, alg string) signer {
	t.Helper()
	p, err := pqc.Get("stdlib")
	if err != nil {
		t.Fatal(err)
	}
	s, err := p.Signature(alg)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := s.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return signer{alg: alg, pub: pub, priv: priv, s: s}
}

func (sg signer) sign(t *testing.T, msg []byte) envelope.SigRecord {
	t.Helper()
	sig, err := sg.s.Sign(sg.priv, msg, []byte(envelope.DefaultCtx))
	if err != nil {
		t.Fatal(err)
	}
	return envelope.NewRecord(sg.alg, sg.pub, sig, envelope.DefaultCtx)
}

// decide re-implements the three policies locally so the test does not
// shell out to pqc-verify. Returns (ok, okCount, pqcOK, total).
func decide(policy string, env *envelope.Envelope, trust map[string][]byte, p pqc.Provider, msg []byte) (bool, int, int, int) {
	ok, okCount, pqcOK := false, 0, 0
	total := len(env.Sigs)
	for _, r := range env.Sigs {
		pub, trusted := trust[r.Kid]
		if !trusted {
			continue
		}
		sig, err := p.Signature(r.Alg)
		if err != nil {
			continue
		}
		if err := sig.Verify(pub, msg, []byte(r.Ctx), r.Sig); err != nil {
			continue
		}
		okCount++
		if pqc.IsPQC(r.Alg) {
			pqcOK++
		}
	}
	switch policy {
	case "any":
		ok = okCount > 0
	case "all":
		ok = okCount == total && total > 0
	case "pqc-required":
		ok = pqcOK > 0
	}
	return ok, okCount, pqcOK, total
}

func TestMigrationPhases(t *testing.T) {
	prov, err := pqc.Get("stdlib")
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("wire transfer: USD 1,000,000 to account 0xdead")

	// ---- Phase 0: RSA-only ----
	rsa := newSigner(t, pqc.AlgRSAPSS3072)
	trust := map[string][]byte{
		envelope.KeyID(rsa.pub): rsa.pub,
	}
	env0 := envelope.New(rsa.sign(t, msg))

	check := func(label, policy string, env *envelope.Envelope, want bool) {
		t.Helper()
		got, okC, pqcC, total := decide(policy, env, trust, prov, msg)
		if got != want {
			t.Errorf("%s: policy=%s want=%v got=%v (ok=%d/%d pqc=%d)",
				label, policy, want, got, okC, total, pqcC)
		}
	}

	check("phase0", "any", env0, true)
	check("phase0", "all", env0, true)
	check("phase0", "pqc-required", env0, false) // the critical one

	// ---- Phase 1: cosign with ML-DSA-65 ----
	mldsa := newSigner(t, pqc.AlgMLDSA65)
	trust[envelope.KeyID(mldsa.pub)] = mldsa.pub
	if err := env0.Append(mldsa.sign(t, msg)); err != nil {
		t.Fatal(err)
	}
	env1 := env0

	check("phase1", "any", env1, true)
	check("phase1", "all", env1, true)
	check("phase1", "pqc-required", env1, true)

	// ---- Phase 2: PQC-only ----
	env2 := envelope.New(mldsa.sign(t, msg))
	check("phase2", "any", env2, true)
	check("phase2", "all", env2, true)
	check("phase2", "pqc-required", env2, true)

	// ---- Tamper: no policy should pass ----
	tampered := append([]byte{}, msg...)
	tampered[0] ^= 1
	for _, policy := range []string{"any", "all", "pqc-required"} {
		got, _, _, _ := decide(policy, env1, trust, prov, tampered)
		if got {
			t.Errorf("tampered doc accepted under policy=%s", policy)
		}
	}

	// ---- Untrusted RSA key: phase-0 envelope must fail under any policy ----
	env0alt := envelope.New(rsa.sign(t, msg))
	emptyTrust := map[string][]byte{}
	for _, policy := range []string{"any", "all", "pqc-required"} {
		got, _, _, _ := decide(policy, env0alt, emptyTrust, prov, msg)
		if got {
			t.Errorf("untrusted-key doc accepted under policy=%s", policy)
		}
	}
}

// TestPolicyAllRejectsMissingKid confirms that policy=all is strict about
// unknown keys, even when the signature itself is well-formed.
func TestPolicyAllRejectsMissingKid(t *testing.T) {
	prov, _ := pqc.Get("stdlib")
	msg := []byte("doc")
	rsa := newSigner(t, pqc.AlgRSAPSS3072)
	mldsa := newSigner(t, pqc.AlgMLDSA65)
	env := envelope.New(rsa.sign(t, msg))
	_ = env.Append(mldsa.sign(t, msg))
	// Trust only RSA.
	trust := map[string][]byte{envelope.KeyID(rsa.pub): rsa.pub}

	if got, _, _, _ := decide("any", env, trust, prov, msg); !got {
		t.Error("policy=any should accept when RSA sig validates")
	}
	if got, _, _, _ := decide("all", env, trust, prov, msg); got {
		t.Error("policy=all should reject when a kid is untrusted")
	}
	if got, _, _, _ := decide("pqc-required", env, trust, prov, msg); got {
		t.Error("policy=pqc-required should reject when the only trusted key is RSA")
	}
}
