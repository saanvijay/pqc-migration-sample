package envelope

import (
	"bytes"
	"testing"
)

func TestRoundTripSingle(t *testing.T) {
	e := New(NewRecord("ML-DSA-65", []byte("pub"), []byte("sig"), DefaultCtx))
	data, err := e.Marshal()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	got, err := Unmarshal(data)
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(got.Sigs) != 1 || got.Sigs[0].Alg != "ML-DSA-65" ||
		!bytes.Equal(got.Sigs[0].Sig, []byte("sig")) {
		t.Fatalf("round-trip mismatch: %+v", got)
	}
}

func TestAppendDual(t *testing.T) {
	e := New(NewRecord("RSA-PSS-3072", []byte("rsa-pub"), []byte("rsa-sig"), DefaultCtx))
	if err := e.Append(NewRecord("ML-DSA-65", []byte("mldsa-pub"), []byte("mldsa-sig"), DefaultCtx)); err != nil {
		t.Fatalf("append: %v", err)
	}
	if len(e.Sigs) != 2 {
		t.Fatalf("expected 2 sigs, got %d", len(e.Sigs))
	}
	data, err := e.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	got, err := Unmarshal(data)
	if err != nil {
		t.Fatal(err)
	}
	if got.Sigs[0].Alg != "RSA-PSS-3072" || got.Sigs[1].Alg != "ML-DSA-65" {
		t.Fatalf("algs out of order: %+v", got.Sigs)
	}
}

func TestAppendRejectsDuplicate(t *testing.T) {
	e := New(NewRecord("ML-DSA-65", []byte("pub"), []byte("sig"), DefaultCtx))
	if err := e.Append(NewRecord("ML-DSA-65", []byte("pub"), []byte("sig2"), DefaultCtx)); err == nil {
		t.Fatal("expected duplicate-kid error, got nil")
	}
}

func TestKeyIDStable(t *testing.T) {
	a := KeyID([]byte("abc"))
	b := KeyID([]byte("abc"))
	c := KeyID([]byte("abd"))
	if a != b {
		t.Fatalf("KeyID is not deterministic")
	}
	if a == c {
		t.Fatalf("KeyID collides")
	}
	if len(a) != 64 {
		t.Fatalf("KeyID should be 64 hex chars, got %d", len(a))
	}
}

func TestRejectWrongVersion(t *testing.T) {
	e := New(NewRecord("ML-DSA-65", []byte("p"), []byte("s"), DefaultCtx))
	e.V = 99
	data, err := e.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Unmarshal(data); err == nil {
		t.Fatal("expected error for bad version")
	}
}

func TestRejectEmptySigs(t *testing.T) {
	e := &Envelope{V: Version, Ts: "2026-12-08T00:00:00Z"}
	if _, err := e.Marshal(); err == nil {
		t.Fatal("expected error for empty Sigs")
	}
}

func TestRejectGarbage(t *testing.T) {
	if _, err := Unmarshal([]byte{0xff, 0xff, 0xff}); err == nil {
		t.Fatal("expected parse error on garbage")
	}
}
