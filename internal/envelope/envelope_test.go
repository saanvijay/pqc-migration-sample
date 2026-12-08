package envelope

import (
	"bytes"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	e := New("ML-DSA-65", []byte("fake-pub"), []byte("fake-sig"), DefaultCtx)
	data, err := e.Marshal()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	got, err := Unmarshal(data)
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.Alg != e.Alg || got.Kid != e.Kid || got.Ctx != e.Ctx ||
		!bytes.Equal(got.Sig, e.Sig) {
		t.Fatalf("round-trip mismatch:\n got %+v\n want %+v", got, e)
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
		t.Fatalf("KeyID collides for different inputs")
	}
	if len(a) != 64 {
		t.Fatalf("KeyID should be 64 hex chars, got %d", len(a))
	}
}

func TestRejectWrongVersion(t *testing.T) {
	e := New("ML-DSA-65", []byte("p"), []byte("s"), DefaultCtx)
	e.V = 99
	data, err := e.Marshal()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if _, err := Unmarshal(data); err == nil {
		t.Fatalf("expected error for unsupported version, got nil")
	}
}

func TestRejectEmptyFields(t *testing.T) {
	tests := []struct {
		name string
		mut  func(*Envelope)
	}{
		{"no alg", func(e *Envelope) { e.Alg = "" }},
		{"no kid", func(e *Envelope) { e.Kid = "" }},
		{"no sig", func(e *Envelope) { e.Sig = nil }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := New("ML-DSA-65", []byte("p"), []byte("s"), DefaultCtx)
			tc.mut(e)
			data, err := e.Marshal()
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			if _, err := Unmarshal(data); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestRejectGarbage(t *testing.T) {
	if _, err := Unmarshal([]byte{0xff, 0xff, 0xff}); err == nil {
		t.Fatalf("expected parse error on garbage input")
	}
}
