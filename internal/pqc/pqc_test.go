package pqc_test

import (
	"testing"

	"github.com/saanvijay/pqc-migration-sample/internal/pqc"
	_ "github.com/saanvijay/pqc-migration-sample/internal/providers"
)

func TestRegistryHasBuiltins(t *testing.T) {
	names := pqc.List()
	for _, want := range []string{"stdlib", "circl"} {
		found := false
		for _, n := range names {
			if n == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("provider %q not registered; have %v", want, names)
		}
	}
}

func TestGetUnknown(t *testing.T) {
	if _, err := pqc.Get("does-not-exist"); err == nil {
		t.Fatal("expected error for unknown provider")
	}
}

func TestProviderAdvertisesAlgorithms(t *testing.T) {
	for _, name := range []string{"stdlib", "circl"} {
		t.Run(name, func(t *testing.T) {
			p, err := pqc.Get(name)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := p.KEM(pqc.AlgMLKEM768); err != nil {
				t.Errorf("KEM(%s): %v", pqc.AlgMLKEM768, err)
			}
			if _, err := p.Signature(pqc.AlgMLDSA65); err != nil {
				t.Errorf("Signature(%s): %v", pqc.AlgMLDSA65, err)
			}
			if _, err := p.KEM("RSA-2048"); err == nil {
				t.Errorf("KEM should reject unknown algorithm")
			}
		})
	}
}
