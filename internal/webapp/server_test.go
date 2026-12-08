package webapp_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/saanvijay/pqc-migration-sample/internal/envelope"
	"github.com/saanvijay/pqc-migration-sample/internal/pqc"
	"github.com/saanvijay/pqc-migration-sample/internal/tlsconfig"
	"github.com/saanvijay/pqc-migration-sample/internal/webapp"

	_ "github.com/saanvijay/pqc-migration-sample/internal/providers"
)

func newServer(t *testing.T, mode webapp.Mode) *webapp.Server {
	t.Helper()
	srv, err := webapp.New(webapp.Config{
		Mode:     mode,
		CertType: tlsconfig.CertECDSAP256, // cheaper than RSA-3072 in tests
		KeyDir:   t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv
}

func TestHealthz(t *testing.T) {
	ts := httptest.NewServer(newServer(t, webapp.ModeClassical).Handler())
	defer ts.Close()
	resp, err := http.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("healthz: got %s", resp.Status)
	}
}

func TestInfoReportsModeAndKeys(t *testing.T) {
	for _, tc := range []struct {
		mode     webapp.Mode
		wantSigs int
		wantAlgs []string
	}{
		{webapp.ModeClassical, 1, []string{pqc.AlgRSAPSS3072}},
		{webapp.ModeHybrid, 2, []string{pqc.AlgRSAPSS3072, pqc.AlgMLDSA65}},
		{webapp.ModePQCOnly, 1, []string{pqc.AlgMLDSA65}},
	} {
		t.Run(string(tc.mode), func(t *testing.T) {
			ts := httptest.NewServer(newServer(t, tc.mode).Handler())
			defer ts.Close()
			resp, err := http.Get(ts.URL + "/info")
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			var info webapp.InfoResponse
			if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
				t.Fatal(err)
			}
			if info.Mode != string(tc.mode) {
				t.Fatalf("mode: got %s want %s", info.Mode, tc.mode)
			}
			if got, want := len(info.PublicKeys), tc.wantSigs; got != want {
				t.Fatalf("public keys: got %d want %d", got, want)
			}
			for i, alg := range tc.wantAlgs {
				if info.PublicKeys[i].Alg != alg {
					t.Fatalf("alg[%d]: got %s want %s", i, info.PublicKeys[i].Alg, alg)
				}
			}
		})
	}
}

func TestSignAndVerifyLocally(t *testing.T) {
	for _, mode := range []webapp.Mode{webapp.ModeClassical, webapp.ModeHybrid, webapp.ModePQCOnly} {
		t.Run(string(mode), func(t *testing.T) {
			ts := httptest.NewServer(newServer(t, mode).Handler())
			defer ts.Close()

			doc := []byte("migration e2e doc " + string(mode))

			resp, err := http.Post(ts.URL+"/sign", "application/octet-stream", bytes.NewReader(doc))
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("sign: %s", resp.Status)
			}
			envBytes, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			env, err := envelope.Unmarshal(envBytes)
			if err != nil {
				t.Fatalf("envelope: %v", err)
			}

			// Fetch /info, then each pubkey.
			ri, err := http.Get(ts.URL + "/info")
			if err != nil {
				t.Fatal(err)
			}
			var info webapp.InfoResponse
			if err := json.NewDecoder(ri.Body).Decode(&info); err != nil {
				t.Fatal(err)
			}
			ri.Body.Close()

			prov, _ := pqc.Get("stdlib")
			for i, pref := range info.PublicKeys {
				rp, err := http.Get(ts.URL + "/pubkeys/" + pref.Kid)
				if err != nil {
					t.Fatal(err)
				}
				pub, _ := io.ReadAll(rp.Body)
				rp.Body.Close()
				if envelope.KeyID(pub) != pref.Kid {
					t.Fatalf("pubkey %s does not hash to kid", pref.Kid)
				}
				s, err := prov.Signature(pref.Alg)
				if err != nil {
					t.Fatal(err)
				}
				rec := env.Sigs[i]
				if err := s.Verify(pub, doc, []byte(rec.Ctx), rec.Sig); err != nil {
					t.Fatalf("verify %s: %v", pref.Alg, err)
				}
			}
		})
	}
}

func TestSignRejectsEmpty(t *testing.T) {
	ts := httptest.NewServer(newServer(t, webapp.ModeClassical).Handler())
	defer ts.Close()
	resp, err := http.Post(ts.URL+"/sign", "application/octet-stream", bytes.NewReader(nil))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400, got %s", resp.Status)
	}
}

func TestPubkeyUnknownKidReturns404(t *testing.T) {
	ts := httptest.NewServer(newServer(t, webapp.ModeClassical).Handler())
	defer ts.Close()
	resp, err := http.Get(ts.URL + "/pubkeys/does-not-exist")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404, got %s", resp.Status)
	}
}

func TestKeysPersistAcrossInstances(t *testing.T) {
	dir := t.TempDir()
	mk := func() *webapp.Server {
		t.Helper()
		s, err := webapp.New(webapp.Config{
			Mode:     webapp.ModeHybrid,
			CertType: tlsconfig.CertECDSAP256,
			KeyDir:   dir,
		})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	a := mk()
	b := mk()

	ia := httptest.NewServer(a.Handler())
	defer ia.Close()
	ib := httptest.NewServer(b.Handler())
	defer ib.Close()

	getKids := func(url string) []string {
		resp, err := http.Get(url + "/info")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var info webapp.InfoResponse
		if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
			t.Fatal(err)
		}
		kids := []string{}
		for _, p := range info.PublicKeys {
			kids = append(kids, p.Kid)
		}
		return kids
	}
	ka, kb := getKids(ia.URL), getKids(ib.URL)
	if len(ka) != len(kb) {
		t.Fatalf("instance key counts differ: %v vs %v", ka, kb)
	}
	for i := range ka {
		if ka[i] != kb[i] {
			t.Errorf("kid[%d] differs across instances: %s vs %s", i, ka[i], kb[i])
		}
	}
}
