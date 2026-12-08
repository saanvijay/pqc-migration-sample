package webapp_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/saanvijay/pqc-migration-sample/internal/tlsconfig"
	"github.com/saanvijay/pqc-migration-sample/internal/webapp"
)

func newServer(t *testing.T, mode tlsconfig.Mode) *webapp.Server {
	t.Helper()
	// Use ECDSA cert in tests — RSA-3072 keygen dwarfs everything else.
	srv, err := webapp.New(webapp.Config{
		Mode:     mode,
		CertType: tlsconfig.CertECDSAP256,
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv
}

func TestHealthz(t *testing.T) {
	ts := httptest.NewServer(newServer(t, tlsconfig.ModeClassical).Handler())
	defer ts.Close()
	resp, err := http.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("healthz: got %s", resp.Status)
	}
}

func TestInfoReflectsMode(t *testing.T) {
	for _, tc := range []struct {
		mode   tlsconfig.Mode
		groups []string
	}{
		{tlsconfig.ModeClassical, []string{"X25519", "P-256"}},
		{tlsconfig.ModePQC, []string{"X25519MLKEM768"}},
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
			if info.TLSMode != string(tc.mode) {
				t.Errorf("tls_mode: got %s want %s", info.TLSMode, tc.mode)
			}
			if fmt.Sprint(info.TLSGroups) != fmt.Sprint(tc.groups) {
				t.Errorf("tls_groups: got %v want %v", info.TLSGroups, tc.groups)
			}
			if info.Country != webapp.Country || info.Population <= 0 {
				t.Errorf("info body looks wrong: %+v", info)
			}
		})
	}
}

func TestSetInfoBoundsAndAccumulation(t *testing.T) {
	ts := httptest.NewServer(newServer(t, tlsconfig.ModeClassical).Handler())
	defer ts.Close()

	do := func(delta int64) (*http.Response, []byte) {
		body, _ := json.Marshal(webapp.SetInfoRequest{Delta: delta})
		resp, err := http.Post(ts.URL+"/setinfo", "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, data
	}

	// delta below minimum → 400
	if r, _ := do(webapp.MinDelta - 1); r.StatusCode != http.StatusBadRequest {
		t.Errorf("delta=%d: got %s, want 400", webapp.MinDelta-1, r.Status)
	}
	// delta above maximum → 400
	if r, _ := do(webapp.MaxDelta + 1); r.StatusCode != http.StatusBadRequest {
		t.Errorf("delta=%d: got %s, want 400", webapp.MaxDelta+1, r.Status)
	}
	// negative → 400
	if r, _ := do(-5); r.StatusCode != http.StatusBadRequest {
		t.Errorf("negative delta: got %s, want 400", r.Status)
	}

	// Two valid updates accumulate.
	var out1, out2 webapp.SetInfoResponse
	r, body := do(webapp.MinDelta)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("delta=%d: %s", webapp.MinDelta, r.Status)
	}
	if err := json.Unmarshal(body, &out1); err != nil {
		t.Fatal(err)
	}
	r, body = do(webapp.MaxDelta)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("delta=%d: %s", webapp.MaxDelta, r.Status)
	}
	if err := json.Unmarshal(body, &out2); err != nil {
		t.Fatal(err)
	}
	if out2.Before != out1.After {
		t.Errorf("second call did not start from first call's result: %d vs %d",
			out2.Before, out1.After)
	}
	if out2.After-out1.Before != webapp.MinDelta+webapp.MaxDelta {
		t.Errorf("accumulation off: before=%d after=%d",
			out1.Before, out2.After)
	}
}

func TestSetInfoRejectsBadJSON(t *testing.T) {
	ts := httptest.NewServer(newServer(t, tlsconfig.ModeClassical).Handler())
	defer ts.Close()
	resp, err := http.Post(ts.URL+"/setinfo", "application/json", strings.NewReader(`{"delta":15,"extra":true}`))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("unknown field: got %s, want 400", resp.Status)
	}
}
