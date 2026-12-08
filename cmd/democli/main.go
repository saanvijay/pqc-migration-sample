// democli is the client half of the migration demo. It connects to a
// deployed webapp, prints its /info, requests a signature, fetches the
// public keys back, and verifies the signature locally.
//
// The TLS connection does double duty: in --hybrid-only mode, nothing
// else is on offer, so a successful handshake proves X25519MLKEM768 was
// negotiated. This is the honest way to assert hybrid-KEM negotiation in
// Go 1.24/1.25, which does not expose the negotiated group.
//
// Typical usage against a minikube deployment:
//
//	democli --url https://127.0.0.1:30443 --policy any
//	democli --url https://127.0.0.1:30444 --hybrid-only --policy pqc-required
package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/saanvijay/pqc-migration-sample/internal/envelope"
	"github.com/saanvijay/pqc-migration-sample/internal/pqc"
	"github.com/saanvijay/pqc-migration-sample/internal/tlsconfig"

	_ "github.com/saanvijay/pqc-migration-sample/internal/providers"
)

func main() {
	url := flag.String("url", "https://127.0.0.1:8443", "webapp base URL")
	hybridOnly := flag.Bool("hybrid-only", false, "offer only X25519MLKEM768 at TLS")
	policy := flag.String("policy", "any", "verification policy (any|all|pqc-required)")
	doc := flag.String("doc", "wire transfer: USD 1,000,000 at "+time.Now().UTC().Format(time.RFC3339),
		"the document to sign")
	flag.Parse()

	client := buildClient(*hybridOnly)

	fmt.Printf("=== 1. GET %s/info ===\n", *url)
	info, err := fetchInfo(client, *url)
	if err != nil {
		if *hybridOnly {
			fmt.Printf("hybrid-only TLS failed — expected if server is classical: %v\n", err)
			os.Exit(2)
		}
		log.Fatalf("info: %v", err)
	}
	printInfo(info)

	fmt.Printf("\n=== 2. POST %s/sign ===\n", *url)
	envBytes, err := postSign(client, *url, []byte(*doc))
	if err != nil {
		log.Fatalf("sign: %v", err)
	}
	env, err := envelope.Unmarshal(envBytes)
	if err != nil {
		log.Fatalf("parse envelope: %v", err)
	}
	fmt.Printf("got CBOR envelope: v=%d sigs=%d ts=%s\n", env.V, len(env.Sigs), env.Ts)
	for _, s := range env.Sigs {
		fmt.Printf("  - alg=%s kid=%s sig=%d bytes\n", s.Alg, s.Kid, len(s.Sig))
	}

	fmt.Printf("\n=== 3. fetch pubkeys and verify locally with policy=%s ===\n", *policy)
	trust := map[string][]byte{}
	for _, ref := range info.PublicKeys {
		pub, alg, err := fetchPubkey(client, *url, ref.Kid)
		if err != nil {
			log.Fatalf("pubkey %s: %v", ref.Kid, err)
		}
		if alg != ref.Alg {
			log.Fatalf("pubkey %s advertised as %s but server returned %s", ref.Kid, ref.Alg, alg)
		}
		if envelope.KeyID(pub) != ref.Kid {
			log.Fatalf("pubkey %s did not hash to its kid", ref.Kid)
		}
		trust[ref.Kid] = pub
	}
	prov, _ := pqc.Get("stdlib")
	ok, summary := verifyEnvelope(prov, env, trust, []byte(*doc), *policy)
	if ok {
		fmt.Printf("OK   %s\n", summary)
	} else {
		fmt.Printf("FAIL %s\n", summary)
		os.Exit(1)
	}
}

func buildClient(hybridOnly bool) *http.Client {
	cfg := tlsconfig.ClientConfig("", hybridOnly)
	// Accept the webapp's self-signed cert regardless of SAN. The sample
	// is about PQC algorithm negotiation, not about PKI.
	cfg.InsecureSkipVerify = true
	return &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: cfg,
		},
	}
}

func fetchInfo(c *http.Client, base string) (*infoShape, error) {
	resp, err := c.Get(strings.TrimRight(base, "/") + "/info")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("info returned %s", resp.Status)
	}
	var info infoShape
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		return nil, err
	}
	return &info, nil
}

func postSign(c *http.Client, base string, doc []byte) ([]byte, error) {
	resp, err := c.Post(strings.TrimRight(base, "/")+"/sign", "application/octet-stream", bytes.NewReader(doc))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("sign returned %s: %s", resp.Status, body)
	}
	return io.ReadAll(resp.Body)
}

func fetchPubkey(c *http.Client, base, kid string) (pub []byte, alg string, err error) {
	resp, err := c.Get(strings.TrimRight(base, "/") + "/pubkeys/" + kid)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("pubkey returned %s", resp.Status)
	}
	pub, err = io.ReadAll(resp.Body)
	return pub, resp.Header.Get("X-Alg"), err
}

// infoShape mirrors webapp.InfoResponse so democli does not need to
// import webapp (and pull in its deps).
type infoShape struct {
	Mode         string `json:"mode"`
	CertType     string `json:"cert_type"`
	TLSGroups    []string `json:"tls_groups"`
	SigningAlgs  []string `json:"signing_algs"`
	VerifyPolicy string `json:"verify_policy_hint"`
	Provider     string `json:"provider"`
	PublicKeys   []struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	} `json:"public_keys"`
}

func printInfo(i *infoShape) {
	fmt.Printf("  mode:          %s\n", i.Mode)
	fmt.Printf("  cert_type:     %s\n", i.CertType)
	fmt.Printf("  tls_groups:    %v\n", i.TLSGroups)
	fmt.Printf("  signing_algs:  %v\n", i.SigningAlgs)
	fmt.Printf("  verify_policy: %s\n", i.VerifyPolicy)
	fmt.Printf("  provider:      %s\n", i.Provider)
	for _, p := range i.PublicKeys {
		fmt.Printf("  pubkey:        alg=%s kid=%s\n", p.Alg, p.Kid)
	}
}

func verifyEnvelope(prov pqc.Provider, env *envelope.Envelope, trust map[string][]byte, msg []byte, policy string) (bool, string) {
	okCount, pqcOK, total := 0, 0, len(env.Sigs)
	for _, rec := range env.Sigs {
		pub, trusted := trust[rec.Kid]
		if !trusted {
			fmt.Printf("  - %s kid=%s: kid not trusted\n", rec.Alg, rec.Kid)
			continue
		}
		sig, err := prov.Signature(rec.Alg)
		if err != nil {
			fmt.Printf("  - %s kid=%s: provider lacks alg: %v\n", rec.Alg, rec.Kid, err)
			continue
		}
		if err := sig.Verify(pub, msg, []byte(rec.Ctx), rec.Sig); err != nil {
			fmt.Printf("  - %s kid=%s: %v\n", rec.Alg, rec.Kid, err)
			continue
		}
		fmt.Printf("  - %s kid=%s: OK\n", rec.Alg, rec.Kid)
		okCount++
		if pqc.IsPQC(rec.Alg) {
			pqcOK++
		}
	}
	switch policy {
	case "any":
		return okCount > 0,
			fmt.Sprintf("policy=any  %d/%d verified", okCount, total)
	case "all":
		return okCount == total && total > 0,
			fmt.Sprintf("policy=all  %d/%d verified", okCount, total)
	case "pqc-required":
		return pqcOK > 0,
			fmt.Sprintf("policy=pqc-required  %d PQC signatures verified", pqcOK)
	default:
		return false, "unknown policy " + policy
	}
}

// Ensure the reader sees the full tls.X25519MLKEM768 constant in godoc of
// a consumer. The compiler eliminates this if unused.
var _ = tls.X25519MLKEM768
