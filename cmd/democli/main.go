// democli is a thin REST client used by deploy/demo.sh to exercise the
// webapp API. It:
//
//  1. GETs /info and prints it (so the reviewer sees the deployment's
//     TLS mode).
//  2. POSTs /setinfo with a delta to confirm mutation works.
//  3. GETs /info again to confirm the population changed.
//
// --hybrid-only forces X25519MLKEM768 at the TLS layer with no classical
// fallback. A successful run under --hybrid-only proves the hybrid KEM
// was negotiated, which is the honest way to assert PQC-mode in Go
// 1.24/1.25 (tls.ConnectionState does not expose the negotiated group).
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/saanvijay/pqc-migration-sample/internal/tlsconfig"
	"github.com/saanvijay/pqc-migration-sample/internal/webapp"
)

func main() {
	url := flag.String("url", "https://127.0.0.1:8443", "webapp base URL")
	hybridOnly := flag.Bool("hybrid-only", false, "offer only X25519MLKEM768 at TLS")
	delta := flag.Int64("delta", 15, "setinfo delta (10..20)")
	flag.Parse()

	client := buildClient(*hybridOnly)

	fmt.Printf("=== GET %s/info ===\n", *url)
	before, err := fetchInfo(client, *url)
	if err != nil {
		if *hybridOnly {
			fmt.Printf("hybrid-only TLS failed — expected if server is classical: %v\n", err)
			os.Exit(2)
		}
		log.Fatalf("info: %v", err)
	}
	printInfo(before)

	fmt.Printf("\n=== POST %s/setinfo (delta=%d) ===\n", *url, *delta)
	resp, err := setInfo(client, *url, *delta)
	if err != nil {
		log.Fatalf("setinfo: %v", err)
	}
	fmt.Printf("population: %d → %d (delta=%d)\n", resp.Before, resp.After, resp.Delta)

	fmt.Printf("\n=== GET %s/info (verify) ===\n", *url)
	after, err := fetchInfo(client, *url)
	if err != nil {
		log.Fatalf("info verify: %v", err)
	}
	if after.Population != resp.After {
		log.Fatalf("drift: /setinfo said %d but /info returns %d", resp.After, after.Population)
	}
	fmt.Printf("population now %d — same TLS mode %s\n", after.Population, after.TLSMode)
}

func buildClient(hybridOnly bool) *http.Client {
	cfg := tlsconfig.ClientConfig("", hybridOnly)
	return &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: cfg,
		},
	}
}

func fetchInfo(c *http.Client, base string) (*webapp.InfoResponse, error) {
	resp, err := c.Get(strings.TrimRight(base, "/") + "/info")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("info returned %s", resp.Status)
	}
	var info webapp.InfoResponse
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		return nil, err
	}
	return &info, nil
}

func setInfo(c *http.Client, base string, delta int64) (*webapp.SetInfoResponse, error) {
	body, _ := json.Marshal(webapp.SetInfoRequest{Delta: delta})
	resp, err := c.Post(strings.TrimRight(base, "/")+"/setinfo", "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("setinfo %s: %s", resp.Status, bytes.TrimSpace(msg))
	}
	var out webapp.SetInfoResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

func printInfo(i *webapp.InfoResponse) {
	fmt.Printf("  country:      %s\n", i.Country)
	fmt.Printf("  capital:      %s\n", i.Capital)
	fmt.Printf("  largest_city: %s\n", i.LargestCity)
	fmt.Printf("  population:   %d\n", i.Population)
	fmt.Printf("  tls_mode:     %s\n", i.TLSMode)
	fmt.Printf("  tls_groups:   %v\n", i.TLSGroups)
	fmt.Printf("  cert_type:    %s\n", i.CertType)
}
