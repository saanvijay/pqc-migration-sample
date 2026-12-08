// pqc-verify verifies a detached envelope made by pqc-sign under a chosen
// migration policy.
//
// Policies express the three cutover phases:
//
//	any           — at least one signature must verify against a trusted key.
//	                Phase 0 → 1 transition: accepts classical-only or dual.
//	all           — every signature in the envelope must verify.
//	                Strict dual-trust mode during the cutover window.
//	pqc-required  — at least one PQC signature must verify.
//	                Phase 2 onward: a document whose only valid signature
//	                is RSA is rejected, even if that RSA key is trusted.
//
// Exit codes:
//
//	0 — policy satisfied
//	1 — policy not satisfied (invalid / tampered / wrong keys)
//	2 — usage error
//	3 — envelope malformed
package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"

	"github.com/saanvijay/pqc-migration-sample/internal/envelope"
	"github.com/saanvijay/pqc-migration-sample/internal/pqc"
	_ "github.com/saanvijay/pqc-migration-sample/internal/providers"
)

func main() {
	var (
		sigPath   = flag.String("sig", "", "signature envelope path (required)")
		keyring   = flag.String("pubkeys", "", "directory of trusted public keys, one per file named <kid>")
		providerN = flag.String("provider", envDefault("PQC_PROVIDER", "stdlib"), "crypto provider")
		policy    = flag.String("policy", "any", "verification policy (any|all|pqc-required)")
	)
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: pqc-verify --sig FILE.sig --pubkeys DIR [--policy any|all|pqc-required] FILE\n\n")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() != 1 || *sigPath == "" || *keyring == "" {
		flag.Usage()
		os.Exit(2)
	}
	docPath := flag.Arg(0)

	envBytes, err := os.ReadFile(*sigPath)
	if err != nil {
		log.Printf("read signature: %v", err)
		os.Exit(3)
	}
	env, err := envelope.Unmarshal(envBytes)
	if err != nil {
		log.Printf("%v", err)
		os.Exit(3)
	}

	msg, err := readAll(docPath)
	if err != nil {
		log.Printf("read document: %v", err)
		os.Exit(1)
	}

	prov, err := pqc.Get(*providerN)
	if err != nil {
		log.Fatal(err)
	}

	type result struct {
		rec envelope.SigRecord
		ok  bool
		why string
	}
	results := make([]result, 0, len(env.Sigs))
	for _, rec := range env.Sigs {
		r := result{rec: rec}
		pubPath := filepath.Join(*keyring, rec.Kid)
		pub, err := os.ReadFile(pubPath)
		if err != nil {
			r.why = fmt.Sprintf("kid %s not in keyring", rec.Kid)
			results = append(results, r)
			continue
		}
		sig, err := prov.Signature(rec.Alg)
		if err != nil {
			r.why = fmt.Sprintf("provider has no %s: %v", rec.Alg, err)
			results = append(results, r)
			continue
		}
		if err := sig.Verify(pub, msg, []byte(rec.Ctx), rec.Sig); err != nil {
			r.why = fmt.Sprintf("verify: %v", err)
			results = append(results, r)
			continue
		}
		r.ok = true
		results = append(results, r)
	}

	// Print one line per signature so the reviewer can see what the
	// policy was applied to.
	for _, r := range results {
		status := "FAIL"
		if r.ok {
			status = "OK  "
		}
		detail := r.why
		if r.ok {
			detail = fmt.Sprintf("kid=%s alg=%s ctx=%q", r.rec.Kid, r.rec.Alg, r.rec.Ctx)
		} else {
			detail = fmt.Sprintf("kid=%s alg=%s — %s", r.rec.Kid, r.rec.Alg, detail)
		}
		fmt.Printf("  %s  %s\n", status, detail)
	}

	okCount, pqcOK := 0, 0
	for _, r := range results {
		if !r.ok {
			continue
		}
		okCount++
		if pqc.IsPQC(r.rec.Alg) {
			pqcOK++
		}
	}
	total := len(results)

	var decision string
	ok := false
	switch *policy {
	case "any":
		ok = okCount > 0
		decision = fmt.Sprintf("policy=any  need>=1 ok  got %d/%d", okCount, total)
	case "all":
		ok = okCount == total && total > 0
		decision = fmt.Sprintf("policy=all  need all ok  got %d/%d", okCount, total)
	case "pqc-required":
		ok = pqcOK > 0
		decision = fmt.Sprintf("policy=pqc-required  need>=1 PQC ok  got %d PQC ok", pqcOK)
	default:
		log.Printf("unknown policy %q", *policy)
		os.Exit(2)
	}

	if ok {
		fmt.Printf("OK   %s\n", decision)
		return
	}
	fmt.Printf("FAIL %s\n", decision)
	os.Exit(1)
}

func readAll(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

func envDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
