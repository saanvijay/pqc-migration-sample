// providerctl lists available PQC providers and runs a self-test:
// generate a keypair, encapsulate/decapsulate, sign/verify. It is the
// quickest way to check that a build is wired up correctly.
package main

import (
	"bytes"
	"crypto/rand"
	"flag"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/saanvijay/pqc-migration-sample/internal/pqc"
	_ "github.com/saanvijay/pqc-migration-sample/internal/providers"
)

func main() {
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: providerctl <list|selftest|bench> [provider]\n")
	}
	flag.Parse()
	args := flag.Args()
	if len(args) < 1 {
		flag.Usage()
		os.Exit(2)
	}
	switch args[0] {
	case "list":
		cmdList()
	case "selftest":
		cmdSelftest(providerArg(args))
	case "bench":
		cmdBench(providerArg(args))
	default:
		flag.Usage()
		os.Exit(2)
	}
}

func providerArg(args []string) string {
	if len(args) < 2 {
		return ""
	}
	return args[1]
}

func cmdList() {
	for _, name := range pqc.List() {
		fmt.Println(name)
	}
}

// signatureAlgs enumerates the signature algorithms this project knows
// about. selftest/bench iterate it and skip algs a given provider refuses.
func signatureAlgs() []string {
	return []string{pqc.AlgRSAPSS3072, pqc.AlgEd25519, pqc.AlgMLDSA65}
}

func cmdSelftest(target string) {
	targets := targetsOrAll(target)
	for _, name := range targets {
		if err := runSelftest(name); err != nil {
			log.Fatalf("%s: %v", name, err)
		}
		fmt.Printf("%s: OK\n", name)
	}
}

func runSelftest(name string) error {
	prov, err := pqc.Get(name)
	if err != nil {
		return err
	}
	// KEM
	if kem, err := prov.KEM(pqc.AlgMLKEM768); err == nil {
		if err := testOneKEM(kem); err != nil {
			return fmt.Errorf("%s: %w", pqc.AlgMLKEM768, err)
		}
	}
	// Signatures — every algorithm this provider supports.
	for _, alg := range signatureAlgs() {
		sig, err := prov.Signature(alg)
		if err != nil {
			continue // provider doesn't support this alg; not a failure
		}
		if err := testOneSignature(sig); err != nil {
			return fmt.Errorf("%s: %w", alg, err)
		}
	}
	return nil
}

func testOneKEM(kem pqc.KEM) error {
	pub, priv, err := kem.GenerateKey()
	if err != nil {
		return fmt.Errorf("keygen: %w", err)
	}
	ct, ss1, err := kem.Encapsulate(pub)
	if err != nil {
		return fmt.Errorf("encaps: %w", err)
	}
	ss2, err := kem.Decapsulate(priv, ct)
	if err != nil {
		return fmt.Errorf("decaps: %w", err)
	}
	if !bytes.Equal(ss1, ss2) {
		return fmt.Errorf("shared secrets differ")
	}
	return nil
}

func testOneSignature(sig pqc.Signature) error {
	spub, spriv, err := sig.GenerateKey()
	if err != nil {
		return fmt.Errorf("keygen: %w", err)
	}
	msg := make([]byte, 1024)
	if _, err := rand.Read(msg); err != nil {
		return err
	}
	ctx := []byte("providerctl/selftest")
	s, err := sig.Sign(spriv, msg, ctx)
	if err != nil {
		return fmt.Errorf("sign: %w", err)
	}
	if err := sig.Verify(spub, msg, ctx, s); err != nil {
		return fmt.Errorf("verify: %w", err)
	}
	msg[0] ^= 1
	if err := sig.Verify(spub, msg, ctx, s); err == nil {
		return fmt.Errorf("tampered message verified — must not")
	}
	return nil
}

func cmdBench(target string) {
	targets := targetsOrAll(target)
	fmt.Printf("%-10s %-14s %-8s %-8s  %s\n", "provider", "algorithm", "op", "iters", "ns/op")
	for _, name := range targets {
		if err := runBench(name); err != nil {
			log.Fatalf("%s: %v", name, err)
		}
	}
}

func runBench(name string) error {
	prov, err := pqc.Get(name)
	if err != nil {
		return err
	}
	const iters = 50
	if kem, err := prov.KEM(pqc.AlgMLKEM768); err == nil {
		benchKEM(name, pqc.AlgMLKEM768, kem, iters)
	}
	for _, alg := range signatureAlgs() {
		sig, err := prov.Signature(alg)
		if err != nil {
			continue
		}
		benchSig(name, alg, sig, iters)
	}
	return nil
}

func benchKEM(prov, alg string, kem pqc.KEM, iters int) {
	bench(prov, alg, "keygen", iters, func() error {
		_, _, e := kem.GenerateKey()
		return e
	})
	pub, priv, _ := kem.GenerateKey()
	bench(prov, alg, "encaps", iters, func() error {
		_, _, e := kem.Encapsulate(pub)
		return e
	})
	ct, _, _ := kem.Encapsulate(pub)
	bench(prov, alg, "decaps", iters, func() error {
		_, e := kem.Decapsulate(priv, ct)
		return e
	})
}

func benchSig(prov, alg string, sig pqc.Signature, iters int) {
	bench(prov, alg, "keygen", iters, func() error {
		_, _, e := sig.GenerateKey()
		return e
	})
	spub, spriv, _ := sig.GenerateKey()
	msg := make([]byte, 1024)
	bench(prov, alg, "sign", iters, func() error {
		_, e := sig.Sign(spriv, msg, []byte("bench"))
		return e
	})
	s, _ := sig.Sign(spriv, msg, []byte("bench"))
	bench(prov, alg, "verify", iters, func() error {
		return sig.Verify(spub, msg, []byte("bench"), s)
	})
}

func bench(prov, alg, op string, iters int, fn func() error) {
	start := time.Now()
	for i := 0; i < iters; i++ {
		if err := fn(); err != nil {
			log.Fatalf("%s %s %s: %v", prov, alg, op, err)
		}
	}
	elapsed := time.Since(start)
	fmt.Printf("%-10s %-14s %-8s %-8d  %d\n", prov, alg, op, iters,
		elapsed.Nanoseconds()/int64(iters))
}

func targetsOrAll(target string) []string {
	if target == "" {
		return pqc.List()
	}
	return []string{target}
}
