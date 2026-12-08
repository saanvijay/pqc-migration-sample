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
	kem, err := prov.KEM(pqc.AlgMLKEM768)
	if err != nil {
		return err
	}
	pub, priv, err := kem.GenerateKey()
	if err != nil {
		return fmt.Errorf("kem keygen: %w", err)
	}
	ct, ss1, err := kem.Encapsulate(pub)
	if err != nil {
		return fmt.Errorf("kem encaps: %w", err)
	}
	ss2, err := kem.Decapsulate(priv, ct)
	if err != nil {
		return fmt.Errorf("kem decaps: %w", err)
	}
	if !bytes.Equal(ss1, ss2) {
		return fmt.Errorf("kem shared secrets differ")
	}
	// Signature
	sig, err := prov.Signature(pqc.AlgMLDSA65)
	if err != nil {
		return err
	}
	spub, spriv, err := sig.GenerateKey()
	if err != nil {
		return fmt.Errorf("sig keygen: %w", err)
	}
	msg := make([]byte, 1024)
	if _, err := rand.Read(msg); err != nil {
		return err
	}
	s, err := sig.Sign(spriv, msg, []byte("providerctl/selftest"))
	if err != nil {
		return fmt.Errorf("sign: %w", err)
	}
	if err := sig.Verify(spub, msg, []byte("providerctl/selftest"), s); err != nil {
		return fmt.Errorf("verify: %w", err)
	}
	// Negative: tampered message must fail.
	msg[0] ^= 1
	if err := sig.Verify(spub, msg, []byte("providerctl/selftest"), s); err == nil {
		return fmt.Errorf("tampered message verified — must not")
	}
	return nil
}

func cmdBench(target string) {
	targets := targetsOrAll(target)
	fmt.Printf("%-10s %-14s %-12s  %s\n", "provider", "op", "iters", "ns/op")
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
	kem, err := prov.KEM(pqc.AlgMLKEM768)
	if err != nil {
		return err
	}
	sig, err := prov.Signature(pqc.AlgMLDSA65)
	if err != nil {
		return err
	}

	const iters = 200
	// KEM keygen
	bench(name, "kem-keygen", iters, func() error {
		_, _, e := kem.GenerateKey()
		return e
	})
	pub, priv, err := kem.GenerateKey()
	if err != nil {
		return err
	}
	// KEM encaps
	bench(name, "kem-encaps", iters, func() error {
		_, _, e := kem.Encapsulate(pub)
		return e
	})
	ct, _, err := kem.Encapsulate(pub)
	if err != nil {
		return err
	}
	bench(name, "kem-decaps", iters, func() error {
		_, e := kem.Decapsulate(priv, ct)
		return e
	})

	// Signature
	bench(name, "sig-keygen", iters, func() error {
		_, _, e := sig.GenerateKey()
		return e
	})
	spub, spriv, err := sig.GenerateKey()
	if err != nil {
		return err
	}
	msg := make([]byte, 1024)
	bench(name, "sig-sign", iters, func() error {
		_, e := sig.Sign(spriv, msg, []byte("bench"))
		return e
	})
	s, err := sig.Sign(spriv, msg, []byte("bench"))
	if err != nil {
		return err
	}
	bench(name, "sig-verify", iters, func() error {
		return sig.Verify(spub, msg, []byte("bench"), s)
	})
	return nil
}

func bench(name, op string, iters int, fn func() error) {
	start := time.Now()
	for i := 0; i < iters; i++ {
		if err := fn(); err != nil {
			log.Fatalf("%s %s: %v", name, op, err)
		}
	}
	elapsed := time.Since(start)
	fmt.Printf("%-10s %-14s %-12d  %d\n", name, op, iters, elapsed.Nanoseconds()/int64(iters))
}

func targetsOrAll(target string) []string {
	if target == "" {
		return pqc.List()
	}
	return []string{target}
}
