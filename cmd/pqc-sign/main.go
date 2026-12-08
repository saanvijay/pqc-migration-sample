// pqc-sign signs a file with ML-DSA-65 and writes a detached CBOR
// signature envelope. See DESIGN.md §6.
package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"os"

	"github.com/saanvijay/pqc-migration-sample/internal/envelope"
	"github.com/saanvijay/pqc-migration-sample/internal/pqc"
	_ "github.com/saanvijay/pqc-migration-sample/internal/providers"
)

func main() {
	var (
		keyPath    = flag.String("key", "", "path to ML-DSA-65 private key (binary) — generated if --gen-key is set")
		pubPath    = flag.String("pub", "", "path to write/read the matching public key (binary)")
		outPath    = flag.String("out", "", "path to write the signature envelope (defaults to <file>.sig)")
		providerN  = flag.String("provider", envDefault("PQC_PROVIDER", "stdlib"), "crypto provider (stdlib|circl)")
		ctx        = flag.String("ctx", envelope.DefaultCtx, "domain-separation context (FIPS 204 ctx)")
		genKey     = flag.Bool("gen-key", false, "generate a new keypair, write to --key and --pub, then sign")
	)
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: pqc-sign [flags] FILE\n\n")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}
	docPath := flag.Arg(0)

	if *keyPath == "" || *pubPath == "" {
		log.Fatalf("--key and --pub are required")
	}
	if *outPath == "" {
		*outPath = docPath + ".sig"
	}

	prov, err := pqc.Get(*providerN)
	if err != nil {
		log.Fatal(err)
	}
	sig, err := prov.Signature(pqc.AlgMLDSA65)
	if err != nil {
		log.Fatal(err)
	}

	var pub, priv []byte
	if *genKey {
		pub, priv, err = sig.GenerateKey()
		if err != nil {
			log.Fatalf("generate key: %v", err)
		}
		if err := os.WriteFile(*keyPath, priv, 0o600); err != nil {
			log.Fatalf("write private key: %v", err)
		}
		if err := os.WriteFile(*pubPath, pub, 0o644); err != nil {
			log.Fatalf("write public key: %v", err)
		}
		fmt.Fprintf(os.Stderr, "generated keypair: %s / %s  kid=%s\n",
			*keyPath, *pubPath, envelope.KeyID(pub))
	} else {
		priv, err = os.ReadFile(*keyPath)
		if err != nil {
			log.Fatalf("read private key: %v", err)
		}
		pub, err = os.ReadFile(*pubPath)
		if err != nil {
			log.Fatalf("read public key: %v", err)
		}
	}

	msg, err := readAll(docPath)
	if err != nil {
		log.Fatalf("read document: %v", err)
	}

	sigBytes, err := sig.Sign(priv, msg, []byte(*ctx))
	if err != nil {
		log.Fatalf("sign: %v", err)
	}

	env := envelope.New(pqc.AlgMLDSA65, pub, sigBytes, *ctx)
	data, err := env.Marshal()
	if err != nil {
		log.Fatalf("marshal envelope: %v", err)
	}
	if err := os.WriteFile(*outPath, data, 0o644); err != nil {
		log.Fatalf("write signature: %v", err)
	}
	fmt.Fprintf(os.Stderr, "signed %s -> %s  provider=%s alg=%s kid=%s\n",
		docPath, *outPath, prov.Name(), env.Alg, env.Kid)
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
