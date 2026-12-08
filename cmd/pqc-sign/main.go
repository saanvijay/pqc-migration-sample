// pqc-sign signs a file and writes a detached CBOR signature envelope.
//
// Three invocation shapes cover the migration phases:
//
//	pqc-sign --alg RSA-PSS-3072 --gen-key ... FILE              (phase 0)
//	pqc-sign --alg ML-DSA-65    --gen-key --append ... FILE     (phase 1 cosign)
//	pqc-sign --alg ML-DSA-65    --gen-key ... FILE              (phase 2)
//
// --append adds a signature to an existing envelope at --out instead of
// creating a fresh one. See DESIGN.md §6 for the envelope format.
package main

import (
	"errors"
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
		alg       = flag.String("alg", pqc.AlgMLDSA65, "signature algorithm (ML-DSA-65|RSA-PSS-3072|Ed25519)")
		keyPath   = flag.String("key", "", "path to private key (serialized per algorithm)")
		pubPath   = flag.String("pub", "", "path to the matching public key")
		outPath   = flag.String("out", "", "signature envelope path (defaults to <file>.sig)")
		providerN = flag.String("provider", envDefault("PQC_PROVIDER", "stdlib"), "crypto provider")
		ctx       = flag.String("ctx", envelope.DefaultCtx, "domain-separation context")
		genKey    = flag.Bool("gen-key", false, "generate --key and --pub before signing")
		appendTo  = flag.Bool("append", false, "add a signature to an existing envelope at --out")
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
	sig, err := prov.Signature(*alg)
	if err != nil {
		log.Fatal(err)
	}

	pub, priv, err := loadOrGenerate(sig, *keyPath, *pubPath, *genKey)
	if err != nil {
		log.Fatal(err)
	}

	msg, err := readAll(docPath)
	if err != nil {
		log.Fatalf("read document: %v", err)
	}

	sigBytes, err := sig.Sign(priv, msg, []byte(*ctx))
	if err != nil {
		log.Fatalf("sign: %v", err)
	}
	rec := envelope.NewRecord(*alg, pub, sigBytes, *ctx)

	env, err := loadOrFreshEnvelope(*outPath, *appendTo, rec)
	if err != nil {
		log.Fatal(err)
	}

	data, err := env.Marshal()
	if err != nil {
		log.Fatalf("marshal envelope: %v", err)
	}
	if err := os.WriteFile(*outPath, data, 0o644); err != nil {
		log.Fatalf("write envelope: %v", err)
	}
	action := "signed"
	if *appendTo {
		action = "co-signed"
	}
	fmt.Fprintf(os.Stderr, "%s %s -> %s  provider=%s alg=%s kid=%s sigs-in-envelope=%d\n",
		action, docPath, *outPath, prov.Name(), *alg, rec.Kid, len(env.Sigs))
}

func loadOrGenerate(sig pqc.Signature, keyPath, pubPath string, gen bool) (pub, priv []byte, err error) {
	if gen {
		pub, priv, err = sig.GenerateKey()
		if err != nil {
			return nil, nil, fmt.Errorf("generate key: %w", err)
		}
		if err := os.WriteFile(keyPath, priv, 0o600); err != nil {
			return nil, nil, fmt.Errorf("write private key: %w", err)
		}
		if err := os.WriteFile(pubPath, pub, 0o644); err != nil {
			return nil, nil, fmt.Errorf("write public key: %w", err)
		}
		fmt.Fprintf(os.Stderr, "generated %s keypair: %s / %s  kid=%s\n",
			sig.Name(), keyPath, pubPath, envelope.KeyID(pub))
		return pub, priv, nil
	}
	priv, err = os.ReadFile(keyPath)
	if err != nil {
		return nil, nil, fmt.Errorf("read private key: %w", err)
	}
	pub, err = os.ReadFile(pubPath)
	if err != nil {
		return nil, nil, fmt.Errorf("read public key: %w", err)
	}
	return pub, priv, nil
}

func loadOrFreshEnvelope(path string, appendTo bool, rec envelope.SigRecord) (*envelope.Envelope, error) {
	if !appendTo {
		return envelope.New(rec), nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("--append requires an existing envelope at %s", path)
		}
		return nil, err
	}
	env, err := envelope.Unmarshal(data)
	if err != nil {
		return nil, err
	}
	if err := env.Append(rec); err != nil {
		return nil, err
	}
	return env, nil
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
