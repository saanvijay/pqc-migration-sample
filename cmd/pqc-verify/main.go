// pqc-verify verifies a detached signature made by pqc-sign. It looks up
// the signer's public key in a keyring directory indexed by key-id.
//
// Exit codes:
//
//	0  — signature valid
//	1  — signature invalid or document tampered
//	2  — usage error
//	3  — envelope malformed / unsupported alg
//	4  — unknown key-id (signer not in keyring)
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
		keyring   = flag.String("pubkeys", "", "directory of public keys, one per file named <kid> (required)")
		providerN = flag.String("provider", envDefault("PQC_PROVIDER", "stdlib"), "crypto provider (stdlib|circl)")
	)
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: pqc-verify --sig FILE.sig --pubkeys DIR FILE\n\n")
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
	if env.Alg != pqc.AlgMLDSA65 {
		log.Printf("unsupported algorithm %q", env.Alg)
		os.Exit(3)
	}

	pubPath := filepath.Join(*keyring, env.Kid)
	pub, err := os.ReadFile(pubPath)
	if err != nil {
		log.Printf("unknown kid %s: %v", env.Kid, err)
		os.Exit(4)
	}
	if envelope.KeyID(pub) != env.Kid {
		// Defensive: keyring file content must match its filename.
		log.Printf("keyring file %s does not hash to its filename", pubPath)
		os.Exit(4)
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
	sig, err := prov.Signature(env.Alg)
	if err != nil {
		log.Fatal(err)
	}
	if err := sig.Verify(pub, msg, []byte(env.Ctx), env.Sig); err != nil {
		log.Printf("%v", err)
		os.Exit(1)
	}
	fmt.Printf("OK  provider=%s alg=%s kid=%s signed_at=%s ctx=%q\n",
		prov.Name(), env.Alg, env.Kid, env.Ts, env.Ctx)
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
