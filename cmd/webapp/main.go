// webapp is the deployable binary. Its behavior is driven by env vars:
//
//	MODE        classical | pqc              (required)
//	CERT_TYPE   rsa-3072 | ecdsa-p256         (default: rsa-3072)
//	LISTEN      host:port                     (default: :8443)
//	SERVER_NAME DNS SAN for the self-signed cert
//
// MODE controls the TLS 1.3 key-exchange groups:
//
//	classical  → X25519, P-256                (pre-migration)
//	pqc        → X25519MLKEM768 only          (post-migration)
//
// The server certificate stays RSA regardless of MODE. Cert migration is a
// separate axis and is deferred — see MIGRATION.md §7.3.
package main

import (
	"log"
	"os"

	"github.com/saanvijay/pqc-migration-sample/internal/tlsconfig"
	"github.com/saanvijay/pqc-migration-sample/internal/webapp"
)

func main() {
	cfg := webapp.Config{
		Mode:       tlsconfig.Mode(getenv("MODE", "")),
		CertType:   tlsconfig.CertType(getenv("CERT_TYPE", "rsa-3072")),
		ListenAddr: getenv("LISTEN", ":8443"),
		ServerName: getenv("SERVER_NAME", "webapp.pqc-migration-sample.local"),
	}
	if cfg.Mode == "" {
		log.Fatal("MODE env var required (classical|pqc)")
	}
	srv, err := webapp.New(cfg)
	if err != nil {
		log.Fatalf("init: %v", err)
	}
	if err := srv.ListenAndServeTLS(); err != nil {
		log.Fatalf("serve: %v", err)
	}
}

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
