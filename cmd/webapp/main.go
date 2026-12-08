// webapp is the deployable binary. Its behavior is driven entirely by
// env vars:
//
//	MODE        classical | hybrid | pqc-only       (required)
//	CERT_TYPE   rsa-3072 | ecdsa-p256                (default: rsa-3072)
//	LISTEN      host:port                            (default: :8443)
//	KEY_DIR     directory holding signing keys       (default: /keys)
//	SERVER_NAME DNS SAN for the self-signed cert     (default: webapp.pqc-migration-sample.local)
//	PROVIDER    stdlib | circl                       (default: stdlib)
//
// Keys that don't exist in KEY_DIR are generated on first boot and
// written back, so a PersistentVolume or an emptyDir both work.
package main

import (
	"log"
	"os"

	"github.com/saanvijay/pqc-migration-sample/internal/tlsconfig"
	"github.com/saanvijay/pqc-migration-sample/internal/webapp"

	_ "github.com/saanvijay/pqc-migration-sample/internal/providers"
)

func main() {
	cfg := webapp.Config{
		Mode:       webapp.Mode(getenv("MODE", "")),
		CertType:   tlsconfig.CertType(getenv("CERT_TYPE", "rsa-3072")),
		ListenAddr: getenv("LISTEN", ":8443"),
		KeyDir:     getenv("KEY_DIR", "/keys"),
		ServerName: getenv("SERVER_NAME", "webapp.pqc-migration-sample.local"),
		Provider:   getenv("PROVIDER", "stdlib"),
	}
	if cfg.Mode == "" {
		log.Fatal("MODE env var required (classical|hybrid|pqc-only)")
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
