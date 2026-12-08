// pqc-tls-client is a loopback demo TLS 1.3 client that offers
// X25519MLKEM768 to a server. Use --hybrid-only on both sides to prove
// the hybrid group was negotiated (handshake success implies it, since
// nothing else is on offer).
package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"log"
	"os"

	"github.com/saanvijay/pqc-migration-sample/internal/tlsconfig"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8443", "server address")
	hybridOnly := flag.Bool("hybrid-only", false, "offer only X25519MLKEM768")
	flag.Parse()

	cfg := tlsconfig.ClientConfig("localhost", *hybridOnly)
	conn, err := tls.Dial("tcp", *addr, cfg)
	if err != nil {
		log.Fatalf("dial %s: %v", *addr, err)
	}
	defer conn.Close()

	st := conn.ConnectionState()
	mode := "hybrid preferred, X25519 fallback"
	if *hybridOnly {
		mode = "hybrid only"
	}
	fmt.Fprintf(os.Stderr, "connected to %s\n", *addr)
	fmt.Fprintf(os.Stderr, "  mode:        %s\n", mode)
	fmt.Fprintf(os.Stderr, "  tls_version: 0x%04x (TLS 1.3)\n", st.Version)
	fmt.Fprintf(os.Stderr, "  cipher:      %s\n", tls.CipherSuiteName(st.CipherSuite))
	if *hybridOnly {
		fmt.Fprintf(os.Stderr, "  group:       X25519MLKEM768 (0x%04X) — proven by --hybrid-only success\n",
			uint16(tls.X25519MLKEM768))
	} else {
		fmt.Fprintf(os.Stderr, "  group:       (not exposed by Go 1.24; use --hybrid-only to assert)\n")
	}
	fmt.Fprintf(os.Stderr, "--- server response ---\n")

	if _, err := io.Copy(os.Stdout, conn); err != nil {
		log.Fatalf("read: %v", err)
	}
}
