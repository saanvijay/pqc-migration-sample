// pqc-tls-server is a loopback demo TLS 1.3 server that advertises
// X25519MLKEM768 as its preferred key-exchange group. --cert-type lets a
// reviewer compare an ECDSA-P256 server cert ("post-cert-migration") with
// an RSA-3072 one ("classical auth path still in place"). See DESIGN.md §5.
package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/saanvijay/pqc-migration-sample/internal/tlsconfig"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8443", "listen address")
	hybridOnly := flag.Bool("hybrid-only", false, "accept only X25519MLKEM768 (no classical fallback)")
	certType := flag.String("cert-type", "ecdsa-p256", "server cert key type (ecdsa-p256|rsa-3072)")
	flag.Parse()

	cert, err := tlsconfig.GenerateDemoCert([]string{"localhost", "127.0.0.1"}, tlsconfig.CertType(*certType))
	if err != nil {
		log.Fatalf("generate demo cert: %v", err)
	}
	cfg := tlsconfig.ServerConfig(cert, *hybridOnly)

	ln, err := tls.Listen("tcp", *addr, cfg)
	if err != nil {
		log.Fatalf("listen %s: %v", *addr, err)
	}
	defer ln.Close()

	mode := "hybrid preferred, X25519 fallback"
	if *hybridOnly {
		mode = "hybrid only"
	}
	log.Printf("pqc-tls-server listening on %s (TLS 1.3; KEM: %s; server cert: %s)",
		*addr, mode, *certType)

	go func() {
		sigc := make(chan os.Signal, 1)
		signal.Notify(sigc, syscall.SIGINT, syscall.SIGTERM)
		<-sigc
		log.Printf("shutting down")
		ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go handle(conn, *certType)
	}
}

func handle(conn net.Conn, certType string) {
	defer conn.Close()
	tc, ok := conn.(*tls.Conn)
	if !ok {
		return
	}
	if err := tc.Handshake(); err != nil {
		log.Printf("handshake from %s: %v", conn.RemoteAddr(), err)
		return
	}
	st := tc.ConnectionState()
	// Go 1.24/1.25 does not expose the negotiated CurveID on
	// ConnectionState (testingOnlyCurveID is unexported). We can only
	// report TLS version, cipher, and the server cert key type we chose
	// at startup. Use --hybrid-only on both sides to assert the hybrid
	// KEM was actually used.
	resp := fmt.Sprintf(
		"hello from pqc-tls-server\n"+
			"  tls_version:     0x%04x (TLS 1.3)\n"+
			"  cipher:          %s\n"+
			"  server_cert_key: %s\n",
		st.Version, tls.CipherSuiteName(st.CipherSuite), certType,
	)
	if _, err := io.WriteString(tc, resp); err != nil {
		log.Printf("write to %s: %v", conn.RemoteAddr(), err)
		return
	}
	log.Printf("served %s cipher=%s cert=%s", conn.RemoteAddr(),
		tls.CipherSuiteName(st.CipherSuite), certType)
}
