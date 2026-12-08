// pqc-tls-server is a loopback demo TLS 1.3 server that advertises
// X25519MLKEM768 as its preferred key-exchange group. See DESIGN.md §5.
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
	flag.Parse()

	cert, err := tlsconfig.GenerateDemoCert([]string{"localhost", "127.0.0.1"})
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
	log.Printf("pqc-tls-server listening on %s (TLS 1.3; %s)", *addr, mode)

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
			// Accept returns an error after Close; treat as normal exit.
			return
		}
		go handle(conn)
	}
}

func handle(conn net.Conn) {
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
	// Note: Go 1.24 does not expose the negotiated CurveID on ConnectionState
	// (testingOnlyCurveID is unexported). We can only report TLS version and
	// cipher here; use --hybrid-only on both sides to assert the hybrid group
	// was negotiated.
	resp := fmt.Sprintf(
		"hello from pqc-tls-server\n"+
			"  tls_version: 0x%04x (TLS 1.3)\n"+
			"  cipher:      %s\n",
		st.Version, tls.CipherSuiteName(st.CipherSuite),
	)
	if _, err := io.WriteString(tc, resp); err != nil {
		log.Printf("write to %s: %v", conn.RemoteAddr(), err)
		return
	}
	log.Printf("served %s cipher=%s", conn.RemoteAddr(), tls.CipherSuiteName(st.CipherSuite))
}
