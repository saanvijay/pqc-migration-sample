// Package handshake is the end-to-end test for the hybrid TLS demo.
// It spins up pqc-tls-server-equivalent config on a loopback port with
// only X25519MLKEM768 on offer, and verifies that pqc-tls-client-equivalent
// config can complete the handshake. Because neither side offers any
// other group, a successful handshake proves the hybrid group was used.
package handshake

import (
	"crypto/tls"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/saanvijay/pqc-migration-sample/internal/tlsconfig"
)

func TestHybridTLSHandshake(t *testing.T) {
	cert, err := tlsconfig.GenerateDemoCert([]string{"localhost"}, tlsconfig.CertECDSAP256)
	if err != nil {
		t.Fatalf("cert: %v", err)
	}
	// Server offers ONLY the hybrid group.
	srvCfg := tlsconfig.ServerConfig(cert, true /*hybridOnly*/)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	errs := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			errs <- err
			return
		}
		defer conn.Close()
		if err := conn.(*tls.Conn).Handshake(); err != nil {
			errs <- err
			return
		}
		io.WriteString(conn, "ok")
		errs <- nil
	}()

	// Client offers ONLY the hybrid group → success == hybrid negotiated.
	cliCfg := tlsconfig.ClientConfig("localhost", true /*hybridOnly*/)
	cliCfg.Time = func() time.Time { return time.Now() }
	cli, err := tls.Dial("tcp", ln.Addr().String(), cliCfg)
	if err != nil {
		t.Fatalf("hybrid-only handshake failed: %v", err)
	}
	defer cli.Close()
	buf, err := io.ReadAll(cli)
	if err != nil || string(buf) != "ok" {
		t.Fatalf("read: got %q err=%v", buf, err)
	}
	if err := <-errs; err != nil {
		t.Fatalf("server: %v", err)
	}
}

// TestNoDowngrade: a server that supports only classical X25519 must
// reject a hybrid-only client (there is no shared group).
func TestNoDowngrade(t *testing.T) {
	cert, err := tlsconfig.GenerateDemoCert([]string{"localhost"}, tlsconfig.CertECDSAP256)
	if err != nil {
		t.Fatalf("cert: %v", err)
	}
	// Server with only classical X25519.
	srvCfg := &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		_ = conn.(*tls.Conn).Handshake()
		conn.Close()
	}()

	// Client offers only the hybrid group.
	cliCfg := tlsconfig.ClientConfig("localhost", true /*hybridOnly*/)
	cli, err := tls.Dial("tcp", ln.Addr().String(), cliCfg)
	if err == nil {
		cli.Close()
		t.Fatalf("expected handshake failure, got success")
	}
	// Any TLS alert is fine; we just want an error.
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatalf("got timeout, expected clean alert: %v", err)
	}
	if !strings.Contains(err.Error(), "handshake") && !strings.Contains(err.Error(), "tls") {
		t.Logf("note: handshake failed as expected with: %v", err)
	}
}
