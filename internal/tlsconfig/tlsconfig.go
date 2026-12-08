// Package tlsconfig builds the TLS configurations used by the hybrid-TLS
// demo. The server cert is an in-memory self-signed ECDSA P-256 cert — the
// sample is about key exchange, not PKI, so no CA plumbing.
package tlsconfig

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"time"
)

// GenerateDemoCert returns a self-signed ECDSA P-256 server certificate
// valid for 24 hours, suitable only for the loopback demo.
func GenerateDemoCert(dnsNames []string) (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("ecdsa keygen: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "pqc-migration-sample demo"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("cert create: %w", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, nil
}

// ServerConfig returns a TLS 1.3-only config with the hybrid group
// X25519MLKEM768 preferred. If hybridOnly, no classical group is accepted —
// used by tests that want to assert the hybrid group was actually negotiated
// (handshake success implies it, since nothing else is on offer).
func ServerConfig(cert tls.Certificate, hybridOnly bool) *tls.Config {
	groups := []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
	if hybridOnly {
		groups = []tls.CurveID{tls.X25519MLKEM768}
	}
	return &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: groups,
	}
}

// ClientConfig returns a client-side TLS 1.3 config. InsecureSkipVerify is
// set because the demo uses a self-signed cert; do not reuse this helper in
// production.
func ClientConfig(serverName string, hybridOnly bool) *tls.Config {
	groups := []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
	if hybridOnly {
		groups = []tls.CurveID{tls.X25519MLKEM768}
	}
	return &tls.Config{
		ServerName:         serverName,
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		CurvePreferences:   groups,
		InsecureSkipVerify: true,
	}
}

// CurveName gives human-readable names for the CurveIDs this project cares
// about. Used in logging; not security-sensitive.
func CurveName(c tls.CurveID) string {
	switch c {
	case tls.X25519MLKEM768:
		return "X25519MLKEM768"
	case tls.X25519:
		return "X25519"
	case tls.CurveP256:
		return "P-256"
	case tls.CurveP384:
		return "P-384"
	case tls.CurveP521:
		return "P-521"
	default:
		return fmt.Sprintf("CurveID(%d)", c)
	}
}
