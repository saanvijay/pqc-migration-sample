// Package tlsconfig builds the TLS configurations used by the hybrid-TLS
// demo. Server certs are generated in-memory and are self-signed — the
// sample is about key exchange and about migrating cert key types, not
// about PKI, so no CA plumbing.
package tlsconfig

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"time"
)

// CertType names the kind of classical server certificate to generate.
// Both are TLS 1.3-eligible server certs; which one to choose is exactly
// the "server authentication" half of a classical-to-PQC migration.
type CertType string

const (
	CertECDSAP256 CertType = "ecdsa-p256"
	CertRSA3072   CertType = "rsa-3072"
)

// GenerateDemoCert returns a self-signed server certificate of the given
// kind, valid for 24 hours, suitable only for the loopback demo.
func GenerateDemoCert(dnsNames []string, kind CertType) (tls.Certificate, error) {
	var pub, priv any
	var sigAlg x509.SignatureAlgorithm
	switch kind {
	case CertECDSAP256:
		sk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("ecdsa keygen: %w", err)
		}
		pub, priv = &sk.PublicKey, sk
		sigAlg = x509.ECDSAWithSHA256
	case CertRSA3072:
		sk, err := rsa.GenerateKey(rand.Reader, 3072)
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("rsa keygen: %w", err)
		}
		pub, priv = &sk.PublicKey, sk
		sigAlg = x509.SHA256WithRSA
	default:
		return tls.Certificate{}, fmt.Errorf("unknown cert type %q", kind)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := x509.Certificate{
		SerialNumber:       serial,
		Subject:            pkix.Name{CommonName: "pqc-migration-sample demo"},
		NotBefore:          time.Now().Add(-time.Hour),
		NotAfter:           time.Now().Add(24 * time.Hour),
		KeyUsage:           x509.KeyUsageDigitalSignature,
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:           dnsNames,
		SignatureAlgorithm: sigAlg,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, pub, priv)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("cert create: %w", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, nil
}

// ServerConfig returns a TLS 1.3-only config with the hybrid group
// X25519MLKEM768 preferred. If hybridOnly, no classical group is accepted —
// a successful handshake under that mode implies the hybrid group was used.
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
// set because the demo uses a self-signed cert; do not reuse this helper
// in production.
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

// CurveName gives human-readable names for the CurveIDs this project
// cares about. Used in logging; not security-sensitive.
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
