// Package tlsconfig builds the TLS configurations used by the webapp.
// Two modes are supported:
//
//	classical — TLS 1.3 with X25519 and P-256. The pre-migration state.
//	pqc       — TLS 1.3 with X25519MLKEM768 only. Hybrid KEM, no classical
//	            fallback. A client that cannot offer it fails cleanly.
//
// The server certificate's key type is an orthogonal axis (rsa-3072 or
// ecdsa-p256). Cert migration — including a future move to ML-DSA certs
// — is a separate project; see MIGRATION.md §7.3.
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

// Mode selects the TLS key-exchange profile.
type Mode string

const (
	ModeClassical Mode = "classical"
	ModePQC       Mode = "pqc"
)

// CertType names the kind of classical server certificate to generate.
type CertType string

const (
	CertRSA3072   CertType = "rsa-3072"
	CertECDSAP256 CertType = "ecdsa-p256"
)

// GenerateDemoCert returns a self-signed server certificate of the given
// kind, valid for 24 hours, suitable only for the loopback demo.
func GenerateDemoCert(dnsNames []string, kind CertType) (tls.Certificate, error) {
	var pub, priv any
	var sigAlg x509.SignatureAlgorithm
	switch kind {
	case CertRSA3072:
		sk, err := rsa.GenerateKey(rand.Reader, 3072)
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("rsa keygen: %w", err)
		}
		pub, priv = &sk.PublicKey, sk
		sigAlg = x509.SHA256WithRSA
	case CertECDSAP256:
		sk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("ecdsa keygen: %w", err)
		}
		pub, priv = &sk.PublicKey, sk
		sigAlg = x509.ECDSAWithSHA256
	default:
		return tls.Certificate{}, fmt.Errorf("unknown cert type %q", kind)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := x509.Certificate{
		SerialNumber:       serial,
		Subject:            pkix.Name{CommonName: "pqc-migration-sample"},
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

// ServerConfig returns a TLS 1.3 config whose key-exchange groups match
// the mode.
func ServerConfig(cert tls.Certificate, mode Mode) *tls.Config {
	groups := groupsForMode(mode)
	return &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: groups,
	}
}

// ClientConfig returns a client TLS 1.3 config. InsecureSkipVerify is on
// because the demo uses a self-signed cert; do not reuse in production.
// If hybridOnly, the client offers only X25519MLKEM768 — successful
// handshake proves the hybrid group was used.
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

func groupsForMode(m Mode) []tls.CurveID {
	switch m {
	case ModePQC:
		return []tls.CurveID{tls.X25519MLKEM768} // hybrid-only
	case ModeClassical:
		fallthrough
	default:
		return []tls.CurveID{tls.X25519, tls.CurveP256}
	}
}

// GroupNames gives the human-readable names of the groups offered in the
// given mode. Used by /info so a client can see at a glance what the
// server speaks.
func GroupNames(m Mode) []string {
	out := make([]string, 0, 2)
	for _, g := range groupsForMode(m) {
		out = append(out, curveName(g))
	}
	return out
}

func curveName(c tls.CurveID) string {
	switch c {
	case tls.X25519MLKEM768:
		return "X25519MLKEM768"
	case tls.X25519:
		return "X25519"
	case tls.CurveP256:
		return "P-256"
	default:
		return fmt.Sprintf("CurveID(%d)", c)
	}
}
