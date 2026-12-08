// Package webapp implements the HTTP server that is the migration subject:
// one small service exposing a signing endpoint, a public-key endpoint,
// and a /healthz. The same binary runs in three modes — classical, hybrid,
// pqc-only — and the mode decides the TLS groups it accepts, the
// signature algorithms it uses, and the keys it loads at startup.
//
// All crypto goes through the provider abstraction in internal/pqc, so
// swapping algorithms is a config change, not a code change.
package webapp

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/saanvijay/pqc-migration-sample/internal/envelope"
	"github.com/saanvijay/pqc-migration-sample/internal/pqc"
	"github.com/saanvijay/pqc-migration-sample/internal/tlsconfig"
)

// Mode selects one of the three migration-phase deployments.
type Mode string

const (
	// ModeClassical: TLS X25519 only, RSA-PSS-3072 signatures. Phase 0.
	ModeClassical Mode = "classical"
	// ModeHybrid: TLS X25519MLKEM768 + X25519 fallback, dual-signs with
	// RSA-PSS-3072 and ML-DSA-65. Phase 1 cutover.
	ModeHybrid Mode = "hybrid"
	// ModePQCOnly: TLS X25519MLKEM768 only, ML-DSA-65 signatures. Phase 2.
	// Server cert stays classical (per MIGRATION.md §7.3).
	ModePQCOnly Mode = "pqc-only"
)

// Config is the webapp's deployment-time configuration.
type Config struct {
	Mode       Mode
	CertType   tlsconfig.CertType
	KeyDir     string // writable dir where signing keys live / are generated
	ListenAddr string
	ServerName string // for the self-signed cert's DNS SANs
	Provider   string // crypto-provider name (defaults to "stdlib")
}

// Server holds live state once configured. It is safe for concurrent use.
type Server struct {
	cfg      Config
	cert     tls.Certificate
	provider pqc.Provider
	// signingKeys lists the algorithms this mode signs with, in order.
	signingKeys []signingKey
}

type signingKey struct {
	alg  string
	pub  []byte
	priv []byte
	sig  pqc.Signature
}

// New builds a Server. It loads or generates signing keys for the mode and
// generates a self-signed server certificate.
func New(cfg Config) (*Server, error) {
	if cfg.Provider == "" {
		cfg.Provider = "stdlib"
	}
	if cfg.ServerName == "" {
		cfg.ServerName = "webapp.pqc-migration-sample.local"
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = ":8443"
	}
	if cfg.CertType == "" {
		cfg.CertType = tlsconfig.CertRSA3072
	}

	prov, err := pqc.Get(cfg.Provider)
	if err != nil {
		return nil, err
	}

	algs, err := signingAlgsForMode(cfg.Mode)
	if err != nil {
		return nil, err
	}

	if cfg.KeyDir == "" {
		return nil, errors.New("KeyDir is required")
	}
	if err := os.MkdirAll(cfg.KeyDir, 0o700); err != nil {
		return nil, fmt.Errorf("prepare key dir: %w", err)
	}

	keys := make([]signingKey, 0, len(algs))
	for _, alg := range algs {
		sig, err := prov.Signature(alg)
		if err != nil {
			return nil, fmt.Errorf("provider %s has no %s: %w", cfg.Provider, alg, err)
		}
		pub, priv, err := loadOrGenKey(cfg.KeyDir, alg, sig)
		if err != nil {
			return nil, err
		}
		keys = append(keys, signingKey{alg: alg, pub: pub, priv: priv, sig: sig})
	}

	cert, err := tlsconfig.GenerateDemoCert(
		[]string{cfg.ServerName, "localhost", "127.0.0.1"},
		cfg.CertType,
	)
	if err != nil {
		return nil, fmt.Errorf("generate cert: %w", err)
	}

	return &Server{
		cfg:         cfg,
		cert:        cert,
		provider:    prov,
		signingKeys: keys,
	}, nil
}

// TLSConfig returns the TLS config this server listens with, including the
// mode-appropriate curve preferences. hybridOnly is implied for pqc-only.
func (s *Server) TLSConfig() *tls.Config {
	hybridOnly := s.cfg.Mode == ModePQCOnly
	cfg := tlsconfig.ServerConfig(s.cert, hybridOnly)
	if s.cfg.Mode == ModeClassical {
		// Classical mode: do not offer the hybrid group at all, to match
		// the "before" state exactly.
		cfg.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}
	}
	return cfg
}

// Handler returns the HTTP handler. Register this against whatever server
// the caller wants to run (useful for tests that drive it directly).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.healthz)
	mux.HandleFunc("GET /info", s.info)
	mux.HandleFunc("POST /sign", s.sign)
	mux.HandleFunc("GET /pubkeys/{kid}", s.pubkey)
	return withLogging(mux)
}

// ListenAndServeTLS runs the server on cfg.ListenAddr. It blocks.
func (s *Server) ListenAndServeTLS() error {
	srv := &http.Server{
		Addr:      s.cfg.ListenAddr,
		Handler:   s.Handler(),
		TLSConfig: s.TLSConfig(),
	}
	log.Printf("webapp mode=%s cert=%s listen=%s provider=%s algs=%v",
		s.cfg.Mode, s.cfg.CertType, s.cfg.ListenAddr, s.cfg.Provider, s.algNames())
	// Cert and key come from TLSConfig; empty file paths are the convention.
	return srv.ListenAndServeTLS("", "")
}

func (s *Server) algNames() []string {
	out := make([]string, len(s.signingKeys))
	for i, k := range s.signingKeys {
		out[i] = k.alg
	}
	return out
}

// --- handlers ---

func (s *Server) healthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(http.StatusOK)
	io.WriteString(w, "ok\n")
}

// InfoResponse is the public shape of GET /info. Clients use it to know
// which mode a deployment is in and to populate their trust store.
type InfoResponse struct {
	Mode          string      `json:"mode"`
	CertType      string      `json:"cert_type"`
	TLSGroups     []string    `json:"tls_groups"`
	SigningAlgs   []string    `json:"signing_algs"`
	VerifyPolicy  string      `json:"verify_policy_hint"`
	Provider      string      `json:"provider"`
	PublicKeys    []PubKeyRef `json:"public_keys"`
	EnvelopeNotes string      `json:"envelope_notes"`
}

// PubKeyRef gives enough to fetch a public key from /pubkeys/{kid}.
type PubKeyRef struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
}

func (s *Server) info(w http.ResponseWriter, _ *http.Request) {
	groups := []string{"X25519MLKEM768", "X25519"}
	switch s.cfg.Mode {
	case ModeClassical:
		groups = []string{"X25519", "P-256"}
	case ModePQCOnly:
		groups = []string{"X25519MLKEM768"}
	}
	pubs := make([]PubKeyRef, len(s.signingKeys))
	for i, k := range s.signingKeys {
		pubs[i] = PubKeyRef{Alg: k.alg, Kid: envelope.KeyID(k.pub)}
	}
	resp := InfoResponse{
		Mode:         string(s.cfg.Mode),
		CertType:     string(s.cfg.CertType),
		TLSGroups:    groups,
		SigningAlgs:  s.algNames(),
		VerifyPolicy: verifyPolicyHint(s.cfg.Mode),
		Provider:     s.cfg.Provider,
		PublicKeys:   pubs,
		EnvelopeNotes: "POST /sign with raw document bytes; response is a CBOR v2 envelope. " +
			"GET /pubkeys/{kid} returns the raw public key for local verification.",
	}
	writeJSON(w, http.StatusOK, resp)
}

// sign reads the request body as the document, signs it with every
// algorithm this mode uses, and returns a CBOR envelope.
func (s *Server) sign(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8<<20))
	if err != nil {
		http.Error(w, "read body: "+err.Error(), http.StatusBadRequest)
		return
	}
	if len(body) == 0 {
		http.Error(w, "empty document", http.StatusBadRequest)
		return
	}

	ctx := []byte(envelope.DefaultCtx)
	var env *envelope.Envelope
	for i, k := range s.signingKeys {
		sigBytes, err := k.sig.Sign(k.priv, body, ctx)
		if err != nil {
			http.Error(w, "sign: "+err.Error(), http.StatusInternalServerError)
			return
		}
		rec := envelope.NewRecord(k.alg, k.pub, sigBytes, string(ctx))
		if i == 0 {
			env = envelope.New(rec)
			continue
		}
		if err := env.Append(rec); err != nil {
			http.Error(w, "append: "+err.Error(), http.StatusInternalServerError)
			return
		}
	}

	data, err := env.Marshal()
	if err != nil {
		http.Error(w, "marshal: "+err.Error(), http.StatusInternalServerError)
		return
	}
	// Emit both the raw CBOR (for programmatic clients) and a base64
	// envelope header (so curl -v can see it without a hex dump).
	w.Header().Set("Content-Type", "application/cbor")
	w.Header().Set("X-Envelope-Base64", base64.StdEncoding.EncodeToString(data))
	w.Header().Set("X-Envelope-Sigs", fmt.Sprintf("%d", len(env.Sigs)))
	w.Write(data)
}

// pubkey serves a signing key's public bytes for a given kid.
func (s *Server) pubkey(w http.ResponseWriter, r *http.Request) {
	kid := r.PathValue("kid")
	for _, k := range s.signingKeys {
		if envelope.KeyID(k.pub) == kid {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("X-Alg", k.alg)
			w.Write(k.pub)
			return
		}
	}
	http.Error(w, "unknown kid", http.StatusNotFound)
}

// --- helpers ---

func signingAlgsForMode(m Mode) ([]string, error) {
	switch m {
	case ModeClassical:
		return []string{pqc.AlgRSAPSS3072}, nil
	case ModeHybrid:
		return []string{pqc.AlgRSAPSS3072, pqc.AlgMLDSA65}, nil
	case ModePQCOnly:
		return []string{pqc.AlgMLDSA65}, nil
	default:
		return nil, fmt.Errorf("unknown mode %q (want classical|hybrid|pqc-only)", m)
	}
}

func verifyPolicyHint(m Mode) string {
	switch m {
	case ModeClassical:
		return "any"
	case ModeHybrid:
		return "all"
	case ModePQCOnly:
		return "pqc-required"
	default:
		return "any"
	}
}

// loadOrGenKey reads an existing keypair from keyDir or generates and
// writes one. Files are named <alg>.pub and <alg>.key with the
// slashes-replaced form of alg.
func loadOrGenKey(keyDir, alg string, sig pqc.Signature) (pub, priv []byte, err error) {
	safe := strings.ReplaceAll(alg, "/", "_")
	pubPath := filepath.Join(keyDir, safe+".pub")
	privPath := filepath.Join(keyDir, safe+".key")

	pub, errPub := os.ReadFile(pubPath)
	priv, errPriv := os.ReadFile(privPath)
	if errPub == nil && errPriv == nil {
		return pub, priv, nil
	}
	if !errors.Is(errPub, os.ErrNotExist) && errPub != nil {
		return nil, nil, fmt.Errorf("read %s: %w", pubPath, errPub)
	}
	if !errors.Is(errPriv, os.ErrNotExist) && errPriv != nil {
		return nil, nil, fmt.Errorf("read %s: %w", privPath, errPriv)
	}

	pub, priv, err = sig.GenerateKey()
	if err != nil {
		return nil, nil, fmt.Errorf("generate %s: %w", alg, err)
	}
	if err := os.WriteFile(pubPath, pub, 0o644); err != nil {
		return nil, nil, fmt.Errorf("write %s: %w", pubPath, err)
	}
	if err := os.WriteFile(privPath, priv, 0o600); err != nil {
		return nil, nil, fmt.Errorf("write %s: %w", privPath, err)
	}
	log.Printf("generated %s keypair kid=%s", alg, envelope.KeyID(pub))
	return pub, priv, nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func withLogging(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.Printf("%s %s %s %s", r.RemoteAddr, r.Method, r.URL.Path, r.UserAgent())
		h.ServeHTTP(w, r)
	})
}
