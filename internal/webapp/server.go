// Package webapp is the migration subject: a small REST service with
// two endpoints (`GET /info`, `POST /setinfo`) served over TLS 1.3. The
// only thing the migration changes is the TLS key-exchange group — the
// API, the handlers, the state, and the server certificate are untouched.
package webapp

import (
	"crypto/tls"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sync/atomic"

	"github.com/saanvijay/pqc-migration-sample/internal/tlsconfig"
)

//go:embed demo.html
var demoHTML []byte

// Config is the webapp's deployment-time configuration.
type Config struct {
	Mode       tlsconfig.Mode
	CertType   tlsconfig.CertType
	ListenAddr string
	ServerName string
}

// Server holds live state once configured. It is safe for concurrent use.
type Server struct {
	cfg        Config
	cert       tls.Certificate
	population atomic.Int64
}

// Country facts that /info returns. Static except for Population, which
// setinfo mutates by a small bounded delta.
const (
	Country     = "India"
	Capital     = "New Delhi"
	LargestCity = "Mumbai"
	initialPop  = 1_430_000_000 // Order-of-magnitude figure for the demo.

	// Bounds on one call to /setinfo. See DESIGN.md for the rationale.
	MinDelta = 10
	MaxDelta = 20
)

// New builds a Server. It generates a self-signed cert of the configured
// kind and initializes the in-memory population counter.
func New(cfg Config) (*Server, error) {
	if cfg.Mode == "" {
		return nil, errors.New("Mode is required")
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
	cert, err := tlsconfig.GenerateDemoCert(
		[]string{cfg.ServerName, "localhost", "127.0.0.1"},
		cfg.CertType,
	)
	if err != nil {
		return nil, fmt.Errorf("generate cert: %w", err)
	}
	s := &Server{cfg: cfg, cert: cert}
	s.population.Store(initialPop)
	return s, nil
}

// Handler returns the HTTP handler. Useful for tests that drive it
// through httptest without opening a real socket.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.demo)
	mux.HandleFunc("GET /healthz", s.healthz)
	mux.HandleFunc("GET /info", s.getInfo)
	mux.HandleFunc("POST /setinfo", s.setInfo)
	return withLogging(mux)
}

// TLSConfig returns the TLS config this server listens with.
func (s *Server) TLSConfig() *tls.Config {
	return tlsconfig.ServerConfig(s.cert, s.cfg.Mode)
}

// ListenAndServeTLS runs the server on cfg.ListenAddr. It blocks.
func (s *Server) ListenAndServeTLS() error {
	srv := &http.Server{
		Addr:      s.cfg.ListenAddr,
		Handler:   s.Handler(),
		TLSConfig: s.TLSConfig(),
	}
	log.Printf("webapp mode=%s cert=%s listen=%s groups=%v",
		s.cfg.Mode, s.cfg.CertType, s.cfg.ListenAddr,
		tlsconfig.GroupNames(s.cfg.Mode))
	return srv.ListenAndServeTLS("", "")
}

// --- API types ---

// InfoResponse is the shape of GET /info. Clients also read tls_mode and
// tls_groups so they can tell which migration phase a deployment is in
// without inspecting the handshake.
type InfoResponse struct {
	Country     string   `json:"country"`
	Capital     string   `json:"capital"`
	LargestCity string   `json:"largest_city"`
	Population  int64    `json:"population"`
	TLSMode     string   `json:"tls_mode"`
	TLSGroups   []string `json:"tls_groups"`
	CertType    string   `json:"cert_type"`
}

// SetInfoRequest is the body of POST /setinfo.
type SetInfoRequest struct {
	Delta int64 `json:"delta"`
}

// SetInfoResponse is the body returned by POST /setinfo.
type SetInfoResponse struct {
	Before int64 `json:"before"`
	Delta  int64 `json:"delta"`
	After  int64 `json:"after"`
}

// --- handlers ---

func (s *Server) demo(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(demoHTML)
}

func (s *Server) healthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(http.StatusOK)
	fmt.Fprintln(w, "ok")
}

func (s *Server) getInfo(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, InfoResponse{
		Country:     Country,
		Capital:     Capital,
		LargestCity: LargestCity,
		Population:  s.population.Load(),
		TLSMode:     string(s.cfg.Mode),
		TLSGroups:   tlsconfig.GroupNames(s.cfg.Mode),
		CertType:    string(s.cfg.CertType),
	})
}

func (s *Server) setInfo(w http.ResponseWriter, r *http.Request) {
	var req SetInfoRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		http.Error(w, "bad JSON: "+err.Error(), http.StatusBadRequest)
		return
	}
	if req.Delta < MinDelta || req.Delta > MaxDelta {
		http.Error(w,
			fmt.Sprintf("delta must be in [%d, %d]; got %d", MinDelta, MaxDelta, req.Delta),
			http.StatusBadRequest)
		return
	}
	// atomic Add keeps concurrent setinfo calls well-defined without a
	// mutex, which is nice for a demo under a load generator.
	after := s.population.Add(req.Delta)
	writeJSON(w, http.StatusOK, SetInfoResponse{
		Before: after - req.Delta,
		Delta:  req.Delta,
		After:  after,
	})
}

// --- helpers ---

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func withLogging(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.Printf("%s %s %s", r.RemoteAddr, r.Method, r.URL.Path)
		h.ServeHTTP(w, r)
	})
}
