package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	_ "modernc.org/sqlite"
)

type server struct {
	db               *sql.DB
	dir, dist, addr  string
	mode             authMode
	proxyHeader      string
	cf               *cfVerifier
	blobMu, headerMu sync.Mutex
	uploading        map[string]int // HTTP writes in flight, guarded by blobMu
}

func (s *server) open() error {
	if err := os.MkdirAll(s.dir, 0700); err != nil {
		return err
	}
	if err := checkDataDir(s.dir); err != nil {
		return err
	}
	db, err := sql.Open("sqlite", filepath.Join(s.dir, "vault.db")+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)")
	if err != nil {
		return err
	}
	db.SetMaxOpenConns(1)
	s.db = db
	_, err = db.Exec(`CREATE TABLE IF NOT EXISTS devices(device_id TEXT PRIMARY KEY,label TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE,created_at INTEGER NOT NULL,revoked_at INTEGER);
 CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY AUTOINCREMENT,event_id TEXT UNIQUE NOT NULL,device_id TEXT NOT NULL,created_at INTEGER NOT NULL,nonce BLOB NOT NULL,ciphertext BLOB NOT NULL);`)
	if err == nil {
		err = s.initDevices()
	}
	if err == nil {
		err = s.initBlobs()
	}
	if err != nil {
		db.Close()
	}
	return err
}

func respond(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
func fail(w http.ResponseWriter, status int) {
	respond(w, status, map[string]string{"error": http.StatusText(status)})
}
func decode(w http.ResponseWriter, r *http.Request, v any, maxBytes int64) bool {
	media, _, parseErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if len(r.Header.Values("Content-Type")) != 1 || parseErr != nil || media != "application/json" {
		fail(w, http.StatusUnsupportedMediaType)
		return false
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBytes))
	d.DisallowUnknownFields()
	err := d.Decode(v)
	if err == nil {
		err = d.Decode(new(any))
		if err == io.EOF {
			return true
		}
	}
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		fail(w, 413)
	} else {
		fail(w, 400)
	}
	return false
}

func (s *server) webOnly(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if deviceID(r) != "" {
			fail(w, http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

// Bound simultaneous allocations, not the length of a video stream. Apply
// after authentication and before reading the body or querying SQLite.
func limited(n int, next http.HandlerFunc) http.HandlerFunc {
	slots := make(chan struct{}, n)
	return func(w http.ResponseWriter, r *http.Request) {
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
			next(w, r)
		default:
			w.Header().Set("Retry-After", "2")
			fail(w, http.StatusServiceUnavailable)
		}
	}
}

func (s *server) handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /api/v1/header", s.header)
	m.HandleFunc("PUT /api/v1/header", s.webOnly(s.header))
	m.HandleFunc("POST /api/v1/events", limited(4, s.appendEvents))
	m.HandleFunc("GET /api/v1/events", limited(4, s.events))
	s.devices(m)
	s.blobs(m)
	root := http.NewServeMux()
	root.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		io.WriteString(w, "ok\n")
	})
	root.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, r *http.Request) {
		if s.db.PingContext(r.Context()) != nil {
			fail(w, 503)
			return
		}
		respond(w, 200, map[string]string{"status": "ok"})
	})
	protection := http.NewCrossOriginProtection()
	protection.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fail(w, 403) }))
	root.Handle("/api/", protection.Handler(s.auth(m)))
	if s.dist != "" {
		root.Handle("/", s.auth(http.FileServer(http.Dir(s.dist))))
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")
		w.Header().Set("X-Frame-Options", "DENY")
		root.ServeHTTP(w, r)
	})
}

func serverFromEnv(getenv func(string) string) (*server, error) {
	s := &server{
		dir:  getenv("VAULT_DATA_DIR"),
		dist: getenv("VAULT_WEB_DIST"),
		addr: getenv("VAULT_LISTEN_ADDR"),
		mode: authMode(getenv("AUTH_MODE")),
	}
	if s.dir == "" {
		s.dir = "/var/lib/vault/data"
		log.Print("WARN: VAULT_DATA_DIR unset; default changed to /var/lib/vault/data. On upgrade set VAULT_DATA_DIR to your existing vault before use.")
	}
	if s.dist == "" {
		s.dist = "web/dist"
	}
	domain, aud := getenv("CF_ACCESS_TEAM_DOMAIN"), getenv("CF_ACCESS_AUD")
	if s.mode == "" && (domain != "" || aud != "") {
		s.mode = authCloudflare
	}
	switch s.mode {
	case "", authCloudflare:
		if domain == "" && aud == "" {
			log.Print("Cloudflare Access not configured: Web authentication disabled, Bearer only")
		} else {
			cf, err := newCF(domain, aud)
			if err != nil {
				return nil, err
			}
			s.cf = cf
		}
	case authTrustedProxy:
		s.proxyHeader = getenv("AUTH_PROXY_HEADER")
		if s.proxyHeader == "" {
			log.Print("AUTH_PROXY_HEADER not configured: Web authentication disabled, Bearer only")
		} else if !validProxyHeader(s.proxyHeader) {
			return nil, errors.New("AUTH_PROXY_HEADER must name a dedicated proxy identity header")
		} else {
			log.Print("WARN: trusted_proxy requires a private listener; the proxy must strip and replace the identity header")
		}
	case authNone:
		log.Print("WARN: running without edge authentication; bind to localhost or private VPN only")
	default:
		return nil, errors.New("AUTH_MODE must be cloudflare, trusted_proxy or none")
	}
	if s.addr == "" {
		s.addr = "0.0.0.0:8480"
		if s.mode == authNone || s.mode == authTrustedProxy {
			s.addr = "127.0.0.1:8480"
		}
	}
	return s, nil
}

func run() error {
	s, err := serverFromEnv(os.Getenv)
	if err != nil {
		return err
	}
	if err := s.open(); err != nil {
		return err
	}
	defer s.db.Close()
	h := &http.Server{Addr: s.addr, Handler: s.handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 2 * time.Minute, IdleTimeout: 90 * time.Second, MaxHeaderBytes: 64 << 10}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	listener, err := net.Listen("tcp4", h.Addr)
	if err != nil {
		return err
	}
	if err := s.startMaintenance(ctx, os.Getenv); err != nil {
		listener.Close()
		return err
	}
	done := make(chan error, 1)
	go func() { done <- h.Serve(listener) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		return h.Shutdown(shutdown)
	}
}
func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
