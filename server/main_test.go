package main

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testServer(t *testing.T) *server {
	t.Helper()
	s := &server{dir: t.TempDir(), mode: authNone}
	if err := s.open(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.db.Close() })
	return s
}
func call(t *testing.T, h http.Handler, method, path string, body any, tag string, want int) *httptest.ResponseRecorder {
	t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(method, "/api/v1/"+path, bytes.NewReader(b))
	if tag != "" {
		r.Header.Set("If-Match", tag)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != want {
		t.Fatalf("%s %s: %d != %d: %s", method, path, w.Code, want, w.Body.String())
	}
	return w
}
func TestHeaderCAS(t *testing.T) {
	s := testServer(t)
	h := s.handler()
	var e envelope
	e.Version = 1
	e.KDF.Alg = "argon2id"
	e.KDF.Memory = 65536
	e.KDF.Iterations = 3
	e.KDF.Parallelism = 1
	e.KDF.Salt = make([]byte, 16)
	e.Wrap.Alg = "aes-256-gcm"
	e.Wrap.Nonce = make([]byte, 12)
	e.Wrap.Ciphertext = make([]byte, 48)
	zero := call(t, h, "GET", "header", nil, "", 404).Header().Get("ETag")
	if zero != `"0"` {
		t.Fatal(zero)
	}
	call(t, h, "PUT", "header", e, "", 412)
	tag := call(t, h, "PUT", "header", e, zero, 204).Header().Get("ETag")
	e.Wrap.Ciphertext[0] = 1
	call(t, h, "PUT", "header", e, zero, 412)
	next := call(t, h, "PUT", "header", e, tag, 204).Header().Get("ETag")
	expected, _ := json.Marshal(e)
	e.Wrap.Ciphertext[0] = 2
	call(t, h, "PUT", "header", e, tag, 412)
	e.KDF.Memory = 1
	call(t, h, "PUT", "header", e, next, 400)
	w := call(t, h, "GET", "header", nil, "", 200)
	if next == tag || next != w.Header().Get("ETag") || !bytes.Equal(expected, w.Body.Bytes()) {
		t.Fatal("header overwritten")
	}
}
func TestEventsAtomicReplayAndCursor(t *testing.T) {
	h := testServer(t).handler()
	a := encryptedEvent{"01234567-89ab-4def-8123-456789abcdef", make([]byte, 12), make([]byte, 20)}
	b := a
	b.ID = "11234567-89ab-4def-8123-456789abcdef"
	b.Nonce = bytes.Repeat([]byte{1}, 12)
	post := func(status int, ev ...encryptedEvent) string {
		return call(t, h, "POST", "events", map[string]any{"events": ev}, "", status).Body.String()
	}
	if post(200, a) != post(200, a) {
		t.Fatal("different replay seq")
	}
	conflict := a
	conflict.Ciphertext = make([]byte, 17)
	post(409, b, conflict)
	get := func(query string) []record {
		var out struct{ Events []record }
		w := call(t, h, "GET", "events"+query, nil, "", 200)
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out.Events
	}
	if len(get("")) != 1 {
		t.Fatal("duplicate or partial batch")
	}
	post(200, b)
	page := get("?since=0&limit=1")
	second := get("?since=1&limit=500")
	if len(page) != 1 || page[0].ID != a.ID || len(second) != 1 || second[0].ID != b.ID || second[0].Seq <= page[0].Seq || second[0].Device != "web" || !bytes.Equal(second[0].Nonce, b.Nonce) {
		t.Fatal(page, second)
	}
	call(t, h, "GET", "events?limit=501", nil, "", 400)
}
func TestStorageAndRouting(t *testing.T) {
	s := testServer(t)
	var mode string
	var timeout int
	if s.db.QueryRow("PRAGMA journal_mode").Scan(&mode) != nil || mode != "wal" || s.db.QueryRow("PRAGMA busy_timeout").Scan(&timeout) != nil || timeout != 5000 {
		t.Fatal(mode, timeout)
	}
	s.dist = t.TempDir()
	if err := os.WriteFile(filepath.Join(s.dist, "index.html"), []byte("static"), 0600); err != nil {
		t.Fatal(err)
	}
	s.mode = ""
	h := s.handler()
	call(t, h, "GET", "health", nil, "", 200)
	call(t, h, "GET", "header", nil, "", 401)
	s.mode = authNone
	call(t, h, "GET", "missing", nil, "", 404)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	if w.Body.String() != "static" {
		t.Fatal(w.Body.String())
	}
}

func TestHealthzIsPublicAndIndependentOfStorage(t *testing.T) {
	s := testServer(t)
	s.mode = authCloudflare
	h := s.handler()
	if err := s.db.Close(); err != nil {
		t.Fatal(err)
	}
	call(t, h, "GET", "health", nil, "", 503)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/healthz", nil))
	if w.Code != 200 || w.Body.String() != "ok\n" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected liveness response: %d %q %v", w.Code, w.Body.String(), w.Header())
	}
}

func TestServerFromEnv(t *testing.T) {
	var logs bytes.Buffer
	defer log.SetOutput(log.Writer())
	log.SetOutput(&logs)
	env := map[string]string{}
	load := func() *server {
		t.Helper()
		s, err := serverFromEnv(func(key string) string { return env[key] })
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	checkWeb := func(want int) {
		t.Helper()
		r := httptest.NewRequest("GET", "/api/v1/events", nil)
		r.Header.Set("Remote-User", "user")
		w := httptest.NewRecorder()
		load().auth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		})).ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("Web auth returned %d, want %d", w.Code, want)
		}
	}
	s := load()
	if s.dir != "/var/lib/vault/data" || s.dist != "web/dist" || s.addr != "0.0.0.0:8480" || s.mode != "" {
		t.Fatal("unexpected defaults")
	}
	checkWeb(401)
	env["DEV_BYPASS_CF_AUTH"] = "true"
	env["AUTH_PROXY_HEADER"] = "Remote-User"
	checkWeb(401)
	env = map[string]string{"AUTH_MODE": "trusted_proxy"}
	checkWeb(401)
	env["AUTH_MODE"] = "cloudflare"
	checkWeb(401)
	env["CF_ACCESS_TEAM_DOMAIN"], env["CF_ACCESS_AUD"] = "team.cloudflareaccess.com", "app"
	for _, mode := range []string{"", "cloudflare"} {
		env["AUTH_MODE"] = mode
		s = load()
		if s.mode != authCloudflare || s.cf == nil || s.cf.aud != "app" || s.addr != "0.0.0.0:8480" {
			t.Fatal("Cloudflare configuration not applied")
		}
		checkWeb(401)
	}
	env["AUTH_MODE"], env["AUTH_PROXY_HEADER"] = "trusted_proxy", "Remote-User"
	s = load()
	if s.mode != authTrustedProxy || s.proxyHeader != "Remote-User" || s.addr != "127.0.0.1:8480" || s.cf != nil {
		t.Fatal("trusted proxy configuration not applied")
	}
	checkWeb(204)
	logs.Reset()
	env["AUTH_MODE"] = "none"
	s = load()
	if s.mode != authNone || s.addr != "127.0.0.1:8480" || !strings.Contains(logs.String(), "WARN: running without edge authentication; bind to localhost or private VPN only") {
		t.Fatal("unsafe configuration or missing startup warning")
	}
	checkWeb(204)
	env["VAULT_DATA_DIR"], env["VAULT_WEB_DIST"], env["VAULT_LISTEN_ADDR"] = "data", "dist", "127.0.0.1:9000"
	s = load()
	if s.dir != "data" || s.dist != "dist" || s.addr != "127.0.0.1:9000" {
		t.Fatal("explicit configuration not applied")
	}
}

func TestInvalidConfigDoesNotStart(t *testing.T) {
	for _, env := range []map[string]string{
		{"AUTH_MODE": "unknown"},
		{"CF_ACCESS_AUD": "app"},
		{"AUTH_MODE": "cloudflare", "CF_ACCESS_TEAM_DOMAIN": "team.cloudflareaccess.com"},
		{"AUTH_MODE": "trusted_proxy", "AUTH_PROXY_HEADER": "Invalid Name"},
		{"AUTH_MODE": "trusted_proxy", "AUTH_PROXY_HEADER": "authorization"},
		{"AUTH_MODE": "trusted_proxy", "AUTH_PROXY_HEADER": "X-Forwarded-For"},
	} {
		if _, err := serverFromEnv(func(key string) string { return env[key] }); err == nil {
			t.Fatalf("invalid configuration accepted: %v", env)
		}
	}
}
