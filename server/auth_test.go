package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type mockCerts func(*http.Request) (*http.Response, error)

func (f mockCerts) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestAccessMiddleware(t *testing.T) {
	if _, err := newCF("team.cloudflareaccess.com.invalid", "app"); err == nil {
		t.Fatal("accepted invalid team domain")
	}
	const issuer = "https://team.cloudflareaccess.com"
	v, err := newCF(issuer+"/", "app")
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	calls, kid, status := 0, "first", 200
	v.client.Transport = mockCerts(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.String() != issuer+"/cdn-cgi/access/certs" {
			t.Fatalf("wrong JWKS URL: %s", r.URL)
		}
		enc := base64.RawURLEncoding.EncodeToString
		body, err := json.Marshal(map[string]any{"keys": []map[string]string{{
			"kid": kid, "kty": "RSA", "alg": "RS256", "use": "sig",
			"n": enc(key.N.Bytes()), "e": enc(big.NewInt(int64(key.E)).Bytes()),
		}}})
		if err != nil {
			t.Fatal(err)
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(string(body)))}, nil
	})
	s := testServer(t)
	s.cf, s.mode = v, authCloudflare
	h := s.handler()
	check := func(assertion string, want int, authorization ...string) {
		t.Helper()
		r := httptest.NewRequest("POST", "/api/v1/devices", strings.NewReader(`{"label":"phone"}`))
		r.Header.Set("Content-Type", "application/json")
		for _, value := range authorization {
			r.Header.Add("Authorization", value)
		}
		if assertion != "" {
			r.Header.Set("Cf-Access-Jwt-Assertion", assertion)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("got %d, want %d", w.Code, want)
		}
	}
	sign := func(id, iss, aud string, exp int64, alg jwt.SigningMethod) string {
		t.Helper()
		claims := jwt.MapClaims{"iss": iss, "aud": []string{aud}}
		if exp != 0 {
			claims["exp"] = exp
		}
		tok := jwt.NewWithClaims(alg, claims)
		tok.Header["kid"] = id
		signed, err := tok.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}
	future := time.Now().Add(time.Hour).Unix()
	rs := jwt.SigningMethodRS256
	first := sign(kid, issuer, "app", future, rs)
	check("", 401)
	check("not-a-token", 401)
	check(sign(kid, issuer, "app", future, jwt.SigningMethodRS512), 401)
	if calls != 0 {
		t.Fatal("unexpected JWKS fetch")
	}
	check(first, 201)
	check(first, 201)
	check(first, 401, "Bearer "+strings.Repeat("0", 64))
	check(first, 401, "")
	parts := strings.Split(first, ".")
	parts[2] = base64.RawURLEncoding.EncodeToString(make([]byte, 256))
	check(strings.Join(parts, "."), 401)
	check(sign(kid, "other", "app", future, rs), 401)
	check(sign(kid, issuer, "other", future, rs), 401)
	check(sign(kid, issuer, "app", 0, rs), 401)
	check(sign(kid, issuer, "app", 1, rs), 401)
	kid = "second"
	second := sign(kid, issuer, "app", future, rs)
	check(second, 401)
	if calls != 1 {
		t.Fatalf("cache made %d calls, want 1", calls)
	}
	v.nextRefresh = time.Time{}
	check(second, 201)
	check(first, 401)
	v.expires, v.nextRefresh, status = time.Time{}, time.Time{}, 503
	check(second, 401)
	check(second, 401)
	if calls != 3 {
		t.Fatalf("expected initial fetch, rotation and one failed refresh; got %d", calls)
	}
}

func TestTrustedProxy(t *testing.T) {
	s := testServer(t)
	s.mode, s.proxyHeader = authTrustedProxy, "X-Vault-User"
	s.dist = t.TempDir()
	h := s.handler()
	for _, tc := range []struct {
		values []string
		want   int
	}{
		{nil, 401}, {[]string{""}, 401}, {[]string{" \t"}, 401},
		{[]string{"user", "other"}, 401}, {[]string{"user,other"}, 401},
		{[]string{"user"}, 200},
	} {
		for _, path := range []string{"/api/v1/events", "/"} {
			r := httptest.NewRequest("GET", path, nil)
			r.Header.Set("Remote-User", "wrong header")
			for _, value := range tc.values {
				r.Header.Add("x-vault-user", value)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("%s with %q: got %d, want %d", path, tc.values, w.Code, tc.want)
			}
		}
	}
}

func TestDeviceCredentialsTakePrecedence(t *testing.T) {
	for _, mode := range []authMode{"", authCloudflare, authTrustedProxy, authNone} {
		t.Run(string(mode), func(t *testing.T) {
			s := testServer(t)
			s.mode, s.proxyHeader = mode, "Remote-User"
			token := strings.Repeat("a", 64)
			if _, err := s.db.Exec(`INSERT INTO devices(device_id,label,token_hash,created_at) VALUES('dev_test','test',?,0)`, tokenHash(token)); err != nil {
				t.Fatal(err)
			}
			h := s.handler()
			check := func(method, path string, want int, auth ...string) {
				t.Helper()
				r := httptest.NewRequest(method, "/api/v1/"+path, nil)
				r.Header.Set("Remote-User", "admin")
				for _, value := range auth {
					r.Header.Add("Authorization", value)
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != want {
					t.Fatalf("%s %s: got %d, want %d", method, path, w.Code, want)
				}
			}
			valid := "Bearer " + token
			check("GET", "events", 200, valid)
			check("POST", "devices", 403, valid)
			check("GET", "events", 401, valid, valid)
			check("GET", "events", 401, "Basic ignored")
			check("GET", "events", 401, "Bearer "+strings.Repeat("0", 64))
			check("DELETE", "devices/dev_test", 204, valid)
			check("GET", "events", 401, valid)
		})
	}
}

func TestDevicePairingAndRevocation(t *testing.T) {
	s := testServer(t)
	h := s.handler()
	const path = "/api/v1/devices"
	request := func(method, suffix, token, body string, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path+suffix, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s: got %d, want %d", method, suffix, w.Code, want)
		}
		return w
	}
	const body = `{"label":"phone"}`
	pair := func() (string, string) {
		t.Helper()
		w := request("POST", "", "", body, 201)
		var data map[string]string
		if err := json.Unmarshal(w.Body.Bytes(), &data); err != nil {
			t.Fatal(err)
		}
		id, token := data["device_id"], data["device_token"]
		if b, err := hex.DecodeString(token); err != nil || len(b) != 32 || !strings.HasPrefix(id, "dev_") {
			t.Fatal("invalid pairing response")
		}
		var stored string
		if err := s.db.QueryRow(`SELECT token_hash FROM devices WHERE device_id=?`, id).Scan(&stored); err != nil {
			t.Fatal(err)
		}
		hash := sha256.Sum256([]byte(token))
		if stored != hex.EncodeToString(hash[:]) {
			t.Fatal("wrong stored digest")
		}
		return "/" + id, token
	}
	request("POST", "", "", `{"label":" "}`, 400)
	one, token := pair()
	two, other := pair()
	request("POST", "", token, body, 403)
	request("DELETE", two, token, "", 403)
	request("DELETE", one, strings.Repeat("0", 64), "", 401)
	request("DELETE", one, token, "", 204)
	request("DELETE", one, token, "", 401)
	request("DELETE", two, "", "", 204)
	request("DELETE", two, other, "", 401)
	request("DELETE", "/unknown", "", "", 404)
}
