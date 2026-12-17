package main

import (
	"context"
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
	"sync"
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
				r.Header.Set("Content-Type", "application/json")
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
		var data struct {
			ID        string `json:"device_id"`
			Token     string `json:"device_token"`
			ExpiresAt int64  `json:"expires_at"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &data); err != nil {
			t.Fatal(err)
		}
		id, token := data.ID, data.Token
		if b, err := hex.DecodeString(token); err != nil || len(b) != 32 || !strings.HasPrefix(id, "dev_") || data.ExpiresAt <= time.Now().UnixMilli() {
			t.Fatal("invalid pairing response")
		}
		var stored string
		if err := s.db.QueryRow(`SELECT token_hash FROM devices WHERE device_id=?`, id).Scan(&stored); err != nil {
			t.Fatal(err)
		}
		hash := sha256.Sum256([]byte("november-pending:" + token))
		if stored != hex.EncodeToString(hash[:]) || stored == tokenHash(token) {
			t.Fatal("wrong pending digest or compatible with old server")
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

func TestPendingInviteActivationListAndWebOnly(t *testing.T) {
	s := testServer(t)
	h := s.handler()
	req := func(method, target, token, body string, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "/api/v1/"+target, strings.NewReader(body))
		if body != "" || method == "POST" || method == "PUT" {
			r.Header.Set("Content-Type", "application/json")
		}
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s (bearer=%v): got %d, want %d; body=%.200s", method, target, token != "", w.Code, want, w.Body.Bytes())
		}
		return w
	}

	// Create 4 devices to cover pending, active, expired and revoked states.
	create := func(label string) (string, string) {
		t.Helper()
		w := req("POST", "devices", "", `{"label":"`+label+`"}`, 201)
		var out struct {
			ID    string `json:"device_id"`
			Token string `json:"device_token"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out.ID, out.Token
	}

	pendingID, pendingTok := create("Pending Phone")
	activeID, inviteTok := create("Active Phone")
	expiredID, expiredTok := create("Expired Phone")
	revokedID, revokedTok := create("Revoked Phone")

	// Backdate expiredID's expires_at so it is expired.
	if _, err := s.db.Exec(`UPDATE devices SET expires_at=? WHERE device_id=?`, time.Now().Add(-time.Minute).UnixMilli(), expiredID); err != nil {
		t.Fatal(err)
	}
	// Expired invite cannot authenticate even on pending routes.
	req("GET", "devices/me", expiredTok, "", 401)
	req("POST", "devices/activate", expiredTok, "{}", 401)

	// Revoke revokedID from Web.
	req("DELETE", "devices/"+revokedID, "", "", 204)
	req("GET", "devices/me", revokedTok, "", 401)

	// Web cannot call device identity or activation endpoints.
	req("GET", "devices/me", "", "", 403)
	req("POST", "devices/activate", "", "{}", 403)

	// Pending invite allowlist vs forbidden routes.
	me := req("GET", "devices/me", pendingTok, "", 200)
	if !strings.Contains(me.Body.String(), `"status":"pending"`) || !strings.Contains(me.Body.String(), pendingID) {
		t.Fatalf("unexpected devices/me: %s", me.Body.String())
	}
	req("GET", "events?since=0&limit=1", pendingTok, "", 200)
	req("GET", "events?since=0&limit=2", pendingTok, "", 403)
	req("GET", "header", pendingTok, "", 403)
	req("PUT", "header", pendingTok, "{}", 403)
	req("POST", "events", pendingTok, `{"events":[]}`, 403)
	req("GET", "blobs/"+testBlobA, pendingTok, "", 403)
	req("POST", "blobs/purge", pendingTok, `{"blob_ids":[]}`, 403)

	// Activation rejects JSON null, rotates token, clears expires_at and rejects second activation.
	req("POST", "devices/activate", inviteTok, "null", 400)
	actW := req("POST", "devices/activate", inviteTok, "{}", 200)
	var activated struct {
		ID    string `json:"device_id"`
		Token string `json:"device_token"`
	}
	if err := json.Unmarshal(actW.Body.Bytes(), &activated); err != nil {
		t.Fatal(err)
	}
	if activated.ID != activeID || len(activated.Token) != 64 || activated.Token == inviteTok {
		t.Fatalf("bad activation payload: %+v", activated)
	}
	req("GET", "devices/me", inviteTok, "", 401)
	req("POST", "devices/activate", inviteTok, "{}", 401)
	req("POST", "devices/activate", activated.Token, "{}", 403)
	meActive := req("GET", "devices/me", activated.Token, "", 200)
	if !strings.Contains(meActive.Body.String(), `"status":"active"`) {
		t.Fatalf("expected active status, got %s", meActive.Body.String())
	}

	// Active Bearer is restricted from Web-only routes.
	req("PUT", "header", activated.Token, "{}", 403)
	req("POST", "blobs/purge", activated.Token, `{"blob_ids":[]}`, 403)
	req("GET", "devices", activated.Token, "", 403)
	req("POST", "devices", activated.Token, `{"label":"x"}`, 403)

	// Web device listing exposes statuses without leaking tokens or hashes.
	listW := req("GET", "devices", "", "", 200)
	rawList := listW.Body.String()
	for _, secret := range []string{pendingTok, inviteTok, activated.Token, expiredTok, revokedTok, "token_hash"} {
		if strings.Contains(rawList, secret) {
			t.Fatalf("device list leaked secret %q", secret)
		}
	}
	var list struct {
		Devices []deviceInfo `json:"devices"`
	}
	if err := json.Unmarshal(listW.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	statuses := map[string]string{}
	for _, d := range list.Devices {
		statuses[d.ID] = d.Status
	}
	if statuses[pendingID] != "pending" || statuses[activeID] != "active" || statuses[expiredID] != "expired" || statuses[revokedID] != "revoked" {
		t.Fatalf("unexpected device statuses: %+v", statuses)
	}

	// Concurrent activation race on pendingID: exactly one 200 and one 401.
	var wg sync.WaitGroup
	codes := make(chan int, 2)
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := httptest.NewRequest("POST", "/api/v1/devices/activate", strings.NewReader("{}"))
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Authorization", "Bearer "+pendingTok)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			codes <- w.Code
		}()
	}
	wg.Wait()
	close(codes)
	var got200, got401 int
	for c := range codes {
		switch c {
		case 200:
			got200++
		case 401:
			got401++
		default:
			t.Fatalf("unexpected concurrent activation status: %d", c)
		}
	}
	if got200 != 1 || got401 != 1 {
		t.Fatalf("expected 1x200 and 1x401, got 200=%d 401=%d", got200, got401)
	}
}

func TestCFCachedKeyLookupDoesNotBlockDuringRefresh(t *testing.T) {
	const issuer = "https://team.cloudflareaccess.com"
	v, err := newCF(issuer, "app")
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	v.keys = map[string]*rsa.PublicKey{"first": &key.PublicKey}
	v.expires = time.Now().Add(time.Hour)
	v.nextRefresh = time.Time{}

	started := make(chan struct{})
	release := make(chan struct{})
	v.client.Transport = mockCerts(func(r *http.Request) (*http.Response, error) {
		close(started)
		<-release
		return &http.Response{StatusCode: 503, Body: io.NopCloser(strings.NewReader(""))}, nil
	})

	done := make(chan error, 1)
	go func() {
		_, err := v.key(context.Background(), "unknown")
		done <- err
	}()
	<-started

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	got, err := v.key(ctx, "first")
	if err != nil || got != &key.PublicKey {
		close(release)
		t.Fatalf("cached key lookup failed or blocked: got=%v err=%v", got, err)
	}
	close(release)
	if err := <-done; err == nil {
		t.Fatal("expected unknown kid lookup to fail")
	}
}
