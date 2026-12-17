package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type authMode string

const (
	authCloudflare   authMode = "cloudflare"
	authTrustedProxy authMode = "trusted_proxy"
	authNone         authMode = "none"
)

// Only a dedicated identity header, stripped and set by the authenticating
// proxy, is suitable here. Never use credentials or forwarding metadata.
var proxyHeaderName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*$`)

func validProxyHeader(name string) bool {
	switch http.CanonicalHeaderKey(name) {
	case "Authorization", "Proxy-Authorization", "Cf-Access-Jwt-Assertion", "Host", "Cookie",
		"User-Agent", "Accept", "Origin", "Referer", "Forwarded", "X-Real-Ip", "X-Forwarded-For",
		"X-Forwarded-Host", "X-Forwarded-Proto", "X-Forwarded-Port", "Cf-Connecting-Ip":
		return false
	}
	return proxyHeaderName.MatchString(name)
}

type cfVerifier struct {
	issuer, aud string
	client      *http.Client

	mu          sync.Mutex
	keys        map[string]*rsa.PublicKey
	expires     time.Time
	nextRefresh time.Time
}

var teamDomain = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.cloudflareaccess\.com$`)

func newCF(domain, aud string) (*cfVerifier, error) {
	domain = strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(domain)), "https://"), "/")
	aud = strings.TrimSpace(aud)
	if !teamDomain.MatchString(domain) || aud == "" {
		return nil, errors.New("expected a Cloudflare Access team domain and audience")
	}
	return &cfVerifier{
		issuer: "https://" + domain,
		aud:    aud,
		client: &http.Client{
			Timeout: 5 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func (v *cfVerifier) fetchKeys(ctx context.Context) map[string]*rsa.PublicKey {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.issuer+"/cdn-cgi/access/certs", nil)
	if err != nil {
		return nil
	}
	res, err := v.client.Do(req)
	if err != nil {
		return nil
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil
	}
	var set struct {
		Keys []struct{ Kid, Kty, Use, Alg, N, E string }
	}
	const limit = 1 << 20
	body, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || len(body) > limit || json.Unmarshal(body, &set) != nil {
		return nil
	}
	keys := make(map[string]*rsa.PublicKey)
	for _, k := range set.Keys {
		if k.Kid == "" || k.Kty != "RSA" || (k.Use != "" && k.Use != "sig") || (k.Alg != "" && k.Alg != "RS256") {
			continue
		}
		n, nErr := base64.RawURLEncoding.DecodeString(k.N)
		e, eErr := base64.RawURLEncoding.DecodeString(k.E)
		if nErr != nil || eErr != nil || len(n) > 1024 || len(e) > 4 {
			continue
		}
		modulus := new(big.Int).SetBytes(n)
		exponent := new(big.Int).SetBytes(e).Int64()
		if modulus.BitLen() < 2048 || exponent < 3 || exponent > 1<<31-1 || exponent%2 == 0 {
			continue
		}
		keys[k.Kid] = &rsa.PublicKey{N: modulus, E: int(exponent)}
	}
	return keys
}

func (v *cfVerifier) key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	now := time.Now()
	if key := v.keys[kid]; key != nil && now.Before(v.expires) {
		return key, nil
	}
	// Coalesce concurrent misses and bound JWKS requests even on failure or invented kids.
	if !now.Before(v.nextRefresh) {
		v.nextRefresh = now.Add(time.Minute)
		if keys := v.fetchKeys(context.WithoutCancel(ctx)); len(keys) != 0 {
			v.keys, v.expires = keys, now.Add(time.Hour)
			if key := keys[kid]; key != nil {
				return key, nil
			}
		}
	}
	return nil, errors.New("no current Cloudflare signing key")
}

func (v *cfVerifier) valid(ctx context.Context, assertion string) bool {
	if assertion == "" || len(assertion) > 32<<10 {
		return false
	}
	token, err := jwt.Parse(assertion, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		if kid == "" {
			return nil, errors.New("missing signing key ID")
		}
		return v.key(ctx, kid)
	}, jwt.WithValidMethods([]string{"RS256"}), jwt.WithIssuer(v.issuer), jwt.WithAudience(v.aud), jwt.WithExpirationRequired())
	return err == nil && token.Valid
}

type deviceContextKey struct{}

func deviceID(r *http.Request) string {
	id, _ := r.Context().Value(deviceContextKey{}).(string)
	return id
}

func tokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// The personal vault has few devices. Compare every active digest rather
// than relying on SQLite's variable-time string comparison.
func (s *server) matchDevice(ctx context.Context, token string) (string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT device_id,token_hash FROM devices WHERE revoked_at IS NULL`)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	digest := []byte(tokenHash(token))
	var match string
	for rows.Next() {
		var id, stored string
		if err := rows.Scan(&id, &stored); err != nil {
			return "", err
		}
		if subtle.ConstantTimeCompare(digest, []byte(stored)) == 1 {
			match = id
		}
	}
	return match, rows.Err()
}

func (s *server) webAuthorized(r *http.Request) bool {
	switch s.mode {
	case authCloudflare:
		assertions := r.Header.Values("Cf-Access-Jwt-Assertion")
		return s.cf != nil && len(assertions) == 1 && s.cf.valid(r.Context(), assertions[0])
	case authTrustedProxy:
		values := r.Header.Values(s.proxyHeader)
		return s.proxyHeader != "" && len(values) == 1 && strings.TrimSpace(values[0]) != "" && !strings.Contains(values[0], ",")
	case authNone:
		return true
	default:
		return false // No Web configuration: paired devices only.
	}
}

func (s *server) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Never fall back to Web privileges when a device credential is rejected.
		if headers := r.Header.Values("Authorization"); len(headers) != 0 {
			scheme, token, ok := strings.Cut(headers[0], " ")
			if len(headers) != 1 || !ok || !strings.EqualFold(scheme, "Bearer") || len(token) != 64 {
				fail(w, http.StatusUnauthorized)
				return
			}
			id, err := s.matchDevice(r.Context(), token)
			if err != nil {
				fail(w, http.StatusInternalServerError)
				return
			}
			if id == "" {
				fail(w, http.StatusUnauthorized)
				return
			}
			r = r.WithContext(context.WithValue(r.Context(), deviceContextKey{}, id))
		} else if !s.webAuthorized(r) {
			fail(w, http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *server) devices(m *http.ServeMux) {
	m.HandleFunc("POST /api/v1/devices", func(w http.ResponseWriter, r *http.Request) {
		if deviceID(r) != "" {
			fail(w, http.StatusForbidden)
			return
		}
		var input struct {
			Label string `json:"label"`
		}
		if !decode(w, r, &input, 4096) {
			return
		}
		label := strings.TrimSpace(input.Label)
		if label == "" || len(label) > 128 {
			fail(w, http.StatusBadRequest)
			return
		}
		var buf [48]byte
		if _, err := rand.Read(buf[:]); err != nil {
			fail(w, http.StatusInternalServerError)
			return
		}
		id, token := "dev_"+hex.EncodeToString(buf[:16]), hex.EncodeToString(buf[16:])
		_, err := s.db.ExecContext(r.Context(), `INSERT INTO devices(device_id,label,token_hash,created_at) VALUES(?,?,?,?)`, id, label, tokenHash(token), time.Now().UnixMilli())
		if err != nil {
			fail(w, http.StatusInternalServerError)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		respond(w, http.StatusCreated, map[string]string{"device_id": id, "device_token": token})
	})
	m.HandleFunc("DELETE /api/v1/devices/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if self := deviceID(r); self != "" && self != id {
			fail(w, http.StatusForbidden)
			return
		}
		result, err := s.db.ExecContext(r.Context(), `UPDATE devices SET revoked_at=COALESCE(revoked_at,?) WHERE device_id=?`, time.Now().UnixMilli(), id)
		if err != nil {
			fail(w, http.StatusInternalServerError)
			return
		}
		if n, err := result.RowsAffected(); err != nil {
			fail(w, http.StatusInternalServerError)
		} else if n == 0 {
			fail(w, http.StatusNotFound)
		} else {
			w.WriteHeader(http.StatusNoContent)
		}
	})
}
