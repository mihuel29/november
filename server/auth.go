package main

import (
	"context"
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
	refreshing  bool
	refreshDone chan struct{}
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
	for {
		now := time.Now()
		if key := v.keys[kid]; key != nil && now.Before(v.expires) {
			v.mu.Unlock()
			return key, nil
		}
		if v.refreshing {
			ch := v.refreshDone
			v.mu.Unlock()
			select {
			case <-ch:
				v.mu.Lock()
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		// Coalesce concurrent misses and bound JWKS requests even on failure or invented kids.
		if now.Before(v.nextRefresh) {
			v.mu.Unlock()
			return nil, errors.New("no current Cloudflare signing key")
		}
		v.refreshing = true
		v.nextRefresh = now.Add(time.Minute)
		ch := make(chan struct{})
		v.refreshDone = ch
		v.mu.Unlock()

		keys := v.fetchKeys(context.WithoutCancel(ctx))

		v.mu.Lock()
		if len(keys) != 0 {
			v.keys, v.expires = keys, time.Now().Add(time.Hour)
		}
		v.refreshing = false
		close(ch)
		key := v.keys[kid]
		valid := key != nil && time.Now().Before(v.expires)
		v.mu.Unlock()
		if valid {
			return key, nil
		}
		return nil, errors.New("no current Cloudflare signing key")
	}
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

type deviceCredential struct {
	id, hash string
	pending  bool
}

func requestDevice(r *http.Request) deviceCredential {
	device, _ := r.Context().Value(deviceContextKey{}).(deviceCredential)
	return device
}

func deviceID(r *http.Request) string {
	return requestDevice(r).id
}

func tokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// A pre-pairing-protocol server ignores expires_at. It must not recognize a
// pending QR credential as an active token if the installation is downgraded.
func pendingTokenHash(token string) string {
	return tokenHash("november-pending:" + token)
}

// The personal vault has few devices. Compare every eligible digest rather
// than relying on SQLite's variable-time string comparison.
func (s *server) matchDevice(ctx context.Context, token string) (deviceCredential, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT device_id,token_hash,expires_at IS NOT NULL
		FROM devices WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > `+deviceNowMS+`)`)
	if err != nil {
		return deviceCredential{}, err
	}
	defer rows.Close()
	active, pending := []byte(tokenHash(token)), []byte(pendingTokenHash(token))
	var match deviceCredential
	for rows.Next() {
		var device deviceCredential
		if err := rows.Scan(&device.id, &device.hash, &device.pending); err != nil {
			return deviceCredential{}, err
		}
		digest := active
		if device.pending {
			digest = pending
		}
		if subtle.ConstantTimeCompare(digest, []byte(device.hash)) == 1 {
			match = device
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
			device, err := s.matchDevice(r.Context(), token)
			if err != nil {
				fail(w, http.StatusInternalServerError)
				return
			}
			if device.id == "" {
				fail(w, http.StatusUnauthorized)
				return
			}
			if device.pending && !pendingAllowed(r, device.id) {
				fail(w, http.StatusForbidden)
				return
			}
			r = r.WithContext(context.WithValue(r.Context(), deviceContextKey{}, device))
		} else if !s.webAuthorized(r) {
			fail(w, http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}
