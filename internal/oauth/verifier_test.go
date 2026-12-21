package oauth

import (
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testIssuer   = "https://kc.example.com/realms/mcp"
	testAudience = "https://mcp.example.com/mcp"
)

type env struct {
	t        *testing.T
	key      *rsa.PrivateKey
	kid      string
	srv      *httptest.Server
	v        *Verifier
	clock    time.Time
	hits     atomic.Int64
	status   atomic.Int64
	extraKey atomic.Pointer[rsa.PrivateKey] // rotation: JWKS me doosri key
	extraKid string
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func jwkOf(kid string, k *rsa.PublicKey, use, alg string) map[string]any {
	e := []byte{byte(k.E >> 16), byte(k.E >> 8), byte(k.E)}
	for len(e) > 1 && e[0] == 0 {
		e = e[1:]
	}
	return map[string]any{"kty": "RSA", "kid": kid, "use": use, "alg": alg, "n": b64(k.N.Bytes()), "e": b64(e)}
}

func newEnv(t *testing.T) *env {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, key: key, kid: "key-1", extraKid: "key-2", clock: time.Unix(1_800_000_000, 0)}
	e.status.Store(200)

	// Keycloak jaisa JWKS: ek RS256 signing key + ek RSA-OAEP "enc" key (skip honi chahiye).
	encKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	e.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.hits.Add(1)
		if s := int(e.status.Load()); s != 200 {
			http.Error(w, "down", s)
			return
		}
		keys := []map[string]any{
			jwkOf("enc-1", &encKey.PublicKey, "enc", "RSA-OAEP"),
			jwkOf(e.kid, &key.PublicKey, "sig", "RS256"),
		}
		if k2 := e.extraKey.Load(); k2 != nil {
			keys = append(keys, jwkOf(e.extraKid, &k2.PublicKey, "sig", "RS256"))
		}
		json.NewEncoder(w).Encode(map[string]any{"keys": keys})
	}))
	t.Cleanup(e.srv.Close)

	e.v, err = New(Config{Issuer: testIssuer, JWKSURL: e.srv.URL, Audience: testAudience})
	if err != nil {
		t.Fatal(err)
	}
	e.v.now = func() time.Time { return e.clock }
	return e
}

// mint signs a token. mutate se header/claims badal sakte ho.
func (e *env) mint(mutate func(h, c map[string]any), signWith *rsa.PrivateKey) string {
	e.t.Helper()
	h := map[string]any{"alg": "RS256", "typ": "JWT", "kid": e.kid}
	c := map[string]any{
		"iss": testIssuer, "aud": []string{"account", testAudience}, "sub": "user-123",
		"exp": e.clock.Add(5 * time.Minute).Unix(), "scope": "openid mcp:tools",
		"preferred_username": "ash", "azp": "claude-desktop",
	}
	if mutate != nil {
		mutate(h, c)
	}
	hb, _ := json.Marshal(h)
	cb, _ := json.Marshal(c)
	signing := b64(hb) + "." + b64(cb)
	var sig []byte
	switch h["alg"] {
	case "RS256":
		if signWith == nil {
			signWith = e.key
		}
		d := sha256.Sum256([]byte(signing))
		sig, _ = rsa.SignPKCS1v15(rand.Reader, signWith, crypto.SHA256, d[:])
	case "HS256":
		m := hmac.New(sha256.New, e.key.PublicKey.N.Bytes()) // classic alg-confusion attempt
		m.Write([]byte(signing))
		sig = m.Sum(nil)
	default: // none, RS384...
		sig = []byte("x")
	}
	return signing + "." + b64(sig)
}

func (e *env) verify(tok string) (*Claims, error) {
	return e.v.Verify(context.Background(), tok)
}

func TestValidToken(t *testing.T) {
	e := newEnv(t)
	c, err := e.verify(e.mint(nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	if c.Subject != "user-123" || c.Username != "ash" || c.ClientID != "claude-desktop" ||
		!c.HasScope("mcp:tools") || c.HasScope("admin") || len(c.Scopes) != 2 {
		t.Fatalf("claims: %+v", c)
	}
}

func TestAudienceAsPlainString(t *testing.T) {
	e := newEnv(t)
	if _, err := e.verify(e.mint(func(h, c map[string]any) { c["aud"] = testAudience }, nil)); err != nil {
		t.Fatal(err)
	}
}

func TestRejects(t *testing.T) {
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	cases := []struct {
		name   string
		mutate func(h, c map[string]any)
		key    *rsa.PrivateKey
	}{
		{"wrong issuer", func(h, c map[string]any) { c["iss"] = "https://evil.example/realms/mcp" }, nil},
		{"wrong audience", func(h, c map[string]any) { c["aud"] = []string{"account", "https://other.example/mcp"} }, nil},
		{"no audience", func(h, c map[string]any) { delete(c, "aud") }, nil},
		{"expired beyond leeway", func(h, c map[string]any) { c["exp"] = e0().Add(-2 * time.Minute).Unix() }, nil},
		{"missing exp", func(h, c map[string]any) { delete(c, "exp") }, nil},
		{"not yet valid", func(h, c map[string]any) { c["nbf"] = e0().Add(10 * time.Minute).Unix() }, nil},
		{"missing sub", func(h, c map[string]any) { delete(c, "sub") }, nil},
		{"alg none", func(h, c map[string]any) { h["alg"] = "none" }, nil},
		{"alg HS256 confusion", func(h, c map[string]any) { h["alg"] = "HS256" }, nil},
		{"alg RS384", func(h, c map[string]any) { h["alg"] = "RS384" }, nil},
		{"missing kid", func(h, c map[string]any) { delete(h, "kid") }, nil},
		{"unknown kid", func(h, c map[string]any) { h["kid"] = "nope" }, nil},
		{"enc key kid (not a signing key)", func(h, c map[string]any) { h["kid"] = "enc-1" }, nil},
		{"signed by someone else", nil, other},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			_, err := e.verify(e.mint(tc.mutate, tc.key))
			if !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("want ErrInvalidToken, got %v", err)
			}
		})
	}
}

// e0 = newEnv ka fixed clock (cases table me env se pehle chahiye).
func e0() time.Time { return time.Unix(1_800_000_000, 0) }

func TestLeewayAllowsSmallSkew(t *testing.T) {
	e := newEnv(t)
	tok := e.mint(func(h, c map[string]any) { c["exp"] = e.clock.Add(-10 * time.Second).Unix() }, nil)
	if _, err := e.verify(tok); err != nil {
		t.Fatalf("10s past exp is within 30s leeway: %v", err)
	}
}

func TestTamperedPayload(t *testing.T) {
	e := newEnv(t)
	parts := strings.Split(e.mint(nil, nil), ".")
	evil, _ := json.Marshal(map[string]any{"iss": testIssuer, "aud": testAudience, "sub": "admin",
		"exp": e.clock.Add(time.Hour).Unix(), "scope": "mcp:tools"})
	if _, err := e.verify(parts[0] + "." + b64(evil) + "." + parts[2]); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("tampered payload must fail, got %v", err)
	}
}

func TestGarbage(t *testing.T) {
	e := newEnv(t)
	for _, tok := range []string{"", "abc", "a.b", "a.b.c", "..", "a.b.c.d", strings.Repeat("x", maxTokenBytes+1), "e30.e30.e30"} {
		if _, err := e.verify(tok); !errors.Is(err, ErrInvalidToken) {
			t.Errorf("%.20q: want ErrInvalidToken, got %v", tok, err)
		}
	}
}

func TestKeyRotationAndRefreshRateLimit(t *testing.T) {
	e := newEnv(t)
	if _, err := e.verify(e.mint(nil, nil)); err != nil {
		t.Fatal(err)
	}
	if e.hits.Load() != 1 {
		t.Fatalf("want 1 JWKS fetch, got %d", e.hits.Load())
	}

	// Attacker random kid bhejta rahe: 30s me JWKS pe 1 se zyada hit nahi.
	for i := 0; i < 50; i++ {
		e.verify(e.mint(func(h, c map[string]any) { h["kid"] = "junk" }, nil))
	}
	if e.hits.Load() > 2 {
		t.Fatalf("unknown-kid spam caused %d JWKS fetches", e.hits.Load())
	}

	// Keycloak ne nayi key rotate ki.
	k2, _ := rsa.GenerateKey(rand.Reader, 2048)
	e.extraKey.Store(k2)
	e.clock = e.clock.Add(time.Minute) // refresh window khul gaya
	tok := e.mint(func(h, c map[string]any) {
		h["kid"] = e.extraKid
		c["exp"] = e.clock.Add(5 * time.Minute).Unix()
	}, k2)
	if _, err := e.verify(tok); err != nil {
		t.Fatalf("rotated key should be picked up: %v", err)
	}
}

func TestKeycloakDownKeepsServingKnownKeys(t *testing.T) {
	e := newEnv(t)
	if _, err := e.verify(e.mint(nil, nil)); err != nil {
		t.Fatal(err)
	}
	e.status.Store(500)
	e.clock = e.clock.Add(11 * time.Minute) // cache stale, refetch fail hoga
	tok := e.mint(nil, nil)
	if _, err := e.verify(tok); err != nil {
		t.Fatalf("known key must keep working while IdP is down: %v", err)
	}
	if _, err := e.verify(e.mint(func(h, c map[string]any) { h["kid"] = "other" }, nil)); !errors.Is(err, ErrInvalidToken) {
		t.Fatal("unknown kid still rejected")
	}
}

func TestFirstFetchFailureRejects(t *testing.T) {
	e := newEnv(t)
	e.status.Store(500)
	if _, err := e.verify(e.mint(nil, nil)); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("no keys + IdP down must reject, got %v", err)
	}
}

func TestNewValidation(t *testing.T) {
	if _, err := New(Config{Audience: "x"}); err == nil {
		t.Error("issuer required")
	}
	if _, err := New(Config{Issuer: "x"}); err == nil {
		t.Error("audience required")
	}
	v, _ := New(Config{Issuer: "https://kc/realms/r/", Audience: "a"})
	if v.cfg.JWKSURL != "https://kc/realms/r/protocol/openid-connect/certs" {
		t.Errorf("default jwks url: %s", v.cfg.JWKSURL)
	}
}

func TestMetadataHandler(t *testing.T) {
	h := MetadataHandler(Metadata{
		Resource:             testAudience,
		AuthorizationServers: []string{testIssuer},
		ScopesSupported:      []string{"mcp:tools"},
	})
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("GET", "/.well-known/oauth-protected-resource", nil))
	if rr.Code != 200 || rr.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("status=%d ct=%s", rr.Code, rr.Header().Get("Content-Type"))
	}
	var got map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["resource"] != testAudience || got["authorization_servers"].([]any)[0] != testIssuer ||
		got["bearer_methods_supported"].([]any)[0] != "header" {
		t.Fatalf("metadata: %v", got)
	}

	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("OPTIONS", "/", nil))
	if rr.Code != 204 {
		t.Errorf("OPTIONS: %d", rr.Code)
	}
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("POST", "/", nil))
	if rr.Code != 405 {
		t.Errorf("POST: %d", rr.Code)
	}
}

func FuzzVerifyNeverPanics(f *testing.F) {
	for _, s := range []string{"", "a.b.c", "e30.e30.e30", "....", "eyJhbGciOiJSUzI1NiIsImtpZCI6ImtleS0xIn0.e30.AAAA"} {
		f.Add(s)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "x", 500) }))
	defer srv.Close()
	v, _ := New(Config{Issuer: testIssuer, JWKSURL: srv.URL, Audience: testAudience})
	f.Fuzz(func(t *testing.T, s string) {
		_, _ = v.Verify(context.Background(), s)
	})
}
