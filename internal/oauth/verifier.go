// Package oauth verifies OAuth 2.1 access tokens (JWT, RS256) issued by Keycloak
// and serves the RFC 9728 Protected Resource Metadata document.
//
// Sirf standard library: koi third-party dependency nahi.
// Strict by design:
//   - sirf RS256 (alg "none", HS256, RS384... sab reject: algorithm-confusion nahi)
//   - signature, iss, aud, exp (required), nbf check hote hain
//   - aud me MCP server ka apna URL hona chahiye (token passthrough roka jaata hai)
//   - JWKS cache hota hai; unknown kid pe refetch rate-limited hai (30s)
package oauth

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

// ErrInvalidToken wraps every verification failure. Reason sirf server log ke liye
// hai, client ko kabhi nahi bhejna.
var ErrInvalidToken = errors.New("invalid token")

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidToken, fmt.Sprintf(format, args...))
}

const (
	maxTokenBytes = 16 << 10
	maxJWKSBytes  = 1 << 20
	keyTTL        = 10 * time.Minute
	minRefresh    = 30 * time.Second
	minRSABits    = 2048
)

type Config struct {
	// Issuer = token ke "iss" se exactly match hona chahiye.
	// Keycloak: https://<host>/realms/<realm>
	Issuer string
	// JWKSURL optional. Default: Issuer + /protocol/openid-connect/certs
	// (Keycloak internal URL alag ho to yaha do.)
	JWKSURL string
	// Audience = tere MCP server ka canonical URL, jaise https://host/mcp
	Audience string
	// Leeway clock skew ke liye (default 30s).
	Leeway     time.Duration
	HTTPClient *http.Client
}

type Claims struct {
	Subject   string
	Username  string // preferred_username (Keycloak)
	ClientID  string // azp
	Scopes    []string
	ExpiresAt time.Time
}

func (c *Claims) HasScope(s string) bool {
	for _, x := range c.Scopes {
		if x == s {
			return true
		}
	}
	return false
}

type Verifier struct {
	cfg Config
	now func() time.Time // tests me override

	mu          sync.Mutex
	keys        map[string]*rsa.PublicKey
	fetched     time.Time
	lastAttempt time.Time
}

func New(cfg Config) (*Verifier, error) {
	if cfg.Issuer == "" {
		return nil, errors.New("oauth: Issuer is required")
	}
	if cfg.Audience == "" {
		return nil, errors.New("oauth: Audience is required (your MCP server URL)")
	}
	if cfg.JWKSURL == "" {
		cfg.JWKSURL = strings.TrimRight(cfg.Issuer, "/") + "/protocol/openid-connect/certs"
	}
	if cfg.Leeway <= 0 {
		cfg.Leeway = 30 * time.Second
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 5 * time.Second}
	}
	return &Verifier{cfg: cfg, now: time.Now, keys: map[string]*rsa.PublicKey{}}, nil
}

type header struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
}

// audience JSON me string ya []string dono ho sakta hai.
type audience []string

func (a *audience) UnmarshalJSON(b []byte) error {
	var one string
	if err := json.Unmarshal(b, &one); err == nil {
		*a = audience{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*a = many
	return nil
}

type rawClaims struct {
	Iss      string   `json:"iss"`
	Sub      string   `json:"sub"`
	Aud      audience `json:"aud"`
	Exp      *float64 `json:"exp"`
	Nbf      *float64 `json:"nbf"`
	Scope    string   `json:"scope"`
	Azp      string   `json:"azp"`
	Username string   `json:"preferred_username"`
}

// Verify checks raw (the token without "Bearer ").
func (v *Verifier) Verify(ctx context.Context, raw string) (*Claims, error) {
	if raw == "" || len(raw) > maxTokenBytes {
		return nil, invalid("bad token length")
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, invalid("not a JWT")
	}

	var h header
	if err := decodePart(parts[0], &h); err != nil {
		return nil, invalid("bad header")
	}
	if h.Alg != "RS256" { // allowlist: none/HS256/RS384/ES256 sab yahin rukte hain
		return nil, invalid("alg %q not allowed", h.Alg)
	}
	if h.Kid == "" {
		return nil, invalid("missing kid")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) == 0 {
		return nil, invalid("bad signature encoding")
	}

	key, err := v.key(ctx, h.Kid)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], sig); err != nil {
		return nil, invalid("signature mismatch")
	}

	var c rawClaims
	if err := decodePart(parts[1], &c); err != nil {
		return nil, invalid("bad claims")
	}
	now := v.now()
	if c.Iss != v.cfg.Issuer {
		return nil, invalid("issuer %q not trusted", c.Iss)
	}
	if !contains(c.Aud, v.cfg.Audience) {
		return nil, invalid("audience %v does not include %q", []string(c.Aud), v.cfg.Audience)
	}
	if c.Exp == nil {
		return nil, invalid("exp is required")
	}
	exp := time.Unix(int64(*c.Exp), 0)
	if now.After(exp.Add(v.cfg.Leeway)) {
		return nil, invalid("token expired")
	}
	if c.Nbf != nil && now.Before(time.Unix(int64(*c.Nbf), 0).Add(-v.cfg.Leeway)) {
		return nil, invalid("token not valid yet")
	}
	if c.Sub == "" {
		return nil, invalid("missing sub")
	}

	return &Claims{
		Subject:   c.Sub,
		Username:  c.Username,
		ClientID:  c.Azp,
		Scopes:    strings.Fields(c.Scope),
		ExpiresAt: exp,
	}, nil
}

func decodePart(part string, out any) error {
	b, err := base64.RawURLEncoding.DecodeString(part)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// key returns the public key for kid. JWKS cache me nahi mila (ya cache purana hai)
// to refetch karta hai, lekin 30 second me ek se zyada baar nahi: attacker
// random kid bhej ke Keycloak pe load nahi daal sakta.
func (v *Verifier) key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	now := v.now()
	stale := now.Sub(v.fetched) > keyTTL
	if k, ok := v.keys[kid]; ok && !stale {
		return k, nil
	}
	if now.Sub(v.lastAttempt) >= minRefresh {
		v.lastAttempt = now
		if err := v.refresh(ctx); err != nil {
			// Keycloak down: jo key pehle se pata hai wo chalti rahe (availability).
			if k, ok := v.keys[kid]; ok {
				return k, nil
			}
			return nil, invalid("jwks unavailable: %v", err)
		}
		v.fetched = now
	}
	if k, ok := v.keys[kid]; ok {
		return k, nil
	}
	return nil, invalid("unknown kid")
}

type jwk struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	N   string `json:"n"`
	E   string `json:"e"`
}

func (v *Verifier) refresh(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.cfg.JWKSURL, nil)
	if err != nil {
		return err
	}
	resp, err := v.cfg.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("jwks status %d", resp.StatusCode)
	}
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxJWKSBytes)).Decode(&set); err != nil {
		return err
	}

	keys := make(map[string]*rsa.PublicKey, len(set.Keys))
	for _, k := range set.Keys {
		// Keycloak ek RSA-OAEP "enc" key bhi deta hai: sirf signing RS256 keys lo.
		if k.Kty != "RSA" || k.Kid == "" {
			continue
		}
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		if k.Alg != "" && k.Alg != "RS256" {
			continue
		}
		pub, err := parseRSA(k.N, k.E)
		if err != nil {
			continue
		}
		keys[k.Kid] = pub
	}
	if len(keys) == 0 {
		return errors.New("jwks has no usable RS256 keys")
	}
	v.keys = keys
	return nil
}

func parseRSA(n, e string) (*rsa.PublicKey, error) {
	nb, err := base64.RawURLEncoding.DecodeString(n)
	if err != nil {
		return nil, err
	}
	eb, err := base64.RawURLEncoding.DecodeString(e)
	if err != nil || len(eb) == 0 || len(eb) > 4 {
		return nil, errors.New("bad exponent")
	}
	mod := new(big.Int).SetBytes(nb)
	if mod.BitLen() < minRSABits {
		return nil, errors.New("rsa key too small")
	}
	exp := int(new(big.Int).SetBytes(eb).Int64())
	if exp < 3 || exp%2 == 0 {
		return nil, errors.New("bad exponent")
	}
	return &rsa.PublicKey{N: mod, E: exp}, nil
}
