package config

import (
	"crypto/sha256"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/joho/godotenv"
)

type SeverConfig struct {
	Port        string
	Env         string
	DatabaseURL string
}

type MCPConfig struct {
	DatabaseURL      string              // MCP_DATABASE_URL (mcp_readonly role!)
	ClientTokens     map[string][32]byte // client name -> sha256(token)
	StatementTimeout time.Duration       // MCP_STATEMENT_TIMEOUT, default 5s
	MaxRows          int                 // MCP_MAX_ROWS, default 200
	MaxCellBytes     int                 // MCP_MAX_CELL_BYTES, default 2000
	MaxQueryBytes    int                 // MCP_MAX_QUERY_BYTES, default 10000
	MaxConns         int32               // MCP_MAX_CONNS, default 5
	RatePerMinute    float64             // MCP_RATE_PER_MIN, default 60
	RateBurst        int                 // MCP_RATE_BURST, default 10
	AllowedSchemas   []string            // MCP_ALLOWED_SCHEMAS, default "public"
	ExtraRedact      []string            // MCP_REDACT_EXTRA, comma-separated regex parts
	AuditLogFile     string              // MCP_AUDIT_LOG_FILE, default "mcp-audit.log"
	OAuthIssuer      string
	OAuthScope       string
	OAuthAudience    string
	OAuthJWKSURL     string
}

func MustLoadConfig() (SeverConfig, MCPConfig) {
	godotenv.Load()
	serverCfg := SeverConfig{
		Port:        envStr("PORT", "8080"),
		Env:         envStr("ENV", "development"),
		DatabaseURL: os.Getenv("DATABASE_URL"),
	}
	mcpCfg := MCPConfig{
		DatabaseURL:      os.Getenv("MCP_DATABASE_URL"),
		StatementTimeout: envDuration("MCP_STATEMENT_TIMEOUT", 5*time.Second),
		OAuthIssuer:      envStr("OAUTH_ISSUER", ""),
		OAuthJWKSURL:     envStr("OAUTH_JWKS_URL", ""),
		OAuthAudience:    envStr("OAUTH_AUDIENCE", ""),
		OAuthScope:       envStr("OAUTH_SCOPE", "mcp:tools"),
		MaxRows:          envInt("MCP_MAX_ROWS", 200),
		MaxCellBytes:     envInt("MCP_MAX_CELL_BYTES", 2000),
		MaxQueryBytes:    envInt("MCP_MAX_QUERY_BYTES", 10_000),
		MaxConns:         int32(envInt("MCP_MAX_CONNS", 5)),
		RatePerMinute:    envFloat("MCP_RATE_PER_MIN", 60),
		RateBurst:        envInt("MCP_RATE_BURST", 10),
		AllowedSchemas:   envList("MCP_ALLOWED_SCHEMAS", "public"),
		ExtraRedact:      envList("MCP_REDACT_EXTRA", ""),
		AuditLogFile:     envStr("MCP_AUDIT_LOG_FILE", "mcp-audit.log"),
		ClientTokens:     map[string][32]byte{},
	}

	if serverCfg.DatabaseURL == "" {
		panic("DATABASE_URL is required")
	}

	if mcpCfg.DatabaseURL == "" {
		panic("MCP_DATABASE_URL is required (use the mcp_readonly role, NOT the app's main user)")
	}

	for _, pair := range envList("MCP_CLIENT_TOKENS", "") {
		name, tok, ok := strings.Cut(pair, ":")
		name, tok = strings.TrimSpace(name), strings.TrimSpace(tok)
		if !ok || name == "" {
			panic("MCP_CLIENT_TOKENS: bad entry, want name:token")
		}
		if len(tok) < 32 {
			panic("MCP_CLIENT_TOKENS: token is too short (min 32 chars)")
		}
		mcpCfg.ClientTokens[name] = sha256.Sum256([]byte(tok))
	}
	if len(mcpCfg.ClientTokens) == 0 && mcpCfg.OAuthIssuer == "" {
		panic("set OAUTH_ISSUER (OAuth) or MCP_CLIENT_TOKENS: the MCP endpoint never runs without auth")
	}
	if mcpCfg.OAuthIssuer != "" && mcpCfg.OAuthAudience == "" {
		panic("OAUTH_AUDIENCE is required with OAUTH_ISSUER (your MCP server URL)")
	}
	if mcpCfg.MaxRows < 1 || mcpCfg.MaxRows > 10_000 {
		panic("MCP_MAX_ROWS must be between 1 and 10000")
	}
	if mcpCfg.StatementTimeout <= 0 || mcpCfg.StatementTimeout > time.Minute {
		panic("MCP_STATEMENT_TIMEOUT must be between 1ms and 1m")
	}
	for _, s := range mcpCfg.AllowedSchemas {
		if !validIdent(s) {
			panic("MCP_ALLOWED_SCHEMAS: invalid schema name")
		}
	}

	return serverCfg, mcpCfg
}

func validIdent(s string) bool {
	if s == "" || len(s) > 63 {
		return false
	}
	for i, r := range s {
		if !(r == '_' || (r >= 'a' && r <= 'z') || (i > 0 && r >= '0' && r <= '9')) {
			return false
		}
	}
	return true
}

func envStr(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func envInt(k string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(k)); err == nil {
		return v
	}
	return def
}

func envFloat(k string, def float64) float64 {
	if v, err := strconv.ParseFloat(os.Getenv(k), 64); err == nil {
		return v
	}
	return def
}

func envDuration(k string, def time.Duration) time.Duration {
	if v, err := time.ParseDuration(os.Getenv(k)); err == nil {
		return v
	}
	return def
}

func envList(k, def string) []string {
	var out []string
	for _, p := range strings.Split(envStr(k, def), ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
