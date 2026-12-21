package mcp_server

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const maxBodyBytes = 64 << 10

func (s *Server) Handler() http.Handler {
	mcpHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s.mcp }, &mcp.StreamableHTTPOptions{DisableLocalhostProtection: true})

	u, err := url.Parse(s.cfg.OAuthAudience)
	if err != nil || u.Scheme == "" || u.Host == "" {
		panic(err)
	}

	var h http.Handler = mcpHandler
	h = s.rateLimit(h)
	h = auth.RequireBearerToken(s.verifyToken, &auth.RequireBearerTokenOptions{
		ResourceMetadataURL: u.Scheme + "://" + u.Host + "/.well-known/oauth-protected-resource",
		Scopes:              []string{s.cfg.OAuthScope},
	})(h)
	h = limitBody(h)
	h = s.accessLog(h)
	return h
}

func (s *Server) verifyToken(ctx context.Context, token string, r *http.Request) (*auth.TokenInfo, error) {
	claims, err := s.oauth.Verify(ctx, token)
	if err != nil {
		s.log.Warn("mcp oauth token rejected", "reason", err.Error(), "remote", r.RemoteAddr)
		return nil, auth.ErrInvalidToken
	}
	user := claims.Username
	if user == "" {
		user = claims.Subject
	}
	return &auth.TokenInfo{
		UserID:     user,
		Scopes:     claims.Scopes,
		Expiration: claims.ExpiresAt,
		Extra:      map[string]any{"sub": claims.Subject, "azp": claims.ClientID},
	}, nil
}

func (s *Server) rateLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		client := "unknown"
		if ti := auth.TokenInfoFromContext(r.Context()); ti != nil {
			client = ti.UserID
		}
		if ok, wait := s.limiter.Allow(client); !ok {
			s.log.Warn("mcp rate limited", "client", client)
			w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
			http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func limitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		next.ServeHTTP(w, r)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *Server) accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})

		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		s.log.LogAttrs(r.Context(), slog.LevelInfo, "mcp_http",
			slog.String("method", r.Method),
			slog.Int("status", rec.status),
			slog.String("remote", r.RemoteAddr),
			slog.Int64("duration_ms", time.Since(start).Milliseconds()),
		)
	})
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }
