package mcp

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const maxBodyBytes = 64 << 10

func (s *Server) Handler() http.Handler {
	mcpHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s.mcp }, nil)

	var h http.Handler = mcpHandler
	h = s.rateLimit(h)
	h = auth.RequireBearerToken(s.verifyToken, nil)(h)
	h = limitBody(h)
	h = s.accessLog(h)
	return h
}

func (s *Server) verifyToken(_ context.Context, token string, _ *http.Request) (*auth.TokenInfo, error) {
	sum := sha256.Sum256([]byte(token))
	matched := ""
	for name, want := range s.cfg.ClientTokens {
		if subtle.ConstantTimeCompare(sum[:], want[:]) == 1 {
			matched = name
		}
	}
	if matched == "" {
		s.log.Warn("mcp authentication failed")
		return nil, auth.ErrInvalidToken
	}
	return &auth.TokenInfo{
		UserID:     matched,
		Expiration: time.Now().Add(time.Hour),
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
