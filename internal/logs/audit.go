package logs

import (
	"context"
	"log/slog"
	"time"
)

const (
	OutcomeOK          = "ok"
	OutcomeRejected    = "rejected"
	OutcomeDenied      = "denied"
	OutcomeTimeout     = "timeout"
	OutcomeError       = "error"
	OutcomeRateLimited = "rate_limited"
)

type Event struct {
	Client      string
	Tool        string
	SQL         string
	Fingerprint string
	Outcome     string
	Reason      string
	Detail      string
	Rows        int
	Truncated   bool
	Redacted    []string
	Duration    time.Duration
}

type Recorder struct {
	log *slog.Logger
}

func NewRecorder(log *slog.Logger) *Recorder { return &Recorder{log: log} }

const maxLoggedSQL = 4000

func (r *Recorder) Record(ctx context.Context, e Event) {
	sql := e.SQL
	if len(sql) > maxLoggedSQL {
		sql = sql[:maxLoggedSQL] + "…"
	}
	level := slog.LevelInfo
	switch e.Outcome {
	case OutcomeRejected, OutcomeDenied:
		level = slog.LevelWarn
	case OutcomeError, OutcomeTimeout:
		level = slog.LevelError
	}
	r.log.LogAttrs(ctx, level, "mcp_tool_call",
		slog.String("client", e.Client),
		slog.String("tool", e.Tool),
		slog.String("outcome", e.Outcome),
		slog.String("reason", e.Reason),
		slog.String("detail", e.Detail),
		slog.String("fingerprint", e.Fingerprint),
		slog.String("sql", sql),
		slog.Int("rows", e.Rows),
		slog.Bool("truncated", e.Truncated),
		slog.Any("redacted_columns", e.Redacted),
		slog.Int64("duration_ms", e.Duration.Milliseconds()),
	)
}
