// Package safeout makes query results safe and compact before they go to the LLM:
//   - sensitive columns (password, token, secret, ...) redact
//   - lambi values truncate
//   - Postgres-specific Go types ko JSON-friendly values me convert
package safeout

import (
	"encoding/hex"
	"fmt"
	"regexp"
	"time"
	"unicode/utf8"
)

const Redacted = "[REDACTED]"

// DefaultSensitive column names jinki values kabhi LLM ko nahi jaani chahiye.
// Config se aur patterns add kar sakte ho.
var DefaultSensitive = []string{
	`pass(word|wd)?`, `secret`, `token`, `api_?key`, `private_?key`, `salt`,
	`otp`, `pin`, `cvv`, `card_?number`, `ssn`, `aadhaar`, `pan_?(no|number)?`,
	`session`, `credential`, `auth`,
}

type Redactor struct {
	re *regexp.Regexp
}

// NewRedactor builds one case-insensitive regex. Pattern column name ke
// kisi bhi "word part" se match hota hai: user_password, apiKey, reset_token.
func NewRedactor(patterns []string) (*Redactor, error) {
	if len(patterns) == 0 {
		return &Redactor{}, nil
	}
	expr := `(?i)(^|_|\b)(`
	for i, p := range patterns {
		if i > 0 {
			expr += "|"
		}
		expr += p
	}
	// (?-i:...) = camelCase boundary (apiKeyHash) case-sensitive rehna chahiye
	expr += `)(s)?($|_|\b|(?-i:[A-Z0-9]))`
	re, err := regexp.Compile(expr)
	if err != nil {
		return nil, err
	}
	return &Redactor{re: re}, nil
}

func (r *Redactor) IsSensitive(column string) bool {
	return r.re != nil && r.re.MatchString(snake(column))
}

// snake: userPassword -> user_Password, taaki camelCase columns bhi pakde jaayein.
func snake(s string) string {
	out := make([]byte, 0, len(s)+4)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if i > 0 && c >= 'A' && c <= 'Z' && s[i-1] >= 'a' && s[i-1] <= 'z' {
			out = append(out, '_')
		}
		out = append(out, c)
	}
	return string(out)
}

// Limits for a single result set.
type Limits struct {
	MaxCellBytes int // ek cell ki max size (default 2000)
}

// Value converts a pgx-decoded value into something safe to JSON-encode.
func Value(v any, lim Limits) any {
	if lim.MaxCellBytes <= 0 {
		lim.MaxCellBytes = 2000
	}
	switch x := v.(type) {
	case nil:
		return nil
	case string:
		return truncate(x, lim.MaxCellBytes)
	case []byte:
		// bytea: hex me, aur truncate
		s := `\x` + hex.EncodeToString(x)
		return truncate(s, lim.MaxCellBytes)
	case [16]byte: // uuid
		return fmt.Sprintf("%x-%x-%x-%x-%x", x[0:4], x[4:6], x[6:8], x[8:10], x[10:16])
	case time.Time:
		return x.Format(time.RFC3339Nano)
	case bool, int, int8, int16, int32, int64, uint8, uint16, uint32, uint64, float32, float64:
		return x
	case map[string]any: // json/jsonb
		return truncateJSON(x, lim)
	case []any: // arrays, json arrays
		return truncateJSON(x, lim)
	case fmt.Stringer:
		return truncate(x.String(), lim.MaxCellBytes)
	default:
		// pgtype.Numeric etc. apna MarshalJSON rakhte hain, unko as-is jaane do.
		return x
	}
}

func truncateJSON(v any, lim Limits) any {
	s := fmt.Sprintf("%v", v)
	if len(s) <= lim.MaxCellBytes {
		return v
	}
	return truncate(s, lim.MaxCellBytes)
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + fmt.Sprintf("…[truncated %d bytes]", len(s)-cut)
}
