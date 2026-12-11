package safeout

import (
	"encoding/hex"
	"fmt"
	"regexp"
	"time"
	"unicode/utf8"
)

const Redacted = "[REDACTED]"

var DefaultSensitive = []string{
	`pass(word|wd)?`, `secret`, `token`, `api_?key`, `private_?key`, `salt`,
	`otp`, `pin`, `cvv`, `card_?number`, `ssn`, `aadhaar`, `pan_?(no|number)?`,
	`session`, `credential`, `auth`,
}

type Redactor struct {
	re *regexp.Regexp
}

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

type Limits struct {
	MaxCellBytes int
}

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
		s := `\x` + hex.EncodeToString(x)
		return truncate(s, lim.MaxCellBytes)
	case [16]byte:
		return fmt.Sprintf("%x-%x-%x-%x-%x", x[0:4], x[4:6], x[6:8], x[8:10], x[10:16])
	case time.Time:
		return x.Format(time.RFC3339Nano)
	case bool, int, int8, int16, int32, int64, uint8, uint16, uint32, uint64, float32, float64:
		return x
	case map[string]any:
		return truncateJSON(x, lim)
	case []any:
		return truncateJSON(x, lim)
	case fmt.Stringer:
		return truncate(x.String(), lim.MaxCellBytes)
	default:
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
