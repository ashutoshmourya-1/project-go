package safeout

import (
	"strings"
	"testing"
	"time"
)

func TestRedactor(t *testing.T) {
	r, err := NewRedactor(DefaultSensitive)
	if err != nil {
		t.Fatal(err)
	}
	sensitive := []string{"password", "user_password", "password_hash", "passwd", "API_KEY", "apiKey",
		"reset_token", "tokens", "client_secret", "aadhaar_no", "card_number", "otp", "session_id", "auth_header", "userPassword", "refreshTokenHash"}
	for _, c := range sensitive {
		if !r.IsSensitive(c) {
			t.Errorf("%s should be sensitive", c)
		}
	}
	safe := []string{"id", "name", "email", "created_at", "spinner", "passenger_count", "author", "opinion", "compass"}
	for _, c := range safe {
		if r.IsSensitive(c) {
			t.Errorf("%s should NOT be sensitive", c)
		}
	}
}

func TestValue(t *testing.T) {
	lim := Limits{MaxCellBytes: 10}
	if got := Value(strings.Repeat("a", 50), lim).(string); !strings.HasPrefix(got, "aaaaaaaaaa…[truncated 40") {
		t.Errorf("truncate: %q", got)
	}
	if got := Value("नमस्ते दुनिया", lim).(string); !strings.Contains(got, "truncated") {
		t.Errorf("utf8 truncate: %q", got)
	}
	u := [16]byte{0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0}
	if got := Value(u, lim); got != "12345678-9abc-def0-1234-56789abcdef0" {
		t.Errorf("uuid: %v", got)
	}
	if got := Value(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), Limits{}); got != "2026-01-02T03:04:05Z" {
		t.Errorf("time: %v", got)
	}
	if got := Value([]byte{0xde, 0xad}, Limits{}); got != `\xdead` {
		t.Errorf("bytea: %v", got)
	}
}
