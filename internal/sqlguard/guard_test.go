package sqlguard

import (
	"errors"
	"strings"
	"testing"
)

func TestAllowed(t *testing.T) {
	ok := []string{
		"SELECT 1",
		"select * from users where id = 5;",
		"  SELECT name FROM users -- trailing comment",
		"WITH recent AS (SELECT * FROM orders WHERE created_at > now() - interval '7 days') SELECT count(*) FROM recent",
		"(SELECT 1) UNION ALL (SELECT 2)",
		"VALUES (1, 'a'), (2, 'b')",
		"TABLE products",
		"EXPLAIN SELECT * FROM users",
		"EXPLAIN (FORMAT JSON) SELECT * FROM users",
		// Dangerous words inside strings / comments / quoted idents are just data.
		"SELECT 'DROP TABLE users; DELETE FROM x' AS msg",
		"SELECT $$ ; delete from users $$",
		"SELECT $body$ insert $body$",
		"SELECT E'it\\'s ; drop' ",
		`SELECT "delete" FROM audit_events`,
		"SELECT /* update */ 1",
		"SELECT /* nested /* comment */ still comment; drop */ 1",
		"SELECT comment, start_date, status FROM tickets",
		"SELECT substring(name for 3) FROM users",
		"SELECT * FROM users WHERE name = 'O''Brien'",
		"SELECT naam FROM ग्राहक",
		"SELECT id FROM t WHERE x::text LIKE '%;%'",
	}
	for _, q := range ok {
		if _, err := Check(q, Options{}); err != nil {
			t.Errorf("expected allowed:\n  %s\n  got: %v", q, err)
		}
	}
}

func TestRejected(t *testing.T) {
	cases := []struct {
		sql  string
		code string
	}{
		{"", CodeEmpty},
		{"   -- just a comment", CodeEmpty},
		{";", CodeEmpty},
		{strings.Repeat("x", 10_001), CodeTooLong},

		{"DELETE FROM users", CodeNotReadOnly},
		{"UPDATE users SET admin = true", CodeNotReadOnly},
		{"DROP TABLE users", CodeNotReadOnly},
		{"SET ROLE postgres", CodeNotReadOnly},
		{"BEGIN", CodeNotReadOnly},
		{"COPY users TO '/tmp/x'", CodeNotReadOnly},
		{"DO $$ BEGIN PERFORM 1; END $$", CodeNotReadOnly},
		{"SHOW ALL", CodeNotReadOnly},
		{"CALL cleanup()", CodeNotReadOnly},

		{"SELECT 1; DROP TABLE users", CodeMultiStatement},
		{"SELECT 1;;", CodeMultiStatement},
		{"SELECT 1 /* x */ ; SELECT 2", CodeMultiStatement},

		{"WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d", CodeBlockedKeyword},
		{"WITH u AS (UPDATE users SET x=1 RETURNING id) SELECT 1", CodeBlockedKeyword},
		{"SELECT * INTO backup_users FROM users", CodeBlockedKeyword},
		{"EXPLAIN ANALYZE DELETE FROM users", CodeBlockedKeyword},
		{"EXPLAIN (ANALYZE, BUFFERS) SELECT 1", CodeBlockedKeyword},
		{"sElEcT 1 /**/ UnIoN select 2 into t", CodeBlockedKeyword},

		{"SELECT * FROM users FOR UPDATE", CodeLockingClause},
		{"SELECT * FROM users FOR NO KEY UPDATE", CodeLockingClause},
		{"SELECT * FROM users FOR SHARE", CodeLockingClause},

		{"SELECT pg_sleep(100)", CodeBlockedFunction},
		{"SELECT pg_catalog.pg_sleep(100)", CodeBlockedFunction},
		{`SELECT "pg_sleep"(100)`, CodeBlockedFunction},
		{"SELECT PG_SLEEP (100)", CodeBlockedFunction},
		{"SELECT pg_read_file('/etc/passwd')", CodeBlockedFunction},
		{"SELECT pg_ls_dir('.')", CodeBlockedFunction},
		{"SELECT lo_import('/etc/passwd')", CodeBlockedFunction},
		{"SELECT dblink('host=evil', 'select 1')", CodeBlockedFunction},
		{"SELECT set_config('role', 'postgres', false)", CodeBlockedFunction},
		{"SELECT query_to_xml('delete from users', true, true, '')", CodeBlockedFunction},
		{"SELECT pg_advisory_lock(1)", CodeBlockedFunction},
		{"SELECT pg_terminate_backend(123)", CodeBlockedFunction},

		{"SELECT * FROM pg_authid", CodeBlockedRelation},
		{"SELECT passwd FROM pg_catalog.pg_shadow", CodeBlockedRelation},
		{`SELECT * FROM "pg_authid"`, CodeBlockedRelation},
		{"SELECT query FROM pg_stat_activity", CodeBlockedRelation},

		{"SELECT 'unterminated", CodeSyntax},
		{"SELECT /* unterminated", CodeSyntax},
		{"SELECT $x$ never closed", CodeSyntax},
		{`SELECT "unterminated`, CodeSyntax},
		{"SELECT 1\x00; DROP TABLE x", CodeSyntax},
	}
	for _, c := range cases {
		_, err := Check(c.sql, Options{})
		var rej *RejectError
		if !errors.As(err, &rej) {
			t.Errorf("expected rejection %s for %q, got allowed", c.code, trunc(c.sql))
			continue
		}
		if rej.Code != c.code {
			t.Errorf("%q: want code %s, got %s (%s)", trunc(c.sql), c.code, rej.Code, rej.Detail)
		}
	}
}

func TestTrailingSemicolonStripped(t *testing.T) {
	c, err := Check("SELECT 1 ;  ", Options{})
	if err != nil {
		t.Fatal(err)
	}
	if c.SQL != "SELECT 1" || c.Kind != "select" {
		t.Fatalf("got %+v", c)
	}
}

func TestFingerprintIgnoresLiterals(t *testing.T) {
	a, _ := Check("SELECT * FROM users WHERE id = 5", Options{})
	b, _ := Check("select *   from users where id = 99", Options{})
	c, _ := Check("SELECT * FROM orders WHERE id = 5", Options{})
	if a.Fingerprint != b.Fingerprint {
		t.Error("same-shape queries should share a fingerprint")
	}
	if a.Fingerprint == c.Fingerprint {
		t.Error("different queries should differ")
	}
}

func FuzzCheckNeverPanics(f *testing.F) {
	for _, s := range []string{"SELECT 1", "$a$ $", "E'\\", "/* /* */", `"x""y"`, "U&'x'"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		_, _ = Check(s, Options{})
	})
}

func trunc(s string) string {
	if len(s) > 60 {
		return s[:60] + "..."
	}
	return s
}
