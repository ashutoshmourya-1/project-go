// Package sqlguard decides whether an LLM-written SQL query may run.
//
// IMPORTANT: Ye guard security ki *ek* layer hai, akeli nahi. Asli suraksha
// Postgres ke read-only role + READ ONLY transaction se aati hai
// (migrations/001_mcp_readonly_role.sql dekho). Guard ka kaam hai galat
// queries ko DB tak pahuchne se pehle hi rok dena, saaf reason ke saath,
// aur har rejection ko monitor karna.
package sqlguard

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

// Reason codes metrics/audit labels me use hote hain, isliye fixed set hai.
const (
	CodeEmpty           = "empty"
	CodeTooLong         = "too_long"
	CodeSyntax          = "syntax"
	CodeMultiStatement  = "multi_statement"
	CodeNotReadOnly     = "not_read_only"
	CodeBlockedKeyword  = "blocked_keyword"
	CodeBlockedFunction = "blocked_function"
	CodeBlockedRelation = "blocked_relation"
	CodeLockingClause   = "locking_clause"
)

// RejectError explains why a query was refused. Message LLM ko wapas jaata hai
// taaki wo apni query sudhar sake.
type RejectError struct {
	Code   string
	Detail string
}

func (e *RejectError) Error() string { return fmt.Sprintf("query rejected (%s): %s", e.Code, e.Detail) }

func reject(code, format string, args ...any) *RejectError {
	return &RejectError{Code: code, Detail: fmt.Sprintf(format, args...)}
}

type Options struct {
	MaxQueryBytes int // default 10_000
}

type Checked struct {
	SQL         string // trailing semicolon hata ke
	Kind        string // select | with | values | table | explain
	Fingerprint string // stable hash for audit logs (SQL text metrics label me kabhi mat daalna)
}

// Statement kis keyword se shuru ho sakta hai.
var allowedStart = map[string]bool{
	"select": true, "with": true, "values": true, "table": true, "explain": true,
}

// Ye words query me kahin bhi aaye (string/comment/quoted ident ke bahar) to reject.
// Multi-statement pehle hi block hai, to yaha mainly wo cheezein hain jo
// SELECT/WITH ke andar ghus sakti hain:
//   - data-modifying CTE:  WITH x AS (DELETE ... RETURNING *) SELECT ...
//   - SELECT ... INTO new_table
//   - EXPLAIN ANALYZE (query ko actually execute karta hai)
//
// Baaki DDL words defense-in-depth ke liye hain. Common column names
// (comment, start, lock, ...) jaan-boojh ke list me nahi hain.
var blockedKeywords = map[string]bool{
	"insert": true, "update": true, "delete": true, "merge": true, "upsert": true,
	"into":    true,
	"analyze": true, "analyse": true,
	"drop": true, "alter": true, "create": true, "truncate": true,
	"grant": true, "revoke": true, "copy": true,
	"execute": true, "prepare": true, "deallocate": true,
	"vacuum": true, "reindex": true, "checkpoint": true, "cluster": true,
	"listen": true, "notify": true, "unlisten": true, "discard": true,
}

// Functions jo file system, network, sleep (DoS), locks, server control, ya
// dynamic SQL (query_to_xml('DELETE...')) tak pahuch dete hain.
var blockedFuncs = map[string]bool{
	"pg_sleep": true, "pg_sleep_for": true, "pg_sleep_until": true,
	"pg_stat_file": true, "pg_file_write": true, "pg_file_rename": true, "pg_file_unlink": true,
	"pg_terminate_backend": true, "pg_cancel_backend": true,
	"pg_reload_conf": true, "pg_rotate_logfile": true, "pg_switch_wal": true, "pg_promote": true,
	"set_config":   true,
	"query_to_xml": true, "query_to_xmlschema": true, "query_to_xml_and_xmlschema": true,
	"cursor_to_xml": true, "cursor_to_xmlschema": true,
	"pg_import_system_collations": true,
	"txid_current":                true, "pg_current_xact_id": true, // ye ek naya transaction ID allocate karte hain
}

var blockedFuncPrefixes = []string{
	"pg_read_", "pg_ls_", "lo_", "dblink",
	"pg_advisory", "pg_try_advisory",
	"pg_logical_", "pg_create_", "pg_drop_", "pg_replication_",
	"pg_backup_", "pg_wal_replay_",
}

// Sensitive catalogs. Read-only role se bhi inko block rakho.
var blockedRelations = map[string]bool{
	"pg_authid": true, "pg_shadow": true, "pg_user_mapping": true, "pg_user_mappings": true,
	"pg_hba_file_rules": true, "pg_ident_file_mappings": true, "pg_file_settings": true,
	"pg_stat_activity": true, // dusre sessions ki queries (aur unme secrets) dikha sakta hai
	"pg_largeobject":   true,
}

// Check validates one SQL query. Returns *RejectError on refusal.
func Check(sql string, opt Options) (*Checked, error) {
	if opt.MaxQueryBytes <= 0 {
		opt.MaxQueryBytes = 10_000
	}
	if strings.TrimSpace(sql) == "" {
		return nil, reject(CodeEmpty, "query is empty")
	}
	if len(sql) > opt.MaxQueryBytes {
		return nil, reject(CodeTooLong, "query is %d bytes, limit is %d", len(sql), opt.MaxQueryBytes)
	}
	if strings.IndexByte(sql, 0) >= 0 {
		return nil, reject(CodeSyntax, "query contains a NUL byte")
	}

	toks, err := lex(sql)
	if err != nil {
		return nil, reject(CodeSyntax, "%v", err)
	}
	if len(toks) == 0 {
		return nil, reject(CodeEmpty, "query has no statement (only comments?)")
	}

	// Sirf ek statement. Ek trailing ';' allowed hai.
	for i, t := range toks {
		if t.kind == tkPunct && t.val == ";" {
			if i != len(toks)-1 {
				return nil, reject(CodeMultiStatement, "only one statement is allowed")
			}
		}
	}
	cleanSQL := strings.TrimSpace(sql)
	if last := toks[len(toks)-1]; last.kind == tkPunct && last.val == ";" {
		cleanSQL = strings.TrimSpace(sql[:last.pos])
		toks = toks[:len(toks)-1]
		if len(toks) == 0 {
			return nil, reject(CodeEmpty, "query has no statement")
		}
	}

	// Pehla token SELECT / WITH / VALUES / TABLE / EXPLAIN hona chahiye.
	// Opening brackets allowed: (SELECT 1) UNION (SELECT 2)
	first := 0
	for first < len(toks) && toks[first].kind == tkPunct && toks[first].val == "(" {
		first++
	}
	if first >= len(toks) || toks[first].kind != tkWord || !allowedStart[toks[first].val] {
		got := "?"
		if first < len(toks) {
			got = toks[first].val
		}
		return nil, reject(CodeNotReadOnly, "only SELECT / WITH / VALUES / TABLE / EXPLAIN queries are allowed, got %q", got)
	}
	kind := toks[first].val

	for i, t := range toks {
		var next *token
		if i+1 < len(toks) {
			next = &toks[i+1]
		}

		name := ""
		switch t.kind {
		case tkWord:
			name = t.val
			if blockedKeywords[name] {
				return nil, reject(CodeBlockedKeyword, "keyword %s is not allowed", strings.ToUpper(name))
			}
			// FOR UPDATE / FOR SHARE / FOR NO KEY UPDATE / FOR KEY SHARE: row locks
			if name == "for" && next != nil && next.kind == tkWord {
				switch next.val {
				case "update", "share", "no", "key":
					return nil, reject(CodeLockingClause, "row locking clauses (FOR UPDATE/SHARE) are not allowed")
				}
			}
		case tkQuotedIdent:
			// "pg_sleep"(5) ya "pg_authid" bhi pakdo.
			name = strings.ToLower(t.val)
		default:
			continue
		}

		if next != nil && next.kind == tkPunct && next.val == "(" && isBlockedFunc(name) {
			return nil, reject(CodeBlockedFunction, "function %s() is not allowed", name)
		}
		if blockedRelations[name] {
			return nil, reject(CodeBlockedRelation, "access to %s is not allowed", name)
		}
	}

	return &Checked{SQL: cleanSQL, Kind: kind, Fingerprint: fingerprint(toks)}, nil
}

func isBlockedFunc(name string) bool {
	if blockedFuncs[name] {
		return true
	}
	for _, p := range blockedFuncPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// fingerprint literals ko '?' se replace karke hash banata hai, taaki
// "same shape" wali queries logs me group ho sakein (jaise pg_stat_statements).
func fingerprint(toks []token) string {
	var b strings.Builder
	for _, t := range toks {
		switch t.kind {
		case tkString, tkNumber, tkParam:
			b.WriteString("?")
		default:
			b.WriteString(t.val)
		}
		b.WriteByte(' ')
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:8])
}
