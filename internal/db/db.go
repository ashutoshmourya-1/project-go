package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/ashutosh/project-go/internal/config"
	"github.com/ashutosh/project-go/internal/safeout"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
)

func Connect(databaseURL string) (*sql.DB, error) {
	db, err := sql.Open("pgx", databaseURL)
	if err != nil {
		return nil, fmt.Errorf("sql.Open: %w", err)
	}

	db.SetMaxOpenConns(25)
	db.SetConnMaxIdleTime(25)
	db.SetConnMaxLifetime(5 * time.Minute)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		return nil, fmt.Errorf("db.Ping: %w", err)
	}

	return db, nil
}

func OpenReadOnlyPool(ctx context.Context, cfg config.MCPConfig) (*pgxpool.Pool, error) {
	pc, err := pgxpool.ParseConfig(cfg.DatabaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse MCP_DATABASE_URL: %w", err)
	}
	pc.MaxConns = cfg.MaxConns
	pc.MaxConnLifetime = 30 * time.Minute

	rp := pc.ConnConfig.RuntimeParams
	rp["application_name"] = "mcp-readonly"
	rp["default_transaction_read_only"] = "on"
	rp["statement_timeout"] = strconv.FormatInt(cfg.StatementTimeout.Milliseconds(), 10)
	rp["lock_timeout"] = "1000"
	rp["idle_in_transaction_session_timeout"] = "10000"
	rp["search_path"] = strings.Join(cfg.AllowedSchemas, ",")

	pool, err := pgxpool.NewWithConfig(ctx, pc)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping: %w", err)
	}
	if err := verifyRoleIsReadOnly(ctx, pool); err != nil {
		pool.Close()
		return nil, err
	}
	return pool, nil
}

func verifyRoleIsReadOnly(ctx context.Context, pool *pgxpool.Pool) error {
	const q = `
SELECT current_user::text,
       r.rolsuper, r.rolbypassrls, r.rolcreaterole, r.rolcreatedb, r.rolreplication,
       EXISTS (
         SELECT 1 FROM pg_roles x
         WHERE x.rolname IN ('pg_write_all_data','pg_read_server_files','pg_write_server_files',
                             'pg_execute_server_program','pg_signal_backend')
           AND pg_has_role(r.oid, x.oid, 'MEMBER')
       ) AS dangerous_member,
       EXISTS (
         SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE c.relkind IN ('r','p','v','m','f')
           AND n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg_toast%'
           AND (has_table_privilege(c.oid, 'INSERT') OR has_table_privilege(c.oid, 'UPDATE')
             OR has_table_privilege(c.oid, 'DELETE') OR has_table_privilege(c.oid, 'TRUNCATE'))
       ) AS can_write_tables,
       EXISTS (
         SELECT 1 FROM pg_namespace n
         WHERE n.nspname NOT LIKE 'pg\_%' AND n.nspname <> 'information_schema'
           AND has_schema_privilege(n.oid, 'CREATE')
       ) AS can_create
FROM pg_roles r WHERE r.rolname = current_user`

	var (
		user                                         string
		super, bypassRLS, createRole, createDB, repl bool
		dangerous, canWrite, canCreate               bool
	)
	err := pool.QueryRow(ctx, q).Scan(&user, &super, &bypassRLS, &createRole, &createDB, &repl,
		&dangerous, &canWrite, &canCreate)
	if err != nil {
		return fmt.Errorf("role safety check failed: %w", err)
	}
	var problems []string
	add := func(bad bool, msg string) {
		if bad {
			problems = append(problems, msg)
		}
	}
	add(super, "is SUPERUSER")
	add(bypassRLS, "has BYPASSRLS")
	add(createRole, "has CREATEROLE")
	add(createDB, "has CREATEDB")
	add(repl, "has REPLICATION")
	add(dangerous, "is member of a powerful built-in role (pg_write_all_data / server files / signal backend)")
	add(canWrite, "has INSERT/UPDATE/DELETE/TRUNCATE on some table")
	add(canCreate, "has CREATE on some schema")
	if len(problems) > 0 {
		return fmt.Errorf("refusing to start: database role %q %s. Use the mcp_readonly role from migrations/001_mcp_readonly_role.sql",
			user, strings.Join(problems, ", "))
	}
	return nil
}

type QueryResult struct {
	Columns         []string `json:"columns"`
	Rows            [][]any  `json:"rows"`
	RowCount        int      `json:"row_count"`
	Truncated       bool     `json:"truncated"`
	RedactedColumns []string `json:"redacted_columns,omitempty"`
	DurationMs      int64    `json:"duration_ms"`
}

type Executor struct {
	Pool     *pgxpool.Pool
	Cfg      config.MCPConfig
	Redactor *safeout.Redactor
}

func (e *Executor) Query(ctx context.Context, sql string, limitWrap bool, args ...any) (*QueryResult, error) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, e.Cfg.StatementTimeout+2*time.Second)
	defer cancel()

	if limitWrap {
		sql = "SELECT * FROM (\n" + sql + "\n) AS mcp_q LIMIT " + strconv.Itoa(e.Cfg.MaxRows+1)
	}

	tx, err := e.Pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(context.WithoutCancel(ctx))

	ms := strconv.FormatInt(e.Cfg.StatementTimeout.Milliseconds(), 10)
	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout = "+ms); err != nil {
		return nil, err
	}

	rows, err := tx.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	res := &QueryResult{Columns: []string{}, Rows: [][]any{}}
	fds := rows.FieldDescriptions()
	redact := make([]bool, len(fds))
	for i, fd := range fds {
		res.Columns = append(res.Columns, fd.Name)
		if e.Redactor.IsSensitive(fd.Name) {
			redact[i] = true
			res.RedactedColumns = append(res.RedactedColumns, fd.Name)
		}
	}
	lim := safeout.Limits{MaxCellBytes: e.Cfg.MaxCellBytes}
	for rows.Next() {
		if len(res.Rows) >= e.Cfg.MaxRows {
			res.Truncated = true
			break
		}
		vals, err := rows.Values()
		if err != nil {
			return nil, err
		}
		for i := range vals {
			if redact[i] {
				vals[i] = safeout.Redacted
			} else {
				vals[i] = safeout.Value(vals[i], lim)
			}
		}
		res.Rows = append(res.Rows, vals)
	}
	if !res.Truncated {
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	res.RowCount = len(res.Rows)
	res.DurationMs = time.Since(start).Milliseconds()
	return res, nil
}

func ClassifyPgError(err error) (outcome, code, msg string) {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		msg = pgErr.Message
		if pgErr.Hint != "" {
			msg += " (hint: " + pgErr.Hint + ")"
		}
		switch pgErr.Code {
		case "57014": // query_canceled (statement_timeout)
			return "timeout", pgErr.Code, "query took too long and was cancelled; add filters or a LIMIT"
		case "42501": // insufficient_privilege
			return "denied", pgErr.Code, msg
		case "25006": // read_only_sql_transaction
			return "denied", pgErr.Code, "writes are not allowed"
		}
		return "error", pgErr.Code, msg
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout", "deadline", "query took too long and was cancelled"
	}
	return "error", "internal", "internal error while running the query"
}
