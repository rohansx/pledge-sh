package store

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/pledge-dev/pledge/internal/selftls"

	"github.com/pledge-dev/pledge/internal/finding"
)

// Postgres is a Store on PostgreSQL. The job queue uses row locks with SKIP
// LOCKED, so any number of workers can share it.
type Postgres struct{ db *sql.DB }

const schema = `
CREATE TABLE IF NOT EXISTS repos (
  full_name text PRIMARY KEY, installation_id bigint NOT NULL DEFAULT 0, default_branch text NOT NULL DEFAULT '',
  head text NOT NULL DEFAULT '', plan text NOT NULL DEFAULT '', auto_fix boolean NOT NULL DEFAULT false,
  policy_yaml text NOT NULL DEFAULT '', scanned_at timestamptz NOT NULL DEFAULT 'epoch');
ALTER TABLE repos ADD COLUMN IF NOT EXISTS forge text NOT NULL DEFAULT '';
CREATE TABLE IF NOT EXISTS policy_versions (
  repo text NOT NULL, version int NOT NULL, yaml text NOT NULL, author text NOT NULL, at timestamptz NOT NULL,
  PRIMARY KEY (repo, version));
CREATE TABLE IF NOT EXISTS findings (
  repo text NOT NULL, endpoint_id text NOT NULL, file text NOT NULL, line int NOT NULL, finding jsonb NOT NULL,
  pr int NOT NULL DEFAULT 0, pr_url text NOT NULL DEFAULT '', pr_state text NOT NULL DEFAULT '',
  issue int NOT NULL DEFAULT 0, record_id text NOT NULL DEFAULT '', updated timestamptz NOT NULL,
  PRIMARY KEY (repo, endpoint_id));
CREATE TABLE IF NOT EXISTS jobs (
  id bigserial PRIMARY KEY, repo text NOT NULL, kind text NOT NULL, key text NOT NULL, payload text,
  state text NOT NULL, attempts int NOT NULL DEFAULT 0, error text NOT NULL DEFAULT '', worker text NOT NULL DEFAULT '',
  run_after timestamptz NOT NULL DEFAULT 'epoch', created timestamptz NOT NULL, updated timestamptz NOT NULL,
  transitions jsonb NOT NULL DEFAULT '[]');
CREATE UNIQUE INDEX IF NOT EXISTS jobs_active ON jobs (repo, kind, key) WHERE state NOT IN ('published','blocked','failed');
CREATE INDEX IF NOT EXISTS jobs_queued ON jobs (created) WHERE state = 'queued';
CREATE TABLE IF NOT EXISTS records (
  id text PRIMARY KEY, repo text NOT NULL, doc bytea NOT NULL, at timestamptz NOT NULL);
CREATE INDEX IF NOT EXISTS records_repo ON records (repo, at DESC);
CREATE TABLE IF NOT EXISTS usage (
  repo text NOT NULL, month text NOT NULL, sandbox_seconds bigint NOT NULL DEFAULT 0, model_in bigint NOT NULL DEFAULT 0,
  model_out bigint NOT NULL DEFAULT 0, fixes int NOT NULL DEFAULT 0, scans int NOT NULL DEFAULT 0,
  PRIMARY KEY (repo, month));
`

// OpenPostgres connects and creates the schema if it is missing.
func OpenPostgres(ctx context.Context, dsn string) (*Postgres, error) {
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	// TLS to the database goes through Pledge's own settings: hybrid key
	// exchange preferred, the negotiated group recorded, classical refused
	// in strict mode. Certificate checks chosen by sslmode are kept.
	own := func(tc *tls.Config, host string) {
		if tc == nil {
			return
		}
		sc := selftls.Default.ClientConfig(host)
		tc.MinVersion, tc.CurvePreferences = sc.MinVersion, sc.CurvePreferences
		prev := tc.VerifyConnection
		tc.VerifyConnection = func(cs tls.ConnectionState) error {
			if err := sc.VerifyConnection(cs); err != nil {
				return err
			}
			if prev != nil {
				return prev(cs)
			}
			return nil
		}
	}
	own(cfg.TLSConfig, cfg.Host)
	for _, fb := range cfg.Fallbacks {
		own(fb.TLSConfig, fb.Host)
	}
	db := stdlib.OpenDB(*cfg)
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		if selftls.Default.Strict && cfg.TLSConfig != nil && !strings.Contains(err.Error(), "selftls:") && strings.Contains(err.Error(), "tls") {
			return nil, fmt.Errorf("handshake failed in strict mode, which offers only hybrid groups: %w", err)
		}
		return nil, err
	}
	// One advisory lock so replicas starting together do not race on DDL.
	conn, err := db.Conn(ctx)
	if err != nil {
		db.Close()
		return nil, err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock(7735001)`); err != nil {
		db.Close()
		return nil, err
	}
	_, err = conn.ExecContext(ctx, schema)
	conn.ExecContext(ctx, `SELECT pg_advisory_unlock(7735001)`)
	if err != nil {
		db.Close()
		return nil, err
	}
	return &Postgres{db: db}, nil
}

func (p *Postgres) Close() error { return p.db.Close() }

func (p *Postgres) UpsertRepo(ctx context.Context, r *Repo) error {
	_, err := p.db.ExecContext(ctx, `INSERT INTO repos (full_name, installation_id, default_branch, head, plan, auto_fix, policy_yaml, scanned_at, forge)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
		ON CONFLICT (full_name) DO UPDATE SET installation_id=$2, default_branch=$3, head=$4, plan=$5, auto_fix=$6, policy_yaml=$7, scanned_at=$8, forge=$9`,
		r.FullName, r.InstallationID, r.DefaultBranch, r.Head, r.Plan, r.AutoFix, r.PolicyYAML, r.ScannedAt.UTC(), r.Forge)
	return err
}

const repoCols = `full_name, installation_id, default_branch, head, plan, auto_fix, policy_yaml, scanned_at, forge`

func scanRepo(row interface{ Scan(...any) error }) (*Repo, error) {
	var r Repo
	err := row.Scan(&r.FullName, &r.InstallationID, &r.DefaultBranch, &r.Head, &r.Plan, &r.AutoFix, &r.PolicyYAML, &r.ScannedAt, &r.Forge)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	r.ScannedAt = r.ScannedAt.UTC()
	return &r, err
}

func (p *Postgres) GetRepo(ctx context.Context, name string) (*Repo, error) {
	return scanRepo(p.db.QueryRowContext(ctx, `SELECT `+repoCols+` FROM repos WHERE full_name=$1`, name))
}

func (p *Postgres) ListRepos(ctx context.Context) ([]*Repo, error) {
	rows, err := p.db.QueryContext(ctx, `SELECT `+repoCols+` FROM repos ORDER BY full_name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Repo
	for rows.Next() {
		r, err := scanRepo(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (p *Postgres) tx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

func (p *Postgres) DeleteRepo(ctx context.Context, name string) error {
	return p.tx(ctx, func(tx *sql.Tx) error {
		for _, q := range []string{`DELETE FROM repos WHERE full_name=$1`, `DELETE FROM policy_versions WHERE repo=$1`,
			`DELETE FROM findings WHERE repo=$1`, `DELETE FROM jobs WHERE repo=$1`} {
			if _, err := tx.ExecContext(ctx, q, name); err != nil {
				return err
			}
		}
		return nil
	})
}

func (p *Postgres) SavePolicy(ctx context.Context, repo, yaml, author string, at time.Time) (int, error) {
	var v int
	err := p.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE repos SET policy_yaml=$2 WHERE full_name=$1`, repo, yaml)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return tx.QueryRowContext(ctx, `INSERT INTO policy_versions (repo, version, yaml, author, at)
			SELECT $1, COALESCE(MAX(version),0)+1, $2, $3, $4 FROM policy_versions WHERE repo=$1 RETURNING version`,
			repo, yaml, author, at.UTC()).Scan(&v)
	})
	return v, err
}

func (p *Postgres) PolicyHistory(ctx context.Context, repo string) ([]PolicyVersion, error) {
	rows, err := p.db.QueryContext(ctx, `SELECT version, yaml, author, at FROM policy_versions WHERE repo=$1 ORDER BY version DESC`, repo)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PolicyVersion{}
	for rows.Next() {
		var v PolicyVersion
		if err := rows.Scan(&v.Version, &v.YAML, &v.Author, &v.At); err != nil {
			return nil, err
		}
		v.At = v.At.UTC()
		out = append(out, v)
	}
	return out, rows.Err()
}

func (p *Postgres) SaveFindings(ctx context.Context, repo string, fs []finding.Finding, files []string, at time.Time) error {
	return p.tx(ctx, func(tx *sql.Tx) error {
		ids := make([]string, 0, len(fs))
		for _, f := range fs {
			ids = append(ids, f.Endpoint.ID)
		}
		var err error
		if len(files) > 0 {
			_, err = tx.ExecContext(ctx, `DELETE FROM findings WHERE repo=$1 AND file = ANY($2) AND NOT (endpoint_id = ANY($3))`, repo, files, ids)
		} else {
			_, err = tx.ExecContext(ctx, `DELETE FROM findings WHERE repo=$1 AND NOT (endpoint_id = ANY($2))`, repo, ids)
		}
		if err != nil {
			return err
		}
		for _, f := range fs {
			doc, err := json.Marshal(f)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO findings (repo, endpoint_id, file, line, finding, updated) VALUES ($1,$2,$3,$4,$5,$6)
				ON CONFLICT (repo, endpoint_id) DO UPDATE SET file=$3, line=$4, finding=$5, updated=$6`,
				repo, f.Endpoint.ID, f.Endpoint.File, f.Endpoint.Line, string(doc), at.UTC()); err != nil {
				return err
			}
		}
		return nil
	})
}

const itemCols = `repo, finding, pr, pr_url, pr_state, issue, record_id, updated`

func scanItem(row interface{ Scan(...any) error }) (*Item, error) {
	var it Item
	var doc []byte
	if err := row.Scan(&it.Repo, &doc, &it.PR, &it.PRURL, &it.PRState, &it.Issue, &it.RecordID, &it.Updated); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	it.Updated = it.Updated.UTC()
	return &it, json.Unmarshal(doc, &it.Finding)
}

func (p *Postgres) Findings(ctx context.Context, repo string) ([]Item, error) {
	rows, err := p.db.QueryContext(ctx, `SELECT `+itemCols+` FROM findings WHERE repo=$1 ORDER BY file, line, endpoint_id`, repo)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Item{}
	for rows.Next() {
		it, err := scanItem(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *it)
	}
	return out, rows.Err()
}

func (p *Postgres) UpdateItem(ctx context.Context, repo, id string, fn func(*Item)) error {
	return p.tx(ctx, func(tx *sql.Tx) error {
		it, err := scanItem(tx.QueryRowContext(ctx, `SELECT `+itemCols+` FROM findings WHERE repo=$1 AND endpoint_id=$2 FOR UPDATE`, repo, id))
		if err != nil {
			return err
		}
		fn(it)
		doc, err := json.Marshal(it.Finding)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE findings SET finding=$3, pr=$4, pr_url=$5, pr_state=$6, issue=$7, record_id=$8, updated=now() WHERE repo=$1 AND endpoint_id=$2`,
			repo, id, string(doc), it.PR, it.PRURL, it.PRState, it.Issue, it.RecordID)
		return err
	})
}

const jobCols = `id, repo, kind, key, payload, state, attempts, error, worker, run_after, created, updated, transitions`

func scanJob(row interface{ Scan(...any) error }) (*Job, error) {
	var j Job
	var payload, trans []byte
	if err := row.Scan(&j.ID, &j.Repo, &j.Kind, &j.Key, &payload, &j.State, &j.Attempts, &j.Error, &j.Worker, &j.RunAfter, &j.Created, &j.Updated, &trans); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	j.Payload = payload
	j.RunAfter, j.Created, j.Updated = j.RunAfter.UTC(), j.Created.UTC(), j.Updated.UTC()
	return &j, json.Unmarshal(trans, &j.Transitions)
}

func transJSON(t Transition) string {
	b, _ := json.Marshal([]Transition{t})
	return string(b)
}

func (p *Postgres) Enqueue(ctx context.Context, j *Job) (*Job, error) {
	created := j.Created
	if created.IsZero() {
		created = time.Now()
	}
	created = created.UTC()
	var payload any
	if len(j.Payload) > 0 {
		payload = string(j.Payload)
	}
	for range 3 {
		got, err := scanJob(p.db.QueryRowContext(ctx, `INSERT INTO jobs (repo, kind, key, payload, state, run_after, created, updated, transitions)
			VALUES ($1,$2,$3,$4,'queued',$5,$6,$6,$7) ON CONFLICT DO NOTHING RETURNING `+jobCols,
			j.Repo, j.Kind, j.Key, payload, j.RunAfter.UTC(), created, transJSON(Transition{State: Queued, At: created})))
		if err == nil {
			return got, nil
		}
		if !errors.Is(err, ErrNotFound) {
			return nil, err
		}
		got, err = scanJob(p.db.QueryRowContext(ctx, `SELECT `+jobCols+` FROM jobs WHERE repo=$1 AND kind=$2 AND key=$3
			AND state NOT IN ('published','blocked','failed')`, j.Repo, j.Kind, j.Key))
		if err == nil {
			return got, nil
		}
		if !errors.Is(err, ErrNotFound) {
			return nil, err
		}
	}
	return nil, errors.New("store: could not enqueue")
}

func (p *Postgres) Claim(ctx context.Context, worker string, perRepo int, now time.Time) (*Job, error) {
	var out *Job
	err := p.tx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id, repo, kind FROM jobs WHERE state='queued' AND run_after <= $1
			ORDER BY created, id LIMIT 50 FOR UPDATE SKIP LOCKED`, now.UTC())
		if err != nil {
			return err
		}
		type cand struct {
			id         int64
			repo, kind string
		}
		var cands []cand
		for rows.Next() {
			var c cand
			if err := rows.Scan(&c.id, &c.repo, &c.kind); err != nil {
				rows.Close()
				return err
			}
			cands = append(cands, c)
		}
		rows.Close()
		for _, c := range cands {
			if perRepo > 0 {
				// Serialise the count per repository so two workers cannot both
				// take the last slot.
				if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, c.repo); err != nil {
					return err
				}
				var n int
				if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM jobs WHERE repo=$1 AND state NOT IN ('queued','published','blocked','failed')`, c.repo).Scan(&n); err != nil {
					return err
				}
				if n >= perRepo {
					continue
				}
			}
			state := firstWorkingState(c.kind)
			out, err = scanJob(tx.QueryRowContext(ctx, `UPDATE jobs SET state=$2, worker=$3, attempts=attempts+1, updated=$4,
				transitions = transitions || $5::jsonb WHERE id=$1 RETURNING `+jobCols,
				c.id, state, worker, now.UTC(), transJSON(Transition{State: state, At: now.UTC()})))
			return err
		}
		return ErrNotFound
	})
	return out, err
}

func (p *Postgres) Transition(ctx context.Context, id int64, state, note string, at time.Time) error {
	res, err := p.db.ExecContext(ctx, `UPDATE jobs SET state=$2, updated=$3, transitions = transitions || $4::jsonb,
		error = CASE WHEN $2 IN ('failed','blocked') THEN $5 ELSE error END WHERE id=$1`,
		id, state, at.UTC(), transJSON(Transition{State: state, At: at.UTC(), Note: note}), note)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *Postgres) Retry(ctx context.Context, id int64, errText string, runAfter time.Time) error {
	res, err := p.db.ExecContext(ctx, `UPDATE jobs SET state='queued', error=$2, run_after=$3, worker='', updated=now(),
		transitions = transitions || $4::jsonb WHERE id=$1`,
		id, errText, runAfter.UTC(), transJSON(Transition{State: Queued, At: time.Now().UTC(), Note: "retry: " + errText}))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *Postgres) GetJob(ctx context.Context, id int64) (*Job, error) {
	return scanJob(p.db.QueryRowContext(ctx, `SELECT `+jobCols+` FROM jobs WHERE id=$1`, id))
}

func (p *Postgres) Jobs(ctx context.Context, repo string, limit int) ([]*Job, error) {
	if limit <= 0 {
		limit = 1000
	}
	rows, err := p.db.QueryContext(ctx, `SELECT `+jobCols+` FROM jobs WHERE ($1='' OR repo=$1) ORDER BY id DESC LIMIT $2`, repo, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Job
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

func (p *Postgres) PutRecord(ctx context.Context, repo, id string, doc []byte, at time.Time) error {
	_, err := p.db.ExecContext(ctx, `INSERT INTO records (id, repo, doc, at) VALUES ($1,$2,$3,$4) ON CONFLICT (id) DO NOTHING`, id, repo, doc, at.UTC())
	return err
}

func (p *Postgres) GetRecord(ctx context.Context, id string) ([]byte, error) {
	var doc []byte
	err := p.db.QueryRowContext(ctx, `SELECT doc FROM records WHERE id=$1`, id).Scan(&doc)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return doc, err
}

func (p *Postgres) Records(ctx context.Context, repo string) ([][]byte, error) {
	rows, err := p.db.QueryContext(ctx, `SELECT doc FROM records WHERE repo=$1 ORDER BY at DESC`, repo)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := [][]byte{}
	for rows.Next() {
		var doc []byte
		if err := rows.Scan(&doc); err != nil {
			return nil, err
		}
		out = append(out, doc)
	}
	return out, rows.Err()
}

func (p *Postgres) AddUsage(ctx context.Context, repo, month string, u Usage) error {
	_, err := p.db.ExecContext(ctx, `INSERT INTO usage (repo, month, sandbox_seconds, model_in, model_out, fixes, scans) VALUES ($1,$2,$3,$4,$5,$6,$7)
		ON CONFLICT (repo, month) DO UPDATE SET sandbox_seconds=usage.sandbox_seconds+$3, model_in=usage.model_in+$4,
		model_out=usage.model_out+$5, fixes=usage.fixes+$6, scans=usage.scans+$7`,
		repo, month, u.SandboxSeconds, u.ModelIn, u.ModelOut, u.Fixes, u.Scans)
	return err
}

func (p *Postgres) GetUsage(ctx context.Context, repo, month string) (Usage, error) {
	var u Usage
	err := p.db.QueryRowContext(ctx, `SELECT sandbox_seconds, model_in, model_out, fixes, scans FROM usage WHERE repo=$1 AND month=$2`, repo, month).
		Scan(&u.SandboxSeconds, &u.ModelIn, &u.ModelOut, &u.Fixes, &u.Scans)
	if errors.Is(err, sql.ErrNoRows) {
		return u, nil
	}
	return u, err
}
