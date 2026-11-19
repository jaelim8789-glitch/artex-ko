package db

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

// Task credential store (upstream credential DB layer).
//
// credential_extract already grounds accounts from raw dumps, but the result was
// ephemeral: the next intent could not see what a previous one had harvested, so
// every worker re-extracted (or never used it) and the spray path had nothing
// durable to read. This table keeps that knowledge per task.
//
// Secrets are NOT stored in the clear. A password/token is kept as a SHA-256
// fingerprint plus its length, which is enough for the plan to say "we already
// have admin@… (password len 8) — try auth_session" and for a spray to skip a
// pair it has already attempted, without turning the DB into a credential dump.

// CredentialRecord is one harvested pair as the DB layer keeps it.
type CredentialRecord struct {
	ID          int64
	TaskID      int64
	Label       string
	Username    string
	SecretHash  string // sha256 hex of the secret; empty when only a username is known
	SecretLen   int
	Kind        string // password | token | cookie
	Endpoint    string
	Protocol    string
	Source      string // credential_extract | model | operator
	AttemptedAt *time.Time
	CreatedAt   time.Time
}

const credentialCols = `id, task_id, COALESCE(label,''), COALESCE(username,''), COALESCE(secret_hash,''),
 COALESCE(secret_len,0), COALESCE(kind,''), COALESCE(endpoint,''), COALESCE(protocol,''),
 COALESCE(source,''), attempted_at, created_at`

func scanCredential(row interface{ Scan(...any) error }) (*CredentialRecord, error) {
	var r CredentialRecord
	var attempted sql.NullTime
	if err := row.Scan(&r.ID, &r.TaskID, &r.Label, &r.Username, &r.SecretHash, &r.SecretLen,
		&r.Kind, &r.Endpoint, &r.Protocol, &r.Source, &attempted, &r.CreatedAt); err != nil {
		return nil, err
	}
	if attempted.Valid {
		t := attempted.Time
		r.AttemptedAt = &t
	}
	return &r, nil
}

// HashSecret returns the stored fingerprint for a secret. An empty secret yields
// an empty hash so "username only" rows stay distinguishable from a real one.
func HashSecret(secret string) string {
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// SaveCredential stores one harvested pair, ignoring exact duplicates so the same
// extraction run twice does not inflate the list. Returns the row id (the
// existing one on a duplicate).
func (d *DB) SaveCredential(taskID int64, rec CredentialRecord) (int64, error) {
	if taskID <= 0 {
		return 0, fmt.Errorf("credential: task id 가 필요합니다")
	}
	username := strings.TrimSpace(rec.Username)
	if username == "" {
		return 0, fmt.Errorf("credential: username 이 비어 있습니다")
	}
	kind := strings.TrimSpace(rec.Kind)
	if kind == "" {
		kind = "password"
	}
	hash := rec.SecretHash

	var id int64
	err := d.QueryRow(`INSERT INTO task_credentials
 (task_id, label, username, secret_hash, secret_len, kind, endpoint, protocol, source)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
 ON CONFLICT (task_id, username, secret_hash, kind) DO UPDATE SET
   label=EXCLUDED.label, endpoint=EXCLUDED.endpoint, protocol=EXCLUDED.protocol
 RETURNING id`,
		taskID, strings.TrimSpace(rec.Label), username, hash, rec.SecretLen, kind,
		strings.TrimSpace(rec.Endpoint), strings.TrimSpace(rec.Protocol), strings.TrimSpace(rec.Source),
	).Scan(&id)
	return id, err
}

// ListCredentials returns a task's harvested pairs, newest first.
func (d *DB) ListCredentials(taskID int64) ([]*CredentialRecord, error) {
	rows, err := d.Query(`SELECT `+credentialCols+` FROM task_credentials
 WHERE task_id=$1 ORDER BY created_at DESC, id DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*CredentialRecord
	for rows.Next() {
		r, err := scanCredential(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// MarkCredentialAttempted records that a spray/login was tried with this pair, so
// a later round can skip it instead of hammering the target again.
func (d *DB) MarkCredentialAttempted(taskID, credentialID int64) error {
	_, err := d.Exec(`UPDATE task_credentials SET attempted_at=now()
 WHERE task_id=$1 AND id=$2`, taskID, credentialID)
	return err
}

// CredentialSummary renders the task's pairs for a planner prompt as one line per
// credential. Secrets never appear — only the username, kind and length — so the
// planner can decide "try auth_session with this" without leaking anything into
// the model context that later gets written to logs.
func (d *DB) CredentialSummary(taskID int64) (string, error) {
	list, err := d.ListCredentials(taskID)
	if err != nil || len(list) == 0 {
		return "", err
	}
	var b strings.Builder
	b.WriteString("\n\n**확보한 자격증명(로컬 DB)**：원문 암호는 저장하지 않는다(지문+길이만). 이 목록에 있는 계정은 다시 추출하지 말고 바로 사용하라.")
	for _, c := range list {
		used := ""
		if c.AttemptedAt != nil {
			used = " · 이미 시도함"
		}
		fmt.Fprintf(&b, "\n- %s (%s", c.Username, c.Kind)
		if c.SecretLen > 0 {
			fmt.Fprintf(&b, " · 비밀 %d자", c.SecretLen)
		}
		fmt.Fprintf(&b, " · 출처 %s%s)", c.Source, used)
	}
	return b.String(), nil
}
