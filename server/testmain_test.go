package server

import (
	"database/sql"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/db"
	_ "github.com/jackc/pgx/v5/stdlib"
)

// TestMain acquires a PostgreSQL advisory lock (7337741002) for the entire
// server test suite so cross-package DELETE cleanup races with db/agent
// packages are avoided when running `go test ./...`.
func TestMain(m *testing.M) {
	// server.New starts the realtime notifier's background delivery loop
	// (notifyTick) unless this env var is set. The notify integration tests
	// drive stepRealtime/stepDigest directly (see newNotifyFixture) and only
	// that fixture disabled the loop per-test. Other tests construct a server
	// with a live context.Background() that is never cancelled, so their
	// notifier goroutine leaks and keeps ticking for the rest of the binary;
	// when it fires inside a later test's window it claims that test's
	// deliveries out of band and corrupts the exact per-delivery attempt
	// accounting. That is what made TestNotifyDeliveriesHistoryAndRetry flake
	// intermittently ("重试耗尽后应为 failed，得到 pending"). No test asserts on
	// the background loop itself, so disable it suite-wide for determinism; the
	// loop's dispatch is covered through direct stepRealtime/stepDigest calls.
	os.Setenv(notifyBackgroundDisabledEnv, "1")

	// This package's integration tests write rows (tasks, explorations, assets,
	// findings) that other packages cannot attribute to a test, so running them
	// against the configured development database leaves it polluted. Point them
	// at a separate ARTEX_TEST_DATABASE database (created on demand) unless a
	// test DSN is supplied explicitly. Without either setting, the DB tests skip
	// themselves (db.DSN reports no config).
	if dsn := os.Getenv(testDSNEnv); dsn != "" {
		os.Setenv("ARTEX_PG_DSN", dsn)
	} else if os.Getenv("ARTEX_PG_DSN") != "" || dbConfigured() {
		testDSN := testDatabaseDSN()
		os.Setenv("ARTEX_PG_DSN", testDSN)
		os.Setenv("ARTEX_CONFIG", isolateTestConfig(testDSN))
	}

	dsn, _, err := db.DSN()
	if err != nil {
		os.Exit(m.Run())
	}
	conn, err := sql.Open("pgx", dsn)
	if err != nil || conn.Ping() != nil {
		os.Exit(m.Run())
	}
	defer conn.Close()
	if _, err := conn.Exec(`SELECT pg_advisory_lock(7337741002)`); err != nil {
		os.Exit(m.Run())
	}
	defer conn.Exec(`SELECT pg_advisory_unlock(7337741002)`) //nolint:errcheck
	os.Exit(m.Run())
}

// testDSNEnv names the DSN for a dedicated test database. Its database name is
// used verbatim; everything else about the connection is ignored.
const testDSNEnv = "ARTEX_TEST_PG_DSN"

// testDatabaseName is the database the server test suite migrates and writes to
// when no ARTEX_TEST_PG_DSN is supplied.
const testDatabaseName = "artex_test"

// dbConfigured reports whether db.DSN has a source, without trusting its value.
func dbConfigured() bool {
	_, _, err := db.DSN()
	return err == nil
}

// testDatabaseDSN derives the test database URL from the configured DSN so the
// credentials/host stay in one place, replacing only the database name.
func testDatabaseDSN() string {
	dsn, _, err := db.DSN()
	if err != nil {
		return ""
	}
	u, err := url.Parse(dsn)
	if err != nil || u.Scheme == "" {
		return dsn
	}
	u.Path = "/" + testDatabaseName
	return u.String()
}

// isolateTestConfig writes a temp config.json pointing at dsn and returns its
// path. Tests that resolve the DB through the config file (instead of the
// exported env var) then also target the test database.
func isolateTestConfig(dsn string) string {
	path := filepath.Join(os.TempDir(), "artex-server-test-config.json")
	body, err := json.Marshal(map[string]any{"database": map[string]string{"dsn": dsn}})
	if err != nil {
		return ""
	}
	if err := os.WriteFile(path, body, 0o600); err != nil {
		return ""
	}
	return path
}
