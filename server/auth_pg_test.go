package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Opt-in only: set MRR_AUTH_TEST_PG_DSN to a disposable, independent local PG
// database named mrr_auth_test_*. Never uses the application DSN or starts Server.
// Each subtest creates and drops only its own randomly named schema.
func newAuthTestPostgres(t *testing.T) (*pgxpool.Pool, *pgxpool.Pool) {
	t.Helper()
	dsn := os.Getenv("MRR_AUTH_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("optional isolated PostgreSQL test: MRR_AUTH_TEST_PG_DSN not set")
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	isLoopback := func(host string) bool {
		ip := net.ParseIP(host)
		return host == "localhost" || (ip != nil && ip.IsLoopback())
	}
	if !isLoopback(cfg.ConnConfig.Host) || !strings.HasPrefix(cfg.ConnConfig.Database, "mrr_auth_test_") {
		t.Fatal("PG test requires a loopback host and a disposable database named mrr_auth_test_*")
	}
	for _, fallback := range cfg.ConnConfig.Fallbacks {
		if !isLoopback(fallback.Host) {
			t.Fatal("PG test rejects non-loopback fallback hosts")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	admin, err := pgxpool.NewWithConfig(ctx, cfg.Copy())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	schema := "mrr_auth_test_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	quoted := pgx.Identifier{schema}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+quoted); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := admin.Exec(ctx, "DROP SCHEMA "+quoted+" CASCADE"); err != nil {
			t.Errorf("cleanup isolated schema: %v", err)
		}
	})
	newPool := func() *pgxpool.Pool {
		c := cfg.Copy()
		c.MaxConns = 16
		c.ConnConfig.RuntimeParams["search_path"] = quoted
		pool, err := pgxpool.NewWithConfig(ctx, c)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		return pool
	}
	return newPool(), newPool()
}

func assertAuthPGState(t *testing.T, db *pgxpool.Pool, wantUsers int, wantInitialized bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var users int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM users`).Scan(&users); err != nil {
		t.Fatal(err)
	}
	initialized, err := bootstrapInitialized(ctx, db)
	if err != nil || users != wantUsers || initialized != wantInitialized {
		t.Fatalf("users=%d want=%d initialized=%v want=%v err=%v", users, wantUsers, initialized, wantInitialized, err)
	}
}

func TestAuthBootstrapPostgresOptional(t *testing.T) {
	if os.Getenv("MRR_AUTH_TEST_PG_DSN") == "" {
		t.Skip("not executed: requires an explicitly supplied independent local temporary PostgreSQL")
	}
	t.Run("fresh-migration-rollback-and-multi-instance-concurrency", func(t *testing.T) {
		first, second := newAuthTestPostgres(t)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		for i := 0; i < 2; i++ {
			if _, err := first.Exec(ctx, schemaSQL); err != nil {
				t.Fatal(err)
			}
		}
		assertAuthPGState(t, first, 0, false)
		if _, err := createBootstrapAdmin(ctx, first, "failed-sign", "hash", func(string) (string, error) {
			return "", errors.New("sign failure")
		}); err == nil {
			t.Fatal("signing failure was ignored")
		}
		assertAuthPGState(t, first, 0, false)

		const workers = 32
		start := make(chan struct{})
		results := make(chan error, workers)
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				pool := first
				if i%2 != 0 {
					pool = second
				}
				<-start
				_, err := createBootstrapAdmin(ctx, pool, fmt.Sprintf("admin-%d", i), "hash", testBootstrapSigner)
				results <- err
			}(i)
		}
		close(start)
		wg.Wait()
		close(results)
		successes := 0
		for err := range results {
			if err == nil {
				successes++
			} else if !errors.Is(err, errAlreadyInitialized) {
				t.Fatalf("unexpected concurrent PG error: %v", err)
			}
		}
		if successes != 1 {
			t.Fatalf("successful PG bootstraps=%d", successes)
		}
		assertAuthPGState(t, first, 1, true)
		if _, err := first.Exec(ctx, `INSERT INTO auth_bootstrap(singleton) VALUES(false)`); err == nil {
			t.Fatal("sentinel allowed a second singleton key")
		}
		if _, err := first.Exec(ctx, `INSERT INTO users(username, pass_hash) VALUES('second-user','hash')`); err != nil {
			t.Fatalf("users must retain multi-user capability: %v", err)
		}
		assertAuthPGState(t, first, 2, true)
		if _, err := first.Exec(ctx, `DELETE FROM users`); err != nil {
			t.Fatal(err)
		}
		if _, err := first.Exec(ctx, schemaSQL); err != nil {
			t.Fatal(err)
		}
		assertAuthPGState(t, first, 0, true)
		if _, err := createBootstrapAdmin(ctx, second, "reopen", "hash", testBootstrapSigner); !errors.Is(err, errAlreadyInitialized) {
			t.Fatalf("bootstrap reopened after deletion/restart migration: %v", err)
		}
	})

	t.Run("legacy-multi-user-backfill", func(t *testing.T) {
		first, _ := newAuthTestPostgres(t)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		migrationStart := strings.Index(schemaSQL, "-- ============ 迁移: 全局一次性管理员 bootstrap")
		if migrationStart < 0 {
			t.Fatal("bootstrap migration marker missing")
		}
		if _, err := first.Exec(ctx, schemaSQL[:migrationStart]); err != nil {
			t.Fatal(err)
		}
		if _, err := first.Exec(ctx, `INSERT INTO users(username, pass_hash) VALUES('alice','hash-a'),('bob','hash-b')`); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 2; i++ {
			if _, err := first.Exec(ctx, schemaSQL); err != nil {
				t.Fatal(err)
			}
		}
		assertAuthPGState(t, first, 2, true)
		var unchanged bool
		if err := first.QueryRow(ctx, `SELECT count(*) = 2 FROM users WHERE
			(username='alice' AND pass_hash='hash-a') OR (username='bob' AND pass_hash='hash-b')`).Scan(&unchanged); err != nil || !unchanged {
			t.Fatalf("migration changed legacy users: %v", err)
		}
		if _, err := createBootstrapAdmin(ctx, first, "new-admin", "hash", testBootstrapSigner); !errors.Is(err, errAlreadyInitialized) {
			t.Fatalf("legacy bootstrap not closed: %v", err)
		}
	})
}
