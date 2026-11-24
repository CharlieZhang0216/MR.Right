package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"golang.org/x/crypto/bcrypt"
)

// A transaction substitute tests control flow, rollback and multi-server behavior
// without connecting to PostgreSQL. Real row locking is covered by the opt-in test.
type bootstrapTestDB struct {
	mu          sync.Mutex
	initialized bool
	missing     bool
	users       map[string]string
	failStage   string
}

type bootstrapTestRow struct {
	value bool
	err   error
}

func (r bootstrapTestRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	*dest[0].(*bool) = r.value
	return nil
}

func (db *bootstrapTestDB) QueryRow(_ context.Context, sql string, _ ...any) pgx.Row {
	db.mu.Lock()
	defer db.mu.Unlock()
	if !strings.Contains(sql, "initialized OR EXISTS") {
		return bootstrapTestRow{err: errors.New("unexpected status query")}
	}
	if db.failStage == "status" {
		return bootstrapTestRow{err: errors.New("status query unavailable")}
	}
	if db.missing {
		return bootstrapTestRow{err: pgx.ErrNoRows}
	}
	return bootstrapTestRow{value: db.initialized || len(db.users) > 0}
}

func (db *bootstrapTestDB) BeginTx(_ context.Context, opt pgx.TxOptions) (pgx.Tx, error) {
	if opt.IsoLevel != pgx.ReadCommitted {
		return nil, errors.New("bootstrap must use read committed after locking")
	}
	if db.failStage == "begin" {
		return nil, errors.New("begin unavailable")
	}
	return &bootstrapTestTx{db: db}, nil
}

type bootstrapTestTx struct {
	pgx.Tx      // Unused pgx methods must not be called by bootstrap.
	db          *bootstrapTestDB
	locked      bool
	initialized bool
	users       map[string]string
}

func (tx *bootstrapTestTx) QueryRow(_ context.Context, sql string, _ ...any) pgx.Row {
	if strings.Contains(sql, "FOR UPDATE") && strings.Contains(sql, "auth_bootstrap") {
		tx.db.mu.Lock()
		tx.locked = true
		tx.initialized = tx.db.initialized
		tx.users = make(map[string]string, len(tx.db.users))
		for user, hash := range tx.db.users {
			tx.users[user] = hash
		}
		if tx.db.failStage == "lock" {
			return bootstrapTestRow{err: errors.New("lock unavailable")}
		}
		if tx.db.missing {
			return bootstrapTestRow{err: pgx.ErrNoRows}
		}
		return bootstrapTestRow{value: tx.initialized}
	}
	if !tx.locked {
		return bootstrapTestRow{err: errors.New("users queried before global row lock")}
	}
	if strings.Contains(sql, "EXISTS (SELECT 1 FROM users)") {
		if tx.db.failStage == "users" {
			return bootstrapTestRow{err: errors.New("users query unavailable")}
		}
		return bootstrapTestRow{value: len(tx.users) > 0}
	}
	return bootstrapTestRow{err: errors.New("unexpected bootstrap query")}
}

func (tx *bootstrapTestTx) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	if !tx.locked {
		return pgconn.CommandTag{}, errors.New("write before global row lock")
	}
	if strings.Contains(sql, "UPDATE auth_bootstrap") {
		if !strings.Contains(sql, "AND initialized = false") {
			return pgconn.CommandTag{}, errors.New("unconditional sentinel update")
		}
		if tx.db.failStage == "update" {
			return pgconn.CommandTag{}, errors.New("sentinel update unavailable")
		}
		if tx.db.failStage == "update-zero" || tx.initialized {
			return pgconn.NewCommandTag("UPDATE 0"), nil
		}
		tx.initialized = true
		return pgconn.NewCommandTag("UPDATE 1"), nil
	}
	if strings.Contains(sql, "INSERT INTO users") {
		if !tx.initialized {
			return pgconn.CommandTag{}, errors.New("insert before consuming sentinel")
		}
		if tx.db.failStage == "insert" {
			return pgconn.CommandTag{}, errors.New("user insert unavailable")
		}
		if tx.db.failStage == "unique" {
			return pgconn.CommandTag{}, &pgconn.PgError{Code: "23505", ConstraintName: "users_username_key"}
		}
		tx.users[args[0].(string)] = args[1].(string)
		return pgconn.NewCommandTag("INSERT 0 1"), nil
	}
	return pgconn.CommandTag{}, errors.New("unexpected bootstrap write")
}

func (tx *bootstrapTestTx) Commit(context.Context) error {
	if tx.db.failStage == "commit" {
		return errors.New("commit unavailable")
	}
	if !tx.locked {
		return errors.New("commit without lock")
	}
	tx.db.initialized, tx.db.users = tx.initialized, tx.users
	tx.locked = false
	tx.db.mu.Unlock()
	return nil
}

func (tx *bootstrapTestTx) Rollback(context.Context) error {
	if tx.locked {
		tx.locked = false
		tx.db.mu.Unlock()
	}
	return nil
}

func testBootstrapSigner(user string) (string, error) { return "token-" + user, nil }

func TestAuthBootstrapConcurrentDifferentUsernames(t *testing.T) {
	db := &bootstrapTestDB{}
	const workers = 64
	start := make(chan struct{})
	results := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			_, err := createBootstrapAdmin(context.Background(), db, fmt.Sprintf("admin-%d", i), "test-hash", testBootstrapSigner)
			results <- err
		}(i)
	}
	close(start)
	wg.Wait()
	close(results)
	successes, conflicts := 0, 0
	for err := range results {
		switch {
		case err == nil:
			successes++
		case errors.Is(err, errAlreadyInitialized):
			conflicts++
		default:
			t.Fatalf("unexpected bootstrap error: %v", err)
		}
	}
	if successes != 1 || conflicts != workers-1 || len(db.users) != 1 || !db.initialized {
		t.Fatalf("successes=%d conflicts=%d users=%d initialized=%v", successes, conflicts, len(db.users), db.initialized)
	}
}

func TestAuthBootstrapFailureRollsBackAndCanRetry(t *testing.T) {
	for _, stage := range []string{"begin", "lock", "users", "update", "update-zero", "insert", "unique", "sign", "commit"} {
		t.Run(stage, func(t *testing.T) {
			db := &bootstrapTestDB{failStage: stage}
			sign := testBootstrapSigner
			if stage == "sign" {
				sign = func(string) (string, error) { return "", errors.New("sign failed") }
			}
			tok, err := createBootstrapAdmin(context.Background(), db, "admin", "hash", sign)
			if err == nil || errors.Is(err, errAlreadyInitialized) || tok != "" {
				t.Fatalf("failure must not be success or conflict: token=%q err=%v", tok, err)
			}
			if db.initialized || len(db.users) != 0 {
				t.Fatal("failed bootstrap committed state")
			}
			db.failStage = ""
			if _, err := createBootstrapAdmin(context.Background(), db, "retry", "hash", testBootstrapSigner); err != nil {
				t.Fatalf("rollback must release lock and permit retry: %v", err)
			}
		})
	}
}

func TestAuthBootstrapPreservesExistingUsersAndNeverReopens(t *testing.T) {
	for _, initialized := range []bool{false, true} {
		db := &bootstrapTestDB{initialized: initialized, users: map[string]string{"alice": "hash-a", "bob": "hash-b"}}
		_, err := createBootstrapAdmin(context.Background(), db, "attacker", "hash", testBootstrapSigner)
		if !errors.Is(err, errAlreadyInitialized) || len(db.users) != 2 || db.users["alice"] != "hash-a" || db.users["bob"] != "hash-b" {
			t.Fatalf("existing users altered or bootstrap reopened: %v", err)
		}
	}
	db := &bootstrapTestDB{initialized: true}
	if _, err := createBootstrapAdmin(context.Background(), db, "after-deletion", "hash", testBootstrapSigner); !errors.Is(err, errAlreadyInitialized) {
		t.Fatalf("consumed bootstrap reopened after users deletion: %v", err)
	}
	db = &bootstrapTestDB{missing: true}
	if _, err := createBootstrapAdmin(context.Background(), db, "admin", "hash", testBootstrapSigner); err == nil || errors.Is(err, errAlreadyInitialized) {
		t.Fatalf("missing migration must fail closed, not conflict: %v", err)
	}
}

func initTestRequest(user string) *http.Request {
	body, _ := json.Marshal(map[string]string{"username": user, "password": "safe-test-password"})
	return httptest.NewRequest(http.MethodPost, "/api/auth/init", bytes.NewReader(body))
}

func TestAuthInitConcurrentServers(t *testing.T) {
	db := &bootstrapTestDB{}
	const instances = 8
	results := make(chan *httptest.ResponseRecorder, instances)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < instances; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			s := &Server{jwtKey: bytes.Repeat([]byte{byte(i + 1)}, 32)}
			w := httptest.NewRecorder()
			<-start
			s.authInitWithStore(w, initTestRequest(fmt.Sprintf("admin-%d", i)), db)
			results <- w
		}(i)
	}
	close(start)
	wg.Wait()
	close(results)
	successes := 0
	for w := range results {
		switch w.Code {
		case http.StatusOK:
			successes++
			var response struct {
				Token string `json:"token"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil || response.Token == "" || w.Header().Get("Set-Cookie") == "" {
				t.Fatalf("missing successful token/cookie: %s", w.Body.String())
			}
		case http.StatusConflict:
			if w.Header().Get("Set-Cookie") != "" {
				t.Fatal("conflict set authentication cookie")
			}
		default:
			t.Fatalf("unexpected status %d: %s", w.Code, w.Body.String())
		}
	}
	if successes != 1 || len(db.users) != 1 {
		t.Fatalf("successful initializations=%d, users=%d", successes, len(db.users))
	}
	for _, hash := range db.users {
		if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte("safe-test-password")); err != nil {
			t.Fatalf("stored password is not valid bcrypt: %v", err)
		}
	}
}

func TestAuthInitFailureHTTPStatus(t *testing.T) {
	for _, stage := range []string{"begin", "lock", "users", "update", "update-zero", "insert", "unique", "commit", "sign", "missing", "initialized"} {
		t.Run(stage, func(t *testing.T) {
			db := &bootstrapTestDB{failStage: stage, missing: stage == "missing", initialized: stage == "initialized"}
			s := &Server{jwtKey: bytes.Repeat([]byte("k"), 32)}
			if stage == "sign" {
				s.jwtKey = nil
			}
			w := httptest.NewRecorder()
			s.authInitWithStore(w, initTestRequest("admin"), db)
			want := http.StatusInternalServerError
			if stage == "initialized" {
				want = http.StatusConflict
			}
			if w.Code != want || w.Header().Get("Set-Cookie") != "" || strings.Contains(w.Body.String(), `"token"`) {
				t.Fatalf("status=%d want=%d cookie=%q body=%s", w.Code, want, w.Header().Get("Set-Cookie"), w.Body.String())
			}
		})
	}
}

func TestAuthBootstrapStatusFailClosed(t *testing.T) {
	for _, db := range []*bootstrapTestDB{{failStage: "status"}, {missing: true}} {
		if _, err := bootstrapInitialized(context.Background(), db); err == nil {
			t.Fatal("status database error ignored")
		}
	}
	for _, db := range []*bootstrapTestDB{{initialized: true}, {users: map[string]string{"legacy": "hash"}}} {
		if initialized, err := bootstrapInitialized(context.Background(), db); err != nil || !initialized {
			t.Fatalf("initialized database appears open: initialized=%v err=%v", initialized, err)
		}
	}
	if initialized, err := bootstrapInitialized(context.Background(), &bootstrapTestDB{}); err != nil || initialized {
		t.Fatalf("fresh database status: initialized=%v err=%v", initialized, err)
	}
}

func TestAuthJWTSigningFailureAndRoundTrip(t *testing.T) {
	for _, size := range []int{0, 16, 31} {
		s := &Server{jwtKey: bytes.Repeat([]byte("k"), size)}
		if tok, err := s.signJWT("admin"); err == nil || tok != "" {
			t.Fatalf("short signing key %d accepted", size)
		}
	}
	s := &Server{jwtKey: bytes.Repeat([]byte("k"), 32)}
	tok, err := s.signJWT("admin")
	if err != nil {
		t.Fatal(err)
	}
	if user, ok := s.verifyJWT(tok); !ok || user != "admin" {
		t.Fatalf("JWT round trip failed: user=%q ok=%v", user, ok)
	}
}

func TestSchemaCopiesMatchAndKeepMigrations(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("test source path unavailable")
	}
	dbSchema, err := os.ReadFile(filepath.Join(filepath.Dir(file), "..", "db", "schema.sql"))
	if err != nil {
		t.Fatal(err)
	}
	if string(dbSchema) != schemaSQL {
		t.Fatal("db/schema.sql drifted from embedded server/schema.sql")
	}
	for _, migration := range []string{"contradicted", "contradiction_note", "ALTER TABLE traffic ADD COLUMN IF NOT EXISTS intent_id", "traffic_intent_idx", "app_models", "test_plans", "acknowledged_at", "authz_note", "findings_dedup_idx", "corroborated", "auth_bootstrap", "CHECK (singleton)", "auth_bootstrap.initialized OR EXCLUDED.initialized"} {
		if !strings.Contains(schemaSQL, migration) {
			t.Errorf("missing migration %q", migration)
		}
	}
}
