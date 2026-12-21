package main

import (
	"database/sql"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Every database in these tests is built from scratch inside t.TempDir(). None of
// them opens, copies or changes the real %APPDATA%\ProxyForge\traffic.db.

// v0Columns are the version-0 columns, in table order.
var v0Columns = []string{
	"id", "timestamp", "method", "url", "host", "status_code", "request_body_size",
	"response_body_size", "truncated", "aborted", "request_headers", "response_headers",
	"request_body", "response_body",
}

// openV0 opens a new database holding only the version-0 table, with the app's
// SQLite settings.
func openV0(t *testing.T) *sql.DB {
	t.Helper()
	db, err := openSQLite(filepath.Join(t.TempDir(), "traffic.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := db.Exec(schema); err != nil {
		t.Fatal(err)
	}
	return db
}

// insertV0Rows adds rows covering NULLs, binary bodies and ordinary text.
func insertV0Rows(t *testing.T, db *sql.DB) {
	t.Helper()
	binReq := []byte{0x00, 0x01, 0xff, 0xfe, 0x80, 0x00, 'x'}
	binResp := []byte{0x1f, 0x8b, 0x08, 0x00, 0x00, 0xff, 0x00, 0x7f}
	rows := [][]any{
		// An ordinary complete exchange.
		{"2026-12-01T10:00:00.000Z", "GET", "http://a.test/one?q=1", "a.test", 200, 0, 5, 0, 0,
			`{"Accept":["*/*"]}`, `{"Content-Type":["text/plain"]}`, nil, []byte("hello")},
		// No response arrived: NULL status, NULL response headers, NULL size.
		{"2026-12-01T10:00:01.000Z", "POST", "http://b.test/form", "b.test", nil, 3, nil, 0, 1,
			`{"Content-Type":["application/x-www-form-urlencoded"]}`, nil, []byte("a=b"), nil},
		// Binary request and response bodies, truncated.
		{"2026-12-01T10:00:02.000Z", "PUT", "https://c.test/bin", "c.test", 201, len(binReq), 999999, 1, 0,
			`{"Content-Type":["application/octet-stream"]}`, `{"Content-Encoding":["gzip"]}`, binReq, binResp},
	}
	for _, r := range rows {
		if _, err := db.Exec(`INSERT INTO traffic (
			timestamp, method, url, host, status_code, request_body_size, response_body_size,
			truncated, aborted, request_headers, response_headers, request_body, response_body
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, r...); err != nil {
			t.Fatal(err)
		}
	}
}

// snapshotV0 returns every version-0 value of every row as an exact SQL literal
// (quote() writes blobs as X'..' hex and keeps NULL distinct from empty), with its
// storage type, so two snapshots are equal only if the data is byte-for-byte equal.
func snapshotV0(t *testing.T, db *sql.DB) []string {
	t.Helper()
	exprs := make([]string, len(v0Columns))
	for i, c := range v0Columns {
		exprs[i] = "typeof(" + c + ") || ':' || quote(" + c + ")"
	}
	rows, err := db.Query(`SELECT ` + strings.Join(exprs, ", ") + ` FROM traffic ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		vals := make([]string, len(v0Columns))
		ptrs := make([]any, len(vals))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			t.Fatal(err)
		}
		out = append(out, strings.Join(vals, " | "))
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func userVersion(t *testing.T, db *sql.DB) int {
	t.Helper()
	var v int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func setUserVersion(t *testing.T, db *sql.DB, v string) {
	t.Helper()
	if _, err := db.Exec(`PRAGMA user_version = ` + v); err != nil {
		t.Fatal(err)
	}
}

// columns returns the traffic table's column names in order.
func columns(t *testing.T, db *sql.DB) []string {
	t.Helper()
	rows, err := db.Query(`SELECT name FROM pragma_table_info('traffic') ORDER BY cid`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		names = append(names, n)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return names
}

var v1Columns = append(slices.Clone(v0Columns), "request_edited", "response_edited")

// v2Columns are the traffic columns once the passive scanner's step has run.
var v2Columns = append(slices.Clone(v1Columns), "scanned")

func TestMigrateFromV0(t *testing.T) {
	db := openV0(t)
	insertV0Rows(t, db)
	before := snapshotV0(t, db)
	if len(before) != 3 {
		t.Fatalf("expected 3 rows, got %d", len(before))
	}
	if v := userVersion(t, db); v != 0 {
		t.Fatalf("fresh version-0 database has user_version %d", v)
	}

	if err := migrate(db); err != nil {
		t.Fatal(err)
	}

	if v := userVersion(t, db); v != 3 {
		t.Errorf("user_version = %d, want 3", v)
	}
	if got := columns(t, db); !slices.Equal(got, v2Columns) {
		t.Errorf("columns = %v, want %v", got, v2Columns)
	}
	var count, nonZero int
	if err := db.QueryRow(`SELECT COUNT(*), COUNT(*) FILTER (WHERE request_edited != 0 OR response_edited != 0 OR request_edited IS NULL OR response_edited IS NULL) FROM traffic`).Scan(&count, &nonZero); err != nil {
		t.Fatal(err)
	}
	if count != 3 || nonZero != 0 {
		t.Errorf("rows = %d, rows with an edited flag not 0 = %d", count, nonZero)
	}
	if after := snapshotV0(t, db); !slices.Equal(before, after) {
		t.Errorf("old values changed:\nbefore %q\nafter  %q", before, after)
	}
	for _, r := range before {
		t.Log(r)
	}
}

func TestMigrateRunsOnce(t *testing.T) {
	db := openV0(t)
	insertV0Rows(t, db)
	if err := migrate(db); err != nil {
		t.Fatal(err)
	}
	before := snapshotV0(t, db)
	if err := migrate(db); err != nil {
		t.Fatalf("second migrate: %v", err)
	}
	if v := userVersion(t, db); v != 3 {
		t.Errorf("user_version = %d, want 3", v)
	}
	if got := columns(t, db); !slices.Equal(got, v2Columns) {
		t.Errorf("columns = %v, want %v", got, v2Columns)
	}
	if after := snapshotV0(t, db); !slices.Equal(before, after) {
		t.Errorf("second migrate changed rows")
	}
}

func TestMigrateRollsBackOnFailure(t *testing.T) {
	db := openV0(t)
	insertV0Rows(t, db)
	before := snapshotV0(t, db)

	forced := errors.New("forced failure after the first ALTER")
	called := false
	migrateFailAfterFirstStep = func() error { called = true; return forced }
	t.Cleanup(func() { migrateFailAfterFirstStep = nil })

	err := migrate(db)
	if !errors.Is(err, forced) {
		t.Fatalf("migrate error = %v, want the forced failure", err)
	}
	if !called {
		t.Fatal("failure hook was not called")
	}
	t.Logf("migrate returned: %v", err)

	if v := userVersion(t, db); v != 0 {
		t.Errorf("user_version = %d, want 0", v)
	}
	if got := columns(t, db); !slices.Equal(got, v0Columns) {
		t.Errorf("columns = %v, want only the version-0 columns", got)
	}
	if after := snapshotV0(t, db); !slices.Equal(before, after) {
		t.Errorf("rows changed after rollback")
	}

	// The database is still usable and migrates cleanly once the failure is gone.
	migrateFailAfterFirstStep = nil
	if err := migrate(db); err != nil {
		t.Fatalf("migrate after rollback: %v", err)
	}
	if v := userVersion(t, db); v != 3 {
		t.Errorf("user_version after retry = %d, want 3", v)
	}
}

func TestMigrateRefusesOtherVersions(t *testing.T) {
	for _, v := range []string{"4", "-1"} {
		t.Run(v, func(t *testing.T) {
			db := openV0(t)
			insertV0Rows(t, db)
			setUserVersion(t, db, v)
			before := snapshotV0(t, db)

			err := migrate(db)
			if err == nil {
				t.Fatal("migrate accepted an unknown version")
			}
			msg := err.Error()
			if !strings.Contains(msg, "different version of ProxyForge") || !strings.Contains(msg, "version "+v) || !strings.Contains(msg, "left unchanged") {
				t.Errorf("error does not explain the problem: %q", msg)
			}
			t.Logf("migrate returned: %v", err)

			var got int
			if err := db.QueryRow(`PRAGMA user_version`).Scan(&got); err != nil {
				t.Fatal(err)
			}
			if want := map[string]int{"4": 4, "-1": -1}[v]; got != want {
				t.Errorf("user_version = %d, want %d", got, want)
			}
			if cols := columns(t, db); !slices.Equal(cols, v0Columns) {
				t.Errorf("columns = %v, want only the version-0 columns", cols)
			}
			if after := snapshotV0(t, db); !slices.Equal(before, after) {
				t.Errorf("rows changed")
			}
		})
	}
}

func TestOpenStoreFreshDatabase(t *testing.T) {
	appData := t.TempDir()
	t.Setenv("APPDATA", appData)
	t.Setenv("XDG_CONFIG_HOME", appData)

	store, path, err := openStore()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.db.Close() })

	want := filepath.Join(appData, "ProxyForge", "traffic.db")
	if path != want {
		t.Fatalf("database path = %s, want %s", path, want)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	if v := userVersion(t, store.db); v != 3 {
		t.Errorf("user_version = %d, want 3", v)
	}
	if got := columns(t, store.db); !slices.Equal(got, v2Columns) {
		t.Errorf("columns = %v, want %v", got, v2Columns)
	}
}

func TestEditedFlagsRoundTrip(t *testing.T) {
	store := testStore(t)
	edited := &exchange{
		timestamp: "2026-12-14T00:00:00.000Z", method: "POST", url: "http://e.test/edited", host: "e.test",
		status: status(200), respBodySize: new(int64), reqHeader: http.Header{"A": {"1"}}, respHeader: http.Header{},
		requestEdited: true, responseEdited: true,
	}
	plain := &exchange{
		timestamp: "2026-12-14T00:00:01.000Z", method: "GET", url: "http://e.test/plain", host: "e.test",
		status: status(200), respBodySize: new(int64), reqHeader: http.Header{}, respHeader: http.Header{},
	}
	for _, e := range []*exchange{edited, plain} {
		if err := store.save(e); err != nil {
			t.Fatal(err)
		}
	}
	want := map[int64]bool{edited.id: true, plain.id: false}

	list, err := store.list(10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 {
		t.Fatalf("list returned %d rows", len(list))
	}
	for _, e := range list {
		if e.requestEdited != want[e.id] || e.responseEdited != want[e.id] {
			t.Errorf("list #%d: requestEdited=%v responseEdited=%v, want %v", e.id, e.requestEdited, e.responseEdited, want[e.id])
		}
		s := summarize(e)
		if s.RequestEdited != want[e.id] || s.ResponseEdited != want[e.id] {
			t.Errorf("summarize #%d: RequestEdited=%v ResponseEdited=%v, want %v", e.id, s.RequestEdited, s.ResponseEdited, want[e.id])
		}
	}

	svc := &TrafficService{store: store}
	for id, flag := range want {
		e, err := store.get(id)
		if err != nil {
			t.Fatal(err)
		}
		if e.requestEdited != flag || e.responseEdited != flag {
			t.Errorf("get #%d: requestEdited=%v responseEdited=%v, want %v", id, e.requestEdited, e.responseEdited, flag)
		}
		d, err := svc.GetTrafficDetail(id)
		if err != nil {
			t.Fatal(err)
		}
		if d.Summary.RequestEdited != flag || d.Summary.ResponseEdited != flag {
			t.Errorf("GetTrafficDetail #%d: RequestEdited=%v ResponseEdited=%v, want %v", id, d.Summary.RequestEdited, d.Summary.ResponseEdited, flag)
		}
	}

	// Mixed flags are stored independently.
	mixed := &exchange{
		timestamp: "2026-12-14T00:00:02.000Z", method: "GET", url: "http://e.test/mixed", host: "e.test",
		reqHeader: http.Header{}, requestEdited: false, responseEdited: true,
	}
	if err := store.save(mixed); err != nil {
		t.Fatal(err)
	}
	if e, err := store.get(mixed.id); err != nil {
		t.Fatal(err)
	} else if e.requestEdited || !e.responseEdited {
		t.Errorf("mixed: requestEdited=%v responseEdited=%v", e.requestEdited, e.responseEdited)
	}
}

func TestOldStyleInsertStillWorks(t *testing.T) {
	store := testStore(t)
	// An older ProxyForge build names only the version-0 columns.
	res, err := store.db.Exec(`INSERT INTO traffic (
		timestamp, method, url, host, status_code, request_body_size, response_body_size,
		truncated, aborted, request_headers, response_headers, request_body, response_body
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		"2026-12-14T00:00:00.000Z", "GET", "http://old.test/", "old.test", 200, 0, 2, 0, 0,
		`{}`, `{}`, nil, []byte("ok"))
	if err != nil {
		t.Fatal(err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	var reqEdited, respEdited int
	if err := store.db.QueryRow(`SELECT request_edited, response_edited FROM traffic WHERE id = ?`, id).Scan(&reqEdited, &respEdited); err != nil {
		t.Fatal(err)
	}
	if reqEdited != 0 || respEdited != 0 {
		t.Errorf("request_edited=%d response_edited=%d, want 0 and 0", reqEdited, respEdited)
	}
	e, err := store.get(id)
	if err != nil {
		t.Fatal(err)
	}
	if e.requestEdited || e.responseEdited {
		t.Errorf("get: requestEdited=%v responseEdited=%v", e.requestEdited, e.responseEdited)
	}
}
