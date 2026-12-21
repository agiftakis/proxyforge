package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"

	_ "modernc.org/sqlite" // pure-Go SQLite driver, keeps the build CGO-free
)

// Headers are JSON objects mapping each name to its list of values. Bodies are the
// raw bytes as transferred, so still compressed if Content-Encoding says so.
//
// The *_body_size columns count every byte transferred, even when the stored body
// was capped. response_body_size is NULL if it is unknown: no response arrived, or
// it was an open-ended stream that isn't recorded.
//
// truncated is 1 if a body passed the size cap in an otherwise complete exchange.
// aborted is 1 if the exchange ended early, so any stored body may be partial. If
// no response arrived at all, status_code and response_headers are NULL.
//
// Bodies come last so that SQLite can list the other columns without reading them.
//
// This constant is the version-0 table and must stay exactly that FOREVER. Every
// later column comes only from a numbered step in migrate.go: adding a column here
// would make migrate fail on fresh databases with "duplicate column". Version 1
// adds request_edited and response_edited (1 if the request or response was
// edited in Intercept before being sent on).
const schema = `
CREATE TABLE IF NOT EXISTS traffic (
	id                 INTEGER PRIMARY KEY AUTOINCREMENT,
	timestamp          TEXT    NOT NULL, -- when ProxyForge passed the request on to the website (after any Intercept pause), UTC
	method             TEXT    NOT NULL,
	url                TEXT    NOT NULL,
	host               TEXT    NOT NULL,
	status_code        INTEGER,
	request_body_size  INTEGER NOT NULL,
	response_body_size INTEGER,
	truncated          INTEGER NOT NULL DEFAULT 0,
	aborted            INTEGER NOT NULL DEFAULT 0,
	request_headers    TEXT    NOT NULL,
	response_headers   TEXT,
	request_body       BLOB,
	response_body      BLOB
)`

// exchange is one request with its matching response, if one arrived.
type exchange struct {
	id           int64
	timestamp    string
	method       string
	url          string
	host         string
	status       *int // nil if no response arrived
	reqBodySize  int64
	respBodySize *int64 // nil if unknown
	truncated    bool
	aborted      bool
	reqHeader    http.Header
	respHeader   http.Header
	reqBody      []byte
	respBody     []byte
	// requestEdited and responseEdited are true if the request or response was
	// edited in Intercept before being sent on.
	requestEdited  bool
	responseEdited bool
}

// trafficStore persists captured traffic to a local SQLite database.
type trafficStore struct {
	db *sql.DB
}

// openStore opens the traffic database in the app-data folder, creating it on
// first run, and returns it with its path.
func openStore() (*trafficStore, string, error) {
	// %APPDATA% on Windows.
	configDir, err := os.UserConfigDir()
	if err != nil {
		return nil, "", err
	}
	dir := filepath.Join(configDir, "ProxyForge")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, "", err
	}
	path := filepath.Join(dir, "traffic.db")

	// Captured traffic includes cookies and passwords, so create the file readable
	// by the current user only. SQLite treats an empty file as a new database.
	f, err := createPrivateFile(path)
	if err == nil {
		err = f.Close()
	}
	if err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, "", err
	}

	db, err := openDatabase(path)
	if err != nil {
		return nil, "", err
	}
	return &trafficStore{db: db}, path, nil
}

// openSQLite opens the SQLite file at path with the settings the app uses. It is
// the only place SQLite is opened, so tests use exactly the app's settings.
func openSQLite(path string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)")
	if err != nil {
		return nil, err
	}
	// Proxy handlers run in parallel but SQLite allows one writer at a time, so
	// share a single connection. WAL keeps other readers from blocking it.
	db.SetMaxOpenConns(1)
	return db, nil
}

// openDatabase opens the traffic database at path and brings it to the current
// schema: the version-0 table, then every migration step. On error it closes the
// database.
func openDatabase(path string) (*sql.DB, error) {
	db, err := openSQLite(path)
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(schema); err != nil {
		return nil, errors.Join(fmt.Errorf("open %s: %w", path, err), db.Close())
	}
	if err := migrate(db); err != nil {
		return nil, errors.Join(fmt.Errorf("open %s: %w", path, err), db.Close())
	}
	return db, nil
}

// save inserts e and sets its id.
func (s *trafficStore) save(e *exchange) error {
	reqHeader, err := json.Marshal(e.reqHeader)
	if err != nil {
		return err
	}
	var respHeader any // NULL without a response
	if e.status != nil {
		h, err := json.Marshal(e.respHeader)
		if err != nil {
			return err
		}
		respHeader = string(h)
	}
	result, err := s.db.Exec(`INSERT INTO traffic (
		timestamp, method, url, host, status_code, request_body_size, response_body_size,
		truncated, aborted, request_edited, response_edited,
		request_headers, response_headers, request_body, response_body
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.timestamp, e.method, e.url, e.host, e.status, e.reqBodySize, e.respBodySize,
		e.truncated, e.aborted, e.requestEdited, e.responseEdited,
		string(reqHeader), respHeader, e.reqBody, e.respBody)
	if err != nil {
		return err
	}
	e.id, err = result.LastInsertId()
	return err
}

const summaryColumns = `id, timestamp, method, url, host, status_code, request_body_size, response_body_size, truncated, aborted, request_edited, response_edited`

// summaryFields returns scan targets matching summaryColumns.
func (e *exchange) summaryFields() []any {
	return []any{&e.id, &e.timestamp, &e.method, &e.url, &e.host, &e.status, &e.reqBodySize, &e.respBodySize, &e.truncated, &e.aborted, &e.requestEdited, &e.responseEdited}
}

// list returns exchanges newest first, without their headers and bodies.
func (s *trafficStore) list(limit, offset int) ([]*exchange, error) {
	rows, err := s.db.Query(`SELECT `+summaryColumns+` FROM traffic ORDER BY id DESC LIMIT ? OFFSET ?`, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []*exchange
	for rows.Next() {
		e := &exchange{}
		if err := rows.Scan(e.summaryFields()...); err != nil {
			return nil, err
		}
		list = append(list, e)
	}
	return list, rows.Err()
}

// get returns one complete exchange, or sql.ErrNoRows if there is none with that id.
func (s *trafficStore) get(id int64) (*exchange, error) {
	e := &exchange{}
	var reqHeader string
	var respHeader sql.NullString
	err := s.db.QueryRow(`SELECT `+summaryColumns+`, request_headers, response_headers, request_body, response_body
		FROM traffic WHERE id = ?`, id).
		Scan(append(e.summaryFields(), &reqHeader, &respHeader, &e.reqBody, &e.respBody)...)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(reqHeader), &e.reqHeader); err != nil {
		return nil, err
	}
	if respHeader.Valid {
		if err := json.Unmarshal([]byte(respHeader.String), &e.respHeader); err != nil {
			return nil, err
		}
	}
	return e, nil
}

// clear deletes all traffic and returns the highest id ever used. Ids are never
// reused, so any row at or below it is gone.
func (s *trafficStore) clear() (int64, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	var lastID int64
	if err := tx.QueryRow(`SELECT COALESCE(MAX(seq), 0) FROM sqlite_sequence WHERE name = 'traffic'`).Scan(&lastID); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`DELETE FROM traffic`); err != nil {
		return 0, err
	}
	// Findings are derived from traffic and point at its rows, so they go too:
	// a finding whose example exchange no longer exists would be a dead end.
	if _, err := tx.Exec(`DELETE FROM findings`); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}

	// Deleted rows can linger in the files, and they may hold passwords and tokens.
	// The rows are already gone from the table, so a failure here is only logged.
	if _, err := s.db.Exec(`VACUUM; PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		log.Printf("cleared traffic, but could not shrink the database file: %v", err)
	}
	return lastID, nil
}
