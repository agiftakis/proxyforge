package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver, keeps the build CGO-free
)

// Headers are JSON objects mapping each name to its list of values. Bodies are the
// raw bytes as transferred, so still compressed if Content-Encoding says so.
//
// truncated is 1 if a body passed the size cap in an otherwise complete exchange.
// aborted is 1 if the exchange ended early, so any stored body may be partial. If
// no response arrived at all, status_code and response_headers are NULL.
const schema = `
CREATE TABLE IF NOT EXISTS traffic (
	id               INTEGER PRIMARY KEY AUTOINCREMENT,
	timestamp        TEXT    NOT NULL, -- when the request arrived, UTC
	method           TEXT    NOT NULL,
	url              TEXT    NOT NULL,
	host             TEXT    NOT NULL,
	request_headers  TEXT    NOT NULL,
	request_body     BLOB,
	status_code      INTEGER,
	response_headers TEXT,
	response_body    BLOB,
	truncated        INTEGER NOT NULL DEFAULT 0,
	aborted          INTEGER NOT NULL DEFAULT 0
)`

// exchange is one request with its matching response, if one arrived.
type exchange struct {
	time       time.Time
	method     string
	url        string
	host       string
	reqHeader  http.Header
	reqBody    []byte
	status     int // 0 if no response arrived
	respHeader http.Header
	respBody   []byte
	truncated  bool
	aborted    bool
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

	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)")
	if err != nil {
		return nil, "", err
	}
	// Proxy handlers run in parallel but SQLite allows one writer at a time, so
	// share a single connection. WAL keeps other readers from blocking it.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		return nil, "", errors.Join(fmt.Errorf("open %s: %w", path, err), db.Close())
	}
	return &trafficStore{db: db}, path, nil
}

func (s *trafficStore) save(e *exchange) error {
	reqHeader, err := json.Marshal(e.reqHeader)
	if err != nil {
		return err
	}
	var status, respHeader any // NULL without a response
	if e.status != 0 {
		h, err := json.Marshal(e.respHeader)
		if err != nil {
			return err
		}
		status, respHeader = e.status, string(h)
	}
	_, err = s.db.Exec(`INSERT INTO traffic (
		timestamp, method, url, host, request_headers, request_body,
		status_code, response_headers, response_body, truncated, aborted
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.time.UTC().Format("2006-01-02T15:04:05.000Z"), e.method, e.url, e.host, string(reqHeader), e.reqBody,
		status, respHeader, e.respBody, e.truncated, e.aborted)
	return err
}
