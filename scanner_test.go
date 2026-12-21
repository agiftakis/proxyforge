package main

import (
	"net/http"
	"path/filepath"
	"strings"
	"testing"
)

// Every database in these tests is built from scratch inside t.TempDir(). None of
// them opens, copies or changes the real %APPDATA%\ProxyForge\traffic.db.

// htmlExchange builds a saved exchange serving body as HTML from url.
func htmlExchange(ts, url, host, body string, headers http.Header) *exchange {
	size := int64(len(body))
	h := http.Header{"Content-Type": {"text/html; charset=utf-8"}}
	for k, v := range headers {
		h[k] = v
	}
	return &exchange{
		timestamp: ts, method: "GET", url: url, host: host,
		status: status(200), respBodySize: &size,
		reqHeader: http.Header{}, respHeader: h, respBody: []byte(body),
	}
}

func hitsByRule(hits []findingHit) map[string]findingHit {
	out := map[string]findingHit{}
	for _, h := range hits {
		out[h.ruleID+"|"+h.subject] = h
	}
	return out
}

func TestScanBareHTTPLoginPage(t *testing.T) {
	e := htmlExchange("2026-12-21T00:00:00.000Z", "http://bad.test/login", "bad.test",
		`<html><body><form><input type="password" name="p"></form></body></html>`, nil)
	got := hitsByRule(scanExchange(e))
	for _, rule := range []string{"missing-csp|", "missing-nosniff|", "missing-clickjacking-protection|", "password-field-over-http|"} {
		if _, ok := got[rule]; !ok {
			t.Errorf("expected %s to fire; got %v", rule, got)
		}
	}
	if hit := got["password-field-over-http|"]; hit.severity != severityMedium {
		t.Errorf("password field severity = %q, want medium", hit.severity)
	}
	// HTTPS-only rules stay silent on a plain-HTTP page.
	for _, rule := range []string{"missing-hsts|", "mixed-content|", "cookie-no-secure|session"} {
		if _, ok := got[rule]; ok {
			t.Errorf("%s must not fire on plain HTTP", rule)
		}
	}
}

func TestScanCleanHTTPSResponse(t *testing.T) {
	e := htmlExchange("2026-12-21T00:00:00.000Z", "https://good.test/", "good.test",
		`<html><body><p>hello</p></body></html>`, http.Header{
			"Content-Security-Policy":   {"default-src 'self'; frame-ancestors 'none'"},
			"X-Content-Type-Options":    {"nosniff"},
			"Strict-Transport-Security": {"max-age=63072000"},
			"Set-Cookie":                {"session=abc; Path=/; Secure; HttpOnly; SameSite=Lax"},
		})
	if hits := scanExchange(e); len(hits) != 0 {
		t.Errorf("clean response produced findings: %+v", hits)
	}
}

func TestScanCookieFlagsAndValueSecrecy(t *testing.T) {
	e := htmlExchange("2026-12-21T00:00:00.000Z", "https://shop.test/", "shop.test",
		`<html></html>`, http.Header{
			"Content-Security-Policy":   {"default-src 'self'"},
			"X-Content-Type-Options":    {"nosniff"},
			"X-Frame-Options":           {"DENY"},
			"Strict-Transport-Security": {"max-age=63072000"},
			"Set-Cookie":                {"sessionid=SUPERSECRETVALUE; Path=/"},
		})
	got := hitsByRule(scanExchange(e))
	for _, rule := range []string{"cookie-no-secure|sessionid", "cookie-no-httponly|sessionid", "cookie-no-samesite|sessionid"} {
		if _, ok := got[rule]; !ok {
			t.Errorf("expected %s to fire; got %v", rule, got)
		}
	}
	// The cookie's value must never reach a finding, in any field.
	for _, hit := range scanExchange(e) {
		if strings.Contains(hit.detail, "SUPERSECRETVALUE") || strings.Contains(hit.title, "SUPERSECRETVALUE") ||
			strings.Contains(hit.explanation, "SUPERSECRETVALUE") {
			t.Errorf("finding leaked the cookie value: %+v", hit)
		}
	}
}

func TestScanCORSAndBannerAndCacheable(t *testing.T) {
	e := htmlExchange("2026-12-21T00:00:00.000Z", "https://api.test/data", "api.test",
		`<html></html>`, http.Header{
			"Content-Security-Policy":          {"default-src 'self'"},
			"X-Content-Type-Options":           {"nosniff"},
			"X-Frame-Options":                  {"DENY"},
			"Strict-Transport-Security":        {"max-age=63072000"},
			"Access-Control-Allow-Origin":      {"*"},
			"Access-Control-Allow-Credentials": {"true"},
			"Server":                           {"Apache/2.4.41 (Unix)"},
			"X-Powered-By":                     {"PHP/7.4.3"},
			"Set-Cookie":                       {"prefs=x; Path=/; Secure; HttpOnly; SameSite=Strict"},
			"Cache-Control":                    {"public, max-age=3600"},
		})
	got := hitsByRule(scanExchange(e))
	if hit, ok := got["cors-wildcard-credentials|"]; !ok || hit.severity != severityMedium {
		t.Errorf("cors finding = %+v, %v; want a medium hit", hit, ok)
	}
	if _, ok := got["version-disclosure|Server"]; !ok {
		t.Error("Server version banner did not fire")
	}
	if _, ok := got["version-disclosure|X-Powered-By"]; !ok {
		t.Error("X-Powered-By version banner did not fire")
	}
	if _, ok := got["cacheable-sensitive|"]; !ok {
		t.Error("cacheable sensitive response did not fire")
	}

	// A bare product name with no version is not a disclosure, and no-store
	// makes a sensitive response uncacheable.
	e2 := htmlExchange("2026-12-21T00:00:01.000Z", "https://api.test/ok", "api.test",
		`<html></html>`, http.Header{
			"Content-Security-Policy":   {"default-src 'self'"},
			"X-Content-Type-Options":    {"nosniff"},
			"X-Frame-Options":           {"DENY"},
			"Strict-Transport-Security": {"max-age=63072000"},
			"Server":                    {"cloudflare"},
			"Set-Cookie":                {"prefs=x; Path=/; Secure; HttpOnly; SameSite=Strict"},
			"Cache-Control":             {"no-store"},
		})
	for _, hit := range scanExchange(e2) {
		if hit.ruleID == "version-disclosure" || hit.ruleID == "cacheable-sensitive" {
			t.Errorf("unexpected hit on the careful response: %+v", hit)
		}
	}
}

func TestScanMixedContentAndPartialFlag(t *testing.T) {
	e := htmlExchange("2026-12-21T00:00:00.000Z", "https://mix.test/", "mix.test",
		`<html><head><script src="http://cdn.test/x.js"></script></head></html>`, http.Header{
			"Content-Security-Policy":   {"default-src 'self'"},
			"X-Content-Type-Options":    {"nosniff"},
			"X-Frame-Options":           {"DENY"},
			"Strict-Transport-Security": {"max-age=63072000"},
		})
	got := hitsByRule(scanExchange(e))
	hit, ok := got["mixed-content|"]
	if !ok {
		t.Fatalf("mixed content did not fire; got %v", got)
	}
	if hit.partial {
		t.Error("complete body marked partial")
	}

	// The same page, captured with its body capped: the finding must admit
	// its evidence is partial.
	e.truncated = true
	hit = hitsByRule(scanExchange(e))["mixed-content|"]
	if !hit.partial {
		t.Error("truncated body did not mark the finding partial")
	}
}

func TestScanSkipsUndecodableBody(t *testing.T) {
	// Claims gzip but isn't: the body can't be decoded to text, so body rules
	// must stay silent rather than guess — even though the raw bytes contain
	// a password field.
	e := htmlExchange("2026-12-21T00:00:00.000Z", "http://bad.test/login", "bad.test",
		`<html><body><input type="password"></body></html>`, http.Header{
			"Content-Encoding": {"gzip"},
		})
	for _, hit := range scanExchange(e) {
		if hit.ruleID == "password-field-over-http" {
			t.Errorf("body rule fired on an undecodable body: %+v", hit)
		}
	}
}

func TestScanNoResponse(t *testing.T) {
	e := &exchange{
		timestamp: "2026-12-21T00:00:00.000Z", method: "GET", url: "http://gone.test/", host: "gone.test",
		reqHeader: http.Header{},
	}
	if hits := scanExchange(e); hits != nil {
		t.Errorf("exchange without a response produced findings: %+v", hits)
	}
}

func TestScanAndRecordDedupes(t *testing.T) {
	store := testStore(t)
	save := func(ts string) *exchange {
		e := htmlExchange(ts, "http://bad.test/login", "bad.test",
			`<html><body><form><input type="password"></form></body></html>`, nil)
		if err := store.save(e); err != nil {
			t.Fatal(err)
		}
		return e
	}
	first, second := save("2026-12-21T00:00:00.000Z"), save("2026-12-21T00:05:00.000Z")

	if n, err := store.scanAndRecord(first); err != nil || n == 0 {
		t.Fatalf("first scan: %d hits, %v", n, err)
	}
	if n, err := store.scanAndRecord(second); err != nil || n == 0 {
		t.Fatalf("second scan: %d hits, %v", n, err)
	}
	// Scanning the same exchange again records nothing: it was claimed.
	if n, err := store.scanAndRecord(second); err != nil || n != 0 {
		t.Fatalf("rescan of a claimed exchange: %d hits, %v; want 0", n, err)
	}

	findings, err := store.listFindings("")
	if err != nil {
		t.Fatal(err)
	}
	var csp *finding
	for _, f := range findings {
		if f.ruleID == "missing-csp" {
			csp = f
		}
	}
	if csp == nil {
		t.Fatalf("no missing-csp finding in %v", findings)
	}
	if csp.count != 2 {
		t.Errorf("missing-csp count = %d, want 2", csp.count)
	}
	if csp.exampleID != second.id {
		t.Errorf("example = exchange %d, want the newest, %d", csp.exampleID, second.id)
	}
	if csp.firstSeen != "2026-12-21T00:00:00.000Z" || csp.lastSeen != "2026-12-21T00:05:00.000Z" {
		t.Errorf("first/last seen = %q/%q", csp.firstSeen, csp.lastSeen)
	}

	// The host filter keeps only matching hosts.
	if rows, err := store.listFindings("other.test"); err != nil || len(rows) != 0 {
		t.Errorf("filter for another host: %d rows, %v", len(rows), err)
	}
	if rows, err := store.listFindings("BAD"); err != nil || len(rows) == 0 {
		t.Errorf("case-insensitive filter: %d rows, %v", len(rows), err)
	}
}

func TestScanHistoryBackfillIsIdempotent(t *testing.T) {
	store := testStore(t)
	for _, ts := range []string{"2026-12-21T00:00:00.000Z", "2026-12-21T00:01:00.000Z"} {
		e := htmlExchange(ts, "http://old.test/", "old.test", `<html></html>`, nil)
		if err := store.save(e); err != nil {
			t.Fatal(err)
		}
	}

	svc := &ScannerService{store: store}
	res := svc.ScanHistory()
	if res.Error != nil {
		t.Fatalf("backfill: %v", res.Error)
	}
	if res.Scanned != 2 || res.Findings == 0 {
		t.Errorf("backfill scanned %d exchanges with %d findings, want 2 and some", res.Scanned, res.Findings)
	}
	before, err := store.listFindings("")
	if err != nil || len(before) == 0 {
		t.Fatalf("findings after backfill: %d, %v", len(before), err)
	}

	res = svc.ScanHistory()
	if res.Error != nil || res.Scanned != 0 || res.Findings != 0 {
		t.Errorf("second backfill = %+v, want nothing left to scan", res)
	}
	after, err := store.listFindings("")
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(before) {
		t.Fatalf("second backfill changed the findings: %d -> %d", len(before), len(after))
	}
	for i := range before {
		if after[i].count != before[i].count {
			t.Errorf("finding %s count changed on re-backfill: %d -> %d", before[i].ruleID, before[i].count, after[i].count)
		}
	}
}

func TestFindingsSurviveReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "traffic.db")
	db, err := openDatabase(path)
	if err != nil {
		t.Fatal(err)
	}
	store := &trafficStore{db: db}
	e := htmlExchange("2026-12-21T00:00:00.000Z", "http://bad.test/", "bad.test", `<html></html>`, nil)
	if err := store.save(e); err != nil {
		t.Fatal(err)
	}
	if _, err := store.scanAndRecord(e); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	db2, err := openDatabase(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	findings, err := (&trafficStore{db: db2}).listFindings("")
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) == 0 {
		t.Error("findings did not survive closing and reopening the database")
	}
}

func TestClearTrafficClearsFindings(t *testing.T) {
	store := testStore(t)
	e := htmlExchange("2026-12-21T00:00:00.000Z", "http://bad.test/", "bad.test", `<html></html>`, nil)
	if err := store.save(e); err != nil {
		t.Fatal(err)
	}
	if _, err := store.scanAndRecord(e); err != nil {
		t.Fatal(err)
	}
	if _, err := store.clear(); err != nil {
		t.Fatal(err)
	}
	findings, err := store.listFindings("")
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Errorf("clearing traffic left %d findings behind", len(findings))
	}
}

// TestMigrateV1ToV2 builds a version-1 database by hand and checks it
// migrates cleanly to the current version: the findings table arrives (v2)
// and gains its origin column (v3) on the way.
func TestMigrateV1ToV2(t *testing.T) {
	path := filepath.Join(t.TempDir(), "traffic.db")
	db, err := openSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	// Build a version-1 database by hand: the version-0 table, the version-1
	// columns, user_version 1, and one row.
	if _, err := db.Exec(schema); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`ALTER TABLE traffic ADD COLUMN request_edited INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE traffic ADD COLUMN response_edited INTEGER NOT NULL DEFAULT 0`,
		`PRAGMA user_version = 1`,
		`INSERT INTO traffic (timestamp, method, url, host, request_body_size, request_headers)
		 VALUES ('2026-12-21T00:00:00.000Z', 'GET', 'http://old.test/', 'old.test', 0, '{}')`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()

	db2, err := openDatabase(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	if v := userVersion(t, db2); v != 3 {
		t.Errorf("user_version = %d, want 3", v)
	}
	var name string
	if err := db2.QueryRow(`SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'findings'`).Scan(&name); err != nil {
		t.Errorf("findings table missing after migration: %v", err)
	}
	store := &trafficStore{db: db2}
	pending, err := store.unscanned()
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 1 {
		t.Errorf("pre-scanner exchange not offered to the backfill: %d pending", len(pending))
	}
}
