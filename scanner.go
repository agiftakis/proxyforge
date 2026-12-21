package main

import (
	"database/sql"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// findingsSchema is the passive scanner's table, created by migration step 2 in
// migrate.go. A finding is one rule firing on one host (plus a subject, where a
// rule has one: a cookie name, a header name), deduplicated: count says how many
// exchanges showed it, first_seen and last_seen are exchange timestamps, and
// example_id is the newest exchange that showed it, so the evidence is one click
// away in History. Cookie values are never stored here — only the cookie's name
// and what was wrong with it.
const findingsSchema = `
CREATE TABLE IF NOT EXISTS findings (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	host        TEXT    NOT NULL,
	rule_id     TEXT    NOT NULL,
	subject     TEXT    NOT NULL DEFAULT '',
	severity    TEXT    NOT NULL, -- medium, low or info
	title       TEXT    NOT NULL,
	explanation TEXT    NOT NULL,
	detail      TEXT    NOT NULL, -- the newest example's specifics, capped
	count       INTEGER NOT NULL DEFAULT 0,
	first_seen  TEXT    NOT NULL,
	last_seen   TEXT    NOT NULL,
	example_id  INTEGER NOT NULL, -- traffic.id of the newest example exchange
	partial     INTEGER NOT NULL DEFAULT 0, -- 1 if the evidence came from a partial body
	UNIQUE(host, rule_id, subject)
)`

// findingsV3Schema is the findings table as migration step 3 rebuilds it:
// the version-2 columns plus origin, with the dedupe key widened to match.
// A fresh database reaches it by running steps 2 then 3 in migrate.go.
const findingsV3Schema = `
CREATE TABLE findings_v3 (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	host        TEXT    NOT NULL,
	rule_id     TEXT    NOT NULL,
	subject     TEXT    NOT NULL DEFAULT '',
	severity    TEXT    NOT NULL, -- critical, high, medium, low, info or unknown
	title       TEXT    NOT NULL,
	explanation TEXT    NOT NULL,
	detail      TEXT    NOT NULL, -- the newest example's specifics, capped
	count       INTEGER NOT NULL DEFAULT 0,
	first_seen  TEXT    NOT NULL,
	last_seen   TEXT    NOT NULL,
	example_id  INTEGER NOT NULL, -- traffic.id of the newest example exchange; 0 for active findings, which have none
	partial     INTEGER NOT NULL DEFAULT 0, -- 1 if the evidence came from a partial body
	origin      TEXT    NOT NULL DEFAULT 'passive', -- passive or active
	UNIQUE(host, rule_id, subject, origin)
)`

// Finding origins: where a finding came from. Passive findings are the
// Phase 5 rules over captured traffic; active findings are the Phase 6
// Nuclei scanner's template matches.
const (
	originPassive = "passive"
	originActive  = "active"
)

// Severities, as the Scanner screen shows them. Passive checks rarely justify
// High, and inflating them would be dishonest, so the passive rules use only
// medium, low and info. Active findings keep Nuclei's own severity, which
// runs the full range.
const (
	severityCritical = "critical"
	severityHigh     = "high"
	severityMedium   = "medium"
	severityLow      = "low"
	severityInfo     = "info"
	severityUnknown  = "unknown"
)

// maxFindingDetail caps a finding's stored detail text.
const maxFindingDetail = 300

// findingHit is one rule firing on one exchange, before deduplication.
type findingHit struct {
	ruleID      string
	severity    string
	title       string
	explanation string
	// subject distinguishes findings of one rule on one host: a cookie name or
	// a header name. Empty when the rule has no subject.
	subject string
	// detail is what was seen on this exchange. It never holds a cookie value
	// or a credential.
	detail string
	// partial is true when the evidence came from a body that was capped or
	// cut short, so the finding says so rather than pretending completeness.
	partial bool
}

// finding is a deduplicated row of the findings table.
type finding struct {
	id          int64
	host        string
	ruleID      string
	subject     string
	severity    string
	title       string
	explanation string
	detail      string
	count       int
	firstSeen   string
	lastSeen    string
	exampleID   int64
	partial     bool
	origin      string
}

var (
	passwordFieldPattern = regexp.MustCompile(`(?i)type\s*=\s*["']?password[\s"'/>]`)
	mixedContentPattern  = regexp.MustCompile(`(?i)(?:src|href)\s*=\s*["']http://`)
	versionPattern       = regexp.MustCompile(`\d+\.\d+|/\d`)
)

// scanExchange runs every passive rule over one captured exchange and returns
// what fired. It only reads the exchange: the scanner has no send path at all.
// An exchange with no response has nothing to check.
func scanExchange(e *exchange) []findingHit {
	if e.status == nil {
		return nil
	}
	resp := e.respHeader
	isHTTPS := strings.HasPrefix(strings.ToLower(e.url), "https://")
	isHTTP := strings.HasPrefix(strings.ToLower(e.url), "http://")
	contentType := resp.Get("Content-Type")
	mediaType, _, _ := strings.Cut(contentType, ";")
	isHTML := strings.EqualFold(strings.TrimSpace(mediaType), "text/html")
	where := e.method + " " + e.url

	var hits []findingHit
	add := func(hit findingHit) {
		hit.detail = capText(hit.detail, maxFindingDetail)
		hits = append(hits, hit)
	}

	csp := resp.Get("Content-Security-Policy")
	if isHTML && csp == "" {
		add(findingHit{
			ruleID:      "missing-csp",
			severity:    severityLow,
			title:       "Missing Content-Security-Policy",
			explanation: "The page has no Content-Security-Policy header, so the browser places no limits on what the page may load or run. A cross-site scripting flaw anywhere on the page would have nothing containing it.",
			detail:      "No Content-Security-Policy header on " + where,
		})
	}
	if !strings.EqualFold(resp.Get("X-Content-Type-Options"), "nosniff") {
		add(findingHit{
			ruleID:      "missing-nosniff",
			severity:    severityLow,
			title:       "Missing X-Content-Type-Options: nosniff",
			explanation: "Without X-Content-Type-Options: nosniff, browsers may sniff a response's real type and treat it as something more dangerous than the server declared — a text upload can be run as HTML, for instance.",
			detail:      "No X-Content-Type-Options: nosniff header on " + where,
		})
	}
	if isHTML && resp.Get("X-Frame-Options") == "" && !strings.Contains(strings.ToLower(csp), "frame-ancestors") {
		add(findingHit{
			ruleID:      "missing-clickjacking-protection",
			severity:    severityLow,
			title:       "No clickjacking protection",
			explanation: "The page sets neither X-Frame-Options nor a Content-Security-Policy frame-ancestors directive, so any other site can frame it and overlay it — the setup for clickjacking attacks on whoever is logged in.",
			detail:      "No X-Frame-Options or CSP frame-ancestors on " + where,
		})
	}
	if isHTTPS && resp.Get("Strict-Transport-Security") == "" {
		add(findingHit{
			ruleID:      "missing-hsts",
			severity:    severityLow,
			title:       "HTTPS without Strict-Transport-Security",
			explanation: "The site is served over HTTPS but sends no Strict-Transport-Security header, so a browser will still accept a plain-HTTP first connection to it — the gap SSL-stripping attacks downgrade.",
			detail:      "No Strict-Transport-Security header on " + where,
		})
	}

	for _, raw := range resp.Values("Set-Cookie") {
		name, attrs := parseSetCookie(raw)
		if name == "" {
			continue
		}
		if isHTTPS && !attrs["secure"] {
			add(findingHit{
				ruleID:      "cookie-no-secure",
				severity:    severityLow,
				title:       "Cookie set without Secure",
				explanation: "The cookie was set by an HTTPS page without the Secure flag, so the browser will also send it over plain HTTP, where anyone on the path can read it.",
				subject:     name,
				detail:      fmt.Sprintf("Cookie %q was set over HTTPS without the Secure flag.", name),
			})
		}
		if !attrs["httponly"] {
			add(findingHit{
				ruleID:      "cookie-no-httponly",
				severity:    severityLow,
				title:       "Cookie set without HttpOnly",
				explanation: "The cookie has no HttpOnly flag, so any script running on the page can read it. If it is a session cookie, one cross-site scripting flaw is enough to steal it.",
				subject:     name,
				detail:      fmt.Sprintf("Cookie %q was set without the HttpOnly flag.", name),
			})
		}
		if _, ok := attrs["samesite"]; !ok {
			add(findingHit{
				ruleID:      "cookie-no-samesite",
				severity:    severityInfo,
				title:       "Cookie set without SameSite",
				explanation: "The cookie has no SameSite attribute, so how it travels on cross-site requests is left to each browser's default rather than the site's own choice.",
				subject:     name,
				detail:      fmt.Sprintf("Cookie %q was set without a SameSite attribute.", name),
			})
		}
	}

	if strings.TrimSpace(resp.Get("Access-Control-Allow-Origin")) == "*" &&
		strings.EqualFold(strings.TrimSpace(resp.Get("Access-Control-Allow-Credentials")), "true") {
		add(findingHit{
			ruleID:      "cors-wildcard-credentials",
			severity:    severityMedium,
			title:       "CORS: any origin, with credentials",
			explanation: "The response allows any website to read it (Access-Control-Allow-Origin: *) and allows credentialed requests (Access-Control-Allow-Credentials: true). Browsers block the wildcard with credentials for direct reads, but the combination signals a permissive CORS policy that often turns out to reflect origins instead — worth a close look.",
			detail:      "Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true on " + where,
		})
	}

	for _, header := range []string{"Server", "X-Powered-By"} {
		if value := resp.Get(header); value != "" && versionPattern.MatchString(value) {
			add(findingHit{
				ruleID:      "version-disclosure",
				severity:    severityInfo,
				title:       "Server banner discloses a version",
				explanation: "The response names its server software and version. That saves an attacker the fingerprinting step: they can go straight to the vulnerabilities known for that exact version.",
				subject:     header,
				detail:      fmt.Sprintf("%s: %s on %s", header, value, where),
			})
		}
	}

	sensitive := len(resp.Values("Set-Cookie")) > 0 || e.reqHeader.Get("Authorization") != ""
	if sensitive && cacheable(resp.Get("Cache-Control")) {
		why := "sets a cookie"
		if len(resp.Values("Set-Cookie")) == 0 {
			why = "answers a request that carried an Authorization header"
		}
		add(findingHit{
			ruleID:      "cacheable-sensitive",
			severity:    severityLow,
			title:       "Sensitive response marked cacheable",
			explanation: "The response " + why + ", yet its Cache-Control allows caches to store it. A shared cache — or the browser's own — may then serve one user's sensitive response to someone else.",
			detail:      fmt.Sprintf("Response %s and allows caching (Cache-Control: %s) on %s", why, resp.Get("Cache-Control"), where),
		})
	}

	// Body rules need the decoded body text. A body that can't be decoded to
	// text is skipped, never guessed at; a body that was capped or cut short
	// marks its findings as based on partial evidence.
	if isHTML && len(e.respBody) > 0 {
		decoded := decodeBody(resp, e.respBody, e.respBodySize)
		if !decoded.Binary && decoded.Text != "" {
			partial := e.truncated || e.aborted
			if isHTTP && passwordFieldPattern.MatchString(decoded.Text) {
				add(findingHit{
					ruleID:      "password-field-over-http",
					severity:    severityMedium,
					title:       "Password field served over plain HTTP",
					explanation: "The page is served over plain HTTP and contains a password field, so the credentials typed into it cross the network unencrypted, readable by anyone on the path.",
					detail:      "A form with a password field is served over plain HTTP at " + e.url,
					partial:     partial,
				})
			}
			if isHTTPS && mixedContentPattern.MatchString(decoded.Text) {
				add(findingHit{
					ruleID:      "mixed-content",
					severity:    severityLow,
					title:       "HTTPS page loads resources over HTTP",
					explanation: "The page is served over HTTPS but pulls scripts, styles or other resources over plain HTTP. Those cleartext loads can be intercepted and changed in transit, undermining the page's encryption.",
					detail:      "The HTTPS page at " + e.url + " references at least one http:// resource.",
					partial:     partial,
				})
			}
		}
	}

	return hits
}

// parseSetCookie splits a Set-Cookie value into the cookie's name and the set
// of its attributes (flag names, lower-cased; a SameSite value appears as the
// key "samesite"). The cookie's value is dropped on the floor here and never
// reaches a finding.
func parseSetCookie(raw string) (string, map[string]bool) {
	parts := strings.Split(raw, ";")
	name, _, _ := strings.Cut(strings.TrimSpace(parts[0]), "=")
	attrs := make(map[string]bool)
	for _, part := range parts[1:] {
		key, _, _ := strings.Cut(strings.TrimSpace(part), "=")
		if key != "" {
			attrs[strings.ToLower(key)] = true
		}
	}
	return name, attrs
}

// cacheable reports whether a Cache-Control value explicitly permits storing
// the response: public, or a positive max-age — and none of the directives
// that forbid storage.
func cacheable(cc string) bool {
	cc = strings.ToLower(cc)
	if strings.Contains(cc, "no-store") || strings.Contains(cc, "no-cache") || strings.Contains(cc, "private") {
		return false
	}
	if strings.Contains(cc, "public") {
		return true
	}
	if i := strings.Index(cc, "max-age="); i >= 0 {
		rest := cc[i+len("max-age="):]
		end := strings.IndexAny(rest, ",; ")
		if end >= 0 {
			rest = rest[:end]
		}
		if n, err := strconv.Atoi(strings.TrimSpace(rest)); err == nil && n > 0 {
			return true
		}
	}
	return false
}

// capText shortens s to at most n bytes, on a rune boundary, with an ellipsis.
func capText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := 0
	for i := range s {
		if i > n-1 {
			break
		}
		cut = i
	}
	return s[:cut] + "…"
}

// scanAndRecord runs the rules over e and merges the hits into the findings
// table, exactly once per exchange: the exchange's scanned flag is claimed in
// the same transaction, so the live hook and a history backfill can race
// without ever counting an exchange twice. It returns how many hits were
// recorded (0 if the exchange had already been scanned).
func (s *trafficStore) scanAndRecord(e *exchange) (int, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	claimed, err := tx.Exec(`UPDATE traffic SET scanned = 1 WHERE id = ? AND scanned = 0`, e.id)
	if err != nil {
		return 0, err
	}
	if n, err := claimed.RowsAffected(); err != nil {
		return 0, err
	} else if n == 0 {
		return 0, nil // already scanned by someone else
	}

	hits := scanExchange(e)
	for _, hit := range hits {
		if err := recordFinding(tx, e, hit); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return len(hits), nil
}

// recordFinding merges one passive hit into the findings table inside tx: a
// first sighting inserts the row; a repeat bumps the count and moves last
// seen and the example to this exchange.
func recordFinding(tx *sql.Tx, e *exchange, hit findingHit) error {
	return upsertFinding(tx, finding{
		host: e.host, ruleID: hit.ruleID, subject: hit.subject, severity: hit.severity,
		title: hit.title, explanation: hit.explanation, detail: hit.detail,
		firstSeen: e.timestamp, lastSeen: e.timestamp, exampleID: e.id,
		partial: hit.partial, origin: originPassive,
	})
}

// upsertFinding merges one finding into the findings table through anything
// that can run a query (a transaction or the database itself): a first
// sighting inserts the row with count 1; a repeat of the same host, rule,
// subject and origin bumps the count and moves last seen, the detail and the
// example to the newest sighting.
func upsertFinding(exec interface {
	Exec(query string, args ...any) (sql.Result, error)
}, f finding) error {
	_, err := exec.Exec(`INSERT INTO findings (
		host, rule_id, subject, severity, title, explanation, detail,
		count, first_seen, last_seen, example_id, partial, origin
	) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?)
	ON CONFLICT(host, rule_id, subject, origin) DO UPDATE SET
		count = count + 1,
		severity = excluded.severity,
		title = excluded.title,
		explanation = excluded.explanation,
		detail = excluded.detail,
		last_seen = excluded.last_seen,
		example_id = excluded.example_id,
		partial = excluded.partial`,
		f.host, f.ruleID, f.subject, f.severity, f.title, f.explanation, f.detail,
		f.firstSeen, f.lastSeen, f.exampleID, f.partial, f.origin)
	return err
}

// recordActiveFinding merges one active-scanner (Nuclei) result into the
// findings table. Active findings have no captured exchange behind them, so
// their example_id is 0 and their detail names the matched address instead.
func (s *trafficStore) recordActiveFinding(f finding) error {
	f.origin = originActive
	f.exampleID = 0
	return upsertFinding(s.db, f)
}

// unscanned returns every exchange the scanner has not seen, oldest first,
// in full. Backfills use it; the scanned flag keeps it from ever returning
// the same exchange twice.
func (s *trafficStore) unscanned() ([]*exchange, error) {
	rows, err := s.db.Query(`SELECT id FROM traffic WHERE scanned = 0 ORDER BY id`)
	if err != nil {
		return nil, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	out := make([]*exchange, 0, len(ids))
	for _, id := range ids {
		e, err := s.get(id)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, nil
}

// listFindings returns the stored findings, highest severity first (active
// findings use Nuclei's full range, so critical and high sort above the
// passive severities), then by host and title. A non-empty hostFilter keeps
// only hosts containing it (case-insensitive).
func (s *trafficStore) listFindings(hostFilter string) ([]*finding, error) {
	rows, err := s.db.Query(`SELECT id, host, rule_id, subject, severity, title, explanation, detail,
		count, first_seen, last_seen, example_id, partial, origin FROM findings
		ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 WHEN 'info' THEN 4 ELSE 5 END, host, title, subject`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	filter := strings.ToLower(strings.TrimSpace(hostFilter))
	var out []*finding
	for rows.Next() {
		f := &finding{}
		if err := rows.Scan(&f.id, &f.host, &f.ruleID, &f.subject, &f.severity, &f.title, &f.explanation,
			&f.detail, &f.count, &f.firstSeen, &f.lastSeen, &f.exampleID, &f.partial, &f.origin); err != nil {
			return nil, err
		}
		if filter != "" && !strings.Contains(strings.ToLower(f.host), filter) {
			continue
		}
		out = append(out, f)
	}
	return out, rows.Err()
}
