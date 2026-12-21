package main

import (
	"fmt"
	"log"
	"sync"
)

// ScannerFinding is one deduplicated finding, as the Scanner screen shows it.
type ScannerFinding struct {
	ID       int64  `json:"id"`
	Host     string `json:"host"`
	RuleID   string `json:"ruleId"`
	Severity string `json:"severity"` // critical, high, medium, low, info or unknown
	Title    string `json:"title"`
	// Origin is passive (the rules over captured traffic) or active (a
	// Nuclei template match from a scan the user started).
	Origin string `json:"origin"`
	// Subject distinguishes findings of one rule on one host: a cookie or
	// header name for passive findings, the matched address for active ones.
	Subject string `json:"subject"`
	// Explanation is the rule's plain-English account of why it matters.
	Explanation string `json:"explanation"`
	// Detail is the newest example's specifics. It never holds a cookie value
	// or a credential.
	Detail    string `json:"detail"`
	Count     int    `json:"count"`
	FirstSeen string `json:"firstSeen"` // exchange timestamps, UTC
	LastSeen  string `json:"lastSeen"`
	// ExampleID is the newest exchange that showed this finding, for opening
	// in Proxy History. Active findings have no exchange: theirs is 0.
	ExampleID int64 `json:"exampleId"`
	// Partial means the evidence came from a body that was capped or cut
	// short, and the finding says so.
	Partial bool `json:"partial"`
}

// ScannerScanResult is ScanHistory's reply: how much work the backfill did.
type ScannerScanResult struct {
	Error *SendError `json:"error"`
	// Scanned is how many exchanges this call scanned.
	Scanned int `json:"scanned"`
	// Findings is how many rule hits those exchanges produced.
	Findings int `json:"findings"`
}

// ScannerService is the passive scanner: hand-written rules over traffic
// ProxyForge has already captured. It reads stored exchanges and writes
// findings — it has no way to send a request, and never will in this phase;
// sending is the active scanner's job (Phase 6).
type ScannerService struct {
	// store may be nil if the traffic database could not be opened; the
	// scanner then simply has nothing to read.
	store *trafficStore

	mu sync.Mutex // serializes backfills against each other
}

// ListFindings returns the stored findings, highest severity first. A
// non-empty host filter keeps only hosts containing it.
func (s *ScannerService) ListFindings(hostFilter string) []ScannerFinding {
	if s.store == nil {
		return []ScannerFinding{}
	}
	rows, err := s.store.listFindings(hostFilter)
	if err != nil {
		log.Printf("list scanner findings: %v", err)
		return []ScannerFinding{}
	}
	out := make([]ScannerFinding, 0, len(rows))
	for _, f := range rows {
		out = append(out, ScannerFinding{
			ID: f.id, Host: f.host, RuleID: f.ruleID, Severity: f.severity,
			Title: f.title, Origin: f.origin, Subject: f.subject,
			Explanation: f.explanation, Detail: f.detail,
			Count: f.count, FirstSeen: f.firstSeen, LastSeen: f.lastSeen,
			ExampleID: f.exampleID, Partial: f.partial,
		})
	}
	return out
}

// ScanHistory scans every exchange the live hook has not seen — everything
// captured before the scanner existed, plus anything it missed — and merges
// the results into the findings table. Exchanges are claimed as they are
// scanned, so running it again scans nothing twice.
func (s *ScannerService) ScanHistory() *ScannerScanResult {
	fail := func(format string, args ...any) *ScannerScanResult {
		return &ScannerScanResult{Error: &SendError{Kind: errKindInvalid, Message: fmt.Sprintf(format, args...)}}
	}
	if s.store == nil {
		return fail("The traffic database could not be opened, so there is nothing to scan.")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	pending, err := s.store.unscanned()
	if err != nil {
		return fail("Could not read the stored traffic: %v.", err)
	}
	result := &ScannerScanResult{}
	for _, e := range pending {
		n, err := s.store.scanAndRecord(e)
		if err != nil {
			return fail("Scanning stopped at exchange %d: %v.", e.id, err)
		}
		result.Scanned++
		result.Findings += n
	}
	return result
}

// ScanLive scans one freshly saved exchange. It is called from the proxy's
// saved-row hook, which must not block, so the work runs in the background:
// scanning can never slow or break forwarding. A failure is only logged — a
// missed scan leaves the exchange unclaimed, where a later history scan
// picks it up.
func (s *ScannerService) ScanLive(e *exchange) {
	if s.store == nil || e == nil {
		return
	}
	go func() {
		if _, err := s.store.scanAndRecord(e); err != nil {
			log.Printf("passive scan of %s %s: %v", e.method, e.url, err)
		}
	}()
}
