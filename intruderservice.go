package main

import (
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"
)

// previewCap is how much of each response body Intruder keeps as a preview.
// Results live in memory only, so the cap is what keeps a long attack's
// results from growing without bound.
const previewCap = 64 << 10 // 64 KB

// Run states, as the frontend shows them.
const (
	runStateIdle    = "idle"
	runStateRunning = "running"
	runStatePaused  = "paused"
	runStateDone    = "done"
	runStateStopped = "stopped"
)

// IntruderResult is one finished request of an attack: the row of the results
// table. Results finish out of order; Number is the request's own number, and
// the table sorts by it.
type IntruderResult struct {
	Number int `json:"number"` // 1-based
	// Payloads is the value substituted at each position, in position order.
	Payloads []string `json:"payloads"`
	// StatusCode is nil if the request was never sent or got no response.
	StatusCode *int `json:"statusCode"`
	// Length is the response body's true size in bytes; 0 if there was none.
	Length int64 `json:"length"`
	// TimeMs is the observed time from starting to connect until the response
	// was read. Under concurrency it includes queueing, so it is an observed
	// time, not a measurement of the server alone.
	TimeMs int64 `json:"timeMs"`
	// Error is set if the request failed or was rejected before sending.
	Error *SendError `json:"error"`
}

// IntruderResultDetail is one result in full: what clicking its row shows.
type IntruderResultDetail struct {
	Number   int          `json:"number"`
	Payloads []string     `json:"payloads"`
	Status   string       `json:"status"` // e.g. "200 OK"; empty on error
	Headers  []HTTPHeader `json:"headers"`
	// Body is the response body's preview as text, at most previewCap bytes.
	Body string `json:"body"`
	// BodyBinary means the body can't be shown as text, so Body is empty.
	BodyBinary bool `json:"bodyBinary"`
	// BodyTruncated means the preview is only the start of the body.
	BodyTruncated bool       `json:"bodyTruncated"`
	Length        int64      `json:"length"`
	Error         *SendError `json:"error"`
}

// IntruderStatus is a run's progress, polled by the frontend.
type IntruderStatus struct {
	// State is idle (no run yet), running, paused, done or stopped.
	State      string `json:"state"`
	RunID      string `json:"runId"`
	AttackType string `json:"attackType"`
	// Target is the attack's destination, as scheme://host:port.
	Target string `json:"target"`
	Total  int    `json:"total"`
	// Completed is how many requests have a result, sent or not.
	Completed int `json:"completed"`
	// Errored is how many results are errors.
	Errored    int    `json:"errored"`
	StartedAt  string `json:"startedAt"`  // RFC 3339; empty until a run starts
	FinishedAt string `json:"finishedAt"` // RFC 3339; empty while a run is live
}

// IntruderStartResult is StartIntruderAttack's reply.
type IntruderStartResult struct {
	Error *SendError `json:"error"`
	RunID string     `json:"runId"`
	Total int        `json:"total"`
}

// IntruderExportResult is ExportIntruderResults' reply.
type IntruderExportResult struct {
	Error *SendError `json:"error"`
	// Path is where the CSV was written; empty if the user cancelled.
	Path string `json:"path"`
	// Count is how many results were exported.
	Count int `json:"count"`
}

// PayloadFileResult is LoadPayloadFile's reply.
type PayloadFileResult struct {
	Error *SendError `json:"error"`
	// Name is the file's base name, for labelling the set.
	Name string `json:"name"`
	// Values is the file's lines, one payload each.
	Values []string `json:"values"`
}

// IntruderService runs Intruder attacks. It sends through a dedicated
// RepeaterService, so every send takes Repeater's raw-socket path — direct, no
// proxy, no redirects, framing recalculated — and no second sender exists.
// Results live in this service's memory only and are never written to the
// traffic database.
type IntruderService struct {
	// sender is the shared send path. Its own instance, so Intruder's send IDs
	// and cancels can never cross wires with the Repeater screen's.
	sender *RepeaterService
	// ignoreCertErrors reads the sidebar's "Ignore upstream certificate
	// errors" switch (ProxyService's setting), which Intruder inherits.
	ignoreCertErrors func() bool
	// store, if set, is the traffic store. Intruder never writes to it; the
	// field exists so tests can prove that.
	store *trafficStore

	// File dialog seams. Nil means the real Wails dialogs; tests set fakes.
	pickSaveFile func(suggestedName string) (string, error)
	pickOpenFile func() (string, error)

	mu  sync.Mutex
	run *intruderRun
}

// newIntruderService builds the service the way main wires it.
func newIntruderService(up *upstream) *IntruderService {
	return &IntruderService{
		sender:           &RepeaterService{},
		ignoreCertErrors: up.ignoringCertErrors,
	}
}

// PreviewIntruderCount validates an attack and returns its exact request
// count, without sending anything.
func (s *IntruderService) PreviewIntruderCount(in IntruderAttackInput) *IntruderCountResult {
	plan, err := buildPlan(in)
	if err != nil {
		return &IntruderCountResult{Error: &SendError{Kind: errKindInvalid, Message: err.Error()}}
	}
	return &IntruderCountResult{Total: plan.total, Positions: len(plan.positions), SetCounts: plan.setCounts}
}

// StartIntruderAttack starts an attack in the background and returns at once.
// An attack over confirmThreshold requests is refused unless the input carries
// the user's confirmation: the check lives here, not only in the dialog, so no
// caller can skip it.
func (s *IntruderService) StartIntruderAttack(in IntruderAttackInput) *IntruderStartResult {
	fail := func(kind, format string, args ...any) *IntruderStartResult {
		return &IntruderStartResult{Error: &SendError{Kind: kind, Message: fmt.Sprintf(format, args...)}}
	}
	plan, err := buildPlan(in)
	if err != nil {
		return fail(errKindInvalid, "%s", err.Error())
	}
	if plan.total > confirmThreshold && !in.Confirmed {
		res := fail(errKindConfirm, "This attack will send %d requests, which is over the %d confirmation limit. Confirm it to start.", plan.total, confirmThreshold)
		res.Total = plan.total // the confirmation dialog needs the exact count to ask about
		return res
	}

	s.mu.Lock()
	if s.run != nil && s.run.live() {
		s.mu.Unlock()
		return fail(errKindInvalid, "An attack is already running. Stop it before starting another.")
	}
	run := newIntruderRun(in, plan, s)
	s.run = run
	s.mu.Unlock()

	run.start()
	return &IntruderStartResult{RunID: run.id, Total: plan.total}
}

// PauseIntruderAttack stops new sends from starting. Sends in flight finish.
func (s *IntruderService) PauseIntruderAttack() IntruderStatus {
	if run := s.currentRun(); run != nil {
		run.pause()
	}
	return s.GetIntruderStatus()
}

// ResumeIntruderAttack lets a paused attack send again.
func (s *IntruderService) ResumeIntruderAttack() IntruderStatus {
	if run := s.currentRun(); run != nil {
		run.resume()
	}
	return s.GetIntruderStatus()
}

// StopIntruderAttack ends the run: no new sends start, and sends in flight are
// cancelled through the same per-send-ID mechanism Repeater's Cancel uses.
func (s *IntruderService) StopIntruderAttack() IntruderStatus {
	if run := s.currentRun(); run != nil {
		run.stop()
	}
	return s.GetIntruderStatus()
}

// GetIntruderStatus returns the current (or last) run's progress.
func (s *IntruderService) GetIntruderStatus() IntruderStatus {
	run := s.currentRun()
	if run == nil {
		return IntruderStatus{State: runStateIdle}
	}
	return run.status()
}

// GetIntruderResults returns the run's results with a completion index of
// from or later, in the order they finished. The frontend polls with the
// number it already has and appends.
func (s *IntruderService) GetIntruderResults(from int) []IntruderResult {
	run := s.currentRun()
	if run == nil {
		return []IntruderResult{}
	}
	return run.resultsFrom(from)
}

// GetIntruderResult returns one result in full, by request number.
func (s *IntruderService) GetIntruderResult(number int) *IntruderResultDetail {
	run := s.currentRun()
	if run == nil {
		return nil
	}
	return run.detail(number)
}

// ExportIntruderResults writes the run's results to a CSV file the user picks
// with the save dialog. Results are exported only this way, deliberately,
// never silently stored.
func (s *IntruderService) ExportIntruderResults() *IntruderExportResult {
	fail := func(format string, args ...any) *IntruderExportResult {
		return &IntruderExportResult{Error: &SendError{Kind: errKindInvalid, Message: fmt.Sprintf(format, args...)}}
	}
	run := s.currentRun()
	if run == nil || run.resultCount() == 0 {
		return fail("There are no results to export yet.")
	}
	path, err := s.saveFilePath("intruder-results.csv")
	if err != nil {
		return fail("Could not open the save dialog: %v.", err)
	}
	if path == "" {
		return &IntruderExportResult{} // the user cancelled
	}
	data := run.csv()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fail("Could not write %s: %v.", path, err)
	}
	return &IntruderExportResult{Path: path, Count: run.resultCount()}
}

// LoadPayloadFile reads a payload list from a file the user picks: one payload
// per line. A trailing newline ends the last payload rather than adding an
// empty one.
func (s *IntruderService) LoadPayloadFile() *PayloadFileResult {
	fail := func(format string, args ...any) *PayloadFileResult {
		return &PayloadFileResult{Error: &SendError{Kind: errKindInvalid, Message: fmt.Sprintf(format, args...)}}
	}
	path, err := s.openFilePath()
	if err != nil {
		return fail("Could not open the file dialog: %v.", err)
	}
	if path == "" {
		return &PayloadFileResult{} // the user cancelled
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fail("Could not read %s: %v.", path, err)
	}
	const maxPayloadFile = 10 << 20
	if len(data) > maxPayloadFile {
		return fail("%s is over the 10 MB payload-file limit.", filepath.Base(path))
	}
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	values := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	return &PayloadFileResult{Name: filepath.Base(path), Values: values}
}

// ServiceShutdown stops any live attack, so no send outlives the app.
func (s *IntruderService) ServiceShutdown() error {
	if run := s.currentRun(); run != nil {
		run.stop()
		run.wait()
	}
	return nil
}

func (s *IntruderService) currentRun() *intruderRun {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.run
}

// saveFilePath asks where to save, through the Wails save dialog unless a test
// seam replaced it. An empty path means the user cancelled.
func (s *IntruderService) saveFilePath(suggestedName string) (string, error) {
	if s.pickSaveFile != nil {
		return s.pickSaveFile(suggestedName)
	}
	app := application.Get()
	if app == nil {
		return "", fmt.Errorf("the application is not running")
	}
	return app.Dialog.SaveFile().
		SetFilename(suggestedName).
		AddFilter("CSV files", "*.csv").
		PromptForSingleSelection()
}

// openFilePath asks which file to read, through the Wails open dialog unless a
// test seam replaced it. An empty path means the user cancelled.
func (s *IntruderService) openFilePath() (string, error) {
	if s.pickOpenFile != nil {
		return s.pickOpenFile()
	}
	app := application.Get()
	if app == nil {
		return "", fmt.Errorf("the application is not running")
	}
	return app.Dialog.OpenFile().
		AddFilter("Text files", "*.txt").
		PromptForSingleSelection()
}

// newSendID returns a random UUID, the same ID scheme Repeater's sends use
// (there, generated by the frontend; here, by the engine).
func newSendID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand does not fail on the platforms ProxyForge runs on; fall
		// back to a time-based ID rather than none.
		n := time.Now().UnixNano()
		for i := range b {
			b[i] = byte(n >> (8 * (i % 8)))
		}
	}
	b[6] = b[6]&0x0f | 0x40 // version 4
	b[8] = b[8]&0x3f | 0x80 // variant
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
