package main

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Run states for an active scan, as the frontend shows them. A scan the
// user stopped is "stopped", never "done": requests already on the wire
// when the engine was killed may still have landed, and the findings are
// exactly the ones observed up to that point.
const (
	scanStateIdle    = "idle"
	scanStateRunning = "running"
	scanStateDone    = "done"
	scanStateStopped = "stopped"
	scanStateFailed  = "failed"
)

// stoppedMessage is what a user-stopped run reports: partial findings are
// real, and so is the fact that sent requests cannot be unsent.
const stoppedMessage = "Stopped by you. The findings above are what the scan found up to then; requests already sent still landed on the target."

// NucleiEngineStatus is the engine's provisioning state, for the Scanner
// screen: whether the pinned Nuclei is installed and verified, and what
// the frozen template set is.
type NucleiEngineStatus struct {
	// State is missing, downloading, ready or failed.
	State   string `json:"state"`
	Message string `json:"message"`
	// EngineVersion is the pinned Nuclei release, installed or not.
	EngineVersion string `json:"engineVersion"`
	// TemplatesVersion and TemplateCount describe the curated set the app
	// ships and installs locally; templates are never downloaded.
	TemplatesVersion    string `json:"templatesVersion"`
	TemplateCount       int    `json:"templateCount"`
	CredentialTemplates int    `json:"credentialTemplates"`
	// Path is where the engine binary lives (or will live).
	Path string `json:"path"`
}

// ActiveScanInput is one scan as the user configured it.
type ActiveScanInput struct {
	// TargetURL is the target as typed, for a fresh scan. Ignored when
	// ExchangeID is set.
	TargetURL string `json:"targetUrl"`
	// ExchangeID, when non-zero, scans a captured exchange's host with
	// that exchange's session headers (cookies, authorization) as context.
	ExchangeID int64 `json:"exchangeId"`
	// IncludeDefaultLogins opts into the credential-guessing templates
	// for this scan. Off by default, always.
	IncludeDefaultLogins bool `json:"includeDefaultLogins"`
	// Concurrency is templates in parallel, 1–50. Zero means the default.
	Concurrency int `json:"concurrency"`
	// RateLimit caps requests per second. Zero means no explicit cap.
	RateLimit int `json:"rateLimit"`
	// DelayMs asks for a delay between requests, in milliseconds. Nuclei
	// has no delay flag; it is honoured as an equivalent rate cap (see
	// scanOptions.effectiveRateLimit).
	DelayMs int `json:"delayMs"`
	// MaxMinutes bounds the whole scan. Zero means the default.
	MaxMinutes int `json:"maxMinutes"`
	// Confirmed is the user's explicit confirmation of a scan estimated
	// over the confirmation limit. The service refuses without it, the
	// same gate Intruder has.
	Confirmed bool `json:"confirmed"`
}

// ActiveScanPlanResult is PlanActiveScan's reply: the count preview.
type ActiveScanPlanResult struct {
	Error *SendError `json:"error"`
	// Templates is how many templates the scan would load.
	Templates int `json:"templates"`
	// Requests is the estimated request count for the one target.
	Requests int `json:"requests"`
	// Approx is true when the estimate could not be counted exactly.
	Approx bool   `json:"approx"`
	Target string `json:"target"`
	Host   string `json:"host"`
}

// ActiveScanStartResult is StartActiveScan's reply.
type ActiveScanStartResult struct {
	Error *SendError `json:"error"`
	RunID string     `json:"runId"`
	// Total is the estimated request count; the confirmation dialog
	// needs the exact figure when the start was refused for size.
	Total int `json:"total"`
}

// ActiveScanRunStatus is a scan run's progress, polled by the frontend.
type ActiveScanRunStatus struct {
	// State is idle, running, done, stopped or failed.
	State  string `json:"state"`
	RunID  string `json:"runId"`
	Target string `json:"target"`
	Host   string `json:"host"`
	// Estimated is the plan's request count for this run.
	Estimated int `json:"estimated"`
	// Found is how many findings the run has recorded so far.
	Found      int    `json:"found"`
	StartedAt  string `json:"startedAt"`  // RFC 3339; empty until a run starts
	FinishedAt string `json:"finishedAt"` // RFC 3339; empty while a run is live
	Message    string `json:"message"`
	// CommandLine is the exact engine command this run was started with,
	// shown in the UI: what ran is never a secret from the user.
	CommandLine string `json:"commandLine"`
}

// activeRun is one scan's live state. Fields are guarded by the service's
// mutex; cancel and done are set once at start.
type activeRun struct {
	id     string
	cancel context.CancelFunc
	done   chan struct{}

	state     string
	target    string
	host      string
	estimated int
	found     int
	startedAt time.Time
	endedAt   time.Time
	message   string
	cmdLine   string
}

func (r *activeRun) live() bool { return r.state == scanStateRunning }

func (r *activeRun) snapshot() ActiveScanRunStatus {
	st := ActiveScanRunStatus{
		State: r.state, RunID: r.id, Target: r.target, Host: r.host,
		Estimated: r.estimated, Found: r.found, Message: r.message, CommandLine: r.cmdLine,
	}
	if !r.startedAt.IsZero() {
		st.StartedAt = r.startedAt.Format(time.RFC3339)
	}
	if !r.endedAt.IsZero() {
		st.FinishedAt = r.endedAt.Format(time.RFC3339)
	}
	return st
}

// ActiveScanService is the Phase 6 active scanner: it provisions the
// pinned Nuclei engine on first use, counts a scan before running it,
// runs the engine as a child process with a fixed local-only flag set,
// and records its results into the same findings table the passive
// scanner uses, marked with the active origin.
type ActiveScanService struct {
	store  *trafficStore
	engine *nucleiEngine

	mu        sync.Mutex
	run       *activeRun
	planCache *cachedPlan
}

type cachedPlan struct {
	fingerprint string
	include     bool
	est         planEstimate
}

// newActiveScanService builds the service the way main wires it. Template
// installation runs in the background so app startup never waits on it.
func newActiveScanService(store *trafficStore) *ActiveScanService {
	s := &ActiveScanService{store: store, engine: &nucleiEngine{}}
	go func() { _, _ = ensureTemplates() }()
	return s
}

// GetEngineStatus reports the engine's provisioning state and the
// template set's identity.
func (s *ActiveScanService) GetEngineStatus() NucleiEngineStatus {
	out := NucleiEngineStatus{EngineVersion: nucleiVersion, TemplatesVersion: nucleiTemplatesVersion}
	if path, err := nucleiExePath(); err == nil {
		out.Path = path
	}
	if m, err := ensureTemplates(); err == nil {
		out.TemplateCount = m.Templates
		out.CredentialTemplates = m.CredentialGated
	}
	st := s.engine.status()
	out.State = string(st.State)
	out.Message = st.Message
	return out
}

// ProvisionNuclei starts the first-run engine download (or reports the one
// already running). It returns at once; poll GetEngineStatus.
func (s *ActiveScanService) ProvisionNuclei() NucleiEngineStatus {
	s.engine.provision()
	return s.GetEngineStatus()
}

// resolveTarget turns the user's input into a scan target: either a typed
// URL, or a captured exchange — its origin as the target and its session
// headers as the scan's context.
func (s *ActiveScanService) resolveTarget(in ActiveScanInput) (target, host string, headers []string, err error) {
	if in.ExchangeID > 0 {
		if s.store == nil {
			return "", "", nil, fmt.Errorf("the traffic database could not be opened, so the captured exchange is unavailable")
		}
		e, gerr := s.store.get(in.ExchangeID)
		if gerr != nil {
			return "", "", nil, fmt.Errorf("that exchange is no longer in Proxy History")
		}
		u, perr := url.Parse(e.url)
		if perr != nil || u.Host == "" {
			return "", "", nil, fmt.Errorf("the captured exchange's address %q cannot be scanned", e.url)
		}
		return u.Scheme + "://" + u.Host, u.Host, sessionHeaders(e), nil
	}
	raw := strings.TrimSpace(in.TargetURL)
	u, perr := url.Parse(raw)
	if perr != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", "", nil, fmt.Errorf("enter a target address like http://example.com or https://example.com")
	}
	return raw, u.Host, nil, nil
}

// sessionHeaders formats a captured exchange's request headers as Nuclei
// -H arguments: the session context (cookies, authorization, user agent)
// without the headers that describe the one captured request itself.
func sessionHeaders(e *exchange) []string {
	skip := map[string]bool{
		"Host": true, "Content-Length": true, "Connection": true,
		"Proxy-Connection": true, "Proxy-Authorization": true,
		"Keep-Alive": true, "Te": true, "Trailer": true,
		"Transfer-Encoding": true, "Upgrade": true,
	}
	names := make([]string, 0, len(e.reqHeader))
	for name := range e.reqHeader {
		if !skip[name] {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	var out []string
	for _, name := range names {
		joiner := ", "
		if name == "Cookie" {
			joiner = "; "
		}
		value := strings.Join(e.reqHeader[name], joiner)
		if strings.ContainsAny(value, "\r\n") {
			continue
		}
		out = append(out, name+": "+value)
	}
	return out
}

// planFor returns the (possibly cached) plan for the current template set.
func (s *ActiveScanService) planFor(includeCreds bool) (planEstimate, string, error) {
	root, err := templatesDir()
	if err != nil {
		return planEstimate{}, "", err
	}
	if _, err := ensureTemplates(); err != nil {
		return planEstimate{}, "", fmt.Errorf("the template set could not be installed: %w", err)
	}
	fp := templatesFingerprint(root)
	s.mu.Lock()
	if s.planCache != nil && s.planCache.fingerprint == fp && s.planCache.include == includeCreds {
		est := s.planCache.est
		s.mu.Unlock()
		return est, root, nil
	}
	s.mu.Unlock()

	est, err := estimatePlan(root, includeCreds)
	if err != nil {
		return planEstimate{}, "", err
	}
	s.mu.Lock()
	s.planCache = &cachedPlan{fingerprint: fp, include: includeCreds, est: est}
	s.mu.Unlock()
	return est, root, nil
}

// templatesFingerprint identifies a template set's contents cheaply: how
// many template files it holds and their total size. The curated set only
// changes when the app updates it, and the e2e kit's test templates change
// both numbers.
func templatesFingerprint(root string) string {
	count, total := 0, int64(0)
	_ = filepath.Walk(filepath.Join(root, "http"), func(_ string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() && isTemplateFile(info.Name()) {
			count++
			total += info.Size()
		}
		return nil
	})
	return fmt.Sprintf("%s/%d/%d", nucleiTemplatesVersion, count, total)
}

// PlanActiveScan counts a scan before anything is sent: how many
// templates would run and how many requests they would make to the one
// target. It is the preview the confirmation gate and the Start button
// both stand on.
func (s *ActiveScanService) PlanActiveScan(in ActiveScanInput) *ActiveScanPlanResult {
	fail := func(format string, args ...any) *ActiveScanPlanResult {
		return &ActiveScanPlanResult{Error: &SendError{Kind: errKindInvalid, Message: fmt.Sprintf(format, args...)}}
	}
	target, host, _, err := s.resolveTarget(in)
	if err != nil {
		return fail("%s", err.Error())
	}
	est, _, err := s.planFor(in.IncludeDefaultLogins)
	if err != nil {
		return fail("Could not count the scan: %v.", err)
	}
	return &ActiveScanPlanResult{Templates: est.Templates, Requests: est.Requests, Approx: est.Approx, Target: target, Host: host}
}

// validatedOptions checks the pacing controls and applies their defaults.
func validatedOptions(in ActiveScanInput, target string, headers []string) (scanOptions, error) {
	opts := scanOptions{Target: target, Headers: headers, IncludeCreds: in.IncludeDefaultLogins}
	opts.Concurrency = in.Concurrency
	if opts.Concurrency == 0 {
		opts.Concurrency = 10
	}
	if opts.Concurrency < 1 || opts.Concurrency > 50 {
		return opts, fmt.Errorf("concurrency must be between 1 and 50")
	}
	if in.RateLimit < 0 || in.RateLimit > 100000 {
		return opts, fmt.Errorf("the rate limit must be between 0 and 100000 requests per second")
	}
	opts.RateLimit = in.RateLimit
	if in.DelayMs < 0 || in.DelayMs > 60000 {
		return opts, fmt.Errorf("the delay must be between 0 and 60000 milliseconds")
	}
	opts.DelayMs = in.DelayMs
	opts.MaxMinutes = in.MaxMinutes
	if opts.MaxMinutes == 0 {
		opts.MaxMinutes = 30
	}
	if opts.MaxMinutes < 1 || opts.MaxMinutes > 240 {
		return opts, fmt.Errorf("the time limit must be between 1 and 240 minutes")
	}
	return opts, nil
}

// StartActiveScan starts a scan in the background and returns at once. A
// scan estimated over the confirmation limit is refused unless the input
// carries the user's confirmation: the check lives here, not only in the
// dialog, exactly as Intruder's gate does.
func (s *ActiveScanService) StartActiveScan(in ActiveScanInput) *ActiveScanStartResult {
	fail := func(kind, format string, args ...any) *ActiveScanStartResult {
		return &ActiveScanStartResult{Error: &SendError{Kind: kind, Message: fmt.Sprintf(format, args...)}}
	}
	if s.store == nil {
		return fail(errKindInvalid, "The traffic database could not be opened, so findings would have nowhere to go.")
	}
	if st := s.engine.status(); st.State != engineReady {
		return fail(errKindInvalid, "Nuclei is not ready: %s", st.Message)
	}
	target, host, headers, err := s.resolveTarget(in)
	if err != nil {
		return fail(errKindInvalid, "%s", err.Error())
	}
	opts, err := validatedOptions(in, target, headers)
	if err != nil {
		return fail(errKindInvalid, "%s", err.Error())
	}
	est, root, err := s.planFor(in.IncludeDefaultLogins)
	if err != nil {
		return fail(errKindInvalid, "Could not count the scan: %v.", err)
	}
	if est.Requests > confirmThreshold && !in.Confirmed {
		res := fail(errKindConfirm, "This scan is estimated to send %d requests to %s, which is over the %d confirmation limit. Confirm it to start.", est.Requests, host, confirmThreshold)
		res.Total = est.Requests
		return res
	}
	exePath, err := nucleiExePath()
	if err != nil {
		return fail(errKindInvalid, "%s", err.Error())
	}
	env, err := nucleiChildEnv()
	if err != nil {
		return fail(errKindInvalid, "Could not prepare the scanner's folder: %v.", err)
	}

	s.mu.Lock()
	if s.run != nil && s.run.live() {
		s.mu.Unlock()
		return fail(errKindInvalid, "A scan is already running. Stop it before starting another.")
	}
	ctx, cancel := context.WithCancel(context.Background())
	run := &activeRun{
		id: newSendID(), state: scanStateRunning, target: target, host: host,
		estimated: est.Requests, startedAt: time.Now(), done: make(chan struct{}),
		cancel: cancel,
	}
	s.run = run
	s.mu.Unlock()

	go s.execute(ctx, run, opts, exePath, root, env)
	return &ActiveScanStartResult{RunID: run.id, Total: est.Requests}
}

// execute runs the engine for one scan: supervises the process, records
// findings as they stream into the output file, and settles the run's
// final state honestly — done, stopped by the user, or failed with what
// the engine said.
func (s *ActiveScanService) execute(ctx context.Context, run *activeRun, opts scanOptions, exePath, templatesRoot string, env []string) {
	defer close(run.done)
	defer run.cancel()
	fail := func(format string, args ...any) {
		s.finish(run, scanStateFailed, fmt.Sprintf(format, args...))
	}

	workDir, err := os.MkdirTemp("", "proxyforge-scan-")
	if err != nil {
		fail("Could not create a working folder for the scan: %v.", err)
		return
	}
	defer os.RemoveAll(workDir)
	outFile := filepath.Join(workDir, "results.jsonl")

	args := nucleiArgs(opts, templatesRoot, outFile)

	cmd := exec.CommandContext(ctx, exePath, args...)
	cmd.Env = env
	// The engine reads targets from stdin when it is a pipe; the null
	// device gives it an immediate EOF instead of a hang.
	cmd.Stdin = nil
	stdout := &scanTail{max: 8 << 10}
	stderr := &scanTail{max: 8 << 10}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	s.mu.Lock()
	run.cmdLine = exePath + " " + strings.Join(args, " ")
	s.mu.Unlock()

	if err := cmd.Start(); err != nil {
		if ctx.Err() == context.Canceled {
			// Stopped before the engine even started: that is a stop,
			// not a failure.
			s.finish(run, scanStateStopped, stoppedMessage)
		} else {
			fail("Could not start Nuclei: %v.", err)
		}
		return
	}
	waitDone := make(chan error, 1)
	go func() { waitDone <- cmd.Wait() }()

	var offset int64
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	var waitErr error
loop:
	for {
		select {
		case waitErr = <-waitDone:
			break loop
		case <-ticker.C:
			if next, n, derr := drainResults(s.store, outFile, offset, false); derr == nil {
				offset = next
				if n > 0 {
					s.mu.Lock()
					run.found += n
					s.mu.Unlock()
				}
			}
		}
	}
	if _, n, derr := drainResults(s.store, outFile, offset, true); derr == nil && n > 0 {
		s.mu.Lock()
		run.found += n
		s.mu.Unlock()
	}

	switch {
	case ctx.Err() == context.Canceled:
		s.finish(run, scanStateStopped, stoppedMessage)
	case waitErr != nil:
		detail := stderr.String()
		if detail == "" {
			detail = stdout.String()
		}
		if detail != "" {
			fail("Nuclei stopped with an error: %v. It said: %s", waitErr, capText(detail, 400))
		} else {
			fail("Nuclei stopped with an error: %v.", waitErr)
		}
	default:
		s.finish(run, scanStateDone, "")
	}
}

func (s *ActiveScanService) finish(run *activeRun, state, message string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	run.state = state
	run.message = message
	run.endedAt = time.Now()
}

// stopRun cancels the live run, if any, and waits for it to settle.
func (s *ActiveScanService) stopRun() {
	s.mu.Lock()
	run := s.run
	var cancel context.CancelFunc
	if run != nil && run.live() {
		cancel = run.cancel
	}
	s.mu.Unlock()
	if cancel != nil {
		cancel()
		<-run.done
	}
}

// StopActiveScan ends the running scan: the engine process is killed, so
// no new requests start; the findings recorded so far stay.
func (s *ActiveScanService) StopActiveScan() ActiveScanRunStatus {
	s.stopRun()
	return s.GetActiveScanRun()
}

// GetActiveScanRun returns the current (or last) run's progress.
func (s *ActiveScanService) GetActiveScanRun() ActiveScanRunStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.run == nil {
		return ActiveScanRunStatus{State: scanStateIdle}
	}
	return s.run.snapshot()
}

// ServiceShutdown stops any live scan, so no engine process outlives the
// app.
func (s *ActiveScanService) ServiceShutdown() error {
	s.stopRun()
	return nil
}
