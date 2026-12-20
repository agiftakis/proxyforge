package main

import (
	"bytes"
	"context"
	"encoding/csv"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// intruderRun is one attack in progress or finished. Its results are kept in
// memory only.
type intruderRun struct {
	id      string
	service *IntruderService
	in      IntruderAttackInput
	plan    *attackPlan

	ctx    context.Context
	cancel context.CancelFunc

	// gate pauses dispatch: closed while paused, opened on resume or stop.
	gateMu sync.Mutex
	gate   chan struct{}

	stateMu sync.Mutex
	state   string

	next    atomic.Int64 // next request index to dispatch
	limiter *rateLimiter

	resultsMu sync.Mutex
	results   []*IntruderResult // in the order they finished
	details   map[int]*IntruderResultDetail
	errored   int

	inFlightMu sync.Mutex
	inFlight   map[string]struct{} // send IDs currently sending

	wg         sync.WaitGroup
	startedAt  time.Time
	finishedAt time.Time
}

func newIntruderRun(in IntruderAttackInput, plan *attackPlan, service *IntruderService) *intruderRun {
	ctx, cancel := context.WithCancel(context.Background())
	gate := make(chan struct{})
	close(gate) // open: not paused
	run := &intruderRun{
		id:       newSendID(),
		service:  service,
		in:       in,
		plan:     plan,
		ctx:      ctx,
		cancel:   cancel,
		gate:     gate,
		state:    runStateRunning,
		details:  map[int]*IntruderResultDetail{},
		inFlight: map[string]struct{}{},
	}
	if in.RatePerSecond > 0 {
		run.limiter = &rateLimiter{interval: time.Second / time.Duration(in.RatePerSecond)}
	}
	return run
}

// live reports whether the run can still send.
func (r *intruderRun) live() bool {
	r.stateMu.Lock()
	defer r.stateMu.Unlock()
	return r.state == runStateRunning || r.state == runStatePaused
}

// start launches the workers.
func (r *intruderRun) start() {
	r.startedAt = time.Now()
	concurrency := r.in.Concurrency
	if concurrency == 0 {
		concurrency = 10
	}
	for i := 0; i < concurrency; i++ {
		r.wg.Add(1)
		go r.work()
	}
	go func() {
		r.wg.Wait()
		r.finishedAt = time.Now()
		r.stateMu.Lock()
		if r.state == runStateRunning || r.state == runStatePaused {
			r.state = runStateDone
		}
		r.stateMu.Unlock()
	}()
}

// wait blocks until every worker has finished. Shutdown uses it.
func (r *intruderRun) wait() { r.wg.Wait() }

// pause stops new sends from starting. Sends in flight finish.
func (r *intruderRun) pause() {
	r.gateMu.Lock()
	defer r.gateMu.Unlock()
	r.stateMu.Lock()
	if r.state != runStateRunning {
		r.stateMu.Unlock()
		return
	}
	r.state = runStatePaused
	r.stateMu.Unlock()
	r.gate = make(chan struct{}) // closed gate: workers wait
}

// resume lets a paused run send again.
func (r *intruderRun) resume() {
	r.gateMu.Lock()
	defer r.gateMu.Unlock()
	r.stateMu.Lock()
	if r.state != runStatePaused {
		r.stateMu.Unlock()
		return
	}
	r.state = runStateRunning
	r.stateMu.Unlock()
	close(r.gate)
}

// stop ends the run: the gate opens so paused workers can leave, the context
// is cancelled, and every send in flight is cancelled by ID — the same
// mechanism Repeater's Cancel button uses.
func (r *intruderRun) stop() {
	r.stateMu.Lock()
	if r.state == runStateDone || r.state == runStateStopped {
		r.stateMu.Unlock()
		return
	}
	r.state = runStateStopped
	r.stateMu.Unlock()

	r.gateMu.Lock()
	select {
	case <-r.gate: // already open
	default:
		close(r.gate)
	}
	r.gateMu.Unlock()

	r.cancel()
	r.inFlightMu.Lock()
	ids := make([]string, 0, len(r.inFlight))
	for id := range r.inFlight {
		ids = append(ids, id)
	}
	r.inFlightMu.Unlock()
	for _, id := range ids {
		r.service.sender.CancelRepeaterSend(id)
	}
}

// waitGate blocks while the run is paused, and reports whether to go on.
func (r *intruderRun) waitGate() bool {
	r.gateMu.Lock()
	gate := r.gate
	r.gateMu.Unlock()
	select {
	case <-gate:
		return r.ctx.Err() == nil
	case <-r.ctx.Done():
		return false
	}
}

// work is one worker: claim the next request, build it, send it, record it.
func (r *intruderRun) work() {
	defer r.wg.Done()
	for {
		if !r.waitGate() {
			return
		}
		n := int(r.next.Add(1) - 1)
		if n >= r.plan.total {
			return
		}
		if r.limiter != nil && !r.limiter.wait(r.ctx) {
			return
		}
		r.serve(n)
		if r.in.DelayMs > 0 {
			select {
			case <-time.After(time.Duration(r.in.DelayMs) * time.Millisecond):
			case <-r.ctx.Done():
				return
			}
		}
	}
}

// serve builds and sends request n (0-based) and records its result.
func (r *intruderRun) serve(n int) {
	number := n + 1
	values := r.plan.valuesAt(n)
	if bad, violated := r.plan.crlfViolation(values); violated {
		err := &SendError{Kind: errKindCRLF, Message: fmt.Sprintf(
			"Payload %q contains a line break, so it can't be used in the request line or a header. It was not sent.", bad)}
		r.record(
			&IntruderResult{Number: number, Payloads: values, Error: err},
			&IntruderResultDetail{Number: number, Payloads: values, Error: err})
		return
	}

	sendID := newSendID()
	r.inFlightMu.Lock()
	r.inFlight[sendID] = struct{}{}
	r.inFlightMu.Unlock()
	defer func() {
		r.inFlightMu.Lock()
		delete(r.inFlight, sendID)
		r.inFlightMu.Unlock()
	}()

	in := SendInput{
		SendID:          sendID,
		Head:            r.plan.buildHead(values),
		Body:            r.plan.buildBodyBase64(values),
		BodyEdited:      r.plan.hasBodyPos,
		Binary:          r.in.Binary,
		BodyEncoding:    r.in.BodyEncoding,
		LineBreaks:      r.in.LineBreaks,
		Scheme:          r.in.Scheme,
		Host:            r.in.Host,
		Port:            r.in.Port,
		IgnoreTLSErrors: r.service.ignoreCertErrors != nil && r.service.ignoreCertErrors(),
	}
	res := r.service.sender.SendRepeaterRequest(r.ctx, in)
	r.record(resultFromSend(number, values, res), detailFromSend(number, values, res))
}

// record stores one finished request.
func (r *intruderRun) record(result *IntruderResult, detail *IntruderResultDetail) {
	r.resultsMu.Lock()
	defer r.resultsMu.Unlock()
	r.results = append(r.results, result)
	r.details[result.Number] = detail
	if result.Error != nil {
		r.errored++
	}
}

func (r *intruderRun) resultCount() int {
	r.resultsMu.Lock()
	defer r.resultsMu.Unlock()
	return len(r.results)
}

// resultsFrom returns the results that finished at index from or later.
func (r *intruderRun) resultsFrom(from int) []IntruderResult {
	r.resultsMu.Lock()
	defer r.resultsMu.Unlock()
	if from < 0 {
		from = 0
	}
	if from >= len(r.results) {
		return []IntruderResult{}
	}
	out := make([]IntruderResult, len(r.results)-from)
	for i, result := range r.results[from:] {
		out[i] = *result
	}
	return out
}

// detail returns one result in full, by request number.
func (r *intruderRun) detail(number int) *IntruderResultDetail {
	r.resultsMu.Lock()
	defer r.resultsMu.Unlock()
	return r.details[number]
}

// status snapshots the run's progress.
func (r *intruderRun) status() IntruderStatus {
	r.stateMu.Lock()
	state := r.state
	r.stateMu.Unlock()
	st := IntruderStatus{
		State:      state,
		RunID:      r.id,
		AttackType: r.plan.attackType,
		Target:     fmt.Sprintf("%s://%s", r.in.Scheme, hostHeaderValue(r.in.Scheme, strings.TrimSpace(r.in.Host), r.in.Port)),
		Total:      r.plan.total,
		StartedAt:  r.startedAt.Format(time.RFC3339),
	}
	if !r.finishedAt.IsZero() {
		st.FinishedAt = r.finishedAt.Format(time.RFC3339)
	}
	r.resultsMu.Lock()
	st.Completed = len(r.results)
	st.Errored = r.errored
	r.resultsMu.Unlock()
	return st
}

// csv renders the run's results as CSV, sorted by request number: the manual
// export. It is the only way results leave memory.
func (r *intruderRun) csv() []byte {
	r.resultsMu.Lock()
	rows := make([]*IntruderResult, len(r.results))
	copy(rows, r.results)
	r.resultsMu.Unlock()
	sort.Slice(rows, func(i, j int) bool { return rows[i].Number < rows[j].Number })

	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"number", "payloads", "status", "length", "time_ms", "error_kind", "error_message"})
	for _, row := range rows {
		status := ""
		if row.StatusCode != nil {
			status = strconv.Itoa(*row.StatusCode)
		}
		kind, message := "", ""
		if row.Error != nil {
			kind, message = row.Error.Kind, row.Error.Message
		}
		_ = w.Write([]string{
			strconv.Itoa(row.Number),
			strings.Join(row.Payloads, " | "),
			status,
			strconv.FormatInt(row.Length, 10),
			strconv.FormatInt(row.TimeMs, 10),
			kind,
			message,
		})
	}
	w.Flush()
	return buf.Bytes()
}

// resultFromSend turns a Repeater send outcome into a table row.
func resultFromSend(number int, values []string, res *SendResult) *IntruderResult {
	out := &IntruderResult{Number: number, Payloads: values}
	if res.Error != nil {
		out.Error = res.Error
		return out
	}
	out.StatusCode = &res.Response.StatusCode
	out.Length = responseLength(res.Response)
	out.TimeMs = res.Response.TimeMs
	return out
}

// detailFromSend turns a Repeater send outcome into the full detail, keeping
// at most previewCap of the body as the preview.
func detailFromSend(number int, values []string, res *SendResult) *IntruderResultDetail {
	detail := &IntruderResultDetail{Number: number, Payloads: values}
	if res.Error != nil {
		detail.Error = res.Error
		return detail
	}
	resp := res.Response
	detail.Status = resp.Status
	detail.Headers = resp.Message.Headers
	detail.Length = responseLength(resp)
	body := resp.Message.Body
	detail.BodyBinary = body.Binary
	if !body.Binary {
		text := body.Text
		if len(text) > previewCap {
			text = string(trimPartialRune([]byte(text[:previewCap]), true))
			detail.BodyTruncated = true
		}
		detail.Body = text
	}
	if !resp.Complete {
		detail.BodyTruncated = true
	}
	return detail
}

// responseLength is the response body's true size, or the stored size when
// the true one is unknown.
func responseLength(resp *RepeaterResponse) int64 {
	if resp.Message.Body.TrueSize != nil {
		return *resp.Message.Body.TrueSize
	}
	return resp.Message.Body.StoredSize
}

// rateLimiter spaces sends across the whole attack: one send per interval,
// however many workers there are.
type rateLimiter struct {
	mu       sync.Mutex
	interval time.Duration
	next     time.Time
}

// wait blocks until this send's slot, or the run ends.
func (l *rateLimiter) wait(ctx context.Context) bool {
	l.mu.Lock()
	now := time.Now()
	slot := l.next
	if slot.Before(now) {
		slot = now
	}
	l.next = slot.Add(l.interval)
	l.mu.Unlock()
	if d := time.Until(slot); d > 0 {
		select {
		case <-time.After(d):
		case <-ctx.Done():
			return false
		}
	}
	return ctx.Err() == nil
}
