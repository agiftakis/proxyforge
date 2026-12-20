package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/elazarl/goproxy"
)

// eventInterceptChanged is emitted with an InterceptChanged whenever the
// Intercept queue, its settings or its counts change.
const eventInterceptChanged = "intercept:changed"

// interceptQueueCap is how many requests may be paused at once. Past it, new
// eligible requests are dropped at once with intercept-queue-full.
const interceptQueueCap = 100

// maxResolvedRecord is how many past outcomes are kept for "gone" messages.
const maxResolvedRecord = 1000

// interceptTimeFormat is the format of every Intercept time: UTC, milliseconds.
const interceptTimeFormat = "2006-01-02T15:04:05.000Z"

// autoDropDurations are the accepted AutoDropAfter values.
var autoDropDurations = map[string]time.Duration{
	"30s": 30 * time.Second,
	"2m":  2 * time.Minute,
	"5m":  5 * time.Minute,
	"15m": 15 * time.Minute,
}

// Outcomes of a paused request, and of a request turned away because the queue was full.
const (
	outcomeForwarded          = "forwarded"
	outcomeForwardedEdited    = "forwarded-edited"
	outcomeForwardedAll       = "forwarded-all"
	outcomeForwardedTurnedOff = "forwarded-turned-off"
	outcomeDropped            = "dropped"
	outcomeDroppedAll         = "dropped-all"
	outcomeTimedOut           = "timed-out"
	outcomeQueueFull          = "queue-full"
	outcomeShutdown           = "shutdown"
)

// Outcomes of a paused response. response-not-paused is Resolved-only, like
// queue-full: the response could not be held and went straight to the browser.
const (
	outcomeResponseForwarded          = "response-forwarded"
	outcomeResponseForwardedEdited    = "response-forwarded-edited"
	outcomeResponseForwardedAll       = "response-forwarded-all"
	outcomeResponseForwardedTurnedOff = "response-forwarded-turned-off"
	outcomeResponseDropped            = "response-dropped"
	outcomeResponseDroppedAll         = "response-dropped-all"
	outcomeResponseTimedOut           = "response-timed-out"
	outcomeResponseShutdown           = "response-shutdown"
	outcomeResponseNotPaused          = "response-not-paused"
)

// The stages a paused item can be at: a request on its way to the website, or
// its response on the way back to the browser.
const (
	stageRequest  = "request"
	stageResponse = "response"
)

// Values of the generatedHeader on the responses Intercept makes itself.
const (
	generatedInterceptDropped   = "intercept-dropped"
	generatedInterceptTimedOut  = "intercept-timed-out"
	generatedInterceptQueueFull = "intercept-queue-full"
	generatedInterceptShutdown  = "intercept-shutdown"
)

// InterceptSettings decide which requests Intercept pauses. They live in memory
// only: every launch starts with Intercept off and the defaults.
type InterceptSettings struct {
	Enabled bool `json:"enabled"`
	// SkipStaticFiles lets images, stylesheets, scripts, fonts and media through.
	SkipStaticFiles bool `json:"skipStaticFiles"`
	// HostFilter, if set, pauses only hosts containing one of its comma-separated fragments.
	HostFilter string `json:"hostFilter"`
	// AutoDropAfter is how long a request may stay paused: 30s, 2m, 5m or 15m.
	AutoDropAfter string `json:"autoDropAfter"`
}

func defaultInterceptSettings() InterceptSettings {
	return InterceptSettings{Enabled: false, SkipStaticFiles: true, HostFilter: "", AutoDropAfter: "5m"}
}

// InterceptChanged is the payload of every intercept:changed event. It never holds
// body bytes.
type InterceptChanged struct {
	// Seq goes up by 1 with every change, so late events can be recognised.
	Seq int64 `json:"seq"`
	// Reason is paused, resolved, settings or snapshot (ListPaused's reply). A
	// settings change that released paused requests lists them in Resolved.
	Reason   string              `json:"reason"`
	Resolved []InterceptResolved `json:"resolved"`
	Settings InterceptSettings   `json:"settings"`
	// Items are the paused requests, in arrival order.
	Items  []InterceptSummary `json:"items"`
	Counts InterceptCounts    `json:"counts"`
}

// InterceptResolved is what happened to one request.
type InterceptResolved struct {
	ID      int64  `json:"id"` // 0 for a request turned away because the queue was full
	Outcome string `json:"outcome"`
	// Detail says more about the outcome, in words for the user. Empty for most
	// outcomes; response-not-paused sets it (why the response was not held).
	Detail string `json:"detail"`
}

// InterceptSummary is one paused item in the queue.
type InterceptSummary struct {
	ID       int64  `json:"id"`
	Method   string `json:"method"`
	Host     string `json:"host"`
	Path     string `json:"path"` // including any query string
	Arrival  string `json:"arrival"`
	Deadline string `json:"deadline"` // when it will be dropped automatically
	// Stage is "request" or "response": which leg of the exchange is paused.
	Stage string `json:"stage"`
	// StatusCode is the paused response's status as received. Response stage only.
	StatusCode int `json:"statusCode"`
	// RequestID is the request item that was forwarded to produce this response.
	// Response stage only.
	RequestID int64 `json:"requestId"`
}

// InterceptCounts are totals since launch.
type InterceptCounts struct {
	Paused    int   `json:"paused"`    // paused now
	Forwarded int64 `json:"forwarded"` // sent on unchanged
	Edited    int64 `json:"edited"`    // sent on after editing
	Dropped   int64 `json:"dropped"`   // dropped by the user, or when ProxyForge closed
	TimedOut  int64 `json:"timedOut"`  // dropped when their auto-drop time ran out
	QueueFull int64 `json:"queueFull"` // turned away because the queue was full
	// Responses are counted apart from the request totals above, so those
	// numbers never change meaning.
	ResponsesForwarded int64 `json:"responsesForwarded"` // sent on to the browser unchanged
	ResponsesEdited    int64 `json:"responsesEdited"`    // sent on to the browser after editing
	ResponsesDropped   int64 `json:"responsesDropped"`   // dropped before the browser received them
	ResponsesTimedOut  int64 `json:"responsesTimedOut"`  // dropped when their auto-drop time ran out
}

// InterceptDetail is one paused request, rebuilt for display like Repeater's.
type InterceptDetail struct {
	ItemID   int64  `json:"itemId"`
	Arrival  string `json:"arrival"`
	Deadline string `json:"deadline"`
	// Request.ID is always 0: the request is live, not from History.
	Request RawRequest `json:"request"`
	// BodyIncomplete means the body is over 1 MiB and only its first 1 MiB is shown.
	BodyIncomplete bool `json:"bodyIncomplete"`
	// BodyReadOnly means the body can't be edited; Forward ignores any body sent back.
	BodyReadOnly bool `json:"bodyReadOnly"`
}

// InterceptDetailResult is GetPaused's reply. Exactly one of its fields is set.
type InterceptDetailResult struct {
	Error  *SendError       `json:"error"` // kind gone if the request is no longer paused
	Detail *InterceptDetail `json:"detail"`
}

// ForwardResult is Forward's reply.
type ForwardResult struct {
	// Error is set if nothing was forwarded: kind gone or invalid.
	Error *SendError `json:"error"`
	// Edited means the request was sent with the user's changes.
	Edited bool `json:"edited"`
	// HostMismatch means the Host header names a different host than the target.
	HostMismatch bool `json:"hostMismatch"`
	// HostHeader is the Host header as sent.
	HostHeader string `json:"hostHeader"`
	// HostGenerated means the edited request had no Host header, so one was added.
	HostGenerated bool `json:"hostGenerated"`
	// EncodingMismatch means Content-Encoding as sent doesn't describe the body as sent.
	EncodingMismatch bool `json:"encodingMismatch"`
	// ContentLengthIgnored means a typed Content-Length was replaced by the real length.
	ContentLengthIgnored bool `json:"contentLengthIgnored"`
	// SentChunked means the body was sent in chunks rather than with a Content-Length.
	SentChunked bool `json:"sentChunked"`
	// Notes explains anything else about how the request was sent.
	Notes []string `json:"notes"`
}

// DropResult is Drop's reply.
type DropResult struct {
	Error *SendError `json:"error"` // only ever kind gone
}

// InterceptResponseDetail is one paused response, rebuilt for display like
// Intercept's request detail.
type InterceptResponseDetail struct {
	ItemID   int64  `json:"itemId"`
	Arrival  string `json:"arrival"`
	Deadline string `json:"deadline"`
	// Method and URL are the request this is the response to. It has already been sent.
	Method string `json:"method"`
	URL    string `json:"url"`
	// Response is the response as received, rebuilt for display.
	Response RawResponse `json:"response"`
	// BodyIncomplete means the body shown is only part of the body received. A
	// response is only paused once its whole body has arrived, so this is
	// always false; it is here to mirror InterceptDetail.
	BodyIncomplete bool `json:"bodyIncomplete"`
	// BodyReadOnly means the body can't be edited; ForwardResponse ignores any body sent back.
	BodyReadOnly bool `json:"bodyReadOnly"`
}

// InterceptResponseDetailResult is GetPausedResponse's reply. Exactly one of its
// fields is set.
type InterceptResponseDetailResult struct {
	Error  *SendError               `json:"error"` // kind gone if the response is no longer paused
	Detail *InterceptResponseDetail `json:"detail"`
}

// ResponseForwardResult is ForwardResponse's reply.
type ResponseForwardResult struct {
	// Error is set if nothing was forwarded: kind gone or invalid.
	Error *SendError `json:"error"`
	// Edited means the response was sent to the browser with the user's changes.
	Edited bool `json:"edited"`
	// EncodingMismatch means Content-Encoding as sent doesn't describe the body as sent.
	EncodingMismatch bool `json:"encodingMismatch"`
	// ContentLengthIgnored means a typed Content-Length was replaced by the real length.
	ContentLengthIgnored bool `json:"contentLengthIgnored"`
	// Notes explains anything else about how the response was sent.
	Notes []string `json:"notes"`
}

// interceptDecision is what to do with one paused item.
type interceptDecision struct {
	outcome string
	// request, if set, is sent instead of the original (an edited request, built
	// by buildEdited). Nil sends the original request with its body restored.
	// Request stage only.
	request *http.Request
	// response, if set, is sent to the browser instead of the held response (an
	// edited response, built by buildResponseEdited). Response stage only.
	response *http.Response
	// pauseResponse asks handle to mark the forwarded request so that its
	// response is paused on the way back (see interceptResponseMark).
	pauseResponse bool
}

// forwards reports whether the decision sends the request on.
func (d interceptDecision) forwards() bool {
	switch d.outcome {
	case outcomeForwarded, outcomeForwardedEdited, outcomeForwardedAll, outcomeForwardedTurnedOff:
		return true
	}
	return false
}

// pausedItem is one paused item: a request, or (stage response) its response.
type pausedItem struct {
	id    int64
	stage string // stageRequest or stageResponse
	req   *http.Request
	held  heldBody
	view  RawRequest

	// Response stage only: the response as received, its held body and its
	// display view, and the request item that was forwarded to produce it.
	resp      *http.Response
	respHeld  heldBody
	respView  RawResponse
	requestID int64

	arrival  time.Time
	deadline time.Time
	timer    *time.Timer
	// decision receives exactly one decision. Its capacity of 1 means sending
	// never blocks.
	decision chan interceptDecision
}

// InterceptService pauses requests passing through the proxy until the user
// forwards or drops them, or their auto-drop time runs out. All its state is in
// memory only.
type InterceptService struct {
	// Test hooks: zero or nil in production.
	now        func() time.Time                   // the clock for Arrival and Deadline
	queueCap   int                                // zero means interceptQueueCap
	autoDropIn func(setting string) time.Duration // the timer for an AutoDropAfter value

	mu       sync.Mutex
	notify   func(InterceptChanged) // nil in tests
	settings InterceptSettings
	closed   bool
	items    map[int64]*pausedItem
	order    []int64 // paused item ids, in arrival order
	lastID   int64
	seq      int64
	counts   InterceptCounts
	// resolved records past outcomes by item id, for "gone" replies. Only the most
	// recent maxResolvedRecord are kept; resolvedOrder is oldest first.
	resolved      map[int64]string
	resolvedOrder []int64
}

// newInterceptService returns the service with Intercept off and default settings.
func newInterceptService() *InterceptService {
	return &InterceptService{
		settings: defaultInterceptSettings(),
		items:    map[int64]*pausedItem{},
		resolved: map[int64]string{},
	}
}

// setNotify sets the function that delivers intercept:changed events.
func (s *InterceptService) setNotify(notify func(InterceptChanged)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.notify = notify
}

func (s *InterceptService) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

func (s *InterceptService) capacity() int {
	if s.queueCap > 0 {
		return s.queueCap
	}
	return interceptQueueCap
}

func (s *InterceptService) autoDropDuration(setting string) time.Duration {
	if s.autoDropIn != nil {
		return s.autoDropIn(setting)
	}
	return autoDropDurations[setting]
}

// GetInterceptSettings returns the current settings.
func (s *InterceptService) GetInterceptSettings() InterceptSettings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.settings
}

// SetEnabled turns Intercept on or off. Turning it off forwards every paused
// request unchanged, in the same step, and returns how many were forwarded.
// Turning it on returns 0.
func (s *InterceptService) SetEnabled(enabled bool) int {
	s.mu.Lock()
	if s.settings.Enabled == enabled {
		s.mu.Unlock()
		return 0
	}
	s.settings.Enabled = enabled
	var resolved []InterceptResolved
	if !enabled {
		resolved = s.decideAll(outcomeForwardedTurnedOff)
	}
	ev, notify := s.changedLocked("settings", resolved)
	s.mu.Unlock()
	emit(notify, ev)
	return len(resolved)
}

// SetInterceptOptions changes the other settings. A new AutoDropAfter applies to
// requests paused after the change. An unknown AutoDropAfter changes nothing.
func (s *InterceptService) SetInterceptOptions(skipStaticFiles bool, hostFilter string, autoDropAfter string) (InterceptSettings, error) {
	if _, ok := autoDropDurations[autoDropAfter]; !ok {
		return s.GetInterceptSettings(), fmt.Errorf("%q is not an auto-drop time ProxyForge offers. Choose 30s, 2m, 5m or 15m.", autoDropAfter)
	}
	s.mu.Lock()
	s.settings.SkipStaticFiles = skipStaticFiles
	s.settings.HostFilter = hostFilter
	s.settings.AutoDropAfter = autoDropAfter
	settings := s.settings
	ev, notify := s.changedLocked("settings", nil)
	s.mu.Unlock()
	emit(notify, ev)
	return settings, nil
}

// ListPaused returns the current queue, settings and counts, with Reason "snapshot".
func (s *InterceptService) ListPaused() InterceptChanged {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.snapshotLocked("snapshot", nil)
}

// GetPaused returns one paused request for display.
func (s *InterceptService) GetPaused(id int64) *InterceptDetailResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	item, ok := s.items[id]
	if !ok || item.stage == stageResponse {
		return &InterceptDetailResult{Error: s.goneLocked(id)}
	}
	return &InterceptDetailResult{Detail: item.detail()}
}

// GetPausedResponse returns one paused response for display.
func (s *InterceptService) GetPausedResponse(id int64) *InterceptResponseDetailResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	item, ok := s.items[id]
	if !ok || item.stage != stageResponse {
		return &InterceptResponseDetailResult{Error: s.goneLocked(id)}
	}
	return &InterceptResponseDetailResult{Detail: item.responseDetail()}
}

// Forward sends a paused request on. head and bodyB64 are the request as the
// user submitted it. If they are what GetPaused showed (line-break style and
// trailing blank lines aside), the original request goes out untouched.
// Otherwise the request is rebuilt from them (see buildEdited) and sent with
// outcome forwarded-edited. A read-only body is never taken from the submission:
// the original bytes are always sent.
//
// An edit that can't be sent is refused with kind invalid, and the request stays
// paused with the same deadline: nothing is sent.
func (s *InterceptService) Forward(id int64, head string, bodyB64 string) *ForwardResult {
	return s.forward(id, head, bodyB64, false)
}

// ForwardPauseResponse is Forward, and also asks for the request's response to
// be paused on its way back to the browser. The reply and the refusal rules are
// Forward's; the response pause itself is reported separately, when it happens.
func (s *InterceptService) ForwardPauseResponse(id int64, head string, bodyB64 string) *ForwardResult {
	return s.forward(id, head, bodyB64, true)
}

func (s *InterceptService) forward(id int64, head string, bodyB64 string, pauseResponse bool) *ForwardResult {
	fail := func(err *SendError) *ForwardResult { return &ForwardResult{Error: err, Notes: []string{}} }
	s.mu.Lock()
	item, ok := s.items[id]
	if !ok || item.stage == stageResponse {
		gone := s.goneLocked(id)
		s.mu.Unlock()
		return fail(gone)
	}
	s.mu.Unlock()

	// The item's request and view never change once paused, so they are compared,
	// and an edited request built, without the lock.
	unchanged, err := item.unchanged(head, bodyB64)
	if err != nil {
		return fail(&SendError{Kind: errKindInvalid, Message: err.Error()})
	}
	if unchanged {
		if gone := s.resolve(id, interceptDecision{outcome: outcomeForwarded, pauseResponse: pauseResponse}); gone != nil {
			return fail(gone)
		}
		return &ForwardResult{Notes: []string{}}
	}

	// Built and checked before deciding, so an edit that can't be sent never
	// consumes the item.
	req, result, err := item.buildEdited(head, bodyB64)
	if err != nil {
		return fail(&SendError{Kind: errKindInvalid, Message: err.Error()})
	}
	if gone := s.resolve(id, interceptDecision{outcome: outcomeForwardedEdited, request: req, pauseResponse: pauseResponse}); gone != nil {
		// Something else decided first. req is dropped without reading from it:
		// its body may be the original stream, which the winner may still send.
		return fail(gone)
	}
	return result
}

// Drop answers a paused request with a response saying it was dropped. The
// request never reaches the website.
func (s *InterceptService) Drop(id int64) *DropResult {
	s.mu.Lock()
	item, ok := s.items[id]
	if ok && item.stage == stageResponse {
		gone := s.goneLocked(id)
		s.mu.Unlock()
		return &DropResult{Error: gone}
	}
	s.mu.Unlock()
	return &DropResult{Error: s.resolve(id, interceptDecision{outcome: outcomeDropped})}
}

// ForwardResponse sends a paused response on to the browser. head and bodyB64
// are the response as the user submitted it, with Forward's rules: unchanged
// (line-break style and trailing blank lines aside) sends the original response
// as received; anything else is rebuilt from them (see buildResponseEdited)
// and sent with outcome response-forwarded-edited. An edit that can't be sent
// is refused with kind invalid, and the response stays paused.
func (s *InterceptService) ForwardResponse(id int64, head string, bodyB64 string) *ResponseForwardResult {
	fail := func(err *SendError) *ResponseForwardResult {
		return &ResponseForwardResult{Error: err, Notes: []string{}}
	}
	s.mu.Lock()
	item, ok := s.items[id]
	if !ok || item.stage != stageResponse {
		gone := s.goneLocked(id)
		s.mu.Unlock()
		return fail(gone)
	}
	s.mu.Unlock()

	// The item's response and view never change once paused, so they are
	// compared, and an edited response built, without the lock.
	unchanged, err := item.unchangedResponse(head, bodyB64)
	if err != nil {
		return fail(&SendError{Kind: errKindInvalid, Message: err.Error()})
	}
	if unchanged {
		if gone := s.resolve(id, interceptDecision{outcome: outcomeResponseForwarded}); gone != nil {
			return fail(gone)
		}
		return &ResponseForwardResult{Notes: []string{}}
	}

	// Built and checked before deciding, so an edit that can't be sent never
	// consumes the item.
	resp, result, err := item.buildResponseEdited(head, bodyB64)
	if err != nil {
		return fail(&SendError{Kind: errKindInvalid, Message: err.Error()})
	}
	if gone := s.resolve(id, interceptDecision{outcome: outcomeResponseForwardedEdited, response: resp}); gone != nil {
		return fail(gone)
	}
	return result
}

// DropResponse answers a paused response with a generated 502 saying it was
// dropped. The browser never receives the website's response, but the exchange
// is recorded in History (see interceptResponseDropResponse).
func (s *InterceptService) DropResponse(id int64) *DropResult {
	s.mu.Lock()
	item, ok := s.items[id]
	if !ok || item.stage != stageResponse {
		gone := s.goneLocked(id)
		s.mu.Unlock()
		return &DropResult{Error: gone}
	}
	s.mu.Unlock()
	return &DropResult{Error: s.resolve(id, interceptDecision{outcome: outcomeResponseDropped})}
}

// ForwardAll forwards every paused request unchanged and returns how many.
func (s *InterceptService) ForwardAll() int {
	return s.resolveAll(outcomeForwardedAll)
}

// DropAll drops every paused request and returns how many.
func (s *InterceptService) DropAll() int {
	return s.resolveAll(outcomeDroppedAll)
}

// ServiceShutdown is the Wails shutdown hook. It releases every paused request
// with intercept-shutdown and returns at once: Wails runs it on the main thread,
// so it never waits for the proxy's handlers. Later eligible requests are dropped
// at once with intercept-shutdown.
func (s *InterceptService) ServiceShutdown() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	resolved := s.decideAll(outcomeShutdown)
	var ev InterceptChanged
	var notify func(InterceptChanged)
	if len(resolved) > 0 {
		ev, notify = s.changedLocked("resolved", resolved)
	}
	s.mu.Unlock()
	emit(notify, ev)
	return nil
}

// resolve decides one item and emits the change. It returns a gone error if the
// item was no longer paused.
func (s *InterceptService) resolve(id int64, d interceptDecision) *SendError {
	s.mu.Lock()
	r, gone := s.decide(id, d)
	if gone != nil {
		s.mu.Unlock()
		return gone
	}
	ev, notify := s.changedLocked("resolved", []InterceptResolved{r})
	s.mu.Unlock()
	emit(notify, ev)
	return nil
}

// resolveAll decides every paused item with one outcome and emits one change.
func (s *InterceptService) resolveAll(outcome string) int {
	s.mu.Lock()
	resolved := s.decideAll(outcome)
	if len(resolved) == 0 {
		s.mu.Unlock()
		return 0
	}
	ev, notify := s.changedLocked("resolved", resolved)
	s.mu.Unlock()
	emit(notify, ev)
	return len(resolved)
}

// decideAll decides every paused item, oldest first. A response-stage item gets
// the response twin of the outcome, so Forward all, Drop all, turning off and
// shutdown act on both stages. s.mu must be held.
func (s *InterceptService) decideAll(outcome string) []InterceptResolved {
	resolved := []InterceptResolved{}
	for _, id := range append([]int64(nil), s.order...) {
		o := outcome
		if item, ok := s.items[id]; ok && item.stage == stageResponse {
			o = responseOutcomeFor(outcome)
		}
		if r, gone := s.decide(id, interceptDecision{outcome: o}); gone == nil {
			resolved = append(resolved, r)
		}
	}
	return resolved
}

// responseOutcomeFor maps a bulk or lifecycle request outcome to its
// response-stage twin.
func responseOutcomeFor(outcome string) string {
	switch outcome {
	case outcomeForwardedAll:
		return outcomeResponseForwardedAll
	case outcomeForwardedTurnedOff:
		return outcomeResponseForwardedTurnedOff
	case outcomeDroppedAll:
		return outcomeResponseDroppedAll
	case outcomeShutdown:
		return outcomeResponseShutdown
	}
	return outcome
}

// decide is the one place a paused item is decided, so the first decision wins
// and every later one gets "gone". s.mu must be held. It removes the item,
// records the outcome, stops the timer, updates the counts and hands the decision
// to the waiting handler. The caller emits the change after unlocking.
func (s *InterceptService) decide(id int64, d interceptDecision) (InterceptResolved, *SendError) {
	item, ok := s.items[id]
	if !ok {
		return InterceptResolved{}, s.goneLocked(id)
	}
	delete(s.items, id)
	for i, o := range s.order {
		if o == id {
			s.order = append(s.order[:i], s.order[i+1:]...)
			break
		}
	}
	s.recordLocked(id, d.outcome)
	if item.timer != nil {
		item.timer.Stop()
	}
	if item.stage == stageResponse {
		switch d.outcome {
		case outcomeResponseForwarded, outcomeResponseForwardedAll, outcomeResponseForwardedTurnedOff:
			s.counts.ResponsesForwarded++
		case outcomeResponseForwardedEdited:
			s.counts.ResponsesEdited++
		case outcomeResponseDropped, outcomeResponseDroppedAll, outcomeResponseShutdown:
			s.counts.ResponsesDropped++
		case outcomeResponseTimedOut:
			s.counts.ResponsesTimedOut++
		}
	} else {
		switch d.outcome {
		case outcomeForwarded, outcomeForwardedAll, outcomeForwardedTurnedOff:
			s.counts.Forwarded++
		case outcomeForwardedEdited:
			s.counts.Edited++
		case outcomeDropped, outcomeDroppedAll, outcomeShutdown:
			s.counts.Dropped++
		case outcomeTimedOut:
			s.counts.TimedOut++
		}
	}
	item.decision <- d // buffered and sent to once: never blocks
	return InterceptResolved{ID: id, Outcome: d.outcome}, nil
}

// recordLocked remembers an outcome, keeping only the most recent maxResolvedRecord.
func (s *InterceptService) recordLocked(id int64, outcome string) {
	s.resolved[id] = outcome
	s.resolvedOrder = append(s.resolvedOrder, id)
	if over := len(s.resolvedOrder) - maxResolvedRecord; over > 0 {
		for _, old := range s.resolvedOrder[:over] {
			delete(s.resolved, old)
		}
		s.resolvedOrder = append([]int64(nil), s.resolvedOrder[over:]...)
	}
}

// goneLocked is the error for an item that is not paused, saying what happened
// to it if that is still known.
func (s *InterceptService) goneLocked(id int64) *SendError {
	outcome, ok := s.resolved[id]
	if !ok {
		return &SendError{Kind: errKindGone, Message: fmt.Sprintf("Request %d is no longer paused.", id)}
	}
	return &SendError{Kind: errKindGone, Message: fmt.Sprintf("Request %d is no longer paused: it was %s.", id, outcomeWords(outcome))}
}

// outcomeWords describes an outcome in plain words.
func outcomeWords(outcome string) string {
	switch outcome {
	case outcomeForwarded:
		return "forwarded unchanged"
	case outcomeForwardedEdited:
		return "forwarded with your edits"
	case outcomeForwardedAll:
		return "forwarded with Forward all"
	case outcomeForwardedTurnedOff:
		return "forwarded when Intercept was turned off"
	case outcomeDropped:
		return "dropped"
	case outcomeDroppedAll:
		return "dropped with Drop all"
	case outcomeTimedOut:
		return "dropped automatically when its auto-drop time ran out"
	case outcomeShutdown:
		return "dropped because ProxyForge was closing"
	case outcomeResponseForwarded:
		return "forwarded to the browser unchanged"
	case outcomeResponseForwardedEdited:
		return "forwarded to the browser with your edits"
	case outcomeResponseForwardedAll:
		return "forwarded to the browser with Forward all"
	case outcomeResponseForwardedTurnedOff:
		return "forwarded to the browser when Intercept was turned off"
	case outcomeResponseDropped:
		return "dropped before the browser received it"
	case outcomeResponseDroppedAll:
		return "dropped with Drop all before the browser received it"
	case outcomeResponseTimedOut:
		return "dropped automatically when its auto-drop time ran out"
	case outcomeResponseShutdown:
		return "dropped because ProxyForge was closing"
	case outcomeResponseNotPaused:
		return "sent to the browser without pausing"
	}
	return outcome
}

// changedLocked builds a change event and returns it with the notify function to
// deliver it after unlocking. s.mu must be held.
func (s *InterceptService) changedLocked(reason string, resolved []InterceptResolved) (InterceptChanged, func(InterceptChanged)) {
	s.seq++
	return s.snapshotLocked(reason, resolved), s.notify
}

// snapshotLocked describes the current state. s.mu must be held.
func (s *InterceptService) snapshotLocked(reason string, resolved []InterceptResolved) InterceptChanged {
	if resolved == nil {
		resolved = []InterceptResolved{}
	}
	items := make([]InterceptSummary, 0, len(s.order))
	for _, id := range s.order {
		items = append(items, s.items[id].summary())
	}
	counts := s.counts
	counts.Paused = len(s.order)
	return InterceptChanged{
		Seq:      s.seq,
		Reason:   reason,
		Resolved: resolved,
		Settings: s.settings,
		Items:    items,
		Counts:   counts,
	}
}

// emit delivers an event, if there is anyone to deliver it to. Called unlocked.
func emit(notify func(InterceptChanged), ev InterceptChanged) {
	if notify != nil {
		notify(ev)
	}
}

// handle is the proxy's request hook. It runs before the capture hook, for plain
// HTTP requests and for those decrypted from HTTPS tunnels. It never changes
// ctx.Req: goproxy frames the browser's response from it.
//
// An eligible request is paused until it is forwarded (the request carries on,
// body restored) or dropped (a generated response goes back to the browser, and
// the request never reaches the website or History). There is no "browser gave
// up" detection: a paused request stays paused until it is decided.
func (s *InterceptService) handle(req *http.Request, _ *goproxy.ProxyCtx) (*http.Request, *http.Response) {
	s.mu.Lock()
	settings, closed, full := s.settings, s.closed, len(s.items) >= s.capacity()
	s.mu.Unlock()
	if !settings.Enabled || !interceptEligible(req, settings) {
		return req, nil
	}
	if closed {
		return req, interceptDropResponse(req, generatedInterceptShutdown)
	}
	if full {
		s.queueFull()
		return req, interceptDropResponse(req, generatedInterceptQueueFull)
	}

	held, err := holdBody(req)
	if err != nil {
		// The body didn't arrive: carry on exactly as with Intercept off.
		return restoreBody(req, held), nil
	}
	view, ok := interceptView(req, held)
	if !ok {
		return restoreBody(req, held), nil
	}

	item, resp, paused := s.pause(req, held, view)
	if !paused {
		if resp != nil {
			return req, resp
		}
		return restoreBody(req, held), nil
	}

	d := <-item.decision
	if !d.forwards() {
		return req, interceptDropResponse(req, dropValue(d.outcome))
	}
	out := d.request
	if out == nil {
		out = restoreBody(req, held)
	}
	if d.pauseResponse {
		// Mark the request actually sent — never ctx.Req — so the response
		// tripper pauses this exchange's response on its way back.
		mark := &interceptResponseMark{itemID: item.id}
		out = out.WithContext(context.WithValue(out.Context(), interceptResponseMarkKey{}, mark))
	}
	return out, nil
}

// pause adds a request to the queue, unless the service has shut down (a
// shutdown response), Intercept was turned off meanwhile (no response: the
// request carries on) or the queue is full (a queue-full response).
func (s *InterceptService) pause(req *http.Request, held heldBody, view RawRequest) (*pausedItem, *http.Response, bool) {
	s.mu.Lock()
	switch {
	case s.closed:
		s.mu.Unlock()
		return nil, interceptDropResponse(req, generatedInterceptShutdown), false
	case !s.settings.Enabled:
		s.mu.Unlock()
		return nil, nil, false
	case len(s.items) >= s.capacity():
		ev, notify := s.queueFullLocked()
		s.mu.Unlock()
		emit(notify, ev)
		return nil, interceptDropResponse(req, generatedInterceptQueueFull), false
	}
	s.lastID++
	now := s.clock().UTC()
	wait := s.autoDropDuration(s.settings.AutoDropAfter)
	item := &pausedItem{
		id:       s.lastID,
		stage:    stageRequest,
		req:      req,
		held:     held,
		view:     view,
		arrival:  now,
		deadline: now.Add(wait),
		decision: make(chan interceptDecision, 1),
	}
	s.items[item.id] = item
	s.order = append(s.order, item.id)
	id := item.id
	item.timer = time.AfterFunc(wait, func() {
		s.resolve(id, interceptDecision{outcome: outcomeTimedOut})
	})
	ev, notify := s.changedLocked("paused", nil)
	s.mu.Unlock()
	emit(notify, ev)
	return item, nil, true
}

// queueFull counts a request turned away because the queue was full.
func (s *InterceptService) queueFull() {
	s.mu.Lock()
	ev, notify := s.queueFullLocked()
	s.mu.Unlock()
	emit(notify, ev)
}

func (s *InterceptService) queueFullLocked() (InterceptChanged, func(InterceptChanged)) {
	s.counts.QueueFull++
	return s.changedLocked("resolved", []InterceptResolved{{ID: 0, Outcome: outcomeQueueFull}})
}

// What pauseResponse can do with a held response.
const (
	pauseResponsePaused = iota
	// pauseResponseFull: the queue is full, so the response is delivered unpaused.
	pauseResponseFull
	// pauseResponseShutdown: the service has shut down, so the response is dropped.
	pauseResponseShutdown
)

// pauseResponse adds a held response to the queue as a new item, linked to the
// request item that produced it. Its auto-drop time starts now, from the
// AutoDropAfter setting in force now — pause()'s rule, for responses. It
// reports what the tripper should do instead when the response can't be held.
func (s *InterceptService) pauseResponse(mark *interceptResponseMark, req *http.Request, resp *http.Response, held heldBody) (*pausedItem, int) {
	view := interceptResponseView(resp, held)
	s.mu.Lock()
	switch {
	case s.closed:
		s.mu.Unlock()
		return nil, pauseResponseShutdown
	case len(s.items) >= s.capacity():
		ev, notify := s.changedLocked("resolved", []InterceptResolved{{
			ID: mark.itemID, Outcome: outcomeResponseNotPaused, Detail: "the Intercept queue was full",
		}})
		s.mu.Unlock()
		emit(notify, ev)
		return nil, pauseResponseFull
	}
	s.lastID++
	now := s.clock().UTC()
	wait := s.autoDropDuration(s.settings.AutoDropAfter)
	item := &pausedItem{
		id:        s.lastID,
		stage:     stageResponse,
		req:       req,
		resp:      resp,
		respHeld:  held,
		respView:  view,
		requestID: mark.itemID,
		arrival:   now,
		deadline:  now.Add(wait),
		decision:  make(chan interceptDecision, 1),
	}
	s.items[item.id] = item
	s.order = append(s.order, item.id)
	id := item.id
	item.timer = time.AfterFunc(wait, func() {
		s.resolve(id, interceptDecision{outcome: outcomeResponseTimedOut})
	})
	ev, notify := s.changedLocked("paused", nil)
	s.mu.Unlock()
	emit(notify, ev)
	return item, pauseResponsePaused
}

// responseNotPaused reports that a response the user asked to pause went to the
// browser without pausing, and why. The Resolved ID is the request item's.
func (s *InterceptService) responseNotPaused(requestID int64, detail string) {
	s.mu.Lock()
	ev, notify := s.changedLocked("resolved", []InterceptResolved{{
		ID: requestID, Outcome: outcomeResponseNotPaused, Detail: detail,
	}})
	s.mu.Unlock()
	emit(notify, ev)
}

// dropValue is the generatedHeader value for a dropping outcome.
func dropValue(outcome string) string {
	switch outcome {
	case outcomeTimedOut:
		return generatedInterceptTimedOut
	case outcomeShutdown:
		return generatedInterceptShutdown
	case outcomeQueueFull:
		return generatedInterceptQueueFull
	}
	return generatedInterceptDropped
}

func (item *pausedItem) summary() InterceptSummary {
	sum := InterceptSummary{
		ID:       item.id,
		Method:   item.req.Method,
		Host:     item.req.URL.Host,
		Path:     item.req.URL.RequestURI(),
		Arrival:  item.arrival.Format(interceptTimeFormat),
		Deadline: item.deadline.Format(interceptTimeFormat),
		Stage:    item.stage,
	}
	if item.stage == stageResponse {
		sum.StatusCode = item.resp.StatusCode
		sum.RequestID = item.requestID
	}
	return sum
}

func (item *pausedItem) detail() *InterceptDetail {
	view := item.view
	view.Notes = append([]string(nil), item.view.Notes...)
	view.RemovedProxyHeaders = append([]string(nil), item.view.RemovedProxyHeaders...)
	return &InterceptDetail{
		ItemID:         item.id,
		Arrival:        item.arrival.Format(interceptTimeFormat),
		Deadline:       item.deadline.Format(interceptTimeFormat),
		Request:        view,
		BodyIncomplete: !item.held.complete,
		BodyReadOnly:   item.bodyReadOnly(),
	}
}

// bodyReadOnly reports whether the body can't be edited: it is binary, or only
// part of it is shown (cut short, or damaged compressed data).
func (item *pausedItem) bodyReadOnly() bool {
	return item.view.Binary || item.view.Incomplete
}

func (item *pausedItem) responseDetail() *InterceptResponseDetail {
	view := item.respView
	view.Notes = append([]string(nil), item.respView.Notes...)
	return &InterceptResponseDetail{
		ItemID:         item.id,
		Arrival:        item.arrival.Format(interceptTimeFormat),
		Deadline:       item.deadline.Format(interceptTimeFormat),
		Method:         item.req.Method,
		URL:            item.req.URL.String(),
		Response:       view,
		BodyIncomplete: !item.respHeld.complete,
		BodyReadOnly:   item.respBodyReadOnly(),
	}
}

// respBodyReadOnly reports whether a paused response's body can't be edited: it
// is binary, or could only partly be decoded.
func (item *pausedItem) respBodyReadOnly() bool {
	return item.respView.Binary || item.respView.Incomplete
}

// unchanged reports whether a submitted head and body are what was shown,
// ignoring line-break style and trailing blank lines. A read-only body is not
// compared. It fails only on invalid base64 for an editable body.
func (item *pausedItem) unchanged(head, bodyB64 string) (bool, error) {
	if normalizeHead(head) != normalizeHead(item.view.Head) {
		return false, nil
	}
	if item.bodyReadOnly() {
		return true, nil
	}
	submitted, err := base64.StdEncoding.DecodeString(bodyB64)
	if err != nil {
		return false, fmt.Errorf("The body is not valid base64: %v.", err)
	}
	shown, err := base64.StdEncoding.DecodeString(item.view.Body)
	if err != nil {
		return false, err
	}
	return bytes.Equal(normalizeLineBreaks(submitted), normalizeLineBreaks(shown)), nil
}

// normalizeHead turns CRLF and lone CR into LF and drops trailing blank lines.
func normalizeHead(head string) string {
	lines := strings.Split(string(normalizeLineBreaks([]byte(head))), "\n")
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	return strings.Join(lines, "\n")
}

// normalizeLineBreaks turns CRLF and lone CR into LF.
func normalizeLineBreaks(b []byte) []byte {
	b = bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))
	return bytes.ReplaceAll(b, []byte("\r"), []byte("\n"))
}

// interceptDropResponse is the plain-text 502 sent to the browser in place of a
// request Intercept did not send on. value is the generatedHeader value.
func interceptDropResponse(req *http.Request, value string) *http.Response {
	what := fmt.Sprintf("%s %s", req.Method, req.URL)
	var reason string
	switch value {
	case generatedInterceptTimedOut:
		reason = "ProxyForge dropped this request because it stayed paused in Intercept until its auto-drop time ran out"
	case generatedInterceptQueueFull:
		reason = "ProxyForge dropped this request because too many requests were already paused in Intercept"
	case generatedInterceptShutdown:
		reason = "ProxyForge dropped this request because ProxyForge was closing while Intercept was holding it"
	default:
		reason = "This request was dropped in ProxyForge's Intercept"
	}
	body := fmt.Sprintf(
		"%s:\n\n%s\n\nThe request never reached the website.\n\n"+
			"This response was generated by ProxyForge, not by the website.\n",
		reason, what)
	header := http.Header{}
	header.Set("Content-Type", "text/plain; charset=utf-8")
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Content-Length", strconv.Itoa(len(body)))
	// Set directly, not with Set, so the name keeps its exact spelling on the wire
	// and in History.
	header[generatedHeader] = []string{value}
	return &http.Response{
		Status:        "502 Bad Gateway",
		StatusCode:    http.StatusBadGateway,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        header,
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       req,
	}
}
