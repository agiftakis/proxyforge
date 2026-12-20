package main

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func listSet(values ...string) PayloadSetInput {
	return PayloadSetInput{Kind: setKindList, Values: values, Encoding: encodingNone}
}

func rangeSet(from, to, step, pad int) PayloadSetInput {
	return PayloadSetInput{Kind: setKindRange, From: from, To: to, Step: step, Pad: pad, Encoding: encodingNone}
}

// planInput is a minimal valid attack on a fixed target; tests adjust it.
func planInput() IntruderAttackInput {
	return IntruderAttackInput{
		AttackType: attackSniper,
		Head:       "GET /§a§ HTTP/1.1\nHost: example.com",
		Scheme:     "http",
		Host:       "example.com",
		Port:       80,
		Sets:       []PayloadSetInput{listSet("1", "2", "3")},
	}
}

func mustPlan(t *testing.T, in IntruderAttackInput) *attackPlan {
	t.Helper()
	plan, err := buildPlan(in)
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

func TestCountMaths(t *testing.T) {
	tests := []struct {
		name  string
		build func(in *IntruderAttackInput)
		want  int
	}{
		{"sniper is positions times payloads", func(in *IntruderAttackInput) {
			in.Head = "GET /§a§ HTTP/1.1\nHost: example.com\nX-T: §b§"
		}, 6},
		{"battering ram is the payload count", func(in *IntruderAttackInput) {
			in.AttackType = attackBatteringRam
			in.Head = "GET /§a§ HTTP/1.1\nHost: example.com\nX-T: §b§"
		}, 3},
		{"pitchfork is the shortest set", func(in *IntruderAttackInput) {
			in.AttackType = attackPitchfork
			in.Head = "GET /§a§ HTTP/1.1\nHost: example.com\nX-T: §b§"
			in.Sets = []PayloadSetInput{listSet("1", "2", "3", "4", "5"), listSet("a", "b")}
		}, 2},
		{"cluster bomb is the product", func(in *IntruderAttackInput) {
			in.AttackType = attackClusterBomb
			in.Head = "GET /§a§ HTTP/1.1\nHost: example.com\nX-T: §b§"
			in.Sets = []PayloadSetInput{listSet("1", "2", "3"), listSet("a", "b", "c", "d")}
		}, 12},
		{"range counts inclusively", func(in *IntruderAttackInput) {
			in.Sets = []PayloadSetInput{rangeSet(0, 10, 2, 0)}
		}, 6},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			in := planInput()
			tc.build(&in)
			plan := mustPlan(t, in)
			if plan.total != tc.want {
				t.Errorf("total = %d, want %d", plan.total, tc.want)
			}
			svc := &IntruderService{}
			got := svc.PreviewIntruderCount(in)
			if got.Error != nil || got.Total != tc.want {
				t.Errorf("preview = %+v, want total %d with no error", got, tc.want)
			}
		})
	}
}

func TestGeneration(t *testing.T) {
	t.Run("sniper walks each position in turn, defaults elsewhere", func(t *testing.T) {
		in := planInput()
		in.Head = "GET /§A§ HTTP/1.1\nHost: example.com\nX-T: §B§"
		in.Sets = []PayloadSetInput{listSet("x", "y")}
		plan := mustPlan(t, in)
		want := [][]string{{"x", "B"}, {"y", "B"}, {"A", "x"}, {"A", "y"}}
		for n, w := range want {
			if got := plan.valuesAt(n); fmt.Sprint(got) != fmt.Sprint(w) {
				t.Errorf("valuesAt(%d) = %v, want %v", n, got, w)
			}
		}
		if head := plan.buildHead(plan.valuesAt(2)); !strings.Contains(head, "GET /A HTTP/1.1") || !strings.Contains(head, "X-T: x") {
			t.Errorf("built head = %q", head)
		}
	})

	t.Run("battering ram puts the same payload everywhere", func(t *testing.T) {
		in := planInput()
		in.AttackType = attackBatteringRam
		in.Head = "GET /§A§ HTTP/1.1\nHost: example.com\nX-T: §B§"
		in.Sets = []PayloadSetInput{listSet("x", "y")}
		plan := mustPlan(t, in)
		if got := plan.valuesAt(1); fmt.Sprint(got) != "[y y]" {
			t.Errorf("valuesAt(1) = %v", got)
		}
	})

	t.Run("pitchfork zips the sets", func(t *testing.T) {
		in := planInput()
		in.AttackType = attackPitchfork
		in.Head = "GET /§A§ HTTP/1.1\nHost: example.com\nX-T: §B§"
		in.Sets = []PayloadSetInput{listSet("a", "b", "c"), listSet("1", "2")}
		plan := mustPlan(t, in)
		if plan.total != 2 {
			t.Fatalf("total = %d", plan.total)
		}
		if got := plan.valuesAt(1); fmt.Sprint(got) != "[b 2]" {
			t.Errorf("valuesAt(1) = %v", got)
		}
	})

	t.Run("cluster bomb is the cartesian product, last position fastest", func(t *testing.T) {
		in := planInput()
		in.AttackType = attackClusterBomb
		in.Head = "GET /§A§ HTTP/1.1\nHost: example.com\nX-T: §B§"
		in.Sets = []PayloadSetInput{listSet("a", "b"), listSet("1", "2", "3")}
		plan := mustPlan(t, in)
		want := []string{"a1", "a2", "a3", "b1", "b2", "b3"}
		for n, w := range want {
			got := plan.valuesAt(n)
			if got[0]+got[1] != w {
				t.Errorf("valuesAt(%d) = %v, want %s", n, got, w)
			}
		}
	})
}

func TestRangePaddingAndEncodings(t *testing.T) {
	set, err := buildPayloadSet(rangeSet(1, 3, 1, 3), 0)
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"001", "002", "003"} {
		if got := set.at(i); got != want {
			t.Errorf("at(%d) = %q, want %q", i, got, want)
		}
	}
	if got := formatRangeValue(-5, 4); got != "-005" {
		t.Errorf("formatRangeValue(-5, 4) = %q, want -005", got)
	}
	down, err := buildPayloadSet(rangeSet(10, 0, -5, 0), 0)
	if err != nil {
		t.Fatal(err)
	}
	if down.len() != 3 || down.at(2) != "0" {
		t.Errorf("countdown = len %d, at(2) %q", down.len(), down.at(2))
	}
	if got := encodePayload("a b&c/d", encodingURL); got != "a%20b%26c%2Fd" {
		t.Errorf("url encoding = %q", got)
	}
	if got := encodePayload("a b&c", encodingForm); got != "a+b%26c" {
		t.Errorf("form encoding = %q", got)
	}
	if got := encodePayload("a b", encodingNone); got != "a b" {
		t.Errorf("no encoding = %q", got)
	}
}

func TestMarkerRules(t *testing.T) {
	t.Run("a marker in the Host value is rejected", func(t *testing.T) {
		in := planInput()
		in.Head = "GET / HTTP/1.1\nHost: §example.com§"
		if _, err := buildPlan(in); err == nil || !strings.Contains(err.Error(), "Host header") {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("an unmatched marker is rejected", func(t *testing.T) {
		in := planInput()
		in.Head = "GET /§a HTTP/1.1\nHost: example.com"
		if _, err := buildPlan(in); err == nil || !strings.Contains(err.Error(), "no closing") {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("no markers is rejected", func(t *testing.T) {
		in := planInput()
		in.Head = "GET / HTTP/1.1\nHost: example.com"
		if _, err := buildPlan(in); err == nil || !strings.Contains(err.Error(), "no payload positions") {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("a marker in a binary body is rejected", func(t *testing.T) {
		in := planInput()
		in.Binary = true
		in.Body = b64([]byte("a§b§c"))
		if _, err := buildPlan(in); err == nil || !strings.Contains(err.Error(), "binary") {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("a marker in a non-text body is rejected", func(t *testing.T) {
		in := planInput()
		in.Body = b64([]byte{0xff, 0xfe, '§'})
		if _, err := buildPlan(in); err == nil {
			t.Error("expected an error for a non-text body")
		}
	})
	t.Run("pitchfork with the wrong number of sets is rejected", func(t *testing.T) {
		in := planInput()
		in.AttackType = attackPitchfork
		in.Head = "GET /§a§ HTTP/1.1\nHost: example.com\nX-T: §b§"
		if _, err := buildPlan(in); err == nil || !strings.Contains(err.Error(), "one payload set per position") {
			t.Errorf("err = %v", err)
		}
	})
}

func TestCRLFRule(t *testing.T) {
	in := planInput()
	in.Head = "GET / HTTP/1.1\nHost: example.com\nX-T: §v§"
	in.Body = b64([]byte("field=§w§"))
	in.Sets = []PayloadSetInput{listSet("ok", "a\r\nInjected: 1", "line\nbreak")}
	plan := mustPlan(t, in)
	if _, violated := plan.crlfViolation(plan.valuesAt(0)); violated {
		t.Error("a clean payload was flagged")
	}
	if _, violated := plan.crlfViolation(plan.valuesAt(1)); !violated {
		t.Error("a CRLF payload in a header position was not flagged")
	}
	if _, violated := plan.crlfViolation(plan.valuesAt(2)); !violated {
		t.Error("an LF payload in a header position was not flagged")
	}
	// The same payloads in a body position are fine: only the body's set varies
	// there. Build a battering-ram plan whose payloads all land in the body too
	// — no: battering ram puts the payload in the header as well. Instead check
	// the body position directly.
	bodyOnly := planInput()
	bodyOnly.Head = "POST / HTTP/1.1\nHost: example.com"
	bodyOnly.Body = b64([]byte("field=§w§"))
	bodyOnly.Sets = []PayloadSetInput{listSet("a\r\nb")}
	p2 := mustPlan(t, bodyOnly)
	if _, violated := p2.crlfViolation(p2.valuesAt(0)); violated {
		t.Error("a CRLF payload in a body position was flagged")
	}
	if got := p2.buildBodyBase64(p2.valuesAt(0)); got != b64([]byte("field=a\r\nb")) {
		t.Errorf("body = %q", got)
	}
}

// --- engine tests -----------------------------------------------------------

// recordServer is an HTTP target that remembers what it received.
type recordServer struct {
	*httptest.Server
	mu       sync.Mutex
	paths    []string
	headers  []http.Header
	bodies   []string
	sleepFor time.Duration
}

func newRecordServer(t *testing.T) *recordServer {
	t.Helper()
	rs := &recordServer{}
	rs.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		rs.mu.Lock()
		rs.paths = append(rs.paths, r.URL.Path)
		rs.headers = append(rs.headers, r.Header.Clone())
		rs.bodies = append(rs.bodies, string(body))
		sleep := rs.sleepFor
		rs.mu.Unlock()
		if sleep > 0 {
			time.Sleep(sleep)
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("recorded"))
	}))
	t.Cleanup(rs.Close)
	return rs
}

func (rs *recordServer) count() int {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return len(rs.paths)
}

func (rs *recordServer) hostPort() (string, int) {
	host, portText, _ := strings.Cut(strings.TrimPrefix(rs.URL, "http://"), ":")
	port, _ := strconv.Atoi(portText)
	return host, port
}

// attackOn builds an attack input aimed at this server.
func (rs *recordServer) attackOn(head, body string) IntruderAttackInput {
	host, port := rs.hostPort()
	if !strings.Contains(head, "Host:") {
		head += "\nHost: " + host + ":" + strconv.Itoa(port)
	}
	in := IntruderAttackInput{
		AttackType:  attackSniper,
		Head:        head,
		Scheme:      "http",
		Host:        host,
		Port:        port,
		Concurrency: 4,
	}
	if body != "" {
		in.Body = b64([]byte(body))
	}
	return in
}

func waitForRun(t *testing.T, svc *IntruderService, states ...string) IntruderStatus {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		st := svc.GetIntruderStatus()
		for _, want := range states {
			if st.State == want {
				return st
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	st := svc.GetIntruderStatus()
	t.Fatalf("run did not reach %v; last state %q (%d/%d done)", states, st.State, st.Completed, st.Total)
	return st
}

func TestEngineSniperEndToEnd(t *testing.T) {
	rs := newRecordServer(t)
	svc := &IntruderService{sender: &RepeaterService{}}
	in := rs.attackOn("GET /item/§id§ HTTP/1.1\nX-Tag: §tag§", "")
	in.Sets = []PayloadSetInput{listSet("1", "2")}
	start := svc.StartIntruderAttack(in)
	if start.Error != nil {
		t.Fatal(start.Error)
	}
	if start.Total != 4 {
		t.Fatalf("total = %d, want 4", start.Total)
	}
	st := waitForRun(t, svc, runStateDone)
	if st.Completed != 4 || st.Errored != 0 {
		t.Fatalf("status = %+v", st)
	}
	if rs.count() != 4 {
		t.Fatalf("server saw %d requests, want 4", rs.count())
	}
	// Sniper: each position takes the payloads in turn, the other keeps its
	// default (the text that was inside the markers).
	seen := map[string]bool{}
	rs.mu.Lock()
	for i, path := range rs.paths {
		seen[path+"|"+rs.headers[i].Get("X-Tag")] = true
	}
	rs.mu.Unlock()
	for _, want := range []string{"/item/1|tag", "/item/2|tag", "/item/id|1", "/item/id|2"} {
		if !seen[want] {
			t.Errorf("server never saw %s; saw %v", want, seen)
		}
	}
	results := svc.GetIntruderResults(0)
	if len(results) != 4 {
		t.Fatalf("results = %d", len(results))
	}
	for _, r := range results {
		if r.StatusCode == nil || *r.StatusCode != 200 || r.Length != int64(len("recorded")) {
			t.Errorf("result = %+v", r)
		}
	}
	detail := svc.GetIntruderResult(results[0].Number)
	if detail == nil || detail.Body != "recorded" || detail.Status == "" {
		t.Errorf("detail = %+v", detail)
	}
}

func TestEngineClusterBombBodyPlacement(t *testing.T) {
	rs := newRecordServer(t)
	svc := &IntruderService{sender: &RepeaterService{}}
	in := rs.attackOn("POST /submit HTTP/1.1\nContent-Type: application/x-www-form-urlencoded", "a=§x§&b=§y§")
	in.AttackType = attackClusterBomb
	in.Sets = []PayloadSetInput{listSet("1", "2"), listSet("p", "q")}
	start := svc.StartIntruderAttack(in)
	if start.Error != nil {
		t.Fatal(start.Error)
	}
	waitForRun(t, svc, runStateDone)
	if rs.count() != 4 {
		t.Fatalf("server saw %d requests, want 4", rs.count())
	}
	seen := map[string]bool{}
	rs.mu.Lock()
	for _, body := range rs.bodies {
		seen[body] = true
	}
	rs.mu.Unlock()
	for _, want := range []string{"a=1&b=p", "a=1&b=q", "a=2&b=p", "a=2&b=q"} {
		if !seen[want] {
			t.Errorf("server never saw body %q; saw %v", want, seen)
		}
	}
}

func TestEngineCRLFPayloadsAreNotSent(t *testing.T) {
	rs := newRecordServer(t)
	svc := &IntruderService{sender: &RepeaterService{}}
	in := rs.attackOn("GET / HTTP/1.1\nX-T: §v§", "")
	in.Sets = []PayloadSetInput{listSet("clean", "a\r\nInjected: yes")}
	start := svc.StartIntruderAttack(in)
	if start.Error != nil {
		t.Fatal(start.Error)
	}
	st := waitForRun(t, svc, runStateDone)
	if st.Completed != 2 || st.Errored != 1 {
		t.Fatalf("status = %+v", st)
	}
	if rs.count() != 1 {
		t.Fatalf("server saw %d requests, want only the clean one", rs.count())
	}
	for _, r := range svc.GetIntruderResults(0) {
		if r.Error != nil && r.Error.Kind != errKindCRLF {
			t.Errorf("error kind = %q, want %q", r.Error.Kind, errKindCRLF)
		}
	}
}

func TestPauseAndResume(t *testing.T) {
	rs := newRecordServer(t)
	svc := &IntruderService{sender: &RepeaterService{}}
	in := rs.attackOn("GET /§n§ HTTP/1.1", "")
	in.Concurrency = 1
	in.DelayMs = 150
	in.Sets = []PayloadSetInput{listSet("1", "2", "3", "4", "5", "6", "7", "8")}
	if start := svc.StartIntruderAttack(in); start.Error != nil {
		t.Fatal(start.Error)
	}
	// Let a couple of requests through, then pause.
	deadline := time.Now().Add(5 * time.Second)
	for svc.GetIntruderStatus().Completed < 1 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	svc.PauseIntruderAttack()
	time.Sleep(300 * time.Millisecond) // any send in flight finishes; then nothing new starts
	frozen := svc.GetIntruderStatus()
	if frozen.State != runStatePaused {
		t.Fatalf("state = %q, want paused", frozen.State)
	}
	time.Sleep(400 * time.Millisecond)
	if got := svc.GetIntruderStatus().Completed; got != frozen.Completed {
		t.Fatalf("completed moved while paused: %d -> %d", frozen.Completed, got)
	}
	svc.ResumeIntruderAttack()
	st := waitForRun(t, svc, runStateDone)
	if st.Completed != 8 {
		t.Fatalf("completed = %d, want 8", st.Completed)
	}
}

func TestStopCancelsInFlight(t *testing.T) {
	hang := newRawServer(t, nil) // never answers
	svc := &IntruderService{sender: &RepeaterService{}}
	in := IntruderAttackInput{
		AttackType:  attackBatteringRam,
		Head:        fmt.Sprintf("GET /§n§ HTTP/1.1\nHost: %s:%d", hang.host, hang.port),
		Scheme:      "http",
		Host:        "127.0.0.1",
		Port:        hang.port,
		Concurrency: 2,
		Sets:        []PayloadSetInput{listSet("1", "2", "3", "4", "5", "6", "7", "8", "9", "10")},
	}
	if start := svc.StartIntruderAttack(in); start.Error != nil {
		t.Fatal(start.Error)
	}
	deadline := time.Now().Add(5 * time.Second)
	for hang.accepted.Load() < 1 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	svc.StopIntruderAttack()
	st := waitForRun(t, svc, runStateStopped)
	if st.Total != 10 {
		t.Fatalf("total = %d, want 10", st.Total)
	}
	// The two sends in flight finish as cancelled and are recorded; nothing
	// new may start after the stop.
	time.Sleep(500 * time.Millisecond)
	after := svc.GetIntruderStatus()
	if after.Completed > 2 {
		t.Fatalf("completed = %d after stop, want at most the 2 that were in flight", after.Completed)
	}
	if got := hang.accepted.Load(); got != 2 {
		t.Fatalf("server accepted %d connections, want exactly the 2 in flight at stop time", got)
	}
	time.Sleep(300 * time.Millisecond)
	if got := svc.GetIntruderStatus().Completed; got != after.Completed {
		t.Fatalf("results kept arriving after stop: %d -> %d", after.Completed, got)
	}
}

func TestResultsAreNotPersisted(t *testing.T) {
	appData := t.TempDir()
	t.Setenv("APPDATA", appData)
	t.Setenv("XDG_CONFIG_HOME", appData)
	store, _, err := openStore()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.db.Close() })

	rs := newRecordServer(t)
	svc := &IntruderService{sender: &RepeaterService{}, store: store}
	in := rs.attackOn("GET /§n§ HTTP/1.1", "")
	in.Sets = []PayloadSetInput{listSet("1", "2", "3")}
	if start := svc.StartIntruderAttack(in); start.Error != nil {
		t.Fatal(start.Error)
	}
	waitForRun(t, svc, runStateDone)
	rows, err := store.list(100, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("traffic store has %d rows after an Intruder run; results must stay in memory", len(rows))
	}
}

func TestConfirmationGate(t *testing.T) {
	rs := newRecordServer(t)
	svc := &IntruderService{sender: &RepeaterService{}}
	in := rs.attackOn("GET /§n§ HTTP/1.1", "")
	in.AttackType = attackBatteringRam
	in.Sets = []PayloadSetInput{rangeSet(0, confirmThreshold, 1, 0)} // 10,001 requests
	start := svc.StartIntruderAttack(in)
	if start.Error == nil || start.Error.Kind != errKindConfirm {
		t.Fatalf("start without confirmation = %+v", start)
	}
	if start.Total != confirmThreshold+1 {
		t.Fatalf("confirm refusal total = %d, want %d (the dialog keys off it)", start.Total, confirmThreshold+1)
	}
	if st := svc.GetIntruderStatus(); st.State != runStateIdle {
		t.Fatalf("a run started anyway: %+v", st)
	}
	in.Confirmed = true
	start = svc.StartIntruderAttack(in)
	if start.Error != nil {
		t.Fatal(start.Error)
	}
	if start.Total != confirmThreshold+1 {
		t.Fatalf("total = %d", start.Total)
	}
	svc.StopIntruderAttack()
	waitForRun(t, svc, runStateStopped, runStateDone)
}

func TestExportAndPayloadFile(t *testing.T) {
	rs := newRecordServer(t)
	svc := &IntruderService{sender: &RepeaterService{}}
	dir := t.TempDir()
	csvPath := filepath.Join(dir, "results.csv")
	svc.pickSaveFile = func(string) (string, error) { return csvPath, nil }

	in := rs.attackOn("GET /§n§ HTTP/1.1", "")
	in.Sets = []PayloadSetInput{listSet("aa", "bb")}
	if start := svc.StartIntruderAttack(in); start.Error != nil {
		t.Fatal(start.Error)
	}
	waitForRun(t, svc, runStateDone)
	out := svc.ExportIntruderResults()
	if out.Error != nil || out.Path != csvPath || out.Count != 2 {
		t.Fatalf("export = %+v", out)
	}
	data, err := os.ReadFile(csvPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if !strings.HasPrefix(text, "number,payloads,status,length,time_ms,error_kind,error_message") {
		t.Errorf("csv header wrong:\n%s", text)
	}
	if strings.Count(text, "\n") != 3 { // header + 2 rows, each newline-terminated
		t.Errorf("csv rows wrong:\n%s", text)
	}
	if !strings.Contains(text, "aa") || !strings.Contains(text, "200") {
		t.Errorf("csv missing payloads/status:\n%s", text)
	}

	listPath := filepath.Join(dir, "payloads.txt")
	if err := os.WriteFile(listPath, []byte("one\ntwo\r\nthree\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	svc.pickOpenFile = func() (string, error) { return listPath, nil }
	loaded := svc.LoadPayloadFile()
	if loaded.Error != nil || len(loaded.Values) != 3 || loaded.Values[1] != "two" || loaded.Name != "payloads.txt" {
		t.Errorf("loaded = %+v", loaded)
	}
}

func TestDetailPreviewIsCapped(t *testing.T) {
	big := strings.Repeat("x", previewCap+5000)
	size := int64(len(big))
	resp := &RepeaterResponse{
		Status:   "200 OK",
		Message:  message(http.Header{}, []byte(big), &size),
		TimeMs:   3,
		Complete: true,
	}
	detail := detailFromSend(1, []string{"p"}, &SendResult{Response: resp})
	if !detail.BodyTruncated || len(detail.Body) > previewCap {
		t.Errorf("preview len = %d, truncated = %v", len(detail.Body), detail.BodyTruncated)
	}
}

func TestNewSendIDShape(t *testing.T) {
	id := newSendID()
	if len(id) != 36 || id[8] != '-' || id[13] != '-' || id[18] != '-' || id[23] != '-' {
		t.Errorf("send ID %q is not UUID-shaped", id)
	}
	if newSendID() == id {
		t.Error("two send IDs collided")
	}
}
