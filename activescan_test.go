package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Every file these tests write lives under t.TempDir() or a fake HOME inside
// one. The fake "Nuclei" engines are shell scripts standing in for the real
// binary; the real binary's flags and output shape were validated against
// the pinned release itself when Phase 6 was built.

// writeTemplate drops one template file into a templates root.
func writeTemplate(t *testing.T, root, name, body string) {
	t.Helper()
	path := filepath.Join(root, "http", name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestEstimatePlanCountsRequests(t *testing.T) {
	root := t.TempDir()
	// Two plain paths: 2 requests.
	writeTemplate(t, root, "plain.yaml", `
id: plain
info: {name: Plain, severity: info, tags: test}
http:
  - method: GET
    path: ["{{BaseURL}}/a", "{{BaseURL}}/b"]
`)
	// Clusterbomb: 1 path × (3 file payloads × 2 inline) = 6.
	writeTemplate(t, root, "cluster.yaml", `
id: cluster
info: {name: Cluster, severity: low, tags: test}
http:
  - method: GET
    path: ["{{BaseURL}}/c"]
    payloads:
      users:
        - alice
        - bob
      words: helpers/words.txt
    attack: clusterbomb
`)
	if err := os.MkdirAll(filepath.Join(root, "helpers"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "helpers", "words.txt"), []byte("one\ntwo\nthree\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Pitchfork: min(3, 5) = 3.
	writeTemplate(t, root, "pitch.yaml", `
id: pitch
info: {name: Pitch, severity: low, tags: test}
http:
  - method: GET
    path: ["{{BaseURL}}/p"]
    payloads:
      a: [1, 2, 3]
      b: [1, 2, 3, 4, 5]
    attack: pitchfork
`)
	// Battering ram: first set, 4.
	writeTemplate(t, root, "ram.yaml", `
id: ram
info: {name: Ram, severity: low, tags: test}
http:
  - method: GET
    path: ["{{BaseURL}}/r"]
    payloads:
      a: [1, 2, 3, 4]
    attack: batteringram
`)
	// Sniper: one set of 3, marker in 2 positions = 6.
	writeTemplate(t, root, "snipe.yaml", `
id: snipe
info: {name: Snipe, severity: low, tags: test}
http:
  - raw:
      - "GET /s?x=§a§&y=§a§ HTTP/1.1"
    payloads:
      a: [1, 2, 3]
    attack: sniper
`)
	// A dos-tagged template never counts.
	writeTemplate(t, root, "dos.yaml", `
id: dos
info: {name: Dos, severity: low, tags: dos}
http:
  - method: GET
    path: ["{{BaseURL}}/d"]
`)
	// A default-login template counts only with the opt-in.
	writeTemplate(t, root, "creds.yaml", `
id: creds
info: {name: Creds, severity: critical, tags: default-login}
http:
  - method: GET
    path: ["{{BaseURL}}/login"]
`)

	est, err := estimatePlan(root, false)
	if err != nil {
		t.Fatal(err)
	}
	// 2 + 6 + 3 + 4 + 6 = 21 requests over 5 templates.
	if est.Templates != 5 || est.Requests != 21 {
		t.Errorf("without opt-in: got %d templates / %d requests, want 5 / 21", est.Templates, est.Requests)
	}
	if est.Approx {
		t.Errorf("estimate marked approximate, but every payload was countable")
	}

	est, err = estimatePlan(root, true)
	if err != nil {
		t.Fatal(err)
	}
	if est.Templates != 6 || est.Requests != 22 {
		t.Errorf("with opt-in: got %d templates / %d requests, want 6 / 22", est.Templates, est.Requests)
	}
}

func TestParseResultLine(t *testing.T) {
	// A line in exactly the shape the pinned binary writes, including the
	// fields a finding must never keep: the payload values in meta and the
	// full curl command.
	line := []byte(`{"template-id":"test-default-login","info":{"name":"Test Default Login","severity":"critical","description":"The panel accepted a default password."},"matched-at":"http://127.0.0.1:18099/default-login","matcher-status":true,"meta":{"username":"admin","password":"admin"},"curl-command":"curl -d password=admin http://127.0.0.1:18099/default-login","timestamp":"2026-12-21T07:00:00.123456789Z"}`)
	res, ok := parseResultLine(line)
	if !ok {
		t.Fatal("a real result line did not parse")
	}
	f := res.finding()
	if f.ruleID != "test-default-login" || f.severity != severityCritical || f.origin != originActive {
		t.Errorf("finding identity wrong: %+v", f)
	}
	if f.host != "127.0.0.1:18099" {
		t.Errorf("host = %q, want the matched address's host with port", f.host)
	}
	if f.subject != "http://127.0.0.1:18099/default-login" {
		t.Errorf("subject = %q, want the matched address", f.subject)
	}
	stored := f.title + f.explanation + f.detail + f.subject
	if strings.Contains(stored, "password=admin") || strings.Contains(stored, "curl") {
		t.Errorf("a finding kept request material it must never store: %q", stored)
	}
	if f.exampleID != 0 {
		t.Errorf("active findings have no example exchange; got %d", f.exampleID)
	}

	if _, ok := parseResultLine([]byte(`{"template-id":"x","matched-at":"http://h/","matcher-status":false}`)); ok {
		t.Error("a non-matching result parsed as a finding")
	}
	if _, ok := parseResultLine([]byte("not json")); ok {
		t.Error("noise parsed as a finding")
	}
	if _, ok := parseResultLine(nil); ok {
		t.Error("a blank line parsed as a finding")
	}
	// An unheard-of severity normalises to unknown rather than landing raw.
	res, ok = parseResultLine([]byte(`{"template-id":"x","info":{"severity":"catastrophic"},"matched-at":"http://h/","matcher-status":true}`))
	if !ok || res.finding().severity != severityUnknown {
		t.Errorf("unknown severity not normalised: %+v", res)
	}
}

func TestVerifyFileHash(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blob")
	content := []byte("pinned release bytes")
	if err := os.WriteFile(path, content, 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(content)
	good := hex.EncodeToString(sum[:])
	if ok, err := verifyFileHash(path, good); err != nil || !ok {
		t.Errorf("the correct hash was rejected (ok=%v, err=%v)", ok, err)
	}
	if ok, err := verifyFileHash(path, strings.Repeat("0", 64)); err != nil || ok {
		t.Errorf("a wrong hash was accepted (ok=%v, err=%v)", ok, err)
	}
}

// fakeRelease builds a release zip holding script as the engine binary and
// returns its artifact record with the zip's and binary's real hashes, the
// same two values the production pin carries.
func fakeRelease(t *testing.T, script string) (zipBytes []byte, art nucleiArtifact) {
	t.Helper()
	art = nucleiArtifact{
		zipName:   "nuclei_3.11.1_fake.zip",
		exeName:   nucleiArtifacts[runtime.GOOS].exeName,
		exeSHA256: sha256Hex([]byte(script)),
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create(art.exeName)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(script)); err != nil {
		t.Fatal(err)
	}
	w, err = zw.Create("LICENSE.md")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("MIT License (fake, for tests)\n")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	zipBytes = buf.Bytes()
	art.zipSHA256 = sha256Hex(zipBytes)
	return zipBytes, art
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestInstallNucleiVerifiesChecksums(t *testing.T) {
	zipBytes, art := fakeRelease(t, "#!/bin/sh\necho fake nuclei\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(zipBytes)
	}))
	defer srv.Close()

	dir := filepath.Join(t.TempDir(), "nuclei")
	if err := installNuclei(context.Background(), srv.URL, art, dir); err != nil {
		t.Fatalf("install: %v", err)
	}
	exe := filepath.Join(dir, art.exeName)
	if ok, err := verifyFileHash(exe, art.exeSHA256); err != nil || !ok {
		t.Errorf("installed binary does not verify (ok=%v, err=%v)", ok, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "LICENSE.md")); err != nil {
		t.Errorf("the license was not installed alongside: %v", err)
	}
	note, err := os.ReadFile(filepath.Join(dir, "VERSION.txt"))
	if err != nil || !strings.Contains(string(note), nucleiVersion) {
		t.Errorf("the version note is missing or wrong: %v", err)
	}

	// A zip whose bytes do not match the pinned zip checksum installs
	// nothing at all.
	bad := art
	bad.zipSHA256 = strings.Repeat("0", 64)
	dir2 := filepath.Join(t.TempDir(), "nuclei")
	if err := installNuclei(context.Background(), srv.URL, bad, dir2); err == nil {
		t.Fatal("a zip with the wrong checksum was accepted")
	}
	if _, err := os.Stat(filepath.Join(dir2, art.exeName)); !os.IsNotExist(err) {
		t.Errorf("a rejected zip still left a binary behind (err=%v)", err)
	}

	// A binary whose bytes do not match its pinned checksum installs
	// nothing either.
	bad2 := art
	bad2.exeSHA256 = strings.Repeat("0", 64)
	dir3 := filepath.Join(t.TempDir(), "nuclei")
	if err := installNuclei(context.Background(), srv.URL, bad2, dir3); err == nil {
		t.Fatal("a binary with the wrong checksum was accepted")
	}
	if _, err := os.Stat(filepath.Join(dir3, art.exeName)); !os.IsNotExist(err) {
		t.Errorf("a rejected binary was still installed (err=%v)", err)
	}
}

// fakeHome points the app-data resolution at a throwaway HOME.
func fakeHome(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
}

// provisionFakeEngine installs script as the engine through the real
// provisioning path: the service downloads the "release" from a local
// server and verifies it against a swapped-in artifact record.
func provisionFakeEngine(t *testing.T, svc *ActiveScanService, script string) {
	t.Helper()
	zipBytes, art := fakeRelease(t, script)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(zipBytes)
	}))
	t.Cleanup(srv.Close)

	oldArt := nucleiArtifacts[runtime.GOOS]
	oldURL := nucleiDownloadURL
	nucleiArtifacts[runtime.GOOS] = art
	nucleiDownloadURL = func() string { return srv.URL }
	t.Cleanup(func() {
		nucleiArtifacts[runtime.GOOS] = oldArt
		nucleiDownloadURL = oldURL
	})

	if st := svc.GetEngineStatus(); st.State != string(engineMissing) {
		t.Fatalf("before provisioning: state = %q, want missing", st.State)
	}
	svc.ProvisionNuclei()
	svc.engine.wait()
	if st := svc.GetEngineStatus(); st.State != string(engineReady) {
		t.Fatalf("after provisioning: state = %q (%s), want ready", st.State, st.Message)
	}
}

// waitForTemplates waits until the constructor's background install of the
// embedded template set has finished (its manifest is the last entry).
func waitForTemplates(t *testing.T) string {
	t.Helper()
	dir, err := templatesDir()
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := readTemplatesManifest(dir); err == nil {
			return dir
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("the embedded templates never installed")
	return ""
}

// replaceTemplates swaps the installed set's templates for the test's own,
// keeping the manifest so nothing re-extracts over them.
func replaceTemplates(t *testing.T, dir string, templates map[string]string) {
	t.Helper()
	httpDir := filepath.Join(dir, "http")
	if err := os.RemoveAll(httpDir); err != nil {
		t.Fatal(err)
	}
	for name, body := range templates {
		writeTemplate(t, dir, name, body)
	}
}

const fakeResultLine = `{"template-id":"fake-template","info":{"name":"Fake Finding","severity":"high"},"matched-at":"http://target.test/admin","matcher-status":true,"timestamp":"2026-12-21T07:00:00Z"}`

const fakeEngineScript = `#!/bin/sh
out=""
prev=""
for a in "$@"; do
  if [ "$prev" = "-jle" ]; then out="$a"; fi
  prev="$a"
done
printf '%s\n' '` + fakeResultLine + `' >> "$out"
`

func TestActiveScanGateAndRun(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fake engine is a shell script")
	}
	fakeHome(t)
	store := testStore(t)
	svc := newActiveScanService(store)
	provisionFakeEngine(t, svc, fakeEngineScript)
	dir := waitForTemplates(t)

	small := `
id: small
info: {name: Small, severity: info, tags: test}
http:
  - method: GET
    path: ["{{BaseURL}}/one"]
`
	replaceTemplates(t, dir, map[string]string{"small.yaml": small})

	plan := svc.PlanActiveScan(ActiveScanInput{TargetURL: "http://target.test"})
	if plan.Error != nil {
		t.Fatalf("plan: %s", plan.Error.Message)
	}
	if plan.Templates != 1 || plan.Requests != 1 {
		t.Fatalf("plan = %d templates / %d requests, want 1 / 1", plan.Templates, plan.Requests)
	}

	// A template whose payload set pushes the plan over the confirmation
	// limit: the gate must refuse, with the exact count, until confirmed.
	bigPayloads := &strings.Builder{}
	bigPayloads.WriteString("\nid: big\ninfo: {name: Big, severity: low, tags: test}\nhttp:\n  - method: GET\n    path: [\"{{BaseURL}}/big\"]\n    payloads:\n      a: [")
	for i := 0; i < confirmThreshold+1; i++ {
		if i > 0 {
			bigPayloads.WriteString(",")
		}
		fmt.Fprintf(bigPayloads, "%d", i)
	}
	bigPayloads.WriteString("]\n    attack: batteringram\n")
	replaceTemplates(t, dir, map[string]string{"small.yaml": small, "big.yaml": bigPayloads.String()})

	res := svc.StartActiveScan(ActiveScanInput{TargetURL: "http://target.test"})
	if res.Error == nil || res.Error.Kind != errKindConfirm {
		t.Fatalf("an over-limit scan started without confirmation: %+v", res)
	}
	if res.Total != confirmThreshold+2 { // 1 small + 10,001 big
		t.Errorf("refusal total = %d, want %d", res.Total, confirmThreshold+2)
	}

	// Confirmed, the same scan runs against the fake engine, and its
	// result lands as an active finding.
	res = svc.StartActiveScan(ActiveScanInput{TargetURL: "http://target.test", Confirmed: true})
	if res.Error != nil {
		t.Fatalf("confirmed start: %s", res.Error.Message)
	}
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if st := svc.GetActiveScanRun(); st.State == scanStateDone {
			break
		} else if st.State == scanStateFailed {
			t.Fatalf("the run failed: %s", st.Message)
		}
		time.Sleep(50 * time.Millisecond)
	}
	st := svc.GetActiveScanRun()
	if st.State != scanStateDone {
		t.Fatalf("run state = %q, want done (message: %s)", st.State, st.Message)
	}
	if st.Found != 1 {
		t.Errorf("run found = %d, want 1", st.Found)
	}
	rows, err := store.listFindings("")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].origin != originActive || rows[0].severity != severityHigh || rows[0].ruleID != "fake-template" {
		t.Fatalf("findings after the run: %+v", rows)
	}
}

func TestActiveScanStopKeepsStateHonest(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fake engine is a shell script")
	}
	fakeHome(t)
	store := testStore(t)
	svc := newActiveScanService(store)
	provisionFakeEngine(t, svc, "#!/bin/sh\nsleep 60\n")
	dir := waitForTemplates(t)
	replaceTemplates(t, dir, map[string]string{"small.yaml": `
id: small
info: {name: Small, severity: info, tags: test}
http:
  - method: GET
    path: ["{{BaseURL}}/one"]
`})

	res := svc.StartActiveScan(ActiveScanInput{TargetURL: "http://target.test"})
	if res.Error != nil {
		t.Fatalf("start: %s", res.Error.Message)
	}
	st := svc.StopActiveScan()
	if st.State != scanStateStopped {
		t.Errorf("state after stop = %q, want stopped (message: %s; cmdline: %s)", st.State, st.Message, st.CommandLine)
	}
	if st.Found != 0 {
		t.Errorf("found after stop = %d, want 0 — the sleeping engine found nothing", st.Found)
	}
}

func TestMigrationV3KeepsPassiveFindings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "traffic.db")
	db, err := openSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	// Build a version-2 database by hand: the traffic table, the v2
	// findings table, one finding, and user_version 2.
	if _, err := db.Exec(schema); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(findingsSchema); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO findings (host, rule_id, subject, severity, title, explanation, detail, count, first_seen, last_seen, example_id, partial)
		VALUES ('example.com', 'missing-csp', '', 'low', 'Missing CSP', 'why', 'detail', 3, '2026-12-21T00:00:00.000Z', '2026-12-21T01:00:00.000Z', 7, 0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`PRAGMA user_version = 2`); err != nil {
		t.Fatal(err)
	}
	if err := migrate(db); err != nil {
		t.Fatalf("migrate v2 to v3: %v", err)
	}
	store := &trafficStore{db: db}
	rows, err := store.listFindings("")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].origin != originPassive || rows[0].count != 3 {
		t.Fatalf("the v2 finding did not survive as passive: %+v", rows)
	}
	// The same rule on the same host from an active scan is a second
	// finding, not a merge into the passive one.
	active := finding{
		host: "example.com", ruleID: "missing-csp", severity: severityHigh,
		title: "Missing CSP", explanation: "why", detail: "Matched http://example.com/",
		firstSeen: "2026-12-21T02:00:00.000Z", lastSeen: "2026-12-21T02:00:00.000Z",
	}
	if err := store.recordActiveFinding(active); err != nil {
		t.Fatal(err)
	}
	rows, err = store.listFindings("")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("active and passive findings merged or vanished: %+v", rows)
	}
}

// TestPlanActiveScanFromCapturedExchange covers the History preset's
// backend link (fix round 2): a plan built from a captured exchange's id
// must resolve to that exchange's origin as the target — the typed-target
// plans were covered, this one was not, and it is the link the e2e preset
// check stands on.
func TestPlanActiveScanFromCapturedExchange(t *testing.T) {
	fakeHome(t)
	store := testStore(t)
	status := 200
	e := &exchange{
		timestamp: "2026-12-21T03:00:00.000Z", method: "GET",
		url: "http://127.0.0.1:18099/scanner-bad", host: "127.0.0.1:18099",
		status:     &status,
		reqHeader:  http.Header{"Cookie": {"sessionid=abc"}, "User-Agent": {"curl/8.23.0"}},
		respHeader: http.Header{"Content-Type": {"text/html"}},
		respBody:   []byte("<html></html>"),
	}
	if err := store.save(e); err != nil {
		t.Fatal(err)
	}
	if e.id == 0 {
		t.Fatal("save did not assign an exchange id")
	}
	svc := newActiveScanService(store)
	dir := waitForTemplates(t)
	replaceTemplates(t, dir, map[string]string{"small.yaml": `
id: small
info: {name: Small, severity: info, tags: test}
http:
  - method: GET
    path: ["{{BaseURL}}/one"]
`})

	plan := svc.PlanActiveScan(ActiveScanInput{ExchangeID: e.id})
	if plan.Error != nil {
		t.Fatalf("plan from a captured exchange: %s", plan.Error.Message)
	}
	if plan.Target != "http://127.0.0.1:18099" {
		t.Errorf("plan target = %q, want the exchange's origin %q", plan.Target, "http://127.0.0.1:18099")
	}
	if plan.Host != "127.0.0.1:18099" {
		t.Errorf("plan host = %q, want %q", plan.Host, "127.0.0.1:18099")
	}
	if plan.Templates != 1 || plan.Requests != 1 {
		t.Errorf("plan = %d templates / %d requests, want 1 / 1", plan.Templates, plan.Requests)
	}

	// A start built from the same exchange resolves the same target and
	// carries the exchange's session headers as the scan's context.
	target, host, headers, err := svc.resolveTarget(ActiveScanInput{ExchangeID: e.id})
	if err != nil {
		t.Fatal(err)
	}
	if target != "http://127.0.0.1:18099" || host != "127.0.0.1:18099" {
		t.Errorf("resolveTarget = %q / %q, want the exchange's origin and host", target, host)
	}
	joined := strings.Join(headers, "\n")
	if !strings.Contains(joined, "Cookie: sessionid=abc") {
		t.Errorf("session headers lost the captured cookie: %q", joined)
	}
}

// TestNucleiArgsCredentialOptIn pins the credential opt-in's engine wiring
// (fix round 2): opted in, the credential tags are an include set and are
// absent from the exclusions; opted out, they are excluded and nothing is
// included. The always-excluded tags are excluded either way.
func TestNucleiArgsCredentialOptIn(t *testing.T) {
	argAfter := func(args []string, flag string) string {
		for i, a := range args {
			if a == flag && i+1 < len(args) {
				return args[i+1]
			}
		}
		return ""
	}
	hasFlag := func(args []string, flag string) bool {
		for _, a := range args {
			if a == flag {
				return true
			}
		}
		return false
	}

	in := nucleiArgs(scanOptions{Target: "http://target.test", Concurrency: 10, MaxMinutes: 30, IncludeCreds: true}, "/tpl", "/tmp/out.jsonl")
	if got := argAfter(in, "-itags"); !strings.Contains(got, "default-login") {
		t.Errorf("opted in: -itags = %q, want the credential tags included", got)
	}
	if got := argAfter(in, "-etags"); strings.Contains(got, "default-login") || strings.Contains(got, "creds-stuffing") {
		t.Errorf("opted in: -etags = %q, credential tags must not be excluded", got)
	}
	if got := argAfter(in, "-etags"); !strings.Contains(got, "dos") {
		t.Errorf("opted in: -etags = %q, want the always-excluded tags kept", got)
	}

	out := nucleiArgs(scanOptions{Target: "http://target.test", Concurrency: 10, MaxMinutes: 30, IncludeCreds: false}, "/tpl", "/tmp/out.jsonl")
	if hasFlag(out, "-itags") {
		t.Errorf("opted out: args %v must not include -itags", out)
	}
	if got := argAfter(out, "-etags"); !strings.Contains(got, "default-login") || !strings.Contains(got, "dos") {
		t.Errorf("opted out: -etags = %q, want credential and always-excluded tags", got)
	}
}
