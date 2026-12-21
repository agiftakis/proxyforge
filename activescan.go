package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// alwaysExcludedTags are template tags a scan never runs, however the
// template set got there. The curated subset already leaves them out; this
// is the same rule enforced again at scan time, so the guarantee does not
// depend on the folder's contents.
var alwaysExcludedTags = []string{"dos", "intrusive", "fuzz", "token-spray"}

// credentialTags are the credential-guessing template tags (decision D2):
// in the subset, but they run only when the user opts in for that scan.
var credentialTags = []string{"default-login", "default-logins", "creds-stuffing"}

// flexStringList accepts a YAML field written as one comma-separated string
// or as a list — nuclei templates write tags both ways.
type flexStringList []string

func (f *flexStringList) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind == yaml.ScalarNode {
		for _, t := range strings.Split(value.Value, ",") {
			if t = strings.TrimSpace(t); t != "" {
				*f = append(*f, t)
			}
		}
		return nil
	}
	var list []string
	if err := value.Decode(&list); err != nil {
		return err
	}
	*f = list
	return nil
}

// templateFile is the part of a nuclei template the plan maths reads.
type templateFile struct {
	ID   string `yaml:"id"`
	Info struct {
		Name     string         `yaml:"name"`
		Severity string         `yaml:"severity"`
		Tags     flexStringList `yaml:"tags"`
	} `yaml:"info"`
	HTTP []templateRequest `yaml:"http"`
	Flow string            `yaml:"flow"`
}

// templateRequest is one http block of a template.
type templateRequest struct {
	Path     []string             `yaml:"path"`
	Raw      []string             `yaml:"raw"`
	Body     string               `yaml:"body"`
	Attack   string               `yaml:"attack"`
	Payloads map[string]yaml.Node `yaml:"payloads"`
}

// planEstimate is a scan's expected size, counted before anything is sent.
type planEstimate struct {
	Templates int
	Requests  int
	// Approx is true when some template's count could not be counted
	// exactly (an unreadable payload file, a flow template, an unparsable
	// file). The UI calls the number an estimate either way; Nuclei also
	// clusters identical requests from different templates into one, so
	// the real count can come in under the estimate, never over by design.
	Approx bool
}

// estimatePlan counts the requests a scan would send to ONE target, by
// reading the templates themselves: every path or raw request in a block,
// multiplied out by the block's payload sets according to its attack type
// — the same maths Intruder does for its attack types. Nuclei v3.11.1 has
// no plan or dry-run mode (checked against the pinned binary's own help),
// so the count is computed here, from the same files Nuclei will load.
func estimatePlan(templatesRoot string, includeCredentials bool) (planEstimate, error) {
	httpRoot := filepath.Join(templatesRoot, "http")
	var files []string
	err := filepath.Walk(httpRoot, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.IsDir() && isTemplateFile(path) {
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		return planEstimate{}, err
	}
	sort.Strings(files)

	var est planEstimate
	for _, path := range files {
		tpl, err := parseTemplateFile(path)
		if err != nil {
			est.Approx = true // an unreadable template is skipped, and the count says so
			continue
		}
		if hasAnyTag(tpl.Info.Tags, alwaysExcludedTags) {
			continue
		}
		if !includeCredentials && hasAnyTag(tpl.Info.Tags, credentialTags) {
			continue
		}
		est.Templates++
		n, approx := templateRequests(tpl, templatesRoot, filepath.Dir(path))
		est.Requests += n
		est.Approx = est.Approx || approx
	}
	return est, nil
}

func isTemplateFile(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	return ext == ".yaml" || ext == ".yml"
}

func hasAnyTag(tags []string, set []string) bool {
	for _, t := range tags {
		for _, s := range set {
			if strings.EqualFold(strings.TrimSpace(t), s) {
				return true
			}
		}
	}
	return false
}

func parseTemplateFile(path string) (*templateFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var tpl templateFile
	if err := yaml.Unmarshal(data, &tpl); err != nil {
		return nil, err
	}
	return &tpl, nil
}

// templateRequests counts one template's requests against one target.
func templateRequests(tpl *templateFile, templatesRoot, templateDir string) (int, bool) {
	approx := tpl.Flow != ""
	total := 0
	for _, block := range tpl.HTTP {
		units := len(block.Path)
		if units == 0 {
			units = len(block.Raw)
		}
		if units == 0 {
			units = 1
		}
		mult, a := payloadMultiplier(block, templatesRoot, templateDir)
		approx = approx || a
		total += units * mult
	}
	return total, approx
}

// payloadMultiplier works out how many requests one request block makes
// from its payload sets, by attack type. No payloads: one request.
func payloadMultiplier(block templateRequest, templatesRoot, templateDir string) (int, bool) {
	if len(block.Payloads) == 0 {
		return 1, false
	}
	keys := make([]string, 0, len(block.Payloads))
	for k := range block.Payloads {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	lengths := make([]int, 0, len(keys))
	approx := false
	for _, k := range keys {
		n, a := payloadLength(block.Payloads[k], templatesRoot, templateDir)
		lengths = append(lengths, n)
		approx = approx || a
	}

	switch strings.ToLower(strings.TrimSpace(block.Attack)) {
	case "clusterbomb":
		product := 1
		for _, n := range lengths {
			product *= n
		}
		return product, approx
	case "pitchfork":
		min := lengths[0]
		for _, n := range lengths[1:] {
			if n < min {
				min = n
			}
		}
		return min, approx
	case "batteringram":
		return lengths[0], approx
	case "sniper", "":
		if len(keys) == 1 {
			// One set, placed into each marked position in turn: the
			// number of positions is how often the set's marker appears.
			positions := countMarkerPositions(block, keys[0])
			if positions < 1 {
				positions = 1
			}
			return lengths[0] * positions, approx
		}
		sum := 0
		for _, n := range lengths {
			sum += n
		}
		return sum, approx
	default:
		// An attack type this build does not know: count the largest
		// plausible expansion and say the total is approximate.
		product := 1
		for _, n := range lengths {
			product *= n
		}
		return product, true
	}
}

// payloadLength counts one payload set: an inline list counts its entries;
// a string is a file of one payload per line, resolved against the
// templates root first, then the template's own folder (the two places
// Nuclei looks). Anything else counts as one, approximately.
func payloadLength(node yaml.Node, templatesRoot, templateDir string) (int, bool) {
	switch node.Kind {
	case yaml.SequenceNode:
		return len(node.Content), false
	case yaml.ScalarNode:
		rel := node.Value
		for _, base := range []string{templatesRoot, templateDir} {
			data, err := os.ReadFile(filepath.Join(base, rel))
			if err == nil {
				return countLines(data), false
			}
		}
		return 1, true
	default:
		return 1, true
	}
}

// countLines counts payload entries in a file: one per line, with a final
// unterminated line still counting.
func countLines(data []byte) int {
	if len(data) == 0 {
		return 0
	}
	n := bytes.Count(data, []byte("\n"))
	if data[len(data)-1] != '\n' {
		n++
	}
	return n
}

// countMarkerPositions counts how often a payload set's §marker§ appears
// across a request block's paths, raw requests and body.
func countMarkerPositions(block templateRequest, key string) int {
	marker := "§" + key + "§"
	n := 0
	for _, s := range block.Path {
		n += strings.Count(s, marker)
	}
	for _, s := range block.Raw {
		n += strings.Count(s, marker)
	}
	n += strings.Count(block.Body, marker)
	return n
}

// nucleiResult is one line of Nuclei's JSONL output, reduced to the fields
// a finding is allowed to keep. The output also carries the request and
// response, the exact payload values a template used (a default-login
// result names the password that worked) and extracted values; none of
// that is read, let alone stored — a finding keeps the template, its
// severity, and the address it matched, nothing else.
type nucleiResult struct {
	TemplateID string `json:"template-id"`
	Info       struct {
		Name        string `json:"name"`
		Severity    string `json:"severity"`
		Description string `json:"description"`
	} `json:"info"`
	MatchedAt     string `json:"matched-at"`
	MatcherStatus bool   `json:"matcher-status"`
	Timestamp     string `json:"timestamp"`
}

// parseResultLine parses one JSONL line. ok is false for blank lines,
// non-JSON noise, and results whose matcher did not fire.
func parseResultLine(line []byte) (res *nucleiResult, ok bool) {
	line = bytes.TrimSpace(line)
	if len(line) == 0 || line[0] != '{' {
		return nil, false
	}
	var r nucleiResult
	if err := json.Unmarshal(line, &r); err != nil {
		return nil, false
	}
	if r.TemplateID == "" || r.MatchedAt == "" || !r.MatcherStatus {
		return nil, false
	}
	return &r, true
}

// finding converts a Nuclei result into a findings-table row. The host is
// the matched address's host, port included, the same shape History uses.
func (r *nucleiResult) finding() finding {
	host := r.MatchedAt
	if u, err := url.Parse(r.MatchedAt); err == nil && u.Host != "" {
		host = u.Host
	}
	severity := strings.ToLower(strings.TrimSpace(r.Info.Severity))
	switch severity {
	case severityCritical, severityHigh, severityMedium, severityLow, severityInfo:
	default:
		severity = severityUnknown
	}
	title := strings.TrimSpace(r.Info.Name)
	if title == "" {
		title = r.TemplateID
	}
	explanation := strings.TrimSpace(r.Info.Description)
	if explanation == "" {
		explanation = "The Nuclei template " + r.TemplateID + " matched this address during an active scan."
	}
	seen := r.Timestamp
	if t, err := time.Parse(time.RFC3339Nano, r.Timestamp); err == nil {
		seen = t.UTC().Format("2006-01-02T15:04:05.000Z")
	} else {
		seen = time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	}
	return finding{
		host:        host,
		ruleID:      r.TemplateID,
		subject:     r.MatchedAt,
		severity:    severity,
		title:       title,
		explanation: capText(explanation, maxFindingDetail),
		detail:      capText("Matched "+r.MatchedAt, maxFindingDetail),
		firstSeen:   seen,
		lastSeen:    seen,
		origin:      originActive,
	}
}

// scanOptions is everything a scan run is built from, already validated
// and resolved by the service.
type scanOptions struct {
	Target       string
	Headers      []string // "Name: value" pairs, from a captured exchange
	Concurrency  int      // 1–50
	RateLimit    int      // requests per second; 0 means no explicit cap
	DelayMs      int      // per-request delay the user asked for; 0 for none
	MaxMinutes   int
	IncludeCreds bool
}

// effectiveRateLimit folds the user's two pacing controls into the one
// Nuclei v3.11.1 actually has. There is no per-request delay flag (checked
// against the pinned binary's help): a delay of D ms between requests is
// a rate of 1000/D requests per second, so the delay becomes a rate cap
// and the stricter of the two controls wins.
func (o scanOptions) effectiveRateLimit() int {
	rate := o.RateLimit
	if o.DelayMs > 0 {
		byDelay := 1000 / o.DelayMs
		if byDelay < 1 {
			byDelay = 1
		}
		if rate == 0 || byDelay < rate {
			rate = byDelay
		}
	}
	return rate
}

// nucleiArgs builds the engine command line from structured options only —
// there is no free-text flag box anywhere in the app. The flag set is the
// local-only discipline of decisions D4/D6: update checks disabled, no
// template updates (Nuclei only ever updates when told to, and it is never
// told to), interactsh off so no third-party server learns the target, raw
// request/response pairs omitted from the output, and the dangerous
// template tags excluded again even though the subset omits them.
func nucleiArgs(opts scanOptions, templatesRoot, outFile string) []string {
	args := []string{
		"-u", opts.Target,
		"-t", filepath.Join(templatesRoot, "http"),
		"-ud", templatesRoot,
		"-duc",          // disable update checks (engine and templates)
		"-ni",           // no interactsh: OAST off, nothing phones out
		"-nc",           // no colour codes in captured output
		"-jle", outFile, // findings as JSON lines, to a file we tail
		"-or", // omit raw request/response from the output
		"-timeout", "10",
		"-c", fmt.Sprint(opts.Concurrency),
		"-bs", fmt.Sprint(opts.Concurrency),
		"-mt", fmt.Sprintf("%dm", opts.MaxMinutes),
	}
	if rate := opts.effectiveRateLimit(); rate > 0 {
		args = append(args, "-rl", fmt.Sprint(rate))
	}
	excluded := append([]string{}, alwaysExcludedTags...)
	if opts.IncludeCreds {
		args = append(args, "-itags", strings.Join(credentialTags, ","))
	} else {
		excluded = append(excluded, credentialTags...)
	}
	args = append(args, "-etags", strings.Join(excluded, ","))
	for _, h := range opts.Headers {
		args = append(args, "-H", h)
	}
	return args
}

// scanTail is a bounded buffer keeping the end of a stream, for error
// messages: enough to say what the engine complained about, never the
// whole log.
type scanTail struct {
	buf []byte
	max int
}

func (t *scanTail) Write(p []byte) (int, error) {
	t.buf = append(t.buf, p...)
	if len(t.buf) > t.max {
		t.buf = t.buf[len(t.buf)-t.max:]
	}
	return len(p), nil
}

func (t *scanTail) String() string {
	return strings.TrimSpace(string(t.buf))
}

// drainResults reads every complete JSONL line appended to the output file
// since offset, records each result as a finding, and returns the new
// offset and how many findings were recorded. A trailing partial line is
// left for the next drain, unless final is set — the writer has finished,
// so whatever remains is complete.
func drainResults(store *trafficStore, path string, offset int64, final bool) (int64, int, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return offset, 0, nil
		}
		return offset, 0, err
	}
	defer f.Close()
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return offset, 0, err
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return offset, 0, err
	}
	recorded := 0
	consumed := int64(0)
	for consumed < int64(len(data)) {
		nl := bytes.IndexByte(data[consumed:], '\n')
		var line []byte
		var next int64
		if nl < 0 {
			if !final {
				break // an unterminated tail may still be being written
			}
			line = data[consumed:]
			next = int64(len(data))
		} else {
			line = data[consumed : consumed+int64(nl)]
			next = consumed + int64(nl) + 1
		}
		consumed = next
		if res, ok := parseResultLine(line); ok {
			if err := store.recordActiveFinding(res.finding()); err != nil {
				return offset + consumed, recorded, err
			}
			recorded++
		}
	}
	return offset + consumed, recorded, nil
}
