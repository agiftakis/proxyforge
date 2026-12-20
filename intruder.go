package main

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Intruder attack types. Race / single-burst is deliberately not among them: it
// was ruled out of v1 on 2026-12-20 and gets its own follow-up build.
const (
	attackSniper       = "sniper"
	attackBatteringRam = "battering-ram"
	attackPitchfork    = "pitchfork"
	attackClusterBomb  = "cluster-bomb"
)

// confirmThreshold is the request count above which starting an attack needs an
// explicit confirmation, in the frontend dialog and again here (Andrew's ruling,
// 2026-12-20).
const confirmThreshold = 10_000

// errKindConfirm marks a start that was refused only because a big attack was
// not confirmed. The frontend turns it into the confirmation dialog.
const errKindConfirm = "confirm"

// errKindCRLF marks a result that was never sent because its payload contained
// a line break in a request-line or header position.
const errKindCRLF = "crlf"

// Payload set kinds and encodings.
const (
	setKindList  = "list"
	setKindRange = "range"

	encodingNone = "none"
	encodingURL  = "url"
	encodingForm = "form"
)

// PayloadSetInput is one payload set as the frontend describes it.
type PayloadSetInput struct {
	// Kind is list or range.
	Kind string `json:"kind"`
	// Values is the list kind's payloads, one per entry. Empty strings are
	// payloads too; the slice itself must not be empty.
	Values []string `json:"values"`
	// From, To and Step describe the range kind, inclusive at both ends. Step
	// may be negative to count down. Pad zero-pads the number to that width;
	// 0 means no padding.
	From int `json:"from"`
	To   int `json:"to"`
	Step int `json:"step"`
	Pad  int `json:"pad"`
	// Encoding is applied to every payload from this set: none, url or form.
	Encoding string `json:"encoding"`
}

// IntruderAttackInput is a whole attack as the frontend describes it: the base
// request (in SendInput's terms), where the payload markers sit in its head
// and body text, the attack type, the payload sets and the run options.
type IntruderAttackInput struct {
	AttackType string `json:"attackType"`

	// The base request. Head is the request line and headers as text. Body is
	// base64, as in SendInput: for a text body it is the body's text bytes, for
	// a binary body the exact bytes, which are sent unchanged.
	Head string `json:"head"`
	Body string `json:"body"`
	// Binary, BodyEncoding and LineBreaks are passed back from GetRawRequest,
	// exactly as in SendInput.
	Binary       bool   `json:"binary"`
	BodyEncoding string `json:"bodyEncoding"`
	LineBreaks   string `json:"lineBreaks"`

	// Where to connect. The Host header doesn't change this.
	Scheme string `json:"scheme"`
	Host   string `json:"host"`
	Port   int    `json:"port"`

	// Sets: one shared set for Sniper and Battering Ram, one per payload
	// position for Pitchfork and Cluster Bomb.
	Sets []PayloadSetInput `json:"sets"`

	// Concurrency is 1 to 50; 0 means the default of 10.
	Concurrency int `json:"concurrency"`
	// RatePerSecond caps the send rate across the whole attack; 0 means no cap.
	RatePerSecond int `json:"ratePerSecond"`
	// DelayMs is slept by each worker after each send; 0 means no delay.
	DelayMs int `json:"delayMs"`

	// Confirmed is the user's explicit confirmation of an attack over
	// confirmThreshold requests. Without it, StartIntruderAttack refuses.
	Confirmed bool `json:"confirmed"`
}

// IntruderCountResult is PreviewIntruderCount's reply: the exact total, or the
// reason the attack can't be built.
type IntruderCountResult struct {
	Error *SendError `json:"error"`
	// Total is the exact number of requests the attack will send.
	Total int `json:"total"`
	// Positions is how many payload markers the base request has.
	Positions int `json:"positions"`
	// SetCounts is the payload count of each set, in order.
	SetCounts []int `json:"setCounts"`
}

// positionKind says where a payload position sits, which decides the CRLF rule.
type positionKind string

const (
	positionRequestLine positionKind = "request-line"
	positionHeader      positionKind = "header"
	positionBody        positionKind = "body"
)

// payloadPosition is one marker pair in the base request.
type payloadPosition struct {
	// region is head or body: the text start and end index into.
	region string
	start  int // byte offset of the opening marker character
	end    int // byte offset just past the closing marker character
	def    string
	kind   positionKind
}

// payloadSet is a validated PayloadSetInput, ready to produce payloads by index.
type payloadSet struct {
	values   []string // list kind
	from     int      // range kind
	step     int
	count    int
	pad      int
	encoding string
}

func (s *payloadSet) len() int { return s.count }

// at returns the payload at index i, with the set's encoding applied.
func (s *payloadSet) at(i int) string {
	var raw string
	if s.values != nil {
		raw = s.values[i]
	} else {
		raw = formatRangeValue(s.from+i*s.step, s.pad)
	}
	return encodePayload(raw, s.encoding)
}

// formatRangeValue renders a range number, zero-padded to width if asked. The
// sign stays outside the padding, so -5 at width 4 is "-005".
func formatRangeValue(n, pad int) string {
	if pad <= 0 {
		return strconv.Itoa(n)
	}
	return fmt.Sprintf("%0*d", pad, n)
}

// encodePayload applies a set's encoding to one payload.
func encodePayload(value, encoding string) string {
	switch encoding {
	case encodingURL:
		return encodeURLStrict(value)
	case encodingForm:
		return url.QueryEscape(value)
	default:
		return value
	}
}

// encodeURLStrict percent-encodes every byte that isn't an unreserved character,
// so a payload can sit anywhere in a request without changing its shape.
func encodeURLStrict(value string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&0xf])
		}
	}
	return b.String()
}

// buildPayloadSet validates one set input.
func buildPayloadSet(in PayloadSetInput, index int) (*payloadSet, error) {
	set := &payloadSet{encoding: in.Encoding, pad: in.Pad}
	switch in.Encoding {
	case encodingNone, encodingURL, encodingForm:
	default:
		return nil, fmt.Errorf("Payload set %d: the encoding must be none, url or form, not %q.", index+1, in.Encoding)
	}
	if in.Pad < 0 || in.Pad > 18 {
		return nil, fmt.Errorf("Payload set %d: the zero-padding width must be between 0 and 18, not %d.", index+1, in.Pad)
	}
	switch in.Kind {
	case setKindList:
		if len(in.Values) == 0 {
			return nil, fmt.Errorf("Payload set %d is empty. Add at least one payload.", index+1)
		}
		set.values = in.Values
		set.count = len(in.Values)
	case setKindRange:
		if in.Step == 0 {
			return nil, fmt.Errorf("Payload set %d: the step can't be 0.", index+1)
		}
		if in.Step > 0 && in.To < in.From {
			return nil, fmt.Errorf("Payload set %d: with a positive step the range must count up, but it goes from %d to %d.", index+1, in.From, in.To)
		}
		if in.Step < 0 && in.To > in.From {
			return nil, fmt.Errorf("Payload set %d: with a negative step the range must count down, but it goes from %d to %d.", index+1, in.From, in.To)
		}
		set.from, set.step = in.From, in.Step
		set.count = (in.To-in.From)/in.Step + 1
	default:
		return nil, fmt.Errorf("Payload set %d: the kind must be list or range, not %q.", index+1, in.Kind)
	}
	return set, nil
}

// markerSpan is one marker pair in a text: start and end are byte offsets of
// the pair (markers included), def is the text between them.
type markerSpan struct {
	start, end int
	def        string
}

// scanMarkers finds the marker pairs in text. An unmatched marker is an error.
// The marker is the section sign, written here as its escape so this source
// file stays plain ASCII where it matters.
func scanMarkers(text, where string) ([]markerSpan, error) {
	const marker = "§"
	var spans []markerSpan
	for i := 0; i < len(text); {
		open := strings.Index(text[i:], marker)
		if open < 0 {
			break
		}
		open += i
		rest := text[open+len(marker):]
		closeRel := strings.Index(rest, marker)
		if closeRel < 0 {
			return nil, fmt.Errorf("A § in the %s has no closing §. Payload positions come in pairs, like §value§.", where)
		}
		end := open + len(marker) + closeRel + len(marker)
		spans = append(spans, markerSpan{start: open, end: end, def: rest[:closeRel]})
		i = end
	}
	return spans, nil
}

// parsePositions finds every payload position in the base request's head and
// body text, in order: head first, top to bottom, then the body. A marker in
// the Host header's value is an error, never silently allowed: the destination
// of an attack is fixed, as it is in Intercept.
func parsePositions(head, bodyText string, hasBody bool) ([]payloadPosition, error) {
	var positions []payloadPosition

	headSpans, err := scanMarkers(head, "request")
	if err != nil {
		return nil, err
	}
	if len(headSpans) > 0 {
		// Where the lines of the head fall, and where the Host value sits.
		lines := strings.SplitAfter(head, "\n")
		lineStart := make([]int, len(lines))
		at := 0
		for i, line := range lines {
			lineStart[i] = at
			at += len(line)
		}
		hostValueStart, hostValueEnd := -1, -1
		for i, line := range lines {
			if i == 0 {
				continue
			}
			trimmed := strings.TrimSuffix(line, "\n")
			name, _, ok := strings.Cut(trimmed, ":")
			if ok && strings.EqualFold(strings.TrimSpace(name), "Host") {
				// The value runs from just past the colon (and its spaces) to
				// the end of the line.
				start := lineStart[i] + len(name) + 1
				lineText := trimmed
				for start-lineStart[i] < len(lineText) && (lineText[start-lineStart[i]] == ' ' || lineText[start-lineStart[i]] == '\t') {
					start++
				}
				hostValueStart, hostValueEnd = start, lineStart[i]+len(lineText)
				break
			}
		}
		for _, span := range headSpans {
			pos := payloadPosition{region: "head", start: span.start, end: span.end, def: span.def, kind: positionHeader}
			if len(lineStart) > 1 && span.start < lineStart[1] {
				pos.kind = positionRequestLine
			}
			if hostValueStart >= 0 && span.start < hostValueEnd && span.end > hostValueStart {
				return nil, errors.New("A payload position can't be placed in the Host header: an attack's destination is fixed, and the Host header is part of it. Put the marker somewhere else, or change the target host above.")
			}
			positions = append(positions, pos)
		}
	}

	if hasBody {
		bodySpans, err := scanMarkers(bodyText, "body")
		if err != nil {
			return nil, err
		}
		for _, span := range bodySpans {
			positions = append(positions, payloadPosition{region: "body", start: span.start, end: span.end, def: span.def, kind: positionBody})
		}
	}
	return positions, nil
}

// attackPlan is a validated attack, ready to generate every request.
type attackPlan struct {
	attackType string
	head       string
	bodyText   string // the base body as text; set only when there are body positions
	bodyBase64 string // the base body exactly as given, for requests that don't touch it
	hasBodyPos bool
	positions  []payloadPosition
	sets       []*payloadSet // one shared set (Sniper, Battering Ram) or one per position
	total      int
	setCounts  []int
}

// buildPlan validates the input and works out the exact request count. Nothing
// is sent. PreviewIntruderCount and StartIntruderAttack both use it, so the
// previewed count and the started count can never disagree.
func buildPlan(in IntruderAttackInput) (*attackPlan, error) {
	switch in.AttackType {
	case attackSniper, attackBatteringRam, attackPitchfork, attackClusterBomb:
	default:
		return nil, fmt.Errorf("The attack type must be sniper, battering-ram, pitchfork or cluster-bomb, not %q.", in.AttackType)
	}
	if in.Concurrency < 0 || in.Concurrency > 50 {
		return nil, fmt.Errorf("The concurrency must be between 1 and 50, not %d.", in.Concurrency)
	}
	if in.RatePerSecond < 0 {
		return nil, fmt.Errorf("The rate cap can't be negative, not %d.", in.RatePerSecond)
	}
	if in.DelayMs < 0 {
		return nil, fmt.Errorf("The delay can't be negative, not %d.", in.DelayMs)
	}

	bodyBytes, err := base64.StdEncoding.DecodeString(in.Body)
	if err != nil {
		return nil, fmt.Errorf("The base request body is not valid base64: %v.", err)
	}

	// Positions in the body need the body as text. A binary body is excluded,
	// exactly as Repeater treats it: read-only, sent unchanged.
	bodyText := ""
	if !in.Binary && len(bodyBytes) > 0 {
		if !utf8.Valid(bodyBytes) {
			return nil, errors.New("The base request body isn't text, so payload positions can't be placed in it. Leave the body without markers and positions in the request line and headers still work.")
		}
		bodyText = string(bodyBytes)
	}
	positions, err := parsePositions(in.Head, bodyText, !in.Binary)
	if err != nil {
		return nil, err
	}
	if len(positions) == 0 {
		return nil, errors.New("The base request has no payload positions. Mark at least one with §...§, using the Add § button.")
	}
	hasBodyPos := false
	for _, pos := range positions {
		if pos.region == "body" {
			hasBodyPos = true
		}
	}
	if in.Binary && strings.Contains(string(bodyBytes), "§") {
		// parsePositions never looks at a binary body; say plainly why a marker
		// typed into one can't be used.
		return nil, errors.New("The base request body is binary, so payload positions can't be placed in it. Binary bodies are sent unchanged, as in Repeater.")
	}

	// Which sets the attack type needs.
	perPosition := in.AttackType == attackPitchfork || in.AttackType == attackClusterBomb
	wantSets := 1
	if perPosition {
		wantSets = len(positions)
	}
	if len(in.Sets) != wantSets {
		if perPosition {
			return nil, fmt.Errorf("This attack type uses one payload set per position: it needs %d sets for %d positions, but it has %d.", wantSets, len(positions), len(in.Sets))
		}
		return nil, fmt.Errorf("This attack type uses one shared payload set, but it has %d.", len(in.Sets))
	}
	sets := make([]*payloadSet, wantSets)
	setCounts := make([]int, wantSets)
	for i, setIn := range in.Sets {
		set, err := buildPayloadSet(setIn, i)
		if err != nil {
			return nil, err
		}
		sets[i] = set
		setCounts[i] = set.len()
	}

	// The exact count, per attack type.
	var total int
	switch in.AttackType {
	case attackSniper:
		total = len(positions) * sets[0].len()
	case attackBatteringRam:
		total = sets[0].len()
	case attackPitchfork:
		total = sets[0].len()
		for _, set := range sets[1:] {
			total = min(total, set.len())
		}
	case attackClusterBomb:
		total = 1
		for _, set := range sets {
			if total > (1<<62)/set.len() {
				return nil, errors.New("This attack is too large to count. Reduce a payload set.")
			}
			total *= set.len()
		}
	}
	if total <= 0 {
		return nil, errors.New("This attack would send no requests. Check the payload sets.")
	}

	plan := &attackPlan{
		attackType: in.AttackType,
		head:       in.Head,
		bodyBase64: in.Body,
		positions:  positions,
		sets:       sets,
		total:      total,
		setCounts:  setCounts,
		hasBodyPos: hasBodyPos,
	}
	if hasBodyPos {
		plan.bodyText = bodyText
	}

	// Validate the base request itself once, with the defaults in place, so a
	// malformed request fails here instead of failing every send the same way.
	// The defaults, not the first payload: a bad payload is a per-result error
	// at send time, not a reason the attack can't be built.
	defaults := make([]string, len(positions))
	for i, pos := range positions {
		defaults[i] = pos.def
	}
	probe := &SendResult{Notes: []string{}}
	probeIn := SendInput{
		SendID:          "intruder-preview",
		Head:            plan.buildHead(defaults),
		Body:            plan.buildBodyBase64(defaults),
		BodyEdited:      hasBodyPos,
		Binary:          in.Binary,
		BodyEncoding:    in.BodyEncoding,
		LineBreaks:      in.LineBreaks,
		Scheme:          in.Scheme,
		Host:            in.Host,
		Port:            in.Port,
		IgnoreTLSErrors: false,
	}
	if _, err := prepareRequest(probeIn, probe); err != nil {
		return nil, err
	}
	return plan, nil
}

// valuesAt returns the value to substitute at each position for the request
// with 0-based index n: the payload itself for most positions, and the
// position's own default text where the attack type leaves it alone (Sniper).
func (p *attackPlan) valuesAt(n int) []string {
	values := make([]string, len(p.positions))
	switch p.attackType {
	case attackSniper:
		setLen := p.sets[0].len()
		active, payload := n/setLen, n%setLen
		for i, pos := range p.positions {
			values[i] = pos.def
		}
		values[active] = p.sets[0].at(payload)
	case attackBatteringRam:
		v := p.sets[0].at(n)
		for i := range values {
			values[i] = v
		}
	case attackPitchfork:
		for i := range values {
			values[i] = p.sets[i].at(n)
		}
	case attackClusterBomb:
		// Mixed radix: the last position cycles fastest.
		for i := len(p.positions) - 1; i >= 0; i-- {
			l := p.sets[i].len()
			values[i] = p.sets[i].at(n % l)
			n /= l
		}
	}
	return values
}

// substitute replaces the marker spans in text with values, in position order.
func substitute(text string, positions []payloadPosition, region string, values []string) string {
	var b strings.Builder
	last := 0
	for i, pos := range positions {
		if pos.region != region {
			continue
		}
		b.WriteString(text[last:pos.start])
		b.WriteString(values[i])
		last = pos.end
	}
	b.WriteString(text[last:])
	return b.String()
}

// buildHead returns the head text for one request.
func (p *attackPlan) buildHead(values []string) string {
	return substitute(p.head, p.positions, "head", values)
}

// buildBodyBase64 returns the body for one request, as base64 for SendInput.
// Without body positions the base body goes out exactly as given.
func (p *attackPlan) buildBodyBase64(values []string) string {
	if !p.hasBodyPos {
		return p.bodyBase64
	}
	return base64.StdEncoding.EncodeToString([]byte(substitute(p.bodyText, p.positions, "body", values)))
}

// crlfViolation reports whether any value lands in a request-line or header
// position while containing a line break. Such a request is never sent: a raw
// CR or LF there would smuggle extra headers or a second request into the
// attack. Body positions may hold line breaks freely.
func (p *attackPlan) crlfViolation(values []string) (string, bool) {
	for i, pos := range p.positions {
		if pos.kind == positionBody {
			continue
		}
		if strings.ContainsAny(values[i], "\r\n") {
			return values[i], true
		}
	}
	return "", false
}
