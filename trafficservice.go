package main

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// eventTrafficNew is emitted with a TrafficSummary for every newly saved row.
const eventTrafficNew = "traffic:new"

// defaultListLimit is how many of the newest rows ListTraffic returns.
const defaultListLimit = 500

// TrafficService gives the frontend access to captured traffic.
type TrafficService struct {
	store *trafficStore // nil if the database could not be opened
}

var errNoStore = errors.New("the traffic database could not be opened; see the log for details")

// TrafficSummary is one row of the traffic list, without headers or bodies.
type TrafficSummary struct {
	ID        int64  `json:"id"`
	Timestamp string `json:"timestamp"` // RFC 3339, UTC
	Method    string `json:"method"`
	Host      string `json:"host"`
	Path      string `json:"path"` // including any query string
	URL       string `json:"url"`
	// StatusCode is null if no response arrived.
	StatusCode *int `json:"statusCode"`
	// ResponseBodySize is the true size in bytes, or null if unknown.
	ResponseBodySize *int64 `json:"responseBodySize"`
	Truncated        bool   `json:"truncated"`
	Aborted          bool   `json:"aborted"`
	// RequestEdited: the request was edited in Intercept before it was sent.
	RequestEdited bool `json:"requestEdited"`
	// ResponseEdited: the response was edited in Intercept before the browser received it.
	ResponseEdited bool `json:"responseEdited"`
}

// TrafficDetail is one complete request with its response, ready for display.
type TrafficDetail struct {
	// Summary includes the RequestEdited and ResponseEdited flags.
	Summary TrafficSummary `json:"summary"`
	Request HTTPMessage    `json:"request"`
	// Response is null if no response arrived.
	Response *HTTPMessage `json:"response"`
}

// HTTPMessage is the headers and body of a request or response.
type HTTPMessage struct {
	Headers []HTTPHeader `json:"headers"`
	Body    DecodedBody  `json:"body"`
}

// HTTPHeader is a single header line. Repeated headers appear once per value.
type HTTPHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// ListTraffic returns the newest captured requests, newest first.
func (s *TrafficService) ListTraffic() ([]TrafficSummary, error) {
	if s.store == nil {
		return nil, errNoStore
	}
	exchanges, err := s.store.list(defaultListLimit, 0)
	if err != nil {
		return nil, err
	}
	list := make([]TrafficSummary, len(exchanges))
	for i, e := range exchanges {
		list[i] = summarize(e)
	}
	return list, nil
}

// GetTrafficDetail returns one request and its response, with bodies decoded to text.
func (s *TrafficService) GetTrafficDetail(id int64) (*TrafficDetail, error) {
	if s.store == nil {
		return nil, errNoStore
	}
	e, err := s.store.get(id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("request #%d no longer exists", id)
	}
	if err != nil {
		return nil, err
	}

	detail := &TrafficDetail{
		Summary: summarize(e),
		Request: message(e.reqHeader, e.reqBody, &e.reqBodySize),
	}
	if e.status != nil {
		response := message(e.respHeader, e.respBody, e.respBodySize)
		detail.Response = &response
	}
	return detail, nil
}

// ClearTraffic deletes all captured traffic. It returns the highest id deleted, so
// the frontend can ignore events for deleted rows that are still on their way.
func (s *TrafficService) ClearTraffic() (int64, error) {
	if s.store == nil {
		return 0, errNoStore
	}
	return s.store.clear()
}

func summarize(e *exchange) TrafficSummary {
	path := e.url
	if u, err := url.Parse(e.url); err == nil {
		path = u.RequestURI()
	}
	return TrafficSummary{
		ID:               e.id,
		Timestamp:        e.timestamp,
		Method:           e.method,
		Host:             e.host,
		Path:             path,
		URL:              e.url,
		StatusCode:       e.status,
		ResponseBodySize: e.respBodySize,
		Truncated:        e.truncated,
		Aborted:          e.aborted,
		RequestEdited:    e.requestEdited,
		ResponseEdited:   e.responseEdited,
	}
}

func message(header http.Header, body []byte, trueSize *int64) HTTPMessage {
	headers := []HTTPHeader{}
	for name, values := range header {
		for _, value := range values {
			headers = append(headers, HTTPHeader{Name: name, Value: value})
		}
	}
	// Stable, so that repeated headers keep their order.
	slices.SortStableFunc(headers, func(a, b HTTPHeader) int { return strings.Compare(a.Name, b.Name) })
	return HTTPMessage{Headers: headers, Body: decodeBody(header, body, trueSize)}
}
