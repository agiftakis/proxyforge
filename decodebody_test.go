package main

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/andybalholm/brotli"
)

func compressed(t *testing.T, text string, newWriter func(io.Writer) io.WriteCloser) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := newWriter(&buf)
	if _, err := io.WriteString(w, text); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestDecodeBody(t *testing.T) {
	gz := func(w io.Writer) io.WriteCloser { return gzip.NewWriter(w) }
	zl := func(w io.Writer) io.WriteCloser { return zlib.NewWriter(w) }
	fl := func(w io.Writer) io.WriteCloser { fw, _ := flate.NewWriter(w, -1); return fw }
	br := func(w io.Writer) io.WriteCloser { return brotli.NewWriter(w) }
	const text = "hello, wörld"

	tests := []struct {
		name, contentType, encoding string
		raw                         []byte
		want                        string
		binary                      bool
		notes                       int
	}{
		{name: "empty", encoding: "gzip"},
		{name: "plain", raw: []byte(text), want: text},
		{name: "gzip", encoding: "GZIP", raw: compressed(t, text, gz), want: text},
		{name: "zlib deflate", encoding: "deflate", raw: compressed(t, text, zl), want: text},
		{name: "bare deflate", encoding: "deflate", raw: compressed(t, text, fl), want: text},
		{name: "stacked", encoding: "deflate, gzip", raw: compressed(t, string(compressed(t, text, zl)), gz), want: text},
		{name: "brotli", contentType: "text/html", encoding: "br", raw: compressed(t, text, br), want: text},
		{name: "not really brotli", contentType: "text/html", encoding: "br", raw: []byte("<html>plain text</html>"), binary: true, notes: 1},
		{name: "unknown coding", encoding: "zstd", raw: []byte("raw zstd"), binary: true, notes: 1},
		{name: "not really gzip", encoding: "gzip", raw: []byte("plain text"), binary: true, notes: 1},
		{name: "binary", contentType: "image/png", raw: []byte{0x89, 'P', 'N', 'G', 0}, binary: true},
		{name: "latin-1 text", contentType: "text/html; charset=iso-8859-1", raw: []byte("caf\xe9 ok"), want: "caf\uFFFD ok"},
		{name: "cut mid-character", raw: []byte("ab\xe2\x82"), want: "ab"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := http.Header{}
			h.Set("Content-Type", tt.contentType)
			h.Set("Content-Encoding", tt.encoding)
			got := decodeBody(h, tt.raw, nil)
			if got.Text != tt.want || got.Binary != tt.binary || len(got.Notes) != tt.notes || got.StoredSize != int64(len(tt.raw)) {
				t.Errorf("got %+v", got)
			}
		})
	}
}

// largeBodyCodings are the codings checked against cut-off and oversized bodies.
var largeBodyCodings = map[string]func(io.Writer) io.WriteCloser{
	"gzip":    func(w io.Writer) io.WriteCloser { return gzip.NewWriter(w) },
	"deflate": func(w io.Writer) io.WriteCloser { return zlib.NewWriter(w) },
	"br":      func(w io.Writer) io.WriteCloser { return brotli.NewWriter(w) },
}

func TestDecodeBodyPartial(t *testing.T) {
	var sb strings.Builder
	for i := range 20000 {
		fmt.Fprintf(&sb, "line %d: %x\n", i, i*i*7919)
	}
	for coding, newWriter := range largeBodyCodings {
		t.Run(coding, func(t *testing.T) {
			raw := compressed(t, sb.String(), newWriter)
			got := decodeBody(http.Header{"Content-Encoding": {coding}}, raw[:len(raw)/2], nil)
			// Half the compressed data should give roughly half the text.
			if len(got.Text) < sb.Len()/3 || !strings.HasPrefix(sb.String(), got.Text) || len(got.Notes) != 1 {
				t.Errorf("got %d of %d characters, notes %q", len(got.Text), sb.Len(), got.Notes)
			}
		})
	}
}

func TestDecodeBodyLimitsExpansion(t *testing.T) {
	for coding, newWriter := range largeBodyCodings {
		t.Run(coding, func(t *testing.T) {
			raw := compressed(t, strings.Repeat("a", 3*maxDecodedBody), newWriter)
			got := decodeBody(http.Header{"Content-Encoding": {coding}}, raw, nil)
			if len(got.Text) != maxDecodedBody || len(got.Notes) != 1 {
				t.Errorf("got %d characters, notes %q", len(got.Text), got.Notes)
			}
		})
	}
}
