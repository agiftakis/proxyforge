package main

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"fmt"
	"io"
	"mime"
	"net/http"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/andybalholm/brotli" // pure Go, keeps the build CGO-free
)

// maxDecodedBody caps decompressed output. Captured traffic is untrusted, and 1 MB
// of gzip can expand to 1 GB.
const maxDecodedBody = 4 << 20 // 4 MB

// DecodedBody is a captured body prepared for display. The raw bytes are left out
// because binary data doesn't survive the JSON bridge to the frontend.
type DecodedBody struct {
	Text string `json:"text"` // empty if Binary
	// Binary is true if the body can't be shown as text.
	Binary      bool   `json:"binary"`
	ContentType string `json:"contentType"`
	// ContentEncoding is the Content-Encoding the body was sent with, if any.
	ContentEncoding string `json:"contentEncoding"`
	StoredSize      int64  `json:"storedSize"`
	// TrueSize is the size in bytes as transferred, or null if unknown.
	TrueSize *int64 `json:"trueSize"`
	// Notes explains anything that makes Text differ from the full body.
	Notes []string `json:"notes"`
}

// decodeBody decompresses a stored body and converts it to text where possible. It
// never fails: partial or corrupt bodies yield whatever could be decoded.
func decodeBody(header http.Header, raw []byte, trueSize *int64) DecodedBody {
	body := DecodedBody{
		ContentType:     header.Get("Content-Type"),
		ContentEncoding: strings.Join(header.Values("Content-Encoding"), ", "),
		StoredSize:      int64(len(raw)),
		TrueSize:        trueSize,
		Notes:           []string{},
	}
	if len(raw) == 0 {
		return body
	}

	data, notes, decoded := decompress(body.ContentEncoding, raw)
	body.Notes = append(body.Notes, notes...)
	if !decoded {
		body.Binary = true
		return body
	}

	text, ok := toText(body.ContentType, data)
	body.Text, body.Binary = text, !ok
	return body
}

// decompress undoes each coding listed in a Content-Encoding header. It reports
// false if data is still compressed.
func decompress(contentEncoding string, data []byte) (out []byte, notes []string, ok bool) {
	// Codings are listed in the order they were applied.
	codings := strings.Split(contentEncoding, ",")
	slices.Reverse(codings)

	for _, coding := range codings {
		coding = strings.ToLower(strings.TrimSpace(coding))
		var r io.Reader
		var err error
		switch coding {
		case "", "identity":
			continue
		case "gzip", "x-gzip":
			r, err = gzip.NewReader(bytes.NewReader(data))
		case "deflate":
			// Officially zlib-wrapped, but some servers send bare deflate data.
			if r, err = zlib.NewReader(bytes.NewReader(data)); err != nil {
				r, err = flate.NewReader(bytes.NewReader(data)), nil
			}
		case "br":
			r = brotli.NewReader(bytes.NewReader(data))
		default:
			return data, append(notes, fmt.Sprintf("Compressed with %q, which is not supported.", coding)), false
		}
		if err != nil {
			return data, append(notes, fmt.Sprintf("Could not decompress as %s: %v.", coding, err)), false
		}

		// On error ReadAll still returns everything decoded up to that point.
		decoded, err := io.ReadAll(io.LimitReader(r, maxDecodedBody+1))
		if err != nil && len(decoded) == 0 {
			return data, append(notes, fmt.Sprintf("Could not decompress as %s: %v.", coding, err)), false
		}
		if err != nil {
			notes = append(notes, fmt.Sprintf("The %s data is incomplete or damaged. Showing the part that could be decoded.", coding))
		}
		if len(decoded) > maxDecodedBody {
			decoded = decoded[:maxDecodedBody]
			notes = append(notes, fmt.Sprintf("Showing the first %d MB after decompression.", maxDecodedBody>>20))
		}
		data = decoded
	}
	return data, notes, true
}

// toText converts data to valid UTF-8, reporting false if it looks binary.
func toText(contentType string, data []byte) (string, bool) {
	// A capped body may end partway through a character.
	for i := 1; i < utf8.UTFMax && i <= len(data); i++ {
		if tail := data[len(data)-i:]; utf8.RuneStart(tail[0]) {
			if !utf8.FullRune(tail) {
				data = data[:len(data)-i]
			}
			break
		}
	}

	if utf8.Valid(data) && !bytes.ContainsRune(data, 0) {
		return string(data), true
	}
	if isTextType(contentType) {
		return strings.ToValidUTF8(string(data), "\uFFFD"), true
	}
	return "", false
}

// isTextType reports whether a Content-Type describes text, perhaps in another charset.
func isTextType(contentType string) bool {
	mediaType, _, _ := mime.ParseMediaType(contentType)
	if strings.HasPrefix(mediaType, "text/") || strings.HasSuffix(mediaType, "+json") || strings.HasSuffix(mediaType, "+xml") {
		return true
	}
	switch mediaType {
	case "application/json", "application/xml", "application/javascript", "application/x-www-form-urlencoded":
		return true
	}
	return false
}
