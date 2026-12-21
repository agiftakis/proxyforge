// Command targetsrv is the local test target for the end-to-end kit. It records the
// exact bytes of every request it receives and answers according to the path, so
// the suites can check precisely what ProxyForge sent. It listens on loopback only
// and never contacts anything else.
//
// It is not part of the app: the root package doesn't import it, so building the
// app leaves it out. e2e/run.mjs builds and starts it.
//
// Usage: targetsrv -log received.jsonl -http 127.0.0.1:18099 -https 127.0.0.1:18443
package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// hostile is a response body that would run script if it were ever rendered as HTML.
const hostile = `<html><body><h1 id="pwn">HOSTILE</h1><img src=x onerror="window.__pwned=1"><script>window.__pwned=2</script></body></html>`

// scannerBad is a login page with nearly everything the passive scanner checks
// for left wrong: no security headers at all, version banners, a cookie with
// no flags, a cacheable response, and a password field — over plain HTTP.
const scannerBad = `<html><head><title>Login</title><script src="http://127.0.0.1:18099/scanner-bad.js"></script></head><body><form method="post"><input type="text" name="u"><input type="password" name="p"></form></body></html>`

// scannerBadTLS is the HTTPS counterpart: no HSTS, no security headers, a
// flagless cookie, and a cleartext script on an encrypted page (mixed content).
const scannerBadTLS = `<html><head><title>Secure login</title><script src="http://127.0.0.1:18099/scanner-bad.js"></script></head><body><form method="post"><input type="password" name="p"></form></body></html>`

// adminPanel is a deliberately exposed admin panel, for the active scanner
// suite's test template to find.
const adminPanel = `<html><head><title>Admin</title></head><body><h1>ProxyForge Test Admin Panel</h1><form method="post" action="/admin-panel"><input type="text" name="username"><input type="password" name="password"></form></body></html>`

// loginForm is the default-login endpoint's form; the endpoint accepts
// exactly one credential pair (admin/admin), like a device that shipped
// with its factory password unchanged.
const loginForm = `<html><head><title>Sign in</title></head><body><form method="post" action="/default-login"><input type="text" name="username"><input type="password" name="password"><input type="submit" value="Sign in"></form></body></html>`

// recorder appends each request, as JSON lines of its path and base64 raw bytes.
type recorder struct {
	mu   sync.Mutex
	file *os.File
}

func (r *recorder) record(path string, raw []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	line, _ := json.Marshal(map[string]string{"path": path, "raw": base64.StdEncoding.EncodeToString(raw)})
	r.file.Write(append(line, '\n'))
}

// handle reads one request, records it and replies according to its path.
func (r *recorder) handle(conn net.Conn) {
	defer conn.Close()
	var raw bytes.Buffer
	req, err := http.ReadRequest(bufio.NewReader(io.TeeReader(conn, &raw)))
	if err != nil {
		return
	}
	// The body is read in full (the raw recording above includes it), and
	// kept: the default-login endpoint answers according to what was posted.
	body, _ := io.ReadAll(req.Body)
	r.record(req.URL.RequestURI(), raw.Bytes())

	switch p := req.URL.Path; {
	case strings.HasPrefix(p, "/hang"): // never answers
		io.Copy(io.Discard, conn)
	case strings.HasPrefix(p, "/ws"): // accepts a WebSocket upgrade
		io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n")
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		io.Copy(io.Discard, conn)
	case strings.HasPrefix(p, "/short"): // promises 100 bytes, sends 10 and closes
		io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 100\r\n\r\nonly ten b")
	case strings.HasPrefix(p, "/big"): // a response over Intercept's 1 MiB held-body cap (1.5 MiB)
		body := strings.Repeat("0123456789abcdef", 96*1024)
		fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
	case strings.HasPrefix(p, "/stream"): // an event stream: two events, then the connection closes
		io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: first event\n\ndata: second event\n\n")
	case strings.HasPrefix(p, "/hostile"):
		fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(hostile), hostile)
	case strings.HasPrefix(p, "/scanner-bad"): // a login page with every passive-scanner mistake
		fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: Apache/2.4.41 (Unix)\r\nX-Powered-By: PHP/7.4.3\r\nSet-Cookie: sessionid=abc123; Path=/\r\nCache-Control: public, max-age=3600\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(scannerBad), scannerBad)
	case strings.HasPrefix(p, "/admin-panel"): // an exposed admin panel, for the active scanner suite
		fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(adminPanel), adminPanel)
	case strings.HasPrefix(p, "/default-login"): // a login that still accepts its factory credentials
		if req.Method == http.MethodPost {
			form, _ := url.ParseQuery(string(body))
			reply := "Access denied."
			if form.Get("username") == "admin" && form.Get("password") == "admin" {
				reply = "Welcome, admin — you are signed in."
			}
			fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(reply), reply)
		} else {
			fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(loginForm), loginForm)
		}
	case strings.HasPrefix(p, "/slow"): // answers after a long pause, so a scan can be stopped mid-run
		time.Sleep(15 * time.Second)
		io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 7\r\nConnection: close\r\n\r\nslow ok")
	default:
		body := "ok " + req.Method + " " + req.URL.RequestURI()
		fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Target: yes\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
	}
}

// listenLoopback listens on addr, refusing any address that isn't loopback.
func listenLoopback(addr string) (net.Listener, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return nil, fmt.Errorf("%s is not a loopback address", addr)
	}
	return net.Listen("tcp", addr)
}

// selfSigned makes a throwaway certificate for 127.0.0.1 that nothing trusts.
func selfSigned() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "ProxyForge e2e self-signed"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

func main() {
	logPath := flag.String("log", "", "file to append received requests to (required)")
	httpAddr := flag.String("http", "127.0.0.1:18099", "loopback address for plain HTTP")
	httpsAddr := flag.String("https", "127.0.0.1:18443", "loopback address for self-signed HTTPS")
	flag.Parse()
	if *logPath == "" {
		log.Fatal("-log is required")
	}

	file, err := os.OpenFile(*logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		log.Fatal(err)
	}
	rec := &recorder{file: file}

	plain, err := listenLoopback(*httpAddr)
	if err != nil {
		log.Fatal(err)
	}
	secure, err := listenLoopback(*httpsAddr)
	if err != nil {
		log.Fatal(err)
	}
	cert, err := selfSigned()
	if err != nil {
		log.Fatal(err)
	}
	go func() {
		srv := &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasPrefix(r.URL.Path, "/scanner-bad-tls") {
					// Deliberately misconfigured: no HSTS or security
					// headers, a cookie with no flags, mixed content.
					h := w.Header()
					h.Set("Content-Type", "text/html")
					h.Set("Set-Cookie", "tlsid=xyz789; Path=/")
					io.WriteString(w, scannerBadTLS)
					return
				}
				io.WriteString(w, "secure ok")
			}),
			TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
		}
		log.Print(srv.ServeTLS(secure, "", ""))
	}()

	fmt.Println("listening")
	for {
		conn, err := plain.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go rec.handle(conn)
	}
}
