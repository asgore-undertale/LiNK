package netutil

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// The shipped binary avoids net/http to stay small; the tests use it freely,
// so the hand-written client is checked against a real server rather than
// against assumptions.

func testCtx(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestHTTPGetContentLength(t *testing.T) {
	want := strings.Repeat("payload ", 500)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			t.Errorf("method = %q, want GET", r.Method)
		}
		if r.URL.Path != "/desc.xml" {
			t.Errorf("path = %q", r.URL.Path)
		}
		fmt.Fprint(w, want)
	}))
	defer srv.Close()

	resp, err := httpGet(testCtx(t), srv.URL+"/desc.xml")
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != 200 {
		t.Fatalf("status = %d", resp.Status)
	}
	if string(resp.Body) != want {
		t.Fatalf("body mismatch: got %d bytes, want %d", len(resp.Body), len(want))
	}
}

// TestHTTPGetChunked covers transfer coding, which some routers use.
func TestHTTPGetChunked(t *testing.T) {
	want := strings.Repeat("chunk-", 5000)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Omitting Content-Length makes net/http choose chunked encoding.
		flusher := w.(http.Flusher)
		for i := 0; i < 5000; i++ {
			fmt.Fprint(w, "chunk-")
			if i%500 == 0 {
				flusher.Flush()
			}
		}
	}))
	defer srv.Close()

	resp, err := httpGet(testCtx(t), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if string(resp.Body) != want {
		t.Fatalf("chunked body mismatch: got %d bytes, want %d", len(resp.Body), len(want))
	}
}

func TestHTTPPostSendsHeadersAndBody(t *testing.T) {
	var (
		gotBody   string
		gotAction string
		gotType   string
		gotLen    string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, r.ContentLength)
		_, _ = r.Body.Read(buf)
		gotBody = string(buf)
		gotAction = r.Header.Get("SOAPAction")
		gotType = r.Header.Get("Content-Type")
		gotLen = r.Header.Get("Content-Length")
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	body := []byte("<envelope/>")
	resp, err := httpPost(testCtx(t), srv.URL, map[string]string{
		"SOAPAction":   `"urn:x#Action"`,
		"Content-Type": `text/xml; charset="utf-8"`,
	}, body)
	if err != nil {
		t.Fatal(err)
	}
	if string(resp.Body) != "ok" {
		t.Fatalf("body = %q", resp.Body)
	}
	if gotBody != string(body) {
		t.Errorf("server received body %q, want %q", gotBody, body)
	}
	if gotAction != `"urn:x#Action"` {
		t.Errorf("SOAPAction = %q", gotAction)
	}
	if !strings.HasPrefix(gotType, "text/xml") {
		t.Errorf("Content-Type = %q", gotType)
	}
	if gotLen != fmt.Sprint(len(body)) {
		t.Errorf("Content-Length = %q, want %d", gotLen, len(body))
	}
}

func TestHTTPNonOKStatusIsReported(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusInternalServerError)
	}))
	defer srv.Close()

	resp, err := httpGet(testCtx(t), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != 500 {
		t.Fatalf("status = %d, want 500", resp.Status)
	}
}

// TestHTTPNoContentLength covers a reply that ends with the connection, which
// is legal and is why the request sends "Connection: close".
func TestHTTPNoContentLength(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		for {
			line, err := br.ReadString('\n')
			if err != nil || strings.TrimSpace(line) == "" {
				break
			}
		}
		fmt.Fprint(conn, "HTTP/1.0 200 OK\r\n\r\nbare body")
	}()

	resp, err := httpGet(testCtx(t), "http://"+ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if string(resp.Body) != "bare body" {
		t.Fatalf("body = %q", resp.Body)
	}
}

func TestHTTPRejectsGarbage(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		fmt.Fprint(conn, "this is not http\r\n\r\n")
	}()

	if _, err := httpGet(testCtx(t), "http://"+ln.Addr().String()); err == nil {
		t.Fatal("garbage response was accepted")
	}
}

func TestHTTPRejectsNonHTTPScheme(t *testing.T) {
	if _, err := httpGet(testCtx(t), "https://example.invalid/"); err == nil {
		t.Fatal("https was accepted; the client only ever talks to the local router")
	}
}
