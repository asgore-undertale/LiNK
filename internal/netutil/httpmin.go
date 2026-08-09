package netutil

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// This file is a deliberately small HTTP/1.1 client, used only to talk to the
// user's own router.
//
// It exists because net/http costs roughly 0.8 MB of binary, which is a
// meaningful share of a tool whose whole point is being a single small file
// you copy between machines. The needs here are narrow and entirely local: a
// GET for the device description and POSTs carrying SOAP, to a device on the
// LAN, with no redirects, cookies, authentication, compression or TLS.
//
// Tests exercise it against net/http/httptest, so the shipped binary avoids
// net/http while the code is still checked against a real server.

const (
	// maxResponse bounds a reply so a misbehaving device cannot exhaust
	// memory. Device descriptions are a few kilobytes.
	maxResponse = 1 << 20
	// maxHeaderBytes bounds the header block.
	maxHeaderBytes = 64 << 10
)

// httpResponse is the part of a reply this package cares about.
type httpResponse struct {
	Status int
	Body   []byte
}

// httpGet fetches a URL.
func httpGet(ctx context.Context, rawURL string) (*httpResponse, error) {
	return httpDo(ctx, "GET", rawURL, nil, nil)
}

// httpPost sends a body with the given headers.
func httpPost(ctx context.Context, rawURL string, headers map[string]string, body []byte) (*httpResponse, error) {
	return httpDo(ctx, "POST", rawURL, headers, body)
}

func httpDo(ctx context.Context, method, rawURL string, headers map[string]string, body []byte) (*httpResponse, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "http" {
		return nil, fmt.Errorf("unsupported scheme %q (only plain http to the local router)", u.Scheme)
	}
	host := u.Host
	if u.Port() == "" {
		host = net.JoinHostPort(u.Hostname(), "80")
	}

	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", host)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	path := u.RequestURI()
	if path == "" {
		path = "/"
	}

	var req strings.Builder
	fmt.Fprintf(&req, "%s %s HTTP/1.1\r\n", method, path)
	fmt.Fprintf(&req, "Host: %s\r\n", u.Host)
	req.WriteString("Connection: close\r\n")
	req.WriteString("User-Agent: link/1\r\n")
	for k, v := range headers {
		fmt.Fprintf(&req, "%s: %s\r\n", k, v)
	}
	fmt.Fprintf(&req, "Content-Length: %d\r\n\r\n", len(body))

	if _, err := io.WriteString(conn, req.String()); err != nil {
		return nil, err
	}
	if len(body) > 0 {
		if _, err := conn.Write(body); err != nil {
			return nil, err
		}
	}
	return readResponse(bufio.NewReader(io.LimitReader(conn, maxResponse+maxHeaderBytes)))
}

// readResponse parses a status line, headers and body. It understands
// Content-Length and chunked transfer coding, which is all a UPnP device
// will ever use.
func readResponse(r *bufio.Reader) (*httpResponse, error) {
	statusLine, err := r.ReadString('\n')
	if err != nil {
		return nil, fmt.Errorf("no response from device: %w", err)
	}
	parts := strings.SplitN(strings.TrimSpace(statusLine), " ", 3)
	if len(parts) < 2 || !strings.HasPrefix(parts[0], "HTTP/") {
		return nil, fmt.Errorf("device sent a malformed status line %q", strings.TrimSpace(statusLine))
	}
	status, err := strconv.Atoi(parts[1])
	if err != nil {
		return nil, fmt.Errorf("device sent a malformed status code %q", parts[1])
	}

	headers, err := readHeaders(r)
	if err != nil {
		return nil, err
	}

	var body []byte
	switch {
	case strings.EqualFold(headers["transfer-encoding"], "chunked"):
		body, err = readChunked(r)
	case headers["content-length"] != "":
		n, cerr := strconv.Atoi(headers["content-length"])
		if cerr != nil || n < 0 {
			return nil, fmt.Errorf("device sent a bad Content-Length %q", headers["content-length"])
		}
		if n > maxResponse {
			return nil, fmt.Errorf("device response too large: %d bytes", n)
		}
		body = make([]byte, n)
		_, err = io.ReadFull(r, body)
	default:
		// No length given: read until the connection closes, which is legal
		// for HTTP/1.0-style replies and is why we send Connection: close.
		body, err = io.ReadAll(io.LimitReader(r, maxResponse))
	}
	if err != nil {
		return nil, err
	}
	return &httpResponse{Status: status, Body: body}, nil
}

// readHeaders reads the header block into a map with lowercased keys.
func readHeaders(r *bufio.Reader) (map[string]string, error) {
	headers := map[string]string{}
	read := 0
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		read += len(line)
		if read > maxHeaderBytes {
			return nil, fmt.Errorf("device sent an oversized header block")
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			return headers, nil
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue // tolerate junk rather than failing the whole exchange
		}
		headers[strings.ToLower(strings.TrimSpace(key))] = strings.TrimSpace(value)
	}
}

// readChunked decodes chunked transfer coding.
func readChunked(r *bufio.Reader) ([]byte, error) {
	var out []byte
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		// A chunk size may carry extensions after a semicolon.
		sizeField, _, _ := strings.Cut(strings.TrimSpace(line), ";")
		size, err := strconv.ParseInt(sizeField, 16, 64)
		if err != nil {
			return nil, fmt.Errorf("device sent a bad chunk size %q", sizeField)
		}
		if size == 0 {
			return out, nil
		}
		if int64(len(out))+size > maxResponse {
			return nil, fmt.Errorf("device response too large")
		}
		chunk := make([]byte, size)
		if _, err := io.ReadFull(r, chunk); err != nil {
			return nil, err
		}
		out = append(out, chunk...)
		// Trailing CRLF after each chunk.
		if _, err := r.Discard(2); err != nil {
			return nil, err
		}
	}
}
