// Package e2e exercises a complete link between two in-process peers over
// loopback: pairing, the close handshake, shell, file transfer and both
// directions of port forwarding.
package e2e

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cachy/link/internal/agent"
	"github.com/cachy/link/internal/forward"
	"github.com/cachy/link/internal/identity"
	"github.com/cachy/link/internal/pairing"
	"github.com/cachy/link/internal/proto"
	"github.com/cachy/link/internal/transport"
)

// testIdentity builds an in-memory identity so tests never touch the user's
// real config directory.
func testIdentity(t *testing.T, name string) *identity.Identity {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &identity.Identity{Name: name, Private: priv}
}

// pair brings up a host and a client session over loopback.
func pair(t *testing.T, ctx context.Context) (host, client *proto.Session) {
	t.Helper()

	hostSock, err := transport.NewSocket(0)
	if err != nil {
		t.Fatal(err)
	}
	clientSock, err := transport.NewSocket(0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		hostSock.Close()
		clientSock.Close()
	})

	ep := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), hostSock.Port())
	code, err := pairing.NewCode([]netip.AddrPort{ep})
	if err != nil {
		t.Fatal(err)
	}
	hostAuth := &transport.Auth{Identity: testIdentity(t, "host"), Secret: &code.Secret}
	clientAuth := &transport.Auth{Identity: testIdentity(t, "client"), Secret: &code.Secret}

	type res struct {
		conn *transport.Conn
		err  error
	}
	hostCh := make(chan res, 1)
	go func() {
		conn, err := hostSock.Serve(ctx, hostAuth)
		hostCh <- res{conn, err}
	}()

	clientConn, err := clientSock.Dial(ctx, code.Endpoints, clientAuth)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	r := <-hostCh
	if r.err != nil {
		t.Fatalf("serve: %v", r.err)
	}
	return proto.NewSession(r.conn), proto.NewSession(clientConn)
}

// serveHost runs the host agent until the test finishes. Its context is
// cancelled during cleanup before pair's sockets are closed (cleanups run
// last-registered-first), so teardown never looks like a failure.
func serveHost(t *testing.T, ctx context.Context, sess *proto.Session, p agent.Policy) {
	t.Helper()
	serveAgent(t, ctx, sess, p, "host")
}

func serveAgent(t *testing.T, ctx context.Context, sess *proto.Session, p agent.Policy, who string) {
	t.Helper()
	if p.Logf == nil {
		p.Logf = func(f string, a ...any) { t.Logf(who+": "+f, a...) }
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	t.Cleanup(func() {
		cancel()
		<-done
	})
	go func() {
		defer close(done)
		if err := agent.Serve(ctx, sess, p); err != nil && ctx.Err() == nil {
			t.Errorf("%s agent: %v", who, err)
		}
	}()
}

func testCtx(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// --- file transfer ----------------------------------------------------------

func TestPushFile(t *testing.T) {
	ctx := testCtx(t)
	host, client := pair(t, ctx)

	dir := t.TempDir()
	serveHost(t, ctx, host, agent.Policy{Files: true})

	// A payload large enough to span many QUIC packets.
	payload := make([]byte, 3<<20)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(t.TempDir(), "payload.bin")
	if err := os.WriteFile(src, payload, 0o644); err != nil {
		t.Fatal(err)
	}

	stream, err := client.Open(ctx, proto.KindPush)
	if err != nil {
		t.Fatal(err)
	}
	if err := sendFile(stream, src, dir); err != nil {
		t.Fatalf("send: %v", err)
	}

	got := waitForFile(t, filepath.Join(dir, "payload.bin"), int64(len(payload)))
	if !bytes.Equal(got, payload) {
		t.Fatal("received file differs from the original")
	}
}

func TestPullFile(t *testing.T) {
	ctx := testCtx(t)
	host, client := pair(t, ctx)
	serveHost(t, ctx, host, agent.Policy{Read: true})

	payload := []byte("fetch me\n")
	remoteDir := t.TempDir()
	remote := filepath.Join(remoteDir, "remote.txt")
	if err := os.WriteFile(remote, payload, 0o644); err != nil {
		t.Fatal(err)
	}

	outDir := t.TempDir()
	stream, err := client.Open(ctx, proto.KindPull)
	if err != nil {
		t.Fatal(err)
	}
	dest, err := getFile(stream, remote, outDir)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("got %q, want %q", got, payload)
	}
}

// TestFileSendRejected verifies the policy is enforced, not merely advertised.
func TestPushRejected(t *testing.T) {
	ctx := testCtx(t)
	host, client := pair(t, ctx)
	serveHost(t, ctx, host, agent.Policy{Files: false})

	src := filepath.Join(t.TempDir(), "nope.txt")
	if err := os.WriteFile(src, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	stream, err := client.Open(ctx, proto.KindPush)
	if err != nil {
		t.Fatal(err)
	}
	if err := sendFile(stream, src, t.TempDir()); err == nil {
		t.Fatal("send succeeded even though the host disallows incoming files")
	}
}

// TestPushPathEscape ensures a hostile name cannot escape the download
// directory.
func TestPushPathEscape(t *testing.T) {
	ctx := testCtx(t)
	host, client := pair(t, ctx)
	dir := t.TempDir()
	serveHost(t, ctx, host, agent.Policy{Files: true})

	stream, err := client.Open(ctx, proto.KindPush)
	if err != nil {
		t.Fatal(err)
	}
	if err := proto.WriteMessage(stream, proto.TransferHeader{Root: "../../escaped.txt"}); err != nil {
		t.Fatal(err)
	}
	var reply proto.Reply
	if err := proto.ReadMessage(stream, &reply); err != nil {
		t.Fatal(err)
	}
	if reply.OK {
		_ = proto.WriteMessage(stream, proto.EntryHeader{Path: "escaped.txt", Size: 3, Mode: 0o644})
		_, _ = stream.Write([]byte("bad"))
		_ = proto.WriteMessage(stream, proto.EntryHeader{End: true})
		stream.Close()
	}
	parent := filepath.Dir(filepath.Dir(dir))
	if _, err := os.Stat(filepath.Join(parent, "escaped.txt")); err == nil {
		t.Fatal("peer escaped the download directory")
	}
}

// TestPushDirectory covers moving a whole tree, including nested
// directories, an empty directory and a file large enough to span packets.
func TestPushDirectory(t *testing.T) {
	ctx := testCtx(t)
	host, client := pair(t, ctx)
	dir := t.TempDir()
	serveHost(t, ctx, host, agent.Policy{Files: true})

	src := filepath.Join(t.TempDir(), "project")
	big := make([]byte, 1<<20)
	if _, err := rand.Read(big); err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"README.md":           []byte("top level\n"),
		"src/main.go":         []byte("package main\n"),
		"src/deep/nested.txt": []byte("deeply nested\n"),
		"assets/blob.bin":     big,
	}
	for rel, content := range files {
		full := filepath.Join(src, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, content, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(src, "empty"), 0o755); err != nil {
		t.Fatal(err)
	}

	stream, err := client.Open(ctx, proto.KindPush)
	if err != nil {
		t.Fatal(err)
	}
	if err := xferPush(stream, src, dir); err != nil {
		t.Fatalf("push directory: %v", err)
	}

	root := filepath.Join(dir, "project")
	for rel, want := range files {
		got, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			t.Errorf("%s missing: %v", rel, err)
			continue
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s differs: got %d bytes, want %d", rel, len(got), len(want))
		}
	}
	if info, err := os.Stat(filepath.Join(root, "empty")); err != nil || !info.IsDir() {
		t.Errorf("empty directory was not created: %v", err)
	}
}

// TestPullDirectory is the same in reverse.
func TestPullDirectory(t *testing.T) {
	ctx := testCtx(t)
	host, client := pair(t, ctx)
	serveHost(t, ctx, host, agent.Policy{Read: true})

	remote := filepath.Join(t.TempDir(), "notes")
	for _, rel := range []string{"a.txt", "sub/b.txt", "sub/deeper/c.txt"} {
		full := filepath.Join(remote, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(rel), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	out := t.TempDir()
	stream, err := client.Open(ctx, proto.KindPull)
	if err != nil {
		t.Fatal(err)
	}
	dest, err := getFile(stream, remote, out)
	if err != nil {
		t.Fatalf("pull directory: %v", err)
	}
	if filepath.Base(dest) != "notes" {
		t.Fatalf("pulled into %q, want a directory named notes", dest)
	}
	for _, rel := range []string{"a.txt", "sub/b.txt", "sub/deeper/c.txt"} {
		got, err := os.ReadFile(filepath.Join(dest, filepath.FromSlash(rel)))
		if err != nil {
			t.Errorf("%s missing: %v", rel, err)
			continue
		}
		if string(got) != rel {
			t.Errorf("%s = %q", rel, got)
		}
	}
}

// --- port forwarding --------------------------------------------------------

// echoServer accepts TCP connections and echoes everything back uppercased,
// so the test can tell the traffic really made the round trip.
func echoServer(t *testing.T) (addr string, port uint16) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				buf := make([]byte, 4096)
				for {
					n, err := conn.Read(buf)
					if n > 0 {
						_, _ = conn.Write([]byte(strings.ToUpper(string(buf[:n]))))
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	p, _ := strconv.Atoi(strings.Split(ln.Addr().String(), ":")[1])
	return ln.Addr().String(), uint16(p)
}

func TestLocalForward(t *testing.T) {
	ctx := testCtx(t)
	host, client := pair(t, ctx)
	serveHost(t, ctx, host, agent.Policy{Forward: true})

	_, targetPort := echoServer(t)
	listenPort := freePort(t)

	spec := forward.Spec{ListenPort: listenPort, TargetHost: "127.0.0.1", TargetPort: targetPort}
	fctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ready := make(chan error, 1)
	go func() {
		if err := forward.Local(fctx, client, spec, func(f string, a ...any) { t.Logf("fwd: "+f, a...) }, ready); err != nil && fctx.Err() == nil {
			t.Errorf("local forward: %v", err)
		}
	}()

	if err := <-ready; err != nil {
		t.Fatalf("forward did not bind: %v", err)
	}
	assertEcho(t, spec.ListenAddr(), "hello forward")
}

func TestReverseForward(t *testing.T) {
	ctx := testCtx(t)
	host, client := pair(t, ctx)

	// The host must accept the reverse request; the client must service the
	// forward streams the host opens back toward it.
	serveHost(t, ctx, host, agent.Policy{Reverse: true})
	serveAgent(t, ctx, client, agent.Policy{Forward: true}, "client")

	_, targetPort := echoServer(t)
	listenPort := freePort(t)
	spec := forward.Spec{ListenPort: listenPort, TargetHost: "127.0.0.1", TargetPort: targetPort}

	if err := forward.RequestReverse(ctx, client, spec); err != nil {
		t.Fatalf("request reverse: %v", err)
	}
	// The listener lives on the host side, which here is the same machine.
	assertEcho(t, net.JoinHostPort("127.0.0.1", strconv.Itoa(int(listenPort))), "hello reverse")
}

func TestForwardRejected(t *testing.T) {
	ctx := testCtx(t)
	host, client := pair(t, ctx)
	serveHost(t, ctx, host, agent.Policy{Forward: false})

	_, targetPort := echoServer(t)
	stream, err := client.Open(ctx, proto.KindForward)
	if err != nil {
		t.Fatal(err)
	}
	if err := proto.WriteMessage(stream, proto.ForwardHeader{Host: "127.0.0.1", Port: targetPort}); err != nil {
		t.Fatal(err)
	}
	var reply proto.Reply
	if err := proto.ReadMessage(stream, &reply); err != nil {
		t.Fatal(err)
	}
	if reply.OK {
		t.Fatal("forward accepted even though the host disallows it")
	}
}

// --- shell ------------------------------------------------------------------

func TestShell(t *testing.T) {
	ctx := testCtx(t)
	host, client := pair(t, ctx)
	serveHost(t, ctx, host, agent.Policy{Shell: true})

	stream, err := client.Open(ctx, proto.KindShell)
	if err != nil {
		t.Fatal(err)
	}
	req := proto.ShellRequest{Term: "xterm", Cols: 80, Rows: 24}
	if err := proto.WriteMessage(stream, req); err != nil {
		t.Fatal(err)
	}

	// Drive the shell the way the real client does: input as data frames.
	fw := proto.NewFrameWriter(stream)
	if err := fw.WriteData([]byte("echo shell-works\nexit 7\n")); err != nil {
		t.Fatal(err)
	}

	fr := proto.NewFrameReader(stream)
	var out bytes.Buffer
	var code int
	for {
		typ, payload, err := fr.ReadFrame()
		if err != nil {
			t.Fatalf("read frame: %v (output so far: %q)", err, out.String())
		}
		if typ == proto.FrameData {
			out.Write(payload)
			continue
		}
		if typ == proto.FrameExit {
			var st proto.ExitStatus
			if err := json.Unmarshal(payload, &st); err != nil {
				t.Fatal(err)
			}
			code = st.Code
			break
		}
	}
	if !strings.Contains(out.String(), "shell-works") {
		t.Fatalf("shell output %q does not contain the expected text", out.String())
	}
	if code != 7 {
		t.Fatalf("exit code %d, want 7", code)
	}
}

func TestShellRejected(t *testing.T) {
	ctx := testCtx(t)
	host, client := pair(t, ctx)
	serveHost(t, ctx, host, agent.Policy{Shell: false})

	stream, err := client.Open(ctx, proto.KindShell)
	if err != nil {
		t.Fatal(err)
	}
	if err := proto.WriteMessage(stream, proto.ShellRequest{Cols: 80, Rows: 24}); err != nil {
		t.Fatal(err)
	}
	fr := proto.NewFrameReader(stream)
	var sawReason bool
	for {
		typ, payload, err := fr.ReadFrame()
		if err != nil {
			t.Fatalf("refusal was not delivered in shell framing: %v", err)
		}
		if typ == proto.FrameData && strings.Contains(string(payload), "does not allow") {
			sawReason = true
		}
		if typ == proto.FrameExit {
			var st proto.ExitStatus
			_ = json.Unmarshal(payload, &st)
			if st.Code == 0 {
				t.Fatal("refused shell reported success")
			}
			break
		}
	}
	if !sawReason {
		t.Fatal("refusal did not explain itself to the user")
	}
}

// --- close handshake --------------------------------------------------------

// TestCloseHandshakeNoDataLoss is the regression test for the shutdown race:
// the client sends a large file and immediately closes the session. Without
// the bye/bye handshake the host's tail bytes are lost.
func TestCloseHandshakeNoDataLoss(t *testing.T) {
	ctx := testCtx(t)

	for i := 0; i < 5; i++ {
		t.Run(fmt.Sprintf("run%d", i), func(t *testing.T) {
			host, client := pair(t, ctx)
			dir := t.TempDir()

			received := make(chan string, 1)
			policy := agent.Policy{
				Files: true,
				Logf: func(f string, a ...any) {
					msg := fmt.Sprintf(f, a...)
					if strings.HasPrefix(msg, "received ") {
						select {
						case received <- strings.TrimPrefix(msg, "received "):
						default:
						}
					}
					t.Log("host: " + msg)
				},
			}
			hostCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			serveErr := make(chan error, 1)
			go func() { serveErr <- agent.Serve(hostCtx, host, policy) }()

			payload := make([]byte, 2<<20)
			if _, err := rand.Read(payload); err != nil {
				t.Fatal(err)
			}
			src := filepath.Join(t.TempDir(), "big.bin")
			if err := os.WriteFile(src, payload, 0o644); err != nil {
				t.Fatal(err)
			}

			stream, err := client.Open(ctx, proto.KindPush)
			if err != nil {
				t.Fatal(err)
			}
			if err := sendFile(stream, src, dir); err != nil {
				t.Fatalf("send: %v", err)
			}

			// Both sides shut down concurrently, as the real commands do.
			var wg sync.WaitGroup
			wg.Add(2)
			go func() { defer wg.Done(); _ = client.Close() }()
			go func() {
				defer wg.Done()
				<-host.PeerBye()
				_ = host.Close()
			}()
			wg.Wait()

			select {
			case name := <-received:
				got, err := os.ReadFile(name)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got, payload) {
					t.Fatalf("file corrupted by shutdown: got %d bytes, want %d", len(got), len(payload))
				}
			case <-time.After(10 * time.Second):
				t.Fatal("host never completed the transfer: shutdown raced the data")
			}
		})
	}
}

// TestSendCompletesBeforeClose is the regression test for a truncation bug:
// the sender finished writing and immediately tore the session down while the
// receiver was still writing the file to disk. xfer.Send must not return
// until the receiver has confirmed the whole file landed.
func TestSendCompletesBeforeClose(t *testing.T) {
	ctx := testCtx(t)

	for i := 0; i < 3; i++ {
		t.Run(fmt.Sprintf("run%d", i), func(t *testing.T) {
			host, client := pair(t, ctx)
			dir := t.TempDir()
			serveHost(t, ctx, host, agent.Policy{Files: true})
			// Mirror the real host, which answers the client's bye.
			go func() {
				<-host.PeerBye()
				_ = host.Close()
			}()

			payload := make([]byte, 4<<20)
			if _, err := rand.Read(payload); err != nil {
				t.Fatal(err)
			}
			src := filepath.Join(t.TempDir(), "payload.bin")
			if err := os.WriteFile(src, payload, 0o644); err != nil {
				t.Fatal(err)
			}

			stream, err := client.Open(ctx, proto.KindPush)
			if err != nil {
				t.Fatal(err)
			}
			if err := sendFile(stream, src, dir); err != nil {
				t.Fatalf("send: %v", err)
			}
			// Close immediately, exactly as the CLI does.
			_ = client.Close()

			// Send returning must already mean the file is complete: no
			// polling, no sleeping.
			got, err := os.ReadFile(filepath.Join(dir, "payload.bin"))
			if err != nil {
				t.Fatalf("file missing after Send returned: %v", err)
			}
			if len(got) != len(payload) {
				t.Fatalf("truncated: got %d of %d bytes", len(got), len(payload))
			}
			if !bytes.Equal(got, payload) {
				t.Fatal("file corrupted in transit")
			}
		})
	}
}

// TestSessionCloseIdempotent guards against double-close panics.
func TestSessionCloseIdempotent(t *testing.T) {
	ctx := testCtx(t)
	host, client := pair(t, ctx)
	go func() { _ = host.Close() }()
	if err := client.Close(); err != nil {
		t.Fatalf("first close: %v", err)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
}

// --- helpers ----------------------------------------------------------------

func sendFile(stream io.ReadWriteCloser, path, dest string) error {
	return xferPush(stream, path, dest)
}

func freePort(t *testing.T) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	p, _ := strconv.Atoi(strings.Split(ln.Addr().String(), ":")[1])
	return uint16(p)
}

// assertEcho dials addr, sends msg and requires the uppercased echo back.
// It retries briefly because listeners start asynchronously.
func assertEcho(t *testing.T, addr, msg string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			lastErr = err
			time.Sleep(100 * time.Millisecond)
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write([]byte(msg)); err != nil {
			conn.Close()
			lastErr = err
			continue
		}
		buf := make([]byte, len(msg))
		_, err = io.ReadFull(conn, buf)
		conn.Close()
		if err != nil {
			lastErr = err
			time.Sleep(100 * time.Millisecond)
			continue
		}
		if got, want := string(buf), strings.ToUpper(msg); got != want {
			t.Fatalf("echo returned %q, want %q", got, want)
		}
		return
	}
	t.Fatalf("no echo through the tunnel at %s: %v", addr, lastErr)
}

func waitForFile(t *testing.T, path string, size int64) []byte {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if info, err := os.Stat(path); err == nil && info.Size() == size {
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			return b
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("%s never reached %d bytes", path, size)
	return nil
}

// TestHostSurvivesSessionEnd is the regression test for a reported failure:
// after using a remote shell and returning to the device list, the host
// process exited, so nothing could reconnect. The cause was a host that
// served exactly one session and then stopped.
//
// A host must outlive any one client unless it was explicitly told not to.
func TestHostSurvivesSessionEnd(t *testing.T) {
	ctx := testCtx(t)

	hostSock, err := transport.NewSocket(0)
	if err != nil {
		t.Fatal(err)
	}
	defer hostSock.Close()

	ep := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), hostSock.Port())
	code, err := pairing.NewCode([]netip.AddrPort{ep})
	if err != nil {
		t.Fatal(err)
	}
	hostID := testIdentity(t, "host")
	hostAuth := &transport.Auth{Identity: hostID, Secret: &code.Secret}

	// Two clients in succession, as a disconnect-then-reconnect would be.
	for attempt := 1; attempt <= 3; attempt++ {
		accepted := make(chan *proto.Session, 1)
		acceptErr := make(chan error, 1)
		go func() {
			conn, err := hostSock.Serve(ctx, hostAuth)
			if err != nil {
				acceptErr <- err
				return
			}
			accepted <- proto.NewSession(conn)
		}()

		clientSock, err := transport.NewSocket(0)
		if err != nil {
			t.Fatal(err)
		}
		clientAuth := &transport.Auth{Identity: testIdentity(t, "client"), Secret: &code.Secret}
		clientConn, err := clientSock.Dial(ctx, code.Endpoints, clientAuth)
		if err != nil {
			clientSock.Close()
			t.Fatalf("attempt %d: client could not reach the host: %v", attempt, err)
		}
		client := proto.NewSession(clientConn)

		var host *proto.Session
		select {
		case host = <-accepted:
		case err := <-acceptErr:
			clientSock.Close()
			t.Fatalf("attempt %d: host stopped accepting: %v", attempt, err)
		case <-time.After(15 * time.Second):
			clientSock.Close()
			t.Fatalf("attempt %d: host never accepted; it likely exited after an earlier session", attempt)
		}

		// End the session the way closing a shell and disconnecting does.
		go func() {
			<-host.PeerBye()
			_ = host.Close()
		}()
		if err := client.Close(); err != nil {
			t.Errorf("attempt %d: client close: %v", attempt, err)
		}
		clientSock.Close()
	}
}

// TestClientRefusesUnauthorisedForwardTarget is a security test.
//
// Commands run one way: the connecting side asks, the host serves. The one
// exception is a reverse tunnel, where the host must open streams back. That
// stream carries a target address, and if the client dialled whatever it was
// told, a hostile host could reach anything the client can: its own
// 127.0.0.1:22, a printer, an internal web server. The client must honour
// only the target it actually asked to expose.
func TestClientRefusesUnauthorisedForwardTarget(t *testing.T) {
	ctx := testCtx(t)
	host, client := pair(t, ctx)

	// Two services the client can reach. Only the first is authorised.
	_, allowedPort := echoServer(t)
	_, secretPort := echoServer(t)

	allowed := forward.Spec{ListenPort: freePort(t), TargetHost: "127.0.0.1", TargetPort: allowedPort}
	serveAgent(t, ctx, client, agent.Policy{
		Forward:      true,
		ForwardAllow: agent.AllowOnly([]proto.ForwardHeader{allowed.Target()}),
	}, "client")

	dial := func(port uint16) error {
		stream, err := host.Open(ctx, proto.KindForward)
		if err != nil {
			return err
		}
		defer stream.Close()
		if err := proto.WriteMessage(stream, proto.ForwardHeader{Host: "127.0.0.1", Port: port}); err != nil {
			return err
		}
		var reply proto.Reply
		if err := proto.ReadMessage(stream, &reply); err != nil {
			return err
		}
		return reply.Err()
	}

	if err := dial(allowedPort); err != nil {
		t.Fatalf("the authorised target was refused: %v", err)
	}
	if err := dial(secretPort); err == nil {
		t.Fatal("the host reached a target the client never authorised")
	}
}

// TestClientServicesNothingByDefault checks the ordinary case: a client that
// only wants a shell, or to move files, runs no accept loop at all, so the
// host has nothing to talk to.
func TestClientServicesNothingByDefault(t *testing.T) {
	ctx := testCtx(t)
	host, client := pair(t, ctx)
	_ = client // deliberately not serving anything

	stream, err := host.Open(ctx, proto.KindShell)
	if err != nil {
		t.Fatal(err)
	}
	if err := proto.WriteMessage(stream, proto.ShellRequest{Cols: 80, Rows: 24}); err != nil {
		t.Fatal(err)
	}
	// Nothing should ever answer.
	done := make(chan error, 1)
	go func() {
		fr := proto.NewFrameReader(stream)
		_, _, err := fr.ReadFrame()
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("the client answered a stream it should never service: %v", err)
	case <-time.After(2 * time.Second):
		// Correct: the request is simply never accepted.
	}
}

// TestHostAdvertisesItsEndpoints checks that a device tells the peer where it
// can be reached, so a saved record stays current. Without this the only
// addresses ever saved are the ones the client happened to try, and a host
// that changes address, or gains a router mapping it did not have before,
// stays unreachable until someone carries a code across by hand.
func TestHostAdvertisesItsEndpoints(t *testing.T) {
	ctx := testCtx(t)

	hostSock, err := transport.NewSocket(0)
	if err != nil {
		t.Fatal(err)
	}
	defer hostSock.Close()
	clientSock, err := transport.NewSocket(0)
	if err != nil {
		t.Fatal(err)
	}
	defer clientSock.Close()

	ep := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), hostSock.Port())
	code, err := pairing.NewCode([]netip.AddrPort{ep})
	if err != nil {
		t.Fatal(err)
	}

	// The host knows about an address the client was never told about.
	extra := netip.MustParseAddrPort("203.0.113.9:41497")
	hostAuth := &transport.Auth{
		Identity:  testIdentity(t, "host"),
		Secret:    &code.Secret,
		Endpoints: []netip.AddrPort{extra, ep},
	}
	accepted := make(chan *transport.Conn, 1)
	go func() {
		if conn, err := hostSock.Serve(ctx, hostAuth); err == nil {
			accepted <- conn
		}
	}()

	conn, err := clientSock.Dial(ctx, code.Endpoints, &transport.Auth{
		Identity: testIdentity(t, "client"),
		Secret:   &code.Secret,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.QUIC.CloseWithError(0, "")
	select {
	case c := <-accepted:
		defer c.QUIC.CloseWithError(0, "")
	case <-time.After(10 * time.Second):
		t.Fatal("host never completed the handshake")
	}

	var found bool
	for _, got := range conn.PeerEndpoints {
		if got == extra {
			found = true
		}
	}
	if !found {
		t.Fatalf("client did not learn the host's other address; got %v", conn.PeerEndpoints)
	}
}

// TestSecondCommandWithSpentCode is the regression test for a reported
// failure: "link connect <code>" worked, then "link push <code> file" said it
// could not reach the machine, on the same network, seconds later.
//
// The cause was not connectivity. A code is spent once a device has used it,
// after which the host stops proving the code and recognises the device by
// key instead. The connecting side still demanded the code proof, so it
// rejected a host it already trusted, and the rejection was reported as a
// network failure.
func TestSecondCommandWithSpentCode(t *testing.T) {
	ctx := testCtx(t)

	hostSock, err := transport.NewSocket(0)
	if err != nil {
		t.Fatal(err)
	}
	defer hostSock.Close()

	ep := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), hostSock.Port())
	code, err := pairing.NewCode([]netip.AddrPort{ep})
	if err != nil {
		t.Fatal(err)
	}

	hostID := testIdentity(t, "host")
	clientID := testIdentity(t, "client")

	// The host behaves as the daemon does: the code works until a device
	// uses it, then only known keys are accepted.
	var (
		mu     sync.Mutex
		spent  bool
		knownK = map[string]bool{}
	)
	hostAuth := &transport.Auth{
		Identity: hostID,
		SecretFunc: func() *[pairing.SecretLen]byte {
			mu.Lock()
			defer mu.Unlock()
			if spent {
				return nil
			}
			secret := code.Secret
			return &secret
		},
		Accept: func(pub ed25519.PublicKey) bool {
			mu.Lock()
			defer mu.Unlock()
			return knownK[string(pub)]
		},
	}

	serve := func() {
		conn, err := hostSock.Serve(ctx, hostAuth)
		if err != nil {
			return
		}
		mu.Lock()
		if conn.PairedByCode {
			spent = true
		}
		knownK[string(conn.PeerKey)] = true
		mu.Unlock()
		go func() {
			<-time.After(5 * time.Second)
			conn.QUIC.CloseWithError(0, "")
		}()
	}

	// The client keeps presenting the code, as someone reusing it would,
	// and also accepts a device it already knows.
	dialWithCode := func() error {
		sock, err := transport.NewSocket(0)
		if err != nil {
			return err
		}
		defer sock.Close()
		conn, err := sock.Dial(ctx, code.Endpoints, &transport.Auth{
			Identity: clientID,
			Secret:   &code.Secret,
			Accept: func(pub ed25519.PublicKey) bool {
				return pub.Equal(hostID.Public())
			},
		})
		if err != nil {
			return err
		}
		conn.QUIC.CloseWithError(0, "")
		return nil
	}

	go serve()
	if err := dialWithCode(); err != nil {
		t.Fatalf("first command (pairing) failed: %v", err)
	}

	// The same code again: the host no longer proves it, so this only works
	// if each side will accept a device it already knows.
	go serve()
	if err := dialWithCode(); err != nil {
		t.Fatalf("second command with a spent code failed: %v", err)
	}
}

// TestRefusalIsNotReportedAsUnreachable checks that being turned away says so,
// instead of looking like a machine that is switched off.
func TestRefusalIsNotReportedAsUnreachable(t *testing.T) {
	ctx := testCtx(t)

	hostSock, err := transport.NewSocket(0)
	if err != nil {
		t.Fatal(err)
	}
	defer hostSock.Close()

	ep := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), hostSock.Port())
	code, err := pairing.NewCode([]netip.AddrPort{ep})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_, _ = hostSock.Serve(ctx, &transport.Auth{Identity: testIdentity(t, "host"), Secret: &code.Secret})
	}()

	// A different secret: reachable, but not acceptable.
	wrong := code.Secret
	wrong[0] ^= 0xff
	client, err := transport.NewSocket(0)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, err = client.Dial(dialCtx, code.Endpoints, &transport.Auth{
		Identity: testIdentity(t, "client"),
		Secret:   &wrong,
	})
	if err == nil {
		t.Fatal("a wrong secret was accepted")
	}
	var authErr *transport.AuthError
	if !errors.As(err, &authErr) {
		t.Fatalf("refusal was reported as %v, which does not say the peer was reached", err)
	}
	if !strings.Contains(authErr.Addr, "127.0.0.1") {
		t.Errorf("refusal does not name the address: %q", authErr.Addr)
	}
}

// TestPushHonoursSenderDestination checks that the sender chooses where a
// push lands, and that choosing it does not let the sender out of it: entry
// paths are still confined beneath the destination.
func TestPushHonoursSenderDestination(t *testing.T) {
	ctx := testCtx(t)
	host, client := pair(t, ctx)
	serveHost(t, ctx, host, agent.Policy{Files: true})

	// Two directories, so "the sender picked it" is distinguishable from
	// "the receiver defaulted to it".
	wrong := t.TempDir()
	want := filepath.Join(t.TempDir(), "chosen", "deeper")

	src := filepath.Join(t.TempDir(), "note.txt")
	if err := os.WriteFile(src, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}

	stream, err := client.Open(ctx, proto.KindPush)
	if err != nil {
		t.Fatal(err)
	}
	if err := xferPush(stream, src, want); err != nil {
		t.Fatal(err)
	}

	got, err := os.ReadFile(filepath.Join(want, "note.txt"))
	if err != nil {
		t.Fatalf("file did not land where the sender asked: %v", err)
	}
	if string(got) != "hello" {
		t.Fatalf("contents = %q", got)
	}
	if entries, _ := os.ReadDir(wrong); len(entries) != 0 {
		t.Error("something was written to a directory nobody named")
	}
}

// TestPushDestinationCannotEscape is the security half: naming a destination
// must not let a hostile sender walk out of it with "..".
func TestPushDestinationCannotEscape(t *testing.T) {
	ctx := testCtx(t)
	host, client := pair(t, ctx)
	serveHost(t, ctx, host, agent.Policy{Files: true})

	dest := filepath.Join(t.TempDir(), "inbox")
	stream, err := client.Open(ctx, proto.KindPush)
	if err != nil {
		t.Fatal(err)
	}
	if err := proto.WriteMessage(stream, proto.TransferHeader{
		Root: "tree", Dir: true, Dest: dest,
	}); err != nil {
		t.Fatal(err)
	}
	var reply proto.Reply
	if err := proto.ReadMessage(stream, &reply); err != nil {
		t.Fatal(err)
	}
	if reply.OK {
		_ = proto.WriteMessage(stream, proto.EntryHeader{Path: "../../escaped.txt", Size: 3, Mode: 0o644})
		_, _ = stream.Write([]byte("bad"))
		_ = proto.WriteMessage(stream, proto.EntryHeader{End: true})
		stream.Close()
	}

	outside := filepath.Dir(filepath.Dir(dest))
	if _, err := os.Stat(filepath.Join(outside, "escaped.txt")); err == nil {
		t.Fatal("a sender escaped the destination it named")
	}
}
