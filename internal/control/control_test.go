package control

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeService answers control requests the way the daemon does.
type fakeService struct {
	mu    sync.Mutex
	calls []Request
	resp  Response
}

func (f *fakeService) Handle(ctx context.Context, req Request) Response {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, req)
	if req.Op == "boom" {
		return Response{Error: "no"}
	}
	return f.resp
}

func (f *fakeService) seen() []Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Request(nil), f.calls...)
}

// startService runs a control server on the real platform transport, so the
// unix socket and the Windows loopback path are both exercised as shipped.
func startService(t *testing.T, h Handler) *Client {
	t.Helper()
	t.Setenv("LINK_RUNTIME_DIR", t.TempDir())

	ln, token, err := Listen()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = Serve(ctx, ln, token, h)
	}()
	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
		<-done
	})

	client, err := Dial()
	if err != nil {
		t.Fatalf("could not reach the service just started: %v", err)
	}
	return client
}

func TestStatusRoundTrip(t *testing.T) {
	svc := &fakeService{resp: Response{Status: &Status{
		Device:      "cachyos",
		Fingerprint: "AAAA-BBBB-CCCC-DDDD",
		Addrs:       "192.168.1.5:41641",
		Offering:    []string{"shell", "files"},
		Paired:      []string{"windows-pc"},
		Uptime:      "3m0s",
	}}}
	client := startService(t, svc)

	resp, err := client.Do(context.Background(), Request{Op: OpStatus})
	if err != nil {
		t.Fatal(err)
	}
	if err := resp.Err(); err != nil {
		t.Fatal(err)
	}
	if resp.Status == nil {
		t.Fatal("no status returned")
	}
	if resp.Status.Device != "cachyos" || resp.Status.Addrs != "192.168.1.5:41641" {
		t.Fatalf("status did not survive the round trip: %+v", resp.Status)
	}
	if got := svc.seen(); len(got) != 1 || got[0].Op != OpStatus {
		t.Fatalf("service saw %+v", got)
	}
}

func TestPairRoundTrip(t *testing.T) {
	expires := time.Now().Add(10 * time.Minute).Truncate(time.Second)
	client := startService(t, &fakeService{resp: Response{
		Code:    "link-abcd-efgh",
		Command: "link connect link-abcd-efgh",
		Expires: expires,
	}})

	resp, err := client.Do(context.Background(), Request{Op: OpPair})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Code != "link-abcd-efgh" {
		t.Fatalf("code = %q", resp.Code)
	}
	if !strings.HasPrefix(resp.Command, "link connect ") {
		t.Fatalf("command = %q", resp.Command)
	}
	if !resp.Expires.Equal(expires) {
		t.Fatalf("expiry = %v, want %v", resp.Expires, expires)
	}
}

func TestArgumentIsDelivered(t *testing.T) {
	svc := &fakeService{resp: Response{Message: "ok"}}
	client := startService(t, svc)

	if _, err := client.Do(context.Background(), Request{Op: OpReply, Arg: "link-reply-code"}); err != nil {
		t.Fatal(err)
	}
	got := svc.seen()
	if len(got) != 1 || got[0].Arg != "link-reply-code" {
		t.Fatalf("service saw %+v", got)
	}
}

func TestErrorsSurface(t *testing.T) {
	client := startService(t, &fakeService{})
	resp, err := client.Do(context.Background(), Request{Op: "boom"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Err() == nil {
		t.Fatal("an error response looked like success")
	}
}

// TestDialWithoutServiceIsClear checks the message a user sees when nothing
// is running, which is the most common way this code is met.
func TestDialWithoutServiceIsClear(t *testing.T) {
	t.Setenv("LINK_RUNTIME_DIR", t.TempDir())
	_, err := Dial()
	if err == nil {
		t.Fatal("dialling a missing service succeeded")
	}
	if !strings.Contains(err.Error(), "service") {
		t.Fatalf("unhelpful error: %v", err)
	}
}

// TestSecondServiceRefuses guards against two daemons fighting over one
// socket, which would leave the command line talking to whichever won.
func TestSecondServiceRefuses(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("LINK_RUNTIME_DIR", dir)

	ln, token, err := Listen()
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = Serve(ctx, ln, token, &fakeService{}) }()

	// Give the first listener a moment to be reachable.
	time.Sleep(100 * time.Millisecond)

	if _, _, err := Listen(); err == nil {
		t.Fatal("a second service was allowed to start on the same socket")
	}
}

// TestStaleSocketIsReplaced covers a service that was killed without
// cleaning up: the next start must not be blocked forever.
func TestStaleSocketIsReplaced(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("LINK_RUNTIME_DIR", dir)

	ln, _, err := Listen()
	if err != nil {
		t.Fatal(err)
	}
	// Close the listener but leave whatever it created behind, as a crash
	// would.
	_ = ln.Close()

	ln2, _, err := Listen()
	if err != nil {
		t.Fatalf("a stale socket blocked a restart: %v", err)
	}
	_ = ln2.Close()
}
