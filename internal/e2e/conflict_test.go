package e2e

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/cachy/link/internal/agent"
	"github.com/cachy/link/internal/proto"
	"github.com/cachy/link/internal/xfer"
)

// seedTree makes a two-file tree and a destination that already holds one of
// them, so exactly one entry conflicts.
func seedTree(t *testing.T) (src, dest string) {
	t.Helper()
	src = filepath.Join(t.TempDir(), "notes")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"a.txt": "NEW-A", "b.txt": "NEW-B"} {
		if err := os.WriteFile(filepath.Join(src, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	dest = t.TempDir()
	if err := os.MkdirAll(filepath.Join(dest, "notes"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dest, "notes", "a.txt"), []byte("OLD-A"), 0o644); err != nil {
		t.Fatal(err)
	}
	return src, dest
}

func read(t *testing.T, parts ...string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(parts...))
	if err != nil {
		return ""
	}
	return string(b)
}

// TestPushConflictAnswers checks each answer does what it says. A push is the
// interesting direction: the file that clashes is on the far machine, but the
// person deciding is here.
func TestPushConflictAnswers(t *testing.T) {
	cases := []struct {
		answer   xfer.Action
		wantA    string // contents of the existing a.txt afterwards
		wantCopy string // contents of any renamed copy, "" if none expected
	}{
		{xfer.Overwrite, "NEW-A", ""},
		{xfer.Skip, "OLD-A", ""},
		{xfer.Rename, "OLD-A", "NEW-A"},
	}
	for _, c := range cases {
		t.Run(map[xfer.Action]string{xfer.Overwrite: "overwrite", xfer.Skip: "skip", xfer.Rename: "rename"}[c.answer], func(t *testing.T) {
			ctx := testCtx(t)
			host, client := pair(t, ctx)
			serveHost(t, ctx, host, agent.Policy{Files: true})
			src, dest := seedTree(t)

			var asked []string
			ask := func(path string) xfer.Action {
				asked = append(asked, path)
				return c.answer
			}

			stream, err := client.Open(ctx, proto.KindPush)
			if err != nil {
				t.Fatal(err)
			}
			if err := xfer.Push(stream, src, dest, nil, ask); err != nil {
				t.Fatal(err)
			}

			if len(asked) != 1 {
				t.Fatalf("asked about %v, want exactly the one clashing file", asked)
			}
			if got := read(t, dest, "notes", "a.txt"); got != c.wantA {
				t.Errorf("a.txt = %q, want %q", got, c.wantA)
			}
			// The file that never clashed must arrive regardless.
			if got := read(t, dest, "notes", "b.txt"); got != "NEW-B" {
				t.Errorf("b.txt = %q, want it transferred untouched", got)
			}
			if got := read(t, dest, "notes", "a-1.txt"); got != c.wantCopy {
				t.Errorf("renamed copy = %q, want %q", got, c.wantCopy)
			}
		})
	}
}

// TestPushCancelStopsEverything checks cancelling writes nothing further.
func TestPushCancelStopsEverything(t *testing.T) {
	ctx := testCtx(t)
	host, client := pair(t, ctx)
	serveHost(t, ctx, host, agent.Policy{Files: true})
	src, dest := seedTree(t)

	stream, err := client.Open(ctx, proto.KindPush)
	if err != nil {
		t.Fatal(err)
	}
	err = xfer.Push(stream, src, dest, nil, func(string) xfer.Action { return xfer.Cancel })
	if err == nil {
		t.Fatal("cancelling reported success")
	}
	if got := read(t, dest, "notes", "a.txt"); got != "OLD-A" {
		t.Errorf("a.txt = %q, want it untouched", got)
	}
	if got := read(t, dest, "notes", "b.txt"); got != "" {
		t.Errorf("b.txt = %q, want nothing transferred after a cancel", got)
	}
}

// TestPullConflictAnswers is the same for the other direction, where the
// clash is local.
func TestPullConflictAnswers(t *testing.T) {
	for _, c := range []struct {
		answer xfer.Action
		wantA  string
	}{
		{xfer.Overwrite, "NEW-A"},
		{xfer.Skip, "OLD-A"},
	} {
		t.Run(map[xfer.Action]string{xfer.Overwrite: "overwrite", xfer.Skip: "skip"}[c.answer], func(t *testing.T) {
			ctx := testCtx(t)
			host, client := pair(t, ctx)
			serveHost(t, ctx, host, agent.Policy{Read: true})
			src, dest := seedTree(t)

			stream, err := client.Open(ctx, proto.KindPull)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := xfer.Pull(stream, src, dest, nil, func(string) xfer.Action { return c.answer }); err != nil {
				t.Fatal(err)
			}
			if got := read(t, dest, "notes", "a.txt"); got != c.wantA {
				t.Errorf("a.txt = %q, want %q", got, c.wantA)
			}
			if got := read(t, dest, "notes", "b.txt"); got != "NEW-B" {
				t.Errorf("b.txt = %q, want it pulled", got)
			}
		})
	}
}

// TestNoResolverNeverOverwrites is the safety default: with nobody to ask,
// an existing file must survive.
func TestNoResolverNeverOverwrites(t *testing.T) {
	ctx := testCtx(t)
	host, client := pair(t, ctx)
	serveHost(t, ctx, host, agent.Policy{Files: true})
	src, dest := seedTree(t)

	stream, err := client.Open(ctx, proto.KindPush)
	if err != nil {
		t.Fatal(err)
	}
	if err := xfer.Push(stream, src, dest, nil, nil); err != nil {
		t.Fatal(err)
	}
	if got := read(t, dest, "notes", "a.txt"); got != "OLD-A" {
		t.Fatalf("a.txt = %q; an unattended transfer overwrote a file", got)
	}
}
