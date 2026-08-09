package main

import (
	"flag"
	"io"
	"reflect"
	"strings"
	"testing"

	"github.com/cachy/link/internal/service"
)

// fakeManager stands in for a platform's service manager.
type fakeManager struct {
	supportsUser bool
	account      string
	installed    service.Config
	installErr   error
}

func (f *fakeManager) Install(cfg service.Config) error {
	f.installed = cfg
	return f.installErr
}
func (f *fakeManager) Uninstall() error              { return nil }
func (f *fakeManager) Start() error                  { return nil }
func (f *fakeManager) Stop() error                   { return nil }
func (f *fakeManager) Enable() error                 { return nil }
func (f *fakeManager) Disable() error                { return nil }
func (f *fakeManager) State() (service.State, error) { return service.State{}, nil }
func (f *fakeManager) Describe() string              { return "fake" }
func (f *fakeManager) NeedsAdmin() bool              { return false }
func (f *fakeManager) SupportsUser() bool            { return f.supportsUser }
func (f *fakeManager) SystemAccount() string         { return f.account }

// TestServiceAccountOnPlatformWithoutNamedUsers is the regression test for a
// reported failure: on Windows, "link service install" defaulted the service
// account to the invoking user, which the Windows service manager rejects,
// so installing was impossible without an obscure flag.
//
// A platform that cannot run as a named account must be handed none.
func TestServiceAccountOnPlatformWithoutNamedUsers(t *testing.T) {
	m := &fakeManager{supportsUser: false, account: "LocalSystem"}

	got, err := serviceAccount(m, "", false)
	if err != nil {
		t.Fatalf("install would fail on this platform: %v", err)
	}
	if got != "" {
		t.Fatalf("account = %q, want empty so the platform picks its own", got)
	}
}

// TestServiceAccountRejectsExplicitUserWhenUnsupported checks that asking for
// something impossible says so, rather than being silently ignored.
func TestServiceAccountRejectsExplicitUserWhenUnsupported(t *testing.T) {
	m := &fakeManager{supportsUser: false, account: "LocalSystem"}

	_, err := serviceAccount(m, "alwafer", false)
	if err == nil {
		t.Fatal("--user was accepted on a platform that cannot honour it")
	}
	if !strings.Contains(err.Error(), "LocalSystem") {
		t.Errorf("error does not say what it will run as instead: %v", err)
	}
}

// TestServiceAccountDefaultsToInvokingUser covers the systemd path, where
// dropping privileges is the whole point.
func TestServiceAccountDefaultsToInvokingUser(t *testing.T) {
	m := &fakeManager{supportsUser: true, account: "root"}

	got, err := serviceAccount(m, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if got == "" {
		t.Fatal("no account chosen, so the service would run as root by default")
	}

	if got, err := serviceAccount(m, "someone", false); err != nil || got != "someone" {
		t.Fatalf("explicit --user not honoured: %q, %v", got, err)
	}
}

// TestServiceAccountAsRootIsExplicit checks that running with full privileges
// only happens when asked for.
func TestServiceAccountAsRootIsExplicit(t *testing.T) {
	m := &fakeManager{supportsUser: true, account: "root"}

	got, err := serviceAccount(m, "", true)
	if err != nil {
		t.Fatal(err)
	}
	if got != "" {
		t.Fatalf("--as-root produced account %q, want the system account", got)
	}
}

// TestParseArgsFlagsAnywhere covers a bug that made "link pull pc file --out
// dir" try to pull a file called "--out": the standard flag package stops at
// the first non-flag argument, and every command here begins with a device
// name, so that is the normal shape rather than an edge case.
func TestParseArgsFlagsAnywhere(t *testing.T) {
	cases := []struct {
		name    string
		args    []string
		wantOut string
		wantOps []string
	}{
		{"flag last", []string{"pc", "a.txt", "--out", "dir"}, "dir", []string{"pc", "a.txt"}},
		{"flag first", []string{"--out", "dir", "pc", "a.txt"}, "dir", []string{"pc", "a.txt"}},
		{"flag middle", []string{"pc", "--out", "dir", "a.txt", "b.txt"}, "dir", []string{"pc", "a.txt", "b.txt"}},
		{"no flag", []string{"pc", "a.txt"}, ".", []string{"pc", "a.txt"}},
		{"equals form", []string{"pc", "a.txt", "--out=dir"}, "dir", []string{"pc", "a.txt"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fs := flag.NewFlagSet("pull", flag.ContinueOnError)
			fs.SetOutput(io.Discard)
			out := fs.String("out", ".", "")

			ops, err := parseArgs(fs, c.args)
			if err != nil {
				t.Fatal(err)
			}
			if *out != c.wantOut {
				t.Errorf("--out = %q, want %q", *out, c.wantOut)
			}
			if !reflect.DeepEqual(ops, c.wantOps) {
				t.Errorf("operands = %v, want %v", ops, c.wantOps)
			}
		})
	}
}

// TestSplitTarget checks the device always comes first.
func TestSplitTarget(t *testing.T) {
	target, rest := splitTarget([]string{"pc", "a", "b"})
	if target != "pc" || !reflect.DeepEqual(rest, []string{"a", "b"}) {
		t.Fatalf("got %q, %v", target, rest)
	}
	if target, rest := splitTarget(nil); target != "" || rest != nil {
		t.Fatalf("empty operands gave %q, %v", target, rest)
	}
}
