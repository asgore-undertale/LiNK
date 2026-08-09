package app

import (
	"net/netip"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/cachy/link/internal/netutil"
	"github.com/cachy/link/internal/pairing"
)

// recordUI captures what a front-end would display.
type recordUI struct {
	logs     []string
	progress []string
	codes    []string
}

func (u *recordUI) Logf(format string, args ...any) {
	u.logs = append(u.logs, strings.TrimSpace(sprintf(format, args...)))
}
func (u *recordUI) Progress(name string, done, total int64) {
	u.progress = append(u.progress, name)
}
func (u *recordUI) ShowCode(d CodeDisplay) {
	u.codes = append(u.codes, d.Text())
}

func sprintf(format string, args ...any) string {
	if len(args) == 0 {
		return format
	}
	return fmtSprintf(format, args...)
}

// TestLinkOperationsAreComplete is the guard for front-end parity. Every
// operation a user can perform lives on Link, so the command line and the
// dashboard drive the same code. If an operation is added here, both
// front-ends must be given a way to reach it; this test lists the set so
// that adding one is a deliberate, visible change.
func TestLinkOperationsAreComplete(t *testing.T) {
	want := []string{
		"Close",
		"Closed",
		"Forward",
		"Pull",
		"Push",
		"Reverse",
		"ServeIncoming",
		"Shell",
	}
	sort.Strings(want)

	var got []string
	typ := reflect.TypeOf(&Link{})
	for i := 0; i < typ.NumMethod(); i++ {
		got = append(got, typ.Method(i).Name)
	}
	sort.Strings(got)

	if !reflect.DeepEqual(got, want) {
		t.Errorf("Link's operations changed.\n got: %v\nwant: %v\n\n"+
			"Every command runs through one of these; add a command in\n"+
			"cmd/link and update this list.", got, want)
	}
}

// TestCodeDisplayText prefers the full command, which is what a user should
// actually type, and falls back to the bare code for reply codes.
func TestCodeDisplayText(t *testing.T) {
	code, err := pairing.NewCode(nil)
	if err != nil {
		t.Fatal(err)
	}
	bare := CodeDisplay{Title: "t", Code: code}
	if bare.Text() != code.String() {
		t.Errorf("Text() = %q, want the raw code", bare.Text())
	}
	withCmd := CodeDisplay{Title: "t", Code: code, Command: "link connect " + code.String()}
	if !strings.HasPrefix(withCmd.Text(), "link connect ") {
		t.Errorf("Text() = %q, want the full command", withCmd.Text())
	}
}

// TestDefaultPolicyOffersEverything pins what a host gives away by default.
func TestDefaultPolicyOffersEverything(t *testing.T) {
	p := DefaultPolicy()
	got := strings.Join(Offered(p), ",")
	if got != "shell,files,read,forward,reverse" {
		t.Fatalf("DefaultPolicy offers %q", got)
	}
}

// TestParsePolicy covers the service list shared by both front-ends.
func TestParsePolicy(t *testing.T) {
	p, err := ParsePolicy("shell,files,read,forward,reverse")
	if err != nil {
		t.Fatal(err)
	}
	if !p.Shell || !p.Files || !p.Read || !p.Forward || !p.Reverse {
		t.Fatalf("not every service was enabled: %+v", p)
	}

	all, err := ParsePolicy("all")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(Offered(all), Offered(p)) {
		t.Errorf("\"all\" enabled %v, the explicit list enabled %v", Offered(all), Offered(p))
	}

	empty, err := ParsePolicy("")
	if err != nil {
		t.Fatal(err)
	}
	if got := Offered(empty); len(got) != 1 || got[0] != "nothing" {
		t.Errorf("empty policy offered %v", got)
	}

	if _, err := ParsePolicy("shell,nonsense"); err == nil {
		t.Error("unknown service was accepted")
	}
}

func TestPolicyOfferedListsOnlyEnabled(t *testing.T) {
	p, err := ParsePolicy("shell,read")
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(Offered(p), ",")
	if got != "shell,read" {
		t.Fatalf("Offered() = %q, want %q", got, "shell,read")
	}
}

// TestMergeEndpointsPrefersWhatWorked pins the order addresses are saved in:
// the one that just connected, then what the peer says about itself, then
// whatever else was tried.
func TestMergeEndpointsPrefersWhatWorked(t *testing.T) {
	advertised := []netip.AddrPort{
		netip.MustParseAddrPort("203.0.113.9:41497"),
		netip.MustParseAddrPort("192.168.1.5:41497"),
	}
	tried := []netip.AddrPort{
		netip.MustParseAddrPort("192.168.1.5:41497"), // duplicate
		netip.MustParseAddrPort("10.0.0.9:41497"),
	}

	got := mergeEndpoints("192.168.1.5:41497", advertised, tried)
	if len(got) != 3 {
		t.Fatalf("got %v, want three distinct addresses", got)
	}
	if got[0].String() != "192.168.1.5:41497" {
		t.Errorf("first address is %v, want the one that worked", got[0])
	}
	if got[1].String() != "203.0.113.9:41497" {
		t.Errorf("second address is %v, want the peer's other advertisement", got[1])
	}
	seen := map[netip.AddrPort]bool{}
	for _, ep := range got {
		if seen[ep] {
			t.Errorf("duplicate address %v", ep)
		}
		seen[ep] = true
	}
}

// TestUnreachableFromHere decides whether to tell the user their saved
// address is meaningless on this network, which is a different problem from
// a device that has simply moved.
func TestUnreachableFromHere(t *testing.T) {
	onlyPrivateElsewhere := []netip.AddrPort{netip.MustParseAddrPort("10.55.55.55:41497")}
	if !unreachableFromHere(onlyPrivateElsewhere) {
		t.Error("a private address on another network should be reported as unreachable from here")
	}

	withPublic := []netip.AddrPort{
		netip.MustParseAddrPort("10.55.55.55:41497"),
		netip.MustParseAddrPort("203.0.113.9:41497"),
	}
	if unreachableFromHere(withPublic) {
		t.Error("a public address means the device could be reachable")
	}

	if unreachableFromHere(nil) {
		t.Error("no addresses at all is a different problem")
	}
}

// TestResolveAdvertised covers the address a user supplies after forwarding a
// port by hand. Nothing can discover that mapping, so this is the only way
// link learns an address that works from outside the network.
func TestResolveAdvertised(t *testing.T) {
	cases := []struct {
		in   string
		port uint16
		want string
	}{
		{"203.0.113.9:41497", 41497, "203.0.113.9:41497"},
		{"203.0.113.9", 41497, "203.0.113.9:41497"},     // port defaults to ours
		{"203.0.113.9:8443", 41497, "203.0.113.9:8443"}, // router may map differently
		{"[2001:db8::1]:41497", 41497, "[2001:db8::1]:41497"},
	}
	for _, c := range cases {
		got, err := resolveAdvertised(c.in, c.port)
		if err != nil {
			t.Errorf("resolveAdvertised(%q): %v", c.in, err)
			continue
		}
		if len(got) != 1 || got[0].String() != c.want {
			t.Errorf("resolveAdvertised(%q) = %v, want %s", c.in, got, c.want)
		}
	}

	for _, bad := range []string{"203.0.113.9:0", "203.0.113.9:notaport", ""} {
		if got, err := resolveAdvertised(bad, 41497); err == nil {
			t.Errorf("resolveAdvertised(%q) = %v, want an error", bad, got)
		}
	}
}

// TestAdvertisedComesFirst checks a hand-configured address outranks anything
// discovered, since the user knows about the forward and link cannot.
func TestAdvertisedComesFirst(t *testing.T) {
	public, err := resolveAdvertised("203.0.113.9:41497", 41497)
	if err != nil {
		t.Fatal(err)
	}
	merged := mergeEndpoints("", public, []netip.AddrPort{netip.MustParseAddrPort("192.168.1.5:41497")})
	if merged[0] != public[0] {
		t.Fatalf("first saved address is %v, want the advertised one", merged[0])
	}
}

// TestLocalTargetsDrivesTheDiagnosis pins the check that decides which advice
// a user gets. A device one hop away that will not answer is a firewall or a
// stopped service; a device that has moved is a different problem with
// different advice. Getting this wrong sends people looking in the wrong
// place, which is worse than saying nothing.
func TestLocalTargetsDrivesTheDiagnosis(t *testing.T) {
	// Whatever this machine's own addresses are, they are on its network.
	var mine []netip.AddrPort
	for _, a := range netutil.LocalAddrs() {
		mine = append(mine, netip.AddrPortFrom(a, 41497))
	}
	if len(mine) == 0 {
		t.Skip("no usable interfaces here")
	}
	if got := localTargets(mine); len(got) == 0 {
		t.Errorf("localTargets(%v) found nothing on this machine's own network", mine)
	}

	elsewhere := []netip.AddrPort{
		netip.MustParseAddrPort("203.0.113.9:41497"),
		netip.MustParseAddrPort("198.51.100.7:41497"),
	}
	if got := localTargets(elsewhere); len(got) != 0 {
		t.Errorf("localTargets treated public addresses as local: %v", got)
	}
}

// TestLocalPortsListsEachPortOnce keeps the firewall advice readable.
func TestLocalPortsListsEachPortOnce(t *testing.T) {
	eps := []netip.AddrPort{
		netip.MustParseAddrPort("192.168.1.5:41497"),
		netip.MustParseAddrPort("10.0.0.5:41497"), // same port
		netip.MustParseAddrPort("10.0.0.5:9999"),
	}
	if got := localPorts(eps); got != "41497, 9999" {
		t.Fatalf("localPorts = %q, want %q", got, "41497, 9999")
	}
}
