package pairing

import (
	"net/netip"
	"strings"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	eps := []netip.AddrPort{
		netip.MustParseAddrPort("192.168.1.7:41641"),
		netip.MustParseAddrPort("203.0.113.9:41641"),
		netip.MustParseAddrPort("[2001:db8::1]:41641"),
	}
	c, err := NewCode(eps)
	if err != nil {
		t.Fatal(err)
	}
	s := c.String()
	if !strings.HasPrefix(s, "link-") {
		t.Fatalf("code %q lacks prefix", s)
	}
	got, err := Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	if got.Secret != c.Secret {
		t.Fatal("secret did not round-trip")
	}
	if len(got.Endpoints) != len(eps) {
		t.Fatalf("got %d endpoints, want %d", len(got.Endpoints), len(eps))
	}
	for i := range eps {
		if got.Endpoints[i] != eps[i] {
			t.Fatalf("endpoint %d: got %v, want %v", i, got.Endpoints[i], eps[i])
		}
	}
}

func TestParseForgiving(t *testing.T) {
	c, err := NewCode([]netip.AddrPort{netip.MustParseAddrPort("10.0.0.1:1234")})
	if err != nil {
		t.Fatal(err)
	}
	s := c.String()
	variants := []string{
		strings.ToUpper(s),
		"  " + s + "\n",
		strings.ReplaceAll(s, "-", ""),
		strings.ReplaceAll(strings.TrimPrefix(s, "link-"), "-", " "),
	}
	for _, v := range variants {
		if _, err := Parse(v); err != nil {
			t.Errorf("Parse(%q) failed: %v", v, err)
		}
	}
}

func TestParseRejectsGarbage(t *testing.T) {
	for _, s := range []string{"", "link-", "link-zzzz", "not a code at all!"} {
		if _, err := Parse(s); err == nil {
			t.Errorf("Parse(%q) unexpectedly succeeded", s)
		}
	}
}
