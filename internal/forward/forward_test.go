package forward

import "testing"

func TestParseSpec(t *testing.T) {
	cases := []struct {
		in   string
		want Spec
	}{
		{"8080:example.com:80", Spec{ListenPort: 8080, TargetHost: "example.com", TargetPort: 80}},
		{"0.0.0.0:8080:localhost:22", Spec{ListenHost: "0.0.0.0", ListenPort: 8080, TargetHost: "localhost", TargetPort: 22}},
		{"1:h:65535", Spec{ListenPort: 1, TargetHost: "h", TargetPort: 65535}},
	}
	for _, c := range cases {
		got, err := ParseSpec(c.in)
		if err != nil {
			t.Errorf("ParseSpec(%q): %v", c.in, err)
			continue
		}
		if got != c.want {
			t.Errorf("ParseSpec(%q) = %+v, want %+v", c.in, got, c.want)
		}
	}
}

func TestParseSpecRejects(t *testing.T) {
	bad := []string{
		"",
		"8080",
		"8080:host",
		"8080::80",         // empty target host
		"70000:host:80",    // listen port out of range
		"80:host:70000",    // target port out of range
		"a:b:c:d:e",        // too many fields
		"8080:host:notnum", // non-numeric port
	}
	for _, s := range bad {
		if got, err := ParseSpec(s); err == nil {
			t.Errorf("ParseSpec(%q) unexpectedly succeeded: %+v", s, got)
		}
	}
}

func TestListenAddrDefaultsToLoopback(t *testing.T) {
	s, err := ParseSpec("8080:example.com:80")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := s.ListenAddr(), "127.0.0.1:8080"; got != want {
		t.Fatalf("ListenAddr() = %q, want %q (must not expose the forward to the network by default)", got, want)
	}
}
