package agent

import (
	"testing"

	"github.com/cachy/link/internal/proto"
)

// TestAllowOnly pins the rule that keeps a reverse tunnel from becoming a
// general-purpose way into the connecting machine.
func TestAllowOnly(t *testing.T) {
	allow := AllowOnly([]proto.ForwardHeader{
		{Host: "localhost", Port: 3000},
		{Host: "127.0.0.1", Port: 8080},
	})

	for _, ok := range []proto.ForwardHeader{
		{Host: "localhost", Port: 3000},
		{Host: "LocalHost", Port: 3000}, // host names are case-insensitive
		{Host: "127.0.0.1", Port: 8080},
	} {
		if err := allow(ok); err != nil {
			t.Errorf("authorised target %s was refused: %v", ok.Addr(), err)
		}
	}

	for _, bad := range []proto.ForwardHeader{
		{Host: "localhost", Port: 22},       // a different port
		{Host: "127.0.0.1", Port: 3000},     // right port, different host spelling
		{Host: "192.168.1.1", Port: 80},     // something else on the network
		{Host: "169.254.169.254", Port: 80}, // a metadata service
		{Host: "", Port: 3000},
	} {
		if err := allow(bad); err == nil {
			t.Errorf("unauthorised target %s was permitted", bad.Addr())
		}
	}
}

// TestAllowOnlyEmptyPermitsNothing checks the safe direction of the default:
// an empty list must refuse everything, not everything.
func TestAllowOnlyEmptyPermitsNothing(t *testing.T) {
	allow := AllowOnly(nil)
	if err := allow(proto.ForwardHeader{Host: "localhost", Port: 80}); err == nil {
		t.Fatal("an empty allow list permitted a target")
	}
}
