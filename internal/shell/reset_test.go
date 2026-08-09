package shell

import (
	"strings"
	"testing"
)

// TestResetTerminalCoversWhatStrandsATerminal pins the modes that actually
// leave a terminal unusable after a remote shell exits. ConPTY's win32 input
// mode is the one that prompted this: with it left on, every keypress comes
// back as an escape sequence and the session looks frozen.
func TestResetTerminalCoversWhatStrandsATerminal(t *testing.T) {
	required := map[string]string{
		"\x1b[?9001l": "win32 input mode (ConPTY leaves this on)",
		"\x1b[?1000l": "mouse reporting",
		"\x1b[?1006l": "SGR mouse reporting",
		"\x1b[?2004l": "bracketed paste",
		"\x1b[?1049l": "alternate screen",
		"\x1b[?25h":   "cursor visibility",
		"\x1b[0m":     "character attributes",
	}
	for seq, what := range required {
		if !strings.Contains(resetTerminal, seq) {
			t.Errorf("reset does not restore %s (%q)", what, seq)
		}
	}

	// A full reset would also wipe the scrollback the user was reading.
	if strings.Contains(resetTerminal, "\x1bc") {
		t.Error("reset uses RIS, which clears the scrollback")
	}
}
