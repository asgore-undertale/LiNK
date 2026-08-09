package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/cachy/link/internal/agent"
	"github.com/cachy/link/internal/app"
)

// cliUI renders app events as plain text on stderr. Output goes to stderr so
// that stdout stays clean for piped data.
//
// This is the entire presentation layer of the command line: the app package
// decides what happens, this decides how it looks.
type cliUI struct {
	mu sync.Mutex
	// w receives everything. It is stderr for a command run by hand, and a
	// file for the daemon, which has no terminal to write to.
	w io.Writer

	// quiet suppresses ordinary log lines, for machine-readable use.
	quiet bool
	// timestamps prefixes each line with the time, which matters in a log
	// file that outlives the session.
	timestamps bool

	// progress bar state
	barActive bool
	barPct    int
	barName   string
}

func newCLIUI(quiet bool) *cliUI { return &cliUI{quiet: quiet, w: os.Stderr} }

// newLogUI writes to w instead of the terminal, for the daemon.
func newLogUI(w io.Writer) *cliUI { return &cliUI{w: w, timestamps: true} }

func (u *cliUI) Logf(format string, args ...any) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.quiet {
		return
	}
	u.clearBarLocked()
	if u.timestamps {
		fmt.Fprintf(u.w, "%s  ", time.Now().Format("2006-01-02 15:04:05"))
	}
	fmt.Fprintf(u.w, format+"\n", args...)
}

// Progress draws a single-line bar, redrawn only when the whole percent
// changes so that a fast transfer does not flood the terminal.
func (u *cliUI) Progress(name string, done, total int64) {
	if total <= 0 {
		return
	}
	pct := int(done * 100 / total)

	u.mu.Lock()
	defer u.mu.Unlock()
	if u.quiet {
		return
	}
	if u.barActive && pct == u.barPct && name == u.barName {
		return
	}
	u.barActive, u.barPct, u.barName = true, pct, name

	const width = 30
	filled := pct * width / 100
	bar := strings.Repeat("=", filled) + strings.Repeat(" ", width-filled)
	if u.timestamps {
		// A log file wants one line per transfer, not one per percent.
		if done < total {
			return
		}
		fmt.Fprintf(u.w, "%s  transferred %s (%s)\n",
			time.Now().Format("2006-01-02 15:04:05"), name, agent.HumanBytes(total))
		return
	}
	fmt.Fprintf(u.w, "\r%-20s [%s] %3d%% %s",
		truncate(name, 20), bar, pct, agent.HumanBytes(total))
	if done >= total {
		fmt.Fprintln(u.w)
		u.barActive = false
	}
}

func (u *cliUI) ShowCode(d app.CodeDisplay) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.clearBarLocked()
	fmt.Fprintf(u.w, "\n%s\n\n  %s\n\n", d.Title, d.Text())
}

// clearBarLocked ends a partially drawn progress line so the next message
// starts on a clean row.
func (u *cliUI) clearBarLocked() {
	if u.barActive {
		fmt.Fprintln(u.w)
		u.barActive = false
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "~"
}
