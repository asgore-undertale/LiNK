// Package app is the whole of link's behaviour, with no opinion about how it
// is presented. The command line and the dashboard are both thin adapters
// over this package, which is what keeps them at feature parity: an operation
// added here is available to both.
//
// Anything a user would see goes through the UI interface, so this package
// never writes to a terminal.
package app

import (
	"fmt"

	"github.com/cachy/link/internal/identity"
	"github.com/cachy/link/internal/pairing"
	"github.com/cachy/link/internal/peers"
)

// UI receives everything worth showing a user. Implementations must be safe
// to call from any goroutine.
type UI interface {
	// Logf reports an event in words.
	Logf(format string, args ...any)
	// Progress reports movement of a named transfer. done == total means
	// finished. Implementations should expect to be called often.
	Progress(name string, done, total int64)
	// ShowCode presents a pairing code for the user to carry to the other
	// device.
	ShowCode(CodeDisplay)
}

// CodeDisplay is a pairing code together with what the user should do about
// it. Front-ends decide how to render it; a command line may draw a QR block,
// the dashboard shows a panel.
type CodeDisplay struct {
	// Title says what the user should do with the code.
	Title string
	// Code is the code itself.
	Code *pairing.Code
	// Command, when set, is the whole command to run on the other device,
	// which is friendlier than the bare code. When empty, front-ends show
	// Code.String().
	Command string
}

// Text is what the user should type: the full command when there is one,
// otherwise the raw code.
func (c CodeDisplay) Text() string {
	if c.Command != "" {
		return c.Command
	}
	return c.Code.String()
}

// App holds the state shared by every operation: this device's identity and
// the devices it has already met.
type App struct {
	ui    UI
	id    *identity.Identity
	peers *peers.Store
}

// New loads this device's identity and peer list.
func New(ui UI) (*App, error) {
	if ui == nil {
		return nil, fmt.Errorf("app requires a UI")
	}
	id, err := identity.Load()
	if err != nil {
		return nil, fmt.Errorf("cannot load this device's identity: %w", err)
	}
	store, err := peers.Load()
	if err != nil {
		return nil, fmt.Errorf("cannot load known devices: %w", err)
	}
	return &App{ui: ui, id: id, peers: store}, nil
}

// Name is this device's display name.
func (a *App) Name() string { return a.id.Name }

// Fingerprint is this device's public key, rendered for humans.
func (a *App) Fingerprint() string { return identity.Fingerprint(a.id.Public()) }

// Peers returns the store of remembered devices.
func (a *App) Peers() *peers.Store { return a.peers }

// ConfigDir is where the identity and peer list live.
func (a *App) ConfigDir() string {
	dir, err := identity.Dir()
	if err != nil {
		return "unknown"
	}
	return dir
}
