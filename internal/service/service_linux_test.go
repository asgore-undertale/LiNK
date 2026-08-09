//go:build linux

package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestUnitDropsPrivilegesByDefault is the important one: a system service is
// installed so the machine is reachable from boot, but a unit without User=
// would hand out root shells to every paired device.
func TestUnitRunsAsNamedUser(t *testing.T) {
	unit := Unit(Config{
		Exec:  "/usr/local/bin/link",
		User:  "cachy",
		Allow: "shell,files",
	})

	if !strings.Contains(unit, "\nUser=cachy\n") {
		t.Fatalf("unit does not drop privileges:\n%s", unit)
	}
	if !strings.Contains(unit, "ExecStart=/usr/local/bin/link service run") {
		t.Errorf("unit does not start the daemon:\n%s", unit)
	}
	if !strings.Contains(unit, "--allow shell,files") {
		t.Errorf("unit lost the service list:\n%s", unit)
	}
	if !strings.Contains(unit, "WantedBy=multi-user.target") {
		t.Errorf("unit would not start at boot:\n%s", unit)
	}
	if !strings.Contains(unit, "RuntimeDirectory=link") {
		t.Errorf("unit has nowhere to put the control socket:\n%s", unit)
	}
	if !strings.Contains(unit, "After=network-online.target") {
		t.Errorf("unit may start before the network is up:\n%s", unit)
	}
}

// TestUnitAsRootIsExplicit checks that running as root happens only when
// asked for, never by omission.
func TestUnitAsRootIsExplicit(t *testing.T) {
	unit := Unit(Config{Exec: "/usr/local/bin/link", Allow: "all"})
	if strings.Contains(unit, "\nUser=") {
		t.Fatalf("empty User produced a User= line:\n%s", unit)
	}
}

// TestUnitQuotesArguments guards against a value with spaces breaking the
// unit, or worse, splitting into extra arguments.
func TestUnitQuotesArguments(t *testing.T) {
	unit := Unit(Config{
		Exec:      "/usr/local/bin/link",
		Allow:     "shell",
		Advertise: "my host:41497",
	})
	if !strings.Contains(unit, `--advertise "my host:41497"`) {
		t.Fatalf("value with a space was not quoted:\n%s", unit)
	}
}

func TestUnitIsWellFormed(t *testing.T) {
	unit := Unit(Config{Exec: "/usr/bin/link", User: "u", Allow: "shell"})
	for _, section := range []string{"[Unit]", "[Service]", "[Install]"} {
		if !strings.Contains(unit, section) {
			t.Errorf("missing %s section", section)
		}
	}
	for _, line := range strings.Split(unit, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "[") || strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.Contains(line, "=") {
			t.Errorf("line is not a directive: %q", line)
		}
	}
}

func TestShellQuote(t *testing.T) {
	cases := map[string]string{
		"":              `""`,
		"shell,files":   "shell,files",
		"/home/u":       "/home/u",
		"/home/my u":    `"/home/my u"`,
		`with"quote`:    `"with\"quote"`,
		`back\slash`:    `"back\\slash"`,
		"$(rm -rf all)": `"$(rm -rf all)"`,
	}
	for in, want := range cases {
		if got := shellQuote(in); got != want {
			t.Errorf("shellQuote(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestInstallDoesNotEnableAtBoot pins the default. Installing link should
// register it and nothing more: arranging for a machine to accept remote
// shells on every boot is a decision the user makes explicitly.
//
// systemd decides boot behaviour with "systemctl enable", not with anything
// in the unit file, so this checks which commands run.
func TestInstallDoesNotEnableAtBoot(t *testing.T) {
	calls := fakeSystem(t)

	cfg := Config{Exec: "/usr/local/bin/link", User: "u", Allow: "shell"}
	if err := (systemd{}).Install(cfg); err != nil {
		t.Fatal(err)
	}

	got := calls()
	if !contains(got, "systemctl daemon-reload") {
		t.Errorf("unit was written without reloading systemd: %v", got)
	}
	for _, c := range got {
		if strings.Contains(c, "enable") {
			t.Fatalf("install enabled boot start without being asked: %v", got)
		}
	}
}

// TestInstallAtBootEnables checks the opt-in path actually works.
func TestInstallAtBootEnables(t *testing.T) {
	calls := fakeSystem(t)

	cfg := Config{Exec: "/usr/local/bin/link", User: "u", Allow: "shell", AtBoot: true}
	if err := (systemd{}).Install(cfg); err != nil {
		t.Fatal(err)
	}
	if !contains(calls(), "systemctl enable link") {
		t.Fatalf("--at-boot did not enable the service: %v", calls())
	}
}

// TestEnableDisableOnlyChangeBoot checks the commands do exactly one thing:
// enabling must not start the service, disabling must not stop it.
func TestEnableDisableOnlyChangeBoot(t *testing.T) {
	calls := fakeSystem(t)
	if err := (systemd{}).Enable(); err != nil {
		t.Fatal(err)
	}
	got := calls()
	if !contains(got, "systemctl enable link") {
		t.Fatalf("Enable did not enable: %v", got)
	}
	for _, c := range got {
		if strings.Contains(c, "start") || strings.Contains(c, "stop") {
			t.Fatalf("Enable also changed the running state: %v", got)
		}
	}

	calls2 := fakeSystem(t)
	if err := (systemd{}).Disable(); err != nil {
		t.Fatal(err)
	}
	got2 := calls2()
	if !contains(got2, "systemctl disable link") {
		t.Fatalf("Disable did not disable: %v", got2)
	}
	for _, c := range got2 {
		if strings.Contains(c, "stop") {
			t.Fatalf("Disable also stopped the service: %v", got2)
		}
	}
}

// TestUninstallRemovesEverything checks nothing is left behind.
func TestUninstallRemovesEverything(t *testing.T) {
	calls := fakeSystem(t)
	if err := (systemd{}).Install(Config{Exec: "/usr/local/bin/link", Allow: "shell"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(unitPath); err != nil {
		t.Fatalf("unit was not written: %v", err)
	}
	if err := (systemd{}).Uninstall(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(unitPath); !os.IsNotExist(err) {
		t.Fatal("the unit file survived uninstall")
	}
	got := calls()
	if !contains(got, "systemctl disable link") || !contains(got, "systemctl stop link") {
		t.Errorf("uninstall did not stop and disable: %v", got)
	}
}

// fakeSystem redirects the unit path into a temporary directory and records
// the commands that would have been run, so tests never touch the real
// system.
func fakeSystem(t *testing.T) func() []string {
	t.Helper()

	originalPath, originalRun, originalAdmin := unitPath, runCommand, needsAdmin
	unitPath = filepath.Join(t.TempDir(), "link.service")
	needsAdmin = func() bool { return false }

	var recorded []string
	runCommand = func(name string, args ...string) (string, error) {
		recorded = append(recorded, strings.TrimSpace(name+" "+strings.Join(args, " ")))
		return "", nil
	}
	t.Cleanup(func() {
		unitPath, runCommand, needsAdmin = originalPath, originalRun, originalAdmin
	})
	return func() []string { return recorded }
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}
