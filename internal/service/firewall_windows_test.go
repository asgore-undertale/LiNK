//go:build windows

package service

import "testing"

// TestRuleCoversProgram covers the check that decides whether the firewall
// rule still does anything useful.
//
// Checking only that a rule with our name exists is not enough: moving the
// binary leaves a rule pointing at a path that no longer runs, so inbound
// traffic stays blocked while the check reports everything is fine. That is
// exactly the state a user reaches by trying the program from Downloads and
// then installing it properly.
func TestRuleCoversProgram(t *testing.T) {
	dump := `
Rule Name:                            link (device-to-device access)
----------------------------------------------------------------------
Enabled:                              Yes
Direction:                            In
Profiles:                             Domain,Private,Public
Grouping:
LocalIP:                              Any
RemoteIP:                             Any
Protocol:                             UDP
LocalPort:                            Any
RemotePort:                           Any
Edge traversal:                       No
Program:                              C:\Program Files\link\link.exe
Action:                               Allow
Ok.
`
	if !ruleCoversProgram(dump, `C:\Program Files\link\link.exe`) {
		t.Error("the rule's own program was not recognised")
	}
	// Windows paths are case-insensitive.
	if !ruleCoversProgram(dump, `c:\program files\link\LINK.EXE`) {
		t.Error("case difference defeated the check")
	}
	// The binary moved: the rule exists but allows the wrong program.
	if ruleCoversProgram(dump, `C:\Users\ALWAFER\Downloads\link.exe`) {
		t.Error("a rule for a different path was treated as covering this one")
	}
	if ruleCoversProgram("", `C:\Program Files\link\link.exe`) {
		t.Error("an empty listing was treated as a match")
	}
	if ruleCoversProgram(dump, "") {
		t.Error("an empty program path was treated as a match")
	}
}

// TestRuleCoversProgramIsLanguageIndependent checks a Windows installed in
// another language, where netsh translates its field labels.
func TestRuleCoversProgramIsLanguageIndependent(t *testing.T) {
	german := `
Regelname:                            link (device-to-device access)
----------------------------------------------------------------------
Aktiviert:                            Ja
Richtung:                             Eingehend
Programm:                             C:\Program Files\link\link.exe
Aktion:                               Zulassen
`
	if !ruleCoversProgram(german, `C:\Program Files\link\link.exe`) {
		t.Error("a translated listing defeated the check")
	}
}
