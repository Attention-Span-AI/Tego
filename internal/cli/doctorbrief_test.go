// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestDoctorDefaultIsABriefAndVerboseIsTheFullReport: tego doctor says whether Tego is ready in at most five lines and
// points at --verbose, where every row, the matrix and the banner are as they were; --json is the same either way.
func TestDoctorDefaultIsABriefAndVerboseIsTheFullReport(t *testing.T) {
	code, brief, _ := run(t, "doctor", "--no-scope")
	lines := strings.Split(strings.TrimRight(brief, "\n"), "\n")
	if len(lines) > 5 || len(lines) < 2 {
		t.Fatalf("the default is %d lines:\n%s", len(lines), brief)
	}
	if !strings.HasPrefix(lines[0], "Ready: ") && !strings.HasPrefix(lines[0], "Not ready") {
		t.Errorf("the first line is not a verdict: %q", lines[0])
	}
	if last := lines[len(lines)-1]; last != "  Every check with its reason: tego doctor --verbose" {
		t.Errorf("the last line does not name the full report: %q", last)
	}
	for _, gone := range []string{"tego=", "capability matrix", "summary: tier", "business rules:"} {
		if strings.Contains(brief, gone) {
			t.Errorf("the default still prints %q:\n%s", gone, brief)
		}
	}
	vcode, full, _ := run(t, "doctor", "--no-scope", "--verbose")
	if vcode != code {
		t.Errorf("--verbose changed the exit status: %d, then %d", code, vcode)
	}
	for _, kept := range []string{"tego=", " kernel: ", "capability matrix for tier ", "\ntier: ", "\nbusiness rules: "} {
		if !strings.Contains(full, kept) {
			t.Errorf("--verbose lost %q:\n%s", kept, full)
		}
	}
	_, a, _ := run(t, "doctor", "--no-scope", "--json")
	_, b, _ := run(t, "doctor", "--no-scope", "--json", "--verbose")
	var x, y map[string]any
	if json.Unmarshal([]byte(a), &x) != nil || json.Unmarshal([]byte(b), &y) != nil || len(x) != len(y) {
		t.Errorf("--json differs with --verbose:\n%s\n%s", a, b)
	}
}

// TestDoctorBriefCarriesTheUserBusFinding: the message bus a dashboard needs is one of the few things the default says
// beside the verdict; a machine with a bus says nothing of it.
func TestDoctorBriefCarriesTheUserBusFinding(t *testing.T) {
	fakeUserBus(t, stockDebian())
	_, out, _ := run(t, "doctor", "--no-scope")
	if !strings.Contains(out, "Heads-up: the dashboard service cannot start yet: ") || !strings.Contains(out, "sudo apt install dbus-user-session") {
		t.Errorf("the brief lacks the finding:\n%s", out)
	}
	ok := stockDebian()
	ok.Bus = true
	fakeUserBus(t, ok)
	if _, out, _ := run(t, "doctor", "--no-scope"); strings.Contains(out, "dashboard service") {
		t.Errorf("the brief warns on a machine with a bus:\n%s", out)
	}
}
