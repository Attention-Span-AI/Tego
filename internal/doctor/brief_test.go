// SPDX-License-Identifier: AGPL-3.0-only

package doctor

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// basicReport is a machine where tier landlock runs and the two tiers above it are missing what they need, as an
// unprivileged shell on stock Ubuntu sees it.
func basicReport() *Report {
	return &Report{
		Tier: backend.TierLandlock,
		Results: []Result{
			{ID: CheckKernel, OK: true, Detail: "6.8.0"},
			{ID: CheckLandlock, OK: true, Detail: "ABI 4"},
			{ID: CheckSeccomp, OK: true, Detail: "ok"},
			{ID: CheckLSM, OK: false, Detail: "bpf is not active", Fix: "add bpf to the kernel command line"},
		},
		Missing: map[backend.Tier][]string{
			backend.TierCgroup: {"root: tier cgroup needs CAP_BPF"},
			backend.TierBPFLSM: {"root: tier bpflsm needs CAP_BPF", "lsm: bpf is not in the active LSM list"},
		},
		Fix: "re-run as root",
	}
}

// TestBriefOfAReadyMachineIsFiveLinesWithProtectionNamesNotTierNames: the default text names the level the dashboard
// names (Basic, Plus, Max), says what is not available and why it is optional, gives one next step and where the rest is.
func TestBriefOfAReadyMachineIsFiveLinesWithProtectionNamesNotTierNames(t *testing.T) {
	got := basicReport().Lines(Brief{NextText: "watch Tego refuse four harmless actions", NextCommand: "tego machine test"})
	want := []string{
		"Ready: Tego can enforce your rules here at Basic protection (no root needed).",
		"  Checked: kernel, file rules, program and network rules, dashboard. All fine.",
		"  Optional, not available: Plus needs root; Max needs root and a kernel setting.",
		"  Next: tego machine test   (watch Tego refuse four harmless actions)",
		"  Every check with its reason: tego machine check --verbose",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("brief\n got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, l := range got {
		if len([]rune(l)) > 80 {
			t.Errorf("a line of %d columns: %s", len([]rune(l)), l)
		}
		for _, jargon := range []string{"landlock", "tier ", "ABI", "seccomp", "cgroup", "BTF"} {
			if strings.Contains(l, jargon) {
				t.Errorf("the default says %q: %s", jargon, l)
			}
		}
	}
}

// TestBriefSaysAWarningFirst: a probe that passed but carries a WARNING is no all-clear. Windows' host-reach warning is
// said in one sentence with its meaning kept; the full report has the rest.
func TestBriefSaysAWarningFirst(t *testing.T) {
	r := basicReport()
	r.Results[0].Detail += warningMarker + "WSL host reach: Windows network services can remain reachable (NAT gateway); VM socket transport"
	lines := r.Lines(Brief{})
	if !strings.HasPrefix(lines[1], "  Heads-up: on Windows, an agent can still reach Windows network services on this PC; the rules' host and port limits still apply") {
		t.Errorf("second line: %s", lines[1])
	}
	if strings.Contains(strings.Join(lines, "\n"), "All fine") {
		t.Errorf("a machine with a warning was called all fine:\n%s", strings.Join(lines, "\n"))
	}
}

// TestBriefOfANotReadyMachineHasAWhyAndAFix: no tier runs: the verdict, the first failing probe in the report's own words,
// the fix, and where the rest is; a finding beside the probes is a heads-up.
func TestBriefOfANotReadyMachineHasAWhyAndAFix(t *testing.T) {
	r := &Report{Results: []Result{
		{ID: CheckKernel, OK: true, Detail: "6.8.0"},
		{ID: CheckLandlock, OK: false, Detail: "Landlock is not enabled", Fix: "boot with lsm=landlock"},
	}, Fix: "boot with lsm=landlock"}
	lines := r.Lines(Brief{Extra: []string{"the dashboard cannot start here"}})
	got := strings.Join(lines, "\n")
	for _, want := range []string{"Not ready: ", "  Why: landlock: Landlock is not enabled", "  Fix: boot with lsm=landlock", "  Heads-up: the dashboard cannot start here", "  Every check with its reason: tego machine check --verbose"} {
		if !strings.Contains(got, want) {
			t.Errorf("brief lacks %q:\n%s", want, got)
		}
	}
	if len(lines) > 5 {
		t.Errorf("%d lines:\n%s", len(lines), got)
	}
}

// TestBriefOfAnUnmetRequireNamesTheLevel: --require plus on a Basic machine.
func TestBriefOfAnUnmetRequireNamesTheLevel(t *testing.T) {
	r := basicReport()
	r.Require = backend.TierCgroup
	lines := r.Lines(Brief{})
	if lines[0] != "Not ready for Plus protection, which --require asks for: this machine gives Basic protection." {
		t.Errorf("first line: %s", lines[0])
	}
}

// TestFullReportTagsAPassingProbeWithAWarning: --verbose keeps every row it printed; a row that passed but carries a
// WARNING reads warn, not ok. Nothing else in a row changes.
func TestFullReportTagsAPassingProbeWithAWarning(t *testing.T) {
	var b bytes.Buffer
	rs := []Result{
		{ID: CheckKernel, OK: true, Detail: "6.8.0; WARNING: WSL host reach: x"},
		{ID: CheckLandlock, OK: true, Detail: "ABI 4"},
	}
	if err := writeResults(&b, rs, nil, nil); err != nil {
		t.Fatal(err)
	}
	want := "warn kernel: 6.8.0; WARNING: WSL host reach: x\nok   landlock: ABI 4\n"
	if b.String() != want {
		t.Errorf("rows\n got %q\nwant %q", b.String(), want)
	}
}

// NixOS row, round thirteen: with the cpu controller missing at the cgroup root, a run whose contract sets limits.cpu or
// limits.cpu_weight is refused at start, and plain `tego doctor` said "Ready ... Max" and nothing else (only --verbose had
// the line). The brief says it in one heads-up line, and a machine that has all three controllers says nothing.
func TestBriefSaysWhichLimitsAreRefusedWhenAControllerIsMissing(t *testing.T) {
	cgroupResult := func(controllers string, ceilings []config.Value) Result {
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, "cgroup.subtree_control"), []byte(controllers+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		return controllersResult(root, delegateFix, true, ceilings)
	}
	report := func(res Result) *Report {
		r := basicReport()
		r.Tier = backend.TierBPFLSM
		r.Root = true
		r.Results = append([]Result{res}, r.Results[:3]...)
		return r
	}
	got := report(cgroupResult("memory pids", nil)).Lines(Brief{})
	want := "  Heads-up: cpu limits are not switched on here, so a run whose contract sets limits.cpu or limits.cpu_weight is refused at start (tego machine check --verbose has the fix)"
	if got[0] != "Ready: Tego can enforce your rules here at Max protection (checked as root)." || got[1] != want {
		t.Errorf("brief\n%s\nwant the second line\n%s", strings.Join(got, "\n"), want)
	}
	if got := report(cgroupResult("cpu memory pids", nil)).Lines(Brief{}); strings.Contains(strings.Join(got, "\n"), "switched on") {
		t.Errorf("all three controllers are on and the brief complains:\n%s", strings.Join(got, "\n"))
	}
	ceil := []config.Value{{Key: "limits.cpu", Value: "2", Source: config.Provenance{File: "/etc/tego/config.yaml"}}}
	if got := report(cgroupResult("memory pids", ceil)).Lines(Brief{}); !strings.Contains(got[1], "so every run is refused at start") {
		t.Errorf("a ceiling on the missing controller makes every run refused, and the brief says: %q", got[1])
	}
}
