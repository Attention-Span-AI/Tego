// SPDX-License-Identifier: AGPL-3.0-only

package doctor

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// LevelName is a tier as people see it (backend.LevelName).
func LevelName(t backend.Tier) string { return backend.LevelName(t) }

// Brief is what `tego doctor` says by default: a verdict, and at most five lines in all. Every line is a statement the
// full report (`tego machine check --verbose`) makes in its own terms; nothing it leaves out is gone. Extra is what the caller
// found beside the probes (the dashboard's, the message bus's and the ledger's findings), each as one plain sentence,
// and Next the one next step it chose ("" when the guidance lines are off).
type Brief struct {
	// Extra are the findings of checks outside the nine probes, said as heads-ups.
	Extra []string
	// NextText and NextCommand are the next step: the command, and what it does.
	NextText, NextCommand string
}

// verboseLine is the last line of every brief.
const verboseLine = "Every check with its reason: tego machine check --verbose"

// Lines is the brief, one string per line, each after the first indented. The exit status is the report's own and is
// not read from the lines.
func (r *Report) Lines(b Brief) []string {
	var out []string
	add := func(s string) { out = append(out, "  "+s) }
	switch r.ExitCode() {
	case identity.ExitOK:
		out = append(out, r.readyLine())
		add(r.checkedLine(b.Extra))
		if line := r.notAvailableLine(); line != "" {
			add(line)
		}
		if next := nextLine(b); next != "" {
			add(next)
		}
	default:
		verdict, fix := r.Verdict()
		out = append(out, r.notReadyLine(verdict))
		if why := r.whyLine(); why != "" {
			add(why)
		}
		if fix != "" {
			add("Fix: " + fix)
		}
		for _, e := range b.Extra {
			add("Heads-up: " + e)
		}
		if next := nextLine(b); next != "" {
			add(next)
		}
	}
	add(verboseLine)
	return out
}

// readyLine is the first line when a tier runs.
func (r *Report) readyLine() string {
	if r.Tier == "" {
		return "Ready to record: Tego can record what an agent does on this machine, but cannot enforce rules here."
	}
	how := ""
	switch {
	case r.Root:
		how = " (checked as root)"
	case r.Tier == backend.TierLandlock:
		how = " (no root needed)"
	}
	return fmt.Sprintf("Ready: Tego can enforce your rules here at %s protection%s.", LevelName(r.Tier), how)
}

// notReadyLine is the first line when no tier runs, or --require's tier is not met. A sentence Verdict already made
// for this state is kept; only its tier names are the people's.
func (r *Report) notReadyLine(verdict string) string {
	if r.Require != "" && r.ExitCode() == identity.ExitRequire {
		return fmt.Sprintf("Not ready for %s protection, which --require asks for: %s.", LevelName(r.Require), r.gotWords())
	}
	return verdict
}

// gotWords is what this machine gives, for the --require line.
func (r *Report) gotWords() string {
	if r.Tier == "" {
		return "this machine can enforce no level here"
	}
	return "this machine gives " + LevelName(r.Tier) + " protection"
}

// checkedLine is the second line of a ready machine: what was checked, or what to know first. Heads-ups are the report's
// own warnings (a probe that passed with a warning in its detail) and the checks beside the probes that did not pass.
func (r *Report) checkedLine(extra []string) string {
	heads := append(r.Warnings(), extra...)
	if len(heads) > 0 {
		line := "Heads-up: " + heads[0]
		if len(heads) > 1 {
			line += fmt.Sprintf(" (and %d more)", len(heads)-1)
		}
		return line
	}
	var names []string
	for _, res := range r.Results {
		if !res.OK {
			continue
		}
		switch res.ID {
		case CheckKernel:
			names = append(names, "kernel")
		case CheckLandlock:
			names = append(names, "file rules")
		case CheckSeccomp:
			names = append(names, "program and network rules")
		case CheckBTF, CheckCgroupV2, CheckLSM, CheckPrograms, CheckFanotify, CheckSwap:
		}
	}
	names = append(names, "dashboard")
	return "Checked: " + strings.Join(names, ", ") + ". All fine."
}

// notAvailableLine names the protection levels above this machine's that need more than it has, each with what it needs.
func (r *Report) notAvailableLine() string {
	var parts []string
	if _, ok := r.Missing[backend.TierCgroup]; ok {
		parts = append(parts, "Plus needs root")
	}
	if reasons, ok := r.Missing[backend.TierBPFLSM]; ok {
		need := "Max needs root"
		for _, reason := range reasons {
			if strings.HasPrefix(reason, "lsm:") {
				need += " and a kernel setting"
				break
			}
		}
		parts = append(parts, need)
	}
	if len(parts) == 0 {
		return ""
	}
	return "Optional, not available: " + strings.Join(parts, "; ") + "."
}

// whyLine is the first probe that failed outright, as the full report words it.
func (r *Report) whyLine() string {
	for _, res := range r.Results {
		if res.OK || res.Skipped || r.optionalOff(res) {
			continue
		}
		detail := res.Detail
		if i := strings.Index(detail, "; WARNING: "); i >= 0 {
			detail = detail[:i]
		}
		return fmt.Sprintf("Why: %s: %s", res.ID, detail)
	}
	return ""
}

// warningMarker begins a warning in a probe's detail.
const warningMarker = "; WARNING: "

// Warnings are the warnings the passing probes carry in their detail, one plain sentence each. A probe that passed but
// said "WARNING" is not an all-clear: the full report tags it warn, and the brief says it first.
func (r *Report) Warnings() []string {
	var out []string
	for _, res := range r.Results {
		if !res.OK {
			continue
		}
		if res.headsUp != "" {
			out = append(out, res.headsUp)
		}
		_, rest, ok := strings.Cut(res.Detail, warningMarker)
		if !ok {
			continue
		}
		for w := range strings.SplitSeq(rest, warningMarker) {
			out = append(out, warningWords(w))
		}
	}
	return out
}

// secondPlace matches the heads-up that a protected folder is also shown at another path: group 1 is the folder, group 2
// the other path, both quoted.
var secondPlace = regexp.MustCompile(`^this host shows (?:your home|built-in protected target) ("[^"]+") at a second place ("[^"]+")`)

// warningWords is one warning for the brief. The WSL host-reach warning, which is long, is said in one sentence that
// keeps its meaning; any other warning is its own text, the full report holding the rest of a long one.
func warningWords(w string) string {
	if strings.HasPrefix(w, "WSL host reach:") {
		return "on Windows, an agent can still reach Windows network services on this PC; the rules' host and port limits still apply (tego machine check --verbose has the rest)"
	}
	if m := secondPlace.FindStringSubmatch(w); m != nil {
		return fmt.Sprintf("%s also appears at %s on this machine (a bind mount or a link); nothing needs doing (tego machine check --verbose has the rest)", m[1], m[2])
	}
	const most = 220
	if len(w) > most {
		// Cut where a clause or a word ends, never in the middle of one (a heads-up read "...tier landlock applies each
		// compiled deny entry to the second place too; for compiled deny_read entries covering thi...").
		cut := strings.LastIndex(w[:most], "; ")
		if cut < most/3 {
			cut = strings.LastIndexByte(w[:most], ' ')
		}
		if cut <= 0 {
			cut = most
		}
		return strings.TrimSpace(w[:cut]) + " (tego machine check --verbose has the rest)"
	}
	return w
}

// nextLine is the next step as one line, "" when there is none.
func nextLine(b Brief) string {
	text := strings.TrimSuffix(strings.TrimSpace(b.NextText), ":")
	switch {
	case b.NextCommand != "" && text != "":
		return "Next: " + b.NextCommand + "   (" + text + ")"
	case b.NextCommand != "":
		return "Next: " + b.NextCommand
	case text != "":
		return "Next: " + text
	}
	return ""
}
