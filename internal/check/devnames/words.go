// SPDX-License-Identifier: AGPL-3.0-only

package devnames

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// MaxNamesShown bounds the names one notice lists; the rest are counted in one line (after `nix flake update`, many
// names change at once).
const MaxNamesShown = 8

// Notice is what a run's start says: the last run of the contract here, the names that now lead to other files, and the
// runs that wrote the files the dev shell is built from since then.
type Notice struct {
	Contract string
	Previous Previous
	Changes  []Change
	// Writers are the runs that wrote a shell file since Previous, oldest first; WritersCut says the search read only the
	// newest runs, so a name missing from Writers is not proof that no run wrote it.
	Writers    []Writer
	WritersCut bool
}

// Text is the block the person reads, ending in a newline, with each line led by prefix (the command that prints it). "" when
// no name changed: nothing is said, and the silence says nothing about names it does not compare.
func (n Notice) Text(prefix string) string {
	if len(n.Changes) == 0 {
		return ""
	}
	var b strings.Builder
	when := n.Previous.Start.UTC().Format("2006-01-02 15:04 UTC")
	head := "these names lead to other programs than they did then:"
	if allGone(n.Changes) {
		head = "the files these names led to then are gone:"
	}
	fmt.Fprintf(&b, "%s: warning: since the last run of %s in this folder (%s, %s), %s\n", prefix, filepath.Base(n.Contract), n.Previous.RunID, when, head)
	shown := n.Changes
	if len(shown) > MaxNamesShown {
		shown = shown[:MaxNamesShown]
	}
	for _, c := range shown {
		switch c.Kind {
		case ChangeChosen:
			fmt.Fprintf(&b, "  %s: now chosen by your dev shell: %s (now %s); the last run here found it %s\n", c.Name, c.New, c.NewKind, wasWords(c.Was))
			continue
		case ChangeInYourFolder:
			fmt.Fprintf(&b, "  %s: now found at %s, in your own folders, which an install of yours or your shell can fill; the last run here found it %s\n", c.Name, c.New, wasWords(c.Was))
			continue
		case ChangeMoved:
		}
		if c.OldGone {
			fmt.Fprintf(&b, "  %s: the last run's file (%s) is no longer in the store; Tego cannot say whether %s changed (it is now %s, %s)\n", c.Name, c.Old, c.Name, c.New, c.NewKind)
			continue
		}
		fmt.Fprintf(&b, "  %s: %s -> %s (now %s)\n", c.Name, c.Old, c.New, c.NewKind)
	}
	if rest := len(n.Changes) - len(shown); rest > 0 {
		fmt.Fprintf(&b, "  and %d more names; `tego rules check` shows the file every name leads to\n", rest)
	}
	fmt.Fprintf(&b, "  %s\n", n.writersLine())
	fmt.Fprintf(&b, "  Tego compares where each name was found with the last run of this contract in this folder, not with any state you checked or chose, and takes that run's start line as it stands in your ledger folder, which it does not verify. When it cannot read that ledger within a few seconds, or the last run lies past the newest %d runs, it says nothing, and that silence does not mean nothing changed. It does not see a file that changed inside your own folders, a change made before the last run, names past %d in a run, or variables that tell programs where to load code from, and it speaks only after your shell has already run the project's code as you. The run starts.\n", MaxRunsScanned, record.MaxExecBound)
	return b.String()
}

// wasWords says where the last run found a name: one of the record's classes, or the dev shell's own folders.
func wasWords(was string) string {
	switch was {
	case wasStore:
		return "in your dev shell's folders"
	case record.ExecClassSystem:
		return "in the system's folders"
	case record.ExecClassYours:
		return "in your own folders"
	}
	return "somewhere else"
}

func allGone(cs []Change) bool {
	for _, c := range cs {
		if !c.OldGone {
			return false
		}
	}
	return true
}

// writersLine says which Tego run wrote the files the dev shell is built from since the last run, or that none did.
func (n Notice) writersLine() string {
	lead, built := "Your dev shell chose them.", "it is"
	if n.onlyYourFolders() {
		lead, built = "Your own folders hold what you or your shell installed there.", "your dev shell is"
	}
	if len(n.Writers) == 0 {
		if n.WritersCut {
			return fmt.Sprintf(lead+" None of the newest %d runs' records since then names a write to the files "+built+" built from; Tego did not read the older ones.", MaxWriterRuns)
		}
		return lead + " No run's record names a write to the files " + built + " built from since then."
	}
	var parts []string
	for _, w := range n.Writers {
		parts = append(parts, fmt.Sprintf("run %s (%s)", w.RunID, strings.Join(w.Files, ", ")))
	}
	if len(parts) > 3 {
		parts = append(parts[:3], fmt.Sprintf("and %d more runs", len(n.Writers)-3))
	}
	return lead + " The files " + built + " built from were written since then by " + strings.Join(parts, ", ") + "."
}

// onlyYourFolders reports whether every change is a name now found in the person's own folders, which no dev shell chose.
func (n Notice) onlyYourFolders() bool {
	for _, c := range n.Changes {
		if c.Kind != ChangeInYourFolder {
			return false
		}
	}
	return true
}
