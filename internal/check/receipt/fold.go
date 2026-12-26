// SPDX-License-Identifier: AGPL-3.0-only

package receipt

import (
	"fmt"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/attention-span-ai/tego/internal/agentknow"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// The short layout folds what would push what a person looks for off the screen: the files that are not the project's
// into a count each, and equal refusals into one line. Every count stays whole, and the line says which command lists
// each one.

// temporaryLabel is the line that counts the run's temporary files.
const temporaryLabel = "Temporary files"

// apartLabel is the line that counts p apart from the project's files, "" for a file of the project's: the closing
// line's classifier (WroteWords). p may be one of those folders itself, which a run creates. What an agent runs code
// from later is never counted apart, wherever it is.
func (rc *Receipt) apartLabel(p string) string {
	if runsLater(p) {
		return ""
	}
	p += "/"
	if a := ownFolderAgent(rc.Cwd, p); a != "" {
		return "In " + agentknow.ByProgram(a).Display + "'s own folder"
	}
	if rc.temporaryFile(p) {
		return temporaryLabel
	}
	return ""
}

// runsLater reports whether an agent runs code from p later (a hook, an extension, its settings).
func runsLater(p string) bool { return agentknow.RunsLater("/" + path.Clean(p) + "/") }

// laterFirst is -1, 0 or 1 as slices.SortStableFunc reads it: what runs later comes before what "and N more" may cut.
func laterFirst(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return -1
	}
	return 1
}

// foldedPaths lists the project's files and counts the rest, a line for each agent's own folder and one for the
// temporary files.
func (rc *Receipt) foldedPaths(b *strings.Builder) {
	f := rc.Files
	kinds := [...]string{"written", "created", "deleted", "renamed"}
	apart := map[string]*[len(kinds)]int{}
	count := func(label string, kind int) {
		if apart[label] == nil {
			apart[label] = &[len(kinds)]int{}
		}
		apart[label][kind]++
	}
	cut := f.Truncated
	for kind, list := range [][]string{f.Written, f.Created, f.Deleted} {
		var mine []string
		for _, p := range list {
			if label := rc.apartLabel(p); label != "" {
				count(label, kind)
			} else {
				mine = append(mine, p)
			}
		}
		slices.SortStableFunc(mine, func(x, y string) int { return laterFirst(runsLater(x), runsLater(y)) })
		rc.listPaths(b, []string{"Wrote", "Created", "Deleted"}[kind], mine)
		cut = cut || len(mine) > maxListed
	}
	var renames []Rename
	for _, r := range f.Renamed {
		if label := rc.apartLabel(r.To); label != "" && rc.apartLabel(r.From) != "" {
			count(label, 3)
		} else {
			renames = append(renames, r)
		}
	}
	later := func(r Rename) bool { return runsLater(r.From) || runsLater(r.To) }
	slices.SortStableFunc(renames, func(x, y Rename) int { return laterFirst(later(x), later(y)) })
	rc.listRenames(b, renames)
	cut = cut || len(renames) > maxListed

	labels := make([]string, 0, len(apart))
	for _, a := range agentknow.Agents {
		if label := "In " + a.Display + "'s own folder"; apart[label] != nil {
			labels = append(labels, label)
		}
	}
	if apart[temporaryLabel] != nil {
		labels = append(labels, temporaryLabel)
	}
	for _, label := range labels {
		var parts []string
		for kind, n := range apart[label] {
			if n > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", n, kinds[kind]))
			}
		}
		fmt.Fprintf(b, "    %s: %s\n", label, strings.Join(parts, ", "))
	}
	if cut || len(labels) > 0 {
		fmt.Fprintf(b, "  tego events %s --kind fs lists every path.\n", record.Printable(rc.Run))
	}
}

// refusalLine is one line of the refusals list: a refusal, how many equal ones it stands for and when the last was.
type refusalLine struct {
	Refusal
	count int
	last  time.Time
}

// refusalLines is the list as the layout prints it: each refusal, or with fold, equal ones once, in the order their
// first came. Equal is the same action on the same target with the same words about it.
func (rc *Receipt) refusalLines(fold bool) []refusalLine {
	var lines []refusalLine
	at := map[string]int{}
	for _, r := range rc.Refusals.List {
		if fold {
			key := strings.Join([]string{r.Op, r.Target, TriedWords(r), rc.refusalWords(r), r.Reason, rc.SocketWords(r), rc.LearnWords(r)}, "\x00")
			if i, seen := at[key]; seen {
				lines[i].count++
				lines[i].last = slices.MaxFunc([]time.Time{lines[i].last, r.TS}, time.Time.Compare)
				continue
			}
			at[key] = len(lines)
		}
		lines = append(lines, refusalLine{Refusal: r, count: 1, last: r.TS})
	}
	return lines
}
