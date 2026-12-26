// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"cmp"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// A library that loads .env as it is imported stops its program with "permission denied", and nothing in that error
// names Tego. At tier landlock the refused read may leave no line in the record either, so the closing lines go by
// the files the run's table refuses as well as by the refusals.

// maxEnvNamed is how many .env files the closing lines name.
const maxEnvNamed = 3

// refusedEnvFiles are the .env files that were on disk at compile and that a run of rt refuses to read under the
// built-in list. Not among them: one a write or fs.ask_read entry names, and, at tier landlock, one inside a write
// folder of a run that holds no reads, which nothing refuses.
func refusedEnvFiles(rt *agent.RuleTable) []string {
	if rt.Tier == backend.TierObserve {
		return nil
	}
	var out []string
	for i := range rt.FS {
		r := &rt.FS[i]
		if r.Kind != agent.FSDenyRead || !r.BuiltIn || r.AskRead || !agent.IsBuiltInEnvName(filepath.Base(r.Path)) {
			continue
		}
		if r.Unenforced && rt.Tier == backend.TierLandlock && !rt.ReadsHeldAt(rt.Tier) {
			continue
		}
		out = append(out, r.Path)
	}
	return out
}

// envFileLines are the two lines for an agent that ended with an error where a .env file is refused: which file, and
// how to go on. A recorded refusal of a read is said as a fact; a file that only lies in the run's folder is named as
// what may be why. "" for an agent that ended well, and when there is neither.
func (s *endSummary) envFileLines() string {
	if s.agentFailed == 0 || s.rc == nil {
		return ""
	}
	var read []string
	for _, r := range s.rc.Refusals.List {
		if r.Kind != string(record.KindFS) || r.Reason != string(record.ReasonReadDenied) ||
			!agent.IsBuiltInEnvName(filepath.Base(r.Target)) || slices.Contains(read, r.Target) {
			continue
		}
		if slices.Contains(s.envFiles, r.Target) || builtInEnvLabel(r.Rule) {
			read = append(read, r.Target)
		}
	}
	files := read
	if len(files) == 0 {
		for _, f := range s.envFiles {
			if rel, err := filepath.Rel(s.rc.Cwd, f); err == nil && filepath.IsLocal(rel) {
				files = append(files, f)
			}
		}
		// The run folder's own files first: they are the ones a library finds.
		slices.SortFunc(files, func(a, b string) int {
			return cmp.Or(cmp.Compare(strings.Count(a, "/"), strings.Count(b, "/")), cmp.Compare(a, b))
		})
	}
	if len(files) == 0 {
		return ""
	}
	named := make([]string, 0, maxEnvNamed)
	for _, f := range files[:min(len(files), maxEnvNamed)] {
		named = append(named, record.Printable(f))
	}
	list := strings.Join(named, ", ")
	if more := len(files) - len(named); more > 0 {
		list += " and " + strconv.Itoa(more) + " more"
	}
	var b strings.Builder
	if len(read) > 0 {
		fmt.Fprintf(&b, "  .env: the agent's read of %s was refused (Tego refuses .env files from the start), and it ended with exit status %d\n", list, s.agentFailed)
	} else {
		fmt.Fprintf(&b, "  .env: the agent ended with exit status %d, and Tego refuses %s from the start, which may be why (a program that loads the file as it starts stops on \"permission denied\")\n", s.agentFailed, list)
	}
	fmt.Fprintf(&b, "  to go on: move the file out of the project and name the variables it held under env.pass (export them before tego run); or name the file under fs.write: [%s], which lets the agent read and change that one file\n",
		strconv.Quote(files[0]))
	return b.String()
}

// builtInEnvLabel reports a rule that is the built-in list's name entry, which refuses a .env file made during the
// run (NameDenyRule.RuleName: `**` is not contract syntax, so no declared entry reads like it).
func builtInEnvLabel(rule string) bool {
	return strings.HasPrefix(rule, "fs.deny_read[") &&
		(strings.HasSuffix(rule, "/**/.env]") || strings.HasSuffix(rule, "/**/.env.*]"))
}
