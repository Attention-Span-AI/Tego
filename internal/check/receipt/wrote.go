// SPDX-License-Identifier: AGPL-3.0-only

package receipt

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/attention-span-ai/tego/internal/agentknow"
)

// WroteWords is "1 file", with what is not the project's counted apart: the files an agent keeps for itself and the run's
// temporary ones, "1 file, and 43 in Pi's own folder and 40 temporary". One run of an agent writes dozens of sessions and
// caches, and a single number hid what it did to the project. What an agent runs code from later counts in the main
// number, wherever it is. The record and the receipt list every path.
func (rc *Receipt) WroteWords() string {
	own := map[string]int{}
	rest, temporary := 0, 0
	for _, p := range rc.Files.Written {
		switch a := ownFolderAgent(rc.Cwd, p); {
		case runsLater(p):
			rest++
		case a != "":
			own[a]++
		case rc.temporaryFile(p):
			temporary++
		default:
			rest++
		}
	}
	s := fmt.Sprintf("%d %s", rest, plural(rest, "file", "files"))
	if rc.floor(len(rc.Files.Written)) {
		s = "at least " + s
	}
	var parts []string
	for _, a := range agentknow.Agents {
		if n := own[a.Name]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d in %s's own folder", n, a.Display))
		}
	}
	if temporary > 0 {
		parts = append(parts, fmt.Sprintf("%d temporary", temporary))
	}
	if len(parts) == 0 {
		return s
	}
	return s + ", and " + strings.Join(parts, " and ")
}

// floor reports whether n, the length of one of the file lists, may be less than what the run did. The receipt marks
// the lists cut together, so it is the full ones; when none is full (a save freed a place after one was), any of them.
func (rc *Receipt) floor(n int) bool {
	f := rc.Files
	if !f.Truncated {
		return false
	}
	if max(len(f.Written), len(f.Created), len(f.Deleted), len(f.Renamed)) >= MaxPaths {
		return n >= MaxPaths
	}
	return n > 0
}

// countWords is the length of one of the file lists as the text counts it.
func (rc *Receipt) countWords(n int) string {
	if rc.floor(n) {
		return fmt.Sprintf("at least %d", n)
	}
	return strconv.Itoa(n)
}

// temporaryFile reports whether p is in the run's temporary folder in the project (.tego/tmp, the TMPDIR of the rules
// Tego writes) or in its runtime directory, which goes with the run.
func (rc *Receipt) temporaryFile(p string) bool {
	return rc.Cwd != "" && strings.HasPrefix(p, strings.TrimSuffix(rc.Cwd, "/")+"/.tego/tmp/") ||
		rc.Run != "" && strings.Contains(p, "/tego/"+rc.Run+"/")
}

// ownFolderAgent is the agent whose own folder p is in, "" for none: the one Tego gives it in the project cwd, or its
// home's. An agent's folder beside the project's files (.claude/, .pi/) is the project's, whose files whoever works there
// shares.
func ownFolderAgent(cwd, p string) string {
	name, _ := agentknow.FolderOf(p)
	if name == "" || cwd == "" {
		return name
	}
	if rel, ok := strings.CutPrefix(p, strings.TrimSuffix(cwd, "/")+"/"); ok {
		if n := agentknow.ByProgram(name).Needs; n == nil || !strings.HasPrefix(rel, n.OwnFolder()+"/") {
			return ""
		}
	}
	return name
}
