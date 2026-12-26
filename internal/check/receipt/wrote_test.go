// SPDX-License-Identifier: AGPL-3.0-only

package receipt

import (
	"strings"
	"testing"
)

// TestWroteWordsCountAnAgentsOwnFilesApart: the closing lines count the project's files, an agent's own and the run's
// temporary ones apart, for every agent the table gives a folder; an agent's settings beside the project's files are the
// project's.
func TestWroteWordsCountAnAgentsOwnFilesApart(t *testing.T) {
	for _, tc := range []struct {
		name    string
		written []string
		want    string
	}{
		{"none", nil, "0 files"},
		{"the project's", []string{"/w/a", "/w/b"}, "2 files"},
		{"Pi's own too", []string{"/w/a", "/w/.tego/pi/sessions/1.jsonl", "/w/.tego/pi/models-store.json"}, "1 file, and 2 in Pi's own folder"},
		{"Pi's own only", []string{"/w/.tego/pi/sessions/1.jsonl"}, "0 files, and 1 in Pi's own folder"},
		{"two agents'", []string{"/w/a", "/w/b", "/w/.tego/claude/x", "/home/u/.codex/log/1"}, "2 files, and 1 in Claude Code's own folder and 1 in Codex's own folder"},
		{"settings beside the project's files", []string{"/w/.pi/settings.json", "/w/.claude/settings.json"}, "2 files"},
		{"no agent's folder of Tego's", []string{"/w/.tego/pip/x"}, "1 file"},
		{"temporary ones", []string{"/w/a", "/w/.tego/tmp/node-compile-cache/v22/1", "/run/user/1000/tego/r-1/hook-state/state.json"}, "1 file, and 2 temporary"},
		{"Pi's own and temporary ones", []string{"/w/.tego/pi/models-store.json", "/w/.tego/tmp/jiti/x.mjs"}, "0 files, and 1 in Pi's own folder and 1 temporary"},
		{"another run's runtime folder", []string{"/run/user/1000/tego/r-2/x"}, "1 file"},
	} {
		rc := &Receipt{Cwd: "/w", Files: Files{Recorded: true, Written: tc.written, Created: []string{"/w/a"}}}
		rc.Run = "r-1"
		if got := rc.WroteWords(); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
		var b strings.Builder
		rc.summaryText(&b)
		sep := ","
		if strings.Contains(tc.want, ", and ") {
			sep = ";"
		}
		if want := "Wrote " + tc.want + sep + " created 1, deleted 0, renamed 0."; !strings.Contains(b.String(), want) {
			t.Errorf("%s: the short receipt says\n%s\nwant %q", tc.name, b.String(), want)
		}
	}
}
