// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/control/rules"
	"github.com/attention-span-ai/tego/internal/liveblock"
	"github.com/attention-span-ai/tego/internal/testutil/ledgertest"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// planeRunServer is a Server with one live run whose run_start names a decision plane that decides its file changes
// (tier bpflsm with lsm), whose reads are held when held is set, and whose launcher put the live-plane mark when marked
// is set. It goes through the real live-block writer.
func planeRunServer(t *testing.T, held, marked bool) (*Server, *http.Cookie) {
	t.Helper()
	root, proj := t.TempDir(), t.TempDir()
	contract := filepath.Join(proj, "agent.yaml")
	if err := os.WriteFile(contract, []byte("version: 0\nname: adj\ncommand: [sh]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	start := record.RunStartPayload{Tier: "bpflsm", Capture: "off", RecordMinor: record.MinorLiveModes,
		ContractHash: strings.Repeat("0", 64), Command: []string{"sh"}, Cwd: proj, Kernel: "6", StopGrace: "1s",
		DecisionPlane: record.DecisionPlaneLSM, ContractSource: &record.ContractSource{Path: contract}}
	if held {
		start.FSReads = &record.FSReads{Reads: record.FSReadsHeld, Why: "contract"}
	}
	writeLines(t, root, adjRun, []*record.Event{ledgertest.Event(t, record.KindRunStart, start)})
	dir := filepath.Join(root, adjRun)
	if marked {
		if err := liveblock.MarkPlane(dir); err != nil {
			t.Fatal(err)
		}
	}
	holdLock(t, dir)
	s := newServer(t, root)
	s.cfg.Rules = &rules.Service{Ledger: root, Now: s.cfg.Now, Check: func(string, string, []byte) error { return nil }}
	return s, login(t, s)
}

// blockNow posts Block now and returns the page it goes to and the line that page shows.
func blockNow(t *testing.T, s *Server, c *http.Cookie, kind, value, span string) (page, text string) {
	t.Helper()
	f := url.Values{"csrf": {s.csrf}, "kind": {kind}, "value": {value}}
	if span != "" {
		f.Set("for", span)
	}
	w := post(s, "/runs/"+adjRun+"/block", f, own, "", c)
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil || w.Code != http.StatusSeeOther {
		t.Fatalf("Block now answered %d %q", w.Code, w.Header().Get("Location"))
	}
	fl := s.takeFlash(loc.Query().Get("flash"))
	if fl == nil {
		t.Fatalf("Block now left no line: %q", w.Header().Get("Location"))
	}
	return loc.Path, fl.Text
}

// On a run whose kernel decides file changes and whose launcher put no mark that it holds blocks there, a write or
// path block refuses only what still reaches the supervisor. The line after Block now says partly in force, as `tego
// block` and the block's chip do, and claims no more; with the mark, and for the other kinds, it says what it said.
func TestBlockNowSaysPartlyWhereTheKernelDecidesChanges(t *testing.T) {
	t.Parallel()
	on := " on run " + shortRun(adjRun)
	const notCovered = " File changes the kernel decides in this run (writes, creates, deletes, renames, truncates) are not " +
		"covered; the contract's own rules still apply to them."
	for _, tc := range []struct {
		name         string
		held, marked bool
		kind, value  string
		want         string
	}{
		{"write, no mark", true, false, "write", "/data/w",
			"Partly in force: the block on changes to /data/w" + on + "." + notCovered + " Reading it still works."},
		{"path, no mark, reads held", true, false, "path", "/data/p",
			"Partly in force: the block on the path /data/p" + on + "." + notCovered},
		{"path, no mark, reads not seen", false, false, "path", "/data/p",
			"Partly in force: the block on the path /data/p" + on + "." + notCovered +
				" This run's reads are not seen, so reading it still works."},
		{"read, no mark", true, false, "read", "/data/r",
			"Blocked reads of /data/r" + on + ". Reads are refused from the next try on."},
		{"net, no mark", true, false, "net", "127.0.0.1:8080",
			"Blocked connections to 127.0.0.1:8080" + on + ". It is refused from the next try on."},
		{"write, marked", true, true, "write", "/data/w",
			"Blocked changes to /data/w" + on + ". Changes are refused from the next try on; reading it still works."},
		{"path, marked", true, true, "path", "/data/p",
			"Blocked the path /data/p" + on + ". It is refused from the next try on."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, c := planeRunServer(t, tc.held, tc.marked)
			if _, got := blockNow(t, s, c, tc.kind, tc.value, ""); got != tc.want {
				t.Errorf("the line after Block now:\n got %q\nwant %q", got, tc.want)
			}
		})
	}
}

// A second Block now of the same thing, and one that goes on to Change rules ("permanently"), say partly too.
func TestBlockNowSaysPartlyOnASecondBlockAndOnAPermanentOne(t *testing.T) {
	t.Parallel()
	s, c := planeRunServer(t, true, false)
	blockNow(t, s, c, "write", "/data/w", "")
	want := "Changes to /data/w were already blocked on run " + shortRun(adjRun) + ". The block is partly in force: file changes " +
		"the kernel decides in this run (writes, creates, deletes, renames, truncates) are not covered."
	if _, got := blockNow(t, s, c, "write", "/data/w", ""); got != want {
		t.Errorf("a second block:\n got %q\nwant %q", got, want)
	}
	page, got := blockNow(t, s, c, "path", "/data/p", "perm")
	want = "Partly in force now (file changes the kernel decides are not covered) · to keep it next run, add the block below and save"
	if page != "/rules/change" || got != want {
		t.Errorf("a permanent block went to %q with\n got %q\nwant %q", page, got, want)
	}
}
