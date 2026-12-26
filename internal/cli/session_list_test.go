// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/check/status"
	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

func TestSessionListReadErrors(t *testing.T) {
	for _, tc := range []string{"root-not-directory", "corrupt-run", "empty", "missing"} {
		t.Run(tc, func(t *testing.T) {
			root := gcRoot(t)
			t.Chdir(t.TempDir())
			switch tc {
			case "root-not-directory":
				// ReadDir fails for root and unprivileged users alike, without a permission skip.
				if err := os.Remove(root); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(root, []byte("not a directory"), 0600); err != nil {
					t.Fatal(err)
				}
			case "corrupt-run":
				id := sessionsOf(t, root, "helper", 1)[0]
				if err := os.WriteFile(filepath.Join(root, id, "events.jsonl"), []byte("broken\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "missing":
				if err := os.Remove(root); err != nil {
					t.Fatal(err)
				}
			}
			code, out, errs := run(t, "session", "list")
			if tc == "empty" || tc == "missing" {
				if code != identity.ExitOK || out != "No sessions yet. Start one: tego run AGENT\n" || errs != "" {
					t.Fatalf("readable empty/new ledger: exit %d stdout %q stderr %q", code, out, errs)
				}
			} else if code != identity.ExitError || out != "" || !strings.HasPrefix(errs, "tego session list: ") || !strings.HasSuffix(errs, " [io]\n") {
				t.Fatalf("read failure: exit %d stdout %q stderr %q", code, out, errs)
			}
		})
	}
}

// listedRun starts a run of agentID under root at the time at and records refused reads. It goes on until end is called.
func listedRun(tb testing.TB, root, agentID string, at time.Time, lines, refused int) (id string, end func()) {
	tb.Helper()
	rid, err := identity.NewRunID([32]byte{}, at, rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	w, err := ledger.Open(filepath.Join(root, string(rid)), record.RunRef{ID: string(rid), Agent: agentID}, ledger.WithAnchor(nopAnchor{}))
	if err != nil {
		tb.Fatal(err)
	}
	if err := w.WriteRunStart(record.RunStartPayload{Command: []string{"true"}, Cwd: "/", Tier: "landlock"}); err != nil {
		tb.Fatal(err)
	}
	for i := range lines {
		e := &record.Event{Kind: record.KindFS, Source: record.SourceSupervisor, PID: 1, TID: 1, Verdict: record.VerdictAllow,
			Rule: "fs.write[./]", Attr: record.Unattributed(), Authority: record.AuthorityRule}
		if i < refused {
			e.Verdict, e.Rule, e.Reason = record.VerdictRefused, "fs.deny_read[.env]", record.ReasonReadDenied
		}
		if err := e.SetPayload(record.FSPayload{Op: record.FSOpen, Path: fmt.Sprintf("/home/u/shop/file-%d", i)}); err != nil {
			tb.Fatal(err)
		}
		if err := w.Append(e); err != nil {
			tb.Fatal(err)
		}
	}
	return string(rid), func() {
		if err := w.Close(record.RunEndPayload{Reason: record.RunEndExit}); err != nil {
			tb.Fatal(err)
		}
	}
}

// TestSessionListShowsTheNewest: the list holds every session that is still going, however old, and the newest ended ones,
// says how many it leaves out, and shows them all with --all.
func TestSessionListShowsTheNewest(t *testing.T) {
	root := gcRoot(t)
	going, end := listedRun(t, root, "night", time.Now().Add(-30*24*time.Hour), 3, 2)
	t.Cleanup(end)
	var ended []string
	for i := range listedEnded + 3 {
		id, end := listedRun(t, root, "shop", time.Now().Add(-time.Duration(50-i)*time.Minute), 2, i%2)
		end()
		ended = append(ended, id)
	}
	rows := func(out string) []string {
		table, _, _ := strings.Cut(out, "\n\n")
		return strings.Split(strings.TrimSpace(table), "\n")[1:]
	}
	code, out, errs := run(t, "session", "list")
	got := rows(out)
	if code != identity.ExitOK || errs != "" || len(got) != listedEnded+1 ||
		!regexp.MustCompile(`^`+sessionName("night", going)+` +night +running +30d ago +2$`).MatchString(got[0]) ||
		!regexp.MustCompile(`^`+sessionName("shop", ended[3])+` +shop +ended +4[67]m ago +1$`).MatchString(got[1]) ||
		!strings.HasPrefix(got[listedEnded], sessionName("shop", ended[listedEnded+2])+" ") ||
		!strings.HasSuffix(out, "\n\n3 older sessions are not shown. To list all: tego session list --all\n") {
		t.Errorf("exit %d, stderr %q\n%s", code, errs, out)
	}
	code, out, errs = run(t, "session", "list", "--all")
	if got := rows(out); code != identity.ExitOK || errs != "" || len(got) != listedEnded+4 || strings.Contains(out, "not shown") {
		t.Errorf("--all: exit %d, stderr %q\n%s", code, errs, out)
	}
}

// TestSessionListNamesARecordDamagedInItsMiddle: a record whose first and last lines read is damaged all the same when a
// line between them does not: it is named, the others are listed, and the exit says that the table is not whole.
func TestSessionListNamesARecordDamagedInItsMiddle(t *testing.T) {
	root := gcRoot(t)
	good, end := listedRun(t, root, "shop", time.Now().Add(-time.Hour), 1, 1)
	end()
	bad, end := listedRun(t, root, "shop", time.Now(), 4, 0)
	end()
	events := filepath.Join(root, bad, ledger.EventsFile)
	data, err := os.ReadFile(events)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(events, bytes.Replace(data, []byte("file-1"), []byte("fi\ne-1"), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs := run(t, "session", "list")
	if code != identity.ExitError || !strings.HasPrefix(errs, "tego session list: "+bad+": ") ||
		!strings.Contains(out, sessionName("shop", good)+" ") || !regexp.MustCompile(bad+` +- +damaged `).MatchString(out) {
		t.Errorf("exit %d\nstdout %s\nstderr %s", code, out, errs)
	}
}

// TestASessionIsGoingAsItsStatusSays: the quick look at a run and the status derived from its whole record agree on what is
// still going, for a run in every state.
func TestASessionIsGoingAsItsStatusSays(t *testing.T) {
	root := gcRoot(t)
	_, end := listedRun(t, root, "going", time.Now().Add(-time.Hour), 1, 0)
	t.Cleanup(end)
	_, end = listedRun(t, root, "ended", time.Now().Add(-2*time.Hour), 1, 0)
	end()
	lostRun(t, root, time.Now().Add(-3*time.Hour))
	starting, err := identity.NewRunID([32]byte{}, time.Now(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	w, err := ledger.Open(filepath.Join(root, string(starting)), record.RunRef{ID: string(starting), Agent: "starting"}, ledger.WithAnchor(nopAnchor{}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.Abandon() })
	never := filepath.Join(root, string(starting[:len(starting)-1])+"0")
	if err := os.Mkdir(never, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(never, ledger.EventsFile), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	m, _, err := loadMachine(config.TrustWarn)
	if err != nil {
		t.Fatal(err)
	}
	_, sessions, err := allSessions(t.Context(), m)
	if err != nil {
		t.Fatal(err)
	}
	snaps, err := status.DeriveAll(t.Context(), root, time.Now())
	if err != nil || len(snaps) != len(sessions) || len(snaps) != 5 {
		t.Fatalf("%d snapshots, %d sessions: %v", len(snaps), len(sessions), err)
	}
	going := 0
	for i, s := range sessions {
		snap := snaps[i]
		want := !snap.Ended && live(snap.St)
		if s.Run != snap.Run || s.Agent != snap.Agent || s.running() != want {
			t.Errorf("%s of %q: %s, going %v; its status: %s of %q, %s, ended %v", s.Run, s.Agent, s.State, s.running(), snap.Run, snap.Agent, snap.St, snap.Ended)
		}
		if want {
			going++
		}
	}
	if going != 2 {
		t.Errorf("%d sessions are going, want the one that runs and the one that starts", going)
	}
}
