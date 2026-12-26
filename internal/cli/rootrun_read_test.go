// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// rootsRun makes a run under root that this process may not read and that belongs, as far as the ledger package can tell,
// to another uid: a directory with no rights at all, and an effective uid that is not its owner's. It is what a
// root-tier run leaves in the user's ledger root while it lives, and after a power cut until it is ended.
func rootsRun(t *testing.T, root string, build func(*testing.T, string, time.Time) string, at time.Time) string {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root reads every directory")
	}
	id := build(t, root, at)
	dir := filepath.Join(root, id)
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	prev := ledger.Euid
	ledger.Euid = func() int { return os.Geteuid() + 1 }
	t.Cleanup(func() { ledger.Euid = prev })
	old := namedSelf
	namedSelf = func() (string, string) { return "/home/u/.local/bin/tego", "" }
	t.Cleanup(func() { namedSelf = old })
	return id
}

// TestStatusAllListsARootTierRunInsteadOfFailing is issue 131: a run of root's in the user's ledger root used to make
// `tego status --all` exit 125 for the whole listing. It is listed as root's run, with the command that reads it and the
// one that ends it, and the listing exits as the other runs say.
func TestStatusAllListsARootTierRunInsteadOfFailing(t *testing.T) {
	root := gcRoot(t)
	good := endedRun(t, root, time.Now().Add(-time.Hour))
	rr := rootsRun(t, root, lostRun, time.Now())
	code, out, errs := run(t, "status", "--all")
	if code != identity.ExitOK {
		t.Fatalf("exit %d, want 0 (stdout %q stderr %q)", code, out, errs)
	}
	if !strings.Contains(out, good) {
		t.Errorf("the readable run is missing:\n%s", out)
	}
	want := rr + " is uid " + strconv.Itoa(os.Getuid()) + "'s run"
	if !strings.Contains(out, want) || !strings.Contains(out, "sudo /home/u/.local/bin/tego session show "+rr) ||
		!strings.Contains(out, "sudo /home/u/.local/bin/tego gc") {
		t.Errorf("the listing does not say it is root's run and what to type:\n%s", out)
	}
	if strings.Contains(errs, "permission denied") || strings.Contains(errs, "belongs to uid") {
		t.Errorf("the root's run is reported as a fault: %q", errs)
	}
	// JSON keeps it too: a script never sees a list that silently lacks a run.
	code, out, errs = run(t, "status", "--all", "--json")
	var list struct {
		Runs     []map[string]any             `json:"runs"`
		RootRuns []struct{ Run, Note string } `json:"root_runs"`
	}
	if err := json.Unmarshal([]byte(out), &list); err != nil || code != identity.ExitOK {
		t.Fatalf("exit %d, %v: %q %q", code, err, out, errs)
	}
	if len(list.Runs) != 1 || len(list.RootRuns) != 1 || list.RootRuns[0].Run != rr || !strings.Contains(list.RootRuns[0].Note, "session show") {
		t.Errorf("json: %+v", list)
	}
}

// TestStatusBareSaysTheNewestRunIsRoots: with no argument the newest run is the answer; when it is root's, that is said
// (as the one sentence), with exit 0, never 125.
func TestStatusBareSaysTheNewestRunIsRoots(t *testing.T) {
	root := gcRoot(t)
	endedRun(t, root, time.Now().Add(-time.Hour))
	rr := rootsRun(t, root, lostRun, time.Now())
	code, out, errs := run(t, "status")
	if code != identity.ExitOK || !strings.Contains(out, rr+" is uid "+strconv.Itoa(os.Getuid())+"'s run") {
		t.Fatalf("exit %d, stdout %q stderr %q", code, out, errs)
	}
}

// TestSessionListListsARootTierRun: the same for `tego session list`: one row-free note, the others listed, exit 0.
func TestSessionListListsARootTierRun(t *testing.T) {
	root := gcRoot(t)
	endedRun(t, root, time.Now().Add(-time.Hour))
	rr := rootsRun(t, root, lostRun, time.Now())
	code, out, errs := run(t, "session", "list")
	if code != identity.ExitOK || !strings.Contains(out, rr+" is uid "+strconv.Itoa(os.Getuid())+"'s run") || strings.Contains(errs, "tego session list:") {
		t.Fatalf("exit %d, stdout %q stderr %q", code, out, errs)
	}
}

// TestCommandsAboutARootsRunSaySameSentence: events, receipt, session show and status of that one run fail (125: this
// command could not read it) with the one sentence and its own code [root-run], never the bare permission error.
func TestCommandsAboutARootsRunSaySameSentence(t *testing.T) {
	root := gcRoot(t)
	rr := rootsRun(t, root, lostRun, time.Now())
	sentence := rr + " is uid " + strconv.Itoa(os.Getuid()) + "'s run"
	for _, argv := range [][]string{{"events", rr}, {"events", rr, "--verify"}, {"receipt", rr}, {"session", "show", rr}, {"status", rr}} {
		code, out, errs := run(t, argv...)
		if code != identity.ExitError {
			t.Errorf("%v: exit %d, want 125 (stdout %q)", argv, code, out)
		}
		if !strings.Contains(errs, sentence) || !strings.Contains(errs, "sudo /home/u/.local/bin/tego session show "+rr) ||
			!strings.Contains(errs, "[root-run]") {
			t.Errorf("%v: stderr lacks the sentence, the command or the code:\n%s", argv, errs)
		}
	}
}

// TestRootRunSentence is the sentence for a folder of uid 0 itself: it says it is root's run, still going or lost, the
// command that reads it and the one that ends it and gives the folder back; when this tego cannot be named for sudo it
// says why instead of a command.
func TestRootRunSentence(t *testing.T) {
	old := namedSelf
	t.Cleanup(func() { namedSelf = old })
	namedSelf = func() (string, string) { return "/home/u/.local/bin/tego", "" }
	got := rootRunWords(&ledger.OtherOwnerError{Dir: "/home/u/.tego/runs/r-1", UID: 0})
	for _, want := range []string{"r-1 is root's run", "going now or lost", "Read it with: sudo /home/u/.local/bin/tego session show r-1",
		"gives the folder back to you: sudo /home/u/.local/bin/tego gc"} {
		if !strings.Contains(got, want) {
			t.Errorf("the sentence lacks %q:\n%s", want, got)
		}
	}
	namedSelf = func() (string, string) { return "", "tego has been replaced since it started" }
	if got := rootRunWords(&ledger.OtherOwnerError{Dir: "/x/r-1", UID: 0}); !strings.Contains(got, "replaced since it started") || strings.Contains(got, "sudo '") {
		t.Errorf("an unnameable tego: %q", got)
	}
}

// TestOtherOwnerErrorIsAPermissionRefusal: the error is the refusal the open was, so every check that looks for a
// permission error still finds it, and it names the owner.
func TestOtherOwnerErrorIsAPermissionRefusal(t *testing.T) {
	prev := ledger.Euid
	ledger.Euid = func() int { return os.Geteuid() + 1 }
	defer func() { ledger.Euid = prev }()
	o := ledger.OtherOwnerOf(t.TempDir())
	if o == nil {
		t.Fatal("a folder of another uid is not found as such")
	}
	if !errors.Is(o, fs.ErrPermission) {
		t.Errorf("not a permission refusal")
	}
	if ledger.OtherOwnerOf(filepath.Join(t.TempDir(), "absent")) != nil {
		t.Errorf("a folder that is not there is another uid's")
	}
}
