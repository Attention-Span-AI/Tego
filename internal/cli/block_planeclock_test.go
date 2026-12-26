// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/internal/liveblock"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestUnblockForAWhileNeedsThePlaneClock: where the run's kernel decision plane holds file blocks (its launcher's
// live-plane mark) but the launcher has not made the mark that it can give the plane the kernel's clock
// (live-plane-clock: its time namespace's boot offset could not be read, or it is older), an unblock for a while of a
// path, read or write block is refused in words ([plane-clock], exit 1) and nothing is written: the kernel would go on
// refusing the block while the record said it was lifted. An unblock with no time limit, a timed block (its end is the
// launcher's own), a timed unblock of an exec block and every unblock on a run without plane blocks are not refused for
// it, and with the clock mark the timed unblock is written.
func TestUnblockForAWhileNeedsThePlaneClock(t *testing.T) {
	dir, id := minorRun(t, record.MinorLiveModes)
	for _, v := range []string{"/srv/a", "/srv/b", "/srv/d", "/srv/e"} {
		if code, _, errs := run(t, "block", id, "write", v); code != identity.ExitOK {
			t.Fatalf("block write %s: %d %q", v, code, errs)
		}
	}
	if code, _, errs := run(t, "block", id, "exec", "/bin/ls"); code != identity.ExitOK {
		t.Fatalf("block exec: %d %q", code, errs)
	}
	// No plane: the block is kept by the supervisor alone, and an unblock for a while works as it always did.
	if code, out, errs := run(t, "unblock", id, "write", "/srv/a", "--for", "1h"); code != identity.ExitOK || !strings.Contains(out, "Unblocked for a while") {
		t.Fatalf("unblock --for without a plane: exit %d stdout %q stderr %q", code, out, errs)
	}
	// A launcher of an earlier build (v0.1.3, a release candidate) has the plane mark and no held mark: judged as it always
	// was, so a timed unblock is taken.
	if err := liveblock.MarkPlane(dir); err != nil {
		t.Fatal(err)
	}
	if code, out, errs := run(t, "unblock", id, "write", "/srv/e", "--for", "1h"); code == identity.ExitFinding || strings.Contains(errs, "plane-clock") {
		t.Fatalf("unblock --for on an earlier build's plane run: exit %d stdout %q stderr %q, want it judged as before", code, out, errs)
	}
	// A launcher of this build that made no clock mark.
	if err := liveblock.MarkPlaneHeld(dir); err != nil {
		t.Fatal(err)
	}
	want := id + ": the kernel keeps time on a clock this run's launcher cannot read, so an unblock for a while would not take effect " +
		"at this protection level; unblock it without a time limit"
	code, out, errs := run(t, "unblock", id, "write", "/srv/b", "--for", "1h")
	if code != identity.ExitFinding || out != "" || !strings.Contains(errs, "[plane-clock]") || !strings.Contains(errs, want) {
		t.Fatalf("unblock --for with a plane and no clock: exit %d stdout %q stderr %q, want exit 1, [plane-clock] and %q", code, out, errs, want)
	}
	if e, ok := mustRead(t, dir, id).Find(liveblock.KindWrite, "/srv/b"); !ok || !e.From.IsZero() {
		t.Errorf("the refused unblock left %+v (held %v): want the block in force, untouched", e, ok)
	}
	for _, args := range [][]string{
		{"unblock", id, "write", "/srv/b"},                // no limit: the entry is removed, rows deleted
		{"block", id, "write", "/srv/c", "--for", "1h"},   // a timed block: its end is the launcher's own
		{"unblock", id, "exec", "/bin/ls", "--for", "1h"}, // an exec block has no plane row
	} {
		if code, out, errs := run(t, args...); code != identity.ExitOK || strings.Contains(errs, "plane-clock") {
			t.Errorf("%v: exit %d stdout %q stderr %q, want it taken", args, code, out, errs)
		}
	}
	if err := liveblock.MarkPlaneClock(dir); err != nil {
		t.Fatal(err)
	}
	if code, out, errs := run(t, "unblock", id, "write", "/srv/d", "--for", "1h"); code != identity.ExitOK || !strings.Contains(out, "Unblocked for a while") {
		t.Errorf("unblock --for with the plane clock: exit %d stdout %q stderr %q", code, out, errs)
	}
	if e, ok := mustRead(t, dir, id).Find(liveblock.KindWrite, "/srv/d"); !ok || e.From.IsZero() {
		t.Errorf("the unblock left %+v (held %v): want the block kept dormant", e, ok)
	}
}

// TestBlockListNotesAHeldUnblock: the launcher's live-unblock-held line for an unblock for a while is shown under the
// block it names, in `tego block --list` and in its JSON, and not under another.
func TestBlockListNotesAHeldUnblock(t *testing.T) {
	dir, id := minorRun(t, record.MinorLiveModes)
	if err := liveblock.MarkPlane(dir); err != nil {
		t.Fatal(err)
	}
	if err := liveblock.MarkPlaneClock(dir); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"/srv/a", "/srv/b"} {
		if code, _, errs := run(t, "block", id, "write", v); code != identity.ExitOK {
			t.Fatalf("block write %s: %d %q", v, code, errs)
		}
	}
	if code, out, errs := run(t, "unblock", id, "write", "/srv/a", "--for", "1h"); code != identity.ExitOK {
		t.Fatalf("unblock: %d %q %q", code, out, errs)
	}
	e, _ := mustRead(t, dir, id).Find(liveblock.KindWrite, "/srv/a")
	text := "/srv/a: the kernel keeps refusing writes on 1 of the block's objects until " + e.From.UTC().Format("2006-01-02T15:04:05Z07:00") +
		": another block in force shares them"
	appendHeld(t, dir, id, text)
	code, out, _ := run(t, "block", "--list", id)
	note := "held: the kernel keeps refusing writes on 1 of the block's objects until"
	if code != identity.ExitOK || strings.Count(out, note) != 1 || !strings.Contains(out, ": another block in force shares them") {
		t.Fatalf("list: exit %d stdout %q, want one held note under /srv/a", code, out)
	}
	if i, j := strings.Index(out, "/srv/a"), strings.Index(out, "/srv/b"); !(i >= 0 && j > i) || strings.Index(out, note) > j {
		t.Errorf("list: the note is not under /srv/a (before /srv/b):\n%s", out)
	}
	code, out, _ = run(t, "block", "--list", "--json", id)
	if code != identity.ExitOK || !strings.Contains(out, `"held":["the kernel keeps refusing writes on 1 of the block's objects until`) {
		t.Errorf("list --json: exit %d %q, want the held note on /srv/a", code, out)
	}
}

// appendHeld appends the launcher's gap live-unblock-held line with the binary text to the run's ledger.
func appendHeld(t *testing.T, dir, run, text string) {
	t.Helper()
	b, err := json.Marshal(text)
	if err != nil {
		t.Fatal(err)
	}
	l := fmt.Sprintf(`{"v":1,"seq":%d,"id":"%064x","prev":"%064x","ts":"%s","mono_ns":%d,"run":"%s","agent":"tester","pid":10,"tid":10,"cgroup":1,"kind":"gap","source":"launcher",`+
		`"what":"enforce","why":"live-unblock-held","binary":%s}`+"\n", 9, 10, 9, time.Now().UTC().Format(time.RFC3339Nano), 10, run, b)
	f, err := os.OpenFile(filepath.Join(dir, ledger.EventsFile), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if _, err := f.WriteString(l); err != nil {
		t.Fatal(err)
	}
}
