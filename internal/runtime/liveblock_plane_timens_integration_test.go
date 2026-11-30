// SPDX-License-Identifier: Apache-2.0

//go:build integration && tegobpf && linux

package runtime

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/bpf"
	"github.com/attention-span-ai/tego/internal/liveblock"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// A launcher in a time namespace (ADR 0124, amendment of 2026-11-26). The kernel compares a row's from_ns with the host's
// boot clock, which a time namespace's boottime offset shifts from the launcher's: time_namespaces(7), "the values of the
// monotonic and boot-time clocks in that namespace" are the initial namespace's plus the offset. The launcher pins an
// unblock's instant on ITS clock and gives the row the pin less the offset. A wrong sign, or the wrong namespace, would put
// the kernel's instant two offsets away from the truth: a block lifted two hours too long (the sign flipped) or not at
// all (subtracted twice). So the test uses an offset of an hour and a window of under a minute and checks both edges in
// the kernel itself: the row's from_ns read back is within the next minute of the HOST's CLOCK_BOOTTIME (read here, outside
// the namespace), a write passes inside the window and is refused after it. Either wrong sign fails one of them.

// timensOffset is the boottime offset the launcher's namespace is given; its seconds are what unshare is asked for.
const timensOffset = 3600 * time.Second

// unshareTime is the unshare that can make a time namespace with a boottime offset, or skips the test: util-linux 2.36
// and later have --time and --boottime.
func unshareTime(t *testing.T) string {
	t.Helper()
	unshare, err := exec.LookPath("unshare")
	if err != nil {
		t.Skipf("no unshare: %v", err)
	}
	out, err := exec.Command(unshare, "--time", "--boottime=60", "--fork", "--kill-child", "--", "cat", "/proc/self/timens_offsets").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "boottime") {
		t.Skipf("this unshare cannot make a time namespace with a boottime offset: %v\n%s", err, out)
	}
	// The offsets file can be hidden by a bind mount in a mount namespace of its own: what the not-mapped test needs.
	out, err = exec.Command(unshare, "--time", "--boottime=60", "--fork", "--kill-child", "--mount", "--", "sh", "-c",
		`mount --bind /dev/null /proc/$$/timens_offsets && cat /proc/$$/timens_offsets`).CombinedOutput()
	if err != nil || len(out) != 0 {
		t.Skipf("this machine cannot bind /dev/null over /proc/<pid>/timens_offsets in a private mount namespace: %v\n%s", err, out)
	}
	return unshare
}

// timensWrap makes cmd (a `tego run`) run under unshare, in a time namespace whose boottime is an hour ahead of the host's.
// With unreadable false the launcher is forked into the new namespace, where it reads the offset and maps it. With unreadable
// true the file the launcher reads the offset from is hidden first: in a private mount namespace /dev/null is bound over
// /proc/<pid>/timens_offsets, then the launcher is exec'd (the pid, and so the file, is the same), so BootOffset finds no
// boottime line and the launcher is not mapped, by the code the product runs. (A launcher that exec's after unshare(CLONE_NEWTIME)
// without --fork is moved into the new namespace by the exec, so that route cannot make a launcher whose children are in
// another one.)
func timensWrap(unshare string, unreadable bool) func(*exec.Cmd) {
	return func(cmd *exec.Cmd) {
		args := []string{unshare, "--time", "--boottime=3600", "--fork", "--kill-child"}
		if unreadable {
			args = append(args, "--mount", "--", "sh", "-c", `mount --bind /dev/null /proc/$$/timens_offsets && exec "$@"`, "hide-timens-offsets")
		} else {
			args = append(args, "--")
		}
		cmd.Args = append(args, cmd.Args...)
		cmd.Path = unshare
	}
}

const timensProbe = `
F = os.path.join(P, "blk", "f.txt")
wait("go0")
report("T", {"boot": boot()})
wait("go1")
res = {}
attempt(res, "f_write", lambda: write_open(F))
report("A", res)
wait("go2")
res = {"boot0": boot(), "wall0": time.time()}
attempt(res, "f_write", lambda: write_open(F))
res["boot1"] = boot()
res["wall1"] = time.time()
report("B", res)
wait("go3")
res = {"boot": boot()}
attempt(res, "f_write", lambda: write_open(F))
report("C", res)
`

// heldLines are the texts of the run's gap live-unblock-held lines.
func heldLines(t *testing.T, evs []*record.Event) []string {
	t.Helper()
	var out []string
	for _, e := range evs {
		if e.Kind != record.KindGap {
			continue
		}
		var g record.GapPayload
		if err := e.DecodePayload(&g); err != nil {
			t.Fatal(err)
		}
		if g.What == record.GapEnforce && g.Why == record.GapLiveUnblockHeld {
			out = append(out, g.Binary)
		}
	}
	return out
}

// A launcher in a time namespace whose boottime is an hour ahead of the host's: a dormant block's row holds the pin less
// the offset, so the kernel lifts the block for the window the person asked and no other. Cells: the blocked file, unblocked
// for 58 seconds: written before (refused), inside the window (passes) and after it (refused). The controls are the host's
// own clock read back from the row, and the run's own clock, which really is an hour ahead; the launcher's mark that it can
// give the plane the kernel's clock; and no held line, since nothing shares the file.
func TestRootLiveBlockDormantInATimeNamespace(t *testing.T) {
	unshare := unshareTime(t)
	planePathRoot(t, func(t *testing.T, bin, tier, plane, python, resolved string) {
		ps := newPathSceneWrapped(t, bin, tier, plane, python, resolved, timensProbe, map[string]string{"out/blk/f.txt": "f"}, timensWrap(unshare, false))
		f := ps.path("blk", "f.txt")
		if !liveblock.TakesPlane(ps.dir) || !liveblock.TakesPlaneHeld(ps.dir) || !liveblock.TakesPlaneClock(ps.dir) {
			t.Fatalf("the launcher's marks: plane %v, held %v, plane clock %v; want all three: it read its namespace's offset",
				liveblock.TakesPlane(ps.dir), liveblock.TakesPlaneHeld(ps.dir), liveblock.TakesPlaneClock(ps.dir))
		}
		// The control: the run's clock is an hour ahead of the host's, so the test does run in a time namespace.
		host := bootNS(t)
		tt := ps.phase("go0", "T")
		inNS, _ := tt["boot"].(float64)
		if off := time.Duration(int64(inNS) - int64(host)); off < timensOffset-10*time.Second || off > timensOffset+10*time.Second {
			t.Fatalf("the run's CLOCK_BOOTTIME %d is %s ahead of the host's %d, want about %s: the run is not in the time namespace", uint64(inNS), off, host, timensOffset)
		}
		ps.block(liveblock.KindWrite, f)
		a := ps.phase("go1", "A")
		planeProbeWants(t, "A (the block in force)", a, map[string]string{"f_write": "EACCES"})
		until := time.Now().Add(58 * time.Second)
		ps.unblock(liveblock.KindWrite, f, until)
		isFile := func(r bpf.PlaneBlockRow) bool { return r.IIno == inoOf(t, f) && r.NameKey == 0 && r.IDWrite != 0 }
		var from uint64
		deadline := time.Now().Add(20 * time.Second)
		for from == 0 {
			if rows := planeBlockRows(t, plane, isFile); len(rows) == 1 {
				from = rows[0].row.FromNs
			}
			if from == 0 && time.Now().After(deadline) {
				t.Fatal("no dormant row in the slot's map 20 s after the unblock")
			}
			if from == 0 {
				time.Sleep(100 * time.Millisecond)
			}
		}
		// Edge 1: the kernel's instant is within the next minute of the HOST's clock. The launcher's own clock is an hour
		// ahead, so a pin left unmapped, or the offset added, is an hour or two away from it.
		now := bootNS(t)
		t.Logf("the dormant row: from_ns %d, the host's CLOCK_BOOTTIME now %d: %d ms ahead", from, now, (int64(from)-int64(now))/int64(time.Millisecond))
		if from <= now || from > now+uint64(60*time.Second) {
			t.Fatalf("the row's from_ns %d is not within the next minute of the host's CLOCK_BOOTTIME %d (%d s off): the offset was applied with the wrong sign, or not at all",
				from, now, (int64(from)-int64(now))/int64(time.Second))
		}
		b := ps.phase("go2", "B")
		planeProbeWants(t, "B (inside the window)", b, map[string]string{"f_write": "ok"})
		if boot1, _ := b["boot1"].(float64); uint64(int64(boot1)-int64(timensOffset)) >= from {
			t.Errorf("the write inside the window ended at host CLOCK_BOOTTIME %d, not before the row's from_ns %d", uint64(int64(boot1)-int64(timensOffset)), from)
		}
		// Edge 2: past the instant (and one launcher poll) the block refuses again, by the same row.
		for bootNS(t) < from+3*uint64(time.Second) {
			time.Sleep(200 * time.Millisecond)
		}
		c := ps.phase("go3", "C")
		planeProbeWants(t, "C (after the window)", c, map[string]string{"f_write": "EACCES"})
		evs := finishOrDump(t, ps)
		if held := heldLines(t, evs); len(held) != 0 {
			t.Errorf("held lines %q: nothing shares the file, so the unblock is in force whole", held)
		}
		// The record. The kernel record's reader refuses a launcher whose time namespace offsets a clock of the kernel's
		// (observe.hostNamespaces: the ring's mono_ns and start times are the initial namespace's), reads nothing and the run
		// records the gap kernel-record-unavailable: a run in a time namespace has no kernel-stamped refusal lines, and says
		// so. So the refusals the kernel made (checked above, by what the probe saw) are in the record only if the reader ran;
		// the test requires either its lines, none of them inside the window, or that gap, and logs every line it saw.
		w0, _ := b["wall0"].(float64)
		w1, _ := b["wall1"].(float64)
		start, end := time.Unix(0, int64(w0*1e9)), time.Unix(0, int64(w1*1e9))
		rule := liveblock.Rule(liveblock.KindWrite, f)
		t.Logf("the window's wall bounds %s to %s; the rule asked for %s", start.UTC().Format(time.RFC3339Nano), end.UTC().Format(time.RFC3339Nano), rule)
		gap := false
		for _, e := range evs {
			if e.Kind != record.KindGap {
				continue
			}
			var g record.GapPayload
			if err := e.DecodePayload(&g); err == nil && g.Why == GapKernelRecordUnavailable {
				gap = true
				t.Logf("the record's gap line: what %s why %s count %d at %s (mono_ns %d)", g.What, g.Why, g.Count, e.TS.UTC().Format(time.RFC3339Nano), e.MonoNS)
			}
		}
		before, after := 0, 0
		for _, l := range planeRefusedLines(t, evs) {
			t.Logf("a refused line: path %s rule %s reason %s plane_reason %s at %s", l.path, l.rule, l.reason, l.planeReason, l.ts.UTC().Format(time.RFC3339Nano))
			switch {
			case l.rule != rule:
			case !l.ts.Before(start) && !l.ts.After(end):
				t.Errorf("the block refused while it was lifted: %+v", l)
			case l.ts.Before(start):
				before++
			default:
				after++
			}
		}
		t.Logf("refusals by the block in the ledger: %d before the window, %d after it; the kernel record unavailable: %v", before, after, gap)
		if !gap && (before == 0 || after == 0) {
			t.Errorf("the ledger holds %d refusals by the block before the window and %d after it, and no kernel-record-unavailable gap: the kernel's refusals are not in the record and the record does not say so", before, after)
		}
		if gap && before+after != 0 {
			t.Errorf("the record says the kernel record is unavailable and holds %d plane refusals by the block", before+after)
		}
	})
}

// A launcher that cannot read its time namespace's boot offset (here the offsets file is hidden by a bind mount of /dev/null in
// a mount namespace of its own, so the product's own read finds no boottime line) cannot give the plane the kernel's clock:
// it makes the plane and held marks and no plane clock mark, `tego unblock --for` of the file block is refused in words
// ([plane-clock], exit 1) and writes nothing, and a timed unblock an older writer placed anyway leaves the block in force in
// the kernel (it never refuses less than the record says) with one gap live-unblock-held line that says why.
func TestRootLiveBlockTimedUnblockWithoutThePlaneClock(t *testing.T) {
	unshare := unshareTime(t)
	planePathRoot(t, func(t *testing.T, bin, tier, plane, python, resolved string) {
		ps := newPathSceneWrapped(t, bin, tier, plane, python, resolved, timensProbe, map[string]string{"out/blk/f.txt": "f"}, timensWrap(unshare, true))
		f := ps.path("blk", "f.txt")
		if !liveblock.TakesPlane(ps.dir) || !liveblock.TakesPlaneHeld(ps.dir) || liveblock.TakesPlaneClock(ps.dir) {
			t.Fatalf("the launcher's marks: plane %v, held %v, plane clock %v; want the plane and held marks and no clock mark",
				liveblock.TakesPlane(ps.dir), liveblock.TakesPlaneHeld(ps.dir), liveblock.TakesPlaneClock(ps.dir))
		}
		ps.phase("go0", "T") // the probe's first phase; its clock reading is not used here
		ps.block(liveblock.KindWrite, f)
		planeProbeWants(t, "A (the block in force)", ps.phase("go1", "A"), map[string]string{"f_write": "EACCES"})
		cmd := ps.s.tego(t, "unblock", ps.id, "write", f, "--for", "2m")
		var stderr strings.Builder
		cmd.Stderr = &stderr
		err := cmd.Run()
		if code := exitCodeOf(t, err); code != 1 || !strings.Contains(stderr.String(), "[plane-clock]") ||
			!strings.Contains(stderr.String(), "unblock it without a time limit") {
			t.Fatalf("tego unblock --for: exit %d, stderr %q; want exit 1, [plane-clock] and its words", code, stderr.String())
		}
		if o, err := liveblock.Read(ps.dir, ps.id); err != nil || len(o.Blocks) != 1 || !o.Blocks[0].From.IsZero() {
			t.Fatalf("overlay after the refusal: %+v, %v; want the block in force and untouched", o, err)
		}
		// An older writer's timed unblock, placed straight in the overlay: the kernel keeps refusing, and the record says so.
		ps.unblock(liveblock.KindWrite, f, time.Now().Add(58*time.Second))
		awaitGap(t, ps.dir, record.GapLiveUnblockHeld, 1, ps.ended)
		b := ps.phase("go2", "B")
		planeProbeWants(t, "B (the unblock the kernel cannot honour)", b, map[string]string{"f_write": "EACCES"})
		// The probe's last phase, released so the run can end: the window is still open and the kernel still refuses.
		planeProbeWants(t, "C (the window still open)", ps.phase("go3", "C"), map[string]string{"f_write": "EACCES"})
		evs := finishOrDump(t, ps)
		held := heldLines(t, evs)
		if len(held) != 1 || !strings.HasPrefix(held[0], f+": the kernel keeps refusing writes and moves on ") ||
			!strings.HasSuffix(held[0], "this run's launcher cannot read its time namespace's boot offset") {
			t.Errorf("held lines %q, want one naming the time namespace's boot offset", held)
		}
	})
}

// An unblock for a while of a block whose file another block in force shares (the plane's row holds one instant for all its
// classes): the kernel keeps refusing through the window, never lets more through, the refusal names the block that is in
// force (not the one the person lifted), and the launcher says so in one gap live-unblock-held line. Cells: f1 has a read block
// in force and a write block lifted; f2 has a write block lifted (listed first) and a path block in force. In the window
// every action on both is refused; the ledger's refusals of a write there carry the rule of the read block (f1) and of the
// path block (f2), and only f1's lifted block is reported held (f2's lifted rows are refused by the path block in force, which
// the supervisor's own matcher refuses too: nothing is held there).
func TestRootLiveBlockLiftedBesideABlockInForceIsHeld(t *testing.T) {
	const probe = `
F1 = os.path.join(P, "blk", "f1.txt")
F2 = os.path.join(P, "blk", "f2.txt")
def phase(word, extra):
    wait(word[0])
    res = dict(extra())
    res["wall0"] = time.time()
    attempt(res, "f1_write", lambda: write_open(F1))
    attempt(res, "f1_read", lambda: read_open(F1))
    attempt(res, "f2_write", lambda: write_open(F2))
    attempt(res, "f2_read", lambda: read_open(F2))
    res["wall1"] = time.time()
    report(word[1], res)
phase(("go1", "A"), lambda: {})
phase(("go2", "B"), lambda: {})
phase(("go3", "C"), lambda: {})
`
	planePathRoot(t, func(t *testing.T, bin, tier, plane, python, resolved string) {
		ps := newPathScene(t, bin, tier, plane, python, resolved, probe, map[string]string{"out/blk/f1.txt": "1", "out/blk/f2.txt": "2"})
		f1, f2 := ps.path("blk", "f1.txt"), ps.path("blk", "f2.txt")
		ps.block(liveblock.KindRead, f1)
		ps.block(liveblock.KindWrite, f1)
		ps.block(liveblock.KindWrite, f2)
		ps.block(liveblock.KindPath, f2)
		all := map[string]string{"f1_write": "EACCES", "f1_read": "EACCES", "f2_write": "EACCES", "f2_read": "EACCES"}
		aRes := ps.phase("go1", "A")
		planeProbeWants(t, "A (every block in force)", aRes, all)
		until := time.Now().Add(58 * time.Second)
		ps.unblock(liveblock.KindWrite, f1, until)
		ps.unblock(liveblock.KindWrite, f2, until)
		awaitGap(t, ps.dir, record.GapLiveUnblockHeld, 1, ps.ended)
		b := ps.phase("go2", "B")
		planeProbeWants(t, "B (the write blocks lifted, the others in force)", b, all)
		// What the kernel holds in the window, so a refusal's rule can be read against the row that made it: the ids are the live
		// blocks' (the ledger's rules name them by the same ids), and the instant is what the row refuses from.
		var from uint64
		for name, f := range map[string]string{"f1": f1, "f2": f2} {
			for _, r := range planeBlockRows(t, plane, func(r bpf.PlaneBlockRow) bool { return r.IIno == inoOf(t, f) && r.NameKey == 0 && r.IDWrite != 0 }) {
				t.Logf("the row of %s in the window: id_read %d id_write %d id_guard %d from_ns %d flags %#x self_q %#x beneath_q %#x",
					name, r.row.IDRead, r.row.IDWrite, r.row.IDGuard, r.row.FromNs, r.row.Flags, r.row.SelfQ, r.row.BeneathQ)
				if name == "f1" {
					from = r.row.FromNs
					if r.row.IDWrite != r.row.IDRead || r.row.IDWrite == 0 {
						t.Errorf("f1's row names id_write %d, want the read block's id %d (the block that holds the row in force)", r.row.IDWrite, r.row.IDRead)
					}
				}
				if name == "f2" && (r.row.IDWrite != r.row.IDRead || r.row.IDWrite != r.row.IDGuard) {
					t.Errorf("f2's row names ids read %d write %d guard %d, want the path block's id in every class", r.row.IDRead, r.row.IDWrite, r.row.IDGuard)
				}
			}
		}
		if from != 0 {
			t.Errorf("f1's row holds from_ns %d, want 0: the read block in force holds the one instant of the row", from)
		}
		// The window ends: wait past it and one poll.
		for time.Now().Before(until.Add(3 * time.Second)) {
			time.Sleep(200 * time.Millisecond)
		}
		cRes := ps.phase("go3", "C")
		planeProbeWants(t, "C (after the window)", cRes, all)
		evs := finishOrDump(t, ps)
		// The record the window is read from. The recorder stamps a kernel line a little after the probe's own clock says the call
		// ended (the guest's first run: phase A's write refusals, which rightly name the write blocks then in force, were stamped
		// 11 ms after phase A's last call), so lines are not placed by time against the probe's clocks but by their place in the
		// record: the window is what lies after the launcher's held line and before its first live-unblock-expired line, which
		// are seconds from phase A's and phase C's lines.
		ruleR1, ruleW1 := liveblock.Rule(liveblock.KindRead, f1), liveblock.Rule(liveblock.KindWrite, f1)
		ruleW2, ruleP2 := liveblock.Rule(liveblock.KindWrite, f2), liveblock.Rule(liveblock.KindPath, f2)
		var gaps strings.Builder
		removed, heldAt, expiredAt := -1, -1, len(evs)
		for i, e := range evs {
			if e.Kind != record.KindGap {
				continue
			}
			var g record.GapPayload
			if e.DecodePayload(&g) != nil {
				continue
			}
			fmt.Fprintf(&gaps, "  gap line %d: what %s why %s at %s: %s\n", i, g.What, g.Why, e.TS.UTC().Format(time.RFC3339Nano), g.Binary)
			switch {
			case g.Why == record.GapLiveBlockRemoved && g.LiveBlock != nil && g.LiveBlock.Value == f1:
				removed = i
			case g.Why == record.GapLiveUnblockHeld && strings.HasPrefix(g.Binary, f1+": "):
				heldAt = i
			case g.Why == record.GapLiveUnblockExpired && heldAt >= 0 && expiredAt == len(evs):
				expiredAt = i
			}
		}
		seen := map[string]bool{}
		var all2 strings.Builder
		for _, l := range planeRefusedLines(t, evs) {
			inWindow := heldAt >= 0 && l.idx > heldAt && l.idx < expiredAt
			fmt.Fprintf(&all2, "  refused line %d: path %s rule %s reason %s at %s (in the window %v)\n", l.idx, l.path, l.rule, l.reason, l.ts.UTC().Format(time.RFC3339Nano), inWindow)
			if !inWindow {
				continue
			}
			if l.rule == ruleW1 || l.rule == ruleW2 {
				t.Errorf("a refusal in the window names a block that was lifted: %+v; every line the record holds:\n%s%s", l, all2.String(), gaps.String())
			}
			seen[l.rule] = true
		}
		if !seen[ruleR1] || !seen[ruleP2] {
			t.Errorf("the refusals in the window (record lines %d to %d) name rules %v, want both the read block's %s (f1) and the path block's %s (f2); every line the record holds:\n%s%s",
				heldAt, expiredAt, seen, ruleR1, ruleP2, all2.String(), gaps.String())
		}
		t.Logf("the record's refused lines:\n%s%s", all2.String(), gaps.String())
		held := heldLines(t, evs)
		u := until.UTC().Format(time.RFC3339)
		wantHeld := f1 + ": the kernel keeps refusing writes on 1 of the block's objects until " + u + ": another block in force shares them"
		if len(held) != 1 || held[0] != wantHeld {
			t.Errorf("held lines %q, want exactly one, for f1's write block: %q; every line the record holds:\n%s", held, wantHeld, gaps.String())
		}
		if removed < 0 || heldAt < removed {
			t.Errorf("the held line (record line %d) does not follow f1's live-block-removed line (record line %d)", heldAt, removed)
		}
	})
}

// finishOrDump is ps.finish with a diagnosis when the run does not end: the state of every process whose command is tego or the
// probe's, Go's stacks of the launcher (SIGABRT, whose output goes to the run's stderr), the run's output, and the last 30
// lines of its record. A run that does not end is a fault of the test (a phase it never released) or of the product, and the
// log must say which.
func finishOrDump(t *testing.T, ps *pathScene) []*record.Event {
	t.Helper()
	select {
	case err := <-ps.ended:
		ps.ended <- err // finish reads it again
		return ps.finish()
	case <-time.After(75 * time.Second):
	}
	var b strings.Builder
	entries, _ := os.ReadDir("/proc")
	var launchers []int
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		comm, _ := os.ReadFile(filepath.Join("/proc", e.Name(), "comm"))
		name := strings.TrimSpace(string(comm))
		if name != "tego" && name != "python3" && name != "unshare" {
			continue
		}
		stat, _ := os.ReadFile(filepath.Join("/proc", e.Name(), "stat"))
		wchan, _ := os.ReadFile(filepath.Join("/proc", e.Name(), "wchan"))
		fmt.Fprintf(&b, "pid %d comm %s wchan %s stat %.80s\n", pid, name, strings.TrimSpace(string(wchan)), strings.TrimSpace(string(stat)))
		if name == "tego" {
			launchers = append(launchers, pid)
		}
	}
	for _, pid := range launchers {
		_ = unix.Kill(pid, unix.SIGABRT) // Go prints its stacks to the run's stderr
	}
	time.Sleep(3 * time.Second)
	raw, _ := os.ReadFile(filepath.Join(ps.dir, "events.jsonl"))
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) > 30 {
		lines = lines[len(lines)-30:]
	}
	t.Fatalf("tego run did not end 75 s after its last phase:\nprocesses:\n%s\nthe run's output:\n%s\nthe last %d lines of its record:\n%s",
		b.String(), ps.out.String(), len(lines), strings.Join(lines, "\n"))
	return nil
}
