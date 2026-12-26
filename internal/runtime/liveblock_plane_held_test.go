// SPDX-License-Identifier: AGPL-3.0-only

package runtime

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/bpf"
	"github.com/attention-span-ai/tego/internal/liveblock"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestBlockRowMergeIsPerClass: two rows meet class by class, each keeping the contributor in force sooner (the smaller
// instant) with its id, the first given on a tie, and a class only one of them holds is taken as it is. The instant the
// kernel's row takes is the earliest of the classes, and a class held longer than its own block asks is named by the
// block that holds the row in force. Literals worked out by hand.
func TestBlockRowMergeIsPerClass(t *testing.T) {
	// Block 1 (read, in force) and block 2 (write, lifted until instant 500) on one object, each with its guard.
	r1 := blockRow{read: 1, guard: 1, flags: 3}.withFrom(0)
	r2 := blockRow{write: 2, guard: 2, flags: 3}.withFrom(500)
	m := r1.merge(r2)
	want := blockRow{read: 1, write: 2, guard: 1, flags: 3, fromRead: 0, fromWrite: 500, fromGuard: 0}
	if m != want {
		t.Fatalf("merge = %+v, want %+v", m, want)
	}
	if got := r2.merge(r1); got != want {
		t.Errorf("merged the other way round: %+v, want %+v", got, want)
	}
	if c := m.collapse(); c != 0 {
		t.Errorf("collapse = %d, want 0 (the read block is in force)", c)
	}
	read, write, guard, from := m.forKernel()
	if read != 1 || write != 1 || guard != 1 || from != 0 {
		t.Errorf("forKernel = %d %d %d from %d, want every class named by block 1 (in force), from 0", read, write, guard, from)
	}
	// Two lifted blocks: 1 (read) until 300, 2 (write) until 500: the row comes back at 300, and the write class, held
	// from 300 to 500, is named by block 1.
	a := blockRow{read: 1, guard: 1, flags: 3}.withFrom(300)
	b := blockRow{write: 2, guard: 2, flags: 3}.withFrom(500)
	m = a.merge(b)
	if m.fromRead != 300 || m.fromWrite != 500 || m.fromGuard != 300 || m.guard != 1 || m.collapse() != 300 {
		t.Errorf("two lifted blocks: %+v, collapse %d, want read 300, write 500, guard 300 (block 1), collapse 300", m, m.collapse())
	}
	read, write, guard, from = m.forKernel()
	if read != 1 || write != 1 || guard != 1 || from != 300 {
		t.Errorf("forKernel = %d %d %d from %d, want 1 1 1 from 300", read, write, guard, from)
	}
	// A tie keeps the first given.
	if got := (blockRow{write: 7}.withFrom(40)).merge(blockRow{write: 9}.withFrom(40)); got.write != 7 {
		t.Errorf("a tie: write %d, want the first given, 7", got.write)
	}
	// A class without an id carries instant 0 and does not count towards the collapse.
	if got := (blockRow{write: 3}.withFrom(70)); got.fromRead != 0 || got.fromGuard != 0 || got.collapse() != 70 {
		t.Errorf("a write-only row: %+v, collapse %d, want 70", got, got.collapse())
	}
}

// TestBlockRowCollapseIsTheOneInstantMerge: whatever rows meet, in whatever order, the instant the kernel's row takes is
// the earliest instant of any contributor, which is what the one-instant merge gave before the instants were kept per
// class; and each class holds the id and instant of a contributor with the earliest instant for that class, the first
// given on a tie. A fixed seed set, the oracle written out here from the contributors alone.
func TestBlockRowCollapseIsTheOneInstantMerge(t *testing.T) {
	for seed := uint64(1); seed <= 500; seed++ {
		r := rand.New(rand.NewPCG(seed, 7))
		type contributor struct {
			row  blockRow
			from uint64
		}
		var cs []contributor
		for n := 1 + r.IntN(5); len(cs) < n; {
			row := blockRow{flags: uint8(r.IntN(4))}
			id := uint16(len(cs) + 1)
			// A block holds some of the three classes, at least one (a guard row holds only the guard).
			for row.read == 0 && row.write == 0 && row.guard == 0 {
				if r.IntN(2) == 0 {
					row.read = id
				}
				if r.IntN(2) == 0 {
					row.write = id
				}
				if r.IntN(2) == 0 {
					row.guard = id
				}
			}
			from := uint64(r.IntN(4)) * 100 // 0 (in force) or an instant
			cs = append(cs, contributor{row.withFrom(from), from})
		}
		var m blockRow
		for _, c := range cs {
			m = m.merge(c.row)
		}
		earliest := cs[0].from
		for _, c := range cs {
			earliest = min(earliest, c.from)
		}
		if got := m.collapse(); got != earliest {
			t.Fatalf("seed %d: collapse %d, want the earliest contributor's %d (%+v)", seed, got, earliest, cs)
		}
		for class, pick := range map[string]func(blockRow) (uint16, uint64){
			"read":  func(r blockRow) (uint16, uint64) { return r.read, r.fromRead },
			"write": func(r blockRow) (uint16, uint64) { return r.write, r.fromWrite },
			"guard": func(r blockRow) (uint16, uint64) { return r.guard, r.fromGuard },
		} {
			var wantID uint16
			var wantFrom uint64
			for _, c := range cs {
				if id, from := pick(c.row); id != 0 && (wantID == 0 || from < wantFrom) {
					wantID, wantFrom = id, from
				}
			}
			if id, from := pick(m); id != wantID || from != wantFrom {
				t.Fatalf("seed %d: class %s holds id %d from %d, want id %d from %d (%+v)", seed, class, id, from, wantID, wantFrom, cs)
			}
		}
	}
}

// TestPlaneBlocksRefusalNamesTheBlockInForce: a write block lifted for a while and a path block in force on one file, in
// either order of the overlay: the row's write class is the path block's (in force), so a write refused through the
// window carries the rule of the block in force, not the one the person lifted.
func TestPlaneBlocksRefusalNamesTheBlockInForce(t *testing.T) {
	x := newLiftFixture(t)
	write := liveblock.Entry{Kind: liveblock.KindWrite, Value: x.f}
	path := liveblock.Entry{Kind: liveblock.KindPath, Value: x.f}
	lifted, pins, _ := x.lift(write, 10*time.Minute)
	for _, order := range []string{"lifted first", "in force first"} {
		w := &fakeBlockWriter{}
		p := newPlaneBlocks(w, &liveRules{}, nil, 0, true, nil)
		before := []liveblock.Entry{write, path}
		during := []liveblock.Entry{lifted, path}
		if order == "in force first" {
			before, during = []liveblock.Entry{path, write}, []liveblock.Entry{path, lifted}
		}
		p.sync(before, nil, nil, nil, x.now)
		p.sync(during, nil, nil, pins, x.now)
		r := w.rows[statKey(t, x.f)]
		if r.From != 0 {
			t.Errorf("%s: row %+v holds from %d, want 0 (the path block is in force)", order, r, r.From)
		}
		if id := p.ids[path.Key()]; r.Write != id || r.Guard != id || r.Read != id {
			t.Errorf("%s: row %+v, want every class named by the path block in force (%d), never the lifted write block (%d)", order, r, id, p.ids[write.Key()])
		}
		if got := p.heldNow(); len(got) != 0 {
			t.Errorf("%s: held reports %+v, want none: the path block in force refuses what the lifted block's rows ask (the supervisor refuses too)", order, got)
		}
	}
}

// TestPlaneBlocksTwoLiftedBlocksOnAKeyComeBackAtTheEarlierInstant: a read block lifted until 5 minutes and a write block
// lifted until 10 on one file: the kernel's row comes back at the earlier instant, and the write block, whose writes the
// kernel refuses from minute 5 instead of 10, is reported held, another block that comes back sooner sharing them.
func TestPlaneBlocksTwoLiftedBlocksOnAKeyComeBackAtTheEarlierInstant(t *testing.T) {
	x := newLiftFixture(t)
	read := liveblock.Entry{Kind: liveblock.KindRead, Value: x.f}
	write := liveblock.Entry{Kind: liveblock.KindWrite, Value: x.f}
	lr, pr, pin5 := x.lift(read, 5*time.Minute)
	lw, pw, pin10 := x.lift(write, 10*time.Minute)
	pins := map[string]time.Duration{}
	for k, v := range pr {
		pins[k] = v
	}
	for k, v := range pw {
		pins[k] = v
	}
	w := &fakeBlockWriter{}
	p := newPlaneBlocks(w, &liveRules{}, nil, 0, true, nil)
	p.sync([]liveblock.Entry{read, write}, nil, nil, nil, x.now)
	p.sync([]liveblock.Entry{lr, lw}, nil, nil, pins, x.now)
	if r := w.rows[statKey(t, x.f)]; r.From != pin5 {
		t.Errorf("the shared row %+v holds from %d, want the earlier block's instant %d", r, r.From, pin5)
	}
	got := p.heldNow()
	if len(got) != 1 || got[0].key != write.Key() || got[0].classes != heldWrite || got[0].why != heldSooner ||
		got[0].deadlineKey != liveblock.DeadlineKey(write.Key(), lw.From) {
		t.Fatalf("held reports %+v, want one for the write block (writes held until its minute 10 instant %d)", got, pin10)
	}
	// The kernel lets writes pass until the read block's instant (12:05) and refuses them from then to the write block's own
	// limit (12:10): the line gives that interval, never "refusing" from now.
	want := x.f + ": the kernel keeps refusing writes on 1 of the block's objects from 2026-11-21T12:05:00Z until 2026-11-21T12:10:00Z: another block that comes back in force sooner shares them"
	if got[0].text() != want {
		t.Errorf("the held line says\n%q\nwant\n%q", got[0].text(), want)
	}
}

// TestPlaneBlocksHeldWhereTheClockIsNotMapped: with the launcher's offset to the kernel's clock not known, no instant
// reaches the kernel, so every unblock for a while is held whole, and its line says why.
func TestPlaneBlocksHeldWhereTheClockIsNotMapped(t *testing.T) {
	x := newLiftFixture(t)
	write := liveblock.Entry{Kind: liveblock.KindWrite, Value: x.f}
	lifted, pins, _ := x.lift(write, 10*time.Minute)
	w := &fakeBlockWriter{}
	p := newPlaneBlocks(w, &liveRules{}, nil, 3_600_000_000_000, false, nil)
	p.sync([]liveblock.Entry{lifted}, nil, nil, pins, x.now)
	for k, r := range w.rows {
		if r.From != 0 {
			t.Errorf("row %+v holds from %d, want 0: nothing is lifted in the kernel", k, r.From)
		}
	}
	got := p.heldNow()
	if len(got) != 1 || got[0].why != heldClock || got[0].classes != heldWrite|heldGuard {
		t.Fatalf("held reports %+v, want one, writes and moves, the clock", got)
	}
	// The block's objects: the file's row and the guard rows of every folder above it, each keyed once.
	want := x.f + ": the kernel keeps refusing writes and moves on " + itoa(got[0].objects) +
		" of the block's objects until 2026-11-21T12:10:00Z: this run's launcher cannot read its time namespace's boot offset"
	if got[0].text() != want || got[0].objects < 2 {
		t.Errorf("the held line says\n%q\nwant\n%q (at least 2 objects)", got[0].text(), want)
	}
	// Once the instant has passed the block is in force and nothing is held.
	after := liveblock.Clock{Wall: lifted.From.Add(time.Second), Boot: x.now.Boot + 11*time.Minute}
	p.sync([]liveblock.Entry{lifted}, nil, nil, pins, after)
	if got := p.heldNow(); len(got) != 0 {
		t.Errorf("after the instant: held reports %+v, want none", got)
	}
}

// TestPlaneBlocksNothingHeldAloneOrInForce: a lifted block alone on its objects is lifted whole, and blocks in force
// are never reported.
func TestPlaneBlocksNothingHeldAloneOrInForce(t *testing.T) {
	x := newLiftFixture(t)
	write := liveblock.Entry{Kind: liveblock.KindWrite, Value: x.f}
	lifted, pins, pin := x.lift(write, 10*time.Minute)
	w := &fakeBlockWriter{}
	p := newPlaneBlocks(w, &liveRules{}, nil, 0, true, nil)
	p.sync([]liveblock.Entry{write}, nil, nil, nil, x.now)
	p.sync([]liveblock.Entry{lifted}, nil, nil, pins, x.now)
	if got := p.heldNow(); len(got) != 0 {
		t.Errorf("held reports %+v, want none for a block lifted alone", got)
	}
	for k, r := range w.rows {
		if r.From != uint64(pin) {
			t.Errorf("row %+v holds from %d, want %d: the block alone is lifted whole", k, r.From, pin)
		}
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

// TestLiveUnblockHeldIsSaidOncePerLimitAfterTheRemoval: a read block in force and a write block on one file, the write
// block unblocked for a while: the launcher writes the change's live-block-removed line and then one gap
// live-unblock-held line with the text the kernel's one instant makes true, and no more for it however many polls follow.
// A new unblock (a new instant) of the block is a new limit and gets its own line. Where the plane's clock is not mapped
// the line says that instead. A block in force and a lifted block alone leave none.
func TestLiveUnblockHeldIsSaidOncePerLimitAfterTheRemoval(t *testing.T) {
	x := newLiftFixture(t)
	r := pauseRunner(t)
	w := &fakeBlockWriter{}
	p := newPlaneBlocks(w, &liveRules{}, nil, 0, true, nil)
	b := &liveBlocks{plane: p}
	ctx := context.Background()
	change := func(f func(*liveblock.Overlay) error) {
		t.Helper()
		updateOverlay(t, r.dir, string(r.id), f)
		r.pollLiveBlocks(ctx, b)
	}
	change(func(o *liveblock.Overlay) error {
		_, _, err := o.Add(liveblock.KindRead, x.f, "uid:1 pid:3 cli", time.Now())
		return err
	})
	change(func(o *liveblock.Overlay) error {
		_, _, err := o.Add(liveblock.KindWrite, x.f, "uid:1 pid:3 cli", time.Now())
		return err
	})
	until := time.Now().Add(10 * time.Minute).Truncate(time.Second)
	change(func(o *liveblock.Overlay) error {
		_, _, err := o.RemoveUntil(liveblock.KindWrite, x.f, "uid:1 pid:3 cli", time.Now(), until)
		return err
	})
	for range 3 {
		r.pollLiveBlocks(ctx, b)
	}
	later := until.Add(5 * time.Minute)
	change(func(o *liveblock.Overlay) error {
		_, _, err := o.RemoveUntil(liveblock.KindWrite, x.f, "uid:1 pid:3 cli", time.Now(), later)
		return err
	})
	var seq, held []string
	for _, g := range liveLinesAll(t, r) {
		seq = append(seq, g.Why)
		if g.Why == record.GapLiveUnblockHeld {
			if g.What != record.GapEnforce || g.LiveBlock != nil {
				t.Errorf("the held line is %+v, want what=enforce and no live_block", g)
			}
			held = append(held, g.Binary)
		}
	}
	wantSeq := []string{record.GapLiveBlockAdded, record.GapLiveBlockAdded, record.GapLiveBlockRemoved, record.GapLiveUnblockHeld,
		record.GapLiveBlockRemoved, record.GapLiveUnblockHeld}
	if !slices.Equal(seq, wantSeq) {
		t.Errorf("the lines are %v, want %v: the held line follows its change's removal, once per limit", seq, wantSeq)
	}
	text := func(u time.Time) string {
		return x.f + ": the kernel keeps refusing writes on 1 of the block's objects until " + u.UTC().Format(time.RFC3339) +
			": another block in force shares them"
	}
	if want := []string{text(until), text(later)}; !slices.Equal(held, want) {
		t.Errorf("the held lines are %q, want %q", held, want)
	}
}

// TestLiveUnblockHeldNamesTheClockWhereItIsNotMapped: a launcher whose offset to the kernel's boot clock is not known has
// every unblock for a while held, and its line says that.
func TestLiveUnblockHeldNamesTheClockWhereItIsNotMapped(t *testing.T) {
	x := newLiftFixture(t)
	r := pauseRunner(t)
	p := newPlaneBlocks(&fakeBlockWriter{}, &liveRules{}, nil, 0, false, nil)
	b := &liveBlocks{plane: p}
	ctx := context.Background()
	updateOverlay(t, r.dir, string(r.id), func(o *liveblock.Overlay) error {
		_, _, err := o.Add(liveblock.KindWrite, x.f, "uid:1 pid:3 cli", time.Now())
		return err
	})
	r.pollLiveBlocks(ctx, b)
	until := time.Now().Add(10 * time.Minute).Truncate(time.Second)
	updateOverlay(t, r.dir, string(r.id), func(o *liveblock.Overlay) error {
		_, _, err := o.RemoveUntil(liveblock.KindWrite, x.f, "uid:1 pid:3 cli", time.Now(), until)
		return err
	})
	r.pollLiveBlocks(ctx, b)
	r.pollLiveBlocks(ctx, b)
	var held []string
	for _, g := range liveLinesAll(t, r) {
		if g.Why == record.GapLiveUnblockHeld {
			held = append(held, g.Binary)
		}
	}
	if len(held) != 1 || !strings.HasPrefix(held[0], x.f+": the kernel keeps refusing writes and moves on ") ||
		!strings.HasSuffix(held[0], " of the block's objects until "+until.UTC().Format(time.RFC3339)+
			": this run's launcher cannot read its time namespace's boot offset") {
		t.Errorf("the held lines are %q, want one naming the time namespace's boot offset", held)
	}
}

// TestPlaneBlocksHeldWhenAClassIsRefusedWhole: a class the state refuses for the whole run (a walk that gave up on a
// link loop, a map that is full, the ids all given out) refuses every file, so a block lifted for a while is held on every
// file of the run, whatever its rows say, and the line says that. The cases: another block's loop, the
// lifted block's own loop, a full map, and no id left.
func TestPlaneBlocksHeldWhenAClassIsRefusedWhole(t *testing.T) {
	loops := func(t *testing.T, x liftFixture) {
		if err := os.Symlink("loop2", filepath.Join(x.root, "loop1")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("loop1", filepath.Join(x.root, "loop2")); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name string
		// setup prepares the fixture and the writer; entries gives the blocks (a is the one lifted; the rest stay in force).
		setup   func(t *testing.T, x liftFixture, w *fakeBlockWriter, p *planeBlocks)
		blocks  func(x liftFixture) (a liveblock.Entry, others []liveblock.Entry)
		whole   uint8
		scoped  bool // the line is the whole-class line (every file); false: the block's own objects as well
		wantTxt string
	}{
		{"another block's link loop", func(t *testing.T, x liftFixture, w *fakeBlockWriter, p *planeBlocks) { loops(t, x) },
			func(x liftFixture) (liveblock.Entry, []liveblock.Entry) {
				return liveblock.Entry{Kind: liveblock.KindWrite, Value: x.f},
					[]liveblock.Entry{{Kind: liveblock.KindWrite, Value: filepath.Join(x.root, "loop1", "x")}}
			}, heldWrite | heldGuard, true, "writes and moves"},
		{"the lifted block's own link loop", func(t *testing.T, x liftFixture, w *fakeBlockWriter, p *planeBlocks) { loops(t, x) },
			func(x liftFixture) (liveblock.Entry, []liveblock.Entry) {
				return liveblock.Entry{Kind: liveblock.KindWrite, Value: filepath.Join(x.root, "loop1", "x")}, nil
			}, heldWrite | heldGuard, true, "writes and moves"},
		{"a full map", func(t *testing.T, x liftFixture, w *fakeBlockWriter, p *planeBlocks) { w.full = true },
			func(x liftFixture) (liveblock.Entry, []liveblock.Entry) {
				return liveblock.Entry{Kind: liveblock.KindRead, Value: x.f}, nil
			}, heldRead | heldGuard, true, "reads and moves"},
		{"no id left", func(t *testing.T, x liftFixture, w *fakeBlockWriter, p *planeBlocks) { p.next = bpf.PlaneBlockIDMax },
			func(x liftFixture) (liveblock.Entry, []liveblock.Entry) {
				return liveblock.Entry{Kind: liveblock.KindWrite, Value: x.f}, nil
			}, heldWrite | heldGuard, true, "writes and moves"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newLiftFixture(t)
			w := &fakeBlockWriter{}
			p := newPlaneBlocks(w, &liveRules{}, nil, 0, true, nil)
			tc.setup(t, x, w, p)
			a, others := tc.blocks(x)
			lifted, pins, _ := x.lift(a, 10*time.Minute)
			p.sync(append([]liveblock.Entry{a}, others...), nil, nil, nil, x.now)
			p.sync(append([]liveblock.Entry{lifted}, others...), nil, nil, pins, x.now)
			if len(w.states) == 0 || w.states[len(w.states)-1].Over == 0 {
				t.Fatalf("the state %+v does not refuse a class whole: the case does not reach what it tests", w.states)
			}
			var whole *heldReport
			for _, h := range p.heldNow() {
				if h.why == heldWhole {
					whole = &h
				}
			}
			if whole == nil || whole.key != a.Key() || whole.classes != tc.whole {
				t.Fatalf("held reports %+v, want a whole-class one for %s with classes %b", p.heldNow(), a.Key(), tc.whole)
			}
			want := a.Value + ": the kernel keeps refusing " + tc.wantTxt + " on every file of the run until 2026-11-21T12:10:00Z: " +
				"a block of this run cannot be keyed whole, so the kernel refuses that class for the whole run"
			if whole.text() != want {
				t.Errorf("the line says\n%q\nwant\n%q", whole.text(), want)
			}
		})
	}
}

// TestPlaneBlocksHeldEndsWhenTheSharingBlockGoes: the hold a line says is ended by a line of its own when it stops before the
// limit does; a launcher that starts again reads the record and neither says it twice nor forgets to end it.
func TestLiveUnblockHeldEndsWithItsReason(t *testing.T) {
	x := newLiftFixture(t)
	r := pauseRunner(t)
	p := newPlaneBlocks(&fakeBlockWriter{}, &liveRules{}, nil, 0, true, nil)
	b := &liveBlocks{plane: p}
	ctx := context.Background()
	change := func(f func(*liveblock.Overlay) error) {
		t.Helper()
		updateOverlay(t, r.dir, string(r.id), f)
		r.pollLiveBlocks(ctx, b)
	}
	add := func(kind liveblock.Kind) {
		change(func(o *liveblock.Overlay) error {
			_, _, err := o.Add(kind, x.f, "uid:1 pid:3 cli", time.Now())
			return err
		})
	}
	until := time.Now().Add(10 * time.Minute).Truncate(time.Second)
	add(liveblock.KindWrite)
	change(func(o *liveblock.Overlay) error {
		_, _, err := o.RemoveUntil(liveblock.KindWrite, x.f, "uid:1 pid:3 cli", time.Now(), until)
		return err
	})
	r.pollLiveBlocks(ctx, b)
	if got := p.heldNow(); len(got) != 0 {
		t.Fatalf("a lifted block alone: held %+v", got)
	}
	add(liveblock.KindRead) // 12:01: a read block shares the file
	r.pollLiveBlocks(ctx, b)
	r.pollLiveBlocks(ctx, b)
	change(func(o *liveblock.Overlay) error { // 12:02: it goes
		_, _, err := o.Remove(liveblock.KindRead, x.f, "uid:1 pid:3 cli", time.Now())
		return err
	})
	r.pollLiveBlocks(ctx, b)
	r.pollLiveBlocks(ctx, b)
	var whys, texts []string
	for _, g := range liveLinesAll(t, r) {
		if g.Why == record.GapLiveUnblockHeld || g.Why == record.GapLiveUnblockHeldEnded {
			whys = append(whys, g.Why)
			texts = append(texts, g.Binary)
		}
	}
	if !slices.Equal(whys, []string{record.GapLiveUnblockHeld, record.GapLiveUnblockHeldEnded}) {
		t.Fatalf("the lines are %v, want one held line and one ended line", whys)
	}
	u := until.UTC().Format(time.RFC3339)
	if want := x.f + ": the kernel no longer keeps refusing writes on 1 of the block's objects before " + u + ": another block in force shares them"; texts[1] != want {
		t.Errorf("the ended line says\n%q\nwant\n%q", texts[1], want)
	}
	if h, ok := parseHeld(texts[0], false); !ok || h.value != x.f || h.classes != heldWrite || h.why != heldShared || !h.until.Equal(until) {
		t.Errorf("the held line reads back as %+v (%v)", h, ok)
	}
	if e, ok := parseHeld(texts[1], true); !ok || e.said() == "" {
		t.Errorf("the ended line does not read back: %+v %v", e, ok)
	}
}

// ledgerWithLines writes the gap lines (why, binary) as the run's ledger in dir, in the form a launcher's lines have.
func ledgerWithLines(t *testing.T, dir, run string, gaps [][2]string) {
	t.Helper()
	var b strings.Builder
	for i, g := range gaps {
		txt, err := json.Marshal(g[1])
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, `{"v":1,"seq":%d,"id":"%064x","prev":"%064x","ts":"%s","mono_ns":%d,"run":"%s","agent":"tester","pid":10,"tid":10,"cgroup":1,"kind":"gap","source":"supervisor",`+
			`"what":"enforce","why":%q,"binary":%s}`+"\n", i+1, i+2, i+1, time.Now().UTC().Format(time.RFC3339Nano), i+2, run, g[0], txt)
	}
	if err := os.WriteFile(filepath.Join(dir, "events.jsonl"), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestLiveUnblockHeldSurvivesALauncherRestart: a launcher that starts again (an adoption) reads the holds the record says
// from the record, not from its memory: a hold already said is not said again, and one that ended meanwhile is ended once.
func TestLiveUnblockHeldSurvivesALauncherRestart(t *testing.T) {
	x := newLiftFixture(t)
	until := time.Now().Add(10 * time.Minute).Truncate(time.Second)
	held := heldReport{value: x.f, until: until, classes: heldWrite, objects: 1, why: heldShared}
	run := func(t *testing.T, said [][2]string, shared bool) []string {
		r := pauseRunner(t)
		ledgerWithLines(t, r.dir, string(r.id), said)
		p := newPlaneBlocks(&fakeBlockWriter{}, &liveRules{}, nil, 0, true, nil)
		b := &liveBlocks{plane: p}
		ctx := context.Background()
		updateOverlay(t, r.dir, string(r.id), func(o *liveblock.Overlay) error {
			if shared {
				if _, _, err := o.Add(liveblock.KindRead, x.f, "uid:1 pid:3 cli", time.Now()); err != nil {
					return err
				}
			}
			if _, _, err := o.Add(liveblock.KindWrite, x.f, "uid:1 pid:3 cli", time.Now()); err != nil {
				return err
			}
			_, _, err := o.RemoveUntil(liveblock.KindWrite, x.f, "uid:1 pid:3 cli", time.Now(), until)
			return err
		})
		for range 3 {
			r.pollLiveBlocks(ctx, b)
		}
		var out []string
		for _, g := range liveLinesAll(t, r) {
			if g.Why == record.GapLiveUnblockHeld || g.Why == record.GapLiveUnblockHeldEnded {
				out = append(out, g.Why)
			}
		}
		return out
	}
	said := [][2]string{{record.GapLiveUnblockHeld, held.text()}}
	if got := run(t, said, true); len(got) != 0 {
		t.Errorf("the hold was already said and still stands: lines %v, want none", got)
	}
	if got := run(t, said, false); !slices.Equal(got, []string{record.GapLiveUnblockHeldEnded}) {
		t.Errorf("the hold was said and has ended: lines %v, want one ended line", got)
	}
	ended := [][2]string{{record.GapLiveUnblockHeld, held.text()}, {record.GapLiveUnblockHeldEnded, held.endedText(heldWrite)}}
	if got := run(t, ended, false); len(got) != 0 {
		t.Errorf("the hold was said and ended: lines %v, want none", got)
	}
	if got := run(t, ended, true); !slices.Equal(got, []string{record.GapLiveUnblockHeld}) {
		t.Errorf("the hold ended and came back: lines %v, want one held line", got)
	}
}
