// SPDX-License-Identifier: AGPL-3.0-only

package runtime

import (
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/bpf"
	"github.com/attention-span-ai/tego/internal/liveblock"
	"github.com/attention-span-ai/tego/internal/runtime/enforce"
)

// The differential oracle of the live blocks in the plane. Random scenarios on a
// temporary tree (a folder, two files, a link, a missing name) hold one to four path, read or write blocks, some of them
// unblocked for a while (lifted) until a virtual minute, and are asked at several virtual times. Two answers are
// compared for each action:
//
//   - the reference, liveblock.Set.MatchPath, which the supervisor tiers use (one window per block, so a block lifted
//     answers on its own instant, not the row's);
//   - the model, a Go mirror of the kernel's tego_block_step and name row (bpf/decide.bpf.c) over the rows planeBlocks
//     hands the plane's fill (the fake writer's), at the kernel's instant.
//
// The properties: P1, the model refuses whenever the reference does (never less, for a read, a write open, a create, an
// unlink and a rename); P2, on a read and a write open of an existing file the two agree, or the model refuses and the
// launcher reported the block held (a live-unblock-held line covers it); P3, a refusal's id names a block in force at
// that time, never one that is lifted. The reference is judged at a virtual time t by building its entries relative to
// the real clock (a limit still to come is U - t ahead of the real now, one that has come is behind it), which the
// supervisor's Set reads.

// The scenario's virtual clock: wall and CLOCK_BOOTTIME at t = 0.
var (
	oracleWall0 = time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	oracleBoot0 = 5000 * time.Second
)

// oracleBlock is one block of a scenario: its entry, and lift, the virtual minute its unblock for a while ends (0: it is
// never unblocked).
type oracleBlock struct {
	e    liveblock.Entry
	lift int
}

// The classes a hook asks (bpf enum tego_block_class).
const (
	oracleQRead   = 0x01
	oracleQWrite  = 0x02
	oracleQGuard  = 0x04
	oracleQCreate = 0x08
)

// oracleTree is the temporary tree: root/d/{a,b,l -> a} and the missing names root/d/m and root/d/n.
type oracleTree struct{ root, d, a, b, l, m, n, loop string }

func newOracleTree(t *testing.T) oracleTree {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	x := oracleTree{root: root, d: filepath.Join(root, "d")}
	x.a, x.b, x.l = filepath.Join(x.d, "a"), filepath.Join(x.d, "b"), filepath.Join(x.d, "l")
	x.m, x.n = filepath.Join(x.d, "m"), filepath.Join(x.d, "n")
	if err := os.Mkdir(x.d, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{x.a, x.b} {
		if err := os.WriteFile(f, []byte(f), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(x.a, x.l); err != nil {
		t.Fatal(err)
	}
	// A link loop: a block beneath it cannot be walked, which refuses its classes whole.
	x.loop = filepath.Join(root, "loop1", "x")
	if err := os.Symlink("loop2", filepath.Join(root, "loop1")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("loop1", filepath.Join(root, "loop2")); err != nil {
		t.Fatal(err)
	}
	return x
}

// scenario draws 1 to 4 blocks of the tree's names; each is lifted with probability 1/2, until a virtual minute of
// 10, 20 or 30.
func (x oracleTree) scenario(r *rand.Rand) []oracleBlock {
	values := []string{x.d, x.a, x.b, x.l, x.m}
	kinds := []liveblock.Kind{liveblock.KindPath, liveblock.KindRead, liveblock.KindWrite}
	var out []oracleBlock
	seen := map[string]bool{}
	for n := 1 + r.IntN(4); len(out) < n; {
		e := liveblock.Entry{Kind: kinds[r.IntN(len(kinds))], Value: values[r.IntN(len(values))]}
		if e.Value == x.l {
			e.Real = x.a // the path the block led to when it was written
		}
		if seen[e.Key()] {
			continue
		}
		seen[e.Key()] = true
		b := oracleBlock{e: e}
		if r.IntN(2) == 0 {
			b.lift = 10 * (1 + r.IntN(3))
		}
		out = append(out, b)
	}
	return out
}

// entriesAt is the scenario's entries as the launcher's overlay holds them at virtual minute t (lifted: false at t = -1,
// before any unblock), with each limit's pin in the virtual boot clock.
func oracleEntriesAt(blocks []oracleBlock, lifted bool) ([]liveblock.Entry, map[string]time.Duration) {
	var entries []liveblock.Entry
	pins := map[string]time.Duration{}
	for _, b := range blocks {
		e := b.e
		if lifted && b.lift > 0 {
			e.From = oracleWall0.Add(time.Duration(b.lift) * time.Minute)
			pins[liveblock.DeadlineKey(e.Key(), e.From)] = oracleBoot0 + time.Duration(b.lift)*time.Minute
		}
		entries = append(entries, e)
	}
	return entries, pins
}

// oracleReference is the supervisor's Set at virtual minute t: a block still lifted at t has its limit U - t ahead of the
// real clock, one that has come is behind it, so the Set (which reads the real clock) answers as at t.
func oracleReference(blocks []oracleBlock, t int) *liveblock.Set {
	real := liveblock.ReadClock()
	var entries []liveblock.Entry
	boot := map[string]time.Duration{}
	for _, b := range blocks {
		e := b.e
		if b.lift > 0 {
			ahead := time.Duration(b.lift-t) * time.Minute
			if b.lift <= t {
				ahead = -time.Minute
			}
			e.From = real.Wall.Add(ahead)
			boot[liveblock.DeadlineKey(e.Key(), e.From)] = real.Boot + ahead
		}
		entries = append(entries, e)
	}
	return liveblock.CompileEntries(entries, 1, liveblock.Resolved{Boot: boot})
}

// oracleInForce reports whether block b refuses at virtual minute t.
func oracleInForce(b oracleBlock, t int) bool { return b.lift == 0 || b.lift <= t }

// oracleRowMasks are the masks the kernel's fill derives (bpf/decide_fill.bpf.c): self_q and beneath_q.
func oracleRowMasks(f enforce.PlaneBlockFill) (self, beneath uint8) {
	var cls uint8
	if f.Read != 0 {
		cls |= oracleQRead
	}
	if f.Write != 0 {
		cls |= oracleQWrite
	}
	if f.Guard != 0 {
		self |= oracleQGuard
	}
	if f.Flags&bpf.PlaneBlockSelf != 0 {
		self |= cls
	}
	if f.Flags&bpf.PlaneBlockBeneath != 0 {
		beneath = cls
	}
	return self, beneath
}

// oraclePick is tego_block_pick: the id and class a hit of the classes hit names.
func oraclePick(hit uint8, f enforce.PlaneBlockFill) uint16 {
	switch {
	case hit&oracleQWrite != 0 && f.Write != 0:
		return f.Write
	case hit&oracleQGuard != 0 && f.Guard != 0:
		return f.Guard
	case f.Read != 0:
		return f.Read
	case f.Write != 0:
		return f.Write
	}
	return f.Guard
}

// oracleModel mirrors tego_block_decide over rows at the kernel's boot clock now: the walk from the object (step 0; a
// creation starts at its directory, step 1) to the root, each row hit when its mask for the level meets the classes
// asked and its instant has come; then, for a creation, the name row. It returns whether the kernel refuses and the id it
// names.
func oracleModel(t *testing.T, rows map[blockKey]enforce.PlaneBlockFill, st bpf.PlaneBlockState, now uint64, path string, exists bool, q uint8) (bool, uint16) {
	t.Helper()
	refused, id := oracleWalk(t, rows, now, path, exists, q)
	if refused {
		return true, id
	}
	// A class the state refuses whole, whatever the rows said (tego_block_decide's last lines).
	switch {
	case q&oracleQRead != 0 && st.Over&bpf.PlaneBlockRead != 0:
		return true, st.OverRead
	case q&(oracleQWrite|oracleQGuard|oracleQCreate) != 0 && st.Over&bpf.PlaneBlockWrite != 0:
		return true, st.OverWrite
	}
	return false, 0
}

// oracleWalk is the walk and the name row of tego_block_decide, without the overflow.
func oracleWalk(t *testing.T, rows map[blockKey]enforce.PlaneBlockFill, now uint64, path string, exists bool, q uint8) (bool, uint16) {
	t.Helper()
	if exists {
		for step, p := 0, path; ; step++ {
			if f, ok := rows[statKey(t, p)]; ok {
				self, beneath := oracleRowMasks(f)
				mask := beneath
				if step == 0 {
					mask = self
				}
				if hit := mask & q; hit != 0 && (f.From == 0 || now >= f.From) {
					return true, oraclePick(hit, f)
				}
			}
			if p == "/" {
				return false, 0
			}
			p = filepath.Dir(p)
		}
	}
	dir := filepath.Dir(path)
	for step, p := 1, dir; ; step++ {
		if f, ok := rows[statKey(t, p)]; ok {
			if _, beneath := oracleRowMasks(f); beneath&q != 0 && (f.From == 0 || now >= f.From) {
				return true, oraclePick(beneath&q, f)
			}
		}
		if p == "/" {
			break
		}
		p = filepath.Dir(p)
	}
	if q&oracleQCreate != 0 {
		if f, ok := rows[nameKey(t, dir, filepath.Base(path))]; ok {
			if self, _ := oracleRowMasks(f); self != 0 && (f.From == 0 || now >= f.From) {
				return true, oraclePick(oracleQWrite|oracleQGuard, f)
			}
		}
	}
	return false, 0
}

// oracleAction is one thing asked of the tree: its name, how the model and the reference answer it, and whether it is a
// read or write open of an existing file (P2's domain, with the class its held report covers).
type oracleAction struct {
	name string
	// model asks the kernel's mirror; ref asks the supervisor's Set.
	model func() (bool, uint16)
	ref   func(*liveblock.Set) bool
	open  uint8 // oracleQRead or oracleQWrite for a read or write open of an existing file; 0 for the others
	path  string
}

func (x oracleTree) actions(t *testing.T, rows map[blockKey]enforce.PlaneBlockFill, st bpf.PlaneBlockState, now uint64) []oracleAction {
	t.Helper()
	m := func(path string, exists bool, q uint8) func() (bool, uint16) {
		return func() (bool, uint16) { return oracleModel(t, rows, st, now, path, exists, q) }
	}
	var out []oracleAction
	for _, f := range []string{x.a, x.b} {
		out = append(out,
			oracleAction{name: "read " + f, model: m(f, true, oracleQRead), open: oracleQRead, path: f,
				ref: func(s *liveblock.Set) bool { _, ok := s.MatchPath(f, liveblock.AccessRead); return ok }},
			oracleAction{name: "write " + f, model: m(f, true, oracleQWrite), open: oracleQWrite, path: f,
				ref: func(s *liveblock.Set) bool { _, ok := s.MatchPath(f, liveblock.AccessWrite); return ok }},
			oracleAction{name: "unlink " + f, model: m(f, true, oracleQWrite|oracleQGuard),
				ref: func(s *liveblock.Set) bool { _, ok := s.MatchPath(f, liveblock.AccessWrite); return ok }})
	}
	for _, f := range []string{x.m, x.n} {
		out = append(out, oracleAction{name: "create " + f, model: m(f, false, oracleQWrite|oracleQCreate),
			ref: func(s *liveblock.Set) bool { _, ok := s.MatchPath(f, liveblock.AccessWrite); return ok }})
	}
	for _, mv := range [][2]string{{x.a, x.b}, {x.a, x.m}, {x.b, x.a}, {x.b, x.n}} {
		old, to := mv[0], mv[1]
		_, toExists := os.Lstat(to)
		out = append(out, oracleAction{name: "rename " + old + " to " + to,
			model: func() (bool, uint16) {
				if ref, id := oracleModel(t, rows, st, now, old, true, oracleQRead|oracleQWrite|oracleQGuard); ref {
					return true, id
				}
				return oracleModel(t, rows, st, now, to, toExists == nil, oracleQRead|oracleQWrite|oracleQGuard|oracleQCreate)
			},
			ref: func(s *liveblock.Set) bool {
				_, o := s.MatchPath(old, liveblock.AccessRead|liveblock.AccessWrite)
				_, n := s.MatchPath(to, liveblock.AccessRead|liveblock.AccessWrite)
				return o || n
			}})
	}
	return out
}

// oracleCovered reports whether a held report explains the model refusing an open of class q at path: a report of a block
// whose path holds path, for that class.
func oracleCovered(reports []heldReport, blocks []oracleBlock, path string, q uint8) bool {
	bit := heldRead
	if q == oracleQWrite {
		bit = heldWrite
	}
	for _, h := range reports {
		if h.classes&bit == 0 {
			continue
		}
		for _, b := range blocks {
			if b.e.Key() != h.key {
				continue
			}
			for _, v := range []string{b.e.Value, b.e.Real} {
				if v != "" && (v == path || len(path) > len(v) && path[:len(v)] == v && path[len(v)] == '/') {
					return true
				}
			}
		}
	}
	return false
}

// oracleOverCovers reports whether the state refuses the class of an open whole (a documented broader refusal, which a
// block in force may also cause: ADR 0124's item 5).
func oracleOverCovers(st bpf.PlaneBlockState, q uint8) bool {
	if q == oracleQRead {
		return st.Over&bpf.PlaneBlockRead != 0
	}
	return st.Over&bpf.PlaneBlockWrite != 0
}

// runOracleScenario runs one scenario at the virtual times 0 and, for each lift, minute lift + 1.
func runOracleScenario(t *testing.T, x oracleTree, r *rand.Rand) {
	t.Helper()
	blocks := x.scenario(r)
	// One scenario in three adds a class refused whole for the run: a block beneath a link loop (its walk gives up), a map
	// that is full (every row stays pending), or ids that run out (the last blocks get none).
	stress := r.IntN(6)
	if stress == 1 {
		e := liveblock.Entry{Kind: liveblock.KindWrite, Value: x.loop}
		b := oracleBlock{e: e}
		if r.IntN(2) == 0 {
			b.lift = 10 * (1 + r.IntN(3))
		}
		blocks = append(blocks, b)
	}
	desc := fmt.Sprint(stress, " stress, ", len(blocks), " blocks:")
	for _, b := range blocks {
		desc += fmt.Sprintf(" %s lift=%d", b.e.Rule(), b.lift)
	}
	w := &fakeBlockWriter{}
	p := newPlaneBlocks(w, &liveRules{}, nil, 0, true, nil)
	defer p.close()
	switch stress {
	case 2:
		w.full = true
	case 3:
		p.next = bpf.PlaneBlockIDMax - uint16(r.IntN(len(blocks)))
	}
	byID := func(id uint16) (oracleBlock, bool) {
		for _, b := range blocks {
			if p.ids[b.e.Key()] == id {
				return b, true
			}
		}
		return oracleBlock{}, false
	}
	clockAt := func(minute int) liveblock.Clock {
		d := time.Duration(minute) * time.Minute
		return liveblock.Clock{Wall: oracleWall0.Add(d), Boot: oracleBoot0 + d}
	}
	// Every block in force first, then the unblocks, as a run's overlay changes.
	inForce, _ := oracleEntriesAt(blocks, false)
	p.sync(inForce, nil, nil, nil, clockAt(0))
	times := []int{0}
	for _, b := range blocks {
		if b.lift > 0 {
			times = append(times, b.lift+1)
		}
	}
	entries, pins := oracleEntriesAt(blocks, true)
	for _, minute := range times {
		now := clockAt(minute)
		p.sync(entries, nil, nil, pins, now)
		ref := oracleReference(blocks, minute)
		reports := p.heldNow()
		st := w.states[len(w.states)-1]
		// P4: a class refused whole for the run is reported held for every block still lifted that asks it.
		for _, b := range blocks {
			if b.lift == 0 || b.lift <= minute {
				continue
			}
			var want uint8
			if st.Over&bpf.PlaneBlockRead != 0 && kindBits(b.e.Kind)&heldRead != 0 {
				want |= heldRead
			}
			if st.Over&bpf.PlaneBlockWrite != 0 {
				want |= kindBits(b.e.Kind)&heldWrite | heldGuard
			}
			var got uint8
			for _, h := range reports {
				if h.key == b.e.Key() && h.why == heldWhole {
					got |= h.classes
				}
			}
			if got != want {
				t.Errorf("P4: %s lifted at minute %d: reported refused whole for classes %b, the state (over %d) refuses %b (%s)", b.e.Rule(), minute, got, st.Over, want, desc)
			}
		}
		for _, a := range x.actions(t, w.rows, st, uint64(now.Boot)) {
			refused, id := a.model()
			asked := a.ref(ref)
			switch {
			case asked && !refused:
				t.Errorf("P1: %s at minute %d: the reference refuses and the model does not (%s)", a.name, minute, desc)
			case a.open != 0 && refused != asked && !(refused && (oracleCovered(reports, blocks, a.path, a.open) || oracleOverCovers(st, a.open))):
				t.Errorf("P2: %s at minute %d: model %v, reference %v, and no held report covers it (%s; reports %+v)",
					a.name, minute, refused, asked, desc, reports)
			}
			if refused && st.Over != 0 && (id == st.OverRead || id == st.OverWrite) {
				continue // refused whole: it names the block that could not be keyed, which P4 holds to its report
			}
			if refused {
				b, ok := byID(id)
				if !ok || !oracleInForce(b, minute) {
					t.Errorf("P3: %s at minute %d is refused by id %d, which is %+v, not a block in force (%s)", a.name, minute, id, b.e.Rule(), desc)
				}
			}
		}
	}
}

// oracleSeeds is the fixed set of seeds every run exercises.
const oracleSeeds = 400

// TestPlaneBlocksOracle runs the oracle over a fixed seed set: the kernel's mirror never refuses less than the
// supervisor's Set, agrees with it on an open of an existing file unless the launcher said the block is held, and names
// a block in force.
func TestPlaneBlocksOracle(t *testing.T) {
	x := newOracleTree(t)
	for seed := uint64(1); seed <= oracleSeeds; seed++ {
		runOracleScenario(t, x, rand.New(rand.NewPCG(seed, 0x706c616e65)))
		if t.Failed() {
			t.Fatalf("seed %d", seed)
		}
	}
}

// FuzzPlaneBlocksOracle is the same oracle over seeds the fuzzer picks.
func FuzzPlaneBlocksOracle(f *testing.F) {
	for _, s := range []uint64{1, 2, 3, 99, 4242} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, seed uint64) {
		runOracleScenario(t, newOracleTree(t), rand.New(rand.NewPCG(seed, 0x706c616e65)))
	})
}
