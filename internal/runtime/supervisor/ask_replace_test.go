// SPDX-License-Identifier: AGPL-3.0-only

//go:build amd64 || arm64

package supervisor

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/liveblock"
	"github.com/attention-span-ai/tego/internal/runtime/ask"
	"github.com/attention-span-ai/tego/pkg/policy/gate"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// replaceKernel makes the held changes and creates on the real files: one thread of this process stands in for every task,
// and the fake says which process a call is of.
type replaceKernel struct {
	*askReadKernel
	fail    error  // what a held change ends with, in place of being made
	onValid func() // runs at each check that a notification still stands
}

func (k *replaceKernel) PrepareAskMutation(q mutationQuery) (*heldMutation, error) {
	q.tid = k.tid
	return sysKernel{}.PrepareAskMutation(q)
}

func (k *replaceKernel) CompleteAskMutation(h *heldMutation) (bool, error) {
	if k.fail != nil {
		return false, k.fail
	}
	return sysKernel{}.CompleteAskMutation(h)
}

func (k *replaceKernel) CompleteAskOpen(id uint64, h *heldAskOpen, flags int, mode uint32, check func(int) error) (int, error) {
	if h.missing != "" {
		fd, err := unix.Openat(h.fd, h.missing, flags|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, mode)
		if err != nil {
			return -1, err
		}
		_ = unix.Close(fd) // the name is made; the fake delivers no descriptor
	}
	return k.askReadKernel.CompleteAskOpen(id, h, flags, mode, check)
}

func (k *replaceKernel) IDValid(id uint64) (bool, error) {
	if k.onValid != nil {
		k.onValid()
	}
	return k.askReadKernel.IDValid(id)
}

// The tasks of a replaceScene.
const (
	replacer      = 42 // the process that replaces a file
	replacerOther = 43 // another thread of it
	replacerChild = 50
)

// replaceScene is a run with one fs.ask scope and a person who says yes to everything.
type replaceScene struct {
	t           *testing.T
	x           *askReadFixture
	k           *replaceKernel
	l           *Loop
	sink        *testSink
	scope, file string // file lies in the scope's folder sub
	live        atomic.Pointer[liveblock.Set]

	mu    sync.Mutex
	asked []ask.Request
	calls uint64
}

func newReplaceScene(t *testing.T, rules func(*agent.RuleTable)) *replaceScene {
	t.Helper()
	x := newAskReadFixture(t)
	s := &replaceScene{t: t, x: x, k: &replaceKernel{askReadKernel: x.k}, sink: &testSink{}, scope: filepath.Join(x.dir, "held")}
	s.file = filepath.Join(s.scope, "sub", "config")
	s.ok(os.MkdirAll(filepath.Dir(s.file), 0o700))
	s.write(s.file)
	x.f.tgid[replacerOther] = replacer
	x.f.stats[replacer] = procStat{ppid: 1, start: 1000}
	x.f.stats[replacerChild] = procStat{ppid: replacer, start: 1000} // forked within the clock tick its parent began in
	x.pol.Rules.FSAsk = []agent.FSRule{{Path: s.scope, Resolved: s.scope, Kind: agent.FSAsk, Raw: s.scope}}
	if rules != nil {
		rules(x.pol.Rules)
	}
	l, err := New(testListener(), x.pol, s.sink, Options{kernel: s.k, LiveBlocks: s.live.Load, Ask: func(_ context.Context, req ask.Request) (ask.Decision, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.asked = append(s.asked, req)
		return ask.Decision{AskID: fmt.Sprintf("q-%d", len(s.asked)), Approved: true, By: "uid:1 pid:2", CoversCreate: req.CoversCreate}, nil
	}})
	s.ok(err)
	t.Cleanup(l.closeAskScopes)
	s.l = l
	return s
}

func (s *replaceScene) ok(err error) {
	s.t.Helper()
	if err != nil {
		s.t.Fatal(err)
	}
}

func (s *replaceScene) write(path string) {
	s.t.Helper()
	s.ok(os.WriteFile(path, []byte("original"), 0o600))
}

// call is one syscall of task tid, with each path in it put in the task's memory.
func (s *replaceScene) call(tid int, name string, args ...any) {
	s.t.Helper()
	n := notifFor(nrFor(s.t, name), tid)
	s.mu.Lock()
	s.calls++
	n.id = s.calls
	for i, a := range args {
		switch a := a.(type) {
		case string:
			s.x.addr += 0x2000
			n.args[i] = 0x10000 + s.x.addr
			s.x.f.put(n.args[i], cstr(a))
		case int:
			n.args[i] = uint64(a)
		case uint64:
			n.args[i] = a
		}
	}
	s.mu.Unlock()
	s.l.handle(n)
}

func (s *replaceScene) unlink(tid int, path string) {
	s.t.Helper()
	s.call(tid, "unlinkat", argCWD, path, 0)
}

func (s *replaceScene) rename(tid int, from, to string) {
	s.t.Helper()
	s.call(tid, "renameat2", argCWD, from, argCWD, to, 0)
}

func (s *replaceScene) create(tid int, path string) {
	s.t.Helper()
	s.call(tid, "openat", argCWD, path, unix.O_WRONLY|unix.O_CREAT|unix.O_TRUNC, 0o600)
}

// last is the last line, which must be a person's open of path naming the question askID.
func (s *replaceScene) last(path, askID string) {
	s.t.Helper()
	lines := s.sink.all()
	ev := lines[len(lines)-1]
	if ev.Verdict != record.VerdictAllow || ev.Authority != record.AuthorityHuman || askIDOf(s.t, ev) != askID || !strings.Contains(string(ev.Payload), `"path":"`+path+`"`) {
		s.t.Fatalf("line %+v %s: want a person's open of %s naming %s", ev, ev.Payload, path, askID)
	}
}

// TestAYesToARemovalCoversOneCreate: the answer that let a process remove a file, or move it to another name, completes that
// process's next create of the name with no second question, and the create's line names the question that covered it.
// Whatever happened to the process, the name, its folder, the rules or the blocks in between, the create is asked.
func TestAYesToARemovalCoversOneCreate(t *testing.T) {
	outside := func(s *replaceScene) { s.t.Helper(); s.ok(os.Remove(s.file)) }
	beside := func(s *replaceScene) string { return filepath.Join(filepath.Dir(s.file), "other") }
	for _, tc := range []struct {
		name    string
		between func(s *replaceScene)
		tid     int
		covered bool
	}{
		{name: "the same thread", tid: replacer, covered: true},
		{name: "another thread of the process", tid: replacerOther, covered: true},
		{name: "after another file was written", tid: replacer, covered: true, between: func(s *replaceScene) { s.create(replacer, beside(s)) }},
		{name: "a child", tid: replacerChild},
		{name: "a process that has the number of the one that ended", tid: replacer, between: func(s *replaceScene) {
			s.x.f.stats[replacer] = procStat{ppid: 1, start: 3000}
		}},
		{name: "a second time", tid: replacer, between: func(s *replaceScene) { s.create(replacer, s.file); outside(s) }},
		{name: "after a child made the name", tid: replacer, between: func(s *replaceScene) { s.create(replacerChild, s.file); outside(s) }},
		{name: "after another file was moved to the name", tid: replacer, between: func(s *replaceScene) {
			s.write(beside(s))
			s.rename(replacer, beside(s), s.file)
			outside(s)
		}},
		{name: "after the name was made outside the run", tid: replacer, between: func(s *replaceScene) { s.write(s.file) }},
		{name: "after a block that came and went", tid: replacer, between: func(s *replaceScene) {
			s.live.Store(liveBlockOf(liveblock.KindWrite, s.file))
			s.live.Store(new(liveblock.Set))
		}},
		{name: "after a change of the rules", tid: replacer, between: func(s *replaceScene) {
			later := *s.x.pol
			s.l.table.Store(compile(&later))
		}},
		{name: "in another folder at the place of the one shown", tid: replacer, between: func(s *replaceScene) {
			sub := filepath.Dir(s.file)
			s.ok(os.Rename(sub, sub+".old"))
			s.ok(os.Mkdir(sub, 0o700))
		}},
	} {
		for _, step := range []string{"removed", "moved"} {
			t.Run(tc.name+"/"+step, func(t *testing.T) {
				s := newReplaceScene(t, nil)
				if step == "removed" {
					s.unlink(replacer, s.file)
				} else {
					s.rename(replacer, s.file, s.file+"~")
				}
				if _, err := os.Lstat(s.file); err == nil || len(s.asked) != 1 || !s.asked[0].CoversCreate {
					t.Fatalf("the first step: %v, asked %+v", err, s.asked)
				}
				if tc.between != nil {
					tc.between(s)
				}
				before, askID := len(s.asked), "q-1"
				if !tc.covered {
					askID = fmt.Sprintf("q-%d", before+1)
				}
				s.create(tc.tid, s.file)
				if covered := len(s.asked) == before; covered != tc.covered {
					t.Fatalf("covered %v, want %v; asked %+v", covered, tc.covered, s.asked)
				}
				s.last(s.file, askID)
				if _, err := os.Lstat(s.file); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}

// TestALinkPutAtAFreedNameIsAskedAbout: a create that a symbolic link at the freed name leads elsewhere is of the name it
// ends at, which the person was not shown.
func TestALinkPutAtAFreedNameIsAskedAbout(t *testing.T) {
	for _, exists := range []bool{true, false} {
		t.Run("target exists "+strconv.FormatBool(exists), func(t *testing.T) {
			s := newReplaceScene(t, nil)
			target := filepath.Join(s.scope, "elsewhere")
			if exists {
				s.write(target)
			}
			s.unlink(replacer, s.file)
			s.ok(os.Symlink(target, s.file))
			s.create(replacer, s.file)
			if len(s.asked) != 2 || s.asked[1].Target != target {
				t.Fatalf("asked %+v, want a second question about %s", s.asked, target)
			}
		})
	}
}

// TestARemovalThatFailedCoversNothing: the yes was given and the removal failed, so nothing was freed and a later create of
// the name is a question of its own.
func TestARemovalThatFailedCoversNothing(t *testing.T) {
	s := newReplaceScene(t, nil)
	s.k.fail = unix.EACCES
	s.unlink(replacer, s.file)
	s.ok(os.Remove(s.file))
	s.create(replacer, s.file)
	if len(s.asked) != 2 {
		t.Fatalf("asked %+v, want two questions", s.asked)
	}
}

// TestACoveredCreateIsCheckedLikeAnApprovedOne: what refuses an open a person approved refuses a covered create too, with
// its ordinary reason and with nobody asked.
func TestACoveredCreateIsCheckedLikeAnApprovedOne(t *testing.T) {
	for _, tc := range []struct {
		name   string
		event  func(s *replaceScene)
		rule   func(s *replaceScene) string
		reason record.Reason
	}{
		{"a block lands",
			func(s *replaceScene) { s.live.Store(liveBlockOf(liveblock.KindWrite, s.scope)) },
			func(s *replaceScene) string { return liveblock.Rule(liveblock.KindWrite, s.scope) }, record.ReasonWriteOutsideContract},
		{"another folder takes the scope's place",
			func(s *replaceScene) {
				s.ok(os.Rename(s.scope, s.scope+".old"))
				s.ok(os.MkdirAll(filepath.Dir(s.file), 0o700))
			},
			func(s *replaceScene) string { return "fs.ask[" + s.scope + "]" }, record.ReasonAskUnavailable},
	} {
		for _, when := range []string{"before it", "while it is completed"} {
			t.Run(tc.name+" "+when, func(t *testing.T) {
				s := newReplaceScene(t, nil)
				s.unlink(replacer, s.file)
				if when == "before it" {
					tc.event(s)
				} else {
					checks := 0
					s.k.onValid = func() {
						if s.l.replaces.m.Len() > 0 {
							return // the permit is not taken yet
						}
						if checks++; checks == 2 { // the first check is the permit's own
							tc.event(s)
						}
					}
				}
				s.create(replacer, s.file)
				lines := s.sink.all()
				ev := lines[len(lines)-1]
				if len(s.asked) != 1 || ev.Verdict != record.VerdictRefused || ev.Rule != tc.rule(s) || ev.Reason != tc.reason {
					t.Fatalf("asked %d times, line %+v: want one question and a refusal under %s, %s", len(s.asked), ev, tc.rule(s), tc.reason)
				}
				for _, scope := range []string{s.scope, s.scope + ".old"} {
					if _, err := os.Lstat(filepath.Join(scope, "sub", "config")); err == nil {
						t.Fatal("the refused create was made")
					}
				}
			})
		}
	}
}

// TestARunKeepsItsLastReplacePermits: past the bound the oldest permit goes, so its create is asked and the others are not.
func TestARunKeepsItsLastReplacePermits(t *testing.T) {
	s := newReplaceScene(t, nil)
	name := func(i int) string { return filepath.Join(s.scope, strconv.Itoa(i)) }
	for i := range maxReplacePermits + 1 {
		s.write(name(i))
		s.unlink(replacer, name(i))
	}
	for i := range maxReplacePermits + 1 {
		before := len(s.asked)
		s.create(replacer, name(i))
		if covered := len(s.asked) == before; covered != (i > 0) {
			t.Fatalf("create %d covered %v", i, covered)
		}
	}
}

// TestTwoThreadsHaveOneReplacePermit: of two threads that write the freed name at once, one is covered.
func TestTwoThreadsHaveOneReplacePermit(t *testing.T) {
	s := newReplaceScene(t, nil)
	s.unlink(replacer, s.file)
	var wg sync.WaitGroup
	for _, tid := range []int{replacer, replacerOther} {
		wg.Go(func() { s.create(tid, s.file) })
	}
	wg.Wait()
	if len(s.asked) != 2 {
		t.Fatalf("asked %d times, want the removal and one of the two creates", len(s.asked))
	}
}

// TestAScoredStepOfAReplacementIsAskedByItself: a question carries the gate's score of one act, so a scored removal covers
// no create, and a create the gate scores is asked with its score though the removal was not scored.
func TestAScoredStepOfAReplacementIsAskedByItself(t *testing.T) {
	for _, tc := range []struct {
		name          string
		predicate     gate.Predicate
		arg           string
		flags         int
		removalScored bool
	}{
		{"both scored", gate.WriteOutsideWorktree, "", unix.O_WRONLY, true},
		{"the create scored", gate.ReadMatches, "config", unix.O_RDWR, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newReplaceScene(t, func(r *agent.RuleTable) {
				r.Workdir = "/elsewhere"
				r.Gate = testGate(t, tc.predicate, tc.arg, 60)
			})
			s.unlink(replacer, s.file)
			s.call(replacer, "openat", argCWD, s.file, tc.flags|unix.O_CREAT, 0o600)
			if len(s.asked) != 2 || s.asked[1].Score == nil {
				t.Fatalf("asked %+v, want a second question with its score", s.asked)
			}
			if first := s.asked[0]; first.CoversCreate == tc.removalScored || (first.Score != nil) != tc.removalScored {
				t.Fatalf("the removal was asked as %+v", first)
			}
		})
	}
}

// TestACoveredCreateUnderRecordOff: with the record off the question and its answer are the whole account of a covered create,
// as they are of an approved one.
func TestACoveredCreateUnderRecordOff(t *testing.T) {
	s := newReplaceScene(t, func(r *agent.RuleTable) { r.Record = agent.RecordOff })
	s.unlink(replacer, s.file)
	s.create(replacer, s.file)
	if _, err := os.Lstat(s.file); err != nil || len(s.asked) != 1 || len(s.sink.all()) != 0 {
		t.Fatalf("file %v, asked %d times, lines %+v: want the file, one question and no line", err, len(s.asked), s.sink.all())
	}
}

// TestWhatAHeldChangeCovers: only a removal of a regular file, or its move to another name, is asked as one that covers the
// create. A finished temporary file put in its place leaves no name to write anew.
func TestWhatAHeldChangeCovers(t *testing.T) {
	file := func(p string) error { return os.WriteFile(p, nil, 0o600) }
	folder := func(p string) error { return os.Mkdir(p, 0o700) }
	link := func(p string) error { return os.Symlink("target", p) }
	special := func(mode uint32) func(string) error {
		return func(p string) error { return unix.Mknod(p, mode|0o600, 0) }
	}
	for _, tc := range []struct {
		name string
		make func(string) error
		from string
		to   string // "" removes from
		want bool
	}{
		{"a file", file, "f", "", true},
		{"a link", link, "f", "", false},
		{"a named pipe", special(unix.S_IFIFO), "f", "", false},
		{"a socket", special(unix.S_IFSOCK), "f", "", false},
		{"a file moved", file, "f", "f.orig", true},
		{"a file moved to a hidden name", file, "f", ".f.swp", true},
		{"a link moved", link, "f", "f.orig", false},
		{"a folder moved", folder, "f", "f.orig", false},
		{"a temporary file put in place", file, "f.tmp.12", "f", false},
		{"a hidden temporary file put in place", file, ".f.Ab1", "f", false},
		{"a lock file put in place", file, "f.lock", "f", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newReplaceScene(t, nil)
			from := filepath.Join(s.scope, tc.from)
			s.ok(tc.make(from))
			if tc.to == "" {
				s.unlink(replacer, from)
			} else {
				s.rename(replacer, from, filepath.Join(s.scope, tc.to))
			}
			if len(s.asked) != 1 || s.asked[0].CoversCreate != tc.want {
				t.Fatalf("asked %+v, want one question that covers the create %v", s.asked, tc.want)
			}
		})
	}
	t.Run("a folder", func(t *testing.T) {
		s := newReplaceScene(t, nil)
		dir := filepath.Join(s.scope, "d")
		s.ok(folder(dir))
		s.call(replacer, "unlinkat", argCWD, dir, unix.AT_REMOVEDIR)
		if len(s.asked) != 1 || s.asked[0].CoversCreate {
			t.Fatalf("asked %+v", s.asked)
		}
	})
	t.Run("two files exchanged", func(t *testing.T) {
		s := newReplaceScene(t, nil)
		other := filepath.Join(s.scope, "other")
		s.write(other)
		s.call(replacer, "renameat2", argCWD, s.file, argCWD, other, unix.RENAME_EXCHANGE)
		if len(s.asked) != 1 || s.asked[0].CoversCreate {
			t.Fatalf("asked %+v", s.asked)
		}
	})
}
