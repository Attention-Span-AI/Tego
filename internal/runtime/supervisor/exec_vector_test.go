// SPDX-License-Identifier: AGPL-3.0-only

//go:build amd64 || arm64

package supervisor

import (
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/liveblock"
	"github.com/attention-span-ai/tego/pkg/policy/execmatch"
	"github.com/attention-span-ai/tego/pkg/policy/gate"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// coreFileForTest is GNU's single core-tools file, which runs the program its argv[0] names.
const coreFileForTest = "/nix/store/x-coreutils/bin/coreutils"

// coreLsPolicy is a contract of allow: [ls] whose ls is GNU's single core-tools file, which the table constrains to
// ls (ADR 0174 D18): the file's every other program is refused exec.args[<name>].
func coreLsPolicy(t *testing.T) *Policy {
	t.Helper()
	id := fakeID(coreFileForTest)
	held := execmatch.ID{Dev: id.dev, Ino: id.ino}
	prev := coreFile
	t.Cleanup(func() { coreFile = prev })
	coreFile = func(p string) (string, execmatch.ID, bool) { return "", held, p == coreFileForTest }
	pol := testPolicy(nil, nil, nil)
	pol.Rules = coreTable(held)
	pol.Rules.Record = agent.RecordFull
	pol.Rules.Exec = []agent.ExecRule{{Raw: "ls", Path: coreFileForTest, Source: agent.ExecSourceAllow, Verdict: agent.VerdictAllow}}
	return pol
}

// changingExec issues one execve of p whose argv[i] reads first as argv gives it, then as later (of the same length)
// once the loop's batched reads of the task's memory reach after: a second thread of the task rewriting the string
// while the exec waits. The strings sit back to back in one mapping, as the kernel lays out a new program's vector,
// so each read of them is one batched read.
func changingExec(l *Loop, f *fakeKernel, nr int32, p string, argv []string, i int, later string, after int) {
	const pathAddr, argvAddr, strAddr = 0x100000, 0x110000, 0x120000
	f.put(pathAddr, cstr(p))
	ptrs := make([]byte, 8*(len(argv)+1))
	var strs []byte
	at := 0
	for j, a := range argv {
		putU64(ptrs[j*8:], strAddr+uint64(len(strs)))
		if j == i {
			at = len(strs)
		}
		strs = append(strs, cstr(a)...)
	}
	f.put(argvAddr, ptrs)
	f.put(strAddr, strs)
	f.afterReadV = func(reads int) {
		if reads == after {
			f.mu.Lock()
			copy(strs[at:], later)
			f.mu.Unlock()
		}
	}
	l.handle(notifFor(nr, 42, pathAddr, argvAddr, 0))
}

// execContinued reports whether the last answer let the exec run.
func execContinued(t *testing.T, f *fakeKernel) bool {
	t.Helper()
	got, ok := f.lastResp()
	if !ok {
		t.Fatal("no response")
	}
	return got.Flags&unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE != 0
}

// TestExecDecidesOnOneVector (ADR 0048 (3), "One decision, one vector"): an exec whose argv differs between two of
// the supervisor's reads is refused args-raced, whichever way it differs and whether the run is pinned or not, so the
// name a command rule decides on and the vector the pin holds are one read's.
func TestExecDecidesOnOneVector(t *testing.T) {
	nr := nrFor(t, "execve")
	for _, tc := range []struct {
		about        string
		first, later string
		pinned       bool
		afterReadV   int
	}{
		{about: "an allowed name becomes a refused one, unpinned", first: "ls", later: "rm", afterReadV: 1},
		{about: "an allowed name becomes a refused one, pinned", first: "ls", later: "rm", afterReadV: 1, pinned: true},
		{about: "a refused name becomes an allowed one, unpinned", first: "rm", later: "ls", afterReadV: 1},
		{about: "a refused name becomes an allowed one, pinned", first: "rm", later: "ls", afterReadV: 1, pinned: true},
	} {
		t.Run(tc.about, func(t *testing.T) {
			f := newFake()
			pol := coreLsPolicy(t)
			var (
				l      *Loop
				sink   *testSink
				pinner *fakePinner
			)
			if tc.pinned {
				l, sink, pinner = pinnedLoop(t, f, pol)
			} else {
				l, sink = newTestLoop(t, f, pol)
			}
			changingExec(l, f, nr, coreFileForTest, []string{tc.first, "--version"}, 0, tc.later, tc.afterReadV)
			evs := sink.all()
			if execContinued(t, f) {
				held := "no pin"
				if pinner != nil && len(pinner.writes) == 1 {
					switch decodePin(pinner.writes[0].pin).MACCov {
					case covMAC(tc.later, "--version"):
						held = tc.later + " --version"
					case covMAC(tc.first, "--version"):
						held = tc.first + " --version"
					default:
						held = "another vector"
					}
				}
				line := "no line"
				if len(evs) == 1 {
					line = string(evs[0].Verdict) + " " + evs[0].Rule + " argv " + strings.Join(execPayloadOf(t, evs[0]).Argv, " ")
				}
				t.Fatalf("argv[0] %q became %q between two reads and the exec was continued: the pin holds %s, the line is %s", tc.first, tc.later, held, line)
			}
			if pinner != nil && len(pinner.writes) != 0 {
				t.Fatalf("a refused exec wrote %d pins", len(pinner.writes))
			}
			if len(evs) != 1 {
				t.Fatalf("%d lines, want the refusal's one", len(evs))
			}
			ev := evs[0]
			p := execPayloadOf(t, ev)
			if ev.Verdict != record.VerdictRefused || ev.Rule != ruleArgsRaced || ev.Reason != record.ReasonExecNotAllowed || p.CommandRule != "" || p.CommandList != "" {
				t.Fatalf("line %s %s %s command %q/%q, want refused %s exec-not-allowed with no command rule", ev.Verdict, ev.Rule, ev.Reason, p.CommandRule, p.CommandList, ruleArgsRaced)
			}
		})
	}
}

// TestExecDecidesOnOneVectorEveryReader: the other readers of one exec's vector are held to the same rule: a directly-run
// loader's program, which is read in stages of its own (loadedProgram), and a live command-word block whose prefix
// decision was not the whole vector. Each is refused args-raced, pinned or not, with no pin written.
func TestExecDecidesOnOneVectorEveryReader(t *testing.T) {
	nr := nrFor(t, "execve")
	const ld = "/lib64/ld-linux-x86-64.so.2"
	const ldFile = "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"
	many := []string{"git", "push"}
	for len(many) < cmdPrefixArgs+8 {
		many = append(many, "x")
	}
	for _, tc := range []struct {
		about string
		pol   func(t *testing.T) *Policy
		live  *liveblock.Set
		path  string
		argv  []string
		i     int
		later string
		after int
	}{
		{about: "a loader's program", pol: func(t *testing.T) *Policy { return withLoaders(commandPolicy(t, "deny: rm -r", "deny: ls -R"), ldFile) },
			path: ld, argv: []string{ld, "/work/q", "-r", "t"}, i: 1, later: "/work/x", after: 2},
		{about: "a live command-word block", pol: func(t *testing.T) *Policy { return commandPolicy(t, "allow: git push", "allow: git pull") },
			live: wordsSet(t, nil, "git push"), path: "/usr/bin/git", argv: many, i: 1, later: "pull", after: 2},
	} {
		for _, pinned := range []bool{false, true} {
			t.Run(tc.about+map[bool]string{false: ", unpinned", true: ", pinned"}[pinned], func(t *testing.T) {
				f := newFake()
				f.images = map[string]execImage{
					ld:             {id: fakeID(ldFile), linked: true, link: ldFile, here: true, head: elfHead(3, 1, 1)},
					"/work/q":      {id: fakeID("/usr/bin/ls"), linked: true, link: "/usr/bin/ls", here: true, head: []byte("\x7fELF")},
					"/work/x":      {id: fakeID("/usr/bin/rm"), linked: true, link: "/usr/bin/rm", here: true, head: []byte("\x7fELF")},
					"/usr/bin/git": {id: fakeID("/usr/bin/git"), linked: true, link: "/usr/bin/git", here: true, head: []byte("\x7fELF")},
				}
				f.stats[42] = procStat{ppid: 1, start: 777}
				pinner := &fakePinner{f: f}
				opts := Options{kernel: f, Workers: 1, LiveBlocks: func() *liveblock.Set { return tc.live }}
				if pinned {
					opts.ExecPinner, opts.ExecPinKey, opts.KernelExecHandoff = pinner, pinKeyForTest, func() bool { return true }
				}
				sink := &testSink{}
				l, err := New(testListener(), tc.pol(t), sink, opts)
				if err != nil {
					t.Fatal(err)
				}
				changingExec(l, f, nr, tc.path, tc.argv, tc.i, tc.later, tc.after)
				if execContinued(t, f) {
					t.Fatalf("argv[%d] %q became %q between two reads and the exec was continued (%d pins written)", tc.i, tc.argv[tc.i], tc.later, len(pinner.writes))
				}
				if len(pinner.writes) != 0 {
					t.Fatalf("a refused exec wrote %d pins", len(pinner.writes))
				}
				if ev := sink.one(t); ev.Verdict != record.VerdictRefused || ev.Rule != ruleArgsRaced {
					t.Fatalf("line %s %s, want refused %s", ev.Verdict, ev.Rule, ruleArgsRaced)
				}
			})
		}
	}
}

// TestExecDecidesOnOneVectorOfOneLength: a vector that only grows or shrinks between two reads (its NULL overwritten)
// differs as much as one whose strings change: under a command rule and an exec gate it is refused args-raced, pinned or
// not.
func TestExecDecidesOnOneVectorOfOneLength(t *testing.T) {
	nr := nrFor(t, "execve")
	for _, pinned := range []bool{false, true} {
		t.Run(map[bool]string{false: "unpinned", true: "pinned"}[pinned], func(t *testing.T) {
			f := newFake()
			pol := commandPolicy(t, "deny: git push --force")
			pol.Rules.Gate = testGate(t, gate.ExecMatches, "rm", 40)
			var (
				l      *Loop
				sink   *testSink
				pinner = &fakePinner{f: f}
			)
			if pinned {
				l, sink, pinner = pinnedLoop(t, f, pol)
			} else {
				l, sink = newTestLoop(t, f, pol)
			}
			const pathAddr, argvAddr, strAddr = 0x100000, 0x110000, 0x120000
			f.put(pathAddr, cstr("/usr/bin/git"))
			strs := []byte("git\x00push\x00--force\x00")
			ptrs := make([]byte, 8*4)
			putU64(ptrs[0:], strAddr)
			putU64(ptrs[8:], strAddr+4)
			f.put(argvAddr, ptrs)
			f.put(strAddr, strs)
			f.afterReadV = func(reads int) {
				if reads == 2 { // after the command rules' staged read: the vector grows by one element
					f.mu.Lock()
					putU64(ptrs[16:], strAddr+9)
					f.mu.Unlock()
				}
			}
			l.handle(notifFor(nr, 42, pathAddr, argvAddr, 0))
			if execContinued(t, f) {
				t.Fatalf("`git push` became `git push --force` between two reads and the exec was continued (%d pins written)", len(pinner.writes))
			}
			if len(pinner.writes) != 0 {
				t.Fatalf("a refused exec wrote %d pins", len(pinner.writes))
			}
			if ev := sink.one(t); ev.Verdict != record.VerdictRefused || ev.Rule != ruleArgsRaced {
				t.Fatalf("line %s %s, want refused %s", ev.Verdict, ev.Rule, ruleArgsRaced)
			}
		})
	}
}

// faultingExec issues one execve of p with argv laid out as changingExec lays it, whose pointer array stops being
// readable once the loop's batched reads reach after: memory the task unmapped while the exec waits.
func faultingExec(l *Loop, f *fakeKernel, nr int32, p string, argv []string, after int) {
	const pathAddr, argvAddr, strAddr = 0x100000, 0x110000, 0x120000
	f.put(pathAddr, cstr(p))
	ptrs := make([]byte, 8*(len(argv)+1))
	var strs []byte
	for j, a := range argv {
		putU64(ptrs[j*8:], strAddr+uint64(len(strs)))
		strs = append(strs, cstr(a)...)
	}
	f.put(argvAddr, ptrs)
	f.put(strAddr, strs)
	f.afterReadV = func(reads int) {
		if reads != after {
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		for i := range f.regions {
			if f.regions[i].addr == argvAddr {
				f.regions[i].addr = 0x7ff00000 // no read of the array finds it any more
			}
		}
	}
	l.handle(notifFor(nr, 42, pathAddr, argvAddr, 0))
}

// TestExecArgvFaultIsNoRace: a pointer array that a later read cannot read is a fault, not a vector that changed: the
// exec ends as an unreadable vector does, through the decision's staged read, the line's read and the exec gate's read,
// and its line says that its argv could not be read.
func TestExecArgvFaultIsNoRace(t *testing.T) {
	nr := nrFor(t, "execve")
	for _, tc := range []struct {
		about     string
		gate      bool
		path      string
		argv      []string
		continued bool
		verdict   record.Verdict
		rule      string
		truncated bool
	}{
		{about: "the staged read", path: "/usr/bin/git", argv: []string{"git", "push", "x"}, verdict: record.VerdictRefused, rule: ruleArgsUnreadable, truncated: true},
		{about: "the line's read", path: "/usr/bin/ls", argv: []string{"ls", "-l"}, continued: true, verdict: record.VerdictAllow, rule: ruleUnmatched},
		{about: "the exec gate's read", gate: true, path: "/usr/bin/ls", argv: []string{"ls", "-l"}, verdict: record.VerdictRefused, rule: "gate.unreadable"},
	} {
		t.Run(tc.about, func(t *testing.T) {
			f := newFake()
			pol := commandPolicy(t, "deny: git push")
			if tc.gate {
				pol.Rules.Gate = testGate(t, gate.ExecMatches, "rm", 40)
			}
			l, sink := newTestLoop(t, f, pol)
			faultingExec(l, f, nr, tc.path, tc.argv, 1)
			cont := execContinued(t, f)
			ev := sink.one(t)
			p := execPayloadOf(t, ev)
			if cont != tc.continued || ev.Verdict != tc.verdict || ev.Rule != tc.rule || len(p.Argv) != 0 || p.ArgvTruncated != tc.truncated {
				t.Fatalf("continued %v, line %s %s argv %q truncated %v: want continued %v, %s %s, no argv, truncated %v, as before reads were compared",
					cont, ev.Verdict, ev.Rule, p.Argv, p.ArgvTruncated, tc.continued, tc.verdict, tc.rule, tc.truncated)
			}
		})
	}
}

// TestExecPinHoldsWhatEveryDecisionRead: the pin holds every element any decision of the exec read, not only what the
// run's own command rules read. Under deny: [rm -r], which guards neither git nor a plain program mcpd, the run's rules
// read argv[0] alone; a live block on `git push --force` read `git push` whole, and the MCP relay gate read
// `mcpd --other` whole to judge it no declared server's start. Each pin covered argv[0] only, so the kernel held the start to its name and nothing the
// block or the gate decided on: `git push` could become `git push --force` after the last read. The pin now holds the
// longer read, complete.
func TestExecPinHoldsWhatEveryDecisionRead(t *testing.T) {
	nr := nrFor(t, "execve")
	const mcpd = "/usr/bin/mcpd"
	for _, tc := range []struct {
		about string
		pol   func(t *testing.T) *Policy
		opts  Options
		path  string
		argv  []string
	}{
		{about: "a live command-word block", pol: func(t *testing.T) *Policy { return commandPolicy(t, "deny: rm -r") },
			opts: Options{LiveBlocks: func() *liveblock.Set { return wordsSet(t, nil, "git push --force") }},
			path: "/usr/bin/git", argv: []string{"git", "push"}},
		{about: "the MCP relay gate", pol: func(t *testing.T) *Policy {
			pol := commandPolicy(t, "deny: rm -r")
			pol.Rules.Contract.MCP = []agent.MCPServer{{Name: "files", Command: []string{"mcpd", "--serve"}, Tools: &agent.MCPTools{}}}
			pol.Rules.Exec = []agent.ExecRule{{Raw: "mcpd", Path: mcpd, Basename: "mcpd", ByName: true, Source: "mcp:files", Verdict: agent.VerdictAllow}}
			return pol
		}, opts: Options{MCPRelayed: func(string, int, bool) bool { return false }}, path: mcpd, argv: []string{"mcpd", "--other"}},
	} {
		t.Run(tc.about, func(t *testing.T) {
			f := newFake()
			f.tgid[42] = 42
			f.stats[42] = procStat{ppid: 1, start: 777}
			f.images[tc.path] = fakeImage(tc.path)
			f.statIDs[tc.path] = fakeID(tc.path)
			pinner := &fakePinner{f: f}
			opts := tc.opts
			opts.kernel, opts.Workers, opts.ExecPinner, opts.ExecPinKey = f, 1, pinner, pinKeyForTest
			opts.KernelExecHandoff = func() bool { return true }
			l, err := New(testListener(), tc.pol(t), &testSink{}, opts)
			if err != nil {
				t.Fatal(err)
			}
			execAt(l, f, nr, 42, 0, tc.path, tc.argv...)
			if !execContinued(t, f) || len(pinner.writes) != 1 {
				t.Fatalf("continued %v, %d pins: want the start continued under one pin", execContinued(t, f), len(pinner.writes))
			}
			p := decodePin(pinner.writes[0].pin)
			if int(p.K) != len(tc.argv) || int(p.Argc) != len(tc.argv) || p.MACCov != covMAC(tc.argv...) {
				t.Fatalf("pin k %d argc %d: want the %d elements the decision read, complete", p.K, p.Argc, len(tc.argv))
			}
		})
	}
}

// TestExecMCPReadsAreOneVector: the MCP stage grant and the MCP relay gate each read the vector again, and are held to
// the same rule as the command rules: a vector that differs between those reads and the others is refused args-raced.
func TestExecMCPReadsAreOneVector(t *testing.T) {
	nr := nrFor(t, "execve")
	t.Run("the MCP stage grant", func(t *testing.T) {
		argv := []string{stageTestExe, "__mcp_server", "/usr/bin/python3", "python3", "/server.py"}
		f := newFake()
		rule := "exec.mcp-stage[" + stageTestExe + "]"
		l, sink := newTestLoopOpts(t, f, stagePolicy(t), Options{MCPStage: func(int, uint64, uint64, []string) string { return rule }})
		changingExec(l, f, nr, stageTestExe, argv, 4, "/evilxx.py", 2) // after the command rules' staged read
		if execContinued(t, f) {
			t.Fatal("the stage granted a vector that changed after the command rules read it, and the exec was continued")
		}
		if ev := sink.one(t); ev.Verdict != record.VerdictRefused || ev.Rule != ruleArgsRaced {
			t.Fatalf("line %s %s, want refused %s", ev.Verdict, ev.Rule, ruleArgsRaced)
		}
	})
	t.Run("the MCP relay gate", func(t *testing.T) {
		const py = "/usr/bin/python3"
		c := &agent.Contract{MCP: []agent.MCPServer{{Name: "files", Command: []string{"python3", "/opt/fake-mcp/server.py"}, Tools: &agent.MCPTools{}}}}
		pol := contractPolicy(c, nil, nil)
		pol.Rules.Exec = []agent.ExecRule{{Raw: "python3", Path: py, Basename: "python3", ByName: true, Source: "mcp:files", Verdict: agent.VerdictAllow}}
		f := newFake()
		f.tgid[42] = 40
		f.stats[40] = procStat{ppid: 7, start: 1234}
		f.images[py] = fakeImage(py)
		f.statIDs[py] = fakeID(py)
		const pathAddr, argvAddr, strAddr = 0x100000, 0x110000, 0x120000
		argv := []string{"python3", "/opt/fake-mcp/server.py"}
		ptrs := make([]byte, 8*(len(argv)+1))
		var strs []byte
		for j, a := range argv {
			putU64(ptrs[j*8:], strAddr+uint64(len(strs)))
			strs = append(strs, cstr(a)...)
		}
		f.put(pathAddr, cstr(py))
		f.put(argvAddr, ptrs)
		f.put(strAddr, strs)
		vouch := func(string, int, bool) bool {
			f.mu.Lock()
			copy(strs[len("python3")+1:], "/opt/fake-mcp/evil00.py") // after the gate's read, before the line's
			f.mu.Unlock()
			return true
		}
		l, sink := newTestLoopOpts(t, f, pol, Options{MCPRelayed: vouch})
		l.handle(notifFor(nr, 42, pathAddr, argvAddr, 0))
		if execContinued(t, f) {
			t.Fatal("the relay vouched for a vector that changed before the line read it, and the exec was continued")
		}
		evs := sink.all()
		if len(evs) != 1 || evs[0].Verdict != record.VerdictRefused || evs[0].Rule != ruleArgsRaced {
			t.Fatalf("lines %+v, want one refused %s", evs, ruleArgsRaced)
		}
	})
}
