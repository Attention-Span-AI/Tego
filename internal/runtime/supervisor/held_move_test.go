// SPDX-License-Identifier: AGPL-3.0-only

//go:build amd64 || arm64

package supervisor

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/policy/decide"
	"github.com/attention-span-ai/tego/internal/testutil/contracttest"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// heldMoveContract is a project the agent may write all of at tier landlock, with a secrets folder and a key pattern
// of a person's beside the built-in .env entries; the %READS% line is fs.reads.
const heldMoveContract = `version: 0
name: fixture
command: [fixture]
tier: landlock
capture: off
fs:
  write: [work]
  deny_read: [work/secrets/, "work/cfg/*.pem"]
%READS%
net: {}
`

func heldMoveTree() contracttest.Tree {
	return contracttest.Tree{"work/.env": "K=1", "work/.env.old": "K=0", "work/.env.example": "K=", "work/notes.txt": "n",
		"work/sub/": "", "work/stage/": "", "work/node_modules/p/": "", "work/apps/web/.env": "K=2", "work/apps/api/main.go": "m",
		"work/secrets/a": "s", "work/secrets/deep/b": "s", "work/cfg/key.pem": "k", "work/cfg/app.toml": "c", "elsewhere/": ""}
}

// TestAHiddenFileKeepsItsName is ADR 0069's amendment of 2026-12-25 (supervisor R15d): at tier landlock, in a run that
// holds its reads, a rename or a hard link that would give a file the run may not read a name its rules do not refuse
// is refused, by the rule that hides the file, so the next run of the same rules cannot read it there. A move between
// two refused names, onto a refused name, and of a folder whose files stay covered is continued. Evaluate and the
// Evaluator say what the loop answers.
func TestAHiddenFileKeepsItsName(t *testing.T) {
	const swap = unix.RENAME_EXCHANGE
	for _, tc := range []struct {
		name     string
		link     bool
		from, to string
		flags    uint64
		rule     string // what the refusal's rule holds, "" for a continued move
	}{
		{name: "a .env to a plain name", from: ".env", to: "notes2.txt", rule: "/.env]"},
		{name: "without replacing", from: ".env", to: "notes2.txt", flags: unix.RENAME_NOREPLACE, rule: "/.env]"},
		{name: "a .env that appeared since the start", from: "sub/.env.local", to: "sub/x", rule: "/**/.env.*]"},
		{name: "a .env into a dependency folder", from: ".env", to: "node_modules/.env", rule: "/.env]"},
		{name: "a .env to the example's name", from: ".env", to: ".env.example", rule: "/.env]"},
		{name: "a .env out of the write entry", from: ".env", to: "../elsewhere/x", rule: "/.env]"},
		{name: "a .env to another refused name", from: ".env", to: ".env.local"},
		{name: "a .env to a folder where the name is refused", from: ".env", to: "sub/.env"},
		{name: "a plain file onto a refused name", from: "notes.txt", to: ".env"},
		{name: "a plain file", from: "notes.txt", to: "other.txt"},
		{name: "the example file", from: ".env.example", to: "x"},
		{name: "an exchange, the refused file first", from: ".env", to: "notes.txt", flags: swap, rule: "/.env]"},
		{name: "an exchange, the refused file second", from: "notes.txt", to: ".env", flags: swap, rule: "/.env]"},
		{name: "an exchange of two refused files", from: ".env", to: ".env.old", flags: swap},
		{name: "a link to a .env", link: true, from: ".env", to: "x", rule: "/.env]"},
		{name: "a link to a .env at a refused name", link: true, from: ".env", to: "sub/.env.bak"},
		{name: "a link to a plain file", link: true, from: "notes.txt", to: "x"},
		{name: "a file out of a refused folder", from: "secrets/a", to: "a", rule: "work/secrets/]"},
		{name: "a file within a refused folder", from: "secrets/a", to: "secrets/c"},
		{name: "a file a pattern names", from: "cfg/key.pem", to: "cfg/key.txt", rule: "*.pem]"},
		{name: "a file a pattern names, to a name it names", from: "cfg/key.pem", to: "cfg/new.pem"},
		{name: "a refused folder", from: "secrets", to: "open", rule: "work/secrets/]"},
		{name: "a folder out of a refused one", from: "secrets/deep", to: "deep", rule: "work/secrets/]"},
		{name: "a folder above a person's entry", from: "cfg", to: "conf", rule: "*.pem]"},
		{name: "a folder with a .env, within the project", from: "apps/web", to: "apps/site"},
		{name: "a folder with a .env, into a dependency folder", from: "apps/web", to: "node_modules/web", rule: "/**/.env"},
		{name: "a folder with a .env, to a dependency folder's name", from: "apps/web", to: "target", rule: "/**/.env"},
		{name: "a folder with a .env, into a refused folder", from: "apps/web", to: "secrets/web"},
		{name: "a folder with no refused file, into a dependency folder", from: "apps/api", to: "node_modules/api"},
		{name: "an empty folder to a dependency folder's name", from: "stage", to: "target"},
		{name: "an exchange of folders", from: "apps/api", to: "cfg", flags: swap, rule: "*.pem]"},
	} {
		for _, reads := range []agent.ReadsMode{agent.ReadsAuto, agent.ReadsDirect} {
			t.Run(tc.name+", reads "+string(reads), func(t *testing.T) {
				fx := contracttest.Build(t, strings.Replace(heldMoveContract, "%READS%", "  reads: "+string(reads), 1), heldMoveTree())
				work := filepath.Join(fx.Rules.FS[0].Path, "")
				if real, err := filepath.EvalSymlinks(fx.Path("work")); err == nil {
					work = real
				}
				from, to := filepath.Join(work, tc.from), filepath.Join(work, tc.to)
				wantRule := tc.rule
				if reads == agent.ReadsDirect {
					wantRule = ""
				}
				ev, refused := heldMoveAnswer(t, fx, tc.link, from, to, tc.flags)
				if tc.to == "../elsewhere/x" && reads == agent.ReadsDirect {
					refused = false // the kernel's own refusal of a name outside the write entry, continued by the loop
				}
				if refused != (wantRule != "") || (refused && !strings.Contains(ev.Rule, wantRule)) {
					t.Fatalf("refused=%v by %q (%s), want the rule %q", refused, ev.Rule, ev.Reason, wantRule)
				}
				if tc.flags&swap != 0 {
					return // Evaluate has no exchange: it is two renames, each asked above
				}
				a := agent.Action{Kind: agent.ActionFSRename, Path: from, DestPath: to}
				if tc.link {
					a.Kind = agent.ActionFSLink
				}
				if st, err := os.Lstat(from); err == nil {
					a.Dir = st.IsDir()
				}
				for who, got := range map[string]agent.EvalResult{"Evaluate": decide.Evaluate(fx.Rules, a, backend.TierLandlock),
					"Evaluator": decide.NewEvaluator(fx.Rules).Evaluate(a, backend.TierLandlock)} {
					// An allowed move's rule is each one's own choice of entry, as it was before this refusal.
					if string(got.Verdict) != string(ev.Verdict) || got.Reason != ev.Reason || (refused && got.Rule != ev.Rule) {
						t.Errorf("%s says %s %s %s, the loop recorded %s %s %s", who, got.Verdict, got.Rule, got.Reason, ev.Verdict, ev.Rule, ev.Reason)
					}
				}
			})
		}
	}
}

// heldMoveAnswer drives one rename or hard link through a loop deciding by fx's rules, its walks the real kernel's,
// and returns the line and whether the loop refused the syscall itself.
func heldMoveAnswer(t *testing.T, fx *contracttest.Fixture, link bool, from, to string, flags uint64) (*record.Event, bool) {
	t.Helper()
	f := newFake()
	f.realWalks = true
	f.put(mutatedAddr, cstr(from))
	f.put(otherAddr, cstr(to))
	fx.Rules.Record = agent.RecordFull
	l, sink := fallbackLoop(t, f, fx)
	syscall := "renameat2"
	if link {
		syscall = "linkat"
	}
	l.handle(notifFor(nrFor(t, syscall), 42, argCWD, mutatedAddr, argCWD, otherAddr, flags))
	response, _ := f.lastResp()
	return sink.one(t), response.Flags&unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE == 0
}

// TestAHiddenFileKeepsItsNameBySpelling: the refusal is asked where the task's lookup lands too, so a folder reached
// through a link or a "..", and an open descriptor's /proc name followed by linkat, change nothing.
func TestAHiddenFileKeepsItsNameBySpelling(t *testing.T) {
	fx := contracttest.Build(t, strings.Replace(heldMoveContract, "%READS%", "  reads: auto", 1), heldMoveTree())
	work := fx.Path("work")
	if err := os.Symlink("secrets", filepath.Join(work, "lk")); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(filepath.Join(work, ".env"), unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	for _, tc := range []struct {
		name     string
		link     bool
		from, to string
		flags    uint64
		refused  bool
	}{
		{"a folder reached through a link", false, work + "/lk/a", work + "/a", 0, true},
		{"a new name reached through a link", false, work + "/.env", work + "/lk/x", 0, false},
		{"a .. in the old name", false, work + "/sub/../.env", work + "/x", 0, true},
		{"a .. in the new name", false, work + "/.env", work + "/node_modules/../.env.local", 0, false},
		{"a descriptor's name, followed", true, "/proc/" + strconv.Itoa(os.Getpid()) + "/fd/" + strconv.Itoa(fd), work + "/x", unix.AT_SYMLINK_FOLLOW, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if ev, refused := heldMoveAnswer(t, fx, tc.link, tc.from, tc.to, tc.flags); refused != tc.refused {
				t.Fatalf("refused=%v (%s %s %s), want %v", refused, ev.Verdict, ev.Rule, ev.Reason, tc.refused)
			}
		})
	}
}

// TestAHiddenFileMoveFailsClosed: an old name whose walk failed in this process may be a refused file's, so the move is
// refused path-unreliable (R5); a failed stat of what moves is asked as a file and as a folder; and an observe run,
// which refuses nothing, continues the move.
func TestAHiddenFileMoveFailsClosed(t *testing.T) {
	fx := contracttest.Build(t, strings.Replace(heldMoveContract, "%READS%", "  reads: auto", 1), heldMoveTree())
	from := fx.Path("work/apps/web")
	for _, tc := range []struct {
		name  string
		setup func(f *fakeKernel)
		to    string
		rule  string
	}{
		{"the walk failed", func(f *fakeKernel) { f.fsTargetErrs = map[string]error{from: unix.EMFILE} }, "work/y", rulePathUnreliable},
		{"the stat failed", func(f *fakeKernel) { f.finalDirErrs = map[string]error{from: unix.EIO} }, "work/node_modules/web", "/**/.env"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake()
			tc.setup(f)
			f.put(mutatedAddr, cstr(from))
			f.put(otherAddr, cstr(fx.Path(tc.to)))
			// Without its deny_write targets, whose own check fails the same walk closed first.
			fx.Rules.DenyWrite, fx.Rules.GitDirs, fx.Rules.Builtins = nil, nil, nil
			l, sink := fallbackLoop(t, f, fx)
			l.handle(notifFor(nrFor(t, "renameat2"), 42, argCWD, mutatedAddr, argCWD, otherAddr, 0))
			response, _ := f.lastResp()
			if ev := sink.one(t); response.Flags&unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE != 0 || !strings.Contains(ev.Rule, tc.rule) {
				t.Fatalf("response %+v, line %s %s; want it refused by %q", response, ev.Verdict, ev.Rule, tc.rule)
			}
		})
	}
	t.Run("an observe run", func(t *testing.T) {
		f := newFake()
		f.put(mutatedAddr, cstr(fx.Path("work/.env")))
		f.put(otherAddr, cstr(fx.Path("work/x")))
		pol := testPolicy(nil, nil, nil)
		pol.Rules, pol.Observe = fx.Rules, true
		l, _ := newTestLoop(t, f, pol)
		l.handle(notifFor(nrFor(t, "renameat2"), 42, argCWD, mutatedAddr, argCWD, otherAddr, 0))
		if response, _ := f.lastResp(); response.Flags&unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE == 0 {
			t.Fatalf("an observe run refused the move: %+v", response)
		}
	})
}

// TestAHiddenFileMoveOnPinnedEnds: a move a person could approve (fs.ask) is asked again on the ends it pinned, so an
// approval cannot give a refused file a name nothing refuses, in either direction of an exchange.
func TestAHiddenFileMoveOnPinnedEnds(t *testing.T) {
	fx := contracttest.Build(t, strings.Replace(heldMoveContract, "%READS%", "  reads: auto", 1), heldMoveTree())
	l, _ := fallbackLoop(t, newFake(), fx)
	end := func(p string, dir bool) mutationEnd {
		return mutationEnd{dirPath: filepath.Dir(fx.Path(p)), leaf: filepath.Base(p), present: true, leafDir: dir}
	}
	for _, tc := range []struct {
		name     string
		op       string
		from, to mutationEnd
		flags    int
		refused  bool
	}{
		{"a rename", record.FSRename, end("work/.env", false), end("work/x", false), 0, true},
		{"a link", record.FSLink, end("work/.env", false), end("work/x", false), 0, true},
		{"an exchange", record.FSRename, end("work/notes.txt", false), end("work/.env", false), unix.RENAME_EXCHANGE, true},
		{"a folder", record.FSRename, end("work/cfg", true), end("work/conf", true), 0, true},
		{"a rename between refused names", record.FSRename, end("work/.env", false), end("work/.env.local", false), 0, false},
		{"a plain rename", record.FSRename, end("work/notes.txt", false), end("work/x", false), 0, false},
		{"an unlink", record.FSUnlink, end("work/.env", false), end("work/x", false), 0, false},
	} {
		q := mutationQuery{op: tc.op, args: mutationArgs{flags: tc.flags}}
		if rule, _, refused := l.mutationNameRefused(q, &heldMutation{q: q, ends: []mutationEnd{tc.from, tc.to}}); refused != tc.refused {
			t.Errorf("%s: refused=%v by %q, want %v", tc.name, refused, rule, tc.refused)
		}
	}
}
