// SPDX-License-Identifier: AGPL-3.0-only
//go:build amd64 || arm64

package supervisor

import (
	"fmt"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// attrForm is one way to change a file's attributes: the syscall, its arguments with the pathname at pathAddr or the
// file on descriptor 5, and the op its line carries.
type attrForm struct {
	syscall string
	args    []uint64
	byFD    bool
	op      string
}

const attrPathAddr, attrNameAddr = 0x10000, 0x20000

// attrForms is every notified form of the chmod, xattr and chown families.
func attrForms() []attrForm {
	p, n := uint64(attrPathAddr), uint64(attrNameAddr)
	none := ^uint64(0)
	return []attrForm{
		{syscall: "chmod", args: []uint64{p, 0o777}, op: record.FSChmod},
		{syscall: "fchmod", args: []uint64{5, 0o777}, byFD: true, op: record.FSChmod},
		{syscall: "fchmodat", args: []uint64{argCWD, p, 0o777}, op: record.FSChmod},
		{syscall: "fchmodat2", args: []uint64{argCWD, p, 0o777, unix.AT_SYMLINK_NOFOLLOW}, op: record.FSChmod},
		{syscall: "setxattr", args: []uint64{p, n, 0, 0, 0}, op: record.FSXattr},
		{syscall: "lsetxattr", args: []uint64{p, n, 0, 0, 0}, op: record.FSXattr},
		{syscall: "fsetxattr", args: []uint64{5, n, 0, 0, 0}, byFD: true, op: record.FSXattr},
		{syscall: "removexattr", args: []uint64{p, n}, op: record.FSXattr},
		{syscall: "lremovexattr", args: []uint64{p, n}, op: record.FSXattr},
		{syscall: "fremovexattr", args: []uint64{5, n}, byFD: true, op: record.FSXattr},
		{syscall: "setxattrat", args: []uint64{argCWD, p, 0, n, 0, 0}, op: record.FSXattr},
		{syscall: "setxattrat", args: []uint64{5, 0, unix.AT_EMPTY_PATH, n, 0, 0}, byFD: true, op: record.FSXattr},
		{syscall: "removexattrat", args: []uint64{argCWD, p, unix.AT_SYMLINK_NOFOLLOW, n}, op: record.FSXattr},
		{syscall: "chown", args: []uint64{p, none, 100}, op: record.FSChown},
		{syscall: "lchown", args: []uint64{p, none, 100}, op: record.FSChown},
		{syscall: "fchown", args: []uint64{5, none, 100}, byFD: true, op: record.FSChown},
		{syscall: "fchownat", args: []uint64{argCWD, p, none, 100, 0}, op: record.FSChown},
	}
}

// attrFormNR is the native dispatch number of an attribute-change syscall, and false for chmod, chown and lchown on
// arm64, whose table has only their *at forms. Any other name the table lacks fails the test.
func attrFormNR(t *testing.T, name string) (int32, bool) {
	t.Helper()
	for k, e := range buildDispatch() {
		if e.name == name {
			return k.nr, true
		}
	}
	legacy := name == "chmod" || name == "chown" || name == "lchown"
	if !legacy || nativeAuditArch() != auditArchARM {
		t.Fatalf("the dispatch table has no entry for %s", name)
	}
	return 0, false
}

// attrGuardPolicy is a table with one write entry and one deny_write target inside it, with no gate: what a default
// contract compiles to for a repository.
func attrGuardPolicy(tier backend.Tier, mode agent.RecordMode) *Policy {
	const work = "/work/proj"
	pol := testPolicy(nil, []agent.FSRule{{Path: work, Kind: agent.FSWrite, Raw: "./proj/"}}, nil)
	pol.Rules.Tier = tier
	pol.Rules.Record = mode
	pol.Rules.DenyWrite = []agent.FSRule{{Path: work + "/.git/hooks", Kind: agent.FSDenyWrite, BuiltIn: true, Unenforced: true,
		Resolved: work + "/.git/hooks"}}
	return pol
}

// TestAttributeChangeOfADenyWriteTargetIsRefusedWithoutAPlane: at tier landlock and on tier cgroup's listener no
// kernel layer refuses a mode, owner, extended-attribute or ACL change of a deny_write target, so this loop refuses
// every form it is notified of, by pathname and by descriptor, with R10's errno and one refused line under the
// target's rule, under record: off too. A change elsewhere in the write entry is continued: one allow line under
// summary, none under off.
func TestAttributeChangeOfADenyWriteTargetIsRefusedWithoutAPlane(t *testing.T) {
	const target, hook, other = "/work/proj/.git/hooks", "/work/proj/.git/hooks/pre-commit", "/work/proj/a.txt"
	for _, tier := range []backend.Tier{backend.TierLandlock, backend.TierCgroup} {
		for _, mode := range []agent.RecordMode{agent.RecordSummary, agent.RecordOff} {
			for _, form := range attrForms() {
				nr, ok := attrFormNR(t, form.syscall)
				if !ok {
					continue // a legacy form arm64's table does not have
				}
				for _, file := range []string{hook, target, other} {
					t.Run(fmt.Sprintf("%s/%s/%s/byFD=%v/%s", tier, mode, form.syscall, form.byFD, file), func(t *testing.T) {
						f := newFake()
						f.put(attrPathAddr, cstr(file))
						f.put(attrNameAddr, cstr("system.posix_acl_access"))
						f.links["/proc/42/fd/5"] = file
						l, sink := newTestLoop(t, f, attrGuardPolicy(tier, mode))
						l.handle(notifFor(nr, 42, form.args...))
						got, ok := f.lastResp()
						if !ok {
							t.Fatal("no response")
						}
						if file == other {
							if got.Flags&unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE == 0 {
								t.Fatalf("response %+v: a change outside every target was refused", got)
							}
							if mode == agent.RecordOff {
								if evs := sink.all(); len(evs) != 0 {
									t.Fatalf("record: off wrote %d lines for an allowed change", len(evs))
								}
								return
							}
							if ev := sink.one(t); ev.Verdict != record.VerdictAllow || ev.Rule != "fs.write[./proj/]" {
								t.Errorf("line %s/%s, want allow under the write entry", ev.Verdict, ev.Rule)
							}
							return
						}
						if got.Flags&unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE != 0 || got.Error != -int32(refusalErrno) {
							t.Fatalf("response %+v, want refused with R10's errno", got)
						}
						ev := sink.one(t)
						var p record.FSPayload
						if err := ev.DecodePayload(&p); err != nil {
							t.Fatal(err)
						}
						if ev.Verdict != record.VerdictRefused || ev.Rule != "fs.deny_write["+target+"]" || p.Op != form.op || p.Path != file {
							t.Errorf("line %s/%s op %s path %s, want refused under fs.deny_write[%s], op %s, path %s",
								ev.Verdict, ev.Rule, p.Op, p.Path, target, form.op, file)
						}
					})
				}
			}
		}
	}
}

// TestAttributeChangeOfTegosOwnFoldersIsRefused: the built-in refusals (ADR 0113) are part of the deny_write set, so
// with no plane a mode change of Tego's own folders, or of the user's runtime folder, is refused under the built-in's
// rule, as a write there is; the run's own runtime folder inside them stays the run's to change. The agent runs as
// the user who owns those folders, and no Landlock right keeps it from taking their modes.
func TestAttributeChangeOfTegosOwnFoldersIsRefused(t *testing.T) {
	const own = "/run/user/1000/tego/own"
	for _, tc := range []struct {
		path, rule string
	}{
		{"/home/u/.tego", agent.BuiltinTegoSurface},
		{"/home/u/.tego/config.yaml", agent.BuiltinTegoSurface},
		{"/run/user/1000/tego/other-run", agent.BuiltinTegoSurface},
		{"/run/user/1000/bus", agent.BuiltinHostIPC},
		{own + "/reason", ""},
		{"/home/u/project/a.txt", ""},
	} {
		t.Run(tc.path, func(t *testing.T) {
			f := newFake()
			f.put(attrPathAddr, cstr(tc.path))
			pol := testPolicy(nil, []agent.FSRule{{Path: "/home/u/project", Kind: agent.FSWrite, Raw: "./project/"}}, nil)
			pol.Rules.Tier = backend.TierLandlock
			pol.Rules.Builtins = &agent.BuiltinRefusals{Runtime: []string{"/run/user/1000"},
				TegoDirs: []string{"/home/u/.tego", "/run/user/1000/tego"}, OwnRuntime: own}
			l, sink := newTestLoop(t, f, pol)
			l.handle(notifFor(nrFor(t, "fchmodat"), 42, argCWD, attrPathAddr, 0))
			got, ok := f.lastResp()
			if !ok {
				t.Fatal("no response")
			}
			refused := got.Flags&unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE == 0
			if refused != (tc.rule != "") {
				t.Fatalf("response %+v, refused: want %v", got, tc.rule != "")
			}
			if !refused {
				return
			}
			if ev := sink.one(t); got.Error != -int32(refusalErrno) || ev.Verdict != record.VerdictRefused || ev.Rule != tc.rule {
				t.Errorf("errno %d, line %s/%s, want R10's errno and refused under %s", got.Error, ev.Verdict, ev.Rule, tc.rule)
			}
		})
	}
}

// TestAttributeChangeByAnUnreadableDescriptorIsRefused: a descriptor form names its file by the task's
// /proc/<pid>/fd link, which the kernel does not let this loop read of a task that made itself non-dumpable. The file
// may be a target, so the change is refused under fd-unreadable while the table has a deny_write set, as a pathname
// that cannot be read is; a table with none refuses nothing, and a descriptor the task does not hold is left to the
// kernel's EBADF.
func TestAttributeChangeByAnUnreadableDescriptorIsRefused(t *testing.T) {
	for _, form := range attrForms() {
		if !form.byFD {
			continue
		}
		for _, tc := range []struct {
			name      string
			protected bool
			guarded   bool // the link is ptrace-guarded: the task is non-dumpable
			refused   bool
		}{
			{"a non-dumpable task, a deny_write set", true, true, true},
			{"a non-dumpable task, no deny_write set", false, true, false},
			{"no such descriptor", true, false, false},
		} {
			t.Run(form.syscall+"/"+tc.name, func(t *testing.T) {
				f := newFake()
				f.put(attrNameAddr, cstr("user.x"))
				if tc.guarded {
					f.links["/proc/42/fd/5"] = "/work/proj/.git/hooks/pre-commit"
					f.dupErr = unix.EPERM
				}
				pol := attrGuardPolicy(backend.TierLandlock, agent.RecordSummary)
				if !tc.protected {
					pol.Rules.DenyWrite = nil
				}
				l, sink := newTestLoop(t, f, pol)
				l.handle(notifFor(nrFor(t, form.syscall), 42, form.args...))
				got, ok := f.lastResp()
				if !ok {
					t.Fatal("no response")
				}
				if refused := got.Flags&unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE == 0; refused != tc.refused {
					t.Fatalf("response %+v, refused: want %v", got, tc.refused)
				}
				if !tc.refused {
					return
				}
				if got.Error != -int32(refusalErrno) {
					t.Errorf("refusal errno %d, want R10's", got.Error)
				}
				if ev := sink.one(t); ev.Verdict != record.VerdictRefused || ev.Rule != ruleFDUnreadable {
					t.Errorf("line %s/%s, want refused under %s", ev.Verdict, ev.Rule, ruleFDUnreadable)
				}
			})
		}
	}
}
