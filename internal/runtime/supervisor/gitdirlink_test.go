// SPDX-License-Identifier: AGPL-3.0-only

//go:build amd64 || arm64

package supervisor

import (
	"cmp"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestGitDirectoryTakesNoLink: the loop refuses what the git directories of the table refuse (agent.GitDirLinkRule)
// and continues the rest. A symbolic link made at a name in a listed git directory, as spelled or where the walk
// lands; a rename or hard link that puts a link there, or brings in something from outside every git directory; under
// RENAME_EXCHANGE the same of the object at the new name, which lands at the old one; a source the loop cannot look
// at, which counts as a link; and an old end named by descriptor (AT_EMPTY_PATH), asked of the file the descriptor
// holds. A rename, an exchange and a hard link of files that stay within the git directory are continued, as git's
// lock files and object links need, and so is a move out of it and a link made in the checkout, or beneath a write
// entry that lies inside the git directory, which decides there; from such an entry a move in is from outside. The table has no
// deny_write target, so the rule fails closed by itself (R5) on an end it cannot place: a walk that failed in this
// process, and a pathname it could not read.
func TestGitDirectoryTakesNoLink(t *testing.T) {
	const work = "/work/proj"
	const gd = work + "/.git"
	const inner = gd + "/main" // a write entry inside the git directory, which decides beneath itself
	const pathAddr, path2Addr, unmapped = 0x10000, 0x11000, 0x99000
	const allowed = "fs.write[" + work + "]"
	symlink := func(nr int32) *notif { return notifFor(nr, 42, pathAddr, argCWD, path2Addr) }
	two := func(flags uint64) func(nr int32) *notif {
		return func(nr int32) *notif { return notifFor(nr, 42, argCWD, pathAddr, argCWD, path2Addr, flags) }
	}
	byFD := func(nr int32) *notif { return notifFor(nr, 42, 7, pathAddr, argCWD, path2Addr, unix.AT_EMPTY_PATH) }
	tests := []struct {
		name      string
		syscall   string
		path      string // the first pathname argument: a symlink's text, a rename's or a link's old name
		path2     string
		args      func(nr int32) *notif
		isLink    []string          // names whose final component is a symbolic link
		noLook    []string          // names the loop cannot look at
		lands     map[string]string // where FSTarget says a spelling lands
		walkErrs  map[string]error  // spellings whose walk fails
		fdLinks   map[string]string // the task's /proc links (a descriptor's file)
		refused   bool
		allowedBy string // the rule a continued call keeps when it is not the repository's write entry
		wantRule  string // the refusal's rule when it is not the git directories'
		wantRsn   record.Reason
		wantPath  []string
	}{
		{name: "a link made at a name in the git directory", syscall: "symlinkat", path: "/elsewhere", path2: gd + "/COMMIT_EDITMSG",
			args: symlink, refused: true, wantRsn: record.ReasonWriteOutsideContract},
		{name: "a link made deeper in the git directory", syscall: "symlinkat", path: "/elsewhere", path2: gd + "/logs/refs/heads/main",
			args: symlink, refused: true, wantRsn: record.ReasonWriteOutsideContract},
		{name: "a link made at a name whose walk lands in the git directory", syscall: "symlinkat", path: "/elsewhere", path2: work + "/gd/MERGE_MSG",
			args: symlink, lands: map[string]string{work + "/gd/MERGE_MSG": gd + "/MERGE_MSG"},
			refused: true, wantRsn: record.ReasonWriteOutsideContract},
		{name: "a link made in the checkout", syscall: "symlinkat", path: "target", path2: work + "/node_modules/.bin/tool", args: symlink},
		{name: "a link made beneath a write entry inside the git directory", syscall: "symlinkat", path: "target", path2: inner + "/node_modules/.bin/tool",
			args: symlink, allowedBy: "fs.write[" + inner + "]"},
		{name: "a link renamed in from a write entry inside the git directory", syscall: "renameat", path: inner + "/l", path2: gd + "/MERGE_MSG",
			args: two(0), isLink: []string{inner + "/l"}, refused: true, wantRsn: record.ReasonRenameOutsideContract},
		{name: "a file renamed in from a write entry inside the git directory", syscall: "renameat", path: inner + "/f", path2: gd + "/MERGE_MSG",
			args: two(0), refused: true, wantRsn: record.ReasonRenameOutsideContract},
		{name: "a link made at a name whose walk failed in this process", syscall: "symlinkat", path: "/elsewhere", path2: work + "/d/x",
			args: symlink, walkErrs: map[string]error{work + "/d/x": unix.EMFILE},
			refused: true, wantRule: rulePathUnreliable, wantRsn: record.ReasonWriteOutsideContract},
		{name: "a file renamed to a name that cannot be read", syscall: "renameat", path: work + "/f",
			args:    func(nr int32) *notif { return notifFor(nr, 42, argCWD, pathAddr, argCWD, unmapped) },
			refused: true, wantRule: ruleArgsUnreadable, wantRsn: record.ReasonRenameOutsideContract},

		{name: "a file renamed within the git directory", syscall: "renameat", path: gd + "/index.lock", path2: gd + "/index", args: two(0)},
		{name: "a file renamed out of the git directory", syscall: "renameat2", path: gd + "/MERGE_MSG", path2: work + "/msg", args: two(0)},
		{name: "a link renamed within the git directory", syscall: "renameat", path: gd + "/l", path2: gd + "/MERGE_MSG",
			args: two(0), isLink: []string{gd + "/l"}, refused: true, wantRsn: record.ReasonRenameOutsideContract},
		{name: "a file renamed in from the checkout", syscall: "renameat", path: work + "/f", path2: gd + "/MERGE_MSG",
			args: two(0), refused: true, wantRsn: record.ReasonRenameOutsideContract},
		{name: "a link renamed in from the checkout", syscall: "renameat", path: work + "/l", path2: gd + "/MERGE_MSG",
			args: two(0), isLink: []string{work + "/l"}, refused: true, wantRsn: record.ReasonRenameOutsideContract},
		{name: "a source in the git directory that cannot be looked at", syscall: "renameat", path: gd + "/x", path2: gd + "/MERGE_MSG",
			args: two(0), noLook: []string{gd + "/x"}, refused: true, wantRsn: record.ReasonRenameOutsideContract},

		{name: "two files of the git directory exchanged", syscall: "renameat2", path: gd + "/a", path2: gd + "/b", args: two(unix.RENAME_EXCHANGE)},
		{name: "a name in the git directory exchanged with a file of the checkout", syscall: "renameat2", path: gd + "/MERGE_MSG", path2: work + "/f",
			args: two(unix.RENAME_EXCHANGE), refused: true, wantRsn: record.ReasonRenameOutsideContract},
		{name: "a file of the git directory exchanged with a link beside it", syscall: "renameat2", path: gd + "/a", path2: gd + "/l",
			args: two(unix.RENAME_EXCHANGE), isLink: []string{gd + "/l"}, refused: true, wantRsn: record.ReasonRenameOutsideContract},
		{name: "a file of the git directory exchanged with one beside it that cannot be looked at", syscall: "renameat2", path: gd + "/a", path2: gd + "/x",
			args: two(unix.RENAME_EXCHANGE), noLook: []string{gd + "/x"}, refused: true, wantRsn: record.ReasonRenameOutsideContract},

		{name: "an object hard-linked within the git directory", syscall: "linkat", path: gd + "/objects/tmp_obj", path2: gd + "/objects/ab/cd", args: two(0)},
		{name: "a link hard-linked within the git directory", syscall: "linkat", path: gd + "/l", path2: gd + "/FETCH_HEAD",
			args: two(0), isLink: []string{gd + "/l"}, refused: true, wantRsn: record.ReasonWriteOutsideContract},
		{name: "a file hard-linked in from the checkout", syscall: "linkat", path: work + "/f", path2: gd + "/FETCH_HEAD",
			args: two(0), refused: true, wantRsn: record.ReasonWriteOutsideContract},
		{name: "a descriptor's file of the git directory hard-linked within it", syscall: "linkat", path: "", path2: gd + "/objects/ab/cd",
			args: byFD, fdLinks: map[string]string{"/proc/42/fd/7": gd + "/objects/tmp_obj"},
			wantPath: []string{gd + "/objects/tmp_obj", gd + "/objects/ab/cd"}},
		{name: "a descriptor's link hard-linked within the git directory", syscall: "linkat", path: "", path2: gd + "/FETCH_HEAD",
			args: byFD, fdLinks: map[string]string{"/proc/42/fd/7": gd + "/l"}, isLink: []string{gd + "/l"},
			refused: true, wantRsn: record.ReasonWriteOutsideContract, wantPath: []string{gd + "/l", gd + "/FETCH_HEAD"}},
		{name: "a descriptor's file of the checkout hard-linked in", syscall: "linkat", path: "", path2: gd + "/FETCH_HEAD",
			args: byFD, fdLinks: map[string]string{"/proc/42/fd/7": work + "/f"},
			refused: true, wantRsn: record.ReasonWriteOutsideContract, wantPath: []string{work + "/f", gd + "/FETCH_HEAD"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake()
			f.put(pathAddr, cstr(tc.path))
			if tc.path2 != "" {
				f.put(path2Addr, cstr(tc.path2))
			}
			for k, v := range tc.walkErrs {
				f.fsTargetErrs[k] = v
			}
			f.finalLinks, f.finalLinkErrs = map[string]bool{}, map[string]error{}
			for _, p := range tc.isLink {
				f.finalLinks[p] = true
			}
			for _, p := range tc.noLook {
				f.finalLinkErrs[p] = unix.EACCES
			}
			for k, v := range tc.lands {
				f.fsTargets[k] = v
			}
			for k, v := range tc.fdLinks {
				f.links[k] = v
			}
			pol := testPolicy(nil, []agent.FSRule{{Path: work, Kind: agent.FSWrite}, {Path: inner, Kind: agent.FSWrite}}, nil)
			pol.Rules.GitDirs = []string{gd}
			l, sink := newTestLoop(t, f, pol)
			l.handle(tc.args(nrFor(t, tc.syscall)))
			got, ok := f.lastResp()
			if !ok {
				t.Fatal("no response")
			}
			rule := cmp.Or(tc.allowedBy, allowed)
			if tc.refused {
				rule = cmp.Or(tc.wantRule, agent.GitDirLinkRule)
			}
			checkDenyWrite(t, got, sink.one(t), tc.refused, rule, tc.wantRsn, tc.wantPath)
		})
	}
}
