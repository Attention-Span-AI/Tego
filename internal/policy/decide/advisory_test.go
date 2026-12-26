// SPDX-License-Identifier: AGPL-3.0-only

package decide

import (
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// The supervisor's resolved-path view and the pure evaluator share the root
// mutation bound. A watch can name a deep path without adding mutation rights.
func TestFallbackMutationRootBound(t *testing.T) {
	deep := "/work/" + strings.Repeat("d/", agent.MaxWalk+2) + "file"
	for _, watch := range []bool{false, true} {
		rt := &agent.RuleTable{Tier: backend.TierCgroup, FS: []agent.FSRule{{Kind: agent.FSWrite, Path: "/work", Raw: "/work", Access: agent.AccessWriteSet}}}
		if watch {
			rt.FS = append(rt.FS, agent.FSRule{Kind: agent.FSWatch, Path: deep, Raw: deep})
		}
		tabs := NewAdvisoryTablesFor(rt)
		for _, tc := range []struct {
			op   string
			kind agent.ActionKind
		}{{record.FSUnlink, agent.ActionFSDelete}, {record.FSMkdir, agent.ActionFSMkdir}, {OpMknod, agent.ActionFSWrite}} {
			rule, v, reason := AdvisoryFS(rt, tabs.Resolved, deep, tc.op, 0, false)
			want := NewEvaluator(rt).Evaluate(agent.Action{Kind: tc.kind, Path: deep}, rt.Tier)
			if rule != want.Rule || string(v) != string(want.Verdict) || reason != want.Reason {
				t.Errorf("watch=%v %s: advisory %s/%s/%s, root %+v", watch, tc.op, rule, v, reason, want)
			}
		}
	}
}

// TestIsReadOpenFlags pins which open flags make an open a write: a WriteFlagMask bit (O_TMPFILE carries one) —
// never O_TMPFILE's own bits. O_TMPFILE is __O_TMPFILE|O_DIRECTORY, so testing any of its bits read every opendir (O_DIRECTORY)
// as a write, and on arm64 every O_DIRECT open too.
func TestIsReadOpenFlags(t *testing.T) {
	for _, c := range []struct {
		name  string
		flags int
		read  bool
	}{
		{"rdonly", unix.O_RDONLY, true},
		{"opendir", unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, true},
		{"direct", unix.O_RDONLY | unix.O_DIRECT, true},
		{"path", unix.O_PATH | unix.O_DIRECTORY, true},
		// The kernel drops every access mode, O_CREAT and O_TRUNC from an O_PATH open (build_open_how).
		{"path-wronly", unix.O_PATH | unix.O_WRONLY, true},
		{"path-rdwr-trunc", unix.O_PATH | unix.O_RDWR | unix.O_TRUNC, true},
		{"path-creat", unix.O_PATH | unix.O_CREAT, true},
		{"path-tmpfile", unix.O_PATH | unix.O_TMPFILE | unix.O_WRONLY, true},
		{"wronly", unix.O_WRONLY, false},
		{"rdwr", unix.O_RDWR, false},
		{"creat", unix.O_CREAT, false},
		{"trunc", unix.O_RDONLY | unix.O_TRUNC, false},
		{"tmpfile", unix.O_TMPFILE | unix.O_WRONLY, false},
		{"tmpfile-rdwr", unix.O_TMPFILE | unix.O_RDWR, false},
	} {
		if got := IsRead(record.FSOpen, c.flags); got != c.read {
			t.Errorf("%s: IsRead(open, %#x) = %v, want %v", c.name, c.flags, got, c.read)
		}
	}
}

// TestAdvisoryFSMknodIsNoOpen: the listener refuses a write-open with read-denied;
// a mknod has the supervisor's root mutation refusal instead (ADR 0028 S3).
func TestAdvisoryFSMknodIsNoOpen(t *testing.T) {
	rt := &agent.RuleTable{Tier: backend.TierCgroup, FS: []agent.FSRule{
		{Kind: agent.FSWrite, Path: "/work/out", Raw: "./out/", Resolved: "/work/out", Access: agent.AccessWriteSet},
		{Kind: agent.FSDenyRead, Path: "/work/out/keys", Raw: "./out/keys/", Resolved: "/work/out/keys", Unenforced: true},
	}}
	tabs := NewAdvisoryTables(rt.FS)
	flags := unix.O_CREAT | unix.O_EXCL
	if _, v, _ := AdvisoryFS(rt, tabs.Both, "/work/out/keys/w", record.FSOpen, flags, false); v != record.VerdictRefused {
		t.Fatalf("write-open = %v, want the listener's refusal", v)
	}
	if rule, v, reason := AdvisoryFS(rt, tabs.Both, "/work/out/keys/w", OpMknod, flags, false); v != record.VerdictRefused || reason != record.ReasonWriteOutsideContract {
		t.Errorf("mknod = %s %v %v, want fallback root mutation refusal", rule, v, reason)
	}
	if _, v, reason := AdvisoryFS(rt, tabs.Both, "/tmp/w", OpMknod, flags, false); v != record.VerdictRefused ||
		reason != record.ReasonWriteOutsideContract {
		t.Errorf("mknod outside = %v %v, want refused write-outside-contract", v, reason)
	}
}

// TestAdvisoryFSDirectoryListing: a read-only opendir outside every write entry is a read Landlock allows,
// not a refused write.
func TestAdvisoryFSDirectoryListing(t *testing.T) {
	rt := &agent.RuleTable{Tier: backend.TierLandlock, FS: []agent.FSRule{
		{Kind: agent.FSWrite, Path: "/work", Raw: "/work", Resolved: "/work", Access: agent.AccessWriteSet},
	}}
	tabs := NewAdvisoryTables(rt.FS)
	for _, tier := range []backend.Tier{backend.TierLandlock, backend.TierCgroup} {
		rt.Tier = tier
		_, v, reason := AdvisoryFS(rt, tabs.Both, "/etc", record.FSOpen, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, true)
		if v != record.VerdictAllow {
			t.Errorf("tier %v: opendir /etc = %v %v, want allow", tier, v, reason)
		}
	}
}

// TestOPathIsTheKernels pins OPath to the kernel's O_PATH on the building architecture.
func TestOPathIsTheKernels(t *testing.T) {
	if OPath != unix.O_PATH {
		t.Fatalf("OPath = %#x, want O_PATH %#x", OPath, unix.O_PATH)
	}
}

// TestAdvisoryDirectoryOpenUnderADenyRead keeps the two questions apart (public issue 161). AdvisoryFS answers whether
// the run withholds a read at a path, and a deny_read directory is withheld at every tier, directory or not: a watch of
// it (supervisor R36) and every other check ask this. DirectoryReadThrough answers what tier landlock does with a
// read-open of such a directory: every enumerated ancestor holds READ_DIR, which Landlock inherits, so the open goes
// through and lists its names, except in a run that holds its reads (its deputy refuses it) and at the root tiers (the
// plane refuses it on the inode). An O_PATH open keeps its own marker. The first form of the listing fix answered the
// second question in AdvisoryFS, and a watch of a deny_read directory was let through.
func TestAdvisoryDirectoryOpenUnderADenyRead(t *testing.T) {
	rt := &agent.RuleTable{Tier: backend.TierLandlock, FS: []agent.FSRule{
		{Kind: agent.FSWrite, Path: "/w", Raw: "/w", Resolved: "/w", Access: agent.AccessWriteSet},
		{Kind: agent.FSDenyRead, Path: "/s/secret", Raw: "/s/secret/", Resolved: "/s/secret"},
	}}
	list := NewAdvisoryTablesFor(rt).Resolved
	const entry = "fs.deny_read[/s/secret/]"
	dirOpen := unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC
	for _, tc := range []struct {
		path    string
		flags   int
		dir     bool
		tier    backend.Tier
		held    bool
		rule    string
		verdict record.Verdict
		through bool // DirectoryReadThrough
	}{
		{"/s/secret", dirOpen, true, backend.TierLandlock, false, entry, record.VerdictRefused, true},
		{"/s/secret/sub", dirOpen, true, backend.TierLandlock, false, entry, record.VerdictRefused, true},
		{"/s/secret", unix.O_RDONLY, true, backend.TierLandlock, false, entry, record.VerdictRefused, true},
		{"/s/secret/a.txt", unix.O_RDONLY, false, backend.TierLandlock, false, entry, record.VerdictRefused, false},
		{"/s/secret", unix.O_PATH | unix.O_DIRECTORY, true, backend.TierLandlock, false, entry + agent.OPathSuffix, record.VerdictAllow, true},
		{"/s/secret", dirOpen, true, backend.TierLandlock, true, entry, record.VerdictRefused, false},
		{"/s/secret", dirOpen, true, backend.TierCgroup, false, entry, record.VerdictRefused, false},
		{"/s/secret", dirOpen, true, backend.TierBPFLSM, false, entry, record.VerdictRefused, false},
		{"/w/x", dirOpen, true, backend.TierLandlock, false, "fs.write[/w]", record.VerdictAllow, false},
	} {
		rt.Tier = tc.tier
		rt.Reads.Mode = agent.ReadsAuto
		if tc.held {
			rt.Reads.Mode = agent.ReadsHeld
		}
		rule, verdict, _ := AdvisoryFS(rt, list, tc.path, record.FSOpen, tc.flags, tc.dir)
		if rule != tc.rule || verdict != tc.verdict {
			t.Errorf("open %s flags %#x dir %v at %s held %v: %s by %q, want %s by %q", tc.path, tc.flags, tc.dir, tc.tier, tc.held, verdict, rule, tc.verdict, tc.rule)
		}
		if got := DirectoryReadThrough(rt, list, tc.path, tc.dir); got != tc.through {
			t.Errorf("DirectoryReadThrough(%s, dir %v) at %s held %v = %v, want %v", tc.path, tc.dir, tc.tier, tc.held, got, tc.through)
		}
	}
}

// TestAdvisoryDirectoryOpenBesideOtherReadAnswers: the listing never takes another answer's place. An exec.allow
// directory strictly inside the target keeps READ_FILE at tier 1 (ExecReadGrant), so its files can be read: AdvisoryFS
// allows it by the exec entry and DirectoryReadThrough says no, so no marker names it. An unenforced deny_read keeps its
// own marker. A run that holds its reads because a target is nested in a write entry (fs.reads: auto) refuses the
// directory beneath an enforced entry; fs.reads: direct lets it be listed.
func TestAdvisoryDirectoryOpenBesideOtherReadAnswers(t *testing.T) {
	dirOpen := unix.O_RDONLY | unix.O_DIRECTORY
	rt := &agent.RuleTable{Tier: backend.TierLandlock, Contract: &agent.Contract{Exec: &agent.ExecSection{}},
		FS: []agent.FSRule{{Kind: agent.FSDenyRead, Path: "/s/secret", Raw: "/s/secret/", Resolved: "/s/secret"}},
		Exec: []agent.ExecRule{{Raw: "/s/secret/tools/", Path: "/s/secret/tools", Resolved: "/s/secret/tools", Basename: "tools",
			Verdict: agent.VerdictAllow, IsDir: true}}}
	list := NewAdvisoryTablesFor(rt).Resolved
	for _, p := range []string{"/s/secret/tools", "/s/secret/tools/bin"} {
		if rule, v, _ := AdvisoryFS(rt, list, p, record.FSOpen, dirOpen, true); v != record.VerdictAllow || rule != rt.Exec[0].RuleName() {
			t.Errorf("open %s beneath an exec directory: %s by %q, want allow by %q", p, v, rule, rt.Exec[0].RuleName())
		}
		if DirectoryReadThrough(rt, list, p, true) {
			t.Errorf("DirectoryReadThrough(%s) beneath an exec directory = true, want false", p)
		}
	}
	if !DirectoryReadThrough(rt, list, "/s/secret", true) {
		t.Error("DirectoryReadThrough of the target itself = false, want true")
	}
	for _, tc := range []struct {
		mode    agent.ReadsMode
		path    string
		rule    string
		verdict record.Verdict
		through bool
	}{
		{agent.ReadsAuto, "/h/.ssh", "fs.deny_read[/h/.ssh]", record.VerdictRefused, false},
		{agent.ReadsAuto, "/p/secrets", "fs.deny_read[secrets/]" + agent.UnenforcedSuffix, record.VerdictAllow, false},
		{agent.ReadsDirect, "/h/.ssh", "fs.deny_read[/h/.ssh]", record.VerdictRefused, true},
		{agent.ReadsDirect, "/p/secrets", "fs.deny_read[secrets/]" + agent.UnenforcedSuffix, record.VerdictAllow, false},
	} {
		ht := heldTable(tc.mode)
		hl := NewAdvisoryTablesFor(ht).Resolved
		rule, v, _ := AdvisoryFS(ht, hl, tc.path, record.FSOpen, dirOpen, true)
		if rule != tc.rule || v != tc.verdict {
			t.Errorf("fs.reads %s, open %s: %s by %q, want %s by %q", tc.mode, tc.path, v, rule, tc.verdict, tc.rule)
		}
		if got := DirectoryReadThrough(ht, hl, tc.path, true); got != tc.through {
			t.Errorf("fs.reads %s, DirectoryReadThrough(%s) = %v, want %v", tc.mode, tc.path, got, tc.through)
		}
	}
}
