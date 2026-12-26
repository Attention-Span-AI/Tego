// SPDX-License-Identifier: AGPL-3.0-only

//go:build amd64 || arm64

package supervisor

import (
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/pkg/policy/gate"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestDirectoryOpenUnderADenyReadAtTierLandlock: the tier-1 ruleset gives every enumerated ancestor of an enforced
// deny_read target READ_DIR, which Landlock inherits, so a read-open of the target directory, or of a directory
// beneath it, goes through and lists its names. This loop continues it, and its line says allow by the entry with the
// directory marker: with O_DIRECTORY or without (an O_RDONLY open of a directory, asked by a stat of where it lands).
// It was recorded refused, read-denied, and counted as a refusal, for an open the kernel let through. A file beneath
// the target keeps its refusal, for Landlock to make. Under record: summary with reason.reads: on (the reads are
// notified for the reason channel alone, ADR 0077) an allowed directory open has no line and no reason.
func TestDirectoryOpenUnderADenyReadAtTierLandlock(t *testing.T) {
	const pathAddr = 0x10000
	fs := []agent.FSRule{{Path: "/work/secret", Kind: agent.FSDenyRead, Raw: "./secret/"}}
	dirs := map[string]bool{"/work/secret": true, "/work/secret/sub": true}
	const entry = "fs.deny_read[./secret/]"
	for _, mode := range []agent.RecordMode{agent.RecordFull, agent.RecordSummary} {
		for _, tc := range []struct {
			name    string
			path    string
			flags   uint64
			refused bool
			rule    string
		}{
			{"the target listed", "/work/secret", unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, false, entry + record.DirNamesSuffix},
			{"the target opened without O_DIRECTORY", "/work/secret", unix.O_RDONLY, false, entry + record.DirNamesSuffix},
			{"a directory beneath it", "/work/secret/sub", unix.O_RDONLY, false, entry + record.DirNamesSuffix},
			{"a file beneath it", "/work/secret/key", unix.O_RDONLY, true, entry},
		} {
			t.Run(string(mode)+"/"+tc.name, func(t *testing.T) {
				f := newFake()
				f.put(pathAddr, cstr(tc.path))
				f.fsTargets[tc.path] = tc.path
				f.finalDirs = dirs
				pol := testPolicy(nil, fs, nil)
				pol.Rules.Record = mode
				pol.Rules.Tier = backend.TierLandlock
				pol.Rules.ReasonReads = agent.ReasonReadsOn // under summary the filter notifies reads for the reason channel alone
				l, sink := newTestLoopOpts(t, f, pol, Options{})
				l.handle(notifFor(nrFor(t, "openat"), 42, argCWD, pathAddr, tc.flags))
				if got, _ := f.lastResp(); got.Flags&unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE == 0 {
					t.Fatalf("response = %+v, want CONTINUE: the ruleset decides", got)
				}
				evs := sink.all()
				if !tc.refused && mode != agent.RecordFull {
					if len(evs) != 0 {
						t.Fatalf("%d lines under record: %s (first %s by %q), want none", len(evs), mode, evs[0].Verdict, evs[0].Rule)
					}
					return
				}
				want := record.VerdictAllow
				if tc.refused {
					want = record.VerdictRefused
				}
				if len(evs) != 1 || evs[0].Verdict != want || evs[0].Rule != tc.rule {
					var got []string
					for _, e := range evs {
						got = append(got, string(e.Verdict)+" by "+e.Rule)
					}
					t.Fatalf("lines %q, want one %s by %q", got, want, tc.rule)
				}
			})
		}
	}
}

// TestListingAFolderMadeAtAnAbsentRow: a folder made during the run at the place of a built-in row that was absent at the
// start inherits READ_DIR from the folder above it. The kernel lists it, and its line said refused (public issue 169). A
// file in it keeps its refusal.
func TestListingAFolderMadeAtAnAbsentRow(t *testing.T) {
	const pathAddr, row = 0x10000, "/h/.azure"
	const entry = "fs.deny_read[" + row + "]"
	for _, tc := range []struct {
		path    string
		tier    backend.Tier
		verdict record.Verdict
		rule    string
	}{
		{row, backend.TierLandlock, record.VerdictAllow, entry + record.DirNamesSuffix},
		{row + "/logs", backend.TierLandlock, record.VerdictAllow, entry + record.DirNamesSuffix},
		{row + "/token", backend.TierLandlock, record.VerdictRefused, entry},
	} {
		t.Run(tc.path, func(t *testing.T) {
			f := newFake()
			f.put(pathAddr, cstr(tc.path))
			f.fsTargets[tc.path] = tc.path
			f.finalDirs = map[string]bool{row: true, row + "/logs": true}
			pol := testPolicy(nil, nil, nil)
			pol.Rules.Record, pol.Rules.Tier = agent.RecordFull, tc.tier
			pol.Rules.AbsentDenyRead = []agent.AbsentRow{{Path: row, Resolved: row, At: row}}
			l, sink := newTestLoopOpts(t, f, pol, Options{})
			l.handle(notifFor(nrFor(t, "openat"), 42, argCWD, pathAddr, unix.O_RDONLY))
			evs := sink.all()
			if len(evs) != 1 || evs[0].Verdict != tc.verdict || evs[0].Rule != tc.rule {
				t.Fatalf("lines %+v, want one %s by %q", evs, tc.verdict, tc.rule)
			}
		})
	}
}

// TestDirectoryOpenUnderADenyReadElsewhere pins directoryRead's own gates: at a root tier the loop keeps the refusal
// (the plane refuses the listing on the inode, and no marker is written); a stat that fails keeps the refusal; and at
// tier landlock with no deputy a read gate (gate.fs.read) now scores the listing, which the ruleset lets through, so a
// rule that matches it refuses it, fs-gate, with EACCES. Before public issue 161's fix the open's advisory refusal kept
// the gate from scoring it and the program got the names: the gate can only tighten, and the line says what happened.
func TestDirectoryOpenUnderADenyReadElsewhere(t *testing.T) {
	const pathAddr = 0x10000
	fs := []agent.FSRule{{Path: "/work/secret", Kind: agent.FSDenyRead, Raw: "./secret/"}}
	const entry = "fs.deny_read[./secret/]"
	for _, tc := range []struct {
		name     string
		tier     backend.Tier
		statErr  error
		gate     bool
		answered bool // this loop answers EACCES itself
		rule     string
		reason   record.Reason
	}{
		{"tier cgroup keeps the refusal", backend.TierCgroup, nil, false, false, entry, record.ReasonReadDenied},
		{"a stat that fails keeps the refusal", backend.TierLandlock, unix.EIO, false, false, entry, record.ReasonReadDenied},
		{"a read gate refuses the listing", backend.TierLandlock, nil, true, true, "", record.ReasonFSGate},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake()
			f.put(pathAddr, cstr("/work/secret"))
			f.fsTargets["/work/secret"] = "/work/secret"
			f.finalDirs = map[string]bool{"/work/secret": true}
			if tc.statErr != nil {
				f.finalDirErrs = map[string]error{"/work/secret": tc.statErr}
			}
			pol := testPolicy(nil, fs, nil)
			pol.Rules.Record = agent.RecordFull
			pol.Rules.Tier = tc.tier
			if tc.gate {
				pol.Rules.Gate = testGate(t, gate.ReadMatches, "/work/secret", 90)
			}
			l, sink := newTestLoopOpts(t, f, pol, Options{})
			l.handle(notifFor(nrFor(t, "openat"), 42, argCWD, pathAddr, unix.O_RDONLY))
			got, _ := f.lastResp()
			if cont := got.Flags&unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE != 0; cont == tc.answered {
				t.Fatalf("response = %+v, want answered here %v", got, tc.answered)
			}
			if tc.answered && got.Error != -int32(unix.EACCES) {
				t.Fatalf("response = %+v, want EACCES", got)
			}
			evs := sink.all()
			if len(evs) != 1 || evs[0].Verdict != record.VerdictRefused || evs[0].Reason != tc.reason || (tc.rule != "" && evs[0].Rule != tc.rule) {
				var lines []string
				for _, e := range evs {
					lines = append(lines, string(e.Verdict)+" "+string(e.Reason)+" by "+e.Rule)
				}
				t.Fatalf("lines %q, want one refused %s by %q", lines, tc.reason, tc.rule)
			}
		})
	}
}
