// SPDX-License-Identifier: AGPL-3.0-only

package sys

import (
	"errors"
	"os"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

// TestParseStatusCreds reads the four lines RunAs is decided by, and refuses a status file that lacks one
// or garbles one rather than reading its ids as zero, which is root.
func TestParseStatusCreds(t *testing.T) {
	const status = "Name:\tpython3\nUmask:\t0022\nState:\tS (sleeping)\nTgid:\t4242\n" +
		"Uid:\t1000\t1001\t1002\t1003\nGid:\t2000\t2001\t2002\t2003\n" +
		"FDSize:\t64\nGroups:\t27 4 1000 \nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\n" +
		"CapEff:\t0000000000000400\nCapBnd:\t000001ffffffffff\n"
	got, err := ParseStatusCreds([]byte(status))
	if err != nil {
		t.Fatal(err)
	}
	want := TaskCreds{EUID: 1001, FSUID: 1003, EGID: 2001, FSGID: 2003, Groups: []uint32{4, 27, 1000}, CapEff: 0x400}
	if !got.Equal(want) || got.RUID != 1000 || got.SUID != 1002 {
		t.Errorf("parsed %+v, want %+v with the real user 1000 and the saved one 1002", got, want)
	}
	empty, err := ParseStatusCreds([]byte("Uid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nGroups:\t\nCapEff:\t0\n"))
	if err != nil || len(empty.Groups) != 0 {
		t.Errorf("no supplementary groups: %+v, %v", empty, err)
	}
	for name, bad := range map[string]string{
		"no Uid line":     "Gid:\t0\t0\t0\t0\nGroups:\t\nCapEff:\t0\n",
		"no CapEff line":  "Uid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nGroups:\t\n",
		"no Groups line":  "Uid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nCapEff:\t0\n",
		"a short Uid":     "Uid:\t0\t0\t0\nGid:\t0\t0\t0\t0\nGroups:\t\nCapEff:\t0\n",
		"a garbled Gid":   "Uid:\t0\t0\t0\t0\nGid:\t0\tx\t0\t0\nGroups:\t\nCapEff:\t0\n",
		"a garbled group": "Uid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nGroups:\t1 -2\nCapEff:\t0\n",
		"a garbled cap":   "Uid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nGroups:\t\nCapEff:\tzz\n",
	} {
		if _, err := ParseStatusCreds([]byte(bad)); !errors.Is(err, ErrCredentials) {
			t.Errorf("%s: err = %v, want ErrCredentials", name, err)
		}
	}
}

// TestMaySignal: the kernel's own rule for a signal (kill(2)): the sender's real or effective user is the receiver's real
// or saved one, or the sender holds CAP_KILL. The receiver's effective user, a set-user-ID program's, counts for nothing.
func TestMaySignal(t *testing.T) {
	for name, tc := range map[string]struct {
		from, to TaskCreds
		want     bool
	}{
		"the same user":                      {TaskCreds{RUID: 1, EUID: 1}, TaskCreds{RUID: 1, SUID: 1, EUID: 1}, true},
		"another user":                       {TaskCreds{RUID: 1, EUID: 1}, TaskCreds{RUID: 2, SUID: 2, EUID: 2}, false},
		"the sender's real user alone":       {TaskCreds{RUID: 1, EUID: 9}, TaskCreds{RUID: 2, SUID: 1, EUID: 2}, true},
		"the sender's effective user alone":  {TaskCreds{RUID: 9, EUID: 1}, TaskCreds{RUID: 1, SUID: 2, EUID: 2}, true},
		"the receiver's effective user only": {TaskCreds{RUID: 1, EUID: 1}, TaskCreds{RUID: 2, SUID: 2, EUID: 1}, false},
		"CAP_KILL":                           {TaskCreds{RUID: 1, EUID: 1, CapEff: 1 << unix.CAP_KILL}, TaskCreds{RUID: 2, SUID: 2, EUID: 2}, true},
		"another capability":                 {TaskCreds{RUID: 1, EUID: 1, CapEff: 1 << unix.CAP_CHOWN}, TaskCreds{RUID: 2, SUID: 2, EUID: 2}, false},
	} {
		if got := tc.from.MaySignal(tc.to); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}

// TestRunAsOwnCredentialsRunsInline: the common tier-1 case, where the task is the same user as this
// process, changes nothing and needs no thread of its own.
func TestRunAsOwnCredentialsRunsInline(t *testing.T) {
	own, err := ReadTaskCreds(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	ran := false
	if err := RunAs(own, func() { ran = true }); err != nil || !ran {
		t.Fatalf("RunAs(own credentials) = %v, ran %v", err, ran)
	}
	func() {
		defer func() {
			if p := recover(); p != "boom" {
				t.Errorf("recovered %v, want fn's own panic re-raised on the caller", p)
			}
		}()
		_ = RunAs(own, func() { panic("boom") })
	}()
}

// TestRunAsRunsUndumpable: a thread that took other ids runs fn in a process whose dumpable flag is 0, on a host too
// whose fs.suid_dumpable is 1, where the id change itself has set the flag to 1 (commit_creds): fn may take a secret
// into this memory. Taking the ids needs root, so the kernel's part is played here
// (TestIntegrationRunAsTakesTheTaskCredentials takes them).
func TestRunAsRunsUndumpable(t *testing.T) {
	was, err := Dumpable()
	if err != nil {
		t.Fatal(err)
	}
	prev := takeCreds
	t.Cleanup(func() { takeCreds = prev; _ = SetDumpable(was) })
	takeCreds = func(TaskCreds) error { return SetDumpable(true) }
	other, err := ReadTaskCreds(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	other.EUID, other.FSUID = other.EUID+1, other.FSUID+1
	on, derr := true, error(nil)
	if err := RunAs(other, func() { on, derr = Dumpable() }); err != nil {
		t.Fatal(err)
	}
	if on || derr != nil {
		t.Errorf("Dumpable() = %t, %v while fn runs, want false", on, derr)
	}
}

// TestRunAsRefusesWhatItCannotTake: without CAP_SETUID a thread cannot take another user's ids, and fn
// must then never run — the caller's fallback is a refusal, not a connect made as this process.
func TestRunAsRefusesWhatItCannotTake(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can take any ids; the refusal is the unprivileged path")
	}
	own, err := ReadTaskCreds(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	other := own
	other.EUID, other.FSUID = own.EUID+1, own.FSUID+1
	ran := false
	if err := RunAs(other, func() { ran = true }); !errors.Is(err, ErrCredentials) || ran {
		t.Errorf("RunAs(another uid) = %v, ran %v; want ErrCredentials and fn not run", err, ran)
	}
	odd := own
	odd.FSUID = own.EUID + 1 // an fsuid apart from the euid is not reproduced
	if err := RunAs(odd, func() { ran = true }); !errors.Is(err, ErrCredentials) || ran {
		t.Errorf("RunAs(fsuid != euid) = %v, ran %v; want ErrCredentials and fn not run", err, ran)
	}
	// This process is untouched either way: the thread that failed is gone, not returned to the pool.
	after, err := ReadTaskCreds(os.Getpid())
	if err != nil || !after.Equal(own) || !slices.Equal(after.Groups, own.Groups) {
		t.Errorf("process credentials after a failed RunAs = %+v (%v), want %+v", after, err, own)
	}
}
