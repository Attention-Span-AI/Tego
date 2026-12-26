// SPDX-License-Identifier: AGPL-3.0-only

//go:build amd64 || arm64

package supervisor

import (
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// TestWatchOfADenyReadDirectoryIsRefusedWhenItIsADirectory: a watch is decided by whether the run withholds a read of
// its object (watchDenied), and a deny_read target is a directory far more often than not. The fake kernel's stat says
// so here (TestWatchBeneathADenyReadTargetIsRefused's fake answers "no directory" to every stat). An inotify watch, a
// fanotify inode mark or a dnotify watch of a deny_read directory, or of one beneath it, is refused EACCES at tier
// landlock, whatever tier landlock does with a read-open of that directory: the listing of its names is the open's
// record (public issue 161), never an answer to whether the directory is withheld. Between the listing fix and its
// correction such a watch was continued, and reported which files in the folder were opened and changed.
func TestWatchOfADenyReadDirectoryIsRefusedWhenItIsADirectory(t *testing.T) {
	ssh := watchSSH.RuleName()
	inotify := func(nr int32) *notif { return notifFor(nr, 42, 3, watchPathAddr, uint64(unix.IN_ALL_EVENTS)) }
	fanotify := func(dirfd int32, path uint64) func(nr int32) *notif {
		return func(nr int32) *notif {
			return notifFor(nr, 42, 3, uint64(unix.FAN_MARK_ADD), unix.FAN_OPEN, atFD(dirfd), path)
		}
	}
	fd5 := map[string]string{"/proc/42/fd/5": "/home/u/.ssh"}
	cases := []watchCase{
		{name: "inotify on the target", syscall: "inotify_add_watch", path: "/home/u/.ssh", args: inotify,
			refused: true, rule: ssh, target: "/home/u/.ssh"},
		{name: "inotify on a directory beneath it", syscall: "inotify_add_watch", path: "/home/u/.ssh/keys", args: inotify,
			refused: true, rule: ssh, target: "/home/u/.ssh/keys"},
		{name: "fanotify inode mark on the target", syscall: "fanotify_mark", path: "/home/u/.ssh",
			args: fanotify(unix.AT_FDCWD, watchPathAddr), refused: true, rule: ssh, target: "/home/u/.ssh"},
		{name: "fanotify mark of the target's descriptor", syscall: "fanotify_mark", args: fanotify(5, 0), links: fd5,
			refused: true, rule: ssh, target: "/home/u/.ssh"},
		{name: "dnotify of the target", syscall: "fcntl", args: dnotifyArgs(5, dnAccess), links: fd5,
			refused: true, rule: ssh, target: "/home/u/.ssh"},
		{name: "inotify on the directory that holds the target", syscall: "inotify_add_watch", path: "/home/u", args: inotify},
	}
	for _, mode := range []agent.RecordMode{agent.RecordFull, agent.RecordSummary} {
		for _, tc := range cases {
			t.Run(string(mode)+"/"+tc.name, func(t *testing.T) {
				f := newFake()
				f.finalDirs = map[string]bool{"/home/u": true, "/home/u/.ssh": true, "/home/u/.ssh/keys": true}
				pol := testPolicy(nil, []agent.FSRule{watchWrite, watchSSH, watchNested, watchNetrc}, nil)
				pol.Rules.Tier, pol.Record = backend.TierLandlock, mode
				runWatchCase(t, f, pol, tc)
			})
		}
	}
}
