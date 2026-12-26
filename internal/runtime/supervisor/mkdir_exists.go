// SPDX-License-Identifier: AGPL-3.0-only

//go:build amd64 || arm64

package supervisor

import (
	"strconv"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// nameKernel looks whether the name a mkdir would make is there, as the task's own lookup finds it.
type nameKernel interface {
	NameExists(mutationQuery) (bool, error)
}

// NameExists walks q's one name with the task's root, working directory and credentials, and reports whether the kernel's
// mkdir would answer EEXIST: the final name is there, whatever it is (a link is not followed), or is no name of its own
// ("/", a final "." or "..") and leads to a directory. Credentials are not all that decides what the task may look at, so
// a name behind another process's /proc entries is an error (walkOwn): the answer tells the task nothing that its own
// stat would not.
func (k sysKernel) NameExists(q mutationQuery) (bool, error) {
	creds, err := sys.ReadTaskCreds(q.tid)
	if err != nil {
		return false, err
	}
	there := false
	err = runAskOpenAs(creds, 0, func() error {
		e := q.ends[0]
		if _, leaf := splitFinal(e.path); e.path != "" && (leaf == "" || leaf == "." || leaf == "..") {
			fd, _, _, err := walkOwn(pathQuery{tid: q.tid, dirfd: e.dirfd, path: e.path}, false)
			if err != nil {
				return err
			}
			defer func() { _ = k.CloseFD(fd) }() // O_PATH: nothing to flush
			var st unix.Stat_t
			if err := unix.Fstat(fd, &st); err != nil {
				return err
			}
			there = st.Mode&unix.S_IFMT == unix.S_IFDIR
			return nil
		}
		end, err := pinMutationEnd(q, e)
		if end.dir >= 0 {
			defer func() { _ = k.CloseFD(end.dir) }() // O_PATH: nothing to flush
		}
		if err != nil {
			return err
		}
		if _, notPid := strconv.Atoi(end.leaf); notPid == nil && end.leafDir && onProcfs(end.dir) {
			return errAnotherProcess // a process's own folder: a procfs mounted with hidepid may hide it from the task
		}
		there = end.present
		return nil
	})
	return there, err
}

// mkdirOfWhatIsThere answers EEXIST, with no line, a mkdir that d refuses and whose name is there already, and reports
// whether it answered. The kernel looks the name up before it asks any permission question (filename_create), so without
// this loop the call would end so at every tier, refused by nothing: programs make a folder they need without a
// look first (mkdir -p, Node's recursive mkdir) and go on at EEXIST, where a refusal stops them.
//
// The name may go between the look and the answer. The answer is an errno, never CONTINUE, so the call makes nothing
// whatever the task changes meanwhile; at worst it reads EEXIST for a folder that was there a moment ago. A name this
// loop cannot look at stays refused.
func (l *Loop) mkdirOfWhatIsThere(n *notif, r *reader, d fsDecided, q mutationQuery) bool {
	if q.op != record.FSMkdir || d.verdict != record.VerdictRefused || l.observing() || r.failed || r.unreadPath != "" {
		return false
	}
	k, ok := l.k.(nameKernel)
	if !ok || !l.valid(n) {
		return false
	}
	there, err := k.NameExists(q)
	if !l.valid(n) {
		return true
	}
	if err != nil || !there {
		return false
	}
	if l.kernelFS != nil && l.kernelFS() {
		// As settleFS does for an answer of its own: a naming handed over earlier is not a later sample's.
		l.handed.put(handed{tid: n.pid, op: q.op, at: l.mono()})
	}
	l.respond(n, respErrno(unix.EEXIST))
	return true
}
