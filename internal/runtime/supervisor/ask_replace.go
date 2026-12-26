// SPDX-License-Identifier: AGPL-3.0-only

//go:build amd64 || arm64

package supervisor

import (
	"strings"
	"sync"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/fifo"
	"github.com/attention-span-ai/tego/internal/liveblock"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// git, cp, mv and install replace a file by removing it and making it again, and an editor by moving it aside first. In an
// fs.ask scope each step is held, so a yes to the first with nobody there for the second left no file (ADR 0047, the
// amendment "one yes covers a file's replacement"). The question about the first step therefore says that a yes also
// covers the second (ask.Request.CoversCreate), and the supervisor keeps that as a replacePermit until the name is opened.

// maxReplacePermits bounds the permits a run keeps. The oldest goes first, and the create it covered is asked.
const maxReplacePermits = 64

// replacePermits holds the run's permits by the freed name's whole path, as the person was shown it.
type replacePermits struct {
	mu sync.Mutex
	m  *fifo.Map[string, replacePermit]
}

// replacePermit is one create that the answer to the ask askID covers, while replaceFacts still hold.
type replacePermit struct {
	replaceFacts
	askID string
}

// replaceFacts is what must be the same at the create as when the name was freed: the process, by its number and its start
// time, the folder, and the rules and live blocks in force.
type replaceFacts struct {
	pid   int
	start uint64
	dir   fileID
	rules *compiled
	live  *liveblock.Set
}

// replaceFactsOf reads the facts for n's process, which is held in its call, and the folder dir.
func (l *Loop) replaceFactsOf(n *notif, dir fileID) (replaceFacts, bool) {
	pid := l.tgidOfNotif(n)
	_, start, err := l.k.ProcStat(pid)
	if err != nil || !l.valid(n) {
		return replaceFacts{}, false
	}
	c := l.table.Load()
	return replaceFacts{pid: pid, start: start, dir: dir, rules: c, live: c.blocks()}, true
}

// freesFile reports whether h takes a regular file's name away so that the name can be written anew: a removal, or a move
// to another name. A move that puts a finished temporary file in place (f.tmp.12 to f) does not: nobody writes that name
// again, and a person asked about it should not have to read of it.
func (h *heldMutation) freesFile() bool {
	switch h.q.op {
	case record.FSUnlink:
		return h.ends[0].leafReg
	case record.FSRename:
		return h.ends[0].leafReg && h.q.args.flags&unix.RENAME_EXCHANGE == 0 && !temporaryOf(h.ends[0].leaf, h.ends[1].leaf)
	}
	return false
}

// temporaryOf reports whether name is target with something added, or the same behind a dot, as a tool names the file it
// will put at target.
func temporaryOf(name, target string) bool {
	if hidden := "." + target; strings.HasPrefix(name, hidden) {
		return name != hidden
	}
	return name != target && strings.HasPrefix(name, target)
}

// settleReplace brings the permits in line with h, which was just made for n: a name h took or made has a new history, so a
// permit on it is over, and covered gives the name h freed its own.
func (l *Loop) settleReplace(n *notif, h *heldMutation, covered bool) {
	var p replacePermit
	if covered {
		p.askID = n.askID
		p.replaceFacts, covered = l.replaceFactsOf(n, h.ends[0].dirID)
	}
	l.replaces.mu.Lock()
	defer l.replaces.mu.Unlock()
	for i := range h.ends {
		l.replaces.takeLocked(h.ends[i].path())
	}
	if covered {
		if l.replaces.m == nil {
			l.replaces.m = fifo.New[string, replacePermit](maxReplacePermits)
		}
		l.replaces.m.Put(h.ends[0].path(), p)
	}
}

// takeReplace spends the permit on the name h opens, whoever opens it, and reports the ask whose answer covers this open:
// the first create of the name by the process that freed it, with nothing changed since.
func (l *Loop) takeReplace(n *notif, h *heldAskOpen) (askID string, covered bool) {
	l.replaces.mu.Lock()
	p, held := l.replaces.takeLocked(h.resolved)
	l.replaces.mu.Unlock()
	if !held || h.missing == "" {
		return "", false
	}
	var dir unix.Stat_t
	if unix.Fstat(h.fd, &dir) != nil {
		return "", false
	}
	now, ok := l.replaceFactsOf(n, fileID{dev: dir.Dev, ino: dir.Ino})
	return p.askID, ok && now == p.replaceFacts
}

func (r *replacePermits) takeLocked(path string) (replacePermit, bool) {
	p, ok := r.m.Get(path)
	if ok {
		r.m.Delete(path)
	}
	return p, ok
}
