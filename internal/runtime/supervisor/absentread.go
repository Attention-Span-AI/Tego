// SPDX-License-Identifier: AGPL-3.0-only

//go:build amd64 || arm64

package supervisor

import (
	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/policy/decide"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// missingBesideAbsentRow is the answer for a read-open of a name that is not there and that only an absent built-in row's
// hold would refuse: name is under the folder the Landlock ruleset leaves out for the row (agent.AbsentRow.At) and not
// under the row itself, as ~/.config/curlrc is where ~/.config is missing and held for ~/.config/gh. The kernel's lookup
// fails first, with ENOENT, so nothing is refused; recorded as refused by that row, a file that does not exist counted as
// a secret the run had read, a High detection followed, and tego rules learn left out the address of the next send.
// The caller asks only after the walk said ENOENT. A name at or beneath a row keeps the refusal (the agent asked for the
// secret), and so does a file that is there, which the ruleset does refuse (ADR 0067 D3).
func (c *compiled) missingBesideAbsentRow(rules *decide.AdvisoryList, name, op string, flags int, dir bool) (fsDecided, bool) {
	rt := c.ruleTable()
	if rt == nil || op != record.FSOpen || !isRead(op, flags) || flags&unix.O_CREAT != 0 {
		return fsDecided{}, false
	}
	row, ok := rt.AbsentRowOf(name)
	if !ok || agent.Covers(row.Resolved, name) {
		return fsDecided{}, false
	}
	without := *rt
	without.AbsentDenyRead = nil
	rule, v, reason := decide.AdvisoryFS(&without, rules, name, op, flags, dir)
	return fsDecided{rule: rule, verdict: v, reason: reason}, true
}

// missingHeld gives a held open whose walk said ENOENT the verdict decideFS gives such a walk (missingBesideAbsentRow):
// a run that holds its reads decides the copied name as spelled (heldSpelling) and never walks it itself. Only the
// absent row's own refusal is taken again. A spelling the walk names (a "..") keeps its verdict: it was taken on the
// walk's name, not on the lexical clean that q.joined is.
func (l *Loop) missingHeld(h *heldPlan) {
	c := l.table.Load()
	absent, ok := decide.AbsentRead(c.ruleTable(), c.tier(), h.q.joined)
	if !ok || h.d.rule != absent || walkNamed(h.q.path) {
		return
	}
	dir := h.flags&unix.O_DIRECTORY != 0
	if m, ok := c.missingBesideAbsentRow(c.fsBoth, h.q.joined, record.FSOpen, h.flags, dir); ok {
		h.d.rule, h.d.verdict, h.d.reason = m.rule, m.verdict, m.reason
	}
}
