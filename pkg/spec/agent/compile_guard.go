// SPDX-License-Identifier: AGPL-3.0-only

package agent

import "time"

// scanGuardTime is the wall clock each of the compile's scans of places an agent can fill runs under: the expansion
// of the fs.watch and fs.deny_read globs, the built-in scan for .env files with the resolution of what it finds, the
// built-in deny_write search (all write entries together), the search for linked files beneath the deny_write
// targets, and the baseline's link inventory (one guard for each baseline folder).
//
// What a scan covers is decided by its count budgets alone (entries listed, directories examined, bytes read, files
// matched): the same tree, listed in the same order, gives the same table whether the machine is busy or quiet. A
// scan a count cuts says so in a warning and goes on with what it has; a directory that holds more entries than a
// count has left is cut in the order the file system lists it, before any sorting (listDir), so which of its entries
// are covered is that order's and can differ between two file systems. Where the agent sets what a single operation
// costs, by a walk through a chain of planted links, a work budget counted from the tree refuses the compile
// (scanOverBudget: the .env scan's envScanMaxLinks, the deny_write search's maxSearchLinks), so the outcome is the
// tree's on every machine. The clock is the backstop for what no count bounds (a directory on a slow disk, a cold
// cache, a walk an agent lengthens while the compile runs). A scan that is still running when its guard ends REFUSES
// the compile (scanOutOfTime) and never returns a shorter result. Before 2026-12-18 each scan had a time limit of 2 s
// (4 s for the search) that cut its result short with a warning, so a busy machine compiled fewer built-in refusals
// than a quiet one for the same contract.
//
// The value is at least ten times the longest compile over a tree of plain files and folders that exhausts a count
// budget, and not under 30 s: that compile took 1.3 s on the development machine, warm, so the floor is the value
// (docs/OPERATIONS.md, "A scan that runs out of time", has the measurements and the longest a refusal can take:
// every scan has its own guard and the compile goes on after a refusal). A file system call that blocks has no bound
// of its own: the guard is asked between operations.
const scanGuardTime = 30 * time.Second

// The scans that run under a guard, by the names a test gives one of them a clock by (compileOptions.scanClock).
const (
	scanGlob     = "glob"
	scanEnv      = "env"
	scanSearch   = "search"
	scanLinks    = "links"
	scanBaseline = "baseline"
)

// scanGuard is one scan's wall clock: when it ends, on the clock it reads. The zero guard never ends, which is what a
// search a test builds by hand has.
type scanGuard struct {
	end time.Time
	now func() time.Time
}

// over reports whether the guard has ended. A scan asks it between its operations, in the middle of every walk an
// agent can lengthen, and refuses the compile when it has.
func (g scanGuard) over() bool { return g.now != nil && g.now().After(g.end) }

// guardFrom is a guard that ends d after this reading of now.
func guardFrom(now func() time.Time, d time.Duration) scanGuard {
	return scanGuard{end: now().Add(d), now: now}
}

// scanGuard is the guard of the scan named, which starts now: scanGuardTime on the wall clock, unless a test gave the
// compile another length (scanGuard) or the scan another clock (scanClock).
func (k *compiler) scanGuard(scan string) scanGuard {
	now, d := time.Now, scanGuardTime
	if k.o.scanClock != nil {
		if clock := k.o.scanClock(scan); clock != nil {
			now = clock
		}
	}
	if k.o.scanGuard != 0 {
		d = k.o.scanGuard
	}
	return guardFrom(now, d)
}

// scanOutOfTime refuses the compile for a scan its guard ended: what names the scan and the place it reads, clears
// says what makes the refusal go away when compiling again does not.
func (k *compiler) scanOutOfTime(pos Pos, what, clears string) *Diagnostic {
	d := k.ds.errorf(pos, CodeUnenforced, "%s was still running after its time limit, %s, so the contract is not compiled: "+
		"a result cut short by the clock would hold fewer rules on a busy machine than on a quiet one", what, scanGuardTime).
		fix("compile again; if it is refused again, %s", clears)
	d.everyTier = true
	return d
}

// scanOverBudget refuses the compile for a scan whose tree holds more of what the agent sets the cost of than the
// scan's work budget: what names the scan and the place it reads, found what it counted against which budget, clears
// what makes the refusal go away. The count is the tree's, so the same tree is refused on every machine.
func (k *compiler) scanOverBudget(pos Pos, what, found, clears string) {
	k.ds.errorf(pos, CodeUnenforced, "%s found %s, so the contract is not compiled: a walk through a link costs what the links "+
		"behind it make it, which an agent that writes there can choose, so the scan counts such walks instead of timing them, "+
		"and the same tree is refused on every machine", what, found).
		fix("%s", clears).everyTier = true
}
