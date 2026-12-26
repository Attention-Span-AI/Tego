// SPDX-License-Identifier: AGPL-3.0-only

package livestatus

import (
	"encoding/json"
	"slices"
	"time"

	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// State is a live block's claim on its run now.
type State string

// The states, in the order Status decides them.
const (
	// Ended: the run has ended, so the block refuses nothing any more.
	Ended State = "ended"
	// RecordedOnly: the run is only watched (tier observe); its supervisor records what the block names and lets it
	// go on.
	RecordedOnly State = "recorded_only"
	// Waiting: the block is in the run's overlay, but the run's launcher has not yet recorded putting it in force.
	Waiting State = "waiting"
	// Partial: a path block the launcher put in force on a run whose supervisor does not see plain read opens, so it
	// refuses changes (writes, renames, deletes, opens for writing) but a plain read still goes through.
	Partial State = "partial"
	// PartlyKernel: a write or path block the launcher put in force on a run whose kernel decision plane decides file
	// changes itself (Facts.KernelDecidesChanges). The supervisor refuses what still reaches it, but the changes the
	// plane answers (write opens, creates, deletes, renames, truncates) never do, so the block does not cover them.
	PartlyKernel State = "partly_in_force"
	// InForce: the launcher recorded putting the block in force; the supervisor refuses what it names.
	InForce State = "in_force"
	// Dormant: a block unblocked for a while (its From is still ahead, ADR 0125 decision 4): it refuses nothing
	// until From. StatusAt decides it.
	Dormant State = "dormant"
	// Expired: a block whose time limit (its Until) has passed: it refuses nothing any more, though the overlay keeps
	// it for a while. StatusAt decides it.
	Expired State = "expired"
)

// The sentences, one per state. They have no subject (the page names the block) and name no engine part.
const (
	SentenceEnded        = "Ended with the run: it no longer refuses anything"
	SentenceRecordedOnly = "Recorded, not enforced: this run is only watched"
	SentenceWaiting      = "Waiting for the run to put it in force (about a second)"
	SentencePartial      = "Refuses changes now; reads are not seen in this run"
	// SentencePartlyKernel is a write or path block on a run whose kernel decides file changes: what it does not cover
	// is named, since "In force" would claim the changes the kernel answers too.
	SentencePartlyKernel = "Partly in force: file changes the kernel decides in this run (writes, creates, deletes, renames) are not covered"
	// SentencePartlyKernelNoReads is SentencePartlyKernel for a path block on a run that also does not see its reads.
	SentencePartlyKernelNoReads = "Partly in force: file changes the kernel decides in this run (writes, creates, deletes, renames) are not covered, and reads are not seen"
	SentenceInForce             = "In force: tego refuses it until the run ends"
	// SentenceInForceUntil is SentenceInForce for a block with a time limit.
	SentenceInForceUntil = "In force: tego refuses it until its time limit ends"
	SentenceDormant      = "Unblocked for a while: it refuses nothing until then"
	SentenceExpired      = "Ended by its time limit: it no longer refuses anything"
)

// The kinds Status knows, liveblock's. A write block refuses changes, which the supervisor of an enforcing run sees
// unless a kernel decision plane decides them (Facts.KernelDecidesChanges: tier 3's plane answers write opens,
// truncates and the named mutations in the kernel, with no notification, so a write block placed there refuses only
// what still reaches the supervisor, and is said to be partly in force, as a path block there is); so is a read block, which is placed only on
// a run that sees its reads (runact.Block and `tego block` refuse one elsewhere, since it would refuse nothing there).
// A read or write block is placed only on a run whose launcher knows those kinds (Facts.NarrowKinds).
const (
	KindExec  = "exec"
	KindNet   = "net"
	KindPath  = "path"
	KindRead  = "read"
	KindWrite = "write"
)

// Facts is what a run's record says about how it can enforce a live block.
type Facts struct {
	// Observe is a run that only watches: run_start's tier is observe (tego watch, --observe).
	Observe bool
	// ReadsSeen is a run whose supervisor sees every read open: run_start's fs_reads says held, or reads_notified
	// says notified (record: full, an fs.read gate, an fs.ask_read entry, held reads, reason.reads). A path block
	// refuses reads only on such a run.
	ReadsSeen bool
	// Ended is a run whose run_end was read.
	Ended bool
	// RecordMinor is run_start's record_minor: the revision of the launcher that writes the run's ledger and reads its
	// overlay. 0 when run_start says none or could not be read.
	RecordMinor int
	// KernelDecidesChanges is a run whose run_start names a decision plane that decides fs changes in the kernel
	// (decision_plane lsm or fmod_ret): there a write open, a truncate or a rename the plane answers never reaches the
	// supervisor, so a write block cannot be promised to refuse it.
	KernelDecidesChanges bool
	// PlaneBlocks is a run whose launcher puts path, read and write blocks in force in its kernel decision plane too (the
	// run directory's liveblock.PlaneName mark, ADR 0124): there the plane refuses the changes, and
	// the reads, it decides, so such a block is in force on a KernelDecidesChanges run. The ledger does not carry it; a
	// reader that has the run directory sets it.
	PlaneBlocks bool
	// Timed is a run whose launcher reads a time limit on a live block or unblock and records its end
	// (record.MinorLiveModes, ADR 0125): an older launcher refuses the whole overlay once it holds one.
	Timed bool
	// Adjustable is a run whose run_start says live_mode adjustable (ADR 0125): its fence entries may be lifted and
	// restored while it runs. False is a Locked run.
	Adjustable bool
	// Fence is an Adjustable run's fence as its run_start lists it; nil on a Locked run.
	Fence []record.LiveFenceEntry
	// Derived are the programs the run admits because a store wrapper an entry resolves to starts them (run_start's
	// derived_execs); a fence entry's lift lets those run with it (AlsoRuns).
	Derived []record.DerivedExec
	// Started is a run whose run_start line was read: the facts above are its own. False is a run whose launcher has not
	// written that line yet (it holds the run's lock a few seconds before), or one whose
	// first line cannot be read (StartUnreadable): no fact is known, and a writer refuses what depends on one as not
	// known, never as Locked or as an older launcher (liveblock.ErrStarting, liveblock.ErrStartUnreadable).
	Started bool
	// StartUnreadable is a run whose first record line is there and is not a run_start this build can read: it does
	// not decode (a damaged line, or one a newer tego wrote), it is another kind of line, its payload does not decode,
	// or the ledger cannot be read. Waiting does not make it readable, so a writer never says "try again"
	// (liveblock.ErrStartUnreadable). Started is false with it.
	StartUnreadable bool
	// RunCommandGrant is run_start's run_command_grant: the file the command given on tego run's command line was
	// granted as, with any arguments. "" when the run was started from the contract's own command.
	RunCommandGrant string
}

// ReadsDecided reports whether a read block refuses the run's reads: its supervisor sees every read open (ReadsSeen),
// or its kernel decision plane decides them and its launcher puts blocks in force there (PlaneBlocks).
func (f Facts) ReadsDecided() bool { return f.ReadsSeen || (f.KernelDecidesChanges && f.PlaneBlocks) }

// NarrowKinds reports whether the run's launcher knows the read and write live blocks (record.MinorLiveControl). An
// older launcher fails to read an overlay holding one, keeps the blocks it last read and ignores every later change
// until that block is removed, so such a block is never placed on its run.
func (f Facts) NarrowKinds() bool { return f.RecordMinor >= record.MinorLiveControl }

// Result is a live block's state and the sentence that says it.
type Result struct {
	State    State  `json:"state"`
	Sentence string `json:"sentence"`
}

// Status is the claim of a live block of kind (exec, net, path, read or write) on a run with facts f: serial is the overlay serial
// of the change that added the block (the overlay's own serial when that change is no longer listed), confirmed the
// highest serial the run's launcher recorded putting in force. The first rule that matches decides:
//   - an ended run: Ended;
//   - a watched run: RecordedOnly, since its supervisor continues every action it would refuse;
//   - a serial the launcher has not confirmed (confirmed < serial): Waiting;
//   - a write or path block on a run whose kernel decides file changes: PartlyKernel;
//   - a path block on a run that does not see its reads: Partial;
//   - otherwise InForce.
//
// An unknown kind is decided as exec and net are.
func Status(kind string, f Facts, serial, confirmed uint64) Result {
	switch {
	case f.Ended:
		return Result{Ended, SentenceEnded}
	case f.Observe:
		return Result{RecordedOnly, SentenceRecordedOnly}
	case confirmed < serial:
		return Result{Waiting, SentenceWaiting}
	case (kind == KindWrite || kind == KindPath || kind == KindRead) && f.KernelDecidesChanges && f.PlaneBlocks:
		// The plane refuses what it decides too, reads included (ADR 0124).
		return Result{InForce, SentenceInForce}
	case (kind == KindWrite || kind == KindPath) && f.KernelDecidesChanges:
		if kind == KindPath && !f.ReadsSeen {
			return Result{PartlyKernel, SentencePartlyKernelNoReads}
		}
		return Result{PartlyKernel, SentencePartlyKernel}
	case kind == KindPath && !f.ReadsSeen:
		return Result{Partial, SentencePartial}
	}
	return Result{InForce, SentenceInForce}
}

// StatusAt is Status for a block that may carry a time limit (liveblock.Entry's From and Until, ADR 0125 decision 4),
// judged at now. The first rule that matches decides:
//   - an ended run: Ended; a watched run: RecordedOnly (as Status);
//   - until set and now at or past it: Expired;
//   - from set and now before it: Dormant;
//   - otherwise Status, saying "until its time limit ends" for an in-force block with an until.
//
// now is the wall clock of whoever shows the state, and it is the only clock this looks at. The launcher judges each
// limit on its wall clock and on CLOCK_BOOTTIME, ending a block only when both have passed its until and an unblock as
// soon as either has passed its from, so after a clock step this can say Expired or Dormant for a block the run still
// refuses, and the reverse. A view that has the run's lines uses StatusRecorded, which takes the launcher's own word;
// this stays for a caller that has none, and for what StatusRecorded does with a record read only in part.
func StatusAt(kind string, f Facts, serial, confirmed uint64, now, from, until time.Time) Result {
	switch {
	case f.Ended || f.Observe:
		return Status(kind, f, serial, confirmed)
	case !until.IsZero() && !now.Before(until):
		return Result{Expired, SentenceExpired}
	case !from.IsZero() && now.Before(from):
		return Result{Dormant, SentenceDormant}
	}
	r := Status(kind, f, serial, confirmed)
	if r.State == InForce && !until.IsZero() {
		r.Sentence = SentenceInForceUntil
	}
	return r
}

// Refuses reports whether a block in state s refuses at least part of what it names now.
func (s State) Refuses() bool { return s == InForce || s == Partial || s == PartlyKernel }

// FromStart is the facts a run_start payload gives (Ended is left false: run_end says that).
func FromStart(p *record.RunStartPayload) Facts {
	if p == nil {
		return Facts{}
	}
	f := facts(p.Tier, p.FSReads, p.ReadsNotified, p.DecisionPlane)
	f.RecordMinor = p.RecordMinor
	f.RunCommandGrant = p.RunCommandGrant
	f.live(p.LiveMode, p.LiveFence)
	f.Derived = p.DerivedExecs
	f.Started = true
	return f
}

// live sets the facts of the run's time limits and mode from its record_minor, live_mode and live_fence. A run is
// Adjustable only when its revision knows the mode and it lists its fence: a line that says less is Locked, the
// claim that promises least.
func (f *Facts) live(mode string, fence *record.LiveFence) {
	f.Timed = f.RecordMinor >= record.MinorLiveModes
	if f.Timed && mode == record.LiveModeAdjustable && fence != nil {
		f.Adjustable = true
		f.Fence = fence.Entries
	}
}

// AlsoRuns are the programs a lift of the exec fence entry on value lets run besides the entry's own file: the files a
// store wrapper's walk derived from it (their chain starts at the entry's file), which the run holds refused with the
// entry. Only entries of this run's table whose chain starts at value count.
func (f Facts) AlsoRuns(value string) []string {
	var out []string
	for _, d := range f.Derived {
		if len(d.Chain) > 0 && d.Chain[0] == value && !slices.Contains(out, d.Path) {
			out = append(out, d.Path)
		}
	}
	return out
}

// FenceKeys are the run's fence entries as a live block names them, kind:value, in the contract's order.
func (f Facts) FenceKeys() []string {
	keys := make([]string, 0, len(f.Fence))
	for _, e := range f.Fence {
		keys = append(keys, e.Kind+":"+e.Value)
	}
	return keys
}

// InFence is the fence entry of kind on value (normalized as a live block's), if the run's fence lists one.
func (f Facts) InFence(kind, value string) (record.LiveFenceEntry, bool) {
	for _, e := range f.Fence {
		if e.Kind == kind && e.Value == value {
			return e, true
		}
	}
	return record.LiveFenceEntry{}, false
}

// FromStartJSON is FromStart of a run_start payload as the ledger holds it (record.Event.Payload). A payload that does
// not decode gives no facts but StartUnreadable: an enforcing run that does not see its reads, the claim that promises
// least.
func FromStartJSON(raw []byte) Facts {
	var p struct {
		Tier          string                `json:"tier"`
		FSReads       *record.FSReads       `json:"fs_reads"`
		ReadsNotified *record.ReadsNotified `json:"reads_notified"`
		RecordMinor   int                   `json:"record_minor"`
		DecisionPlane string                `json:"decision_plane"`
		LiveMode      string                `json:"live_mode"`
		LiveFence     *record.LiveFence     `json:"live_fence"`
		DerivedExecs  []record.DerivedExec  `json:"derived_execs"`

		RunCommandGrant string `json:"run_command_grant"`
	}
	if json.Unmarshal(raw, &p) != nil {
		return Facts{StartUnreadable: true}
	}
	f := facts(p.Tier, p.FSReads, p.ReadsNotified, p.DecisionPlane)
	f.RecordMinor = p.RecordMinor
	f.RunCommandGrant = p.RunCommandGrant
	f.live(p.LiveMode, p.LiveFence)
	f.Derived = p.DerivedExecs
	f.Started = true
	return f
}

func facts(tier string, fs *record.FSReads, rn *record.ReadsNotified, plane string) Facts {
	return Facts{
		Observe:              backend.Tier(tier) == backend.TierObserve,
		ReadsSeen:            (fs != nil && fs.Reads == record.FSReadsHeld) || (rn != nil && rn.Notified),
		KernelDecidesChanges: plane == record.DecisionPlaneLSM || plane == record.DecisionPlaneFmodRet,
	}
}
