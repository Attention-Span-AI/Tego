// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/attention-span-ai/tego/internal/check/livestatus"
	"github.com/attention-span-ai/tego/internal/check/livetime"
	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/internal/liveblock"
	"github.com/attention-span-ai/tego/internal/runlock"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

func init() {
	register(cmdBlock)
	register(cmdUnblock)
}

// blockJSONVersion is the version of `tego block --list --json`; a field is added without a bump, one is never
// renamed or dropped under the same number.
const blockJSONVersion = 1

// codeNotRunning is the diagnostic of a live block asked of a run no launcher holds.
const codeNotRunning = "not-running"

// codeReadsUnseen is the diagnostic of a read block asked of a run whose supervisor does not see its reads.
const codeReadsUnseen = "reads-unseen"

// codePlaneClock is the diagnostic of an unblock for a while of a file block asked of a run whose launcher cannot give its
// kernel decision plane the kernel's clock (liveblock.ErrNoPlaneClock): it would not take effect in the kernel.
const codePlaneClock = "plane-clock"

// codeOldLauncher is the diagnostic of a read or write block asked of a run whose launcher predates those kinds
// (run_start record_minor below record.MinorLiveControl).
const codeOldLauncher = "launcher-too-old"

// cmdBlock is `tego block <run> <exec|net|path|read|write> <value>` and `tego block --list <run> [--json]`: a live block
// on a running run (internal/liveblock), the same overlay the dashboard's Block writes. The run's launcher reads it
// within about a second, and its supervisor then refuses what the block names with EACCES and a refused line carrying
// the rule live.block[<kind>:<value>]. A block only tightens, and from inside a run it must name that same run
// (refuseCrossRun, [governed]). It is refused for a run that has ended, for a read block on a run whose supervisor
// does not see reads (a write block refuses changes only), and, with a time limit, for a launcher older than time
// limits ([launcher-too-old]), all with exit 1. On a tego watch run the block is written and recorded but refuses
// nothing: the first line says "marked", not "blocked", and the next "recorded, not enforced" (exit 0). A relative
// path is read against the working directory. --list prints
// the run's blocks now, also for an ended run, each with its state (internal/check/livestatus).
//
// --for <duration> or --until <time> gives the block a time limit (ADR 0125 decision 4, internal/check/livetime): it
// ends by itself, and the launcher records live-block-expired. A limit never shortens a block already held: the later
// end stays.
//
// These refusals are liveblock's (liveblock.CheckBlock), which the dashboard makes too. An exec block says what its
// value reaches beyond its own name (liveblock.ReachOf): a file with other names, as a multi-call program's applets
// are, is refused under each of them, since the launcher matches the file's identity, and a bare name on no folder of
// this PATH, or a path that is no file, names nothing here now.
func cmdBlock() Command {
	var list, asJSON bool
	var lim liveLimit
	return Command{
		Name:    "block",
		Summary: "refuse a program, a destination or a path in a running run, now",
		Usage:   "<run> <exec|net|path|read|write> <value> [--for D | --until T] | --list <run> [--json]",
		Flags: func(fs *flag.FlagSet) {
			fs.BoolVar(&list, "list", false, "list the run's live blocks instead of adding one")
			fs.BoolVar(&asJSON, "json", false, "with --list: print the blocks as JSON")
			lim.flags(fs, "the block ends by itself")
		},
		Run: func(ctx context.Context, fs *flag.FlagSet, stdout, stderr io.Writer) int {
			if list {
				if fs.NArg() != 1 {
					message(stderr, "", 0, 0, "tego block: --list takes exactly one run id", codeUsage)
					return identity.ExitUsage // R25: usage error
				}
				if lim.set() {
					message(stderr, "", 0, 0, "tego block: --for and --until go with a block, not with --list", codeUsage)
					return identity.ExitUsage // R25: usage error
				}
				return runBlockList(fs.Arg(0), asJSON, stdout, stderr)
			}
			if asJSON {
				message(stderr, "", 0, 0, "tego block: --json goes with --list", codeUsage)
				return identity.ExitUsage // R25: usage error
			}
			return blockChange(ctx, "block", true, lim, fs, stdout, stderr)
		},
	}
}

// liveLimit is the --for and --until flags of a live change: block, unblock, lift and grant.
type liveLimit struct{ forArg, untilArg string }

// flags declares --for and --until; ends says what happens at the limit.
func (l *liveLimit) flags(fs *flag.FlagSet, ends string) {
	fs.StringVar(&l.forArg, "for", "", "a time limit after which "+ends+" (45m, 72h, 3d, 1d12h, 7w)")
	fs.StringVar(&l.untilArg, "until", "", "a time limit at which "+ends+` ("17:00", "tomorrow 09:00", "Fri 17:00", "2026-11-14 17:00")`)
}

// set reports whether either flag was given.
func (l liveLimit) set() bool { return l.forArg != "" || l.untilArg != "" }

// until is the limit's instant read now on this machine's clock and zone (livetime.Parse): zero with neither flag.
func (l liveLimit) until(now time.Time) (time.Time, error) {
	return livetime.Parse(l.forArg, l.untilArg, now, time.Local)
}

// describeUntil says a limit at t as livetime.Describe does, against this machine's clock and zone.
func describeUntil(t time.Time) string { return livetime.Describe(t, time.Now(), time.Local) }

// cmdUnblock is `tego unblock <run> <exec|net|path|read|write> <value>`: it removes a live block `tego block` or the dashboard
// added. Removing a block removes only what it added; whatever the contract refuses stays refused. A run that has
// ended is refused as `tego block` refuses it (exit 1, [not-running]), and as the dashboard's Remove is: its blocks
// ended with it, and its overlay is left as `tego block --list` shows it.
//
// With --for or --until it is an unblock for a while (ADR 0125 decision 4): the block stays in the overlay, refuses
// nothing until the limit, and refuses again from then on; the run's launcher records live-unblock-expired. A limit at
// or after the block's own end removes it for good, since it would never refuse again.
func cmdUnblock() Command {
	var lim liveLimit
	return Command{
		Name:    "unblock",
		Summary: "remove a live block from a running run, for good or for a while",
		Usage:   "<run> <exec|net|path|read|write> <value> [--for D | --until T]",
		Flags: func(fs *flag.FlagSet) {
			lim.flags(fs, "the block refuses again")
		},
		Run: func(ctx context.Context, fs *flag.FlagSet, stdout, stderr io.Writer) int {
			return blockChange(ctx, "unblock", false, lim, fs, stdout, stderr)
		},
	}
}

// blockChange is the body of block and unblock: validate the arguments and the time limit, find the run, refuse one
// that has ended, and add or remove the entry under the overlay's lock.
func blockChange(ctx context.Context, name string, add bool, lim liveLimit, fs *flag.FlagSet, stdout, stderr io.Writer) int {
	if fs.NArg() != 3 {
		message(stderr, "", 0, 0, "tego "+name+": exactly <run> <exec|net|path|read|write> <value>", codeUsage)
		return identity.ExitUsage // R25: usage error
	}
	until, err := lim.until(time.Now())
	if err != nil {
		message(stderr, "", 0, 0, "tego "+name+": "+err.Error(), codeUsage)
		return identity.ExitUsage // R25: usage error
	}
	kind, err := liveblock.ParseKind(fs.Arg(1))
	if err == nil {
		raw := fs.Arg(2)
		if kind.Access() != 0 { // a path, read or write block names a path
			if raw, err = absPathValue(raw); err != nil {
				message(stderr, "", 0, 0, "tego "+name+": "+err.Error(), codeUsage)
				return identity.ExitUsage // R25: usage error
			}
			if raw != strings.TrimSpace(fs.Arg(2)) {
				// A relative path is read against the working directory, as a shell user means it; say which file.
				fmt.Fprintf(stderr, "tego %s: path %s is %s\n", name, record.Printable(fs.Arg(2)), record.Printable(filepath.Clean(raw)))
			}
		}
		var value string
		if value, err = liveblock.Normalize(kind, raw); err == nil {
			return applyBlock(ctx, name, add, fs.Arg(0), kind, value, until, stdout, stderr)
		}
	}
	message(stderr, "", 0, 0, "tego "+name+": "+err.Error(), codeUsage)
	return identity.ExitUsage // R25: usage error
}

// absPathValue is a path block's value made absolute against the working directory; an absolute one, or one Normalize
// will refuse anyway (empty), is returned as given. A leading ~ or ~/ (left unexpanded when the shell got it quoted)
// is the caller's home, as a shell user means it, not a folder named "~" under the working directory; ~user is
// refused with a hint, since guessing another user's home could block the wrong file.
func absPathValue(v string) (string, error) {
	v = strings.TrimSpace(v)
	if v == "~" || strings.HasPrefix(v, "~/") {
		home, err := os.UserHomeDir()
		if err != nil || !filepath.IsAbs(home) {
			return "", fmt.Errorf("path %q: the home directory is not known, so ~ cannot be read; write the full path", v)
		}
		return filepath.Join(home, strings.TrimPrefix(v, "~")), nil
	}
	if strings.HasPrefix(v, "~") {
		return "", fmt.Errorf("path %q: ~name is not expanded; write the full path", v)
	}
	if v == "" || filepath.IsAbs(v) {
		return v, nil
	}
	abs, err := filepath.Abs(v)
	if err != nil {
		return "", fmt.Errorf("path %q: the working directory cannot be read to make it absolute: %w", v, err)
	}
	return abs, nil
}

// liveBlock is one block added to or removed from a run: which, on what, and until when (zero: no end).
type liveBlock struct {
	name, run string
	add       bool
	kind      liveblock.Kind
	value     string
	until     time.Time
}

// applyBlock adds or removes the block of kind on value on the run ref names, until until (zero: no end).
func applyBlock(ctx context.Context, name string, add bool, ref string, kind liveblock.Kind, value string, until time.Time, stdout, stderr io.Writer) int {
	if !add && refuseGoverned(name, stderr) { // a block only takes away; lifting one is the governed agent's to ask for
		return identity.ExitFinding
	}
	dir, run, code := blockRun(name, ref, stderr)
	if code != identity.ExitOK {
		return code
	}
	if add && refuseCrossRun(name, run, stderr) { // a governed agent may narrow its own run, never another's
		return identity.ExitFinding
	}
	held, _, err := runlock.ProbeLock(dir)
	if err != nil {
		return liveRunFailed(name, dir, err, stderr)
	}
	facts := startFacts(dir)
	b := liveBlock{name: name, run: run, add: add, kind: kind, value: value, until: until}
	if code := b.check(dir, liveTarget(run, held, facts), stderr); code != identity.ExitOK {
		return code
	}
	word, after, err := b.update(ctx, dir)
	if err != nil {
		code, exit := codeIO, identity.ExitError
		if errors.Is(err, liveblock.ErrInvalid) {
			code, exit = codeUsage, identity.ExitUsage
		}
		message(stderr, "", 0, 0, "tego "+name+": "+err.Error(), code)
		return exit
	}
	// A path written through a link is blocked by where it leads too, since the supervisor matches a file action by
	// where its lookup lands. The block is in force with its value alone already; its real path is worked out now,
	// with a budget, and added in a second write, which only narrows (liveblock.AddReal).
	var link liveblock.RealOutcome
	if add {
		var rerr error
		if link, rerr = liveblock.AddReal(ctx, dir, run, kind, value, after); rerr != nil {
			fmt.Fprintf(stderr, "tego %s: the path the block leads to could not be added: %v\n", name, rerr)
		}
	}
	b.say(stdout, word, facts, after, link)
	return identity.ExitOK
}

// check refuses a change the run's launcher cannot honour. The refusals are liveblock's, which runact makes for the
// dashboard too: a run that has ended is refused a block and an unblock alike, and a launcher too old for the change,
// or blind to the reads a read block would refuse, is refused it.
func (b liveBlock) check(dir string, target liveblock.Target, stderr io.Writer) int {
	target.TakesWords = liveblock.TakesWords(dir)
	target.PlaneHeld, target.PlaneClock = liveblock.TakesPlaneHeld(dir), liveblock.TakesPlaneClock(dir)
	if err := liveblock.CheckBlock(target, b.kind, b.add, b.until); err != nil {
		return blockRefused(b.name, b.run, b.add, b.value, err, stderr)
	}
	if b.kind == liveblock.KindExec && liveblock.IsWords(b.value) {
		if err := liveblock.CheckWords(target, b.add); err != nil {
			return blockRefused(b.name, b.run, b.add, b.value, err, stderr)
		}
	}
	return identity.ExitOK
}

// update writes the change under the overlay's lock. It returns what happened (a word) and the block the overlay holds
// after it; Kind "" when it holds none.
func (b liveBlock) update(ctx context.Context, dir string) (word string, after liveblock.Entry, err error) {
	by := liveblock.By(blockVia())
	_, err = liveblock.Update(ctx, dir, b.run, func(o *liveblock.Overlay) (bool, error) {
		var ok bool
		var err error
		// With a zero until AddUntil is Add and RemoveUntil is Remove: an untimed change is what it always was.
		if b.add {
			_, ok, err = o.AddUntil(b.kind, b.value, by, time.Now(), b.until)
		} else {
			_, ok, err = o.RemoveUntil(b.kind, b.value, by, time.Now(), b.until)
		}
		word = liveblock.BlockWord(b.add, ok)
		after, _ = o.Find(b.kind, b.value)
		return ok, err
	})
	return word, after, err
}

// markedWords replace a block's words on a watched run's first line: nothing is refused there.
var markedWords = map[string]string{liveblock.WordBlocked: "marked", liveblock.WordAlreadyBlocked: "already marked"}

// say tells what the change did and what it does to this run. The first line keeps its form, "<run>: <word> <rule>",
// for scripts.
func (b liveBlock) say(stdout io.Writer, word string, facts livestatus.Facts, after liveblock.Entry, link liveblock.RealOutcome) {
	run, kind, value := b.run, b.kind, b.value
	first := word
	if w, ok := markedWords[word]; ok && facts.Observe {
		first = w
	}
	fmt.Fprintf(stdout, "%s: %s %s\n", run, first, liveblock.Rule(kind, value))
	if !b.until.IsZero() {
		fmt.Fprintln(stdout, limitWords(b.add, word, b.until, after))
	}
	switch {
	case b.add && facts.Observe:
		// A watched run's supervisor continues every refusal (tego watch records only), so the block refuses nothing.
		fmt.Fprintf(stdout, "recorded, not enforced: run %s is a tego watch run, so matching actions are recorded and go on.\n", run)
	case word == liveblock.WordBlocked:
		sayBlocked(stdout, run, kind, value, facts)
	case word == liveblock.WordRemoved:
		fmt.Fprintf(stdout, "The run's launcher lifts it within about a second; what the contract refuses stays refused (tego block --list %s).\n", run)
	}
	if line := realWords(run, kind, value, link); line != "" {
		fmt.Fprintln(stdout, line)
	}
	if b.add && word == liveblock.WordBlocked && !facts.Observe {
		for _, line := range otherNamesWords(kind, value, link.Real) {
			fmt.Fprintln(stdout, line)
		}
	}
}

// sayBlocked is what a new block does on a run that enforces it: when it takes hold, and what it does not cover.
func sayBlocked(stdout io.Writer, run string, kind liveblock.Kind, value string, facts livestatus.Facts) {
	partly := facts.KernelDecidesChanges && !facts.PlaneBlocks && (kind == liveblock.KindPath || kind == liveblock.KindWrite)
	if partly {
		// The kernel plane answers this run's write opens and file changes without asking the supervisor, which is the
		// only part that applies a live block: say so rather than "in force".
		fmt.Fprintf(stdout, "The run's launcher puts it partly in force within about a second; check with: tego block --list %s\n", run)
		fmt.Fprintln(stdout, partlyKernelWords)
	} else {
		fmt.Fprintf(stdout, "The run's launcher puts it in force within about a second; check with: tego block --list %s\n", run)
	}
	if kind == liveblock.KindPath && !facts.ReadsDecided() {
		fmt.Fprintln(stdout, "This run's reads are not seen, so the block refuses changes to it; reading it still works.")
	}
	if kind == liveblock.KindWrite {
		fmt.Fprintln(stdout, "It refuses changes (writes, creates, deletes, renames); reading it still works.")
	}
	switch {
	case kind == liveblock.KindExec && liveblock.IsWords(value):
		fmt.Fprintln(stdout, wordsNote(value))
	case kind == liveblock.KindExec:
		if line := execWords(run, value, execReach(value, os.Getenv("PATH"))); line != "" {
			fmt.Fprintln(stdout, line)
		}
	}
}

// partlyKernelWords is what a write or path block says on a run whose kernel decision plane decides file changes
// (livestatus.Facts.KernelDecidesChanges): the plane answers write opens, creates, deletes, renames and truncates in
// the kernel without asking the supervisor, and only the supervisor applies a live block.
const partlyKernelWords = "Partly in force: the kernel decides file changes in this run, so this block refuses only what still " +
	"reaches tego's supervisor. The writes, creates, deletes, renames and truncates the kernel answers are not covered; " +
	"the contract's own rules still apply to them."

// blockOtherNames is the mount table's list of the other names of a blocked file (agent.OtherNames, the computation the
// run's launcher makes when it puts the block in force); replaced in tests.
var blockOtherNames = agent.OtherNames

// otherNamesWords says, for a path, read or write block, that the mount table could not list every other name of the
// file (the value's, and the real path's when it leads elsewhere), when that is so: the block then refuses the file under
// the names that were listed and its own, and no more (ADR 0011). Nothing when the list
// is whole, and for a block of another kind.
func otherNamesWords(kind liveblock.Kind, value, real string) []string {
	if kind != liveblock.KindPath && kind != liveblock.KindRead && kind != liveblock.KindWrite || !strings.HasPrefix(value, "/") {
		return nil
	}
	var out []string
	for _, v := range []string{value, real} {
		if v == "" {
			continue
		}
		if _, err := blockOtherNames(v); err != nil {
			out = append(out, fmt.Sprintf("The mount table could not list every name of %s (%s): the block refuses the names it listed "+
				"and that one, and no more. A name made by a mount that is not in the table stays open.", record.Printable(v), record.Printable(err.Error())))
		}
	}
	return out
}

// blockRefused writes the refusal of a block or an unblock (liveblock.CheckBlock), in its words naming the run, with
// what to type instead where the terminal has something to offer, and returns exit 1.
func blockRefused(name, run string, add bool, value string, err error, stderr io.Writer) int {
	hint := ""
	path := "block the path instead"
	if cmd := blockCommand(run, liveblock.KindPath, value); cmd != "" {
		path += " (" + cmd + ")"
	}
	switch {
	case errors.Is(err, liveblock.ErrNotRunning) && add:
		hint = "; for its next run, make it a rule of the contract (tego rule)"
	case errors.Is(err, liveblock.ErrNotRunning):
		hint = fmt.Sprintf(" (tego block --list %s shows what it had)", run)
	case errors.Is(err, liveblock.ErrOldLauncher):
		// An older launcher fails to read an overlay holding this kind: it would keep its last blocks and ignore every
		// later change, tego unblock included, until this block is removed. It enforces a path block.
		hint = "; " + path + ", or make it a rule for its next run (tego rule)"
	case errors.Is(err, liveblock.ErrReadsUnseen):
		hint = "; " + path + ", which refuses changes to it"
	case errors.Is(err, liveblock.ErrNoWords):
		hint = "; for its next run, make it a rule of the contract (tego rule)"
	}
	message(stderr, "", 0, 0, "tego "+name+": "+liveblock.RunWords(err)+hint, liveCode(err))
	return identity.ExitFinding
}

// liveCode is the diagnostic code of a live change refused before it was written (liveblock's refusals); codeIO for
// any other error.
func liveCode(err error) string {
	switch {
	case errors.Is(err, liveblock.ErrNotRunning):
		return codeNotRunning
	case errors.Is(err, liveblock.ErrNoTimeLimits), errors.Is(err, liveblock.ErrOldLauncher), errors.Is(err, liveblock.ErrNoNote),
		errors.Is(err, liveblock.ErrNoWords):
		return codeOldLauncher
	case errors.Is(err, liveblock.ErrReadsUnseen):
		return codeReadsUnseen
	case errors.Is(err, liveblock.ErrNoPlaneClock):
		return codePlaneClock
	case errors.Is(err, liveblock.ErrLocked):
		return codeLocked
	case errors.Is(err, liveblock.ErrOutsideFence):
		return codeOutsideFence
	case errors.Is(err, liveblock.ErrNoKey):
		return codeNoKey
	case errors.Is(err, liveblock.ErrStarting):
		return codeStarting
	case errors.Is(err, liveblock.ErrStartUnreadable):
		return codeStartUnreadable
	}
	return codeIO
}

// liveTarget is liveblock's Target of run, held or not by a launcher, from the facts its run_start gives: what
// liveblock.CheckBlock and liveblock.CheckFence decide on, as runact's own does for the dashboard.
func liveTarget(run string, held bool, f livestatus.Facts) liveblock.Target {
	return liveblock.Target{Run: run, Running: held, Timed: f.Timed, NarrowKinds: f.NarrowKinds(), ReadsSeen: f.ReadsDecided(),
		Adjustable: f.Adjustable, Starting: !f.Started, StartUnreadable: f.StartUnreadable}
}

// wordsNote says what a block on a command's words refuses and how it decides: the same commands an exec.deny entry of
// that text would refuse, on the copy of argv tego's supervisor reads, so another program is untouched and the same
// program with other words runs; a thread of the agent that rewrites its argv after that check can still run the
// command (ADR 0171, the claim exec.allow words carry).
func wordsNote(value string) string {
	return "Note: " + record.Printable(value) + " is matched as an exec.deny entry of that text would be: the next such command is " +
		"refused, under any spelling of its options, and the same program with other words still runs. It is decided on the copy of " +
		"argv tego reads, so a thread of the agent that rewrites its argv after the check can still run it (best effort, as for exec.allow words)."
}

// execReach is liveblock.ReachOf, what an exec block's value reaches on this machine; tests replace it.
var execReach = liveblock.ReachOf

// execWords says what an exec block's value reaches here beyond its own name (liveblock.ReachOf: r): a file with other
// names, which the block refuses under each of them, or a value that names nothing here now. "" when there is
// nothing more to say. A bare name is matched by name alone, so it is what refuses one name of a multi-call program.
func execWords(run, value string, r liveblock.ExecReach) string {
	v, name := record.Printable(value), record.Printable(filepath.Base(value))
	bare := ""
	if cmd := blockCommand(run, liveblock.KindExec, filepath.Base(value)); cmd != "" {
		bare = " To refuse " + name + " alone, block it by name, which is matched by name only: " + cmd
	}
	switch {
	case r.Missing && filepath.IsAbs(value):
		return fmt.Sprintf("Note: %s is not a file here now; the block still refuses it if it appears.", v)
	case r.Missing:
		return fmt.Sprintf("Note: no program named %s is on this terminal's PATH (the run's own PATH is not recorded, so it may find one); "+
			"the block still refuses any program by that name the run starts, from any folder.", v)
	case r.Names > 1:
		what := v + " is"
		if r.File != value {
			what = v + " leads to " + record.Printable(r.File) + ","
		}
		also := ""
		if others := liveblock.OtherNames(r.File, 5); len(others) > 0 {
			also = " It refuses " + record.Printable(strings.Join(others, ", "))
			if uint64(len(others))+1 < r.Names {
				also += " and the rest"
			}
			also += " too."
		}
		return fmt.Sprintf("Note: %s one file with %d names here (a multi-call program, as coreutils and busybox are); the "+
			"block matches the file, so it refuses every one of those names, not %s alone.", what, r.Names, name) + also + bare
	case r.Renamed:
		return fmt.Sprintf("Note: %s leads to %s; the block matches that file, so it refuses it under every name that leads "+
			"there, not %s alone.", v, record.Printable(r.File), name) + bare
	}
	return ""
}

// realWords says what a path, read or write block does about the path its value leads to through a link (link,
// liveblock.AddReal): refuses it too, does not (a run started by an older tego), or cannot tell (the walk ran out of
// budget). "" when the value leads nowhere else.
func realWords(run string, kind liveblock.Kind, value string, link liveblock.RealOutcome) string {
	v := record.Printable(value)
	switch {
	case link.Real != "":
		return fmt.Sprintf("%s leads to %s through a link; the block refuses both.", v, record.Printable(link.Real))
	case link.Uncovered != "":
		u := record.Printable(link.Uncovered)
		hint := "; block that path too"
		if cmd := blockCommand(run, kind, link.Uncovered); cmd != "" {
			hint += ": " + cmd
		}
		return fmt.Sprintf("%s leads to %s through a link, but %s was started by an older tego that does not follow it, "+
			"so the block refuses %s as written only", v, u, run, v) + hint
	case link.Unknown:
		return fmt.Sprintf("Whether %s leads elsewhere through a link could not be worked out, its links needing more steps than a block follows, so the block refuses "+
			"it as written only; if it does, block the path it leads to too.", v)
	}
	return ""
}

// blockCommand keeps a suggested command literal without printing terminal controls as executable input.
func blockCommand(run string, kind liveblock.Kind, value string) string {
	if value != record.Printable(value) {
		return ""
	}
	return fmt.Sprintf("tego block %s %s -- %s", shellQuote(run), kind, shellQuote(value))
}

// limitWords says what a time limit did to the block, from the block the overlay holds after the change (after, Kind
// "" when none): a block only narrows, so an add keeps a later end already held, and an unblock past the block's own
// end removes it for good.
func limitWords(add bool, word string, until time.Time, after liveblock.Entry) string {
	switch {
	case add && after.Kind != "" && after.Until.IsZero():
		return "No time limit: the block already held has no end, and a block only narrows, so it stays for the rest of " +
			"the run (tego unblock ends it)."
	case add && after.Kind != "" && after.Until.After(until):
		return "Time limit: the block already held ends later, so it keeps its end, " + describeUntil(after.Until) +
			"; then it ends by itself."
	case add:
		return "Time limit: " + describeUntil(until) + "; then it ends by itself, and the run's ledger says so (live-block-expired)."
	case word == "was not blocked":
		return "Nothing to unblock, so the time limit sets nothing."
	case after.Kind == "":
		return "The block ends before that limit would, so it is removed for the rest of the run."
	}
	return "Unblocked for a while, " + describeUntil(after.From) + "; then the block refuses again, and the run's ledger " +
		"says so (live-unblock-expired)."
}

// blockRun resolves ref to a run directory and the run id it is under (resolveRunDir: a whole run id, an
// abbreviation of one, or a run directory). A malformed, unknown or ambiguous run is a usage error.
func blockRun(name, ref string, stderr io.Writer) (dir, run string, code int) {
	strict := name != "block list" && name != "route list" && name != "mcp tools" && name != "pause"
	mc := &machineOnce{stderr: stderr, strict: strict}
	if strict {
		if _, err := mc.get(); err != nil {
			return "", "", identity.ExitError
		}
	}
	label := name
	if label == "block list" {
		label = "block"
	}
	dir, err := resolveRunDir(label, ref, true, mc)
	if err != nil {
		return "", "", runRefFailed(stderr, label, err)
	}
	return dir, filepath.Base(dir), identity.ExitOK
}

// blockEntryJSON is one block in `tego block --list --json`.
type blockEntryJSON struct {
	Kind  string    `json:"kind"`
	Value string    `json:"value"`
	Rule  string    `json:"rule"`
	By    string    `json:"by"`
	At    time.Time `json:"at"`
	// State and Sentence are what the block does to the run now (internal/check/livestatus: in_force, waiting,
	// partial, recorded_only, ended; and, for a block with a time limit, dormant and expired). Added within version 1.
	State    string `json:"state"`
	Sentence string `json:"sentence"`
	// Until is when the block ends by itself; DormantUntil is when a block unblocked for a while refuses again
	// (ADR 0125 decision 4). Each is absent when not set. Added within version 1.
	Until        time.Time `json:"until,omitzero"`
	DormantUntil time.Time `json:"dormant_until,omitzero"`
	// Held is what the run's launcher recorded the kernel keeps refusing of an unblock for a while (a gap
	// live-unblock-held line), when it did. Added within version 1.
	Held []string `json:"held,omitempty"`
}

func runBlockList(ref string, asJSON bool, stdout, stderr io.Writer) int {
	dir, run, code := blockRun("block list", ref, stderr)
	if code != identity.ExitOK {
		return code
	}
	var blocks []liveblock.Entry
	o, err := liveblock.Read(dir, run)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return liveRunFailed("block", dir, err, stderr)
	default:
		blocks = o.Blocks
	}
	held, _, err := runlock.ProbeLock(dir)
	if err != nil {
		return liveRunFailed("block", dir, err, stderr)
	}
	// Each block's state now (internal/check/livestatus): the run's facts and the serials its launcher confirmed, read
	// from its ledger, against the serial of the block's own add.
	var facts livestatus.Facts
	var confirmed uint64
	var limits livestatus.Limits
	if len(blocks) > 0 {
		facts, confirmed, limits = liveFacts(dir, true)
		facts.Ended = !held
	}
	l := blockListing{run: run, held: held, blocks: blocks, limits: limits, now: time.Now()}
	l.stateOf = func(b liveblock.Entry) livestatus.Result {
		s := o.Serial
		for _, c := range o.Changes {
			if c.Op == liveblock.OpAdd && c.Kind == b.Kind && c.Value == b.Value {
				s = c.Serial
			}
		}
		return livestatus.StatusRecorded(string(b.Kind), b.Value, facts, s, confirmed, l.now, b.From, b.Until, limits)
	}
	if asJSON {
		return l.writeJSON(stdout)
	}
	l.writeText(stdout)
	return identity.ExitOK
}

// blockListing is the blocks of a run with what each is doing now.
type blockListing struct {
	run     string
	held    bool // the run is going: its blocks are enforced
	blocks  []liveblock.Entry
	limits  livestatus.Limits
	now     time.Time
	stateOf func(liveblock.Entry) livestatus.Result
}

func (l blockListing) writeJSON(stdout io.Writer) int {
	out := struct {
		V       int              `json:"v"`
		Run     string           `json:"run"`
		Running bool             `json:"running"`
		Blocks  []blockEntryJSON `json:"blocks"`
	}{blockJSONVersion, l.run, l.held, []blockEntryJSON{}}
	for _, b := range l.blocks {
		st := l.stateOf(b)
		out.Blocks = append(out.Blocks, blockEntryJSON{string(b.Kind), b.Value, b.Rule(), b.By, b.At, string(st.State), st.Sentence, b.Until, b.From,
			heldNotes(l.limits, b)})
	}
	if err := json.NewEncoder(stdout).Encode(out); err != nil {
		return identity.ExitError
	}
	return identity.ExitOK
}

func (l blockListing) writeText(stdout io.Writer) {
	if len(l.blocks) == 0 {
		fmt.Fprintf(stdout, "%s: no live blocks\n", l.run)
		return
	}
	fmt.Fprintf(stdout, "%s: %d live block(s)", l.run, len(l.blocks))
	if !l.held {
		fmt.Fprint(stdout, " (the run has ended; they are no longer enforced)")
	}
	fmt.Fprintln(stdout)
	timed := false
	for _, b := range l.blocks {
		fmt.Fprintf(stdout, "  %-5s %s  (%s, %s)", b.Kind, record.Printable(b.Value), record.Printable(b.By), b.At.Local().Format(time.DateTime))
		if !b.Until.IsZero() {
			fmt.Fprintf(stdout, "  ends %s", livetime.At(b.Until, l.now, time.Local))
			timed = true
		}
		if !b.From.IsZero() && l.now.Before(b.From) {
			fmt.Fprintf(stdout, "  unblocked %s", livetime.Describe(b.From, l.now, time.Local))
		}
		timed = timed || !b.From.IsZero()
		if l.held {
			fmt.Fprintf(stdout, "  %s", l.stateOf(b).Sentence)
		}
		fmt.Fprintln(stdout)
		for _, note := range heldNotes(l.limits, b) {
			fmt.Fprintf(stdout, "        held: %s\n", record.Printable(note))
		}
	}
	if timed && l.held {
		fmt.Fprintln(stdout, timeCaveat)
	}
}

// heldNotes are the launcher's live-unblock-held lines of block b's unblock for a while: what the kernel keeps refusing of
// it until its time ends. Nothing for a block that is not unblocked for a while.
func heldNotes(limits livestatus.Limits, b liveblock.Entry) []string {
	if b.From.IsZero() {
		return nil
	}
	return limits.Held(b.Value, b.From)
}

// timeCaveat follows a list holding a time limit: the times above are this machine's clock, while the launcher ends a
// block only once its wall clock and CLOCK_BOOTTIME have both passed the limit, and an unblock once either has (ADR 0125
// decision 4). The states are the launcher's own word: a limit shows as passed once the run's ledger records it
// (live-block-expired, live-unblock-expired), so a changed clock moves nothing here.
const timeCaveat = "  (Times are this computer's clock. A time limit shows as passed once the run records it, so a changed clock does not end one here.)"

// startFacts is liveFacts without the confirmed serial: run_start's facts only.
func startFacts(dir string) livestatus.Facts {
	f, _, _ := liveFacts(dir, false)
	return f
}

// liveFacts reads the run's ledger in dir for what livestatus needs: run_start's facts (watched or not, reads seen or
// not) and, with confirmed, the highest overlay serial a launcher's gap line live-block-added or live-block-removed
// carries, and the time limits its gap lines live-block-expired and live-unblock-expired record. Only lines naming a live
// block are decoded past the first. A ledger that cannot be read gives no facts and
// nothing confirmed, which every view reads as "waiting"; the facts say StartUnreadable unless that is only because
// no first line is there yet (no events file, an empty one, or a first line still being written), which is a run
// still starting (livestatus.Facts.StartUnreadable).
func liveFacts(dir string, confirmed bool) (livestatus.Facts, uint64, livestatus.Limits) {
	rd, err := ledger.OpenReader(dir)
	if errors.Is(err, os.ErrNotExist) {
		return livestatus.Facts{}, 0, livestatus.Limits{}
	}
	if err != nil {
		return livestatus.Facts{StartUnreadable: true}, 0, livestatus.Limits{}
	}
	defer func() { _ = rd.Close() }() // read-only
	var f livestatus.Facts
	var top uint64
	var limits livestatus.Limits
	first := true
	for line, err := range rd.Lines() {
		if err != nil {
			f.StartUnreadable = first || f.StartUnreadable
			break
		}
		if first {
			first = false
			e, err := record.Decode(line)
			if err != nil || e.Kind != record.KindRunStart {
				f.StartUnreadable = true
				break
			}
			f = livestatus.FromStartJSON(e.Payload)
			f.PlaneBlocks = liveblock.TakesPlane(dir)
			if !confirmed {
				break
			}
			continue
		}
		if !bytes.Contains(line, []byte(record.GapLiveBlockAdded)) && !bytes.Contains(line, []byte(record.GapLiveBlockRemoved)) &&
			!bytes.Contains(line, []byte(record.GapLiveUnblockHeld)) &&
			!bytes.Contains(line, []byte(record.GapLiveBlockExpired)) && !bytes.Contains(line, []byte(record.GapLiveUnblockExpired)) {
			continue
		}
		e, err := record.Decode(line)
		if err != nil || e.Kind != record.KindGap {
			continue
		}
		var p record.GapPayload
		if e.DecodePayload(&p) != nil || p.What != record.GapEnforce {
			continue
		}
		if p.Why == record.GapLiveUnblockHeld {
			limits.RecordHeld(p.Binary) // it names its block by value and instant in its text, with no live_block
			continue
		}
		if p.LiveBlock == nil {
			continue
		}
		switch p.Why {
		case record.GapLiveBlockAdded, record.GapLiveBlockRemoved:
			top = max(top, p.LiveBlock.Serial)
		case record.GapLiveBlockExpired, record.GapLiveUnblockExpired:
			if !p.LiveBlock.Until.IsZero() {
				limits.Record(p.Why, p.LiveBlock.Kind, p.LiveBlock.Value, p.LiveBlock.Until)
			}
		}
	}
	return f, top, limits
}
