// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"path/filepath"
	"time"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/internal/liveblock"
	"github.com/attention-span-ai/tego/internal/runlock"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

func init() {
	register(cmdPause)
	register(cmdResume)
}

// codeNoPause is the diagnostic of a pause or a resume asked of a run whose launcher does not read one.
const codeNoPause = "no-pause"

// codeLostPaused is the diagnostic of a pause or a resume asked of a run lost while paused (lostWhilePaused).
const codeLostPaused = "lost-paused"

// codeLauncherUnknown is the warning of a pause or a resume asked of a run whose launcher could not be judged.
const codeLauncherUnknown = "launcher-unknown"

// pauseConfirmWait bounds how long `tego pause` and `tego resume` wait for the launcher's line confirming the change.
// The launcher polls every half second and a freeze takes milliseconds, so two seconds is plenty when it works.
var pauseConfirmWait = 2 * time.Second

// cmdPause is `tego pause <run>`: it freezes a running run where it stands. The pause rides the run's live-block
// overlay (the file `tego block` and the dashboard write); the run's launcher, which owns the run's cgroup, freezes it
// (cgroup.freeze) within about half a second and records a gap run-paused line naming who asked. A paused run does
// no work: its processes neither run nor handle signals until `tego resume`. Its stall_after limit does not count
// the pause; its wall limit and a held ask's timeout keep counting. `tego stop` on a paused run thaws it first, so it
// ends as quickly as a running one. It works on a tego watch run too, since a freeze needs no contract decision. A
// process inside a tego run is refused (exit 1), as is a run that has ended.
func cmdPause() Command {
	return Command{
		Name:    "pause",
		Summary: "freeze a running run where it stands, until tego session resume",
		Usage:   "<run>",
		Run: func(ctx context.Context, fs *flag.FlagSet, stdout, stderr io.Writer) int {
			return pauseChange(ctx, "pause", true, fs, stdout, stderr)
		},
	}
}

// cmdResume is `tego resume <run>`: it lets a run `tego pause` or the dashboard paused carry on from where it stood.
// It lifts the pause only; every live block stays. The launcher records a gap run-resumed line.
func cmdResume() Command {
	return Command{
		Name:    "resume",
		Summary: "let a paused run carry on",
		Usage:   "<run>",
		Run: func(ctx context.Context, fs *flag.FlagSet, stdout, stderr io.Writer) int {
			return pauseChange(ctx, "resume", false, fs, stdout, stderr)
		},
	}
}

// pauseChange is the body of pause and resume: find the run, refuse a governed caller and an ended run, write the
// change under the overlay's lock, and wait a moment for the launcher's confirming line.
func pauseChange(ctx context.Context, name string, on bool, fs *flag.FlagSet, stdout, stderr io.Writer) int {
	if fs.NArg() != 1 {
		message(stderr, "", 0, 0, "tego "+name+": exactly one run id", codeUsage)
		return identity.ExitUsage // R25: usage error
	}
	if refuseGoverned(name, stderr) { // a governed agent may neither stop a run's work nor start it again
		return identity.ExitFinding
	}
	dir, run, code := blockRun(name, fs.Arg(0), stderr)
	if code != identity.ExitOK {
		return code
	}
	if code, refused := refusePause(ctx, name, dir, run, stderr); refused {
		return code
	}
	stdout = saidByName(stdout, fs.Arg(0), filepath.Dir(dir), run)
	by := liveblock.By("cli")
	from := eventsSize(dir) // the launcher's line comes after this
	var changed bool
	o, err := liveblock.Update(ctx, dir, run, func(o *liveblock.Overlay) (bool, error) {
		if on {
			_, changed = o.Pause(by, time.Now())
		} else {
			_, changed = o.Resume(by, time.Now())
		}
		return changed, nil
	})
	if err != nil {
		message(stderr, "", 0, 0, "tego "+name+": "+err.Error(), codeIO)
		return identity.ExitError
	}
	if !changed {
		word := map[bool]string{true: "already paused", false: "was not paused"}[on]
		fmt.Fprintf(stdout, "%s: %s\n", run, word)
		return identity.ExitOK
	}
	why, seq, readErr := awaitControl(ctx, dir, o.Serial, from, pauseConfirmWait)
	code = identity.ExitOK
	if readErr != nil {
		message(stderr, "", 0, 0, "tego "+name+": cannot read the launcher's answer: "+readErr.Error(), codeIO)
		code = identity.ExitError
		if why == "" {
			return code
		}
	}
	return sayControlAnswer(stdout, name, run, why, seq, readErr, code)
}

// refusePause refuses a pause or resume that nobody could carry out, and says why; it reports whether it refused. The
// launcher must be there: a lock nobody holds, or one held by a process that is not the run's launcher
// (runlock.LauncherGone, never a bare pid), has no one to apply the change. No command resumes a run lost while last
// recorded paused: nothing would decide or record what it does (ADR 0124). The recorded pause does not prove its
// current frozen state; tego stop attempts to end what remains.
func refusePause(ctx context.Context, name, dir, run string, stderr io.Writer) (code int, refused bool) {
	launcher, cause, err := runlock.LauncherCheck(dir)
	if err != nil {
		message(stderr, "", 0, 0, "tego "+name+": "+err.Error(), codeIO)
		return identity.ExitError, true
	}
	if launcher == runlock.Unknown {
		// Not judged gone, so the request is written: a live launcher answers it. Said, since none may.
		message(stderr, "", 0, 0, fmt.Sprintf("tego %s: %s's launcher could not be confirmed (%v); the request is written and "+
			"only a live launcher answers it. To fix: %s", name, run, cause, runlock.UnknownRecovery), codeLauncherUnknown)
	}
	err = liveblock.CheckPause(liveblock.Target{Run: run, Running: launcher != runlock.Gone, TakesPause: liveblock.TakesControl(dir)})
	switch {
	case errors.Is(err, liveblock.ErrNotRunning):
		if lostWhilePaused(ctx, filepath.Dir(dir), run) {
			message(stderr, "", 0, 0, fmt.Sprintf("tego %s: %s is lost: its launcher died, and the last state it recorded "+
				"was paused. Tego never resumes a run with no launcher, since nothing would decide or record what it does; "+
				"tego status %s says what its scope shows now, and tego session stop %s ends what is left and closes its record",
				name, run, run, run), codeLostPaused)
			return identity.ExitFinding, true
		}
		message(stderr, "", 0, 0, fmt.Sprintf("tego %s: %s is not running, so there is nothing to %s", name, run, name), codeNotRunning)
		return identity.ExitFinding, true
	case err != nil:
		// An older launcher refuses the whole live-block file once it lists a pause (liveblock.ErrNoPause): nothing is written.
		message(stderr, "", 0, 0, fmt.Sprintf("tego %s: %s cannot be paused: an older Tego started it, it was adopted, "+
			"or it has no cgroup of its own; tego session stop %s ends it", name, run, run), codeNoPause)
		return identity.ExitFinding, true
	}
	return identity.ExitOK, false
}

// sayControlAnswer says what the launcher's line for the pause or resume was, and returns the exit code: code, unless
// the launcher could not carry it out.
func sayControlAnswer(stdout io.Writer, name, run, why string, seq uint64, readErr error, code int) int {
	switch why {
	case record.GapRunPaused:
		fmt.Fprintf(stdout, "%s: paused (line #%d). Its processes are frozen where they stood; tego session resume %s lets it carry on.\n", run, seq, run)
	case record.GapRunResumed:
		fmt.Fprintf(stdout, "%s: resumed (line #%d). It carries on from where it stood.\n", run, seq)
	case record.GapPauseFailed:
		fmt.Fprint(stdout, pauseDidNotTake(run, seq))
		if readErr != nil {
			return identity.ExitError
		}
		return identity.ExitFinding
	case record.GapResumeFailed:
		fmt.Fprintf(stdout, "%s: resume asked, but the launcher could not thaw the run (line #%d), so it stays frozen; "+
			"the launcher tries again every half second, and tego session stop %s still ends it.\n", run, seq, run)
		if readErr != nil {
			return identity.ExitError
		}
		return identity.ExitFinding
	default:
		fmt.Fprintf(stdout, "%s: %s asked; the run's launcher has not confirmed it yet (it reads the request about every half second)\n",
			run, name)
	}
	return code
}

// awaitControl waits at most wait for the run's ledger in dir to hold the launcher's line for the pause or resume of
// overlay serial (or a later one), and returns that line's why and seq; "" when none came in time. It reads only the
// lines appended after from, the ledger's size before the change was written, and each poll only what the last one
// had not read, so a long-lived run's ledger is never scanned whole.
func awaitControl(ctx context.Context, dir string, serial uint64, from int64, wait time.Duration) (string, uint64, error) {
	sc := controlScan{dir: dir, off: from, serial: serial}
	defer sc.close()
	for deadline := time.Now().Add(wait); ; {
		if why, seq := sc.next(); why != "" {
			return why, seq, sc.err
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return "", 0, sc.err
		}
		select {
		case <-ctx.Done():
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// eventsSize is the size of dir's ledger now (0 when it cannot be read): where awaitControl starts reading.
func eventsSize(dir string) int64 {
	size, err := ledger.RecordSize(dir)
	if err != nil {
		return 0
	}
	return size
}

// controlScan reads a ledger's lines forward from off, a byte offset into the record (the joined bytes of its segments
// when it is split, ledger.Stream), for the launcher's line about a pause or a
// resume of serial or later. Each next reads only the complete lines appended since the last; a line still being
// written is left for the next call.
type controlScan struct {
	dir       string
	off       int64
	serial    uint64
	why       string
	seq       uint64
	resynced  bool
	err       error
	confirmed uint64
	// paused is whether the lines matched so far leave the run paused (record.PausedAfter).
	paused bool
	// stream is a split record kept open between polls: a poll then only probes for the next segment's name
	// (Stream.Refresh) and does not list the run directory again. A record that is one file is opened afresh each poll.
	stream *ledger.Stream
}

// close releases the Stream a scan of a split record kept between polls.
func (sc *controlScan) close() {
	if sc.stream != nil {
		_ = sc.stream.Close() // read-only
		sc.stream = nil
	}
}

// next reads what was appended since the last call and returns the last matching line's why and seq so far.
func (sc *controlScan) next() (string, uint64) {
	f := sc.stream
	if f != nil {
		if _, err := f.Refresh(); err != nil {
			sc.recordFailure(sc.off, err)
			return sc.why, sc.seq
		}
	} else {
		var err error
		if f, err = ledger.OpenStream(sc.dir); err != nil {
			sc.recordFailure(sc.off, err)
			return sc.why, sc.seq
		}
		if f.Layout() == ledger.LayoutSegmented {
			sc.stream = f
		} else {
			defer func() { _ = f.Close() }() // read-only
		}
	}
	start := sc.off
	if !sc.resynced && start > 0 {
		start-- // from the byte before: the line it ends (normally just its newline) is skipped below
	}
	rd := bufio.NewReaderSize(io.NewSectionReader(f, start, math.MaxInt64), 64<<10)
	for {
		line, size, err := controlRecord(rd)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				sc.recordFailure(start, err)
			}
			break // no complete line left: what remains is read next time
		}
		at := start
		start += size
		if !sc.resynced && sc.off > 0 {
			sc.off, sc.resynced = start, true
			continue // the end of the line before off
		}
		sc.off, sc.resynced = start, true
		if line == nil {
			sc.recordFailure(at, fmt.Errorf("line longer than %d bytes", ledger.MaxLineBytes))
			continue
		}
		sc.match(line, at)
	}
	return sc.why, sc.seq
}

// match keeps line's why and seq when it is the launcher's line for serial or later.
func (sc *controlScan) match(line []byte, off int64) {
	e, err := record.Decode(bytes.TrimSuffix(line, []byte("\n")))
	if err != nil {
		sc.recordFailure(off, err)
		return
	}
	if e.Kind != record.KindGap {
		return
	}
	var p record.GapPayload
	if err := e.DecodePayload(&p); err != nil {
		sc.recordFailure(off, err)
		return
	}
	if p.What != record.GapEnforce || p.LiveControl == nil || p.LiveControl.Serial < sc.serial {
		return
	}
	switch p.Why {
	case record.GapRunPaused, record.GapRunResumed, record.GapPauseFailed, record.GapResumeFailed:
		sc.why, sc.seq, sc.confirmed = p.Why, e.Seq, p.LiveControl.Serial
		sc.paused = record.PausedAfter(sc.paused, p.Why)
	}
}

func (sc *controlScan) recordFailure(off int64, err error) {
	sc.err = errors.Join(sc.err, fmt.Errorf("ledger line at byte offset %d: %w", off, err))
}

// controlRecord bounds allocation while consuming every complete line before filtering.
func controlRecord(rd *bufio.Reader) ([]byte, int64, error) {
	var line []byte
	var size int64
	for {
		part, err := rd.ReadSlice('\n')
		size += int64(len(part))
		if size <= ledger.MaxLineBytes {
			line = append(line, part...)
		} else {
			line = nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return line, size, err
	}
}

// pauseDidNotTake is the line for a pause the launcher could not put in force yet: the agent is still running, what
// happens next, and the one command that drops the pause (which leaves a request the agent waits on waiting).
func pauseDidNotTake(run string, seq uint64) string {
	return fmt.Sprintf("%s: pause asked, but the launcher could not freeze the run yet (line #%d), so the agent is still running. "+
		"If the agent waits on a request, it freezes once that is answered; otherwise the launcher tries again "+
		"in a few seconds. tego session resume %s cancels your pause; a request the agent waits on stays waiting for your answer.\n", run, seq, run)
}
