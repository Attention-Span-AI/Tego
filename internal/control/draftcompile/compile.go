// SPDX-License-Identifier: AGPL-3.0-only

package draftcompile

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/attention-span-ai/tego/internal/contracts"
	"github.com/attention-span-ai/tego/internal/nextrun"
	"github.com/attention-span-ai/tego/internal/platform/proc"
	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/internal/policy/entryfact"
	"github.com/attention-span-ai/tego/internal/profilesrc"
	"github.com/attention-span-ai/tego/internal/setup"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/agentdiff"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// MaxEntries is the most list entries one request may ask the facts about (entryfact.MaxEntries); a request over it is
// refused with words, never cut.
const MaxEntries = entryfact.MaxEntries

// Argument is private process plumbing, never a user command.
const Argument = "__tego-draft-compile"

// Budget bounds all compilation work within one builder request: 3 s, times raceScale in a race build.
const Budget = 3 * time.Second * raceScale

// AdmissionWait bounds queueing when both compiler slots are occupied: 100 ms, times raceScale in a race build.
const AdmissionWait = 100 * time.Millisecond * raceScale

var slots = make(chan struct{}, 2)

// Request is one in-memory draft and the compile context already authorized by the service.
type Request struct {
	Directory *DirectoryRequest
	// ComposeOptions requests preset composition instead of compilation.
	ComposeOptions *setup.Options

	Machine             *config.Machine
	MachineSnapshot     *config.Snapshot
	Context             nextrun.Context
	Text                []byte
	Before              []byte
	Compare, SourceOnly bool
	// BeforeRecorded says Before is a run's recorded contract copy, loaded as recorded bytes (agent.LoadRecordedBytes):
	// one with no net: key was written before ADR 0179 and allowed every destination.
	BeforeRecorded bool
	// Probe, when set, reads one refusal back from the compiled table (agentdiff.RefusalHeld): Result.Probed says it was
	// read, and ProbeHeld and ProbeBy what it found.
	Probe *Probe
	// Entries, when set with Compare, are the list entries whose places Result.Facts reads in both compiled tables
	// (entryfact.Facts).
	Entries []agentdiff.Entry
	// Places, when set with Compare, are places no entry names (an event's file, where an entry compiled to no row)
	// whose verdict Result.PlaceFacts reads in both compiled tables (entryfact.Places), at most MaxEntries of them.
	Places []agentdiff.Place
	// FactsWithin is how long after the compile starts the facts may be read; zero is three quarters of Budget. A test sets it
	// to the wait ceiling (no test then depends on how fast this machine compiles) or below zero (the facts are not read).
	FactsWithin time.Duration
	// GrammarFingerprint is filled by Check from this executable's immutable
	// built-in grammar, never from dashboard form data.
	GrammarFingerprint string
	// Bound is the child's own bound on its compile, filled by Check as twice the check's cap; zero is twice Cap. It is
	// for a parent that has gone, so it lies past everything a parent can grant (the cap).
	Bound time.Duration
}

// loadBefore is the loader for Before: a run's recorded copy loads as recorded bytes (BeforeRecorded).
func (r Request) loadBefore() func(string, []byte, agent.ProfileSource) (*agent.Contract, []agent.Diagnostic, error) {
	if r.BeforeRecorded {
		return agent.LoadRecordedBytes
	}
	return agent.LoadBytes
}

// Probe is the path a "never allow" was made for and whether it is a write.
type Probe struct {
	Path  string
	Write bool
}

// Result carries no environment values back as diagnostics. Canonical remains internal
// service data and is redacted before rendering.
type Result struct {
	Directory string
	// Composition retains setup metadata used to create the reviewed directories.
	Composition *setup.Result
	Digest      string
	Sources     string
	Rows        []agentdiff.Result
	Repair      bool
	Canonical   []byte
	Error       string
	// Probed is true when Request.Probe was read from the compiled table; ProbeHeld is then agentdiff.RefusalHeld's answer
	// and ProbeBy the entry that decides instead (empty when none covers the path).
	Probed, ProbeHeld bool
	ProbeBy           string
	// Facts are the compiled verdicts at each of Request.Entries' places, before and after: one per place, in the
	// order of the entries. Empty when no entries were asked or the text before did not compile (Repair).
	Facts []agentdiff.EntryFact
	// PlaceFacts are the compiled verdicts at each of Request.Places, before and after, in their order, under the same
	// conditions as Facts.
	PlaceFacts []agentdiff.EntryFact
	// AfterTier is the tier the compiled text's table is for: the tier its facts were read at, which a live run's own tier must
	// equal for a fact to say anything of that run.
	AfterTier string
	// FactsUnread says why no facts came though some were asked: the read did not finish in the time left after the compile
	// and the comparison. The rows and the digest are whole.
	FactsUnread string
	// Notes are the notes and warnings the compile gave for the text, one line each as `tego rules check` prints them
	// ("warning: ... [exec-multicall]"), with env values hidden as in Error.
	Notes []string
}

// childEnv is the compiler child's environment; nil is this process's own, as it always is outside a test.
var childEnv []string

// SetChildEnvForTest gives the compiler children this process starts the environment env (nil: this process's own), for
// a test binary that every one of them re-executes. A race-built process sleeps a second as it exits, and a check waits
// for its child's exit, so a test that compiles often under -race gives its children GORACE=atexit_sleep_ms=0, which a
// helper's emptied environment would not pass on. It is set before any check starts and not changed while one runs.
func SetChildEnvForTest(env []string) { childEnv = env }

// readyMark is the first byte the child writes on its standard output: it has read the draft and is about to
// compile it. The check's compile budget starts when the parent reads it, so a busy machine's slow process start is
// the start-up allowance's and never the compiler's.
const readyMark = 1

// childOutput is the child's standard output: the ready mark, then the result.
type childOutput struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	seen  bool
	ready chan struct{}
}

// maxChildOutput bounds what the parent keeps of the child's result: the canonical contract (at most
// agent.MaxContractSize of text), its rows, notes and the facts of at most entryfact.MaxEntries entries, with room
// over. A child that writes more is not a compiler that answered.
const maxChildOutput = 16 << 20

var errOutputTooLarge = errors.New("draft compiler wrote more than a result holds")

func (o *childOutput) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	n := len(p)
	if o.buf.Len()+n > maxChildOutput {
		return 0, errOutputTooLarge
	}
	if !o.seen && n > 0 {
		o.seen = true
		close(o.ready)
		if p[0] == readyMark {
			p = p[1:]
		}
	}
	o.buf.Write(p)
	return n, nil
}

func (o *childOutput) bytes() []byte {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.buf.Bytes()
}

// Check runs the compiler in a cancellable child. The process never holds fanotify
// marks; proc.Start independently refuses a start while this process is armed.
//
// The draft compile does not touch the location: inside a filesystem helper it pauses the helper's location clock
// for its whole time (contracts.PauseLocation), and has budgets of its own. The start-up allowance (StartAllowance)
// covers everything until the child has said it is about to compile; the compile budget (Budget) starts then. A check
// that ran out of either, or was cancelled, did not find a compile error: it returns contracts.CompileNotFinished,
// and nobody knows whether the contract compiles.
func Check(ctx context.Context, r Request) (Result, error) {
	ctx, resume := contracts.PauseLocation(ctx, StartAllowance+budgetCap)
	defer resume()
	c, err := beginCompilation(ctx)
	if err != nil {
		return Result{}, contracts.CompileNotFinished(err)
	}
	defer c.end()
	if err := c.exhausted(); err != nil {
		return Result{}, contracts.CompileNotFinished(err)
	}
	startCtx, cancelStart := c.startContext()
	defer cancelStart()
	// A governed program's request waits AdmissionWait for a slot and is then refused as busy; a person's own check
	// waits for one as long as its start-up allowance and its request allow, so a burst of governed requests that
	// fills the slots costs the person a wait, never the check (admissionWait).
	wait, admissionDeadline := admissionWait(ctx, startCtx)
	var admission <-chan time.Time
	if wait > 0 {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		admission = timer.C
	}
	select {
	case slots <- struct{}{}:
	case <-startCtx.Done():
		return Result{}, contracts.CompileNotFinished(startCtx.Err())
	case <-admission:
		return Result{}, contracts.CompileUnavailable(true, errBusy)
	}
	if err := startCtx.Err(); err != nil {
		<-slots
		return Result{}, contracts.CompileNotFinished(err)
	}
	if r.Machine != nil && r.Directory == nil && r.ComposeOptions == nil && !r.SourceOnly {
		var err error
		r.GrammarFingerprint, err = builtinGrammarFingerprint(startCtx)
		if err != nil {
			<-slots
			if startCtx.Err() != nil {
				return Result{}, contracts.CompileNotFinished(startCtx.Err())
			}
			return Result{}, contracts.CompileUnavailable(false, errors.New("built-in grammar could not be bound"))
		}
	}
	if err := startCtx.Err(); err != nil {
		<-slots
		return Result{}, contracts.CompileNotFinished(err)
	}
	lease, err := compilerLease(startCtx, admissionDeadline)
	if err != nil {
		<-slots
		if startCtx.Err() != nil {
			return Result{}, contracts.CompileNotFinished(startCtx.Err())
		}
		return Result{}, contracts.CompileUnavailable(errors.Is(err, errBusy), err)
	}
	defer func() { _ = lease.Close() }()
	if r.Machine != nil {
		snapshot := r.Machine.Snapshot()
		r.MachineSnapshot = &snapshot
	}
	r.Bound = 2 * budgetCap
	b, err := json.Marshal(r)
	if err != nil {
		<-slots
		return Result{}, contracts.CompileUnavailable(false, err)
	}
	// The helper this may run in ends with its caller. While it has a compiler child it stays until the child has ended
	// or has been killed here: ctx is cancelled at the same moment, so that is at once.
	release, err := contracts.KeepWorker(ctx)
	if err != nil {
		<-slots
		return Result{}, contracts.CompileNotFinished(err)
	}
	defer release()
	cmd := proc.Command("/proc/self/exe", Argument)
	cmd.Stdin = bytes.NewReader(b)
	out := &childOutput{ready: make(chan struct{})}
	cmd.Stdout = out
	// Compiler diagnostics are encoded on stdout after scrubbing; no hidden value
	// can escape through a child runtime or loader message on stderr.
	cmd.Stderr = lease
	cmd.Env = childEnv
	if _, err = proc.Start(cmd); err != nil {
		<-slots
		return Result{}, contracts.CompileUnavailable(false, fmt.Errorf("start draft compiler: %w", err))
	}
	done := make(chan error, 1)
	go func() { err := cmd.Wait(); <-slots; done <- err }()
	exited := false
	select {
	case <-out.ready:
	case err = <-done:
		exited = true
	case <-startCtx.Done():
		_ = cmd.Process.Kill() // Wait owns reaping, and retains the slot until it does.
		return Result{}, contracts.CompileNotFinished(fmt.Errorf("draft compiler did not start: %w", startCtx.Err()))
	}
	if !exited {
		var refused error
		if err, refused = awaitCompile(ctx, c, cmd, done); refused != nil {
			return Result{}, refused
		}
	}
	if err != nil {
		return Result{}, contracts.CompileUnavailable(false, fmt.Errorf("draft compiler stopped: %w", err))
	}
	var result Result
	if err = json.Unmarshal(out.bytes(), &result); err != nil {
		return Result{}, contracts.CompileUnavailable(false, errors.New("draft compiler returned an invalid result"))
	}
	if result.Error != "" {
		return result, errors.New(result.Error)
	}
	return result, nil
}

// watchChild begins watching a compiler child's scheduler counters, a variable so a test can say what they read.
var watchChild = contracts.NewWatch

// onlyLocalMounts says whether a child that waits in the kernel can only be waiting for this computer, a variable so a
// test can say it.
var onlyLocalMounts = proc.OnlyLocalMounts

// awaitCompile waits for the compiler child to finish, within the compile budget, which starts now. When it runs out
// the kernel's counters for the child say why (contracts.Watch). A child that was starved of a CPU, on a CPU, or waiting
// for this computer's own disk is given another Budget, until the request's cap (tooLate). The child is killed in every
// refusal; done is the exit of cmd, which retains the compiler slot until it is reaped. It returns the child's exit
// status, or why the check did not finish.
func awaitCompile(ctx context.Context, c *compilation, cmd *proc.Cmd, done <-chan error) (exit, refused error) {
	watch := watchChild(cmd.Process.Pid, 0)
	timer := time.NewTimer(c.startRun())
	defer timer.Stop()
	for {
		select {
		case err := <-done:
			return err, nil
		case <-ctx.Done():
			_ = cmd.Process.Kill() // Wait owns reaping, and retains the slot until it does.
			return nil, contracts.CompileNotFinished(fmt.Errorf("draft compilation stopped: %w", ctx.Err()))
		case <-timer.C:
			refuse, more := tooLate(watch.JudgeAt(onlyLocalMounts()))
			if more {
				if step := c.grant(); step > 0 {
					timer.Reset(step)
					continue
				}
			}
			_ = cmd.Process.Kill()
			return nil, refuse(fmt.Errorf("draft compilation stopped: %w", context.DeadlineExceeded))
		}
	}
}

// tooLate is the refusal of a compile whose child showed verdict when its time ran out, and whether more time helps it.
// The compile reads whatever places the contract names, so a wait in the kernel is this computer's disk only where no
// mounted filesystem is anything else (ADR 0144, "A rules check waits for this computer's disk"). Anywhere else a child
// that was blocked, as one that was asleep or could not be read, gets no more time and words that claim no cause.
func tooLate(verdict contracts.Verdict) (refuse func(error) error, more bool) {
	switch verdict {
	case contracts.Starved:
		return contracts.CompileNotFinished, true
	case contracts.Running:
		return contracts.CompileNotFinishedWorking, true
	case contracts.BlockedDisk:
		return contracts.CompileNotFinishedDisk, true
	}
	return contracts.CompileNotFinishedUnclear, false
}

// makeUndumpable is the one place this package sets PR_SET_DUMPABLE 0 on its own process, with a read-back
// (sys.MakeUndumpable). A variable so a test can fail it.
var makeUndumpable = sys.MakeUndumpable

// Helper handles the compiler child argument. Entrypoints call it before their
// normal command dispatch, and tests re-execute only their own test binary.
func Helper(args []string, in io.Reader, out io.Writer) (bool, int) {
	if len(args) != 2 || args[1] != Argument {
		return false, 0
	}
	// The child re-executes the program image, so it is dumpable again whatever its parent was (the dashboard is not).
	// It holds no key, but it is handed the draft and the machine's snapshot and answers what the Rules page shows, so a
	// process of the user that could attach to it could read the one and rewrite the other. It is made undumpable before
	// it reads either, and does not run when that cannot be done.
	if err := makeUndumpable(); err != nil {
		return true, 125
	}
	var req Request
	if err := json.NewDecoder(io.LimitReader(in, 4*agent.MaxContractSize)).Decode(&req); err != nil {
		return true, 125
	}
	// Say the draft is read and the compile is next; the parent's compile budget starts on this byte.
	if _, err := out.Write([]byte{readyMark}); err != nil {
		return true, 125
	}
	result := compile(req)
	if err := json.NewEncoder(out).Encode(result); err != nil {
		return true, 125
	}
	return true, 0
}
func compile(req Request) Result {
	started := time.Now()
	if req.Directory != nil {
		return checkDirectory(*req.Directory)
	}
	if req.ComposeOptions != nil {
		return composeRequest(*req.ComposeOptions)
	}
	if n := len(req.Entries); n > MaxEntries {
		return Result{Error: fmt.Sprintf("the request asks about %d list entries, more than the %d one preview reads", n, MaxEntries)}
	}
	if n := len(req.Places); n > MaxEntries {
		return Result{Error: fmt.Sprintf("the request asks about %d places, more than the %d one preview reads", n, MaxEntries)}
	}
	m := req.Machine
	if req.MachineSnapshot != nil {
		m = req.MachineSnapshot.Restore()
	}
	if m == nil {
		return Result{Error: "no machine config to compile against"}
	}
	if m.Sources != nil {
		uid, _ := config.InvokingUID()
		if req.Context.Caller != nil {
			uid = req.Context.Caller.UID
		}
		var err error
		m, _, err = config.LoadSources(*m.Sources, m.Home, uid, config.TrustAbort)
		if err != nil {
			return Result{Error: "machine config could not be reloaded; check it in a terminal"}
		}
	}
	// The parent ends this child at its compile budget, or at the cap when it grants a starved or working child more
	// (Check, awaitCompile), and says the compile did not finish. The child's own bound is only for a parent that
	// has gone, and is past the cap on purpose: a compile that ran out of time here would be reported as a contract
	// that does not compile.
	ctx, cancel := context.WithTimeout(context.Background(), req.bound())
	defer cancel()
	var rt, old *agent.RuleTable
	var err, oldErr error
	var oldProfiles, newProfiles []agent.ProfileUse
	var notes []string
	var ownTier entryfact.OwnTier
	if req.SourceOnly {
		c, _, loadErr := agent.LoadBytes(req.Context.Contract, req.Text, profileChain(m, req.Context.Caller))
		if loadErr != nil {
			return Result{Error: "the draft dependencies changed; review the new preview"}
		}
		newProfiles = c.Profiles()
		if req.Compare {
			c, _, loadErr = req.loadBefore()(req.Context.Contract, req.Before, profileChain(m, req.Context.Caller))
			if loadErr == nil {
				oldProfiles = c.Profiles()
			}
		}
	} else {
		loaded, diagnostics, loadErr := agent.LoadBytes(req.Context.Contract, req.Text, profileChain(m, req.Context.Caller))
		if loadErr != nil {
			return Result{Error: redactLoadError(req.Text, nextrun.DiagError(diagnostics, loadErr).Error(),
				inheritedWhere(diagnostics, req.Context.Contract, m.Profiles.Value)...)}
		}
		var found []agent.Diagnostic
		rt, found, err = nextrun.CompileLoadedWithNotes(ctx, m, req.Context, loaded)
		if err != nil {
			return Result{Error: redactLoadedError(req.Context, loaded, err.Error())}
		}
		for _, d := range found {
			line := d.Class() + ": " + d.Error()
			if d.Fix != "" {
				line += "; fix: " + d.Fix
			}
			notes = append(notes, redactLoadedError(req.Context, loaded, line))
		}
		newProfiles = rt.Profiles
		ownTier.After = nextrun.TierIsTheRuns(req.Context.Tier, loaded.Tier, rt.Tier)
		if req.Compare {
			loaded, _, oldErr = req.loadBefore()(req.Context.Contract, req.Before, profileChain(m, req.Context.Caller))
			if oldErr == nil {
				oldProfiles = loaded.Profiles()
				old, oldErr = nextrun.CompileLoaded(ctx, m, req.Context, loaded)
				if old != nil {
					ownTier.Before = nextrun.TierIsTheRuns(req.Context.Tier, loaded.Tier, old.Tier)
				}
			}
		}
	}
	sources, err := json.Marshal(struct {
		Machine       *config.Machine
		Before, After []agent.ProfileUse
	}{m, oldProfiles, newProfiles})
	if err != nil {
		return Result{Error: "dependency snapshot could not be bound"}
	}
	result := Result{Sources: fmt.Sprintf("%x", sha256.Sum256(sources))}
	if req.SourceOnly {
		return result
	}
	b, err := compiledBindingWithGrammar(result.Sources, old, rt, req.GrammarFingerprint)
	if err != nil {
		return Result{Error: "compiled snapshot could not be bound"}
	}
	canonical, err := rt.Contract.Canonical()
	if err != nil {
		return Result{Error: "compiled contract could not be described"}
	}
	result.Digest = fmt.Sprintf("%x", sha256.Sum256(b))
	result.Notes = notes
	result.Canonical = canonical
	result.AfterTier = string(rt.Tier)
	if req.Probe != nil {
		result.Probed = true
		result.ProbeHeld, result.ProbeBy = agentdiff.RefusalHeld(rt, req.Probe.Path, req.Probe.Write)
	}
	if req.Compare {
		result.Repair = oldErr != nil
		if !result.Repair {
			result.Rows = agentdiff.Compare(old, rt)
			if len(req.Entries) > 0 || len(req.Places) > 0 {
				var read bool
				result.Facts, result.PlaceFacts, read = factsWithin(started.Add(req.factsLimit()), func() (facts, places []agentdiff.EntryFact) {
					if len(req.Entries) > 0 {
						facts = entryfact.Facts(old, rt, req.Entries, ownTier)
					}
					if len(req.Places) > 0 {
						places = entryfact.Places(old, rt, req.Places, ownTier)
					}
					return facts, places
				})
				if !read {
					result.FactsUnread = FactsUnreadWhy
				}
			}
		}
	}
	return result
}

// factsShare is how many quarters of the budget, counted from the start of the compile, the facts may take: the facts are
// the one part of the answer that can be dropped, and what is left of the budget carries the answer to the parent.
const factsShare = 3

// factsLimit is how long after the compile starts the facts may be read.
func (r Request) factsLimit() time.Duration {
	if r.FactsWithin != 0 {
		return r.FactsWithin
	}
	return factsShare * Budget / 4
}

// bound is the child's own bound on its compile: what Check told it, or twice Cap.
func (r Request) bound() time.Duration {
	if r.Bound > 0 {
		return r.Bound
	}
	return 2 * Cap
}

// FactsUnreadWhy is what Result.FactsUnread says when the facts were not read in time.
const FactsUnreadWhy = "the compiled answers at the entries were not read in the time this check has"

// factsWithin runs read and gives its answer if it ends by deadline. A read that does not is left to end on its own (the
// helper's process ends with its answer) and read is false.
func factsWithin(deadline time.Time, read func() (facts, places []agentdiff.EntryFact)) (facts, places []agentdiff.EntryFact, ok bool) {
	if !time.Now().Before(deadline) {
		return nil, nil, false
	}
	type answer struct{ facts, places []agentdiff.EntryFact }
	done := make(chan answer, 1)
	go func() {
		f, p := read()
		done <- answer{f, p}
	}()
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	select {
	case a := <-done:
		return a.facts, a.places, true
	case <-timer.C:
		return nil, nil, false
	}
}

func profileChain(m *config.Machine, caller *config.CallerContext) agent.ProfileSource {
	if caller != nil {
		return profilesrc.Chain(m, *caller)
	}
	return profilesrc.Chain(m)
}
