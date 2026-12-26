// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/attention-span-ai/tego/internal/contracts"
	"github.com/attention-span-ai/tego/internal/control/draftcompile"
	"github.com/attention-span-ai/tego/internal/control/pathcheck"
	"github.com/attention-span-ai/tego/internal/rulefile"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

type serviceState struct {
	DraftNow                   *time.Time
	CompilerPool               string
	Drafts                     *draftTransfer
	Caller                     *config.CallerContext
	Ledger, Home, Anchor, PATH string
	Refuse                     []string
	Machine                    []byte
	AckKey                     []byte
	Starts                     []start
}
type serviceRequest struct {
	State  serviceState
	Method string
	Args   []byte
}
type serviceReply struct {
	Drafts *draftTransfer
	Value  []byte
	Error  string
	Kinds  []int
	Starts []start
}

var serviceErrors = []error{ErrNoContract, ErrNoLine, ErrStale, ErrNeedsAck, ErrRefused, ErrNotWritable, ErrNotPending, ErrAckMismatch, rulefile.ErrJournal, rulefile.ErrGuard, rulefile.ErrStale, ErrReviewGone, ErrAlreadyApplied, contracts.ErrCompileUnfinished, ErrNotCompiled, rulefile.ErrNoChange}

func init() {
	pathcheck.Register("control.rules", serviceOperation)
	pathcheck.Register("control.resolve", func(ctx context.Context, payload []byte) ([]byte, error) {
		var p string
		if err := pathcheck.Decode(payload, &p); err != nil {
			return nil, err
		}
		return pathcheck.Encode(resolvedPath(p))
	})
}

// Explicit callback seams are test implementations. Production never supplies
// them and always runs path-dependent work in its bounded helper.
// unclassified is the context of a read made with no request (a context-free Contracts, Current, History or Feed of a
// remote service): its helper is started as a governed program's, never as a person's, so such a read cannot take the
// slots kept for a person's own checks (contracts.personHelperReserve). A request's read passes its own context
// (ForRequest), which says who asked.
func unclassified() context.Context {
	return contracts.WithGovernedCaller(context.Background(), func() bool { return true })
}

// compilerContext is ctx with the dashboard's compiler pool; a worker started for a governed request (it reads as a
// governed program's process, contracts.serveRequest) also marks its compilations governed, which never take the
// compiler slot kept for a person's own check (draftcompile.WithGoverned).
func compilerContext(ctx context.Context, pool string) context.Context {
	ctx = draftcompile.WithPool(ctx, pool)
	if contracts.GovernedCaller(ctx) {
		ctx = draftcompile.WithGoverned(ctx)
	}
	return ctx
}

func (s *Service) remote() bool {
	return !pathcheck.InHelper() && s.Compile == nil && s.Check == nil && s.Writer == nil && s.live == nil && s.readsHeld == nil && s.block == nil && s.facts == nil && s.unblock == nil && s.overlay == nil && s.Resolver == nil && s.clock == nil
}

// remoteService asks the bounded helper for a method that writes nothing: its error is the exchange's, or the service's.
func remoteService[T any](s *Service, ctx context.Context, method string, args any) (T, error) {
	v, _, err := askHelper[T](s, ctx, method, args)
	return v, err
}

// remoteWrite is remoteService for a method that writes. An answer that did not come is a *LostAnswer carrying w, what
// Became looks for: the write may have been made. It is never asked again here.
func remoteWrite[T any](s *Service, ctx context.Context, method string, args any, w LostWrite) (T, error) {
	w.Method, w.At, w.Date = method, s.draftTime(), s.date()
	v, x, err := askHelper[T](s, ctx, method, args)
	if !x.unanswered {
		return v, err
	}
	err = pathcheck.NoAnswer(err)
	if !errors.Is(err, ErrNoAnswer) {
		return v, err // no helper started, so nothing was asked and nothing is changed
	}
	lost := &LostAnswer{Write: w, err: err}
	lost.review(x.drafts)
	return v, lost
}

// exchanged is what an exchange leaves besides its answer: whether its error is the exchange's own, so that no answer
// was read, and the reviews that went to the helper with it.
type exchanged struct {
	unanswered bool
	drafts     *draftTransfer
}

func askHelper[T any](s *Service, ctx context.Context, method string, args any) (value T, x exchanged, err error) {
	ctx, cancel := pathcheck.Bound(ctx)
	defer cancel()
	ctx = contracts.WithCallerContext(ctx)
	var zero T
	encoded, err := pathcheck.Encode(args)
	if err != nil {
		return zero, x, err
	}
	caller := contracts.CallerContext(ctx)
	var draftNow *time.Time
	if s.Now != nil {
		selected := *caller
		now := s.Now()
		draftNow = &now
		selected.RuleDate = now.Format(time.DateOnly)
		caller = &selected
		ctx = contracts.ContextWithCaller(ctx, selected)
	}
	path := s.PATH
	if path == "" {
		path = caller.PATH
	}
	state := serviceState{DraftNow: draftNow, Caller: caller, Ledger: s.Ledger, Home: s.Home, Anchor: s.Anchor, PATH: path, Refuse: s.Refuse, AckKey: s.key()}
	pool := sha256.Sum256(state.AckKey)
	state.CompilerPool = fmt.Sprintf("%x", pool[:])
	if s.Machine != nil {
		state.Machine, err = json.Marshal(s.Machine.Snapshot())
		if err != nil {
			return zero, x, err
		}
	}
	if retainedDraftOperation(method, args) {
		var release func()
		state.Drafts, release, err = s.leaseDrafts(ctx)
		if err != nil {
			return zero, x, err
		}
		defer release()
		x.drafts = state.Drafts
	}
	s.mu.Lock()
	for _, st := range s.cache {
		state.Starts = append(state.Starts, st)
	}
	s.mu.Unlock()
	// The locations this operation is given, for the class of its location (contracts.WithLocations): a check of
	// local locations only is waited for as a busy disk is, not refused as a mount that does not answer.
	locations := []string{s.Home, s.Ledger, s.Anchor}
	for _, st := range state.Starts {
		locations = append(locations, st.Contract, st.Resolved, st.Cwd)
	}
	ctx = pathcheck.WithLocations(ctx, locations...)
	var reply serviceReply
	request := serviceRequest{State: state, Method: method, Args: encoded}
	call := pathcheck.Call
	if s.Exchange != nil {
		call = s.Exchange
	}
	x.unanswered = true // until the reply is read whole
	if err = call(ctx, "control.rules", request, &reply); err != nil {
		return zero, x, err
	}
	if state.Drafts != nil {
		if err := s.importDrafts(reply.Drafts); err != nil {
			return zero, x, err
		}
	}
	s.mu.Lock()
	if s.cache == nil {
		s.cache = map[string]start{}
	}
	for _, st := range reply.Starts {
		s.cache[st.Run] = st
	}
	s.mu.Unlock()
	if len(reply.Value) > 0 {
		var v T
		if err = json.Unmarshal(reply.Value, &v); err != nil {
			return zero, x, err
		}
		value = v
	}
	x.unanswered = false
	if reply.Error != "" {
		var causes []error
		for _, kind := range reply.Kinds {
			if kind >= 0 && kind < len(serviceErrors) {
				causes = append(causes, serviceErrors[kind])
			}
		}
		return value, x, &pathcheck.RemoteError{Message: reply.Error, Causes: causes}
	}
	return value, x, nil
}
func (s *Service) pack(value any, err error) ([]byte, error) {
	reply := serviceReply{}
	if s.draftLease {
		reply.Drafts = s.exportDrafts()
	}
	if err != nil {
		reply.Error = pathcheck.LocationError(err).Error()
		for i, e := range serviceErrors {
			if errors.Is(err, e) {
				reply.Kinds = append(reply.Kinds, i)
			}
		}
	}
	var encodeErr error
	reply.Value, encodeErr = json.Marshal(value)
	if encodeErr != nil {
		return nil, encodeErr
	}
	for _, st := range s.cache {
		reply.Starts = append(reply.Starts, st)
	}
	return pathcheck.Encode(reply)
}
func serviceOperation(parent context.Context, payload []byte) ([]byte, error) {
	var req serviceRequest
	if err := pathcheck.Decode(payload, &req); err != nil {
		return nil, err
	}
	s, err := serviceFromState(parent, req.State)
	if err != nil {
		return nil, err
	}

	ctx, cancel := pathcheck.Context(parent)
	defer cancel()
	ctx = compilerContext(ctx, req.State.CompilerPool)
	switch req.Method {
	case "PendingOn":
		return operate(s, req.Args, func(a struct {
			Run string
			IDs []string
		}) (any, error) {
			return s.PendingOn(ctx, a.Run, a.IDs), nil
		})
	case "CompareSource":
		return operate(s, req.Args, func(a struct{ Run string }) (any, error) { return s.CompareSource(ctx, a.Run), nil })
	case "Contracts":
		return operate(s, req.Args, func(struct{}) (any, error) { return s.Contracts() })
	case "Current":
		return operate(s, req.Args, func(a struct{ Ref string }) (any, error) { return s.Current(a.Ref) })
	case "PlanChange":
		return operate(s, req.Args, func(a struct{ Req ChangeReq }) (any, error) { return s.PlanChange(ctx, a.Req) })
	case "ApplyChange":
		return operate(s, req.Args, func(a struct{ Req ChangeReq }) (any, error) { return s.ApplyChange(ctx, a.Req) })
	case "PlanRaw":
		return operate(s, req.Args, func(a struct{ Req RawReq }) (any, error) { return s.PlanRaw(ctx, a.Req) })
	case "ApplyRaw":
		return operate(s, req.Args, func(a struct{ Req RawReq }) (any, error) { return s.ApplyRaw(ctx, a.Req) })
	case "History":
		return operate(s, req.Args, func(a historyArgs) (any, error) { return s.historyOf(ctx, a) })
	case "Revert":
		return operate(s, req.Args, func(a struct{ Req RevertReq }) (any, error) { return s.Revert(ctx, a.Req) })
	case "Became":
		return operate(s, req.Args, func(a struct{ W LostWrite }) (any, error) { return s.Became(ctx, a.W) })
	case "Feed":
		return operate(s, req.Args, func(struct{}) (any, error) { return s.Feed() })
	case "PlanNew":
		return operate(s, req.Args, func(a struct{ Req NewReq }) (any, error) { return s.PlanNew(ctx, a.Req) })
	case "CreateNew":
		return operate(s, req.Args, func(a struct {
			Req  NewReq
			Base string
		}) (any, error) {
			return s.CreateNew(ctx, a.Req, a.Base)
		})
	case "DescribeNew":
		return operate(s, req.Args, func(a struct{ Ref string }) (any, error) { return s.DescribeNew(ctx, a.Ref) })
	case "ActOn":
		return operate(s, req.Args, func(a struct{ R ActReq }) (any, error) { return s.ActOn(ctx, a.R) })
	case "ApplyNow":
		return operate(s, req.Args, func(a struct{ R ApplyNowReq }) (any, error) { return s.ApplyNow(ctx, a.R) })
	default:
		return nil, fmt.Errorf("unknown dashboard rules operation %q", req.Method)
	}
}

// operate decodes a request's arguments as A, runs the operation on them and packs its answer and error for the
// parent. A's field names are the ones remoteService sends.
func operate[A any](s *Service, args []byte, do func(A) (any, error)) ([]byte, error) {
	var a A
	if err := pathcheck.Decode(args, &a); err != nil {
		return nil, err
	}
	v, err := do(a)
	return s.pack(v, err)
}

// A timed-out catalogue still lists every recorded source. These fallbacks use
// ledger data alone, never resolving or checking a source path in the service.
func (s *Service) unavailableContracts(reason error) []ContractRef {
	local := &Service{Ledger: s.Ledger, ledgerOnly: true}
	sts, err := local.starts()
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []ContractRef
	for _, st := range sts {
		if st.Contract == "" {
			continue
		}
		ref := refOf(st.Contract)
		if seen[ref] {
			for i := range out {
				if out[i].Ref == ref {
					out[i].Runs++
				}
			}
			continue
		}
		seen[ref] = true
		out = append(out, ContractRef{Ref: ref, Path: st.Contract, Agent: filepath.Base(st.Contract), Runs: 1, LastRun: st.Run, LastAt: st.At, Why: reason.Error()})
	}
	es, _ := rulefile.ReadJournal(s.Ledger)
	for _, e := range es {
		if e.Op != rulefile.OpCreate || !filepath.IsAbs(e.Contract) {
			continue
		}
		ref := refOf(e.Contract)
		if !seen[ref] {
			seen[ref] = true
			out = append(out, ContractRef{Ref: ref, Path: e.Contract, Agent: filepath.Base(e.Contract), LastAt: e.At, Why: reason.Error()})
		}
	}
	return out
}

func serviceFromState(_ context.Context, state serviceState) (*Service, error) {
	if state.Caller == nil {
		return nil, errors.New("missing caller context")
	}
	s := &Service{caller: state.Caller, Ledger: state.Ledger, Home: state.Home, Anchor: state.Anchor, PATH: state.PATH, Refuse: state.Refuse, AckKey: state.AckKey, cache: map[string]start{}}
	for _, st := range state.Starts {
		s.cache[st.Run] = st
	}
	if state.DraftNow != nil {
		now := *state.DraftNow
		s.Now = func() time.Time { return now }
	}
	if state.Drafts != nil {
		if err := s.importDrafts(state.Drafts); err != nil {
			return nil, err
		}
		s.draftLease = true
	}
	if state.Machine != nil {
		var snapshot config.Snapshot
		if err := json.Unmarshal(state.Machine, &snapshot); err != nil {
			return nil, err
		}
		s.Machine = snapshot.Restore()
	}
	return s, nil
}
