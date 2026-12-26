// SPDX-License-Identifier: AGPL-3.0-only

package ask

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/attention-span-ai/tego/internal/askclient"
	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/pkg/spec/askproto"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

const (
	DefaultTimeout    = 5 * time.Minute
	DefaultMaxPending = 64
	ReasonDenied      = "ask-denied"
	ReasonTimeout     = "ask-timeout"
	ReasonUnavailable = "ask-unavailable"
	// MaxStanding bounds the standing decisions people make in one run. They are made one at a time by a human, so
	// the bound is a safety net, not a quota a run reaches.
	MaxStanding = 256
	// MaxTimeoutStanding bounds the standing refusals timeouts leave in one run (Options.TimeoutStands). They are
	// counted apart from MaxStanding: the agent alone decides how many distinct asks nobody answers, and those must
	// never use up the standing answers a person can still give. Past it a timeout refuses once, as under refuse.
	MaxTimeoutStanding = 256
)

// The errors an exchange ends in are pkg/spec/askproto's, whose texts are on the wire; each is documented there.
var (
	ErrUnavailable     = askproto.ErrUnavailable
	ErrNotPending      = askproto.ErrNotPending
	ErrUnauthorized    = askproto.ErrUnauthorized
	ErrProtocol        = askproto.ErrProtocol
	ErrNotRememberable = askproto.ErrNotRememberable
	ErrStandingFull    = askproto.ErrStandingFull
	ErrStandingBusy    = askproto.ErrStandingBusy
	ErrNoAlternate     = askproto.ErrNoAlternate
	ErrBadAlternate    = askproto.ErrBadAlternate
)

// Peer is the kernel identity of the process which wrote an administrative packet: the pid and uid the kernel gave
// the connection or the packet, and the cgroup and cgroup namespace peer.Identify read and proved for that pid on
// the connection (the socket reads them at the connect and again once the packet is in).
type Peer struct {
	PID      int
	UID      uint32
	GID      uint32
	realUID  uint32 // current real UID, read through sender; UID retains packet identity
	sender   *senderHandle
	packetFD *sys.FD
	// Managed answers require live start and initial user namespace facts.
	StartBootNS   uint64
	UserNamespace uint64
	// Cgroup is the peer's unified cgroup path, relative to this process's cgroup namespace root; CgroupNS the inode
	// of its cgroup namespace, 0 when it could not be read (peer.Peer).
	Cgroup   string
	CgroupNS uint64
	// Undumpable is peer.Peer's: the cgroup namespace is hidden (CgroupNS 0) because the peer has the dumpable flag at
	// 0, which Identify proved from files that stay readable (ADR 0100 (7)).
	Undumpable bool
	// Via is where the peer says the person answered (askproto.Via*), "" for a terminal command. It is the peer's
	// claim, recorded after its uid and pid in the answer's by.
	Via string
}

// HoldOpen is the hold of a file-open approval: the open syscall itself is held, whatever the contract's
// ask.hold, which places network asks only (connect, first_write, request), says (ask-4).
const HoldOpen = "open"

// OpRead is the op of a held read-open under fs.ask_read: the open is held, as HoldOpen says, and
// the op tells the person, and the standing key, that what is asked for is a read. An fs.ask write-open and a
// gate-raised open keep op open.
const OpRead = "read"

// HoldMutation is the hold of a filesystem mutation in an fs.ask scope (ADR 0047): the unlink, rmdir, mkdir, rename,
// symlink or link syscall itself is held, whatever ask.hold says, and the supervisor makes it on the directories it
// pinned once a person approves. Its op is the record's fs op (unlink, mkdir, rename, symlink, link), and a rename's or
// a link's new name, or a symlink's stored target, is Target2.
const HoldMutation = "mutation"

// mutationOps are the ops a HoldMutation request carries: the record's fs ops of the mutations ADR 0047 completes.
var mutationOps = map[string]bool{"unlink": true, "mkdir": true, "rename": true, "symlink": true, "link": true}

// MaxAlternate bounds an alternate's path, PATH_MAX with its terminator (askproto.MaxAlternate).
const MaxAlternate = askproto.MaxAlternate

// Request describes the immutable held operation. AskID is assigned by Broker.
type Request struct {
	LocalApprovalAuthority string `json:"local_approval_authority,omitempty"`
	Score                  *int   `json:"score,omitempty"`
	GateRule               string `json:"gate_rule,omitempty"`
	AskID                  string `json:"ask_id"`
	Op                     string `json:"op"`
	Target                 string `json:"target"`
	// Target2 is a held mutation's second name (HoldMutation): a rename's or a link's new name, a symlink's stored
	// target, exactly as the person is shown it. Empty for every other request.
	Target2 string `json:"target2,omitempty"`
	Rule    string `json:"rule"`
	Hold    string `json:"hold"`
	PID     int    `json:"pid"`
	TID     int    `json:"tid"`
	// CoversCreate, on the removal of a regular file or its move to another name, says that a yes also covers one write of
	// that name anew by the same process, which the question tells the person (record.CoversCreateWords).
	CoversCreate bool `json:"covers_create,omitempty"`
	// Alternates, set by the supervisor on a held file open, says whether a person's alternate (a file delivered in
	// place of the target, ADR 0057) passes the open's checks: run before the answer is chosen, so a refused one
	// leaves the request pending and the person is told why. Nil: the request takes no alternate (ErrNoAlternate).
	// A pointer, so a Request stays comparable. Never on the wire.
	Alternates *AlternateCheck `json:"-"`
}

// AlternateCheck is a held open's check of an alternate (Request.Alternates).
type AlternateCheck struct {
	check func(*AlternateFile) (string, error)
}

// NewAlternateCheck wraps check, which must not call the broker, must be bounded, must judge the file by its
// descriptor alone (never by a path) and afresh each time, since the supervisor checks it again when it delivers
// it, and returns the path the supervisor's own view names the file by, which the answer line records.
func NewAlternateCheck(check func(*AlternateFile) (string, error)) *AlternateCheck {
	if check == nil {
		return nil
	}
	return &AlternateCheck{check: check}
}

// Check runs the check; a nil AlternateCheck takes no alternate.
func (c *AlternateCheck) Check(a *AlternateFile) (string, error) {
	if c == nil || c.check == nil {
		return "", ErrNoAlternate
	}
	return c.check(a)
}

type Decision struct {
	record.AnswerAuthority
	AskID    string  `json:"ask_id"`
	Approved bool    `json:"approved"`
	By       string  `json:"by"`
	Reason   string  `json:"reason,omitempty"`
	AfterS   float64 `json:"after_s"`
	// Always marks a decision that set a standing decision ("approve --always") or was taken from one. A
	// decision taken from one has By "standing:<ask_id of the answer that set it>", so the ledger names the
	// human answer behind every automatic allow and deny. A request whose owner cancelled it after its " always"
	// line was recorded comes back refused (ask-unavailable, by "cancelled") with Always still set: the recorded
	// answer stands for later requests although this one's operation was not done.
	Always bool `json:"always,omitempty"`
	// Alternate is the file a person named in place of the target (ADR 0057), by the path the supervisor's check
	// read from its descriptor: the supervisor reopens that descriptor (File), as the agent, and delivers it as the
	// open's result. Approved is false (the operation as asked, the target, was not granted) and Reason is empty
	// (nothing was refused), so a consumer that does not know alternates refuses the operation. Every path that
	// turns a decision into a refusal clears it and closes File.
	Alternate string `json:"alternate,omitempty"`
	// AlternateDev and AlternateIno are the alternate's identity (st_dev, st_ino), fixed when the person named it.
	AlternateDev uint64 `json:"alternate_dev,omitempty"`
	AlternateIno uint64 `json:"alternate_ino,omitempty"`
	// RememberS is how long, in seconds, the answer this decision set stands in the agent's later runs (ask.remember), 0 when
	// it stands for the run only; askproto.Decision.RememberS.
	RememberS int64 `json:"remember_s,omitempty"`
	// File is the alternate's descriptor, owned by whoever holds the Decision: Request's caller closes it
	// (CloseAlternate). Never on the wire.
	File *AlternateFile `json:"-"`
	// StandingRun is the run a person gave the standing answer this decision was taken from in, when that is not this
	// run (a carried answer, Options.Carried); the answer line records it. Never on the wire as a field of this type.
	StandingRun string `json:"-"`
	// CoversCreate is an approval whose question said that a yes also covers the create (Request.CoversCreate): the
	// question of this request and, for a standing answer, the one the person answered. Never on the wire.
	CoversCreate bool `json:"-"`
}

// CloseAlternate closes the decision's alternate descriptor, if any, and forgets it.
func (d *Decision) CloseAlternate() {
	if d.File != nil {
		_ = d.File.Close()
		d.File = nil
	}
}

type Event struct {
	// Kind is "ask", "answer" or "forget".
	Kind     string
	Request  Request
	Decision Decision
	// Forgotten and By are a "forget" event's: the standing answer a person takes back and who, written as an answer's
	// by is. The answer is removed only once Emit has accepted the event.
	Forgotten *record.StandingEntry
	By        string
}

// OwnerOnlyAuthority is the fixed root binding and live system-source check.
// Check must be bounded and safe for concurrent calls.
type OwnerOnlyAuthority struct {
	AgentUID uint32
	Check    func() error
	// readSnapshot is replaced only by unprivileged unit fixtures.
	readSnapshot  func(Peer, func(Peer) error) (Peer, error)
	afterSnapshot func() // nil in production; completed-snapshot test barrier
	beforeReply   func() // nil in production; cancelled-answer reply test barrier
}

// Options callbacks are mandatory. Authorize must reject processes in the
// governed cgroup and its descendants, and in any other run's or adoption's
// (peer.Refuse); UID alone does not establish a human.
// Emit must accept the event or return an error. It must be bounded and
// must not call Request, Answer or Close synchronously on the same broker.
type Options struct {
	OwnerOnly  *OwnerOnlyAuthority
	UID        uint32
	Timeout    time.Duration
	MaxPending int
	Authorize  func(Peer) error
	Emit       func(Event) error
	// Pending, when set, is told of each held request once it is listed (a person can see and answer it), never of
	// one a standing answer decides. It is called on the requesting goroutine, which holds the agent's operation,
	// so it must not block: the launcher's notice queues and returns (internal/cli asknotice.go, ADR 0122).
	Pending func(Request)
	// TimeoutStands is ask.on_timeout: refuse_always. A held request that times out then leaves a standing refusal
	// for its operation, rule and target, as a person's "deny --always" does (timeoutLocked).
	TimeoutStands bool
	// Run is this run's id, the run its standing answers are given in.
	Run string
	// Remember is ask.remember: how long a carried answer stands from the moment its request was first held. Zero keeps no
	// answer past the run, and Carried must then be empty.
	Remember time.Duration
	// Carried are the standing answers of the agent's earlier runs this run starts with (internal/runtime/askcarry). Each
	// is a person's answer to a request of a kind the broker remembers, not past its time; all of them are checked again
	// here, and the broker refuses them whole under OwnerOnly, which keeps no answer.
	Carried []record.StandingEntry
	// Now is the clock a carried answer's time is read on; time.Now when nil.
	Now func() time.Time
	// mono is the monotonic clock a carried answer's time and a held request's deadline are read on; time.Now when nil.
	// A test moves it apart from Now.
	mono func() time.Time
	// after starts the timer that ends a held request's wait: the channel fires once d has passed, stop ends the timer.
	// time.NewTimer when nil. A test that needs the deadline to pass fires it itself, with mono moved to match, so no
	// test depends on how fast the machine runs.
	after func(d time.Duration) (fired <-chan time.Time, stop func() bool)
}

type pending struct {
	req     Request
	started time.Time
	// at is when the request was first held on the broker's clock (Options.Now), the time a standing answer to it is
	// bounded from; started is the monotonic reading the timeout is judged on.
	at         time.Time
	ready, won bool
	choice     chan Decision
	done       chan struct{}
	result     Decision
	err        error
	attempt    chan error // one selected answer attempt; refusal does not end the held operation
	answerPeer Peer       // immutable packet facts for final managed authority checks
	// remember is the standing answer a human's "always" (or a timeout under TimeoutStands) asks for. It is
	// installed only once the answer line saying " always" is in the ledger (installStanding), never when the
	// answer is given.
	remember *standing
}

// Broker owns its socket and bounded pending queue. It never owns a target's descriptor; it holds an alternate's
// (AlternateFile) only while an answer that names one is chosen and recorded, and a standing alternate's until it
// closes.
type Broker struct {
	opts    Options
	mu      sync.Mutex
	closed  bool
	pending map[string]*pending
	server  *server
	// standing holds the "always" answers of this run, by the exact operation, rule and target they were
	// given for, and the answers an earlier run's person gave that this run was started with (Options.Carried). It
	// lives and dies with the broker: what outlives the run is the summary the launcher writes at its end.
	standing map[standingKey]standing
	// timed says a standing answer has an end (a carried one), so a lookup purges what has run out.
	timed bool
	// inflight counts the standing answers between their ask line and their answer line. Like a held request each is
	// an open ask in the ledger, whose reader refuses more than MaxPending at once, so they count against that cap.
	inflight int
	// uses counts, per key, the requests that took the standing answer and have not yet written their answer line and been
	// handed their decision. A forget waits for them (usesDone) before it writes its own line, so no use of an answer
	// follows the line that says it is gone.
	uses     map[standingKey]int
	usesDone *sync.Cond
	// mono reads the monotonic clock; a variable so a test can move it apart from the wall clock.
	mono func() time.Time
}

// standingKey is what a standing decision matches: the operation, the contract rule and the exact target (both
// names of a held mutation that has two), and nothing else. A request that differs in any of them is held anew, so a
// remembered answer never reaches a target, a rule or an operation the human did not see.
type standingKey struct{ op, rule, target, target2 string }

type standing struct {
	approved bool
	// run is the run the person gave the answer in, at when its request was first held (never later than the answer),
	// and until when a carried answer ends (zero: it stands for the run it was given in, as ever).
	run   string
	at    time.Time
	until time.Time
	// monoEnd is the same end on the monotonic clock, fixed when the answer came in: a wall clock stepped back keeps an answer
	// past until, and this ends it when the time it was given has really passed.
	monoEnd time.Time
	// carried says the answer came in with Options.Carried: a use of it records the run it was given in.
	carried bool
	// forgetting says a person is taking the answer back and its forget line is being written: a request for the key is held
	// for a person meanwhile, so no use of the answer follows the line that says it is gone.
	forgetting bool
	// covers says the question the person approved said that a yes covers the create too (Decision.CoversCreate): the same
	// key can be asked about a link, whose question does not say so, and later about a file.
	covers bool
	// askID is the answer that set it; every later automatic decision names it in By.
	askID string
	// alternate is the file a standing alternate delivers to every later request for its key, by the path the
	// check read, and file its descriptor, owned by the broker until it closes: the same file, by the descriptor
	// the person's command passed, which the supervisor checks anew for each delivery (Decision.Alternate). Every
	// later answer line repeats this path, the one recorded when the person named the file, even after the agent
	// renamed it: the file is dev/ino, and the delivery's fs line names its path then (ADR 0057 D1).
	alternate string
	// reason is the refusal's reason when it is not ReasonDenied: ReasonTimeout for one a timeout left
	// (Options.TimeoutStands), so no later line says a person denied what nobody answered.
	reason   string
	dev, ino uint64
	file     *AlternateFile
}

// timedOut reports whether a timeout left the standing answer (Options.TimeoutStands), which MaxTimeoutStanding
// bounds, rather than a person.
func (s standing) timedOut() bool { return s.reason == ReasonTimeout }

// decision is the answer a standing decision gives the request with ask id id: the human's approval, refusal or
// alternate, By naming the answer that set it. An alternate's decision carries its own duplicate of the standing
// descriptor; one that cannot be made (the broker closed meanwhile) is refused, ask-unavailable.
func (s standing) decision(id string) Decision {
	d := Decision{AskID: id, Approved: s.approved, By: "standing:" + s.askID, Always: true, Alternate: s.alternate, AlternateDev: s.dev, AlternateIno: s.ino, CoversCreate: s.covers}
	if s.carried {
		d.StandingRun = s.run
	}
	if !s.approved && s.alternate == "" {
		d.Reason = ReasonDenied
		if s.reason != "" {
			d.Reason = s.reason
		}
	}
	if s.alternate != "" {
		f, err := s.file.Dup()
		if err != nil {
			return refused(d, ReasonUnavailable)
		}
		d.File = f
	}
	return d
}

// refused turns d into the refusal the broker answers in place of an answer it could not keep: nothing is approved,
// no alternate is delivered (its descriptor is closed), nothing stands.
func refused(d Decision, reason string) Decision {
	d.CloseAlternate()
	d.Approved, d.Reason, d.Always, d.Alternate, d.AlternateDev, d.AlternateIno, d.CoversCreate = false, reason, false, "", 0, 0, false
	return d
}

// replaced is next in place of d, whose alternate descriptor is closed: a cancellation that overtook an answer.
func replaced(d, next Decision) Decision {
	d.CloseAlternate()
	return next
}

// standingKeyOf is the key a request is remembered under. Only a file open, a held mutation or a TCP connect is: the
// human approved that operation on that target (on both names, for a mutation that has two), and nothing about it
// changes between repeats. A scored gate request
// is decided in the light of its score, and a first_write or request hold is bound to the bytes it carries (a
// later request to the same URL can carry other content), so those are answered once and never remembered.
func standingKeyOf(r Request) (standingKey, bool) {
	if r.Score != nil || r.GateRule != "" || (r.Hold != HoldOpen && r.Hold != HoldMutation && r.Hold != "connect") {
		return standingKey{}, false
	}
	return standingKey{r.Op, r.Rule, r.Target, r.Target2}, true
}

// StandingKeyOK reports whether a standing answer could exist for an operation and its second target: the operations of the
// holds standingKeyOf admits (a file open or read, a held mutation, a TCP connect or a UDP send), a second target only
// on a mutation. A reader of an earlier run's answers refuses one this does not admit.
func StandingKeyOK(op, target2 string) bool {
	switch {
	case op == "open" || op == OpRead || op == "connect" || op == "send":
		return target2 == ""
	case mutationOps[op]:
		return true
	}
	return false
}

func New(runDir string, opts Options) (*Broker, error) {
	if opts.Authorize == nil || opts.Emit == nil {
		return nil, fmt.Errorf("%w: authorization and ledger callbacks required", ErrUnavailable)
	}
	if opts.OwnerOnly != nil {
		if opts.OwnerOnly.AgentUID == 0 || opts.OwnerOnly.AgentUID == ^uint32(0) || opts.OwnerOnly.Check == nil {
			return nil, fmt.Errorf("%w: invalid root-only authority", ErrUnavailable)
		}
		authority := *opts.OwnerOnly
		opts.OwnerOnly = &authority
		opts.TimeoutStands = false
	}
	if opts.Timeout == 0 {
		opts.Timeout = DefaultTimeout
	}
	if opts.MaxPending == 0 {
		opts.MaxPending = DefaultMaxPending
	}
	if opts.Timeout <= 0 || opts.MaxPending < 1 || opts.MaxPending > DefaultMaxPending {
		return nil, fmt.Errorf("%w: invalid bounds", ErrUnavailable)
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	b := &Broker{opts: opts, pending: make(map[string]*pending), standing: make(map[standingKey]standing), uses: make(map[standingKey]int), mono: time.Now}
	if opts.mono != nil {
		b.mono = opts.mono
	}
	if opts.after == nil {
		b.opts.after = func(d time.Duration) (<-chan time.Time, func() bool) {
			t := time.NewTimer(d)
			return t.C, t.Stop
		}
	}
	b.usesDone = sync.NewCond(&b.mu)
	if err := b.carry(opts.Carried); err != nil {
		return nil, err
	}
	s, err := newServer(runDir, b)
	if err != nil {
		return nil, err
	}
	b.server = s
	return b, nil
}

// carry installs the answers an agent's earlier runs left, refusing the whole set at the first that a broker of this
// run would not have kept: the same check askcarry made, made again at the place the answers take effect. No answer is
// carried into a run that keeps none (OwnerOnly, or a Remember of zero), whatever the caller read.
func (b *Broker) carry(entries []record.StandingEntry) error {
	if len(entries) == 0 {
		return nil
	}
	switch {
	case b.opts.OwnerOnly != nil:
		return fmt.Errorf("%w: a root-only approval run keeps no standing answer", ErrUnavailable)
	case b.opts.Remember <= 0 || b.opts.Run == "":
		return fmt.Errorf("%w: carried answers need ask.remember and a run", ErrUnavailable)
	case len(entries) > MaxStanding:
		return fmt.Errorf("%w: %d carried answers, more than %d", ErrUnavailable, len(entries), MaxStanding)
	}
	for i, e := range entries {
		key := standingKey{e.Op, e.Rule, e.Target, e.Target2}
		if _, dup := b.standing[key]; dup || record.ValidateStandingEntry(e) != nil || !StandingKeyOK(e.Op, e.Target2) {
			return fmt.Errorf("%w: carried answer %d is not one a broker keeps", ErrUnavailable, i)
		}
		until := e.At.Add(b.opts.Remember)
		b.standing[key] = standing{approved: e.Approved, askID: e.AskID, run: e.Run, at: e.At, until: until, monoEnd: b.mono().Add(until.Sub(b.opts.Now())), carried: true, covers: e.CoversCreate}
	}
	b.timed = true
	return nil
}

// purgeLocked drops the carried answers whose time has run out; a request for such a key is held for a person again.
// b.mu is held.
func (b *Broker) purgeLocked() {
	if !b.timed {
		return
	}
	now, mono := b.opts.Now(), b.mono()
	for k, s := range b.standing {
		if !s.until.IsZero() && (!now.Before(s.until) || !mono.Before(s.monoEnd)) {
			delete(b.standing, k)
		}
	}
}

// validRequest bounds a request and checks its hold: one of ask.hold's network holds, HoldOpen, which a
// file open, and only a file open (op open, or read for an fs.ask_read hold), carries, or HoldMutation, which only a
// mutation op carries, and only it may name a second target. Only a file open may take an alternate. Only an unscored
// removal or move may cover a create.
func validRequest(r Request) bool {
	fileOp := r.Op == "open" || r.Op == OpRead
	if (r.Hold == HoldMutation) != mutationOps[r.Op] || (r.Target2 != "" && r.Hold != HoldMutation) || len(r.Target2) > 4096 || !utf8.ValidString(r.Target2) {
		return false
	}
	if r.CoversCreate && (!record.FreesName(r.Op) || r.Score != nil) {
		return false
	}
	return (r.Score == nil || *r.Score >= 0 && *r.Score <= 100) && len(r.GateRule) <= 1024 && utf8.ValidString(r.GateRule) && r.AskID == "" && r.PID > 0 && r.TID > 0 && len(r.Op) > 0 && len(r.Op) <= 64 && len(r.Target) > 0 && len(r.Target) <= 4096 && len(r.Rule) <= 1024 && utf8.ValidString(r.Op) && utf8.ValidString(r.Target) && utf8.ValidString(r.Rule) && (r.Hold == "connect" || r.Hold == "first_write" || r.Hold == "request" || r.Hold == HoldOpen || r.Hold == HoldMutation) && (r.Hold == HoldOpen) == fileOp && (r.Alternates == nil || r.Hold == HoldOpen)
}

// ValidAlternate reports whether p can be an alternate at all, before any file is looked at
// (askproto.ValidAlternate, whose doc is the rule).
func ValidAlternate(p string) bool { return askproto.ValidAlternate(p) }

func cancelledDecision(id string, err error) Decision {
	d := Decision{AskID: id, Reason: ReasonUnavailable, By: "cancelled"}
	if errors.Is(err, context.DeadlineExceeded) {
		d.Reason, d.By = ReasonTimeout, "timeout"
	}
	return d
}

// Request publishes a held operation after its ask event has been accepted.
// The answer event is accepted before any approval is returned. All competing
// answers, cancellation and timeout select exactly one terminal decision.
func (b *Broker) Request(ctx context.Context, req Request) (Decision, error) {
	if req.Score != nil {
		score := *req.Score
		req.Score = &score
	}
	if !validRequest(req) {
		return Decision{Reason: ReasonUnavailable}, fmt.Errorf("%w: invalid request", ErrProtocol)
	}
	if err := ctx.Err(); err != nil {
		return cancelledDecision("", err), err
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return Decision{Reason: ReasonUnavailable}, err
	}
	if b.opts.OwnerOnly != nil {
		req.LocalApprovalAuthority = "owner_only"
	}
	req.AskID = "q-" + hex.EncodeToString(id[:])
	p := &pending{req: req, started: b.mono(), at: b.opts.Now(), choice: make(chan Decision, 1), done: make(chan struct{})}
	b.mu.Lock()
	if b.closed || len(b.pending)+b.inflight >= b.opts.MaxPending {
		b.mu.Unlock()
		return Decision{Reason: ReasonUnavailable}, ErrUnavailable
	}
	if req.CoversCreate {
		// A person who already answered every write of this name with no, or with another file, is not asked to undo that
		// here: the question is about the removal alone.
		open, ok := b.standingLocked(Request{Op: "open", Hold: HoldOpen, Rule: req.Rule, Target: req.Target})
		req.CoversCreate = !ok || open.approved || open.timedOut()
		p.req = req
	}
	if s, ok := b.standingLocked(req); ok {
		// Looked up under the lock that registers a held request, so an "always" answer either already stands
		// here, or finds this request pending and answers it too: none is held past it.
		b.inflight++
		key, _ := standingKeyOf(req)
		b.uses[key]++
		b.mu.Unlock()
		defer func() {
			b.mu.Lock()
			b.inflight--
			if b.uses[key]--; b.uses[key] <= 0 {
				delete(b.uses, key)
			}
			b.usesDone.Broadcast()
			b.mu.Unlock()
		}()
		return b.applyStanding(ctx, req, s)
	}
	b.pending[req.AskID] = p
	b.mu.Unlock()
	if err := b.opts.Emit(Event{Kind: "ask", Request: req}); err != nil {
		b.finish(p, Decision{AskID: req.AskID, Reason: ReasonUnavailable}, err)
		return p.result, err
	}
	b.mu.Lock()
	p.ready = true
	closed := b.closed
	if closed {
		b.chooseLocked(p, Decision{AskID: req.AskID, Reason: ReasonUnavailable, By: "shutdown"})
	}
	b.mu.Unlock()
	deadline, stopDeadline := b.opts.after(b.opts.Timeout)
	defer stopDeadline()
	if !closed && b.opts.Pending != nil {
		b.opts.Pending(req)
	}
awaitAnswer:
	var result Decision
	select {
	case result = <-p.choice:
	case <-ctx.Done():
		b.choose(p, cancelledDecision(req.AskID, ctx.Err()))
		result = <-p.choice
	case <-deadline:
		b.mu.Lock()
		b.timeoutLocked(p)
		b.mu.Unlock()
		result = <-p.choice
	}
	result.CoversCreate = result.CoversCreate && req.CoversCreate // an "always" given to another request answers this one too
	// A winning approval cannot resurrect work after its owner cancelled it.
	b.mu.Lock()
	closed = b.closed
	b.mu.Unlock()
	if closed {
		result = refused(result, ReasonUnavailable)
		result.By = "shutdown"
		if b.opts.OwnerOnly != nil {
			result.AnswerAuthority = record.AnswerAuthority{}
		}
	} else if cause := ctx.Err(); cause != nil {
		result = replaced(result, cancelledDecision(req.AskID, cause))
	}
	var authorityErr error
	if b.opts.OwnerOnly != nil {
		if result.Actor != nil {
			authorityErr = b.ownerAnswer(p.answerPeer, false, false)
			if errors.Is(authorityErr, askproto.ErrOwnerOnly) {
				if err := b.retryLocal(p, authorityErr, false); err != nil {
					b.finish(p, Decision{AskID: req.AskID, Reason: ReasonUnavailable}, err)
					return p.result, err
				}
				goto awaitAnswer
			}
			if authorityErr != nil {
				result = refused(result, ReasonUnavailable)
				result.Actor = nil
				result.By = "unavailable"
			}
		}
		if result.Actor == nil {
			result.SystemCause = result.By
		}
	}
	result.AfterS = b.mono().Sub(p.started).Seconds()
	err := b.opts.Emit(Event{Kind: "answer", Request: req, Decision: result})
	if b.opts.OwnerOnly != nil {
		result, err = b.deliverLocal(ctx, p, result, errors.Join(err, authorityErr))
		if errors.Is(err, errRetrySender) {
			if err := b.retryLocal(p, askproto.ErrOwnerOnly, true); err != nil {
				b.finish(p, Decision{AskID: p.req.AskID, Reason: ReasonUnavailable}, err)
				return p.result, err
			}
			req = p.req
			goto awaitAnswer
		}
		return result, err
	}
	// What the line says is what stands: an answer whose line ends in " always" was recorded as standing.
	recordedAlways := err == nil && result.Always
	// A recorded standing alternate keeps the descriptor its line named, since a cancellation below closes this
	// request's own (replaced) before installStanding runs.
	var standFile *AlternateFile
	if recordedAlways && p.remember != nil && p.remember.alternate != "" {
		standFile, _ = result.File.Dup()
	}
	if err != nil {
		// An unrecorded answer grants nothing and delivers no alternate.
		result = refused(result, ReasonUnavailable)
	}
	b.mu.Lock()
	closed = b.closed
	b.mu.Unlock()
	if closed {
		result = refused(result, ReasonUnavailable)
	} else if cause := ctx.Err(); cause != nil && err == nil {
		after := result.AfterS
		result = replaced(result, cancelledDecision(req.AskID, cause))
		result.AfterS = after
	}
	// An "always" (a person's, or a timeout's under TimeoutStands) takes effect only now that its answer line is in
	// the ledger: an answer cancelled, closed or refused before its line installs nothing, its line not saying
	// " always", and a later request that cited it could never be traced to a recorded answer. Once the line says
	// " always" it is installed from that line, not from what this one request became after it: an owner
	// cancelled between the line and here (a held thread killed as its answer was written) loses this request's
	// operation, not the recorded answer, which a later identical request must find standing, or the ledger would
	// name a standing answer that never stood. That holds for a standing alternate too: its
	// descriptor is the one the recorded answer named (standFile, kept before a cancellation closed this request's
	// own), never nothing. Only a broker closed meanwhile installs nothing, as it answers no later request. Always
	// on the returned decision says whether it stands, so the person's CLI can say so even for a request that was
	// itself cancelled. A request answered from another's standing answer (remember nil) keeps the Always it was
	// given.
	if p.remember != nil {
		result.Always = recordedAlways && b.installStanding(p, standFile)
		if result.Always && p.remember.alternate == "" && !p.remember.timedOut() {
			result.RememberS = int64(b.opts.Remember / time.Second)
		}
	}
	_ = standFile.Close()
	b.finish(p, result, err)
	return result, err
}

// timeoutLocked chooses the timeout for p, unless an answer won first. Under Options.TimeoutStands the timeout also
// asks for a standing refusal of p's key, as a person's "deny --always" does, and on the same terms: it is installed
// only once the timeout's answer line is recorded (installStanding), never for a request that cannot be remembered
// (a scored gate request, a first_write or request hold), never past MaxTimeoutStanding (a bound of its own, so
// timeouts never use up a person's MaxStanding), and never while a person's
// "always" for the same key is being recorded, which then stands instead (ErrStandingBusy's rule, from the other
// side). A timeout that cannot stand refuses once, as it always has. b.mu is held.
func (b *Broker) timeoutLocked(p *pending) {
	if p.won {
		return
	}
	d := Decision{AskID: p.req.AskID, Reason: ReasonTimeout, By: "timeout"}
	if b.opts.TimeoutStands && b.mayStandLocked(p, true) {
		p.remember = &standing{askID: p.req.AskID, reason: ReasonTimeout}
		// By ends in " always" as a person's answer that sets a standing decision does, so the timeout's line says
		// that later refusals cite it.
		d.Always = true
		d.By += " always"
	}
	b.chooseLocked(p, d)
}

// mayStandLocked reports whether p's answer, a timeout's when timedOut, can be remembered now: p's request has a
// standing key, the run's standing answers of that kind have room for it (roomLocked), and no other "always" for the
// key is being recorded. b.mu is held.
func (b *Broker) mayStandLocked(p *pending, timedOut bool) bool {
	key, ok := standingKeyOf(p.req)
	if !ok || !b.roomLocked(key, timedOut, p) {
		return false
	}
	for _, q := range b.pending {
		if q == p || q.remember == nil {
			continue
		}
		if k, ok := standingKeyOf(q.req); ok && k == key {
			return false
		}
	}
	return true
}

// roomLocked reports whether a standing answer for key, a timeout's when timedOut, fits its bound: MaxStanding for a
// person's, MaxTimeoutStanding for a timeout's. It counts what stands and what is reserved: every pending request
// other than except whose "always" was chosen (remember) and is still being recorded, for a key that does not stand
// yet. Reserving the slot when the answer is chosen is what lets an answer line say "always" truthfully: the check
// at installStanding then cannot fail for want of room, so no line says "always" for an answer that stood for
// nothing. A key that already stands as the same kind is replaced and takes no new slot. b.mu is held.
func (b *Broker) roomLocked(key standingKey, timedOut bool, except *pending) bool {
	b.purgeLocked()
	if s, had := b.standing[key]; had && s.timedOut() == timedOut {
		return true
	}
	n := 0
	for _, s := range b.standing {
		if s.timedOut() == timedOut {
			n++
		}
	}
	for _, q := range b.pending {
		if q == except || q.remember == nil || q.remember.timedOut() != timedOut {
			continue
		}
		if k, ok := standingKeyOf(q.req); ok && k != key {
			if _, had := b.standing[k]; !had {
				n++
			}
		}
	}
	limit := MaxStanding
	if timedOut {
		limit = MaxTimeoutStanding
	}
	return n < limit
}

// installStanding makes p's "always" answer stand, and answers the requests already held for the same key the same
// way. It reports false when it could not (the broker closed), in which case the answer applies once. Called after
// the human's answer line is recorded, so every line that cites it follows it. Room was reserved when the answer was
// chosen (roomLocked); the bound is checked again only as a guard. A standing alternate keeps its own duplicate of
// file, the recorded answer's descriptor, until the broker closes.
func (b *Broker) installStanding(p *pending, file *AlternateFile) bool {
	s := *p.remember
	s.run, s.at = b.opts.Run, p.at
	if s.alternate != "" {
		f, err := file.Dup()
		if err != nil {
			return false
		}
		s.file = f
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	key, ok := standingKeyOf(p.req)
	if b.closed || !ok || !b.roomLocked(key, s.timedOut(), p) {
		_ = s.file.Close()
		return false
	}
	old, had := b.standing[key]
	if had {
		_ = old.file.Close()
	}
	p.remember = &s
	b.standing[key] = s
	for _, q := range b.pending {
		// A request registered but not yet published (its ask line is being written) is answered too: it takes this
		// decision from its channel once the ask line is out, so the pair stays whole.
		if q == p || q.won {
			continue
		}
		if k, ok := standingKeyOf(q.req); ok && k == key {
			b.chooseLocked(q, p.remember.decision(q.req.AskID))
		}
	}
	return true
}

// standingLocked reports the standing decision that covers req, if any. b.mu is held.
func (b *Broker) standingLocked(req Request) (standing, bool) {
	key, ok := standingKeyOf(req)
	if !ok || b.closed {
		return standing{}, false
	}
	b.purgeLocked()
	s, ok := b.standing[key]
	return s, ok && !s.forgetting
}

// applyStanding answers req from a standing decision without holding it, and records it as the same ask and
// answer pair a held request leaves, so the ledger never shows an unrecorded grant or refusal: the answer
// line's By is "standing:<ask_id>". It fails closed as Request does: a ledger that refuses either line, a
// broker closed meanwhile, or an owner that cancelled meanwhile, refuses the operation (a winning approval
// cannot resurrect work after its owner cancelled it).
func (b *Broker) applyStanding(ctx context.Context, req Request, s standing) (Decision, error) {
	if !b.Available() {
		return Decision{AskID: req.AskID, Reason: ReasonUnavailable, By: "shutdown"}, ErrUnavailable
	}
	req.CoversCreate = req.CoversCreate && s.covers // as the person was told when they answered
	if err := b.opts.Emit(Event{Kind: "ask", Request: req}); err != nil {
		return Decision{AskID: req.AskID, Reason: ReasonUnavailable}, err
	}
	d := s.decision(req.AskID)
	d.CoversCreate = req.CoversCreate
	if cause := ctx.Err(); cause != nil {
		d = replaced(d, cancelledDecision(req.AskID, cause)) // the line records the cancellation, not a grant
	}
	if err := b.opts.Emit(Event{Kind: "answer", Request: req, Decision: d}); err != nil {
		return refused(d, ReasonUnavailable), err
	}
	if !b.Available() {
		d = refused(d, ReasonUnavailable)
		d.By = "shutdown"
	} else if cause := ctx.Err(); cause != nil {
		d = replaced(d, cancelledDecision(req.AskID, cause))
	}
	return d, nil
}

// deliverLocal commits a managed delivery while holding the pending-state lock.
// Authority reads can block. The monotonic deadline and terminal state are checked
// after those reads; nothing that performs I/O runs between that check and commit.
func (b *Broker) deliverLocal(ctx context.Context, p *pending, result Decision, err error) (Decision, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	var authorityErr error
	if err == nil && result.Actor != nil {
		authorityErr = b.ownerAnswer(p.answerPeer, false, false)
	}
	cause := ctx.Err()
	now := b.mono()
	system := ""
	switch {
	case !now.Before(p.started.Add(b.opts.Timeout)):
		system = "timeout"
		err = fmt.Errorf("%w: answer expired before delivery: %w", ErrNotPending, context.DeadlineExceeded)
	case b.closed:
		system = "shutdown"
		err = ErrUnavailable
	case cause != nil:
		system = "cancelled"
		if errors.Is(cause, context.DeadlineExceeded) {
			system = "timeout"
		}
		err = cause
	case b.pending[p.req.AskID] != p || !p.ready || !p.won:
		system = "unavailable"
		err = ErrNotPending
	case err == nil && errors.Is(authorityErr, askproto.ErrOwnerOnly):
		return Decision{}, errRetrySender
	case err != nil || authorityErr != nil:
		system = "unavailable"
		if authorityErr != nil {
			err = authorityErr
		}
	}
	if system != "" {
		result = refused(result, ReasonUnavailable)
		if system == "timeout" {
			result.Reason = ReasonTimeout
		}
		result.By = system
		result.AnswerAuthority = record.AnswerAuthority{SystemCause: system}
	}
	result.AfterS = now.Sub(p.started).Seconds()
	delete(b.pending, p.req.AskID)
	p.result, p.err = result, err
	close(p.done)
	return result, err
}

// errRetrySender is internal to Request: the selected sender could not be
// admitted, but the held operation still owns its original deadline.
var errRetrySender = errors.New("ask: retry sender admission")

func (b *Broker) retryLocal(p *pending, refusal error, recorded bool) error {
	var id [16]byte
	if recorded {
		if _, err := rand.Read(id[:]); err != nil {
			return err
		}
	}
	b.mu.Lock()
	attempt := p.attempt
	p.attempt = nil
	p.won, p.ready = false, !recorded
	p.answerPeer = Peer{}
	if recorded {
		// One immutable answer per ask id. The old line is a selection whose
		// delivery failed, so republish this held operation under a fresh id.
		delete(b.pending, p.req.AskID)
		p.req.AskID = "q-" + hex.EncodeToString(id[:])
		b.pending[p.req.AskID] = p
	}
	if !recorded && b.closed {
		b.chooseLocked(p, Decision{AskID: p.req.AskID, Reason: ReasonUnavailable, By: "shutdown"})
	}
	b.mu.Unlock()
	if recorded {
		if err := b.opts.Emit(Event{Kind: "ask", Request: p.req}); err != nil {
			return err
		}
		b.mu.Lock()
		p.ready = true
		closed := b.closed
		if closed {
			b.chooseLocked(p, Decision{AskID: p.req.AskID, Reason: ReasonUnavailable, By: "shutdown"})
		}
		b.mu.Unlock()
		if !closed && b.opts.Pending != nil {
			b.opts.Pending(p.req)
		}
	}
	// Reply only once the held operation is ready to answer again. In
	// particular, its new ask line must be accepted before it is advertised.
	if attempt != nil {
		attempt <- refusal
	}
	return nil
}

func (b *Broker) finish(p *pending, result Decision, err error) {
	b.mu.Lock()
	delete(b.pending, p.req.AskID)
	p.result, p.err = result, err
	close(p.done)
	b.mu.Unlock()
}

func (b *Broker) chooseLocked(p *pending, d Decision) bool {
	if p.won {
		return false
	}
	p.won = true
	p.choice <- d
	return true
}

func (b *Broker) choose(p *pending, d Decision) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.chooseLocked(p, d)
}

// answer chooses a person's answer for the pending request id: approve, deny, or, with alternate set (and approve
// false), the file, by the descriptor the person's command passed, that the supervisor delivers in place of the
// target. An alternate is first put to the request's own check (Request.Alternates), outside the lock since it
// opens the file as the agent; one it refuses, or a request that takes none, leaves the request pending. The
// caller keeps alternate; the chosen decision holds its own duplicate.
func (b *Broker) answer(ctx context.Context, id string, approve, always bool, alternate *AlternateFile, peer Peer) (Decision, error) {
	if b.opts.OwnerOnly != nil {
		b.mu.Lock()
		p := b.pending[id]
		if b.closed || p == nil || !p.ready || p.won {
			b.mu.Unlock()
			return Decision{}, ErrNotPending
		}
		if !b.mono().Before(p.started.Add(b.opts.Timeout)) {
			b.mu.Unlock()
			return Decision{}, ErrNotPending
		}
		err := b.ownerAnswer(peer, always, alternate != nil)
		b.mu.Unlock()
		if err != nil {
			return Decision{}, err
		}
	}
	resolved := ""
	if alternate != nil {
		if approve || !ValidAlternate(alternate.Named) {
			return Decision{}, ErrProtocol
		}
		b.mu.Lock()
		p := b.pending[id]
		if b.closed || p == nil || !p.ready || p.won {
			b.mu.Unlock()
			return Decision{}, ErrNotPending
		}
		check := p.req.Alternates
		hold := p.req.Hold
		b.mu.Unlock()
		if check == nil || hold != HoldOpen {
			return Decision{}, ErrNoAlternate
		}
		var err error
		if resolved, err = check.Check(alternate); err != nil {
			return Decision{}, fmt.Errorf("%w: %v", ErrBadAlternate, err)
		}
		if !ValidAlternate(resolved) {
			return Decision{}, fmt.Errorf("%w: the supervisor names the file by %q, which a person cannot be shown", ErrBadAlternate, resolved)
		}
	}
	b.mu.Lock()
	p := b.pending[id]
	if b.closed || p == nil || !p.ready || p.won {
		b.mu.Unlock()
		return Decision{}, ErrNotPending
	}
	d := Decision{AskID: id, Approved: approve, By: fmt.Sprintf("uid:%d pid:%d", peer.UID, peer.PID), CoversCreate: approve && p.req.CoversCreate}
	if b.opts.OwnerOnly != nil {
		// Repeat after the final pending lookup; no failed authority consumes a choice.
		snapshot, err := b.ownerSnapshot(peer, always, alternate != nil)
		if err != nil {
			b.mu.Unlock()
			return Decision{}, err
		}
		peer = snapshot
		d.Actor = &record.LocalApprovalActor{UID: peer.UID, PID: peer.PID, StartBootNS: peer.StartBootNS, UserNamespace: peer.UserNamespace, Source: "kernel-local-uid", Role: "owner"}
	}
	if askproto.ValidVia(peer.Via) && peer.Via != "" {
		d.By += " " + peer.Via // "uid:26743 pid:912 dashboard": how the answer came, beside who gave it
	}
	if alternate != nil {
		d.Alternate, d.AlternateDev, d.AlternateIno = resolved, alternate.Dev, alternate.Ino
	}
	if !approve && alternate == nil {
		d.Reason = ReasonDenied
	}
	if always {
		key, ok := standingKeyOf(p.req)
		if !ok {
			b.mu.Unlock()
			return Decision{}, ErrNotRememberable
		}
		if !b.roomLocked(key, false, p) {
			b.mu.Unlock()
			return Decision{}, ErrStandingFull
		}
		// Two "always" answers for one key cannot both stand: the one chosen first is still being recorded (its
		// request stays in pending until installStanding has run), and the later would overwrite it or be
		// overwritten, with the person told the opposite of what stands.
		for _, q := range b.pending {
			if q == p || q.remember == nil {
				continue
			}
			if k, ok := standingKeyOf(q.req); ok && k == key {
				b.mu.Unlock()
				return Decision{}, ErrStandingBusy
			}
		}
		// Only the intent is kept here: the standing answer is installed by Request once this answer's line is in the
		// ledger and was not replaced by a cancellation, a shutdown or a refusal (installStanding).
		p.remember = &standing{approved: approve, askID: id, alternate: d.Alternate, dev: d.AlternateDev, ino: d.AlternateIno, covers: d.CoversCreate}
		d.Always = true
		d.By += " always"
	}
	if alternate != nil {
		f, err := alternate.Dup()
		if err != nil {
			p.remember = nil
			b.mu.Unlock()
			return Decision{}, fmt.Errorf("%w: %v", ErrUnavailable, err)
		}
		d.File = f
	}
	if b.opts.OwnerOnly != nil {
		p.answerPeer = peer
		p.attempt = make(chan error, 1)
	}
	b.chooseLocked(p, d)
	attempt := p.attempt
	b.mu.Unlock()
	select {
	case err := <-attempt:
		return Decision{}, err
	case <-p.done:
		select {
		case err := <-attempt:
			return Decision{}, err
		default:
		}
		return p.result, p.err
	case <-ctx.Done():
		// A refused attempt stays refused even if a later answer has completed.
		select {
		case err := <-attempt:
			return Decision{}, err
		default:
		}
		if b.opts.OwnerOnly != nil && b.opts.OwnerOnly.beforeReply != nil {
			b.opts.OwnerOnly.beforeReply()
		}
		// A decision already taken is what the person is told, not the server's closing after it.
		select {
		case <-p.done:
			select {
			case err := <-attempt:
				return Decision{}, err
			default:
			}
			return p.result, p.err
		default:
		}
		return Decision{}, ctx.Err()
	}
}

func (b *Broker) authorize(p Peer) error {
	if p.PID <= 0 || (p.UID != b.opts.UID && p.UID != 0) {
		return ErrUnauthorized
	}
	if err := b.opts.Authorize(p); err != nil {
		return fmt.Errorf("%w: %v", ErrUnauthorized, err)
	}
	return nil
}

func (b *Broker) Close() error {
	b.shutdown()
	return b.server.close()
}

// Available reports whether the live broker still accepts new held operations.
func (b *Broker) Available() bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return !b.closed
}

// Waiting reports whether a published ask awaits its human: its ask line was
// accepted and no answer, timeout or cancellation has been chosen yet.
func (b *Broker) Waiting() bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, p := range b.pending {
		if p.ready && !p.won {
			return true
		}
	}
	return false
}

func (b *Broker) shutdown() {
	b.mu.Lock()
	if !b.closed {
		b.closed = true
		b.usesDone.Broadcast() // a forget waiting for a use stops waiting
		for _, p := range b.pending {
			b.chooseLocked(p, Decision{AskID: p.req.AskID, Reason: ReasonUnavailable, By: "shutdown"})
		}
		// A standing alternate's descriptor dies with the run's broker; a decision already taken from it holds a
		// duplicate of its own.
		for k, s := range b.standing {
			_ = s.file.Close()
			s.file = nil
			b.standing[k] = s
		}
	}
	b.mu.Unlock()
}

// SocketName is relative to the run's ledger directory.
const SocketName = askproto.SocketName

// Summary is bounded for list replies (askproto.Cut), and marks each value it cut; Detail returns the full target and rule. Both
// carry the target in its ledger form.
type Summary struct {
	Request
	TargetTruncated bool `json:"target_truncated,omitempty"`
	RuleTruncated   bool `json:"rule_truncated,omitempty"`
}

// shown is req as the socket shows it to every client, list and detail alike: its target in the ledger form the ask
// line records (askclient.LedgerTarget), never the raw target the supervisor holds, whose request path and query may
// carry a credential. Only an http_request target differs.
func shown(req Request) Request {
	req.Target = askclient.LedgerTarget(req.Op, req.Target)
	return req
}

func (b *Broker) list() []Summary {
	b.mu.Lock()
	defer b.mu.Unlock()
	items := make([]Summary, 0, len(b.pending))
	for _, p := range b.pending {
		if !p.ready || p.won {
			continue
		}
		s := Summary{Request: shown(p.req)}
		var cut1, cut2 bool
		s.Target, cut1 = askproto.Cut(s.Target, askproto.MaxSummaryTarget)
		s.Target2, cut2 = askproto.Cut(s.Target2, askproto.MaxSummaryTarget)
		s.TargetTruncated = cut1 || cut2
		s.Rule, s.RuleTruncated = askproto.Cut(s.Rule, askproto.MaxSummaryRule)
		items = append(items, s)
	}
	return items
}

func (b *Broker) detail(id string) (Request, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.pending[id]
	if p == nil || !p.ready || p.won {
		return Request{}, ErrNotPending
	}
	return shown(p.req), nil
}

func validID(id string) bool { return askproto.ValidID(id) }

// ValidID validates the local broker identifier before a CLI reads account state.
func ValidID(id string) bool { return validID(id) }

// ownerAnswer is checked after request lookup, for both Approve and Deny.
func (b *Broker) ownerAnswer(p Peer, always, alternate bool) error {
	_, err := b.ownerSnapshot(p, always, alternate)
	return err
}

// ownerSnapshot returns one whole sender reading or refuses it. Both policy
// readings must match the activation pin (trusted inode and exact bytes).
// An answer that names a via is refused as well: the record's actor rule requires `by` to be exactly the root's uid and
// pid, and a via appended to it would fail the append and end the run. A root terminal command names none.
func (b *Broker) ownerSnapshot(p Peer, always, alternate bool) (Peer, error) {
	if p.sender != nil {
		p.sender.mu.Lock()
		defer p.sender.mu.Unlock()
	}
	check := func() error {
		if err := b.opts.OwnerOnly.Check(); err != nil {
			return fmt.Errorf("%w: %v", askproto.ErrApprovalPolicyChanged, err)
		}
		return nil
	}
	if err := check(); err != nil {
		return Peer{}, err
	}
	if p.sender != nil {
		p.sender.barrier("policy-before")
	}
	read := readSenderSnapshot
	if b.opts.OwnerOnly.readSnapshot != nil {
		read = b.opts.OwnerOnly.readSnapshot
	}
	snapshot, peerErr := read(p, b.authorize)
	if err := check(); err != nil {
		return Peer{}, err
	}
	if p.sender != nil {
		p.sender.barrier("policy-after")
	}
	if peerErr == nil && snapshot.sender != nil {
		// No further proc read may escape the policy bracket. This final poll
		// only proves that the retained sender has not exited during policy I/O.
		peerErr = snapshot.sender.alive()
	}
	if peerErr != nil || snapshot.realUID != 0 || snapshot.UID != 0 || snapshot.UID == b.opts.OwnerOnly.AgentUID || snapshot.UserNamespace != record.InitialUserNamespace || snapshot.StartBootNS == 0 || snapshot.Cgroup == "" || snapshot.CgroupNS == 0 || always || alternate || p.Via != "" {
		return Peer{}, askproto.ErrOwnerOnly
	}
	if b.opts.OwnerOnly.afterSnapshot != nil {
		b.opts.OwnerOnly.afterSnapshot()
	}
	return snapshot, nil
}
