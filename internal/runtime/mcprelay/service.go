// SPDX-License-Identifier: AGPL-3.0-only

package mcprelay

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/mcptools"
	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/internal/runtime/ask"
	"github.com/attention-span-ai/tego/internal/runtime/source"
	"github.com/attention-span-ai/tego/pkg/policy/mcptool"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// Name is the source's name.
const Name = "mcp-relay"

// DefaultPoll is how often the service reads the run's live switches (ADR 0126 §4: every 500 ms and on every
// tools/call).
const DefaultPoll = 500 * time.Millisecond

// The transports a relayed server speaks (record.MCPPayload.Transport).
const (
	TransportStdio = "stdio"
	TransportHTTP  = "http"
)

// Server is one relayed mcp[] entry: the contract's name, its declared command (stdio) or URL (http), and its tools
// lists.
type Server struct {
	Name    string
	Command []string
	URL     string
	// Program is the file compile found for Command[0] (agent.RuleTable.MCPServerProgram), which New pins.
	Program string
	Rules   mcptool.Rules
	// BusinessRules forbids falling back to this legacy service.
	BusinessRules bool
}

// AskFunc asks a person on the run's broker (runtime.askRequest).
type AskFunc func(context.Context, ask.Request) (ask.Decision, error)

// Options configure a Service.
type Options struct {
	// Servers are the relayed servers; New refuses none.
	Servers []Server
	// CheckProgram makes compile's checks of a stdio server's command again, with the file New found for it
	// (agent.RuleTable.RelayProgramCheck); nil checks nothing beyond the file being an executable one.
	CheckProgram func(server, resolved string) error
	// Adjustable says the run is Adjustable (ADR 0125): its live MCP switches may loosen the contract's decision. The zero
	// value is a Locked run, which holds every tool to its contract's decision or tighter whatever the overlay holds
	// (ADR 0126), so a caller that does not say is Locked, never Adjustable.
	Adjustable bool
	// Exe is the tego executable the client config names for the shim; "" is os.Executable.
	Exe string
	// Logger receives the service's own notes; nil discards them.
	Logger *slog.Logger
	// Poll is the overlay poll interval; 0 is DefaultPoll.
	Poll time.Duration
	// Now and Mono are the clocks lines are stamped with; nil is the system's.
	Now  func() time.Time
	Mono func() uint64

	// admit places a control connection's peer; nil is procAdmit. Tests replace it.
	admit admitter
	// stillShim is the gate's look at an admitted shim; nil is procStillShim. Tests replace it.
	stillShim shimCheck
	// read reads the run's overlay; nil is mcptools.Read. Tests replace it.
	read func(dir, run string) (*mcptools.Overlay, error)
}

// Service is the run's MCP relay.
type Service struct {
	opts    Options
	servers map[string]Server
	// programs are the stdio servers' programs, pinned by New: each held open until Stop, so its inode stays the
	// file the stage checks it runs.
	programs map[string]pinnedProgram
	ctl      net.Listener
	https    []*httpRelay

	mu      sync.Mutex
	run     source.RunRef
	sink    source.Sink
	ask     AskFunc
	overlay *mcptools.Overlay
	sig     mcptools.Signature
	warned  mcptools.Signature // the overlay last warned of, so a retry every poll does not repeat it
	serial  uint64
	pending map[int]pendingStart // admitted shim pid -> what it may start, not yet started
	asksOut int                  // asks waiting for a person, bounded at MaxBatch
	seen    mcptools.Seen
	conns   map[*stdioConn]struct{}
	cfgPath string
	env     []byte // the servers' environment (UseServerStart), EncodeEnv's form
	dir     string // the servers' working folder, the run's start folder (UseServerStart)
	stopped bool
	// oversizeLines counts the oversize gap lines written per (why, server), and oversizeLost the messages past
	// record.OversizeLines of one pair, which Gaps reports as one counted line per why.
	oversizeLines map[[2]string]int
	oversizeLost  map[string]int64

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// pendingStart is one admitted shim's start, not yet made: the server its hello named, and what admitting it proved.
type pendingStart struct {
	server string
	shim   admission
	pid    int
	child  *sys.FD // pinned before the shim releases its child to exec
	bound  bool    // the shim acknowledged this PID after its waiting stage exec
	stage  *StageRequest
	conn   *stdioConn // the shim's connection, told when the gate takes the start (gated)
}

// New binds the control listener (and one HTTP relay listener per relayed url server) on loopback, so the ports
// exist before the run starts (source.LoopbackSource).
func New(opts Options) (*Service, error) {
	for _, s := range opts.Servers {
		if s.BusinessRules {
			return nil, ErrBusinessUnavailable
		}
	}
	if len(opts.Servers) == 0 {
		return nil, errors.New("mcprelay: no relayed server")
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	if opts.Poll <= 0 {
		opts.Poll = DefaultPoll
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Mono == nil {
		opts.Mono = monoNow
	}
	if opts.admit == nil {
		opts.admit = procAdmit
	}
	if opts.stillShim == nil {
		opts.stillShim = procStillShim
	}
	if opts.read == nil {
		opts.read = mcptools.Read
	}
	if opts.Exe == "" {
		exe, err := os.Executable()
		if err != nil {
			return nil, fmt.Errorf("mcprelay: own executable: %w", err)
		}
		opts.Exe = exe
	}
	s := &Service{opts: opts, servers: map[string]Server{}, programs: map[string]pinnedProgram{}, pending: map[int]pendingStart{},
		seen: mcptools.Seen{}, conns: map[*stdioConn]struct{}{}}
	for _, sv := range opts.Servers {
		if _, dup := s.servers[sv.Name]; dup || !mcptools.ValidName(sv.Name) || (len(sv.Command) == 0) == (sv.URL == "") {
			return nil, fmt.Errorf("mcprelay: server %q is not one stdio command or one url", sv.Name)
		}
		s.servers[sv.Name] = sv
	}
	if err := s.pinPrograms(); err != nil {
		s.closePrograms()
		return nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		s.closePrograms()
		return nil, fmt.Errorf("mcprelay: control listener: %w", err)
	}
	s.ctl = ln
	for _, sv := range opts.Servers {
		if sv.URL == "" {
			continue
		}
		h, err := newHTTPRelay(s, sv)
		if err != nil {
			s.closeListeners()
			s.closePrograms()
			return nil, err
		}
		s.https = append(s.https, h)
	}
	return s, nil
}

// pinnedProgram is a stdio server's program as New pinned it, and the descriptor that holds it.
type pinnedProgram struct {
	prog Program
	fd   *sys.FD
}

// pinPrograms pins every stdio server's program when the run starts, before any process of the run exists: a server
// whose compile found no program, or whose file is no longer one compile's check passes, refuses the run.
func (s *Service) pinPrograms() error {
	for _, sv := range s.opts.Servers {
		if len(sv.Command) == 0 {
			continue
		}
		if sv.Program == "" {
			return fmt.Errorf("mcprelay: server %q: compile found no program for its command", sv.Name)
		}
		var check func(string) error
		if s.opts.CheckProgram != nil {
			check = func(resolved string) error { return s.opts.CheckProgram(sv.Name, resolved) }
		}
		prog, fd, err := PinProgram(sv.Program, check)
		if err != nil {
			return fmt.Errorf("mcprelay: server %q: %w", sv.Name, err)
		}
		prog.Name = serverName(sv)
		s.programs[sv.Name] = pinnedProgram{prog: prog, fd: fd}
	}
	return nil
}

// serverName is the argv[0] a stdio server starts with: its command's first word when that is a path, and for a bare
// word the path compile found it at on the start PATH, links not followed. An interpreter finds its modules from its
// argv[0], and python searches PATH for a bare one: given the path, it takes the name compile found, not the one a
// folder of PATH holds by then (ADR 0126, amendment 2026-12-22 (8)).
func serverName(sv Server) string {
	if strings.Contains(sv.Command[0], "/") {
		return sv.Command[0]
	}
	return sv.Program
}

// serverArgv is the argv server starts with: its declared command, under the name serverName gives it.
func (s *Service) serverArgv(server string) []string {
	return append([]string{s.programs[server].prog.Name}, s.servers[server].Command[1:]...)
}

func (s *Service) closePrograms() {
	for _, p := range s.programs {
		_ = p.fd.Close()
	}
}

func (s *Service) closeListeners() {
	_ = s.ctl.Close()
	for _, h := range s.https {
		h.close()
	}
}

// Name is the source's name.
func (s *Service) Name() string { return Name }

// ConfigureMCPAsk gives the service the run's broker. Without it, a tool the rules ask about is refused
// ask-unavailable.
func (s *Service) ConfigureMCPAsk(fn func(context.Context, ask.Request) (ask.Decision, error)) {
	s.mu.Lock()
	s.ask = fn
	s.mu.Unlock()
}

// Endpoints are the loopback listeners the run admits: the control listener and each HTTP relay.
func (s *Service) Endpoints() []netip.AddrPort {
	out := []netip.AddrPort{addrPort(s.ctl.Addr())}
	for _, h := range s.https {
		out = append(out, addrPort(h.ln.Addr()))
	}
	return out
}

func addrPort(a net.Addr) netip.AddrPort {
	ap, _ := netip.ParseAddrPort(a.String())
	return ap
}

// ErrNoClientDir is a run that has a relayed server and no directory to put the client config in. The relay's
// other variable, TEGO_MCP_RELAY, would still be set and the agent would find no config, so the run is refused.
var ErrNoClientDir = errors.New("mcprelay: the run has no directory for its client config (TEGO_MCP_CONFIG)")

// UseClientDir writes the run's MCP client config into the directory at path, before Vars is read: the directory the
// agent reads it from. For a root launcher fd is that directory held open (made by it, see runtime's makeClientDir;
// the file is made through fd) and uid and gid name who owns the file; with fd nil and uid < 0, path is the run's own
// runtime directory, private to the user the agent runs as. It is ConfigName in dir
// and nothing else: what the relay enforces never reads it back, the servers it admits and the commands it allows come
// from the contract the launcher compiled (the admission in stdio.go), so an agent that changes its copy changes what
// its own client starts and nothing the relay decides. An empty path is ErrNoClientDir.
func (s *Service) UseClientDir(dir string, fd *sys.FD, uid, gid int) error {
	if dir == "" {
		return ErrNoClientDir
	}
	p, err := writeClientConfig(dir, fd, s.opts.Exe, s.Servers(), s.httpURLs(), uid, gid)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.cfgPath = p
	s.mu.Unlock()
	return nil
}

// UseServerStart gives the service the run's start environment, the agent's as the run execs it (env.pass, env.deny
// and env.set applied, the run's own variables set), and the run's start folder, where the agent starts. Every stdio
// server starts with exactly this environment, in that folder, both sent to its shim in the ok to the hello; until
// they are given, a shim is refused. A variable the agent sets later, in itself or in the shim it runs, reaches no
// server (ADR 0126, amendment 2026-12-21 (4)), and a relative word of the server's command names what compile
// checked, not a file beside wherever the agent ran the shim (item 6).
func (s *Service) UseServerStart(env []string, dir string) {
	b := EncodeEnv(env)
	s.mu.Lock()
	s.env, s.dir = b, dir
	s.mu.Unlock()
}

// Vars are the variables the run gives the agent: the control listener and the client config file.
func (s *Service) Vars() map[string]string {
	out := map[string]string{EnvRelay: s.ctl.Addr().String()}
	s.mu.Lock()
	if s.cfgPath != "" {
		out[EnvConfig] = s.cfgPath
	}
	s.mu.Unlock()
	return out
}

// Servers are the relayed servers, in contract order.
func (s *Service) Servers() []Server { return slices.Clone(s.opts.Servers) }

// Start begins serving: the control listener, the HTTP relays and the overlay poll.
func (s *Service) Start(ctx context.Context, run source.RunRef, sink source.Sink) error {
	s.mu.Lock()
	s.run, s.sink = run, sink
	s.ctx, s.cancel = context.WithCancel(ctx)
	s.mu.Unlock()
	s.opts.Logger.Debug("mcp relay: serving", "servers", len(s.servers), "adjustable", s.Adjustable())
	s.loadOverlay(true)
	s.wg.Add(2)
	go s.acceptLoop()
	go s.pollLoop()
	for _, h := range s.https {
		h.start()
	}
	return nil
}

// Stop closes the listeners and every shim connection; a shim whose connection drops kills its server.
func (s *Service) Stop() error {
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return nil
	}
	s.stopped = true
	cancel := s.cancel
	conns := make([]*stdioConn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	s.closeListeners()
	for _, c := range conns {
		c.close()
	}
	s.wg.Wait()
	s.closePrograms()
	return nil
}

// Gaps are the oversize messages the relay dropped past the lines it wrote for them (record.OversizeLines per server and
// why): one line of the why with the count of them and no binary. Nothing else is a shortfall: the relay covers what it
// relays.
func (s *Service) Gaps() []source.Gap {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []source.Gap
	for _, why := range []string{record.GapMCPResponseOversize, record.GapMCPStreamOversize} {
		if n := s.oversizeLost[why]; n > 0 {
			out = append(out, source.Gap{What: record.GapRecord, Why: why, Count: n})
		}
	}
	return out
}

// emitOversize records one message the relay dropped for its size (record.GapMCPResponseOversize,
// record.GapMCPStreamOversize): the server, the message's size (0 when the relay stopped reading at the limit) and the
// limit it was held to. It also logs the drop. Past record.OversizeLines lines of a why for one server the message is
// only counted (Gaps), so a server that answers with nothing but oversize lines cannot fill the record.
func (s *Service) emitOversize(why, server string, size, limit int64) {
	s.emitDropped(why, server, size, limit, "")
}

// emitUnanswered is emitOversize for a stdio server's line whose waiting call, if it had one, could not be named: no
// one was answered, and the line says so.
func (s *Service) emitUnanswered(why, server string, size, limit int64) {
	s.emitDropped(why, server, size, limit, record.OversizeUnanswered)
}

func (s *Service) emitDropped(why, server string, size, limit int64, suffix string) {
	s.opts.Logger.Warn("mcp relay: dropped a message over the size bound", "server", server, "why", why, "size", size, "limit", limit)
	s.mu.Lock()
	run, sink := s.run, s.sink
	if s.oversizeLines == nil {
		s.oversizeLines, s.oversizeLost = map[[2]string]int{}, map[string]int64{}
	}
	k := [2]string{why, server}
	over := s.oversizeLines[k] >= record.OversizeLines
	if over {
		s.oversizeLost[why]++
	} else {
		s.oversizeLines[k]++
	}
	s.mu.Unlock()
	if over || sink == nil {
		return
	}
	ev := oversizeEvent(why, record.OversizeNote(server, size, limit)+suffix)
	if ev == nil {
		return
	}
	ev.V, ev.TS, ev.MonoNS, ev.Run, ev.Agent, ev.Cgroup = record.Version, s.opts.Now(), s.opts.Mono(), run.ID, run.Agent, run.CgroupID
	sink.Emit(ev)
}

// Relayed is the supervisor's gate (ADR 0126 §4): only the child pinned before its exec can consume the admitted
// shim's one start. A live pidfd keeps p.pid bound to that process, even if the shim's parent relationship changes.
// A sibling forked before the shim's exec cannot consume it. The admitted shim must still pass procStillShim.
//
// The run asks only of an exec whose image is the server's declared file (the runner's gate, on the supervisor's
// word), so a yes here is also what tells the shim's connection that its child started that program and not another
// (gateTook).
func (s *Service) Relayed(server string, callerPID int) bool {
	s.mu.Lock()
	var p pendingStart
	for shim, pending := range s.pending {
		if pending.pid == callerPID && pending.child != nil && pending.bound && pending.server == server {
			p = pending
			delete(s.pending, shim)
			break
		}
	}
	s.mu.Unlock()
	if p.child == nil {
		return false
	}
	defer func() { _ = p.child.Close() }()
	if !s.opts.stillShim(p.shim) {
		return false
	}
	if exited, err := sys.PollPidfdFD(p.child, 0); err != nil || exited {
		return false
	}
	start, _ := startOf(p.pid) // the exec is held, so the process is there; 0 owns nothing (Owns)
	s.mu.Lock()
	p.conn.gated, p.conn.gatedStart = p.pid, start
	s.mu.Unlock()
	return true
}

// gateTook reports whether pid is the child whose exec the supervisor's gate took as c's one start. The gate
// answers while that exec is held, and the shim says started only after the exec closed the stage's control socket,
// so the mark is there before the frame is read.
func (s *Service) gateTook(c *stdioConn, pid int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return c.gated != 0 && c.gated == pid
}

// bindChild runs while the shim's child is waiting to exec. The trusted shim reports the PID proc.Start returned,
// before it can reap the child. On registration failure the shim closes its admitted connection before reaping,
// so procStillShim fails before that PID can be reused. Pinning here and checking liveness after the proc reads
// binds the successful registration to that child.
// The parent check admits a registration; it is never the authority for a later server exec.
func (s *Service) bindChild(shim admission, pid int) bool {
	if pid <= 0 || ppidOf(pid) != shim.pid || !s.opts.stillShim(shim) {
		return false
	}
	s.mu.Lock()
	p, ok := s.pending[shim.pid]
	if ok && p.shim == shim && p.child != nil {
		// A constrained stage was already pinned while its first exec was held. Registration confirms the same
		// child; it cannot replace that identity with a sibling or a recycled PID.
		exited, err := sys.PollPidfdFD(p.child, 0)
		if p.pid != pid || p.bound || s.stopped || err != nil || exited {
			s.mu.Unlock()
			return false
		}
		p.bound = true
		s.pending[shim.pid] = p
		s.mu.Unlock()
		return true
	}
	s.mu.Unlock()
	child, err := sys.PidfdOpenProcessFD(pid)
	if err != nil {
		return false
	}
	keep := false
	defer func() {
		if !keep {
			_ = child.Close()
		}
	}()
	if ppidOf(pid) != shim.pid || !s.opts.stillShim(shim) {
		return false
	}
	if exited, err := sys.PollPidfdFD(child, 0); err != nil || exited {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok = s.pending[shim.pid]
	if !ok || p.shim != shim || p.child != nil || s.stopped {
		return false
	}
	p.pid, p.child, p.bound = pid, child, true
	s.pending[shim.pid] = p
	keep = true
	return true
}

// clearPending releases the child's pidfd on disconnect, failed exec or a completed start. The admission comparison
// keeps an old connection's cleanup from removing another connection's start.
func (s *Service) clearPending(shim admission) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p, ok := s.pending[shim.pid]; ok && p.shim == shim {
		delete(s.pending, shim.pid)
		_ = p.child.Close()
	}
}

// IsRelayed reports whether server is behind this relay.
func (s *Service) IsRelayed(server string) bool {
	_, ok := s.servers[server]
	return ok
}

func (s *Service) acceptLoop() {
	defer s.wg.Done()
	for {
		c, err := s.ctl.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.serveStdio(c)
		}()
	}
}

func (s *Service) pollLoop() {
	defer s.wg.Done()
	t := time.NewTicker(s.opts.Poll)
	defer t.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-t.C:
			s.loadOverlay(false)
		}
	}
}

// loadOverlay rereads the run's overlay when its signature moved, and writes one gap line per change put in force.
// An overlay that cannot be read keeps the last good one in force. Only a file refused for what it is stays unread
// until it changes: any other read error (EMFILE, EIO) is retried, or a Deny written then would not be put in force for
// the rest of the run. first reads without writing lines: the run starts with what is there.
func (s *Service) loadOverlay(first bool) {
	s.mu.Lock()
	dir, run := s.run.Dir, s.run.ID
	s.mu.Unlock()
	if dir == "" {
		return
	}
	sig := mcptools.Stat(dir)
	s.mu.Lock()
	same := sig == s.sig && !first
	s.mu.Unlock()
	if same {
		return
	}
	o, err := s.opts.read(dir, run)
	switch {
	case errors.Is(err, os.ErrNotExist):
		o = mcptools.New(run)
	case err != nil:
		s.mu.Lock()
		warn := s.warned != sig
		s.warned = sig
		if errors.Is(err, mcptools.ErrUntrusted) || errors.Is(err, mcptools.ErrInvalid) {
			s.sig = sig
		}
		s.mu.Unlock()
		if warn {
			s.opts.Logger.Warn("mcp relay: the run's live MCP switches cannot be read; the last ones read stay in force", "err", err)
		}
		return
	}
	s.mu.Lock()
	changes := o.Since(s.serial)
	s.overlay, s.sig, s.serial = o, sig, o.Serial
	s.mu.Unlock()
	if first {
		// The run starts with the switches that are there, and says nothing of them, except on a Locked run, which holds
		// back those that loosen its contract: each of those gets its line, as a change read later does.
		if !s.opts.Adjustable {
			for _, e := range o.Tools {
				if sv, ok := s.servers[e.Server]; ok && mcptool.Loosens(mcptool.Contract(sv.Rules, e.Server, e.Tool).Decision, e.Decision) {
					s.opts.Logger.Warn("mcp relay: a live switch looser than the contract is not in force on a Locked run",
						"server", e.Server, "tool", e.Tool, "decision", e.Decision, "by", e.By)
					s.emitHeldChange(mcptools.Change{Serial: e.Serial, Op: mcptools.OpSet, Server: e.Server, Tool: e.Tool,
						Decision: e.Decision, By: e.By, At: e.At})
				}
			}
		}
		return
	}
	for _, c := range changes {
		sv, ok := s.servers[c.Server]
		if !ok {
			continue
		}
		if !s.opts.Adjustable && c.Op != mcptools.OpReset && mcptool.Loosens(mcptool.Contract(sv.Rules, c.Server, c.Tool).Decision, c.Decision) {
			// A Locked run does not put this one in force: the line says the contract decides the tool, and by whom the
			// switch was asked, so the ledger never shows a loosening that did not happen.
			s.opts.Logger.Warn("mcp relay: a live switch looser than the contract is not in force on a Locked run",
				"server", c.Server, "tool", c.Tool, "decision", c.Decision, "by", c.By)
			s.emitHeldChange(c)
			continue
		}
		s.emitChange(c)
	}
}

// decide is the decision for server's tool now: the overlay is reread first when it moved.
func (s *Service) decide(server, tool string) mcptool.Result {
	s.loadOverlay(false)
	s.mu.Lock()
	live := ""
	if e, ok := s.overlay.Lookup(server, tool); ok {
		live = e.Decision
	}
	s.mu.Unlock()
	rules := s.servers[server].Rules
	if !s.opts.Adjustable {
		// A Locked run keeps to its contract: a switch looser than the contract's own decision is not in force, whoever
		// wrote it into the overlay (ADR 0126). One that tightens is.
		live = mcptool.WithinContract(rules, live, server, tool)
	}
	return mcptool.Decide(rules, live, server, tool)
}

// Adjustable reports whether the run's live switches may loosen its contract (Options.Adjustable).
func (s *Service) Adjustable() bool { return s.opts.Adjustable }

// denied is the tools/list filter of server: a tool decided deny now.
func (s *Service) denied(server string) func(string) bool {
	return func(tool string) bool { return s.decide(server, tool).Decision == mcptool.Deny }
}

// noteSeen merges a tools/list's names into the seen file.
func (s *Service) noteSeen(server string, names []string) {
	s.mu.Lock()
	grew := s.seen.Merge(server, names)
	dir := s.run.Dir
	snapshot := mcptools.Seen{}
	for k, v := range s.seen {
		snapshot[k] = slices.Clone(v)
	}
	s.mu.Unlock()
	if grew && dir != "" {
		if err := mcptools.WriteSeen(dir, snapshot); err != nil {
			s.opts.Logger.Warn("mcp relay: write the tools seen", "err", err)
		}
	}
}

// askPerson holds one call on the broker. It returns whether a person approved it, when not the reason, and the ask's id
// (empty when no question was put), which the call's line names (ask_id, record revision 43).
func (s *Service) askPerson(ctx context.Context, server, tool, rule string, pid int) (ok bool, reason, askID string) {
	s.mu.Lock()
	fn := s.ask
	// The cards a person is asked to answer are bounded for the whole relay at what one batch may raise: a client that sends
	// batch after batch of asked calls cannot fill the Approvals page. The call past it is refused at once, as one with no
	// broker is, and recorded.
	if fn == nil || s.asksOut >= MaxBatch {
		s.mu.Unlock()
		return false, ask.ReasonUnavailable, ""
	}
	s.asksOut++
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.asksOut--
		s.mu.Unlock()
	}()
	d, err := fn(ctx, ask.Request{Op: OpMCPTool, Target: server + " " + tool, Rule: rule, Hold: "request", PID: pid, TID: pid})
	if err == nil && d.Approved {
		return true, "", d.AskID
	}
	if d.Reason == "" {
		d.Reason = ask.ReasonUnavailable
	}
	return false, d.Reason, d.AskID
}

// OpMCPTool is the ask op of a held tools/call.
const OpMCPTool = "mcp_tool"

// emitCall writes one tools/call decision: an mcp line, source proxy.
func (s *Service) emitCall(pid int, server, transport, tool, rule string, verdict record.Verdict, authority record.Authority, reason string) {
	s.emitAsked("", pid, server, transport, tool, rule, verdict, authority, reason)
}

// emitAsked is emitCall for a call a person was asked about: its line names the ask (askID, when one was put).
func (s *Service) emitAsked(askID string, pid int, server, transport, tool, rule string, verdict record.Verdict, authority record.Authority, reason string) {
	s.mu.Lock()
	run, sink := s.run, s.sink
	s.mu.Unlock()
	if sink == nil {
		return
	}
	ev := &record.Event{V: record.Version, TS: s.opts.Now(), MonoNS: s.opts.Mono(), Run: run.ID, Agent: run.Agent,
		Cgroup: run.CgroupID, PID: pid, Kind: record.KindMCP, Source: record.SourceProxy, Rule: rule, Verdict: verdict,
		Authority: authority, Reason: record.Reason(reason),
		Attr: &record.Attribution{Confidence: record.ConfidenceUnattributed, Method: record.MethodNone}}
	if err := ev.SetPayload(record.MCPPayload{Name: server, Transport: transport, Tool: tool}); err != nil {
		return
	}
	if askID != "" {
		// A line that cannot name its ask is still the decision: written without it, never dropped.
		_ = ev.SetAskID(askID)
	}
	sink.Emit(ev)
}

// emitChange writes the gap line of one live change put in force.
func (s *Service) emitChange(c mcptools.Change) {
	s.mu.Lock()
	run, sink := s.run, s.sink
	s.mu.Unlock()
	if sink == nil {
		return
	}
	ev := changeEvent(c)
	if ev == nil {
		return
	}
	ev.V, ev.TS, ev.MonoNS, ev.Run, ev.Agent, ev.Cgroup = record.Version, s.opts.Now(), s.opts.Mono(), run.ID, run.Agent, run.CgroupID
	sink.Emit(ev)
}

// emitHeldChange writes the gap line of a live switch a Locked run did not put in force (loadOverlay): the same
// mcp-tool-changed line, with decision reset (the contract decides the tool, which is what is in force) and the
// switch's author with the reason after it, so a reader of the record sees the attempt and what became of it.
func (s *Service) emitHeldChange(c mcptools.Change) {
	c.Op, c.Decision = mcptools.OpReset, ""
	c.By += HeldByLocked
	s.emitChange(c)
}

func monoNow() uint64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0
	}
	return uint64(ts.Nano())
}
