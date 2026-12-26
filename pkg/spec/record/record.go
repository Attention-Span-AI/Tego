// SPDX-License-Identifier: AGPL-3.0-only

package record

import (
	"encoding/json"
	"time"
)

// Version is the run record schema version written by this binary.
const Version = 1

// Minor is the highest revision of v1's optional fields this binary supports writing. Nonempty baseline records
// select MinorBaseline; no-baseline launches retain MinorLearn and their previous bytes. record_minor
// tells a reader what the absence of an optional field means: absent from a ledger at or past the revision that
// added it, the field was not needed; absent from an older one, the writer did not know it. A ledger with no
// record_minor is revision 0.
//
//	1  run_command_grant is written for every run whose command line added an exec rule
//	2  decision_plane is written on the run_start of every run whose tier has a decision plane
//	3  kernel exec outcomes carry syscall_ret and argv provenance
//	4  forwarder HTTP decisions and requested/actual network assurance
//	5  explicit listener/control policies, kernel bind/listen outcomes, final network counters and copied gate decision metadata
//	6  run_start's best_effort lists the run's disclosed best-effort gate cells (ADR 0041 D7)
//	7  exec lines carry the command-rule fields, and run_end's supervisor block exec_rules (ADR 0048 (8))
//	8  an exec whose pathname names nothing writes no line, and run_end's supervisor block counts it as exec_missing
//	9  held reads and alternates: an fs.ask_read hold's ask carries op read, an answer that gave an alternate carries
//	   alternate, alternate_dev and alternate_ino, the open it completed carries alternate_for, and run_start's
//	   ask_read_relaxes names every built-in deny_read entry an fs.ask_read entry relaxes (ADR 0057 D1, D4, D5;
//	   ADR 0057 chose 8, which exec_missing took first when the two were merged)
//	10 a gate decision taken on the object the open deputy pinned and the open completed through it carries gate_facts
//	   held_object (ADR 0041 D5, gate.completion: held)
//	11 run_start's runtime_grants lists the grants the run made on its own authority, and run_end's supervisor block
//	   counts order_lost
//	12 an exec of a pinned run may be refused rule exec.pin with pin_unavailable, or killed (argv_decided, signal,
//	   kill_failed, detected_bypass); argv_facts says kernel_pinned or unproven; run_end's exec_rules counts killed,
//	   kill_failed and pin_refused (ADR 0048 (8), P2)
//	13 run_start's contract_source names the contract file the launching user named, by path or by a registry
//	   name
//	14 run_start's harness names the harness the launcher provisioned for, whether it did and why not, its files,
//	   reason file and hook-state directory; runtime_grants may list fs.harness-state[<path>]
//	   (ADR 0062)
//	15 run_start's profiles lists the profiles the run's contract merged, in merge order, each with its source and
//	   sha256 (ADR 0066 D6)
//	16 a run with no net: section refuses a unix socket it did not bind, rule host-sockets, and run_start's
//	   host_sockets says such a run opted out (host_sockets: true) (ADR 0070)
//	17 run_start's launcher_uid is written on every run, with launcher_user, sudo_uid, sudo_user, host, parent_run,
//	   labels, role and contract_revision when the run has them (ADR 0073)
//	18 run_start's fs_reads says whether the run held its read opens and why, and the nested deny_read targets; a
//	   held read's fs line names the object the open deputy reached (ADR 0069 D4)
//	19 an fs line may be refused under a contract's fs.deny_write entry, rule fs.deny_write[<entry as declared>],
//	   and run_start's best_effort may list fs.deny_write (ADR 0071)
//	20 an allow-list contract's run grants its harness hook's exact argv, exec.harness-hook[<tego binary>] in
//	   runtime_grants, and run_start's harness carries the hook {argv, granted} and may say why
//	   harness-hook-writable (ADR 0064)
//	21 a run's live blocks (tego block, the dashboard's Block now): every add and remove is a gap what=enforce line,
//	   why live-block-added or live-block-removed, with live_block {op, kind, value, rule, by, serial, at}; an
//	   overlay the launcher could not read is why live-block-unreadable; and an action a live block refused carries
//	   the rule live.block[<kind>:<value>] (ADR 0100 implementation notes)
//	22 a run whose events.jsonl reached the machine's record.max_run_bytes ends with a limit line which=ledger_bytes
//	   (value and ceiling in bytes, no reason: the closed reason set has no code for it) and run_end reason limit,
//	   and run_start's limits carries ledger_bytes, the ceiling the run was started under; later
//	   builds count the run's blobs with events.jsonl, at the same minor
//	23 run_start's reads_notified says whether every read open reached the supervisor and why; a read the Landlock
//	   ruleset refuses under deny_read at tier landlock is a refused line with mechanism landlock under every record
//	   mode when it did (ADR 0077)
//	24 the live controls: a person's pause and resume of a running run (tego pause, tego resume, the dashboard's
//	   Pause) are gap what=enforce lines, why run-paused, run-resumed, pause-failed or resume-failed, with
//	   live_control {op, by, serial, at}; and a live block may be of kind read or write beside exec, net and path,
//	   refused under the rule live.block[read:<path>] or live.block[write:<path>]
//	25 credentials the agent never holds and per-tool MCP rules: a net line may carry credential {name, version} under
//	   the rule credential[<name>], refused credential-not-allowed, credential-revoked or credential-unavailable; an mcp
//	   line of source proxy may be refused mcp-tool-denied under mcp[<s>].tools.*, mcp[<s>].live[...] or
//	   mcp[<s>].relay; a gap why mcp-tool-changed carries mcp_tool (ADR 0126 D1)
//	26 the live modes (ADR 0125): a live block's, an unblock's and a lift's time limit (live_block.until) and its end
//	   (why live-block-expired, live-unblock-expired, live-lift-expired, op expire); an Adjustable run's run_start
//	   live_mode and live_fence, its lifts and restores (why live-rule-lifted, live-rule-restored, op lift or
//	   restore), a lift it refused (why live-lift-refused, live_block.refused), and the rule live.fence[<kind>:<value>]
//	27 model routes (ADR 0127): an ssl_request of a models[] endpoint that declares routes, and a credential's net line
//	   for it, carries route {name, authority}, the backend the request went to; a person's route change is a gap
//	   what=enforce why model-route-changed with model_route {model, route, authority, by, serial, at}; a request held
//	   for approval and not sent because its route moved is a refused net line, reason model-route-changed, rule
//	   models[<host:port>].routes
//	28 a mutation in an fs.ask scope is held for a person: its ask line carries hold mutation and target2, its answer
//	   line target2, and the mutation the supervisor made on the pinned names writes an fs line with authority human,
//	   operation_completed, syscall_ret and result_unknown; a rename or link across entries is refused with
//	   completion_unsupported and no gate fields (ADR 0047)
//	29 an action's attribution can be method tool_id, naming the reply's tool_use_id, or method tid; an ssl_request
//	   carries side when it is a model host's side traffic and tool_results when derive read the tool results it
//	   reports
//	30 run_start's deny_read_frozen names the directories a deny_read's enumeration listed once at launch, in whose
//	   listing a name made later is no sibling the Landlock ruleset grants
//	31 run_start.contract_source.learn carries the compiled contract's account of destinations learn withheld
//	   after a secret read near a send (ADR 0016)
//	32 reserved deployment payload (writer remains absent)
//	33 reserved secrets/vault/redactions payloads (writers remain absent)
//	34 reserved shares payload (writer remains absent)
//	35 reserved stopped_by payload (writer remains absent)
//	36 reserved answer.principal (unsupported revision here)
//	37 local approval roles: run_start.local_approval_authority and the typed actor or system_cause on an answer (ADR 0154);
//	   a minimum, not an exclusive revision: those fields validate at every supported revision from 37 on, 41 included
//	38 reserved (unsupported revision here)
//	39 machine baseline evidence, dual hashes and effective contract (ADR 0144)
//	40 run_start.applied_limits: the cgroup limits an adoption actually wrote
//	41 every launch and adoption writes it from run_start on (ADR 0157): it includes everything 39 and 40 allow; run_start.home
//	   is the home directory the run resolved; a live or restored net block by name carries on its gap line the addresses
//	   it was enforced on (live_block.addrs, addrs_more); a lift's gap line may carry the person's note (live_block.note)
//
//	42 an exec line's decision_lost names only a loss that could have held the attempt's own decision (it named the run's
//	   losses at 41), a start whose decision may have been a sample the recorder could not decode carries decision_unread,
//	   and the gap line of a loss says when, in lost_windows
//	43 the line that records what a held operation came to carries the ask's id (ask_id), run_start names the DNS resolvers
//	   the run was given (resolvers), the PATH directories its contract's names resolved on (exec_path, exec_path_from,
//	   exec_path_omitted), the file each name found in a /nix/store folder on that PATH was bound to (exec_bound,
//	   exec_bound_omitted), the class of the place each other bare name was found in (exec_bound_elsewhere,
//	   exec_bound_elsewhere_omitted), for a run with command rules that recognised the Rust core tools' file the fact of the machine
//	   its rule rests on (core_tools_protected_hardlinks) and, on a root_only_places item, the user who owns the folder when it is not root (owner_uid);
//	   the ask of a removal says when a yes also covers writing the file anew (covers_create). A watched run (tier observe)
//	   writes a net line for each bind and listen of its programs: before 43 it wrote none, and its record says nothing of them
//
// A revision is the next free number in the build that merges it, whatever number a plan expected. Readers support
// revisions 1 through 35, MinorLocalRoles, MinorBaseline, MinorAppliedLimits, MinorEveryLaunch, MinorAttemptMarks and MinorAskResolverPath. Revisions 36 and 38 belong to
// other branches and are unsupported here, just like revisions above Minor. A revision at or above MinorBaseline carries a baseline
// block only where the ledger is at MinorBaseline itself or its writer had a baseline to record (BaselineRecorded).
//
// Revisions 32 through 35 are declared and validated ahead of their writers. Supporting them in the reader
// does not enable their writers. Every launch and adoption writes MinorEveryLaunch from run_start on, since a live
// network block can come at any time after run_start and the revision it needs must be declared there (ADR 0157); the
// revisions 31, 39 and 40 that earlier builds chose per payload stay readable and keep their meaning.
const Minor = MinorAskResolverPath

// MinorAskResolverPath is the revision this build writes. It adds three optional fields, each refused below it
// [below-minor]: ask_id on the fs, net, exec, mcp, refused or ssl_request line that records what a held operation came to, so a reader
// joins the line to its ask by id and a ledger without it is joined by the old guess; run_start.resolvers, the DNS
// resolvers the run was given, so a refused lookup to a resolver on another machine reads as a lookup; and
// run_start.exec_path with exec_path_from and exec_path_omitted, the directories the contract's bare program names were
// resolved on, which `tego rules learn` reads to propose a name; and run_start.exec_bound with exec_bound_omitted, the file each
// bare exec.allow name found in a /nix/store folder on that PATH was bound to, which the next run of the contract reads to say
// which names now lead to another program (ADR 0174 D20); and run_start.exec_bound_elsewhere with exec_bound_elsewhere_omitted, the
// class (system, yours, other) of the place each other bare name was found in, which the same reading uses to say that a
// name the dev shell now supplies, or that moved into the person's own folders, was elsewhere before; and
// run_start.core_tools_protected_hardlinks, the fact of the machine a command rule's reading of the Rust core tools' file rests
// on (ADR 0174 D17); and root_only_places[].owner_uid,
// the owner of a folder that is another user's whole memory file system (ADR 0174 D16's amendment); and ask.covers_create, an ask
// whose yes also covers one write of the name anew (ADR 0047); and net.bound, the address of this computer a bind under
// net.own_servers got (ADR 0206); and fs.absent, a read of a name no file had. Older builds refuse it as an unsupported revision.
const MinorAskResolverPath = 43

// MinorAttemptMarks is the revision this build writes. It re-means exec.decision_lost: at MinorEveryLaunch
// (v0.2.0-rc.1 and rc.2) the list named the gaps the run had lost when the line was written, so one early loss marked every
// later start that failed with EACCES; from this revision it names only the losses whose time could have held the attempt's
// own decision, so the absence of the mark says something. It adds exec.decision_unread and gap.lost_windows, both refused
// below it. Older builds refuse it as an unsupported revision (v0.1.3 has no table and ignores the new keys).
const MinorAttemptMarks = 42

// MinorEveryLaunch is the revision every launch and adoption writes (ADR 0157). It is a superset of MinorBaseline and
// MinorAppliedLimits: it allows everything they allow (a baseline block when the run had one, applied_limits when an
// adoption wrote a limit), and adds two fields: run_start.home, the home directory the run resolved, and
// live_block.addrs with live_block.addrs_more on the gap line of a live or restored net block by name, the addresses
// the block was enforced on. A ledger below it says neither. Older builds refuse it as an unsupported revision.
const MinorEveryLaunch = 41

// MinorLocalRoles is the local approval authority revision (ADR 0154): run_start.local_approval_authority names the
// root-only approval floor a run started under, and an answer carries the typed actor or system_cause that decided
// it. It is the minimum, not the revision a run carries: a run writing that payload carries the revision its launch
// writes when that is higher, which is MinorEveryLaunch for every launch now (ADR 0157), and the fields validate there too.
const MinorLocalRoles = 37

// MinorAppliedLimits is the first revision whose run_start may carry applied_limits: the kernel limits (cpu.max,
// cpu.weight, pids.max) a boundary adoption wrote into its scope, as written, which the contract's and the machine
// config's limits block does not say (a launched run's run_start has no such field). Written only by an adoption that
// wrote one; a launch and a record-only adoption keep their revision and their bytes.
const MinorAppliedLimits = 40

// MinorBaseline is the first revision carrying complete machine baseline evidence.
const MinorBaseline = 39

// MinorPrincipal reserves answer.principal for team approval identity; no writer exists.
const MinorPrincipal = 36

// MinorLearn is the first revision carrying contract_source.learn. Absence in an
// older record says nothing about whether learn withheld a destination.
const MinorLearn = 31

// MinorDenyReadFrozen is the first revision whose run_start writes deny_read_frozen for every run whose Landlock
// ruleset enumerated a deny_read target's ancestors: the directories listed once at launch,
// in which a name made during the run is unreadable to it until it ends (GAPS A12). Absent at this revision or later,
// the run's ruleset listed no directory (nothing denied, every target unenforced, or a records-only run); below it,
// the writer did not say.
const MinorDenyReadFrozen = 30

// MinorAttribution is the first revision whose attribute stage ties an action to the reply that asked for it by
// that reply's tool_use id (method tool_id, attribution.tool_use_id) or to its own thread's step (method tid), and
// whose ssl_request lines carry side and tool_results. Below it every action is
// method time or none, and a model host's side traffic opened a step like a model turn.
const MinorAttribution = 29

// MinorFSMutationAsk is the first revision whose writer holds a mutation in an fs.ask scope for a person and makes the
// approved one itself (ADR 0047): an ask line with hold mutation, target2 on a rename's, a link's or a symlink's ask
// and answer, and the completed mutation's human fs line. Below it every mutation in an fs.ask scope was refused
// unasked.
const MinorFSMutationAsk = 28

// MinorModelRoutes is the first revision whose forwarder may send a models[] endpoint's requests to one of its declared
// routes (ADR 0127): every ssl_request of an endpoint that declares routes names the route it took, route {name,
// authority} (direct for the endpoint itself), as does the net line of a credential injected into or refused for such
// a request; each route change the forwarder put in force is a gap what=enforce why model-route-changed with
// model_route; a request held for approval and not sent because its route moved is a refused net line, reason
// model-route-changed (ReasonModelRouteChanged). Nothing at it is written for an endpoint without routes. Below it
// each is refused [below-minor].
const MinorModelRoutes = 27

// MinorLiveModes is the first revision whose launcher reads a time limit on a live block or unblock and records its
// end, and whose run_start may say the run is Adjustable (ADR 0125): live_mode and live_fence, then a gap line for
// every lift, restore, expiry and refused lift the launcher applied, and the rule live.fence[<kind>:<value>] on every
// refusal by a fence entry and every action allowed only because one is lifted. Nothing at it is written on every
// run: a ledger at 26 or later without live_mode is a Locked run. Below it no line carries live_block.until or
// .refused, one of those whys or ops, live_mode, live_fence, or a live.fence[...] rule (ValidateAt refuses each
// [below-minor]).
const MinorLiveModes = 26

// MinorCredentialsAndMCPTools is the first revision whose ledger may hold the MCP relay's decisions (ADR 0126): an mcp
// line of source proxy (Tego's relay) allowed or refused
// mcp-tool-denied under mcp[<server>].tools.allow, .tools.deny[<tool>], .tools.ask[<tool>], mcp[<server>].live[<tool>]
// or mcp[<server>].relay; and a gap what=enforce why mcp-tool-changed with mcp_tool {server, tool, decision, by, serial,
// at}. Nothing at it is written on every run. Below it each of those is refused [below-minor].
const MinorCredentialsAndMCPTools = 25

// MinorLiveControl is the first revision whose ledger may hold a person's pause and resume of a running run: the
// launcher reads them from the run's overlay (internal/liveblock), applies each in serial order by freezing or thawing
// the run's cgroup, and writes one gap line what=enforce per change, why run-paused, run-resumed, pause-failed or
// resume-failed, with live_control naming the change, who made it and when; and whose live blocks may be of kind read
// (read opens under a path) or write (every modification under it), refused under live.block[read:<path>] or
// live.block[write:<path>]. Nothing at it is written on every run, so a ledger at 24 or later without such lines had
// none. Below it no gap names live_control or has one of those whys, and no live block or rule is of kind read or
// write (ValidateAt refuses each [below-minor]).
const MinorLiveControl = 24

// MinorReasonReads is the first revision whose run_start writes reads_notified on every run (absent at this revision or
// later is not a run this binary wrote), and whose refused line of a read Landlock refused at tier landlock carries
// mechanism landlock (MechanismLandlock).
const MinorReasonReads = 23

// MinorLedgerCap is the first revision whose launcher ends a run at the machine's record.max_run_bytes: a limit line
// which=ledger_bytes (value, the bytes events.jsonl and the run's blobs held at the check, blobs counted by
// later builds and events.jsonl alone before; ceiling, the setting), then run_end reason limit, and
// run_start.limits.ledger_bytes is the ceiling the run was started under. Absent at it or later, the run had no
// ceiling.
const MinorLedgerCap = 22

// MinorLiveBlock is the first revision whose launcher reads a run's live blocks (internal/liveblock): every add and
// remove a person made while the run ran is a gap line what=enforce, why live-block-added or live-block-removed, with
// live_block naming the block, who changed it and when; an overlay it could not read is a gap why
// live-block-unreadable, the last one it read staying in force; and an action a live block refused is refused with
// the rule live.block[<kind>:<value>] and the reason its kind always has (exec-not-allowed, net-not-allowed, or the fs
// operation's). Below it no rule is live.block[...].
const MinorLiveBlock = 21

// MinorHarnessHook is the first revision whose launcher grants an allow-list contract's harness hook its exact argv
// (exec.harness-hook[<tego binary>] in runtime_grants) and whose run_start.harness carries hook for every provision
// that names one (ADR 0064). Absent at this revision or later, the provision named no hook.
const MinorHarnessHook = 20

// MinorUserDenyWrite is the first revision whose writer refuses a modification at or beneath a contract's
// fs.deny_write entry (ADR 0071): the fs line is refused with the rule fs.deny_write[<entry as declared>], the form a
// built-in target's rule already has (its resolved path in the brackets), and run_start's best_effort lists
// fs.deny_write where no kernel decision plane decided the entries. Below it no contract declared such an entry, so a
// fs.deny_write[...] rule there names a built-in target.
const MinorUserDenyWrite = 19

// MinorHeldReads is the first revision whose run_start writes fs_reads on every run (absent at this revision or later
// is not a run this binary wrote).
const MinorHeldReads = 18

// The reserved record revisions. Each field is declared and validated here, and nothing in this tree writes one;
// Event.ValidateAt and the payloads' ValidateFields refuse a field in a ledger below its revision [below-minor], so no
// writer can put one in a ledger whose record_minor does not say it knew the field.
//
//	32 run_start.deployment
//	33 run_start.secrets, run_start.vault and every line's redactions
//	34 run_start.shares
//	35 run_end.stopped_by (declared at 30 until MinorDenyReadFrozen took 30)
const (
	// MinorStoppedBy is the first revision whose run_end may carry stopped_by.
	MinorStoppedBy = 35
	// MinorDeployment is the first revision whose run_start may carry deployment.
	MinorDeployment = 32
	// MinorSecrets is the first revision whose run_start may carry secrets and vault, and whose lines may carry
	// redactions.
	MinorSecrets = 33
	// MinorShares is the first revision whose run_start may carry shares.
	MinorShares = 34
)

// MinorRunIdentity is the first revision whose run_start writes launcher_uid on every run (absent at this revision or
// later is a writer fault, absent below it the writer did not know it), and launcher_user, sudo_uid, sudo_user, host,
// parent_run, labels, role and contract_revision whenever the run has one (absent at this revision or later, it had
// none) (ADR 0073).
const MinorRunIdentity = 17

// MinorHarness is the first revision whose run_start writes harness for every run whose contract does not say
// harness: none (absent at this revision or later, the run was provisioned for no harness).
const MinorHarness = 14

// MinorProfiles is the first revision whose run_start writes profiles for every run whose contract extends a
// profile (absent at this revision or later, the contract extends none).
const MinorProfiles = 15

// MinorHostSockets is the first revision whose writer refuses, in a run with no net: section, every unix destination no
// process of the run bound (net lines refused rule host-sockets), and whose run_start writes host_sockets: true for a
// run that opted out (ADR 0070). Absent at this revision or later, a run with no net: section was in the unix-only
// state; below it, such a run reached every host socket its uid could open.
const MinorHostSockets = 16

// MinorExecPins is the first revision whose writer can pin a run's execs at a decision plane (ADR 0048 (3) P2): an exec
// whose pin could not be written is refused rule exec.pin with pin_unavailable. Below it no exec line carries P2's
// fields.
const MinorExecPins = 12

// MinorContractSource is the first revision whose run_start writes contract_source for every run whose contract file
// the launching user named (absent at this revision or later, tego generated the contract).
const MinorContractSource = 13

// MinorHeldObject is the first revision whose writer can complete a gated open in the run, through the open deputy
// (ADR 0041 Stage B, gate.completion: held): the open's fs line carries gate_facts held_object, its path is the
// pinned object's, and a held open that failed or was not delivered carries operation_completed, fd_delivered and
// syscall_ret as an approved open's does. Below it every gate decision on an open is copied_syscall.
const MinorHeldObject = 10

// MinorRuntimeGrants is the first revision whose run_start writes runtime_grants for every run with one (absent at
// this revision or later, the run made none), and whose run_end.supervisor counts order_lost.
const MinorRuntimeGrants = 11

// MinorAskRead is the first revision whose writer holds reads (fs.ask_read) and takes alternates, and records them
// (ADR 0057 D5): an fs.ask_read hold's ask line carries op read; an answer that gave an alternate carries alternate,
// alternate_dev and alternate_ino with approved false and no answer_reason; and the fs line of the open it completed
// carries alternate_for; and run_start carries ask_read_relaxes whenever an fs.ask_read entry relaxes a built-in
// deny_read entry. Absent from a ledger at this revision or later, an answer gave no alternate and the run relaxed
// no built-in entry; below it, the writer may have been an early build whose alternate answer carried alternate
// alone and whose run_start never named a relaxed entry.
const MinorAskRead = 9

// MinorExecMissing is the first revision whose seccomp supervisor answers an exec whose pathname names nothing
// (ENOENT or ENOTDIR on its walk) with that errno and writes no line for it, counting it in run_end.supervisor's
// exec_missing instead. In an older ledger such an exec has a line: refused unmatched in a restricted run, observed
// path_search for a PATH candidate, observed in a run with command rules, allow unmatched in an unrestricted run.
const MinorExecMissing = 8

// MinorExecCommands is the first revision whose exec lines carry command_rule, command_list, command_match,
// command_via, closure_of, argv_facts and argv_read where an exec command rule decided (ADR 0048 (8)).
const MinorExecCommands = 7

const MinorNetworkControl = 5

// MinorBestEffort is the first revision whose run_start writes best_effort for every run with a disclosed
// best-effort cell (ADR 0041 D7): absent at this revision or later, the run had none.
const MinorBestEffort = 6

// MinorHTTPRequest is the first revision with forwarder-scoped HTTP decisions.
const MinorHTTPRequest = 4

// MinorRunCommandGrant is the first revision whose run_start writes run_command_grant whenever there is one.
const MinorRunCommandGrant = 1

// MinorDecisionPlane is the first revision whose run_start writes decision_plane for every run of tier cgroup or
// bpflsm: absent from such a run's run_start at this revision or later, the ledger is not this schema's.
const MinorDecisionPlane = 2

// MinorExecOutcome is the first revision with terminal kernel exec failures and
// explicit provenance for argv supplied by the kernel or blocked attempt.
const MinorExecOutcome = 3

// Kind is an event kind. The closed v1 set (spec/record/v1/README.md); P0 writers emit twelve of the fifteen.
// Decode accepts all fifteen because the schema is frozen for the whole product, not per phase
// (docs/VERSIONING.md §2).
type Kind string

// The fifteen v1 kinds.
const (
	KindRunStart    Kind = "run_start"
	KindRunEnd      Kind = "run_end"
	KindExec        Kind = "exec"
	KindFS          Kind = "fs"
	KindNet         Kind = "net"
	KindMCP         Kind = "mcp"
	KindSSLRequest  Kind = "ssl_request"
	KindSSLResponse Kind = "ssl_response"
	KindDecision    Kind = "decision"
	KindAsk         Kind = "ask"    // P1
	KindAnswer      Kind = "answer" // P1
	KindRefused     Kind = "refused"
	KindGap         Kind = "gap"
	KindBoundary    Kind = "boundary" // P2
	KindLimit       Kind = "limit"
)

// Verdict is the outcome of an action.
type Verdict string

// The v1 verdicts.
const (
	VerdictAllow    Verdict = "allow"
	VerdictAsk      Verdict = "ask"
	VerdictRefused  Verdict = "refused"
	VerdictObserved Verdict = "observed"
)

// Authority is who decided an action's verdict: a contract rule, a gate, or a human.
type Authority string

// The v1 authorities.
const (
	AuthorityRule  Authority = "rule"
	AuthorityGate  Authority = "gate"
	AuthorityHuman Authority = "human"
	AuthorityLLM   Authority = "llm"
)

// Source is which component produced the event.
type Source string

// The v1 sources.
const (
	SourceKernel     Source = "kernel"
	SourceLandlock   Source = "landlock"
	SourceSeccomp    Source = "seccomp"
	SourceFanotify   Source = "fanotify"
	SourceSSL        Source = "ssl"
	SourceForwarder  Source = "forwarder"
	SourceHook       Source = "hook"
	SourcePython     Source = "python"
	SourceNode       Source = "node"
	SourceSupervisor Source = "supervisor"
	SourceProxy      Source = "proxy"
)

// Reason is a refusal or limit reason code; the closed set in spec/reason/REASON-CHANNEL.md.
type Reason string

// The v1 reason codes.
const (
	ReasonWriteOutsideContract  Reason = "write-outside-contract"
	ReasonDeleteOutsideContract Reason = "delete-outside-contract"
	ReasonRenameOutsideContract Reason = "rename-outside-contract"
	ReasonMkdirOutsideContract  Reason = "mkdir-outside-contract"
	ReasonReadDenied            Reason = "read-denied"
	ReasonPathUnresolved        Reason = "path-unresolved"
	ReasonExecNotAllowed        Reason = "exec-not-allowed"
	ReasonFSGate                Reason = "fs-gate"
	ReasonExecGate              Reason = "exec-gate"
	ReasonNetNotAllowed         Reason = "net-not-allowed"
	ReasonNetGate               Reason = "net-gate"
	ReasonNetHTTP               Reason = "net-http"
	ReasonAskDenied             Reason = "ask-denied"
	ReasonAskTimeout            Reason = "ask-timeout"
	ReasonAskUnavailable        Reason = "ask-unavailable"
	ReasonAskUnreadable         Reason = "ask-unreadable"
	ReasonLandlockTopology      Reason = "landlock-topology"
	ReasonLimitTokens           Reason = "limit-tokens"
	ReasonLimitCost             Reason = "limit-cost"
	ReasonLimitWall             Reason = "limit-wall"
	ReasonLimitStall            Reason = "limit-stall"
	ReasonLimitRepeats          Reason = "limit-repeats"
	ReasonOOM                   Reason = "oom"
	ReasonPids                  Reason = "pids"
	// ReasonCredentialNotAllowed: a request carried a credential's stand-in to an endpoint the contract and the vault
	// do not both allow, or in its URL query (MinorCredentialsAndMCPTools).
	ReasonCredentialNotAllowed Reason = "credential-not-allowed"
	// ReasonCredentialRevoked: a request carried the stand-in of a credential revoked in the vault.
	ReasonCredentialRevoked Reason = "credential-revoked"
	// ReasonCredentialUnavailable: the vault does not hold the credential, or its key store or value could not be read.
	ReasonCredentialUnavailable Reason = "credential-unavailable"
	// ReasonMCPToolDenied: Tego's MCP relay refused a tools/call its rules deny.
	ReasonMCPToolDenied Reason = "mcp-tool-denied"
	// ReasonModelRouteChanged: a model request held for a person's approval was not sent because its endpoint's route
	// changed while it was held (MinorModelRoutes, ADR 0127 §4).
	ReasonModelRouteChanged Reason = "model-route-changed"
)

// Attribution confidence values.
const (
	ConfidenceExact        = "exact"
	ConfidenceLikely       = "likely"
	ConfidenceUnattributed = "unattributed"
)

// Attribution method values.
const (
	MethodToolID = "tool_id"
	MethodTID    = "tid"
	MethodTime   = "time"
	MethodNone   = "none"
)

// Attribution ties an action to a model step. Present only on exec, fs, net and mcp events (R8). A writer
// produces {unattributed, none}, {likely, time, step N}, {likely, tid, step N} or {likely, tool_id, step N,
// tool_use_id}; exact is never written by this one.
type Attribution struct {
	Thread string `json:"thread,omitempty"`
	Step   int    `json:"step,omitempty"`
	// ToolUseID is the reply's tool_use block the action is attributed to; set exactly when Method is tool_id
	// (record_minor 29).
	ToolUseID  string `json:"tool_use_id,omitempty"`
	Confidence string `json:"confidence"` // exact | likely | unattributed
	Method     string `json:"method"`     // tool_id | tid | time | none
}

// ModelStep is the model step the line is tied to, and whether it is tied to one. It is tied exactly when the
// line carries an attribution whose method names a step (tool_id, tid or time): a line with no attribution (a kind
// that never carries one) and a line stamped {unattributed, none} are tied to no step, and their step number is not
// 0, which an action before the first model request has. Every reader of "the step of this line" (the CLI's events
// --step and the dashboard's step: search) goes through this one function, so they cannot disagree. The step is the
// writer's counting of model requests, never a join to one request line (retries and side traffic break that count),
// and the method says how likely the tie is (R8).
func (e *Event) ModelStep() (step int, ok bool) {
	if e == nil || e.Attr == nil || e.Attr.Method == MethodNone || e.Attr.Confidence == ConfidenceUnattributed {
		return 0, false
	}
	return e.Attr.Step, true
}

// RunRef identifies the run a ledger Writer or Reader is bound to; supplied once at Open and stamped on every
// event so per-event callers never repeat it.
type RunRef struct {
	ID    string // run id, r-<host8>-<time36>-<rand6> (spec/identity/RUN-IDENTITY.md)
	Agent string // contract name, [a-z0-9-]{1,40}
}

// Event is one line of events.jsonl. Field order is the canonical encoding order (R1):
// v seq id prev ts mono_ns run agent pid tid cgroup kind source rule verdict authority reason attribution
// followed by the payload's keys, sorted. Payload is spliced into the top level by MarshalLine, never nested (R3);
// it is a JSON object whose keys are the kind-specific fields of §2.2.
type Event struct {
	V         int             `json:"v"`
	Seq       uint64          `json:"seq"`
	ID        string          `json:"id"`
	Prev      string          `json:"prev"`
	TS        time.Time       `json:"ts"`
	MonoNS    uint64          `json:"mono_ns"`
	Run       string          `json:"run"`
	Agent     string          `json:"agent"`
	PID       int             `json:"pid"`
	TID       int             `json:"tid"`
	Cgroup    uint64          `json:"cgroup"`
	Kind      Kind            `json:"kind"`
	Source    Source          `json:"source"`
	Rule      string          `json:"rule,omitempty"`
	Verdict   Verdict         `json:"verdict,omitempty"`
	Authority Authority       `json:"authority,omitempty"`
	Reason    Reason          `json:"reason,omitempty"`
	Attr      *Attribution    `json:"attribution,omitempty"`
	Payload   json.RawMessage `json:"-"`
	// Pair is an in-process token a capture source puts on both lines of one exchange, so the pipeline can
	// give the ssl_response the seq the ledger assigned its ssl_request (request_seq). It is never written:
	// it names nothing outside the process that emitted the pair.
	Pair uint64 `json:"-"`
	// Lane is an in-process token a capture source that knows a line's process but not its thread puts on
	// it instead of a tid: the forwarder numbers the model turns one process has in flight at once, so two
	// concurrent turns are two threads to derive's step attribution and
	// sequential turns one. It is never written; the attribution derive stamps from it is.
	Lane uint64 `json:"-"`
	// Lineage is, on a refused line the supervisor wrote, the refused process and its ancestors as the reason file's
	// owners string ("pid:start-ticks,..." from the process up, bounded), so the reason channel can tell which
	// harness's call it was refusing. It is never written to the ledger (no record minor carries it): it travels with
	// the event inside the process to the reason file and names nothing else. Empty for every other source.
	Lineage string `json:"-"`
	// AskID is, on a line a writer makes for a call a person was asked about, the id of that ask: the writer's reminder to
	// put it in the payload as ask_id (SetAskID) once the payload is made. It is never written as a field of its own.
	AskID string `json:"-"`
}

// SupportsMinor reports revisions whose meanings this build understands. The
// allocation registry reserves the intervening revisions for other features.
func SupportsMinor(minor int) bool {
	return minor >= 0 && (minor <= MinorStoppedBy || minor == MinorLocalRoles || minor == MinorBaseline || minor == MinorAppliedLimits || minor == MinorEveryLaunch || minor == MinorAttemptMarks || minor == MinorAskResolverPath)
}
