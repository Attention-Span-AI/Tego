// SPDX-License-Identifier: AGPL-3.0-only

package record

import (
	"cmp"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// Payload field names are frozen by spec/record/v1/README.md. Each struct below
// serializes to the exact JSON keys of its kind; MarshalLine re-sorts them (R3), so declaration order here is
// documentation, not wire order.

// Limits carries the compiled budget values on run_start so views never re-run the compiler.
//
// A key is present exactly when the run had a budget on that dimension, and its value is that budget. An
// explicit 0 is the tightest budget there is, not the absence of one,
// so it has to survive the encoding: the three numbers are pointers because a plain number under omitempty
// drops a 0 and a reader would see no budget at all where the run enforced the strictest. The two durations
// need no pointer, since "0s" is already distinct from an absent "".
type Limits struct {
	Tokens     *int64   `json:"tokens,omitempty"`
	CostUSD    *float64 `json:"cost_usd,omitempty"`
	Wall       string   `json:"wall,omitempty"`        // duration
	StallAfter string   `json:"stall_after,omitempty"` // duration
	Repeats    *int     `json:"repeats,omitempty"`
	// Window is the contract's limits.window, a duration, present exactly when the contract set one (ADR 0165): tokens
	// and cost_usd above are then a total over this span across every run of the agent, not a count of this run.
	// Additive within revision 41 (which no release carries yet).
	Window string `json:"window,omitempty"`
	// LedgerBytes is the machine's record.max_run_bytes the run was started under (MinorLedgerCap): its
	// events.jsonl and blobs together (blobs counted by later builds, at the same minor) end the run as a limit,
	// which=ledger_bytes, once they hold that many bytes.
	LedgerBytes *int64 `json:"ledger_bytes,omitempty"`
}

// RunStartPayload is the run_start payload.
type RunStartPayload struct {
	// LocalApprovalAuthority is present only on the opt-in root-only profile (ADR 0154).
	LocalApprovalAuthority *LocalApprovalAuthority `json:"local_approval_authority,omitempty"`
	LauncherPID            int                     `json:"launcher_pid"`
	LauncherStartNS        uint64                  `json:"launcher_start_ns"`
	TegoVersion            string                  `json:"tego_version"`
	Commit                 string                  `json:"commit"`
	BPFHash                string                  `json:"bpf_hash"` // empty in tier 1
	Tier                   string                  `json:"tier"`
	Capture                string                  `json:"capture"`
	NetAssurance           string                  `json:"net_assurance,omitempty"`  // requested best-effort|kernel
	NetGuarantees          map[string]bool         `json:"net_guarantees,omitempty"` // actual tcp|udp|unix attachment proof
	Kernel                 string                  `json:"kernel"`
	EffectiveHash          string                  `json:"effective_hash,omitempty"`
	Baseline               *Baseline               `json:"baseline,omitempty"`
	ContractHash           string                  `json:"contract_hash"` // hex sha256
	Parsers                map[string]string       `json:"parsers"`       // {anthropic, openai, mcp}
	StopGrace              string                  `json:"stop_grace"`    // duration
	Command                []string                `json:"command"`
	// CommandBlob is the sha256 of the argv's JSON when it was over R10's threshold and so is not in Command.
	CommandBlob string  `json:"command_blob,omitempty"`
	Cwd         string  `json:"cwd"`
	Limits      *Limits `json:"limits,omitempty"`
	// Capabilities is the run's capability line: one key per row of spec/backend/CAPABILITIES.md, spelled as
	// pkg/spec/backend names the row, true when this run could do it. It starts from the tier's own row as
	// the enforcement handle narrowed it, and the rows only the run can answer are then set from the run:
	// capture from the same reading as Capture, the record rows from the record mode and from what records
	// the run, and the rows no contract this binary loads can ask for as false.
	// A reader learns what was absent without knowing the machine. A false is a statement, never a
	// default: every row is written, and a key a reader does not know is a row a newer binary added. Absent in
	// a ledger written before the line existed, which a view shows as unknown rather than as nothing provided.
	Capabilities map[string]bool `json:"capabilities,omitempty"`
	// Stdio is what the agent's three standard descriptors were when the run started (invariant 4a).
	// They are the caller's, kept across the launch whatever they are, and
	// Landlock checks a file's access only at open: a socket, or a file opened for reading and writing
	// outside every rule, reaches the agent with the access it was opened with. Absent in a ledger written
	// before the field existed.
	Stdio *Stdio `json:"stdio,omitempty"`
	// RunCommandGrant is the absolute path of the exec rule the command given on tego run's command line
	// (after `--`) added for this run (agent.WithRunCommand): it is admitted for every exec of that file in the
	// run, as the contract's own command is, with its loader and a script's #! interpreter. The contract hash
	// does not include it, so this is where drift, events and every later reader learn of it. Absent
	// when the run execs the contract's command, when a declared entry already covered the one
	// given, and in a ledger written before the field existed.
	RunCommandGrant string `json:"run_command_grant,omitempty"`
	// RecordMinor is the revision of v1's optional fields the writer implements (Minor). Absent, 0, in a ledger
	// written before the field existed: such a ledger may lack run_command_grant although its run had one.
	RecordMinor int `json:"record_minor,omitempty"`
	// DecisionPlane is what decided the run's fs actions and execs in the kernel:
	// DecisionPlaneLSM or DecisionPlaneFmodRet where a plane mode decided, DecisionPlaneFanotify where tier cgroup ran
	// on the listener, and absent for a tier with no plane (landlock, observe). It is written from the tier's own
	// handle, so a run a reader expected on the plane and that ran on the fallback says so even when it refused
	// nothing. Additive within v1 (record_minor 2); absent in a ledger written before it.
	DecisionPlane string `json:"decision_plane,omitempty"`
	// BestEffort lists the stable ids of the run's disclosed best-effort cells (ADR 0041 D1, D7): a gate rule and
	// action whose supervisor decision is taken on copied syscall facts and continued when it does not refuse,
	// and, where no kernel decision plane decides the run, the built-in deny_write set (deny_write/default), so
	// it is never counted as enforced (agent.RuleTable.BestEffortCellsAt). Static for the compiled contract at
	// the run's tier and plane; an event that happened is a gap or a run_end anomaly instead. Absent when there
	// is none, and in a ledger written before the field (record_minor below 6).
	BestEffort []string `json:"best_effort,omitempty"`
	// BuiltInRows names the rows of the built-in deny_read list outside the home directory that existed when the run's
	// contract compiled (/run/secrets, /run/agenix and the like), each a clean absolute path: the protections of that kind
	// that were live on the machine. Absent when none matched, which at record_minor 42 or later says none (no earlier
	// build had such a row). Additive within revision 42 (2026-12-09, ADR 0174).
	BuiltInRows []string `json:"builtin_rows,omitempty"`
	// EnvFilter is how the run chose the launcher's variables the agent inherits (SEMANTICS §9): EnvFilterPass,
	// EnvFilterCredentials or EnvFilterWhole. EnvDropped names, sorted, at most MaxEnvDropped, the variables it left out
	// because they look like credentials (names only, never a value), and EnvDroppedMore counts those past the cap.
	// Additive within v1 (2026-12-21, ADR 0067): a launch writes EnvFilter on every run_start; a ledger without it was
	// written by a build that handed every inherited variable on.
	EnvFilter      string   `json:"env_filter,omitempty"`
	EnvDropped     []string `json:"env_dropped,omitempty"`
	EnvDroppedMore int      `json:"env_dropped_more,omitempty"`
	// StartOptions are the options tego run was given, one word each ("--tier=cgroup", "--offline"), so that a reader
	// can start the agent again as it was started. An empty list says none was given; absent, that the ledger does not
	// say (a watch, an adoption, or a build before the field). --status-file is left out: it names a new folder, which
	// a second start cannot use. No option of tego run takes a secret, and MaxStartOptions and StartOptionPattern leave
	// no room for one. Additive within v1 (2026-12-24, ADR 0156).
	StartOptions *[]string `json:"start_options,omitempty"`
	// AskReadRelaxes names every built-in deny_read entry an fs.ask_read entry of the top-level contract relaxes, a
	// refused read becoming one held for a person (ADR 0057 D4). Absent when there is none, and in a ledger written
	// before the field (record_minor below 9).
	AskReadRelaxes []AskReadRelax `json:"ask_read_relaxes,omitempty"`
	// RuntimeGrants lists the rule name of every entry the run added to its table on its own authority rather than
	// read from the contract: a capture listener (net.capture[<addr>]), the DNS
	// broker's socket (net.dns-broker[unix:<path>]) and the run's own generated CODEX_HOME (fs.codex_home[<path>]).
	// The contract hash does not cover them. net.resolver, the run's own allowance of a query to a configured
	// resolver, is a decision rather than an entry and is not listed: its lines carry the rule
	// net.resolver. Absent when there is none: at record_minor 11 or later that says the run added
	// no such entry, and absent in a ledger written before the field.
	RuntimeGrants []string `json:"runtime_grants,omitempty"`
	// ContractSource is the contract file the launching user named, by its path or by a registry name, and the file
	// whose bytes the run compiled: contract_hash says what the contract was, this says where
	// it came from. Absent for a contract tego generated (a watch or an adoption with no boundary): at record_minor
	// 12 or later that says no file was named, and absent in a ledger written before the field.
	ContractSource *ContractSource `json:"contract_source,omitempty"`
	// Harness is the agent harness the launcher provisioned for (ADR 0062): its name and
	// whether its provision was made, and if not why. Absent for a run whose contract says harness: none: at
	// record_minor 14 (MinorHarness) or later that says the run was provisioned for no harness, and absent in a
	// ledger written before the field.
	Harness *HarnessStart `json:"harness,omitempty"`
	// Profiles are the profiles the run's contract merged through extends (ADR 0066 D6), in
	// merge order (deepest first, a list left to right), each once: contract_hash covers what the merged contract
	// says, and these say which profiles gave it, so a reader can tell which version of a built-in profile a run
	// merged. Absent when the contract extends none: at record_minor 15 or later that says so, and absent in a
	// ledger written before the field.
	Profiles []ProfileRef `json:"profiles,omitempty"`
	// HostSockets is true for a run whose contract has no net: section and set host_sockets: true, the opt-out of
	// ADR 0070's unix-only state: such a run reached every unix socket on the host its uid could open. Absent, a run
	// with no net: section reached only the unix sockets it bound and tego's own endpoints (record minor 16).
	HostSockets bool `json:"host_sockets,omitempty"`
	// The run's identity (ADR 0073, record_minor 17, MinorRunIdentity): who launched it, on which host, the run it
	// says it is nested in, the caller's labels, its role and its contract's revision. Each is what the launcher read
	// when the run started (identity.LauncherOf), not a verified fact about a person: a root launcher's sudo_uid is
	// sudo's claim, which any root process can set, and parent_run the launcher environment's claim, not a link tego
	// checked.
	//
	// LauncherUID is the launcher's real uid, written on every run_start at MinorRunIdentity or later, 0 included;
	// absent only in a ledger written before the field.
	LauncherUID *uint32 `json:"launcher_uid,omitempty"`
	// LauncherUser is launcher_uid's passwd name; absent when the passwd database names none.
	LauncherUser string `json:"launcher_user,omitempty"`
	// SudoUID is the uid SUDO_UID names, written only when the launcher's euid was 0 in the initial user namespace and SUDO_UID was a uid; SudoUser
	// is its passwd name (never the SUDO_USER string), absent when it has none.
	SudoUID  *uint32 `json:"sudo_uid,omitempty"`
	SudoUser string  `json:"sudo_user,omitempty"`
	// Host is the launcher's kernel nodename (uname -n), at most 255 bytes; absent when it could not be read.
	Host string `json:"host,omitempty"`
	// ParentRun is the run the launcher's environment says this run is nested in, a valid run id: the enclosing run's
	// TEGO_RUN_ID for a tego run started inside a governed agent, else TEGO_PARENT_RUN; absent when it named none. A
	// claim of the environment until NESTED-RUNS verifies the link.
	ParentRun string `json:"parent_run,omitempty"`
	// Labels are the caller's labels (identity.ValidLabels); absent when there are none.
	Labels map[string]string `json:"labels,omitempty"`
	// Role is what the run is for (identity.Role): check for a run tego check started; absent for the agent's own run.
	Role string `json:"role,omitempty"`
	// ContractRevision is the contract's revision key; absent when the contract has none.
	ContractRevision string `json:"contract_revision,omitempty"`
	// FSReads says whether the run held its read opens (fs.reads, ADR 0069) and why: held, the open deputy completed
	// every read-capable open and refused one on the object it reached, so a deny_read inside a write entry held at
	// tier landlock; direct, reads went to the kernel as they were. Written on every run at record_minor 18 or later;
	// absent in a ledger written before the field.
	FSReads *FSReads `json:"fs_reads,omitempty"`
	// The reserved blocks (record minors 32 to 34): nothing in this tree writes them, and each is refused below its
	// revision (ValidateFields). They hold names, versions, hashes and modes, never an argv, an environment or a secret
	// value.
	Deployment *Deployment `json:"deployment,omitempty"`
	Secrets    []SecretUse `json:"secrets,omitempty"`
	Vault      *VaultUse   `json:"vault,omitempty"`
	Shares     []ShareUse  `json:"shares,omitempty"`
	// ReadsNotified says whether tier 1's seccomp filter told the supervisor of every read open of the run, and why
	// (ADR 0077): notified, a read the Landlock ruleset refuses under deny_read wrote a refused line under every record
	// mode; not notified, under record: summary or off such a refusal was Landlock's alone and wrote none. Written on
	// every run at record_minor 23 (MinorReasonReads) or later; absent in a ledger written before the field.
	ReadsNotified *ReadsNotified `json:"reads_notified,omitempty"`
	// LiveMode is "adjustable" on a run whose contract chose Adjustable (ADR 0125, MinorLiveModes): its fence is in
	// the kernel layers and Tego's live layer refuses each fence entry until a person lifts it. Absent, the run is
	// Locked. Written with LiveFence and only with it.
	LiveMode string `json:"live_mode,omitempty"`
	// LiveFence is an Adjustable run's fence: the digest of its entries and each entry, with the rule a refusal under
	// it, and an action allowed only because it is lifted, carries.
	LiveFence *LiveFence `json:"live_fence,omitempty"`
	// DenyReadFrozen names the directories the run's Landlock ruleset listed once at launch to build its deny_read
	// entries (MinorDenyReadFrozen): a file or directory made directly in one of them after the
	// run started is unreadable to the agent until the run ends, and everything beneath it too (GAPS A12). Absent at
	// MinorDenyReadFrozen or later when the ruleset listed none.
	DenyReadFrozen *DenyReadFrozen `json:"deny_read_frozen,omitempty"`
	// AppliedLimits are the kernel limits the run's cgroup holds, as the kernel reports them back: for a launch (GAPS
	// C221, MinorEveryLaunch) every file of cpu.max, cpu.weight, memory.max, memory.high and pids.max the contract's or
	// the machine config's limits made the launcher write; for a boundary adoption (MinorAppliedLimits) what its cpu,
	// cpu_weight and pids asked for, as written. run_start.limits carries the budgets only, and the contract's limits are
	// what was asked for, not what holds. Absent when the run wrote none: for a record-only adoption and for an
	// adoption whose table held none; a ledger below MinorAppliedLimits says nothing either way, and one below
	// MinorEveryLaunch says nothing of a launch.
	AppliedLimits *AppliedLimits `json:"applied_limits,omitempty"`
	// Home is the run's home directory as the run resolved it (the passwd entry of its user, never $HOME), an absolute
	// path (MinorEveryLaunch, ADR 0157), so a receipt can fold it to ~ for every new run. Absent when the run resolved
	// none (an adoption with no governed passwd home); a ledger below MinorEveryLaunch says nothing.
	Home string `json:"home,omitempty"`
	// LinkExemptions are the files the run holds although each has more than one name (ADR 0174 D5): an ELF loader
	// of an optimised Nix store, held while a deny_read directory is enforced, and the harness hook's own program,
	// each only under that record's conditions. An optional field (docs/VERSIONING.md §2): a reader that does not know
	// it ignores it; absent, the run held no such file, or its writer did not say.
	LinkExemptions []LinkExemption `json:"link_exemptions,omitempty"`
	// DerivedExecs are the programs the run admits because a store wrapper an exec.allow name resolves to starts them
	// (ADR 0174 D3): each with the entry, how it was derived and the chain of files. An exec line it admits carries the
	// entry's rule, exec[<name>]; a reader finds why here, by the line's path. An optional field, as LinkExemptions.
	DerivedExecs []DerivedExec `json:"derived_execs,omitempty"`
	// LinkExemptionsOmitted and DerivedExecsOmitted count the items the writer could not list in the two fields above
	// (past their bound, or not of their shape): the files are held or granted all the same, and the count says the
	// list is not whole. Absent when zero.
	LinkExemptionsOmitted int `json:"link_exemptions_omitted,omitempty"`
	DerivedExecsOmitted   int `json:"derived_execs_omitted,omitempty"`
	// RootOnlyPlaces are a stated limit (ADR 0174 D16): places a layer of the file system holding tego's binaries might
	// be shown, guessed from the mount table, that compile could not examine because a folder only root can search lies
	// on the way, and took as absent because no write or ask entry of the run reaches that folder (a NixOS test machine's
	// overlay store). An optional field, as LinkExemptions; absent, there was none.
	RootOnlyPlaces []RootOnlyPlace `json:"root_only_places,omitempty"`
	// Packages are what each exec.allow package:<name> entry granted (ADR 0174 D12): the store file the name reached at
	// the start of the run, the toolchain package read and how, how many programs it granted and the SHA-256 of their
	// sorted paths (each followed by a newline), and what it left out. The files are not listed: an exec line one of
	// them admits carries the rule exec[package:<name>] and its path. An optional field, as LinkExemptions.
	Packages []PackageUse `json:"packages,omitempty"`
	// PackagesOmitted counts the items the writer could not list in Packages (past MaxPackages, or not of their shape):
	// their files are granted all the same. Absent when zero.
	PackagesOmitted int `json:"packages_omitted,omitempty"`
	// Resolvers are the machine's DNS resolvers when the run started, each as "address:port", in the machine's order
	// (MinorAskResolverPath): the nameservers of /etc/resolv.conf under `resolver: auto`, else the machine config's list,
	// whether or not the run's DNS mode lets the agent use them (under net.dns.mode off or broker it is refused them). A
	// reader takes a query to one of them, allowed or refused, for a lookup, wherever that machine lies: a resolver on
	// another machine is otherwise a connect to an address and nothing says it is the machine's resolver. Absent when the
	// machine had none; a ledger below MinorAskResolverPath says nothing either way.
	Resolvers []string `json:"resolvers,omitempty"`
	// ExecPath is the PATH directories the contract's bare program names were resolved on, in order, an empty element kept
	// as "" (MinorAskResolverPath, ADR 0174 D15), and ExecPathFrom where the PATH came from: ExecPathInherited, the
	// launcher's environment, or ExecPathEnvSet, the contract's env.set. A list past MaxExecPath elements or one element past
	// MaxExecPathElement bytes is not written: ExecPathOmitted says so. A PATH names other projects and tools of the user,
	// so the stored record holds it, for `tego rules learn`, and what gives the stored record itself gives it unedited, while every summary
	// (receipt, event table, learn's proposal, the dashboard's pages, a CI bundle's display copy of this line) leaves it out.
	ExecPath        []string `json:"exec_path,omitempty"`
	ExecPathFrom    string   `json:"exec_path_from,omitempty"`
	ExecPathOmitted bool     `json:"exec_path_omitted,omitempty"`
	// ExecBound is the file each bare exec.allow name was bound to when the run's PATH was searched (MinorAskResolverPath, ADR
	// 0174 D20), for the names whose file lies in a /nix/store folder named directly on that PATH: what a Nix dev shell's
	// own folders hold. The next run of the same contract in the same folder compares its own binding with this one, so a
	// name that now leads to another program is said at its start. The files are the PATH's spelling of them, not a
	// link's target. At most MaxExecBound names; ExecBoundOmitted counts the ones left out. Absent when the run bound none
	// there; a ledger below MinorAskResolverPath says nothing either way.
	ExecBound        []ExecBound `json:"exec_bound,omitempty"`
	ExecBoundOmitted int         `json:"exec_bound_omitted,omitempty"`
	// ExecBoundElsewhere is, for each bare exec.allow name the run bound OUTSIDE a /nix/store folder of its PATH, the class of
	// the place it was found in (ExecClassSystem, ExecClassYours or ExecClassOther) and never the path (MinorAskResolverPath,
	// ADR 0174 D20): the next run in the same folder reads it to say that a name the dev shell now supplies, or that
	// moved into the person's own folders, led somewhere else last time. Written by every run on a machine with a /nix/store,
	// sorted by name, no name also in ExecBound, at most MaxExecBound; ExecBoundElsewhereOmitted counts the ones left out.
	// Absent when the run bound no such name or the machine has no store; a ledger below MinorAskResolverPath says nothing
	// either way.
	ExecBoundElsewhere        []ExecElsewhere `json:"exec_bound_elsewhere,omitempty"`
	ExecBoundElsewhereOmitted int             `json:"exec_bound_elsewhere_omitted,omitempty"`
	// CoreToolsProtectedHardlinks is the fact of the machine the rule of the Rust core tools' one file reads
	// (MinorAskResolverPath, ADR 0174 D17), as the launcher read it once at the start: fs.protected_hardlinks
	// (CoreToolsHardlinks0, CoreToolsHardlinks1 or CoreToolsUnreadable). It is written only by a run whose contract has
	// command rules and whose command rules recognised such a file; no other run's run_start carries it, so its bytes are
	// unchanged. A ledger below MinorAskResolverPath says nothing either way.
	CoreToolsProtectedHardlinks string `json:"core_tools_protected_hardlinks,omitempty"`
	// AskRemember is the contract's ask.remember, a duration, present exactly when the contract set it
	// (MinorAskResolverPath): the run's standing answers are kept across the agent's restarts for that long. The command
	// that answers reads it to say so.
	AskRemember string `json:"ask_remember,omitempty"`
}

// The values of RunStartPayload.CoreToolsProtectedHardlinks.
const (
	CoreToolsHardlinks0 = "0"
	CoreToolsHardlinks1 = "1"
	// CoreToolsUnreadable says the run could not read the fact; the rule then reads the machine as without it.
	CoreToolsUnreadable = "unreadable"
)

// ExecElsewhere is one name of RunStartPayload.ExecBoundElsewhere and the class of the place its file was found in.
type ExecElsewhere struct {
	Name  string `json:"name"`
	Class string `json:"class"`
}

// The classes of ExecElsewhere.Class: every directory and link on the way to the file is root's and no group or other may
// write it (system); the first place on the way that is not is owned by the invoking user (yours); anything else, or a file
// that could not be examined (other).
const (
	ExecClassSystem = "system"
	ExecClassYours  = "yours"
	ExecClassOther  = "other"
)

// ExecBound is one name of RunStartPayload.ExecBound and the file it was bound to.
type ExecBound struct {
	Name string `json:"name"`
	File string `json:"file"`
}

// The values of RunStartPayload.ExecPathFrom, and the bounds of ExecPath and Resolvers.
const (
	ExecPathInherited = "inherited"
	ExecPathEnvSet    = "env.set"
	// MaxExecPath bounds the elements of exec_path, MaxExecPathElement one element's bytes, MaxResolvers the resolvers.
	MaxExecPath        = 128
	MaxExecPathElement = 4096
	MaxResolvers       = 16
	// MaxExecBound bounds run_start.exec_bound, MaxExecBoundText the bytes of one name or file.
	MaxExecBound     = 64
	MaxExecBoundText = 4096
)

// MaxPackages bounds run_start.packages, and MaxPackageNotGranted each item's not_granted list.
const (
	MaxPackages          = 32
	MaxPackageNotGranted = 32
)

// PackageUse is one item of RunStartPayload.Packages.
type PackageUse struct {
	// Entry is the exec.allow entry as written (package:gcc); Name its program name; Resolved the store file the name
	// reached through root's chain.
	Entry    string `json:"entry"`
	Name     string `json:"name"`
	Resolved string `json:"resolved"`
	// Packages are the store directories read: via "orig-cc", "orig-bintools", "name" (Go) or "wrapper target" (rustc).
	Packages []PackageSource `json:"packages"`
	// Files is how many programs the entry granted; FilesSHA256 the SHA-256, in lowercase hex, of their sorted paths,
	// each followed by a newline.
	Files       int    `json:"files"`
	FilesSHA256 string `json:"files_sha256"`
	// NotGranted are the first MaxPackageNotGranted files the entry left out, and why; NotGrantedMore counts the rest.
	NotGranted     []PackageLeftOut `json:"not_granted,omitempty"`
	NotGrantedMore int              `json:"not_granted_more,omitempty"`
}

// PackageSource is one store directory a package: entry read.
type PackageSource struct {
	Dir string `json:"dir"`
	Via string `json:"via"`
}

// PackageLeftOut is one file a package: entry left out.
type PackageLeftOut struct {
	Path string `json:"path"`
	Why  string `json:"why"`
}

// MaxRootOnlyPlaces bounds run_start.root_only_places.
const MaxRootOnlyPlaces = 16

// RootOnlyPlace is one item of RunStartPayload.RootOnlyPlaces.
type RootOnlyPlace struct {
	// Path is the guessed place; Dir the folder only root can search on its way, at or above it; Mode Dir's permission
	// bits in octal ("0500").
	Path string `json:"path"`
	Dir  string `json:"dir"`
	Mode string `json:"mode"`
	// Mount and FSType are the mount-table row the place was guessed through.
	Mount  string `json:"mount,omitempty"`
	FSType string `json:"fs_type,omitempty"`
	// GID is Dir's group when its group may search it and the launching user is not in that group (ADR 0174 D16's
	// extension); absent when Dir's mode alone refuses every user but root.
	GID *uint32 `json:"gid,omitempty"`
	// OwnerUID is Dir's owner when a user other than root owns it (MinorAskResolverPath, ADR 0174 D16's amendment): Dir is
	// that user's whole memory file system (/run/user/<uid> of a logged-in or lingering user), mode 0700, with nothing
	// mounted beneath it. A record and a CI receipt are shared, so this puts another local user's uid in them. Absent when
	// root owns Dir; a ledger below MinorAskResolverPath never has it.
	OwnerUID *uint32 `json:"owner_uid,omitempty"`
}

// MaxDerivedExecs bounds run_start.derived_execs.
const MaxDerivedExecs = 64

// DerivedExec is one item of RunStartPayload.DerivedExecs.
type DerivedExec struct {
	// Entry is the exec.allow name, Level how the file was found: "interpreter" (a script's #!), "makeWrapper target"
	// (the last exec of a makeWrapper script) or "makeCWrapper target" (a compiled wrapper's generator line).
	Entry string `json:"entry"`
	Level string `json:"level"`
	// Path is the derived file, an exact store path; Chain every file from the entry's resolved file to it.
	Path  string   `json:"path"`
	Chain []string `json:"chain"`
}

// The levels of a derived exec (DerivedExec.Level).
const (
	DerivedInterpreter  = "interpreter"
	DerivedMakeWrapper  = "makeWrapper target"
	DerivedMakeCWrapper = "makeCWrapper target"
)

// MaxLinkExemptions bounds run_start.link_exemptions: a run holds one item per distinct loader inode (one glibc
// loader on a NixOS system, two with musl) and one or two for the hook. At about 250 bytes an item, 16 keep the field
// under the ledger's blob threshold (4096 bytes), so it stays on its line where every reader reads it.
const MaxLinkExemptions = 16

// LinkExemption is one item of RunStartPayload.LinkExemptions: where the exemption was made, the file, and every fact
// it rested on, so a reader can see that a run's loader was a shared inode and why it was held.
type LinkExemption struct {
	// Site is "loader" (the Landlock builder's loader grant) or "harness_hook" (the harness hook's program).
	Site string `json:"site"`
	// Path is the file's resolved path.
	Path string `json:"path"`
	// Dev is its device as "major:minor"; Ino its inode number; Nlink its link count, at least 2.
	Dev   string `json:"dev"`
	Ino   uint64 `json:"ino"`
	Nlink uint64 `json:"nlink"`
	// UID is its owner as the initial user namespace sees it; Mode its permission bits in octal ("0555").
	UID  uint32 `json:"uid"`
	Mode string `json:"mode"`
	// Mount is the mount it lies on when the exemption needs one (the Nix store's), and FSType that file system.
	Mount  string `json:"mount,omitempty"`
	FSType string `json:"fs_type,omitempty"`
	// ProtectedHardlinks is fs.protected_hardlinks as read at the start of the run ("0" or "1"), "" when unreadable.
	// Recorded only: no exemption rests on it.
	ProtectedHardlinks string `json:"protected_hardlinks,omitempty"`
}

// LinkExemption sites.
const (
	LinkSiteLoader      = "loader"
	LinkSiteHarnessHook = "harness_hook"
)

// AppliedLimits is RunStartPayload.AppliedLimits. Each member is the value of the cgroup file the run wrote and, for a
// launch, the lowest ceiling along the cgroups above it up to the cgroup2 mount, read once at the start; a
// member whose ancestors could not be read (or are hidden above a private cgroup namespace's root) is absent. It is absent too when the run wrote that file no value; at least one
// is present. The members are pointers or strings so a written
// zero is not read as absent; a limit that reads back as "max" is absent.
type AppliedLimits struct {
	// CPUMax is cpu.max as written: "max 100000" or "<quota> <period>" in microseconds.
	CPUMax string `json:"cpu_max,omitempty"`
	// CPUWeight is cpu.weight as written, 1 to 10000.
	CPUWeight *int `json:"cpu_weight,omitempty"`
	// PidsMax is pids.max as written, a positive count; a limit written as "max" is absent.
	PidsMax *int `json:"pids_max,omitempty"`
	// MemoryMax and MemoryHigh are memory.max and memory.high in bytes, as the kernel reports them back (page rounded);
	// 0 is a cap of nothing. Written by a launch only (an adoption never holds a memory limit), at MinorEveryLaunch or
	// later: below it they are refused (below-minor).
	MemoryMax  *int64 `json:"memory_max,omitempty"`
	MemoryHigh *int64 `json:"memory_high,omitempty"`
}

// MaxDenyReadFrozen bounds run_start.deny_read_frozen.dirs. The field stays on its run_start line (mvpKeys), where
// Verify and every reader read it, so the record bounds it: at this bound and MaxSharePathBytes per entry it is at
// most about 256 KiB, within the line bound of 2 MiB.
const MaxDenyReadFrozen = 64

// DenyReadFrozen is RunStartPayload.DenyReadFrozen: the directories, each once, in byte order, and how many more the
// ruleset listed that the field leaves out. Each named directory is "/" or a clean absolute path of at most
// MaxSharePathBytes of UTF-8 with no control character; one whose path is not such a string, and past
// MaxDenyReadFrozen the shallowest, are counted in Omitted instead (NewDenyReadFrozen).
type DenyReadFrozen struct {
	Dirs    []string `json:"dirs"`
	Omitted int      `json:"omitted,omitempty"`
}

// NewDenyReadFrozen is the field a run's writer records for the directories its ruleset listed, in any order and
// with repeats: nil when there are none, else each one the field can hold, sorted, with the rest counted in Omitted.
// Past MaxDenyReadFrozen it names the deepest (most path elements; the first in byte order among equals) and omits
// the shallowest: every ancestor of a frozen directory is frozen too, since each is above the same deny_read target,
// so a named directory implies the ones above it, and the deepest are where a person makes names (their home, the
// project), which byte order would put after their ancestors and leave out first.
// What it returns always passes ValidateFields, so the field can never stop a run_start from being written.
func NewDenyReadFrozen(dirs []string) *DenyReadFrozen {
	if len(dirs) == 0 {
		return nil
	}
	sorted := slices.Clone(dirs)
	slices.Sort(sorted)
	sorted = slices.Compact(sorted)
	f := &DenyReadFrozen{Dirs: []string{}}
	for _, d := range sorted {
		if frozenDir(d) {
			f.Dirs = append(f.Dirs, d)
			continue
		}
		f.Omitted++
	}
	if over := len(f.Dirs) - MaxDenyReadFrozen; over > 0 {
		// A stable sort keeps byte order among directories of one depth.
		slices.SortStableFunc(f.Dirs, func(a, b string) int { return cmp.Compare(frozenDepth(b), frozenDepth(a)) })
		f.Dirs = f.Dirs[:MaxDenyReadFrozen]
		slices.Sort(f.Dirs)
		f.Omitted += over
	}
	return f
}

// frozenDepth is a frozen directory's number of path elements: 0 for "/", 1 for "/home", 2 for "/home/u".
func frozenDepth(d string) int {
	if d == "/" {
		return 0
	}
	return strings.Count(d, "/")
}

// LiveModeAdjustable is RunStartPayload.LiveMode's one value (ADR 0125); a Locked run writes no live_mode.
const LiveModeAdjustable = "adjustable"

// MaxLiveFence bounds a fence's entries (ADR 0125 decision 2).
const MaxLiveFence = 64

// MaxLiveFenceValue bounds a fence entry's value in bytes, the kernel's PATH_MAX (liveblock.MaxValueBytes): live_fence
// always stays on its run_start line (mvpKeys), so the record bounds it.
const MaxLiveFenceValue = 4096

// LiveFence is RunStartPayload.LiveFence.
type LiveFence struct {
	// SHA256 is the lower-case hex sha256 of the fence as the contract compiled it.
	SHA256 string `json:"sha256"`
	// Entries are the fence's entries in the contract's order; [] for an empty fence.
	Entries []LiveFenceEntry `json:"entries"`
}

// LiveFenceEntry is one entry of a run's fence.
type LiveFenceEntry struct {
	// Kind is read, net or exec (the LiveKind values a fence admits).
	Kind string `json:"kind"`
	// Value is the entry, normalized as a live block of its kind is.
	Value string `json:"value"`
	// Source is LiveFenceSourceDeny (one of the contract's own refusals, which the fence takes out) or
	// LiveFenceSourceNew (access the contract does not have).
	Source string `json:"source"`
	// Rule is LiveFenceRule(Kind, Value).
	Rule string `json:"rule"`
	// Name is, on an exec entry of source deny only, the bare program name of the exec.deny entry the fence takes
	// out, which the entry also refuses wherever a program of that name lies. It is part of the fence's digest, so a
	// reader recomputes sha256 from the entries alone (docs/user/live-modes.md).
	Name string `json:"name,omitempty"`
}

// The values of LiveFenceEntry.Source.
const (
	LiveFenceSourceDeny = "deny"
	LiveFenceSourceNew  = "new"
)

// ReadsNotified is RunStartPayload.ReadsNotified.
type ReadsNotified struct {
	// Notified is true when every read open of the run reached the supervisor.
	Notified bool `json:"notified"`
	// Why is one of the ReadsNotifiedWhy values: record-full, gate, ask-read, held and reason when notified;
	// reason-off, kernel, records-only and no-supervisor when not.
	Why string `json:"why"`
}

// The ReadsNotifiedWhy values of ReadsNotified.Why.
const (
	ReadsNotifiedWhyFull    = "record-full" // record: full notifies every open
	ReadsNotifiedWhyGate    = "gate"        // an fs.read gate scores every read
	ReadsNotifiedWhyAskRead = "ask-read"    // an fs.ask_read entry holds the reads it decides
	ReadsNotifiedWhyHeld    = "held"        // the run held its reads (fs_reads held)
	// ReadsNotifiedWhyReason: reason.reads at tier landlock, so a read Landlock refuses under deny_read is recorded.
	ReadsNotifiedWhyReason       = "reason"
	ReadsNotifiedWhyReasonOff    = "reason-off"    // reason.reads: off, or auto (ADR 0077's default)
	ReadsNotifiedWhyKernel       = "kernel"        // a root tier, whose kernel record carries a refused read
	ReadsNotifiedWhyRecordsOnly  = "records-only"  // a run that enforces nothing (tego watch, --observe)
	ReadsNotifiedWhyNoSupervisor = "no-supervisor" // no started supervisor answered the run's notifications
)

// FSReads is RunStartPayload.FSReads.
type FSReads struct {
	// Reads is FSReadsHeld or FSReadsDirect.
	Reads string `json:"reads"`
	// Why is one of the FSReadsWhy values: contract (fs.reads: held), nested (fs.reads: auto at tier landlock with a
	// deny_read target inside a write entry), contract-direct (fs.reads: direct), none-nested (auto, no such target),
	// kernel (auto at a root tier, whose kernel refuses such a target itself), records-only (a run that enforces
	// nothing).
	Why string `json:"why"`
	// Nested names, by rule, the deny_read targets inside write entries; absent when there is none.
	Nested []string `json:"nested,omitempty"`
}

// The values of FSReads.Reads.
const (
	FSReadsHeld   = "held"
	FSReadsDirect = "direct"
)

// The FSReadsWhy values of FSReads.Why.
const (
	FSReadsWhyContract    = "contract"        // fs.reads: held
	FSReadsWhyNested      = "nested"          // fs.reads: auto at tier landlock, a deny_read target inside a write entry
	FSReadsWhyDirect      = "contract-direct" // fs.reads: direct
	FSReadsWhyNoneNested  = "none-nested"     // fs.reads: auto at tier landlock, no target inside a write entry
	FSReadsWhyKernel      = "kernel"          // fs.reads: auto at a root tier, whose kernel refuses a nested target
	FSReadsWhyRecordsOnly = "records-only"    // a run that enforces nothing (tego watch, --observe)
)

// Deployment is run_start's reserved deployment block (MinorDeployment).
type Deployment struct {
	// ID is the deployment's id, dep_ and 26 base32-Crockford characters in lower case (DeploymentIDPattern).
	ID string `json:"id"`
	// Name is the deployment's name (DeploymentNamePattern).
	Name string `json:"name"`
	// Revision is the deployment revision the instance started from, 1 or more.
	Revision int64 `json:"revision"`
	// RevisionHash is that revision's lowercase hex sha256.
	RevisionHash string `json:"revision_hash"`
	// Instance is the instance's sequence number within the deployment, 1 or more.
	Instance int64 `json:"instance"`
	// Trigger is why the instance started (DeployTrigger*).
	Trigger string `json:"trigger"`
	// PreviousRun is the run id of the deployment's previous instance; absent for its first.
	PreviousRun string `json:"previous_run,omitempty"`
	// Change is what the revision changed from the one the previous instance ran, present only with trigger update.
	Change *DeploymentChange `json:"change,omitempty"`
}

// DeploymentChange is the rule change an update brought (Deployment.Change).
type DeploymentChange struct {
	// FromRevision is the revision the previous instance ran, 1 or more and not the new one.
	FromRevision int64 `json:"from_revision"`
	// Class is how the change moved the boundary (Change*).
	Class string `json:"class"`
}

// The values of Deployment.Trigger.
const (
	DeployTriggerStart        = "start"
	DeployTriggerRestart      = "restart"
	DeployTriggerCrashRestart = "crash-restart"
	DeployTriggerBoot         = "boot"
	DeployTriggerUpdate       = "update"
)

// The values of DeploymentChange.Class.
const (
	ChangeTighten = "tighten" // the new revision allows less
	ChangeWiden   = "widen"   // the new revision allows more
	ChangeNeutral = "neutral" // neither, or a change that moves no boundary
)

// SecretUse is one entry of the reserved run_start.secrets (MinorSecrets). A value is never in the record.
type SecretUse struct {
	// Name is the secret's name (SecretNamePattern).
	Name string `json:"name"`
	// Version is the secret's version, 1 or more.
	Version int64 `json:"version"`
	// Deliver is SecretDeliverEnv.
	Deliver string `json:"deliver"`
	// Env is the environment variable's name (EnvNamePattern).
	Env string `json:"env"`
	// Exposure is SecretExposureAgent.
	Exposure string `json:"exposure"`
}

// The values of SecretUse.Deliver and SecretUse.Exposure.
const (
	SecretDeliverEnv    = "env"
	SecretExposureAgent = "agent"
)

// VaultUse is run_start's reserved vault block (MinorSecrets).
type VaultUse struct {
	// Peer is one of VaultPeer*.
	Peer string `json:"peer"`
	// Memory is one of VaultMemory*.
	Memory string `json:"memory"`
}

// The values of VaultUse.
const (
	VaultPeerSameUID       = "same-uid"
	VaultPeerSudo          = "sudo"
	VaultMemoryMemfdSecret = "memfd-secret"
	VaultMemoryMlock       = "mlock"
)

// RedactionsKey is the payload key of a line's reserved redactions (MinorSecrets); LineRedactions decodes it.
const RedactionsKey = "redactions"

// LineRedactions is the redactions key of any line's payload: DecodePayload into it reads what was replaced.
type LineRedactions struct {
	Redactions []Redaction `json:"redactions,omitempty"`
}

// Redaction is one secret version replaced in a line, and how many times.
type Redaction struct {
	// Secret is the secret's name (SecretNamePattern).
	Secret string `json:"secret"`
	// Version is its version, 1 or more.
	Version int64 `json:"version"`
	// Count is how many replacements the line had, 1 or more.
	Count int64 `json:"count"`
}

// ShareUse is one entry of the reserved run_start.shares (MinorShares).
type ShareUse struct {
	// Name is the share's name (ShareNamePattern).
	Name string `json:"name"`
	// Path is the share's absolute, clean path.
	Path string `json:"path"`
	// Mode is one of ShareMode*.
	Mode string `json:"mode"`
}

// The values of ShareUse.Mode.
const (
	ShareModeRO  = "ro"
	ShareModeAsk = "ask"
	ShareModeRW  = "rw"
)

// ProfileRef is one profile a run's contract merged (RunStartPayload.Profiles).
type ProfileRef struct {
	// Name is the name extends gave the profile.
	Name string `json:"name"`
	// Source is where it was read: ProfileSourceBuiltin (a profile built into tego, under tego/) or ProfileSourceDir
	// (a file of the machine config's profiles directory).
	Source string `json:"source"`
	// SHA256 is the lowercase hex sha256 of the profile's bytes as read.
	SHA256 string `json:"sha256"`
}

// The values of ProfileRef.Source.
const (
	ProfileSourceBuiltin = "builtin"
	ProfileSourceDir     = "dir"
)

// HarnessStart is what run_start says of the run's harness provision (RunStartPayload.Harness).
type HarnessStart struct {
	// Name is the resolved harness: claude-code, codex, pi or generic (auto is resolved before the run starts).
	Name string `json:"name"`
	// Provisioned says the launcher made the provision: its files, its argv and environment additions.
	Provisioned bool `json:"provisioned"`
	// Why is, when Provisioned is false, the reason (HarnessWhy*); absent when it is true.
	Why string `json:"why,omitempty"`
	// Files are the paths of the files the launcher made for the harness, in the order made.
	Files []string `json:"files,omitempty"`
	// ReasonFile is the readable last-refusal.json the agent's TEGO_REASON names, absent when there is none.
	ReasonFile string `json:"reason_file,omitempty"`
	// StateDir is the run's hook-state directory, the one place in its runtime directory the agent may write
	// (fs.harness-state[<path>] in runtime_grants), absent when the provision was not made.
	StateDir string `json:"state_dir,omitempty"`
	// Hook is the hook the provision names, absent when it names none; written from MinorHarnessHook on.
	Hook *HarnessHook `json:"hook,omitempty"`
}

// HarnessHook is the hook a harness provision names (HarnessStart.Hook, ADR 0064).
type HarnessHook struct {
	// Argv is the hook's exact argv: the tego binary and every argument.
	Argv []string `json:"argv"`
	// Granted says the launcher granted the hook's exact argv on its own authority (runtime_grants
	// exec.harness-hook[<tego binary>]): an allow-list contract's run whose own exec rules did not admit it. False
	// when the contract's exec rules admitted the hook themselves, and for a provision that was dropped.
	Granted bool `json:"granted"`
}

// The values of HarnessStart.Why.
const (
	// HarnessWhyNoProvisioner is a harness this build has no provisioner for: the run is what it would be under
	// harness: none, and TEGO_REASON is the agent's one way to its refusals.
	HarnessWhyNoProvisioner = "no-provisioner"
	// HarnessWhyReasonUnavailable is a run with no usable runtime directory (no absolute XDG_RUNTIME_DIR, or a root
	// launcher): no file can be made where the agent reads and cannot write, so nothing is provisioned.
	HarnessWhyReasonUnavailable = "reason-unavailable"
	// HarnessWhyHookRefused is a provision whose hook the run's exec rules refuse: provisioned, it would add a
	// refused exec to every tool call, so the whole provision is dropped.
	HarnessWhyHookRefused = "hook-refused"
	// HarnessWhyHookNotGranted is a provision whose hook an allow-list contract's run cannot grant exactly (ADR 0064):
	// it names another program than the tego binary the launcher runs as, its binary is no ELF file the launcher can
	// resolve and read or has a set-id bit, or a bare exec.allow entry or an implicit grant keeps the binary's name
	// unconstrained, so a grant of the file would admit every argv. The whole provision is dropped. Below
	// MinorHarnessHook every allow-list contract's provision with a hook was dropped so.
	HarnessWhyHookNotGranted = "hook-not-granted"
	// HarnessWhyHookWritable is a provision whose hook's binary, or its ELF loader, lies at or below a write or ask
	// entry of an allow-list contract's run by a name the launcher sees, or has names it cannot see (more than one
	// link, or an unreadable mount table) (ADR 0064 D2): the agent could rewrite what the grant admits, so no grant is
	// made and the whole provision is dropped. Written from MinorHarnessHook on.
	HarnessWhyHookWritable = "harness-hook-writable"
)

// ContractSource is where a run's contract came from (RunStartPayload.ContractSource).
type ContractSource struct {
	// Learn is the compiled contract's own learn history, not an authenticated account of its edits.
	Learn *LearnNote `json:"learn,omitempty"`
	// Path is the contract file's absolute path.
	Path string `json:"path"`
	// Name is the agent name the file was resolved from, absent when the file was named by its path.
	Name string `json:"name,omitempty"`
	// Registry is the registry that resolved Name: "project" (the working directory's) or "user" (the machine
	// config's registry:). Absent when the file was named by its path.
	Registry string `json:"registry,omitempty"`
}

// AskReadRelax is one relaxed built-in deny_read entry (RunStartPayload.AskReadRelaxes): the fs.ask_read entry's rule,
// the built-in entry's path, and how: "replaces" (at its path) or "inside" (beneath it; the rest stays refused).
type AskReadRelax struct {
	Rule    string `json:"rule"`
	BuiltIn string `json:"builtin"`
	How     string `json:"how"`
}

// Stdio names the kind of each of a run's standard descriptors: one of the Stdio* kinds.
type Stdio struct {
	Stdin  string `json:"stdin"`
	Stdout string `json:"stdout"`
	Stderr string `json:"stderr"`
}

// The kinds a standard descriptor can be (RunStartPayload.Stdio).
const (
	StdioTTY     = "tty"     // a terminal
	StdioNull    = "null"    // /dev/null, which a stream the caller did not give becomes
	StdioChar    = "char"    // another character device
	StdioPipe    = "pipe"    // a pipe or FIFO
	StdioSocket  = "socket"  // a socket: a live channel to whatever holds the other end
	StdioFile    = "file"    // a regular file
	StdioDir     = "dir"     // a directory
	StdioOther   = "other"   // anything else (an anonymous inode, a block device)
	StdioUnknown = "unknown" // the descriptor could not be examined
)

// ExecPayload is the exec payload.
//
// Mechanism, DecisionPlane and PlaneReason are optional, additive within v1, and
// written on a line whose verdict the kernel decision plane gave (MechanismPlane).
type ExecPayload struct {
	Path          string   `json:"path"`
	Argv          []string `json:"argv"`
	Script        string   `json:"script,omitempty"` // the #! script path when a stage preceded
	Stage         string   `json:"stage,omitempty"`  // set only on a refusal
	ExecID        string   `json:"exec_id"`          // <run>/<pid>/<start-boot-ns>
	ParentExecID  string   `json:"parent_exec_id,omitempty"`
	Mechanism     string   `json:"mechanism,omitempty"`
	DecisionPlane string   `json:"decision_plane,omitempty"`
	PlaneReason   string   `json:"plane_reason,omitempty"`
	// SyscallRet is an actual negative kernel exec return, never a prediction.
	SyscallRet int64 `json:"syscall_ret,omitempty"`
	// AttemptPath preserves the attempted spelling when an opened interpreter
	// or loader supplies the outcome's Path. ArgvFrom identifies argv evidence.
	AttemptPath string `json:"attempt_path,omitempty"`
	ArgvFrom    string `json:"argv_from,omitempty"`
	Errno       int64  `json:"errno,omitempty"`
	By          string `json:"by,omitempty"`
	// The command-rule fields (ADR 0048 (8)), optional and additive at record_minor 7 (MinorExecCommands): the entry
	// that decided (command_rule, as compiled), its list (deny, ask, allow or unlisted), definite or ambiguous, the
	// interpretation that read it (name, image, argv0, identity, dashed, multicall, interpreter, shebang, closure, with
	// closure_of the allowed entry whose helper closure admitted it, or loader, the program a directly-invoked dynamic
	// loader runs in-process), where the decided argv came from
	// (copied_syscall; kernel_pinned and unproven arrive with P2's pins), and how many argv elements the decision
	// read (argv_read).
	CommandRule  string `json:"command_rule,omitempty"`
	CommandList  string `json:"command_list,omitempty"`
	CommandMatch string `json:"command_match,omitempty"`
	CommandVia   string `json:"command_via,omitempty"`
	ClosureOf    string `json:"closure_of,omitempty"`
	ArgvFacts    string `json:"argv_facts,omitempty"`
	ArgvRead     int    `json:"argv_read,omitempty"`
	// PinUnavailable marks an exec refused at a plane tier because the supervisor could not write the pin that holds
	// it to its decided facts (ADR 0048 (3) P2, (8)): rule exec.pin, reason exec-not-allowed. Additive within v1 at
	// record_minor 12 (MinorExecPins); absent elsewhere.
	PinUnavailable bool `json:"pin_unavailable,omitempty"`
	// The kill's fields (ADR 0048 (8), P2; record_minor 12): an exec the plane killed at sched_process_exec because its
	// mapped argument area was not the one its pin covers is refused rule exec.pin with its plane_reason, argv the
	// kernel's mapped vector, argv_decided the vector the decision read (the supervisor's copy), and signal SIGKILL.
	// kill_failed is bpf_send_signal's errno when the send failed; the launcher then killed the process through its
	// pidfd, late, and the line says detected_bypass: the program may have run some instructions first.
	ArgvDecided    []string `json:"argv_decided,omitempty"`
	Signal         string   `json:"signal,omitempty"`
	KillFailed     int64    `json:"kill_failed,omitempty"`
	DetectedBypass bool     `json:"detected_bypass,omitempty"`
	// DecisionLost (record_minor 41, MinorEveryLaunch) is on an exec line that says only what the exec's own result said:
	// the call failed with EACCES (syscall_ret -13), verdict observed, rule unmatched, and no decision record of it was
	// read (the line may carry the gate's own command_* fields and argv_facts copied_syscall, as an admitted exec's does). It
	// names the gaps (DecisionLostWhys) of the run that lost records which could have held this attempt's decision: a loss
	// whose time (GapPayload.LostWindows) overlaps the attempt's, from its first evidence to its failure, on the one ring
	// the run's records arrive on, and, for a fragment the recorder dropped, one of this process; a loss whose time is not
	// known counts for every attempt it could precede. Sorted, none twice. The line does not say whether the kernel
	// decision plane or another security module refused the exec, and it is no refusal: a start that failed with the same
	// errno away from every loss has no field. Absent elsewhere.
	DecisionLost []string `json:"decision_lost,omitempty"`
	// DecisionUnread (record_minor 41, a sibling of DecisionLost that a reader of the first revision-41 builds ignores) is on
	// the same line shape when a sample of the run's ring that the recorder could not decode (DecisionUnreadWhys) could have
	// been the decision: its time is bounded above by the moment it was read and not below. Same rules as DecisionLost, and
	// a line may carry both. Absent elsewhere.
	DecisionUnread []string `json:"decision_unread,omitempty"`
}

// The gaps an exec line's decision_lost may name (ExecPayload.DecisionLost): the two ways the recorder itself loses a
// decision record of an exec before it can join it to the exec's result. ringbuf-full is the kernel's own lost-sample counter
// for the run's ring, exec-fragment-overflow a decision fragment the recorder dropped for lack of room.
const (
	DecisionLostRingbufFull      = "ringbuf-full"
	DecisionLostFragmentOverflow = "exec-fragment-overflow"
)

// DecisionLostWhys is the closed set of DecisionLost values, in the order a line lists them.
var DecisionLostWhys = [...]string{DecisionLostFragmentOverflow, DecisionLostRingbufFull}

// DecisionUnreadMalformed is the one gap an exec line's decision_unread may name: a sample of the run's ring that the
// recorder could not decode. It is a sibling field, not a third DecisionLost value, because a reader that holds the closed
// set of DecisionLost refuses a value it does not list, and no reader may refuse a line for this.
const DecisionUnreadMalformed = "malformed-record"

// DecisionUnreadWhys is the closed set of DecisionUnread values.
var DecisionUnreadWhys = [...]string{DecisionUnreadMalformed}

// Values of ExecPayload.ArgvFacts (ADR 0048 (8)).
const (
	// ArgvFactsCopied: the decision read the supervisor's own copy of argv at the notification; the kernel copied
	// argv again after an allow.
	ArgvFactsCopied = "copied_syscall"
	// ArgvFactsKernelPinned: the decision read the supervisor's copy, and the plane held the exec to it: the kernel's
	// held sample for the exec's pin arrived (ADR 0048 (8), P2).
	ArgvFactsKernelPinned = "kernel_pinned"
	// ArgvFactsUnproven: the exec was pinned, but no held or kill sample of its pin arrived (a ring loss), or the
	// one that did names another pin than the decision wrote; the run has the gap exec-pin-unproven.
	ArgvFactsUnproven = "unproven"
)

// SignalKill is an exec line's signal when the plane killed it (ADR 0048 (8)).
const SignalKill = "SIGKILL"

// A line whose verdict the kernel decision plane gave (ADR 0024) carries, beside its
// closed-set reason, mechanism MechanismPlane, decision_plane the mode the plane ran in (DecisionPlaneLSM or
// DecisionPlaneFmodRet) and, on a refusal whose cause the closed set has no code for, plane_reason
// (PlaneReasonRefer, PlaneReasonDenyWriteAncestor, PlaneReasonIdentityMismatch; the line's reason is then
// rename-outside-contract, write-outside-contract or path-unresolved). A new reason code would not be additive: a
// v1 reader validates reason against the closed set (spec/reason/REASON-CHANNEL.md).
//
// MechanismCgroup (additive within v1, ADR 0018 PR 2) is a refused line whose refusal a tier-2 cgroup
// program made: cgroup/sock_create's refusal of an inet socket outside ADR 0018's allowlist, on a path the seccomp
// filter did not decide. It carries no decision_plane, since no plane decided it.
//
// MechanismLandlock (record_minor 23, MinorReasonReads, ADR 0077) is a refused read-denied line of a read open the
// supervisor was told of at tier landlock and continued, which the Landlock ruleset then refused (EACCES): the line is
// the supervisor's, written before the kernel answered, from the ruleset's own model of the path (decide.AdvisoryFS),
// as a refused write's line at tier 1 is. It carries no decision_plane.
const (
	MechanismPlane               = "plane"
	MechanismCgroup              = "cgroup"
	MechanismLandlock            = "landlock"
	DecisionPlaneLSM             = "lsm"
	DecisionPlaneFmodRet         = "fmod_ret"
	PlaneReasonRefer             = "refer"
	PlaneReasonDenyWriteAncestor = "deny-write-ancestor"
	PlaneReasonIdentityMismatch  = "identity-mismatch"
	// ADR 0048 (3) P2's exec pins: bprm_check's refusals (pin-missing, pin-mismatch, pin-unverifiable, exec-traced) and
	// sched_process_exec's kills (argv-changed, argv-unreadable, and pin-missing or pin-unverifiable with no pin to check).
	PlaneReasonPinMissing      = "pin-missing"
	PlaneReasonPinMismatch     = "pin-mismatch"
	PlaneReasonPinUnverifiable = "pin-unverifiable"
	PlaneReasonArgvChanged     = "argv-changed"
	PlaneReasonArgvUnreadable  = "argv-unreadable"
	PlaneReasonExecTraced      = "exec-traced"
)

// DecisionPlaneFanotify is run_start's decision_plane for a tier-2 run on the fanotify fallback (ADR 0021): no plane
// line carries it, since no plane decided.
const DecisionPlaneFanotify = "fanotify"

// FS operation values.
const (
	FSOpen     = "open"
	FSUnlink   = "unlink"
	FSRename   = "rename"
	FSMkdir    = "mkdir"
	FSSymlink  = "symlink"
	FSLink     = "link"
	FSTruncate = "truncate"
	FSChmod    = "chmod"
	// FSChown and FSXattr are the kernel decision plane's attribute refusals,
	// additive within v1: a chown of, and an xattr set or removal on, a file beneath a deny_write
	// target. The plane writes an ACL set or removal as FSChmod: it rewrites the file's permissions. The
	// supervisor writes them too, for a chown or an xattr set or removal an fs.write gate scores;
	// it names the syscall's family, so its ACL set is FSXattr, the attribute's name unread.
	FSChown = "chown"
	FSXattr = "xattr"
)

// FSPayload is the fs payload.
//
// Created, Errno, By and VerdictFrom are optional, additive within v1 (ADR 0016 step 2), and written
// by the tier-2 kernel record only: VerdictFrom says what the line's verdict is, FSVerdictChain for the return of
// the kernel's LSM chain read at fexit and FSVerdictModel for the tier model's prediction on a kernel whose record
// carries no return; By is FSByOther, with the Errno the chain returned, on an observed line whose refusal no
// Tego mechanism explains (another LSM's or a third-party listener's, never a reason from REASON-CHANNEL's set);
// Created marks an open that created its file. Mechanism, DecisionPlane and PlaneReason are optional, additive
// within v1: a refusal the kernel decision plane made (MechanismPlane).
type FSPayload struct {
	Op            string `json:"op"` // open|unlink|rename|mkdir|symlink|link|truncate|chmod|chown|xattr
	Path          string `json:"path"`
	Path2         string `json:"path2,omitempty"` // rename/link target, symlink target
	Flags         int    `json:"flags,omitempty"`
	Count         int    `json:"count,omitempty"` // aggregated reads
	Created       bool   `json:"created,omitempty"`
	Absent        bool   `json:"absent,omitempty"` // a read-only open the kernel decides: no file had the name when the supervisor looked, just before (MinorAskResolverPath)
	Errno         int    `json:"errno,omitempty"`
	By            string `json:"by,omitempty"`
	VerdictFrom   string `json:"verdict_from,omitempty"`
	Mechanism     string `json:"mechanism,omitempty"`
	DecisionPlane string `json:"decision_plane,omitempty"`
	PlaneReason   string `json:"plane_reason,omitempty"`
	// AlternateFor is, on the line of an open a person's alternate completed (authority human, verdict allow), the
	// path the agent asked for, which it did not get: Path is the file delivered in its place (ADR 0057 D1;
	// record_minor 9, written by an early build before it).
	AlternateFor string `json:"alternate_for,omitempty"`
}

// The values of FSPayload.VerdictFrom and FSPayload.By.
const (
	// FSVerdictChain: the verdict is the kernel LSM chain's return, read by an fexit program (ADR 0016 (3)).
	FSVerdictChain = "chain"
	// FSVerdictModel: the record carried no return, and the verdict is the tier model's prediction.
	FSVerdictModel = "model"
	// FSByOther: a refusal no Tego mechanism explains.
	FSByOther = "other"
)

// NetOpSend is the op of a net line for a UDP datagram the run sent (sendto, sendmsg, sendmmsg, or a kernel record's
// unconnected datagram), so a receipt counts it apart from the connect(2) of a UDP socket, which sends nothing (GAPS C172).
// A connect has no op. A ledger written before this has no op on either, and a reader reads such a line as a connection
// attempt of either kind, as it always did.
const NetOpSend = "send"

// What a refused TCP connect to this computer met where net.own_servers is on (ADR 0206), in NetPayload.What: a port the
// run does not listen on, where nothing was sent, or a connection that was made, did not end at a server of the run and was
// cut before the program's call returned.
const (
	WhatOutsidePort = "a port that a program outside this run listens on"
	WhatCut         = "a port that did not lead to a server of this run, so the connection was cut"
)

// NetPayload is the net payload.
type NetPayload struct {
	Op            string   `json:"op,omitempty"` // absent: a connect; send: a UDP datagram (NetOpSend); http_request: request policy
	Method        string   `json:"method,omitempty"`
	Path          string   `json:"path,omitempty"`           // validated escaped path; ledger redacts resource paths; no query
	HTTPAuthority string   `json:"http_authority,omitempty"` // fixed declared upstream, including TLS port
	Proto         string   `json:"proto"`                    // tcp|udp|unix|raw|http
	Dst           string   `json:"dst"`                      // ip:port or unix:<path>
	Bound         string   `json:"bound,omitempty"`          // a bind under rule own_servers: the ip:port the socket got, where that is not dst (MinorAskResolverPath)
	Host          string   `json:"host,omitempty"`
	Boundary      bool     `json:"boundary,omitempty"`
	Propagated    []string `json:"propagated,omitempty"`
	Mechanism     string   `json:"mechanism,omitempty"`
	DecisionPlane string   `json:"decision_plane,omitempty"`
	PlaneReason   string   `json:"plane_reason,omitempty"`
	// SyscallRet is the observed kernel return. Non-permission errors can coexist
	// with an allowed policy decision, as with supervisor-relayed IP operations.
	SyscallRet   int64  `json:"syscall_ret,omitempty"`
	SyscallErrno int    `json:"syscall_errno,omitempty"`
	VerdictFrom  string `json:"verdict_from,omitempty"` // plane|lsm-chain|unknown
	// What is, on a unix destination refused rule host-sockets (ADR 0070), what the well-known daemon socket it names
	// gives an agent that reaches it ("the Docker daemon, root-equivalent"); absent for a socket R19's list does not
	// name (record minor 16). On an IP destination refused rule unmatched or models.port[...], on a port a net.allow or
	// net.ask entry gives a host name, it says that the address is not one Tego's own lookups of those names returned, or
	// that Tego did not know it yet (2026-12-25); on a TCP connect to this computer under net.own_servers, that the port
	// is another program's or the connection was cut (WhatOutsidePort, WhatCut).
	What string `json:"what,omitempty"`
	// Credential is a reserved field: nothing here writes it. Never a value.
	Credential *CredentialUse `json:"credential,omitempty"`
	// Route is the route the request a credential line is about took, on an endpoint that declares routes (ADR 0127,
	// MinorModelRoutes).
	Route *RouteTaken `json:"route,omitempty"`
}

// CredentialUse names a credential an http_request line injected or refused: the entry's name and, when it was
// held, its version (from 1).
type CredentialUse struct {
	Name    string `json:"name"`
	Version int    `json:"version,omitempty"`
}

// MCPPayload is the mcp payload.
type MCPPayload struct {
	Name      string   `json:"name"`
	Command   []string `json:"command,omitempty"`
	Transport string   `json:"transport"` // stdio|http
	Tool      string   `json:"tool,omitempty"`
}

// SSLRequestPayload is the ssl_request payload. Headers is optional and holds only what the redaction stage
// lets through; credentials never reach disk.
type SSLRequestPayload struct {
	Endpoint     string            `json:"endpoint"`
	Method       string            `json:"method"`
	Path         string            `json:"path"`
	Host         string            `json:"host"`
	RequestID    string            `json:"request_id,omitempty"`
	Blob         string            `json:"blob,omitempty"` // sha256 of the body, naming the blob holding it whole unless Truncated is set
	Size         int               `json:"size"`
	TraceID      string            `json:"trace_id,omitempty"`
	SpanID       string            `json:"span_id,omitempty"`
	ParentSpanID string            `json:"parent_span_id,omitempty"`
	RetryOf      string            `json:"retry_of,omitempty"`
	Headers      map[string]string `json:"headers,omitempty"`
	// BodySHA256, Frame and Messages are set together, and Blob is then unset, when the body was stored
	// by its conversation's elements rather than whole. No blob holds such a
	// body whole, and Blob keeps its v1 meaning, the name of the one that does, so the body's sha256 is
	// BodySHA256; Frame is the blob that rebuilds the body, and Messages is the last link of the chain of
	// its conversation array's element groups, which requests whose histories begin the same way share up
	// to the last group before they part. Optional within v1: a reader that predates them sees a body that
	// was not stored, never a Blob naming a file that does not exist.
	BodySHA256 string `json:"body_sha256,omitempty"`
	Frame      string `json:"frame,omitempty"`
	Messages   string `json:"messages,omitempty"`
	// Truncated is set when Blob holds only the prefix of a body the capture cut (R6's kernel cap,
	// MaxBody, or on the forwarder any cut of capture-derive R15), whose length on the wire is WireSize.
	// Optional within v1: a reader that predates it sees a smaller body, as before.
	Truncated bool `json:"truncated,omitempty"`
	WireSize  int  `json:"wire_size,omitempty"`
	// Route is the route the forwarder sent the request by, on every request of a models[] endpoint that declares
	// routes (ADR 0127, MinorModelRoutes); absent otherwise.
	Route *RouteTaken `json:"route,omitempty"`
	// Side marks an exchange on a declared model host that is not a model turn: telemetry, token counting, a model
	// listing, a health check (the parser's silent paths). It opens no step (record_minor 29).
	Side bool `json:"side,omitempty"`
	// ToolResults are the tool_use ids whose results the request's last message reports, in wire order: nil when
	// derive did not read the request (no parser reads its path, its body was cut, coded or unreadable), an empty
	// list when it read it and found none. A model request closes the tool windows it names, or leaves every window
	// of the run of unknown state when it was not read (record_minor 29).
	ToolResults *[]string `json:"tool_results,omitempty"`
}

// Usage is the token accounting of one model response.
type Usage struct {
	Input      int `json:"input"`
	Output     int `json:"output"`
	CacheRead  int `json:"cache_read"`
	CacheWrite int `json:"cache_write"`
	// OutputBound says Output is not what the model reported but the maximum the request states: an answer
	// that ended without its output count is charged the most it could have spent (ADR 0036, ADR 0037). For
	// an OpenAI-style stream it is the bytes the answer delivered where those pass that maximum.
	// Optional within v1; absent means Output is the reported count.
	OutputBound bool `json:"output_bound,omitempty"`
	// InputBound says Input is not what the model reported but the length of the request body in bytes, which is
	// no less than its count of text tokens: an answer that ended without stating any usage (ADR 0037). Optional
	// within v1; absent means Input is the reported count.
	InputBound bool `json:"input_bound,omitempty"`
	// CacheWrite1h is the part of CacheWrite written with the 1-hour cache lifetime, which the upstream bills
	// at its own rate (the Messages API's usage.cache_creation.ephemeral_1h_input_tokens); the rest of
	// CacheWrite is the 5-minute kind. Optional within v1; absent means
	// none, or a ledger that predates the field.
	CacheWrite1h int `json:"cache_write_1h,omitempty"`
	// ServerTool counts the server-side tool requests the upstream billed per request, keyed by the name the
	// response reported them under (the Messages API's usage.server_tool_use, e.g. "web_search_requests"). Only
	// positive counts are kept. Optional within v1.
	ServerTool map[string]int `json:"server_tool,omitempty"`
	// Modified says the response was billed under a modifier the token counters do not show: a speed,
	// service_tier or inference_geo other than the plain one, or extra iterations (compaction, a refusal
	// fallback) the top-level counts leave out. A price table cannot price it, so a cost budget charges it at
	// its upper bound. Optional within v1; absent means none.
	Modified bool `json:"modified,omitempty"`
}

// SSLResponsePayload is the ssl_response payload.
type SSLResponsePayload struct {
	// RequestSeq is the seq of this exchange's ssl_request line, which the pipeline fills in from the pair
	// token both lines carry (Event.Pair). It is omitted when that line is not known to have been written
	// (the queue dropped it), rather than naming seq 0, which is run_start.
	RequestSeq      *uint64           `json:"request_seq,omitempty"`
	Status          int               `json:"status"`
	Model           string            `json:"model,omitempty"`
	ResponseID      string            `json:"response_id,omitempty"`
	StopReason      string            `json:"stop_reason,omitempty"`
	Usage           *Usage            `json:"usage,omitempty"`
	LatencyMS       int64             `json:"latency_ms"`
	RequestID       string            `json:"request_id,omitempty"`
	ContentEncoding string            `json:"content_encoding,omitempty"`
	ParserVersion   string            `json:"parser_version"`
	Blob            string            `json:"blob,omitempty"`
	Headers         map[string]string `json:"headers,omitempty"`
	// Truncated and WireSize mean what they mean on SSLRequestPayload: Blob is a cut body's prefix.
	Truncated bool `json:"truncated,omitempty"`
	WireSize  int  `json:"wire_size,omitempty"`
}

// DecisionPayload is the decision payload.
type DecisionPayload struct {
	Step      int    `json:"step"`
	ToolUseID string `json:"tool_use_id,omitempty"`
	Tool      string `json:"tool,omitempty"`
	Name      string `json:"name,omitempty"`
	InputHash string `json:"input_hash,omitempty"`
	Text      bool   `json:"text"`
	Unparsed  bool   `json:"unparsed"`
	Why       string `json:"why,omitempty"` // encoding|schema|h2
}

// Gap what values.
const (
	GapCapture = "capture"
	GapRecord  = "record"
	GapEnforce = "enforce"
	// GapLimits is a limit the contract asked for that the run's cgroup cannot hold as asked (added within v1):
	// why=memory-swap-uncapped for a memory cap on a kernel that accounts no swap to cgroups while
	// swap is on.
	GapLimits = "limits"
)

// GapLauncherLost is the why of the gap what=record every orphaned run carries just before its run_end:
// the process that held the run's record died, so its last lines may be missing. Lines are
// not fsynced before Close and the event queue is the launcher's memory, so how many, if any, is unknown and the
// line has no count.
const GapLauncherLost = "launcher-lost"

// GapOwnStateModeRestored is the why of the gap what=record a run writes for each of tego's own files and directories
// whose owner's rights it found taken and gave back ("Modes taken from the owner"), binary naming
// its path. No Landlock ABI has a chmod right, so an agent can change the mode of the files its user owns; their
// contents and the record are unchanged by it, so the line loses no event and has no count.
const GapOwnStateModeRestored = "own-state-mode-restored"

// GapReasonUnavailable is the why of the gap what=record a run writes once, right after run_start, when it has a harness
// (any but none) and no reason file to give its agent: a root launcher makes no runtime directory, and a machine with no
// usable one has none either. The agent has no TEGO_REASON and learns why a call was refused only from the error it got;
// the refusals themselves are lines of the record as ever, so the line loses no event and has no count.
const GapReasonUnavailable = "reason-unavailable"

// GapUnprivilegedTier is the why of the gap what=record a run writes once, right after run_start, when the reads that
// record promises as individual lines (every read of a deny_read or fs.watch path) cannot reach it: tier landlock, or an
// observe run, under a record mode other than full (SEMANTICS section 7). It is the tier's declared blind spot, not a
// loss in this run: the reads of those paths are not lines, whether allowed or refused, and a refused one is not
// counted in the refusal total; every other kind of line is recorded as the record mode keeps it. It has no count and
// no binary. Every reader still takes it as a gap (a reader that cannot tell it apart reads it as one that may have lost
// actions); the person-facing summaries word it apart (internal/check/gaps, TierBlind).
const GapUnprivilegedTier = "unprivileged-tier"

// The why of a gap what=enforce the kernel decision plane's counters give at run end (ADR 0025
// (4)): one line per counter of the run's slot that is not zero, count the number of refusals the plane made for that
// cause, decision_plane the mode. Every one is a refusal already made (fail closed); the line says the plane met a
// state it could not decide on its rows. GapPlaneCountersUnread is the slot that could not be read at run end, with no
// count, so a missing reading is never read as none.
const (
	GapPlaneMismatch       = "plane-identity-mismatch"
	GapPlaneUnresolved     = "plane-path-unresolved"
	GapPlaneBound          = "plane-walk-bound"
	GapPlaneNoRows         = "plane-no-rows"
	GapPlaneCountersUnread = "plane-counters-unread"
)

// The why of a gap what=enforce a root-tier run writes after its last task is gone when the kernel skipped a program
// its rules rely on while it lived (ADR 0148, GAPS C53): count the skips the programs' counters gained between the
// reading before the agent was released and the last one. The programs are the build's and run for every run of it
// and every task that reaches their hooks, so a count may be another run's or an ungoverned task's; it says a rule may
// not have held for this run, never that it did not. GapDecidingSkip counts the programs that decide (the plane's
// hooks, its exec pin check) or clear decision state (the listener cleanup), GapTrackingSkip the one that adds the
// run's child cgroups to the run set. GapSkipCounterUnavailable, with no count, is a reading that failed, so a reading
// never had is never read as none. An adoption, which reports while it lives, closes such an outage with
// GapSkipCounterRestored, count the readings that failed, once its counters can be read again; the skips of the outage
// are in the next deciding or tracking line, since the counters only grow. No field is added: absent, the run met no
// skip, or was written by a build without these counters.
const (
	GapDecidingSkip           = "bpf-decision-skip/shared-build"
	GapTrackingSkip           = "bpf-tracking-skip/shared-build"
	GapSkipCounterUnavailable = "bpf-skip-counter-unavailable"
	GapSkipCounterRestored    = "bpf-skip-counter-restored"
)

// GapPayload is the gap payload.
type GapPayload struct {
	What   string `json:"what"` // capture|record|enforce|limits
	Why    string `json:"why"`
	Binary string `json:"binary,omitempty"`
	Count  int    `json:"count,omitempty"`
	// DecisionPlane is the plane's mode on a gap its counters gave (GapPlane*). Additive within v1.
	DecisionPlane string `json:"decision_plane,omitempty"`
	// LiveBlock is the live block a why live-block-added or live-block-removed line records (MinorLiveBlock); absent
	// from every other gap.
	LiveBlock *LiveBlockChange `json:"live_block,omitempty"`
	// LiveControl is the pause or resume a why run-paused, run-resumed, pause-failed or resume-failed line records
	// (MinorLiveControl); absent from every other gap.
	LiveControl *LiveControlChange `json:"live_control,omitempty"`
	// MCPTool is the live MCP tool switch a why mcp-tool-changed line records (MinorCredentialsAndMCPTools); absent
	// from every other gap.
	MCPTool *MCPToolChange `json:"mcp_tool,omitempty"`
	// ModelRoute is the route change a why model-route-changed line records (MinorModelRoutes); absent from every
	// other gap.
	ModelRoute *ModelRouteChange `json:"model_route,omitempty"`
	// LostWindows (record_minor 41, additive) is on a gap what=record why ringbuf-full, exec-fragment-overflow or
	// malformed-record: when the records it counts could have been lost, one window per stretch of time the recorder
	// could place them in, sorted by the start, at most MaxLostWindows. An exec line's decision_lost and decision_unread are
	// decided against them. Absent from every other gap, and from a gap of a recorder that did not write it.
	// A pointer, as the other optional blocks of a gap are, so GapPayload stays comparable.
	LostWindows *[]LostWindow `json:"lost_windows,omitempty"`
	// Standing is the block of a why standing-carried, standing-not-carried or standing-forgotten line (MinorAskResolverPath);
	// absent from every other gap.
	Standing *StandingChange `json:"standing,omitempty"`
}

// MaxLostWindows bounds GapPayload.LostWindows. A recorder that would exceed it joins the two nearest windows into one that
// spans both, so a line only ever says a loss may have happened over a longer time.
const MaxLostWindows = 32

// LostWindow is a stretch of time (CLOCK_MONOTONIC nanoseconds, the clock of every line's mono_ns) in which Count records of
// a gap were lost. The loss is somewhere in it and nowhere outside: a recorder that cannot bound a side leaves it out, and
// the window then reaches back to the start of the run (from_mono_ns) or forward to its end (to_mono_ns). PID and StartNS
// are on a window of dropped records of one process (exec-fragment-overflow, or malformed-record for an image open the
// kernel gave no return for): the process (its id and start time) whose record was lost, and the window is then the
// moment of that record.
type LostWindow struct {
	FromMonoNS uint64 `json:"from_mono_ns,omitempty"`
	ToMonoNS   uint64 `json:"to_mono_ns,omitempty"`
	Count      int    `json:"count"`
	PID        int    `json:"pid,omitempty"`
	StartNS    uint64 `json:"start_ns,omitempty"`
}

// GapMCPToolChanged is the why of a gap what=enforce the MCP relay writes for each live tool switch it put in force
// (ADR 0126 §4).
const GapMCPToolChanged = "mcp-tool-changed"

// The decisions of a live MCP tool switch (MCPToolChange.Decision): reset drops the switch, and the contract's rule
// decides again.
const (
	MCPToolAllow = "allow"
	MCPToolAsk   = "ask"
	MCPToolDeny  = "deny"
	MCPToolReset = "reset"
)

// MCPToolChange is one live switch of an MCP tool, as the run's overlay recorded it: the server and tool, the decision
// (allow, ask, deny or reset), who made it ("uid:<uid> pid:<pid> <via>"), its serial in the overlay (from 1) and when.
type MCPToolChange struct {
	Server   string    `json:"server"`
	Tool     string    `json:"tool"`
	Decision string    `json:"decision"`
	By       string    `json:"by"`
	Serial   uint64    `json:"serial"`
	At       time.Time `json:"at"`
}

// The why of a gap what=enforce about a run's live blocks (MinorLiveBlock, internal/liveblock): one line per add and
// per remove, in the order they were made, one per overlay state the launcher could not read (the blocks it read
// last stay in force), and one counting changes whose lines were lost.
const (
	GapLiveBlockAdded      = "live-block-added"
	GapLiveBlockRemoved    = "live-block-removed"
	GapLiveBlockUnreadable = "live-block-unreadable"
	// GapLiveBlockLost counts, in count, changes the overlay no longer held when the launcher read it (it keeps the
	// newest 256): their blocks are in force or not as the overlay says, but their own lines are missing.
	GapLiveBlockLost = "live-block-lost"
	// GapLiveBlockPartial is one line, written beside a live-block-added line of a path, read or write block, when the
	// mount table could not list every other name of the blocked file: the block applies to the file's own name and
	// to every other name the table did list, and no more. binary is the block's value and, after a colon and a space,
	// the reason the table could not list them all (never a silent partial block, ADR 0011).
	GapLiveBlockPartial = "live-block-partial"
	// GapLiveUnblockHeld is one line per hold (an unblock's time limit, why and from when), written after that unblock's
	// live-block-removed line, when the kernel keeps refusing more of the block's objects than the unblock lifts
	// until its time ends: another block shares them (in force, or back sooner), or the launcher cannot give the
	// kernel the instant. binary is the block's value, what the kernel keeps refusing and on how many of the block's
	// objects (or on every file of the run), from when when that is later than the line, until when, and why. No record revision bump: it is a gap why like GapLiveBlockPartial, and a reader that
	// does not know it reads it as a gap (never as a live_block change).
	GapLiveUnblockHeld = "live-unblock-held"
	// GapLiveUnblockHeldEnded is one line for a hold a live-unblock-held line said, when it ends before its time limit
	// does (the block that shared the object is removed, or the class is no longer refused whole): binary is the line's text
	// with "no longer keeps refusing" and "before" for "keeps refusing" and "until", for the classes released, so a reader
	// pairs the two. No record revision bump, as for the line it ends.
	GapLiveUnblockHeldEnded = "live-unblock-held-ended"
)

// The ops of a live change: a live block's add and remove (LiveBlockChange.Op), and a pause's and a resume's
// (LiveControlChange.Op, MinorLiveControl).
const (
	LiveOpAdd    = "add"
	LiveOpRemove = "remove"
	LiveOpPause  = "pause"
	LiveOpResume = "resume"
	// LiveOpExpire is a time limit that ended (MinorLiveModes): a block's, an unblock's or a lift's.
	LiveOpExpire = "expire"
	// LiveOpLift is a lift or a grant of an Adjustable run's fence entry (MinorLiveModes).
	LiveOpLift = "lift"
	// LiveOpRestore is a fence entry refused again (MinorLiveModes).
	LiveOpRestore = "restore"
)

// The why of a gap what=enforce about a time limit or an Adjustable run's fence (MinorLiveModes, ADR 0125), each
// written by the launcher from what took effect, never from the writer's change list. The first two carry a
// live.block[...] rule, the rest live.fence[<kind>:<value>] with kind read, net or exec.
const (
	// GapLiveBlockExpired is a block whose until passed: it refuses nothing from then on. Op expire, with until.
	GapLiveBlockExpired = "live-block-expired"
	// GapLiveUnblockExpired is an unblock whose until passed: its block refuses again. Op expire, with until.
	GapLiveUnblockExpired = "live-unblock-expired"
	// GapLiveRuleLifted is a fence entry the launcher allowed (a lift or a grant). Op lift, with until when it ends.
	GapLiveRuleLifted = "live-rule-lifted"
	// GapLiveRuleRestored is a lifted fence entry the launcher refuses again. Op restore.
	GapLiveRuleRestored = "live-rule-restored"
	// GapLiveLiftExpired is a lift whose until passed: the fence entry is refused again. Op expire, with until.
	GapLiveLiftExpired = "live-lift-expired"
	// GapLiveLiftRefused is a lift the launcher did not apply; refused says why (LiveRefused values). Op lift.
	GapLiveLiftRefused = "live-lift-refused"
)

// The values of LiveBlockChange.Refused on a live-lift-refused line.
const (
	// LiveRefusedMAC: the lift's MAC did not check under the run's key, or the launcher had already been handed it
	// (a replay).
	LiveRefusedMAC = "mac"
	// LiveRefusedOutsideFence: the entry is not in the run's fence.
	LiveRefusedOutsideFence = "outside-fence"
	// LiveRefusedLocked: the run is Locked, or its launcher holds no fence.
	LiveRefusedLocked = "locked"
	// LiveRefusedUntil: the lift's limit had already passed when the launcher read it.
	LiveRefusedUntil = "until"
)

// The kinds of a live block (LiveBlockChange.Kind, and the <kind> of a live.block[<kind>:<value>] rule): exec (a
// program), net (a destination) and path (every operation under a path) from MinorLiveBlock; read (the read opens
// under a path) and write (every modification under it: write opens, creates, unlinks, renames at either end, mkdir,
// links and symlinks) from MinorLiveControl.
const (
	LiveKindExec  = "exec"
	LiveKindNet   = "net"
	LiveKindPath  = "path"
	LiveKindRead  = "read"
	LiveKindWrite = "write"
)

// The why of a gap what=enforce about a person's pause or resume of a running run (MinorLiveControl,
// internal/liveblock): one line per change, in serial order, each written once the launcher applied it to the run's
// cgroup or failed to. A run is paused from its run-paused or resume-failed line until a later run-resumed line or
// its run_end.
const (
	// GapRunPaused is a pause the launcher put in force: the run's cgroup was frozen (or already was).
	GapRunPaused = "run-paused"
	// GapRunResumed is a resume the launcher put in force: the run's cgroup was thawed (or was not frozen).
	GapRunResumed = "run-resumed"
	// GapPauseFailed is a pause the launcher could not put in force: the run was not frozen and kept running.
	GapPauseFailed = "pause-failed"
	// GapResumeFailed is a resume the launcher could not put in force: the run stays frozen until it is resumed again
	// or stopped.
	GapResumeFailed = "resume-failed"
)

// LiveControlChange is one pause or resume of a running run, as the overlay's writer recorded it: op pause or resume,
// who made it ("uid:<uid> pid:<pid> <via>", via cli or dashboard, as LiveBlockChange.By), the change's serial in the
// overlay (from 1, one sequence with the live blocks' changes) and when it was made. The line's own ts is when the
// launcher applied it.
type LiveControlChange struct {
	Op     string    `json:"op"`
	By     string    `json:"by"`
	Serial uint64    `json:"serial"`
	At     time.Time `json:"at"`
}

// LiveBlockChange is one add or remove of a live block, as the overlay's writer recorded it: op add or remove, the
// block's kind (exec, net or path; read or write from MinorLiveControl) and normalized value, the rule a refusal under it carries
// (live.block[<kind>:<value>]), who made the change ("uid:<uid> pid:<pid> <via>", via cli or dashboard), the change's
// serial in the overlay (from 1, one per change) and when it was made. The line's own ts is when the launcher put it
// in force.
//
// From MinorLiveModes it also records a time limit's end (op expire), and a lift and a restore of an Adjustable run's
// fence entry (op lift or restore, rule live.fence[...]).
type LiveBlockChange struct {
	Op     string    `json:"op"`
	Kind   string    `json:"kind"`
	Value  string    `json:"value"`
	Rule   string    `json:"rule"`
	By     string    `json:"by"`
	Serial uint64    `json:"serial"`
	At     time.Time `json:"at"`
	// Until is the change's time limit (MinorLiveModes): on an add, a remove or a lift, when it ends; on an expire
	// line, the instant that passed. Absent, the change had none.
	Until time.Time `json:"until,omitzero"`
	// Refused is why the launcher did not apply a lift (MinorLiveModes): one of the LiveRefused values, on a
	// live-lift-refused line only.
	Refused string `json:"refused,omitempty"`
	// Addrs are the addresses a live or restored net block by name was enforced on when its line was written
	// (MinorEveryLaunch, ADR 0157): every address the lookups of its name had answered and the Set refused it by, as
	// enforced (unmapped, an IPv6 zone kept), sorted, at most MaxLiveBlockAddrs. AddrsMore counts the ones past the
	// cap, so a list with more is not the whole set. A block by address has neither. Absent on a name block whose
	// lookup answered none, and below the revision. A name's later lookups may add addresses the line does not name.
	Addrs     []string `json:"addrs,omitempty"`
	AddrsMore int      `json:"addrs_more,omitempty"`
	// Note is the text the person who lifted a fence entry gave with the lift (MinorEveryLaunch, ADR 0125):
	// on a live-rule-lifted line only, at most MaxLiveNote bytes of printable text, signed inside the
	// lift's MAC so the launcher writes exactly what its writer signed. It is shown and never interpreted. It is not
	// Reason, which on a line is the closed reason set. Absent when the lift had none, and below the revision.
	Note string `json:"note,omitempty"`
}

// MaxLiveNote bounds LiveBlockChange.Note in bytes.
const MaxLiveNote = 200

// MaxLiveBlockAddrs bounds LiveBlockChange.Addrs: a line names this many addresses of a block by name and counts the
// rest in AddrsMore.
const MaxLiveBlockAddrs = 32

// Limit which values.
const (
	LimitTokens     = "tokens"
	LimitCostUSD    = "cost_usd"
	LimitWall       = "wall"
	LimitStallAfter = "stall_after"
	LimitRepeats    = "repeats"
	// LimitLedgerBytes is the run's events.jsonl and blobs together (blobs counted by later builds, at the same minor)
	// reaching the machine's record.max_run_bytes (MinorLedgerCap). Its limit line carries no reason: the closed
	// reason set (spec/reason/REASON-CHANNEL.md) has no code for it.
	LimitLedgerBytes = "ledger_bytes"
)

// LimitPayload is the limit payload.
type LimitPayload struct {
	Which   string  `json:"which"` // tokens|cost_usd|wall|stall_after|repeats|ledger_bytes
	Value   float64 `json:"value"`
	Ceiling float64 `json:"ceiling"`
}

// RefusedPayload is the refused payload; it mirrors the refused action and is also the shape of last-refusal.json.
// Its reason and rule are the line's shared common fields (record.IsSharedField): MarshalLine lifts them onto
// the Event and Decode mirrors them back, so the line carries each once.
type RefusedPayload struct {
	Op     string `json:"op"`
	Target string `json:"target"`
	Reason Reason `json:"reason"`
	Rule   string `json:"rule"`
	// Mechanism and DecisionPlane are optional, additive within v1: a refusal the
	// kernel decision plane made (MechanismPlane), such as a socket its socket_create refused, or, with no
	// DecisionPlane, one cgroup/sock_create made (MechanismCgroup).
	Mechanism     string `json:"mechanism,omitempty"`
	DecisionPlane string `json:"decision_plane,omitempty"`
	// CommandRule and CommandMatch name an exec command rule's refusal (ADR 0048 (8)), optional at record_minor 7.
	CommandRule  string `json:"command_rule,omitempty"`
	CommandMatch string `json:"command_match,omitempty"`
	// What is the refused net line's, for an IP destination (NetPayload); optional.
	What string `json:"what,omitempty"`
}

// ExecRules are the exec command rules' counters of a run (ADR 0048 (8)): execs a command rule refused, those refused
// on an ambiguous match, and those refused by the reserved exec.ask list. Optional at record_minor 7; absent for a run
// without command rules.
type ExecRules struct {
	Refused   int64 `json:"refused"`
	Ambiguous int64 `json:"ambiguous"`
	Asked     int64 `json:"asked"`
	// Killed, KillFailed and PinRefused are a pinned run's (ADR 0048 (8), P2; record_minor 12, absent when zero): the
	// execs the plane killed at sched_process_exec, those of them whose kill the kernel could not send (the launcher's
	// pidfd kill followed), and those refused for their pin (bprm_check's pin refusals and pin_unavailable).
	Killed     int64 `json:"killed,omitempty"`
	KillFailed int64 `json:"kill_failed,omitempty"`
	PinRefused int64 `json:"pin_refused,omitempty"`
}

// Run end reason values.
const (
	RunEndExit       = "exit"
	RunEndSignal     = "signal"
	RunEndStopped    = "stopped"
	RunEndOOM        = "oom"
	RunEndPids       = "pids"
	RunEndLimit      = "limit"
	RunEndExecFailed = "exec-failed"
	RunEndOrphaned   = "orphaned"
	RunEndError      = "error"
)

// Supervisor is the run_end counter block: what the seccomp user-notification loop did over the run.
// Anomalies counts notifications held longer than the loop's soft ceiling, which is how a run that paid an
// unexpected supervisor cost shows up in measure instead of only in a benchmark.
type Supervisor struct {
	Notifications int64 `json:"notifications"`
	HeldMS        int64 `json:"held_ms"`
	Anomalies     int64 `json:"anomalies,omitempty"`
	// Orphaned counts syscalls the loop performed on the agent's behalf whose notification the agent
	// abandoned before the answer arrived: each is a side effect the kernel is
	// about to repeat when it restarts the call. Under record: summary or full each also has its own net line
	// with result_unknown and this is their total; under record: off no allowed net line is written, so this
	// total is the only trace of them in the record.
	Orphaned int64 `json:"orphaned,omitempty"`
	// Starved counts the times a parked relay could not be backfilled because every standby worker was
	// already in use: each left the loop answering the agent's other syscalls with one worker fewer until
	// that relay returned. Nothing else in the ledger records it.
	Starved int64 `json:"starved,omitempty"`
	// OrderLost counts the notifications whose lines were written without waiting for the previous notification of
	// the same thread, because it was still writing after the supervisor's one-second bound:
	// each such line may precede, along seq, a line of an earlier syscall of its thread. Additive at
	// record_minor 11 (MinorRuntimeGrants); absent when zero, and in a ledger written before the field.
	OrderLost int64 `json:"order_lost,omitempty"`
	// ExecRules counts what the exec command rules refused (ADR 0048 (8)); nil for a run without command rules.
	ExecRules *ExecRules `json:"exec_rules,omitempty"`
	// ExecMissing counts the execs whose pathname named nothing (ENOENT or ENOTDIR on the walk the loop made as the
	// task's lookup would), which the loop answered with that errno and wrote no exec line for, at every record level:
	// nothing was named, decided or run (a PATH search's misses, mostly). Optional at record_minor 8
	// (MinorExecMissing); absent at that revision or later, there were none.
	ExecMissing int64 `json:"exec_missing,omitempty"`
}

// RunEndPayload is the run_end payload. Reason is the line's shared `reason` key (record.IsSharedField) in the
// run_end domain (RunEndReasons), not a refusal code. Head is a P1 nested child's parent-head report, absent in
// P0 (R13); the head anchored in chain.log is the run_end line's own id, written by the ledger.
type RunEndPayload struct {
	Reason     string     `json:"reason"` // exit|signal|stopped|oom|pids|limit|exec-failed|orphaned|error
	ExitCode   int        `json:"exit_code,omitempty"`
	Signal     int        `json:"signal,omitempty"`
	Escalated  bool       `json:"escalated,omitempty"`
	Detail     string     `json:"detail,omitempty"`
	Supervisor Supervisor `json:"supervisor"`
	Head       string     `json:"head,omitempty"`
	// Resources is what the run's cgroup reported it used, read once before the cgroup was removed; nil when
	// no file could be read (a run that never had a cgroup, or an older binary's line). Additive and
	// optional within v1 (docs/VERSIONING.md §2).
	Resources *Resources `json:"resources,omitempty"`
	// Network is the backend's final atomic network snapshot, before detaching
	// its maps. Absent measurements are unknown; admitted packet bytes include
	// headers and retransmissions and are not application payload bytes.
	Network *backend.NetworkCounters `json:"network,omitempty"`
	// StoppedBy is reserved (MinorStoppedBy): nothing in this tree writes it. It holds a reference matching
	// StoppedByPattern, on a run_end whose reason is stopped.
	StoppedBy string `json:"stopped_by,omitempty"`
	// Standing is what stood at the end of a run whose contract sets ask.remember (MinorAskResolverPath): the
	// agent's next run reads it back, proved by this line's digest in chain.log. Absent from every run that did not set
	// the key, and from one under the root-only approval floor or run by root.
	Standing *StandingSummary `json:"standing,omitempty"`
}

// Resources is run_end's resource line, read from the run's cgroup v2 control files. A key is present
// exactly when its file and key existed on the run's kernel and controllers, so an absent key is unknown,
// never zero (docs/VERSIONING.md §2): memory_peak needs Linux 5.19 and the memory controller, pids_peak a
// kernel with pids.peak and the pids controller, the cpu_*throttled* keys the cpu controller, and
// memory_events the memory controller; cpu_usage_usec, cpu_user_usec and cpu_system_usec are on every
// cgroup v2 kernel. Every value is the kernel's own, cumulative over the run's whole cgroup subtree.
type Resources struct {
	// MemoryPeak is memory.peak: the most memory the run was ever charged at once, in bytes.
	MemoryPeak *uint64 `json:"memory_peak,omitempty"`
	// PidsPeak is pids.peak: the most tasks the run ever held at once.
	PidsPeak *uint64 `json:"pids_peak,omitempty"`
	// CPUUsageUsec, CPUUserUsec and CPUSystemUsec are cpu.stat's usage_usec, user_usec and system_usec.
	CPUUsageUsec  *uint64 `json:"cpu_usage_usec,omitempty"`
	CPUUserUsec   *uint64 `json:"cpu_user_usec,omitempty"`
	CPUSystemUsec *uint64 `json:"cpu_system_usec,omitempty"`
	// CPUNrThrottled and CPUThrottledUsec are cpu.stat's nr_throttled and throttled_usec: how often and for
	// how long cpu.max held the run back.
	CPUNrThrottled   *uint64 `json:"cpu_nr_throttled,omitempty"`
	CPUThrottledUsec *uint64 `json:"cpu_throttled_usec,omitempty"`
	// MemoryEvents is memory.events' high, max, oom and oom_kill counters; nil when the file was absent.
	MemoryEvents *MemoryEvents `json:"memory_events,omitempty"`
}

// MemoryEvents is the part of memory.events a run_end line carries. Each key is present when the file had it.
type MemoryEvents struct {
	High    *uint64 `json:"high,omitempty"`
	Max     *uint64 `json:"max,omitempty"`
	OOM     *uint64 `json:"oom,omitempty"`
	OOMKill *uint64 `json:"oom_kill,omitempty"`
}

// AskPayload is the coordination request payload. The README names the
// ask's own identifier `id`, which is the line's chain id on every event, so the wire key is `ask_id`, the same
// key AnswerPayload uses to refer back to it.
type AskPayload struct {
	AskID string `json:"ask_id"`
	Hold  string `json:"hold"`
	// CoversCreate says that a yes to the removal or move asked about also covers writing that name anew
	// (MinorAskResolverPath, ADR 0047): once, by the process that asked. The question says so (CoversCreateWords), and the
	// fs line of that create names this ask.
	CoversCreate bool `json:"covers_create,omitempty"`
}

// AnswerPayload is the coordination response payload.
type AnswerPayload struct {
	AskID  string  `json:"ask_id"`
	By     string  `json:"by"`
	AfterS float64 `json:"after_s"`
}

// AnswerAlternate is what an answer line carries when a person answered a held file open with an alternate (ADR
// 0057 D1, record_minor 9): the line's approved is false, since the operation as asked, the target, was not
// granted, and it has no answer_reason, since nothing was refused; Alternate is the file delivered in its place, by
// the path the supervisor read from the descriptor the person's command passed, and AlternateDev and AlternateIno its
// identity (st_dev, st_ino) when the person named it. The line's by names the person's authority (uid and pid, or
// standing:<ask_id> for a standing alternate). All three are absent from every other answer.
type AnswerAlternate struct {
	Alternate    string `json:"alternate,omitempty"`
	AlternateDev uint64 `json:"alternate_dev,omitempty"`
	AlternateIno uint64 `json:"alternate_ino,omitempty"`
}

// BoundaryPayload is the boundary payload (P2).
type BoundaryPayload struct {
	ContextBytes     int64    `json:"context_bytes"`
	DockerfileSHA256 string   `json:"dockerfile_sha256"`
	Tags             []string `json:"tags"`
	NetworkMode      string   `json:"network_mode"`
}

// SetPayload marshals v (one of the payload structs, or any JSON object) into e.Payload.
func (e *Event) SetPayload(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("record: marshal payload: %w", err)
	}
	if len(b) == 0 || b[0] != '{' {
		return fmt.Errorf("record: payload must be a JSON object: %w", ErrInvalidEvent)
	}
	e.Payload = b
	return nil
}

// DecodePayload resets v before unmarshaling e.Payload. Unknown keys are ignored
// (docs/VERSIONING.md §2). Callers must discard the destination on any error;
// a decode may leave partial values even though earlier evidence was cleared.
func (e *Event) DecodePayload(v any) error {
	// The generic payload API must clear reuse even when JSON rejects syntax before
	// invoking a destination's UnmarshalJSON method.
	dst := reflect.ValueOf(v)
	if dst.Kind() == reflect.Pointer && !dst.IsNil() {
		dst.Elem().SetZero()
	}
	if len(e.Payload) == 0 {
		return json.Unmarshal([]byte("{}"), v)
	}
	return json.Unmarshal(e.Payload, v)
}
