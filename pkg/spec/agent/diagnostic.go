// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strconv"

	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// Diagnostic codes: the closed set every Load and Compile finding uses
// (spec/identity/RUN-IDENTITY.md "Messages"). Refusal reasons are
// record.Reason values and are never mixed with these.
const (
	// CodeBaselineUnknown refuses a snapshot loaded for observation after a layer failure.
	CodeBaselineUnknown = "config-baseline-unknown"
	// CodeBaselineConflict names a grant that contradicts a machine baseline refusal.
	CodeBaselineConflict = "baseline-conflict"
	// CodeBaselinePlacement names an unresolved or unsupported baseline placement.
	CodeBaselinePlacement = "baseline-placement"
	CodeSchema            = "schema"
	CodeNotYetSupported   = "not-yet-supported"
	CodeExtendsNotFound   = "extends-not-found"
	CodeExtendsCycle      = "extends-cycle"
	CodeExtendsTooDeep    = "extends-too-deep"
	CodePathMissing       = "path-missing"
	CodeExecNotOnPath     = "exec-not-on-path"
	CodeHostUnresolvable  = "host-unresolvable"
	CodeLimitAboveMachine = "limit-above-machine"
	CodeLimitBelowStart   = "limit-below-start"
	// CodeLimitWindowRange is a limits.window outside one minute to 30 days (an error). The code is permanent output of
	// tego compile --json, which is why the range has its own and does not borrow limit-below-start.
	CodeLimitWindowRange   = "limit-window-range"
	CodeContradiction      = "contradiction"
	CodeEnvRuntimeReserved = "env-runtime-reserved"
	CodeRedundantRule      = "redundant-rule"
	CodeMalformedELF       = "malformed-elf"
	// CodeSetuidUnreadable warns on an exec entry that is a setuid program the user may start but not read (NixOS's
	// /run/wrappers/bin/sudo is -r-s--x--x root): the no-root level reads each program the contract names to grant it, so the
	// run stops at its start there. The same file as CodeMalformedELF's unreadable case, with its own name and words.
	CodeSetuidUnreadable  = "setuid-unreadable"
	CodeModelDirectBypass = "model-direct-bypass"
	// CodeNetDefault says that a contract with no net: section reaches no destination but its own (ADR 0179), and how
	// to open one. Compile prints it, and the run's start, since a refused connect is the first thing such a run meets.
	CodeNetDefault = "net-default"
	// CodeModelUnreached says that a written net: section covers no models: endpoint the agent connects to itself,
	// so its model calls are refused.
	CodeModelUnreached        = "model-unreached"
	CodeExecWritable          = "exec-writable"
	CodeKernelFSWrite         = "kernel-fs-write"
	CodeDenyReadDisabled      = "deny-read-disabled"
	CodeMountWarning          = "mount"
	CodeUnenforced            = "unenforced"
	CodeProxyEnv              = "proxy-env"
	CodeIOUring               = "io-uring"
	CodeInterpreter           = "interpreter"
	CodeGlobNoMatch           = "glob-no-match"
	CodeLoaderRefused         = "loader-refused"
	CodeLandlockTopology      = "landlock-topology"
	CodeResolvedDenied        = "resolved-denied"
	CodeHostSockets           = "host-sockets"
	CodeContainerSocketEscape = "container-socket-escape"
	CodeLedgerReadable        = "ledger-readable"
	CodeExecMap               = "exec-map"
	// CodeDaemonSocketEscape warns on a net.allow entry that reaches a build daemon's socket, the Nix daemon's or
	// Guix's, whatever the entry's spelling: the daemon builds and downloads as root outside the run's rules, and none
	// of it is in the run's record. The twin of CodeContainerSocketEscape. It was nix-daemon-socket in the builds
	// before 2026-12-09 and decided by the entry's text.
	CodeDaemonSocketEscape = "daemon-socket-escape"
	// CodeNameService is the note on a net.allow or net.ask entry that reaches the name-service daemon's socket (nscd, NixOS's
	// nsncd): what the run can then ask the daemon, and which sources of /etc/nsswitch.conf the daemon asks for it. An
	// error beside net.dns.mode off or broker, which the daemon's resolving contradicts (a warning where the socket does not
	// exist here). ADR 0174 D13: the socket stays refused by default.
	CodeNameService = "name-service"
	// CodeDevShellSudo is the note on a contract that extends tego/nix-dev-shell, started through sudo with none of the dev
	// shell's variables in the environment it was started with: sudo clears the environment (env_reset) before Tego sees it,
	// so the preset passes nothing and a build in the run does not find the shell's libraries (ADR 0174 D14).
	CodeDevShellSudo = "dev-shell-sudo"
	// CodeStorePath warns on an exec, fs or command entry that names a build in /nix/store: it stops matching at the
	// next system update or garbage collection.
	CodeStorePath = "store-path"
	// CodeWrapper is ADR 0174 D3's finding on an exec.allow name that resolves to a store wrapper: a note naming what
	// compile derived from it, or a warning naming what it did not follow and what to add by hand.
	CodeWrapper = "wrapper"
	// CodeStoreDenyRead warns on a deny_read entry, the contract's or a built-in row, that resolves into /nix/store. Every
	// user can read the store: a row on a file there stops only that one name, and a row on a folder protects nothing and,
	// on an optimised store, makes every run of a dynamic program refuse to start (ADR 0174 D5). One finding per row.
	CodeStoreDenyRead = "store-deny-read"
	// CodeBudgetUncounted warns that a limits.tokens or limits.cost_usd the contract sets sits beside a models:
	// entry whose provider declares an API style Tego does not count: the run would end at that model's first
	// answer, since a budget that cannot be counted is never ignored (ADR 0037). A warning.
	CodeBudgetUncounted = "budget-uncounted"
	// CodeExecRule is an exec command pattern the contract cannot hold (an error: syntax, bounds, shell operators, a
	// path in a deny or ask command word, a directory with words, an unquoted path with spaces, a deny or ask entry
	// matching the run's own command), or one it holds with a finding (a warning: $ or a backtick in a word, an
	// empty deny-list section, a deny entry matching an MCP server's command). ADR 0048 (9).
	CodeExecRule = "exec-rule"
	// CodeExecRuleCoverage warns where command rules cover less than they read as: deny-list mode (beside fs.write a
	// copy written to disk; with or without it a copy run from a memfd or a deleted file, and a program's file mapped
	// into a process), a constrained tool an implicit grant shadows, an allow entry naming options (required, not
	// whitelisted).
	CodeExecRuleCoverage = "exec-rule-coverage"
	// CodeForwarderOnly warns that a key only Tego's forwarder acts on does nothing, since the run captures nothing
	// (forwarderonly.go). A tokens, cost_usd or repeats limit there is [budget-unmetered]: its run is refused.
	CodeForwarderOnly = "forwarder-only"

	// CodeStallReadsUnseen warns that limits.stall_after counts no read where the run lands at tier landlock under
	// record: summary or off, so an agent that only reads is ended as stalled (SEMANTICS §8).
	CodeStallReadsUnseen = "stall-reads-unseen"
	// CodeExecProc is an exec entry (command, mcp command, exec.allow) that is or leads through a /proc path, which
	// names a file relative to the process that opens it: /proc/self/exe resolves at compile to tego's own
	// executable. An error.
	CodeExecProc = "exec-proc"
	// CodeProfileCannotLoosen warns at a profile's line that writes a value a stricter key marks loosening: only
	// the top-level contract may loosen it, so the profile's value is ignored (ADR 0065).
	CodeProfileCannotLoosen = "profile-cannot-loosen"
	// CodeHeldReads says a run's read opens are held (fs.reads, ADR 0069): which deny_read target inside a write
	// entry made them so, the cost per read open, and what held reads do not refuse.
	CodeHeldReads = "held-reads"
	// CodeExtendsConflict is a contract-wins key two parents of one extends list set to different values, which the
	// file naming the list does not set: an error at both parents' lines (ADR 0065 D4, ADR 0066).
	CodeExtendsConflict = "extends-conflict"
	// CodeShadowedBuiltin is a profiles-directory file under the reserved tego/ namespace that an extends name
	// would have read: names there resolve only to built-in profiles, so the file is never read, and the extends
	// is an error until the file is moved (ADR 0066 D2).
	CodeShadowedBuiltin = "shadowed-builtin"
	// CodeWallHardCap is the note on a contract that sets limits.wall and no stall_after: wall ends the run at that mark whatever the
	// agent or the person is doing, which an interactive session usually wants stall_after for. Informational.
	CodeWallHardCap = "wall-hard-cap"
	// CodeRecordOff is the note on a contract whose own record: off, or a profile's it extends, is the run's record
	// mode: the ledger keeps the run's refusals and no exec or allowed action. What the author wrote, weakening no
	// rule, so it is informational: compile prints it, a run only under -v, and the run's end says record off.
	CodeRecordOff = "record-off"
	// CodeSecretEnv warns that a run of a contract with no env.pass leaves out variables of the launcher's that look
	// like credentials, naming them and never their values. A warning, so a plain run prints it: the agent's own key is
	// often among them (SEMANTICS §9, ADR 0067 D5).
	CodeSecretEnv = "secret-env"
	// CodePathShadow warns that a write entry covers a PATH directory searched before tego, where a file the agent puts
	// runs in tego's place the next time a person types its name (WithOwnBinaries). A warning: the directory is often
	// the project's own, an activated .venv/bin, and holds nothing of tego's.
	CodePathShadow = "path-shadow"
	// CodeOverlayBackingUnknown warns per entry when absent or unplaced protected-file
	// backing cannot be compared with a storage mount reached by a write or ask grant.
	CodeOverlayBackingUnknown = "overlay-backing-unknown"
	// CodeExecMulticall is the note on an allowed exec entry whose file has more than one hard link or is named
	// busybox, toybox or coreutils, once per file: the names that lead to it, its link count, and what tier landlock
	// and a multi-call program that reads argv[0] admit through a listed name (SEMANTICS §4, docs/GAPS.md). A note:
	// it changes no rule, and `tego run` prints it only under -v.
	CodeExecMulticall = "exec-multicall"
	// CodeCargoTarget is the note on a folder the run starts in, or the contract's, that holds a Cargo.toml and no target
	// folder, when the run's tier is Plus or Max: cargo makes target by renaming a new folder to it, which the
	// built-in .env protection refuses there. A note: it changes no rule, and `tego run` prints it only under -v.
	CodeCargoTarget = "cargo-target-missing"
	// CodeLimitsUnbounded is the finding on a contract that sets neither a process cap nor a memory cap, with no machine
	// ceiling in their place: a process tree that keeps multiplying, or a program that eats the machine's memory, is then
	// bounded only by the machine. A warning that changes no rule, and informational: compile prints it, a run only under -v.
	CodeLimitsUnbounded = "limits-unbounded"
	// CodeStartAgainWritable warns that a write entry covers places a program is started from again later, outside the
	// run, which no built-in deny_write row holds: the user's systemd unit folders and environment.d while they do not
	// exist, the desktop autostart folder, ~/.local/bin on the PATH, and ssh's authorized_keys, rc and config. A
	// warning: it changes no rule.
	CodeStartAgainWritable = "start-again-writable"
	// CodeGitDirCheckout warns that a write entry covers a git directory that holds a checkout of one of its linked
	// worktrees (a bare repository that keeps its worktrees inside itself): the git directories' rule on links
	// (GitDirLinkRule) holds in that checkout too, so a symbolic link made in it in a run is refused, until a write entry
	// names the checkout, which the warning says. A warning: it changes no rule.
	CodeGitDirCheckout = "git-dir-checkout"
	// CodeOwnRootOnly is the note on a guessed place a layer beneath tego's binaries might be shown that lies under a
	// folder only root can search, which R10 takes as absent (ADR 0174 D16): the place, the folder and the mount. A note:
	// the run's start line lists the place among its stated limits.
	CodeOwnRootOnly = "own-root-only"
	// CodePackage is ADR 0174 D12's finding on an exec.allow package:<name> entry: a note naming the package and the
	// programs it granted and left out, or a warning saying why the entry grants nothing (the name is not on PATH, is
	// reached through a user-owned link, lies outside the store, or its hand-off file is not followed).
	CodePackage = "package"
	// CodePackageNotToolchain is the error on a package: entry whose name is not a compiler toolchain's (no orig-cc or
	// orig-bintools, no share/go/pkg/tool, no lib/rustlib behind its wrapper): the form is for toolchains only.
	CodePackageNotToolchain = "package-not-toolchain"
	// CodePackageTooLarge is the error on a package: entry past its bounds (files, folder entries), or on a table whose
	// exec rows or tier-1 descriptors pass what the run can hold, with the count and what to remove.
	CodePackageTooLarge = "package-too-large"
	// CodeDevShellWritable warns on a contract whose write or ask entries reach a dev shell's file (flake.nix,
	// flake.lock, shell.nix, default.nix, .envrc, devenv.nix) in the working directory or above it: an edit there runs
	// in the person's next shell, outside Tego, and chooses where the next run's names lead (ADR 0174 D12 condition 9).
	CodeDevShellWritable = "dev-shell-writable"
	// CodeNixConfigWritable warns, on a system with a Nix store, on a contract whose write or ask entries reach the folder
	// the system's configuration is built from: what the agent writes there chooses what a name leads to after the
	// person's next nixos-rebuild.
	CodeNixConfigWritable = "nixos-config-writable"

	// CodeLinkedDeny warns of a written deny_read, ask_read or deny_write entry whose way goes through a link an agent
	// may change: this run holds the place the link leads to, and a later one may hold another (ADR 0207).
	CodeLinkedDeny = "linked-deny"

	// CodeAskNamesUDP warns of a host in net.ask with no protocol: a name lookup then asks once for each of its addresses.
	CodeAskNamesUDP = "ask-names-udp"

	// The live: section's findings (ADR 0125), all errors but CodeLiveFenceLocal.

	// CodeLiveMode is a live.mode other than locked or adjustable.
	CodeLiveMode = "live-mode"
	// CodeLiveLockedFence is a fence under live.mode: locked, which has none.
	CodeLiveLockedFence = "live-locked-fence"
	// CodeLiveInProfile is a live: key in a profile: only the top-level contract's counts.
	CodeLiveInProfile = "live-in-profile"
	// CodeLiveTier is Adjustable where the run is held at tier landlock, or in an --observe run (LiveTierCheck).
	CodeLiveTier = "live-tier"
	// CodeLiveTooMany is a fence of more than MaxLiveFence entries.
	CodeLiveTooMany = "live-too-many"
	// CodeLiveFenceAllowed is a fence entry the contract already allows.
	CodeLiveFenceAllowed = "live-fence-allowed"
	// CodeLiveFenceWrite is a read entry at, under or above an fs.write or fs.ask entry.
	CodeLiveFenceWrite = "live-fence-write"
	// CodeLiveFenceEntry is a fence entry Tego cannot hold race-free or that would reach its own state, a built-in
	// refusal or another deny_read entry, or one malformed for its kind.
	CodeLiveFenceEntry = "live-fence-entry"
	// CodeLiveReadsDirect is a read entry under fs.reads: direct; a read fence entry needs held reads.
	CodeLiveReadsDirect = "live-reads-direct"
	// CodeLiveFenceLocal warns at a loopback or link-local destination, or localhost.
	CodeLiveFenceLocal = "live-fence-local"
)

// Diagnostic severities.
const (
	SeverityError   = "error"
	SeverityWarning = "warning"
)

// Diagnostic is one Load or Compile finding, rendered as
// file:line[:col]: message [code]; Fix is printed by the CLI on the next line.
type Diagnostic struct {
	budget   *loadBudget
	File     string
	Line     int
	Col      int
	Code     string
	Message  string
	Fix      string
	Severity string // error | warning
	// Baseline preserves the full many-source conflict even when text display is bounded.
	Baseline *BaselineConflictDiagnostic `json:",omitempty"`
	// BaselinePlacement preserves per-entry refuse-launch coverage when no table is returned.
	BaselinePlacement *BaselinePlacementDiagnostic `json:",omitempty"`
	// Tier is the tier the finding holds in, when it does not hold in every tier: a deny_read Landlock cannot
	// enforce, a setting tier landlock leaves without effect. "" is a finding about every tier. Compile
	// reports such a finding when the table can land at that tier (RuleTable.Reach), and `tego run`, which
	// learns its tier only after compiling, prints it once the run has that tier (ADR 0019). A finding that holds
	// in a few tiers, and in no other, names the first here and the rest in Tiers (ForTier reads them all).
	Tier backend.Tier

	// OfLevel marks a warning, of a code that is not a level note as a whole (levelCodes), as a note on how exactly a
	// protection level enforces a rule (LevelNote). No JSON output carries it.
	OfLevel bool `json:"-"`

	// also are the tiers past Tier the finding holds in (only, Tiers).
	also []backend.Tier

	// note marks a warning that only says how a rule the contract wrote applies and enforces nothing less than the
	// contract wrote (Informational).
	note bool

	// plain marks a note that is only information, nothing for the person to act on or to weigh: the diagnostics
	// writer prints it as "note:" and not "warning:". Its severity, code, exit status and every machine reader are
	// those of a warning; only the word at the start of the printed line differs (Class).
	plain bool

	// alike names the reason a warning shares with others of the same rule list, one for each entry, whose fix is the
	// same: the diagnostics writer prints a long run of them in short (WriteDiagnostics). "" is a warning of its own.
	alike string

	// everyTier marks a refusal that a compile for another tier would give again (HoldsAtEveryTier).
	everyTier bool

	// overlap marks the R10 contradiction so firstError can wrap ErrContractOverlap.
	overlap bool
	// cause retains a profile read failure for availability checks without
	// changing the diagnostic's public words or JSON.
	cause error
}

// Error renders file:line[:col]: message [code]; :col is omitted when Col is 0
// and file:line: is omitted when Line is 0 (a finding with no source position).
func (d Diagnostic) Error() string {
	s := ""
	switch {
	case d.Line > 0 && d.Col > 0:
		s = d.File + ":" + strconv.Itoa(d.Line) + ":" + strconv.Itoa(d.Col) + ": "
	case d.Line > 0:
		s = d.File + ":" + strconv.Itoa(d.Line) + ": "
	case d.File != "":
		s = d.File + ": "
	}
	return s + d.Message + " [" + d.Code + "]"
}

// Unwrap preserves the underlying failure when a profile could not be read.
func (d Diagnostic) Unwrap() error { return d.cause }

// Informational reports whether the diagnostic is a note and not a warning about the contract's own rules: it says how
// a rule applies (a path that is a mount point, the cost of held reads) or that a rule changes nothing (redundant),
// and no rule it names is enforced less than the contract wrote. `tego run` leaves such a note out of its start
// unless asked for every one (-v), and `tego compile` always prints it. An error is never informational.
func (d Diagnostic) Informational() bool {
	return !d.IsError() && (d.note || d.Code == CodeHeldReads || d.Code == CodeRedundantRule)
}

// IsError reports whether the diagnostic blocks the run.
func (d Diagnostic) IsError() bool { return d.Severity == SeverityError }

// HoldsAtEveryTier reports a refusal that compiling for another tier cannot lift: a scan made for every tier ran out of
// its time or its work budget, and another compile would only make the same scan again.
func (d Diagnostic) HoldsAtEveryTier() bool { return d.everyTier }

// levelCodes are the codes whose every warning only says how exactly a protection level enforces a rule.
var levelCodes = []string{CodeExecMap, CodeHeldReads, CodeIOUring, CodeLandlockTopology, CodeStallReadsUnseen}

// LevelNote reports whether d is such a warning. A run's start in a terminal counts these in one line and prints every
// other warning whole: what makes the run protect less than the defaults, or a rule not do what it reads as, is the
// person's to change.
func (d Diagnostic) LevelNote() bool {
	return !d.IsError() && (d.OfLevel || slices.Contains(levelCodes, d.Code))
}

// ofLevel marks the warning just added as a level note.
func (d *Diagnostic) ofLevel() *Diagnostic {
	d.OfLevel = true
	return d
}

// ClassNote is the word the writer prints before a diagnostic that is only information. It is a class of the printed
// line, not a Severity: a note's Severity is SeverityWarning, so nothing that counts, filters or exits on warnings
// changes (ADR 0174 D3's wrapper line was the first).
const ClassNote = "note"

// Class is the word that starts the diagnostic's printed line: its severity, or ClassNote for a warning that is only
// information. Only a diagnostic compile marked plain (Diagnostic.plain) is a note; every Informational one that asks
// the person to weigh something (a multi-call program, live: adjustable) stays a warning.
func (d Diagnostic) Class() string {
	if d.plain && d.Severity == SeverityWarning {
		return ClassNote
	}
	return d.Severity
}

// Sentinel errors. The error chain is the Go-idiomatic channel; Diagnostic.Code
// is the machine-readable one.
var (
	// ErrInvalidContract wraps the first error diagnostic of Load or Compile.
	ErrInvalidContract = errors.New("invalid contract")
	// ErrProfileNotFound is wrapped when an extends: name cannot be resolved.
	ErrProfileNotFound = errors.New("profile not found")
	// ErrContractOverlap is wrapped when a write entry contains the run
	// directory or the contract file (R10), so the CLI can errors.Is it.
	ErrContractOverlap = errors.New("write entry contains the run directory or the contract file")
	// ErrTooLarge is wrapped when a contract or profile exceeds MaxContractSize.
	ErrTooLarge = errors.New("contract exceeds 1MiB")
	// ErrNotAFile is wrapped when a contract, profile or test table is neither a regular file nor a
	// pipe.
	ErrNotAFile = config.ErrNotAFile
)

// HasErrors reports whether any diagnostic is an error.
func HasErrors(ds []Diagnostic) bool {
	for _, d := range ds {
		if d.IsError() {
			return true
		}
	}
	return false
}

// SortDiagnostics orders diagnostics by file (the top-level contract first),
// line, column, code and message, so output is deterministic.
func SortDiagnostics(ds []Diagnostic, topFile string) {
	sort.SliceStable(ds, func(i, j int) bool {
		a, b := ds[i], ds[j]
		if (a.File == topFile) != (b.File == topFile) {
			return a.File == topFile
		}
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Col != b.Col {
			return a.Col < b.Col
		}
		if a.Code != b.Code {
			return a.Code < b.Code
		}
		return a.Message < b.Message
	})
}

// maxAlike is how many warnings with one reason WriteDiagnostics writes one by one, and alikeShown how many it writes of
// more than that.
const (
	maxAlike   = 8
	alikeShown = 3
)

// grouped is n, which is not negative, with a comma between its thousands.
func grouped(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// WriteDiagnostics writes one line per diagnostic in Error() form after its class (error:, warning: or note:), followed by
// an indented "fix: ..." line when a Fix is set. It is the shared renderer for
// the CLI and the golden tests; this package never prints on its own. Of more than maxAlike warnings with one reason
// (Diagnostic.alike) it writes the first alikeShown, how many more there are, and their one fix; the list itself keeps
// every one for a reader that takes them by position. An error is always written.
func WriteDiagnostics(w io.Writer, ds []Diagnostic) error {
	alike, written := map[string]int{}, map[string]int{}
	for _, d := range ds {
		if d.alike != "" && !d.IsError() {
			alike[d.alike]++
		}
	}
	for _, d := range ds {
		rest := 0 // how many more of its reason follow the last one written
		if n := alike[d.alike]; n > maxAlike && !d.IsError() {
			written[d.alike]++
			switch at := written[d.alike]; {
			case at > alikeShown:
				continue
			case at == alikeShown:
				rest = n - alikeShown
			default:
				d.Fix = ""
			}
		}
		if _, err := fmt.Fprintf(w, "%s: %s\n", d.Class(), record.Printable(d.Error())); err != nil {
			return err
		}
		if rest > 0 {
			if _, err := fmt.Fprintf(w, "  and %s more entries\n", grouped(rest)); err != nil {
				return err
			}
		}
		if d.Fix != "" {
			if _, err := fmt.Fprintf(w, "  fix: %s\n", record.Printable(d.Fix)); err != nil {
				return err
			}
		}
	}
	return nil
}

// firstError returns ErrInvalidContract wrapping the first error diagnostic,
// or nil when every diagnostic is a warning.
func firstError(ds []Diagnostic) error {
	for _, d := range ds {
		if d.IsError() {
			if d.Code == CodeContradiction && d.overlap {
				return fmt.Errorf("%w: %w: %w", ErrInvalidContract, ErrContractOverlap, d)
			}
			if d.Code == CodeExtendsNotFound {
				return fmt.Errorf("%w: %w: %w", ErrInvalidContract, ErrProfileNotFound, d)
			}
			return fmt.Errorf("%w: %w", ErrInvalidContract, d)
		}
	}
	return nil
}

// diags collects diagnostics during Load and Compile.
type diags struct {
	budget *loadBudget
	list   []Diagnostic
}

func (ds *diags) errorf(p Pos, code, format string, args ...any) *Diagnostic {
	return ds.at(p, code, SeverityError, fmt.Sprintf(format, args...))
}

func (ds *diags) warnf(p Pos, code, format string, args ...any) *Diagnostic {
	return ds.at(p, code, SeverityWarning, fmt.Sprintf(format, args...))
}

func (ds *diags) at(p Pos, code, sev, msg string) *Diagnostic {
	if !ds.budget.diagnostic(p, code, msg) {
		return &Diagnostic{budget: ds.budget}
	}
	ds.list = append(ds.list, Diagnostic{budget: ds.budget, File: p.File, Line: p.Line, Col: p.Col, Code: code, Message: msg, Severity: sev})
	return &ds.list[len(ds.list)-1]
}

// fix attaches a Fix line to the diagnostic just added.
func (d *Diagnostic) fix(format string, args ...any) *Diagnostic {
	msg := fmt.Sprintf(format, args...)
	if d.budget != nil && !d.budget.spend(d.File, "diagnostic bytes", int64(len(msg)), &d.budget.left.DiagnosticBytes) {
		return d
	}
	d.Fix = msg
	return d
}

// fixByLevels is fix for advice that names a tier that needs root. without is its words, on the same args, in an edition
// that has no such tier (backend.RootLevelsHere): there a contract that followed the first words is refused.
func (d *Diagnostic) fixByLevels(with, without string, args ...any) *Diagnostic {
	if !backend.RootLevelsHere() {
		with = without
	}
	return d.fix(with, args...)
}

// info marks the diagnostic just added as a note (Informational). It ends a chain.
func (d *Diagnostic) info() { d.note = true }

// plainNote marks the diagnostic just added as information only: Informational, and printed as "note:" (Class). Only for a
// finding that asks nothing of the person and enforces nothing less than the contract wrote; when unsure use info(),
// which keeps the line a warning. It ends a chain.
func (d *Diagnostic) plainNote() { d.note, d.plain = true, true }

// only marks the diagnostic just added as holding in the tiers ts alone (Diagnostic.Tier, Tiers), at least one.
// It ends a chain.
func (d *Diagnostic) only(ts ...backend.Tier) {
	d.Tier, d.also = ts[0], slices.Clone(ts[1:])
}

// Tiers is every tier the finding holds in when it does not hold in every tier (Tier first), nil for a finding
// about every tier.
func (d Diagnostic) Tiers() []backend.Tier {
	if d.Tier == "" {
		return nil
	}
	return append([]backend.Tier{d.Tier}, d.also...)
}

// ForTier is the diagnostics a run at tier t is to see: every one about all tiers, and those that hold in t.
// An empty t keeps only the ones about all tiers, which is what `tego run` prints before it knows its tier.
func ForTier(ds []Diagnostic, t backend.Tier) []Diagnostic {
	var out []Diagnostic
	for _, d := range ds {
		if d.Tier == "" || d.Tier == t || (t != "" && slices.Contains(d.also, t)) {
			out = append(out, d)
		}
	}
	return out
}
