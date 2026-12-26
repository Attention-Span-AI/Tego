// SPDX-License-Identifier: AGPL-3.0-only

package doctor

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"unsafe"

	bpfobj "github.com/attention-span-ai/tego/internal/bpf"
	"github.com/attention-span-ai/tego/internal/platform/lsmlist"
	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/internal/platform/tomoyo"
	"golang.org/x/sys/unix"
)

// The LSM id numbers of include/uapi/linux/lsm.h, the answer lsm_list_modules(2) gives. They are a
// stable uapi contract, so they are spelled out rather than probed.
const (
	lsmIDCapability = 100
	lsmIDSELinux    = 101
	lsmIDSmack      = 102
	lsmIDTomoyo     = 103
	lsmIDAppArmor   = 104
	lsmIDYama       = 105
	lsmIDLoadPin    = 106
	lsmIDSafeSetID  = 107
	lsmIDLockdown   = 108
	lsmIDBPF        = 109
	lsmIDLandlock   = 110
	lsmIDIMA        = 111
	lsmIDEVM        = 112
	lsmIDIPE        = 113
)

// lsmNames maps an LSM id to the name the kernel's own lsm= command line uses.
var lsmNames = map[uint64]string{
	lsmIDCapability: "capability", lsmIDSELinux: "selinux", lsmIDSmack: "smack",
	lsmIDTomoyo: "tomoyo", lsmIDAppArmor: "apparmor", lsmIDYama: "yama",
	lsmIDLoadPin: "loadpin", lsmIDSafeSetID: "safesetid", lsmIDLockdown: "lockdown",
	lsmIDBPF: "bpf", lsmIDLandlock: "landlock", lsmIDIMA: "ima", lsmIDEVM: "evm", lsmIDIPE: "ipe",
}

// LSMNameBPF is the name of the LSM tier 3 needs on the kernel's lsm= line.
const LSMNameBPF = "bpf"

// securityFSLSM is the securityfs file listing the active LSMs as CSV, the fallback below 6.8.
const securityFSLSM = "/sys/kernel/security/lsm"

// kernelLogDevice is the last resort: the kernel's own boot line naming the LSMs it initialized.
const kernelLogDevice = "/dev/kmsg"

// maxLSMModules bounds the lsm_list_modules(2) answer. The kernel has well under a hundred LSMs;
// the cap keeps a wrong size answer from turning into an unbounded allocation.
const maxLSMModules = 64

// lsmSources names where an LSM list came from, in the order R27's D6 tries them.
const (
	LSMSourceSyscall    = "lsm_list_modules(2)"
	LSMSourceSecurityFS = securityFSLSM
	LSMSourceKernelLog  = kernelLogDevice
	// LSMSourceListFile is ReadHeldOpenList's third way: the file the machine config's lsm.list_file names.
	LSMSourceListFile = "lsm.list_file"
	LSMSourceNone     = "none"
)

// LSMState is what D6 learned about this kernel's active LSMs.
type LSMState struct {
	// Modules is the active list in the kernel's own order; empty when nothing could be read.
	Modules []string `json:"modules"`
	// Source names which of R27 D6's three mechanisms answered.
	Source string `json:"source"`
	// BPFActive reports whether "bpf" is in Modules. Activation is silent: a BPF LSM program
	// attaches whether or not bpf is active and then never runs (docs/ARCHITECTURE.md §10), so this
	// list — not a successful program load — is what decides tier 3.
	BPFActive bool `json:"bpf_active"`
	// Functional carries the root-only counting probe's answer: "" when it did not run.
	Functional string `json:"functional,omitempty"`
}

// The ways the list is read, variables so tests can stand in for each without a kernel that refuses them.
var (
	lsmSyscall   = listModulesSyscall
	lsmFile      = os.ReadFile
	lsmKernelLog = readKernelLog
	lsmListFile  = lsmlist.Read
)

// ErrLSMList is a failure to read the active LSM list by any of the three mechanisms.
var ErrLSMList = errors.New("doctor: cannot read the active LSM list")

// lsmUnreadFix is the fix when no mechanism could read the active LSM list.
const lsmUnreadFix = "mount securityfs (mount -t securityfs none /sys/kernel/security) or boot a kernel >= 6.8"

// lsmUnreadDetail is the doctor line for a list no mechanism could read: what was tried and why each way failed, what
// that stops (tier bpflsm cannot be decided, and the file opens Tego holds for an agent are refused, since without
// the list it cannot tell which module labels the agent's task) and what it does not (tiers 1 and 2 run).
func lsmUnreadDetail(err error) string {
	d := err.Error()
	var le *LSMReadError
	if errors.As(err, &le) {
		d += ": " + le.Why()
	}
	return d + " (tier bpflsm cannot be decided safely; held file opens, which tego checks and makes for the agent, " +
		"are refused until the list can be read, with held-label-unavailable)"
}

// lsmUnreadFixFor is the fix line for the same: the seccomp or securityfs change that lets Tego read the list, then the
// host's own remedy.
func lsmUnreadFixFor(err error) string {
	var le *LSMReadError
	if errors.As(err, &le) {
		return le.Remedy() + "; on a host, " + lsmUnreadFix
	}
	return lsmUnreadFix
}

// bpfInactive is why tier 3's LSM mode cannot run on this list, with the fix, or "" when bpf is active. A list no
// mechanism could read (ReadLSMState's error, Source none) is unknown, not empty: it is not said to lack bpf, and no
// GRUB line is built from it, since a bare lsm=bpf would switch off every LSM the machine runs.
func (s LSMState) bpfInactive() (string, string) {
	switch {
	case s.Source == LSMSourceNone:
		return fmt.Sprintf("%v, so whether bpf is an active LSM is unknown", ErrLSMList), lsmUnreadFix
	case !s.BPFActive:
		return fmt.Sprintf("bpf is not in the active LSM list (%s)", strings.Join(s.Modules, ",")), s.GRUBFix()
	}
	return "", ""
}

// ReadLSMState reads the active LSM list in R27 D6's exact order: lsm_list_modules(2) first (6.8+,
// unprivileged), then securityfs, then the kernel log. The first that answers wins; the source is
// reported so an operator can tell a definitive answer from a parsed boot line.
func ReadLSMState() (LSMState, error) {
	mods, sysErr := lsmSyscall()
	if sysErr == nil && len(mods) > 0 {
		return lsmState(mods, LSMSourceSyscall), nil
	}
	b, fsErr := lsmFile(securityFSLSM)
	if fsErr == nil {
		if mods := ParseLSMList(b); len(mods) > 0 {
			return lsmState(mods, LSMSourceSecurityFS), nil
		}
		fsErr = errors.New("it lists no module")
	}
	if sysErr == nil {
		sysErr = errors.New("it listed no module")
	}
	if b, err := lsmKernelLog(); err == nil {
		if mods, ok := ParseLSMLog(b); ok {
			return lsmState(mods, LSMSourceKernelLog), nil
		}
	}
	return LSMState{Source: LSMSourceNone}, &LSMReadError{Syscall: sysErr, SecurityFS: fsErr}
}

// LSMReadError is ErrLSMList with what each of the mechanisms that name a cause answered: lsm_list_modules(2),
// /sys/kernel/security/lsm and, for a held open's list (ReadHeldOpenList), the file lsm.list_file names (the kernel log is
// the other mechanism of ReadLSMState, and says nothing a person can act on). errors.Is(err, ErrLSMList) holds. Why and
// Remedy are sys.LSMListUnreadVia's words for a person: the cause, and the seccomp, securityfs or list-file option that
// would let Tego read the list.
type LSMReadError struct {
	Syscall    error
	SecurityFS error
	// ListFile is the configured lsm.list_file ("" when none is set) and ListErr why it was not believed.
	ListFile string
	ListErr  error
}

func (e *LSMReadError) Error() string { return ErrLSMList.Error() }

// Unwrap makes errors.Is(e, ErrLSMList) true.
func (e *LSMReadError) Unwrap() error { return ErrLSMList }

// Why is what could not be read and the cause of each failure.
func (e *LSMReadError) Why() string {
	why, _ := sys.LSMListUnreadVia(e.Syscall, e.SecurityFS, e.ListFile, e.ListErr)
	return why
}

// Remedy is what the person can change so that the list can be read.
func (e *LSMReadError) Remedy() string {
	_, remedy := sys.LSMListUnreadVia(e.Syscall, e.SecurityFS, e.ListFile, e.ListErr)
	return remedy
}

// ReadHeldOpenList reads the list a held file open's label check reads (the supervisor's checkOpenLabelAuthority), in
// its order: lsm_list_modules(2), then /sys/kernel/security/lsm, then the file the machine config's lsm.list_file names
// when one is set (internal/platform/lsmlist: the kernel's own bytes bound read-only, or what root wrote in this boot).
// The kernel log is not one of its ways, and neither is the file for tier decisions: ReadLSMState alone decides those, so
// a list handed in can leave a held open working and can never make tier bpflsm available. The task's own credentials
// are checked at each open, not here.
func ReadHeldOpenList() (LSMState, error) {
	st, _, err := readHeldOpenList()
	return st, err
}

// readHeldOpenList is ReadHeldOpenList with which shape the list file passed as, when it answered.
func readHeldOpenList() (LSMState, lsmlist.Kind, error) {
	mods, sysErr := lsmSyscall()
	if sysErr == nil && len(mods) > 0 {
		return lsmState(mods, LSMSourceSyscall), "", nil
	}
	b, fsErr := lsmFile(securityFSLSM)
	if fsErr == nil {
		if mods := ParseLSMList(b); len(mods) > 0 {
			return lsmState(mods, LSMSourceSecurityFS), "", nil
		}
		fsErr = errors.New("it lists no module")
	}
	if sysErr == nil {
		sysErr = errors.New("it listed no module")
	}
	var listErr error
	if lsmlist.Configured() {
		list, kind, err := lsmListFile(0, os.ReadFile)
		if err == nil {
			return lsmState(ParseLSMList([]byte(list)), LSMSourceListFile), kind, nil
		}
		listErr = err
	}
	return LSMState{Source: LSMSourceNone}, "", &LSMReadError{Syscall: sysErr, SecurityFS: fsErr, ListFile: lsmlist.File(), ListErr: listErr}
}

// lsmState fills the derived fields of a state.
func lsmState(mods []string, source string) LSMState {
	s := LSMState{Modules: mods, Source: source}
	for _, m := range mods {
		if m == LSMNameBPF {
			s.BPFActive = true
		}
	}
	return s
}

// Boot-loader families of the GRUB fix: the tool an operator runs to make a kernel command line change stick
// differs by distribution, so the fix names the one this machine's /etc/os-release says it has.
const (
	bootDebian  = "debian" // Debian, Ubuntu and derivatives: /etc/default/grub, then update-grub
	bootRHEL    = "rhel"   // RHEL, Fedora, CentOS, Rocky, Alma, Amazon Linux 2023: grubby
	bootNix     = "nixos"  // NixOS: the boot arguments are generated; the list is the option security.lsm
	bootUnknown = ""
)

// osReleasePath is where bootFamily reads the distribution from; a test points it at a fixture.
var osReleasePath = "/etc/os-release"

// bootFamilyOf classifies an os-release file's text by its ID and ID_LIKE.
func bootFamilyOf(osRelease string) string {
	var ids []string
	for _, line := range strings.Split(osRelease, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || (k != "ID" && k != "ID_LIKE") {
			continue
		}
		ids = append(ids, strings.Fields(strings.ToLower(strings.Trim(v, `"'`)))...)
	}
	for _, id := range ids {
		switch id {
		case "debian", "ubuntu":
			return bootDebian
		case "rhel", "fedora", "centos", "rocky", "almalinux", "amzn":
			return bootRHEL
		case "nixos":
			return bootNix
		}
	}
	return bootUnknown
}

// bootFamily is this machine's boot-loader family, bootUnknown when os-release is unreadable or names none.
func bootFamily() string {
	b, err := os.ReadFile(osReleasePath)
	if err != nil {
		return bootUnknown
	}
	return bootFamilyOf(string(b))
}

// GRUBFix is the one-line fix R27 asks for, built from the machine's own active list: the same list
// with bpf appended, in the form this distribution's operator edits it. Building it from the live list
// matters — a bare "lsm=bpf" would disable every LSM the machine currently runs.
func (s LSMState) GRUBFix() string { return s.GRUBFixFor(bootFamily()) }

// GRUBFixFor is GRUBFix for a boot-loader family: update-grub for Debian and Ubuntu, grubby for the RHEL family,
// and for a machine that names neither the file to edit and the step to regenerate its config. NixOS has no file to
// edit: its boot arguments are generated, and the list is the option security.lsm (which sets lsm= itself, and which
// its own module refuses to combine with a security= argument).
func (s LSMState) GRUBFixFor(family string) string {
	list := strings.Join(append(append([]string(nil), s.Modules...), LSMNameBPF), ",")
	switch family {
	case bootNix:
		// A plain security.lsm list is merged with NixOS's default (measured: lsm=landlock,yama,landlock,yama,bpf), which keeps bpf;
		// a list without bpf is what lib.mkForce writes, so that is what the person has in their configuration.
		return fmt.Sprintf(`bpf is in NixOS's default list, and a plain security.lsm list is merged with it, so your configuration `+
			`replaces the list with lib.mkForce (the list active here is %s): remove the lib.mkForce line, or end the list with "bpf", `+
			`then run sudo nixos-rebuild switch and reboot`,
			strings.Join(s.Modules, ","))
	case bootRHEL:
		return fmt.Sprintf(`add lsm=%s to the kernel command line `+
			`(grubby --update-kernel=ALL --args="lsm=%s") and reboot`, list, list)
	case bootDebian:
		return fmt.Sprintf(`add lsm=%s to the kernel command line `+
			`(GRUB_CMDLINE_LINUX_DEFAULT in /etc/default/grub, then update-grub) and reboot`, list)
	}
	return fmt.Sprintf(`add lsm=%s to the kernel command line `+
		`(GRUB_CMDLINE_LINUX_DEFAULT in /etc/default/grub, then regenerate the GRUB config) and reboot`, list)
}

// listModulesSyscall calls lsm_list_modules(2) (Linux 6.8, unprivileged) and maps the ids to names.
// ENOSYS means an older kernel, which is the caller's cue to fall back.
func listModulesSyscall() ([]string, error) {
	ids := make([]uint64, maxLSMModules)
	size := uint32(len(ids) * 8)
	n, _, errno := unix.Syscall(unix.SYS_LSM_LIST_MODULES,
		uintptr(unsafe.Pointer(&ids[0])), uintptr(unsafe.Pointer(&size)), 0)
	if errno != 0 {
		return nil, fmt.Errorf("lsm_list_modules(2): %w", errno)
	}
	count := int(n)
	if count < 0 || count > len(ids) {
		return nil, fmt.Errorf("lsm_list_modules(2): %w: returned %d of at most %d modules",
			ErrLSMList, count, len(ids))
	}
	out := make([]string, 0, count)
	for _, id := range ids[:count] {
		if name, ok := lsmNames[id]; ok {
			out = append(out, name)
			continue
		}
		out = append(out, fmt.Sprintf("lsm%d", id))
	}
	return out, nil
}

// ParseLSMList decodes /sys/kernel/security/lsm's comma-separated list. Pure and total: every shape
// yields a (possibly empty) slice and never a panic (FuzzParseLSMList).
func ParseLSMList(b []byte) []string {
	var out []string
	for _, f := range strings.Split(string(b), ",") {
		if name := strings.TrimSpace(f); name != "" {
			out = append(out, name)
		}
	}
	return out
}

// ParseLSMLog finds the kernel's own "LSM: initializing lsm=<list>" boot line in a log blob and
// returns the list. ok is false when no such line is present — which is not the same as an empty
// list. Pure and total (FuzzParseLSMLog).
func ParseLSMLog(b []byte) ([]string, bool) {
	const marker = "LSM: initializing lsm="
	var found []string
	var ok bool
	for _, line := range strings.Split(string(b), "\n") {
		i := strings.Index(line, marker)
		if i < 0 {
			continue
		}
		rest := line[i+len(marker):]
		if j := strings.IndexAny(rest, " \t"); j >= 0 {
			rest = rest[:j]
		}
		// The last such line wins: a kexec'd kernel appends its own.
		found, ok = ParseLSMList([]byte(rest)), true
	}
	return found, ok
}

// readKernelLog reads the head of /dev/kmsg without blocking. The boot lines are at the front of the
// buffer, so a bounded read is enough; a kernel with dmesg_restrict=1 returns EACCES to a normal
// user, which is a fallback failure, not an error to report to the operator.
func readKernelLog() ([]byte, error) {
	const maxLogBytes = 1 << 20
	fd, err := unix.Open(kernelLogDevice, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", kernelLogDevice, err)
	}
	defer func() { _ = unix.Close(fd) }()
	var out []byte
	buf := make([]byte, 8192)
	for len(out) < maxLogBytes {
		n, err := unix.Read(fd, buf)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EPIPE) {
				break // EAGAIN: the ring is drained. EPIPE: records were overwritten while reading.
			}
			return out, fmt.Errorf("read %s: %w", kernelLogDevice, err)
		}
		if n == 0 {
			break
		}
		out = append(out, buf[:n]...)
	}
	return out, nil
}

// probeLSM is D6: the active LSM list, with the root-only functional check behind it. It never
// fails the probe for a missing bpf — a machine without it simply cannot reach tier 3 — but it does
// fail when no mechanism could answer at all, because then nothing can decide tier 3 safely.
func probeLSM(root bool) (Result, LSMState) {
	state, err := ReadLSMState()
	if err != nil {
		// The tier cannot be decided, but a held open may still be answerable from the list file the administrator named.
		held, kind, herr := readHeldOpenList()
		if herr == nil {
			return Result{ID: CheckLSM, Skipped: true, Fix: lsmUnreadFix,
				Detail: fmt.Sprintf("%s via %s (%s); held file opens read this list, and tier bpflsm is not decided from it, so whether bpf is an active LSM is unknown",
					strings.Join(held.Modules, ","), lsmlist.File(), kind) + tomoyoHeldOpenDetail(held, tomoyo.ReadFile)}, state
		}
		return Result{ID: CheckLSM, Detail: lsmUnreadDetail(herr), Fix: lsmUnreadFixFor(herr)}, state
	}
	detail := fmt.Sprintf("%s via %s", strings.Join(state.Modules, ","), state.Source) + tomoyoHeldOpenDetail(state, tomoyo.ReadFile)
	if state.Source == LSMSourceKernelLog {
		// The kernel log answers this row only: a held open reads the call, the file and the list file, so the row can
		// pass here while every held open is refused.
		held, kind, herr := readHeldOpenList()
		if herr != nil {
			detail += "; held file opens do not read the kernel log and are refused until the list can be read (held-label-unavailable): " + lsmUnreadDetail(herr)
		} else {
			detail += "; held file opens read the list from " + held.Source
			if kind != "" {
				detail += fmt.Sprintf(" %s (%s)", lsmlist.File(), kind)
			}
		}
	}
	if !state.BPFActive {
		return Result{ID: CheckLSM, Detail: detail + "; bpf is not active: tier 3 (bpflsm) is unavailable, tiers 1 and 2 are not affected",
			Fix: state.GRUBFix()}, state
	}
	if root {
		ran, err := bpfLSMRuns()
		switch {
		case errors.Is(err, bpfobj.ErrFtraceOff):
			state.Functional = "not confirmed: " + err.Error()
			return Result{ID: CheckLSM, Detail: detail + "; bpf is listed but the functional probe attached nothing: " + err.Error(),
				Fix: ftraceFix()}, state
		case err != nil:
			state.Functional = "not confirmed: " + err.Error()
			return Result{ID: CheckLSM, Detail: detail + "; bpf is listed but the functional probe could not run: " + err.Error(),
				Fix: state.GRUBFix()}, state
		case !ran:
			// Silent attach: the program loaded and attached and never ran (ARCHITECTURE §10).
			state.Functional = "attached but never ran"
			return Result{ID: CheckLSM, Detail: detail + "; a BPF LSM program attached but never ran",
				Fix: state.GRUBFix()}, state
		default:
			state.Functional = "confirmed by a counting program on file_open"
		}
	}
	return Result{ID: CheckLSM, OK: true, Detail: detail + "; bpf is active"}, state
}

// tomoyoHeldOpenDetail reports an observation, not a promise about future
// updates: every held open reads its facts afresh.
func tomoyoHeldOpenDetail(state LSMState, read func(string) ([]byte, error)) string {
	for _, name := range state.Modules {
		if name != "tomoyo" {
			continue
		}
		// Which files the facts come from: the kernel's own path, or the administrator's tomoyo.facts_dir.
		from := "; TOMOYO facts read from " + tomoyo.FactsDir()
		if tomoyo.Configured() {
			from += " (tomoyo.facts_dir)"
		}
		viaProfile, err := tomoyo.CheckVia(read)
		if err != nil {
			detail := fmt.Sprintf("; TOMOYO: held opens are refused on this machine (%v)", err) + from
			if !tomoyo.Configured() && strings.Contains(err.Error(), "/sys/kernel/security/tomoyo/") {
				detail += "; expose readable /sys/kernel/security/tomoyo, or in a container bind the host's /sys/kernel/security/tomoyo read-only at another path and name it in /etc/tego/config.yaml tomoyo.facts_dir (no setting assumes TOMOYO enforces nothing)"
			}
			return detail
		}
		if viaProfile {
			// The counter moved (or the build omits the loader), and this thread read the whole profile between two reads of
			// the update line: nothing in any namespace enforces.
			return "; TOMOYO's policy was updated since boot, and its profile, read now, enforces nothing: held file opens are not prevented" + from
		}
		return "; TOMOYO has no policy update since boot and does not prevent held file opens" + from
	}
	return ""
}
