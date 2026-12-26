// SPDX-License-Identifier: AGPL-3.0-only

package landlock

import (
	"errors"
	"fmt"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// openRuleset makes the kernel object on first use: one landlock_create_ruleset with the ABI's handled masks
// (R2, I4: the write side is always handled). The deny_read enumeration is its first user (ruleSibling);
// createRuleset is, in a run that enumerates nothing. The builder owns the number until build hands it to a
// Handle, and closes it on a failed build (closeOwnRuleset).
func (bd *builder) openRuleset() (int, error) {
	if bd.rulesetOpen {
		return bd.rulesetFD, nil
	}
	attr := unix.LandlockRulesetAttr{Handled_access_fs: uint64(bd.profile.FS), Scoped: uint64(bd.profile.Scope)}
	if bd.netRestricted {
		attr.Handled_access_net = uint64(bd.profile.Net)
	}
	fd, err := bd.sc.CreateRuleset(&attr, 0)
	if err != nil {
		return -1, fmt.Errorf("%w: landlock_create_ruleset(fs=%#x net=%#x scope=%#x): %w", ErrRulesetBuild, attr.Handled_access_fs, attr.Handled_access_net, attr.Scoped, err)
	}
	bd.rulesetFD, bd.rulesetOpen = fd, true
	return fd, nil
}

// closeOwnRuleset closes the ruleset of a failed build, if one was made and its number still names it.
func (bd *builder) closeOwnRuleset() error {
	if !bd.rulesetOpen {
		return nil
	}
	bd.rulesetOpen = false
	return closeRuleset(bd.sc, bd.rulesetFD)
}

// addPathRule gives the ruleset fd the one landlock_add_rule of e (I3); flags is always 0 (R20). A failure
// reports the entry (E21).
func (bd *builder) addPathRule(fd int, e *openPath) error {
	pa := unix.LandlockPathBeneathAttr{Allowed_access: uint64(e.Access), Parent_fd: int32(e.FD)}
	if err := bd.sc.AddPathRule(fd, &pa, 0); err != nil {
		return fmt.Errorf("%w: landlock_add_rule(%s %q, access %#x): %w", ErrRulesetBuild, kindName(e.Kind), e.Path, e.Access, err)
	}
	return nil
}

// ruleSibling gives the ruleset the rule of an enumerated sibling the run need not hold (mustHold), and closes its
// descriptor: the kernel takes a rule through the descriptor only during landlock_add_rule and keeps its own
// reference on the inode, so the run needs the number for that one call. Held until the run ended, a directory of
// 70,000 names cost the launcher 70,000 descriptors and about 24 MB of entries, paths and index maps nothing read.
// The run keeps the inode's identity for the Snapshot (granted). A later stage that holds the same inode adds its own
// rule, and the kernel unions the rights of the rules on one inode.
//
// The check createRuleset makes of every held number after the last rule is release's here, before the close: a number
// that no longer names its file fails the build. The set takes the entry of a failed rule or check, so closeAll
// decides what becomes of the number as it does for any other (I12).
func (bd *builder) ruleSibling(e openPath) error {
	fd, err := bd.openRuleset()
	if err == nil {
		if err = bd.addPathRule(fd, &e); err != nil {
			err = errors.Join(err, bd.fds.ownsEntry(&e))
		} else if err = bd.fds.release(&e); err != nil {
			err = fmt.Errorf("%w: the number a sibling's rule went in through: %w", ErrRulesetBuild, err)
		}
	}
	if err != nil {
		bd.fds.open = append(bd.fds.open, e)
		return err
	}
	bd.granted = append(bd.granted, e.id)
	return nil
}

// createRuleset completes the ruleset: exactly one landlock_add_rule per held path with rights (I3; the
// enumerated siblings have theirs, ruleSibling) and one per net port rule (R6/R22). A failure leaves the
// ruleset to build, which closes it.
//
// The kernel takes a path rule by descriptor number, so the rule lands on whatever file that number
// names during the call. Once every rule is in, each held number is checked to still name the file it
// was opened on (fdSet.owns), and a ruleset any of them fails is closed and never returned:
// a number some other code in the process closed and the kernel handed to its next open would have put
// that file's inode into the ruleset with the entry's rights. The ruleset's own number is then probed
// (rulesetStill), so no Handle carries a number that stopped naming a ruleset. The held numbers are checked
// too when a rule is refused here, since the refusal may be the first sign of a lost one (a refused sibling's rule
// checks that sibling's, and closeAll the rest before it closes them), and the ruleset number is
// closed on any failure only while it still answers as a ruleset (closeRuleset, I12).
func (bd *builder) createRuleset() (int, error) {
	fd, err := bd.openRuleset()
	if err != nil {
		return -1, err
	}
	for i := range bd.fds.open {
		if bd.fds.open[i].Access == 0 {
			continue
		}
		if err := bd.addPathRule(fd, &bd.fds.open[i]); err != nil {
			return -1, errors.Join(err, bd.fds.verify())
		}
	}
	for _, n := range bd.net {
		na := netPortAttr{AllowedAccess: uint64(n.Access), Port: uint64(n.Port)}
		if err := bd.sc.AddNetPortRule(fd, &na, 0); err != nil {
			return -1, fmt.Errorf("%w: landlock_add_rule(net port %d, access %#x): %w", ErrRulesetBuild, n.Port, n.Access, err)
		}
	}
	if err := bd.fds.verify(); err != nil {
		return -1, fmt.Errorf("%w: a rule may have landed on another file: %w", ErrRulesetBuild, err)
	}
	if err := rulesetStill(bd.sc, fd); err != nil {
		bd.rulesetOpen = false // the number is another owner's, or unknown
		return -1, fmt.Errorf("%w: %w, so it is not closed again here", ErrRulesetBuild, err)
	}
	return fd, nil
}

// rulesetStill reports whether fd, the number landlock_create_ruleset gave, still names a Landlock
// ruleset. The anonymous inode every such file shares gives no (dev, ino) to compare, as
// fdSet.owns does, so the kernel is asked instead (ProbeRuleset). A number that answers any other way
// was closed, or closed and handed to another file, by something else in the process; EBADF alone
// does not say which, since the kernel's lookup answers it for an O_PATH file too. A number handed to
// another Landlock ruleset answers as this one would, and that is the limit of this check (I12): only
// kcmp(2) against a second reference held for the purpose could tell the two apart, and a kernel built
// without CONFIG_KCMP has no kcmp.
func rulesetStill(sc landlockSyscalls, fd int) error {
	err := sc.ProbeRuleset(fd)
	switch {
	case errors.Is(err, unix.ENOMSG):
		return nil
	case errors.Is(err, unix.EBADF):
		return fmt.Errorf("the ruleset fd %d is not open, or names an O_PATH file, not a Landlock ruleset (%w): something else in this process closed it, and an O_PATH open may have taken the number since", fd, err)
	case errors.Is(err, unix.EBADFD):
		return fmt.Errorf("the ruleset fd %d names a file that is not a Landlock ruleset (%w): something else in this process closed it and the number was reused", fd, err)
	}
	return fmt.Errorf("the ruleset fd %d did not answer as a Landlock ruleset (landlock_add_rule with no access: %v, want ENOMSG), so what it names is unknown", fd, err)
}

// closeRuleset closes fd only while it still names a Landlock ruleset (I12): any other number may be
// another owner's descriptor by now, and closing it would be the same fault, one owner closing a
// number another holds. That number is reported and left open.
func closeRuleset(sc landlockSyscalls, fd int) error {
	if err := rulesetStill(sc, fd); err != nil {
		return fmt.Errorf("%w, so it is not closed again here", err)
	}
	if err := unix.Close(fd); err != nil {
		return fmt.Errorf("close ruleset fd %d: %w", fd, err)
	}
	return nil
}

// Handle is the prepared, run-scoped state (§2): it owns the ruleset fd and every O_PATH fd Prepare held (every one it
// opened but those of the siblings it let go, ruleSibling) until Close; the kernel domain the child installs
// from the ruleset lives on independently. Its method
// set is api.Handle plus enforce.Reporter; enforce hands it out behind those interfaces.
type Handle struct {
	builtin     bool
	builtinDirs map[[2]uint64]string

	sc         landlockSyscalls // Close probes the ruleset number through it (closeRuleset)
	rulesetFD  int              // -1 once released
	filter     []bpf.RawInstruction
	fds        *fdSet
	unenforced []string
	abi        int
	caps       backend.Set
	// filterOpts is what filter was assembled from, and ask whether the table has an fs ask entry: PlaneFilter
	// assembles the same filter less what a loaded plane decides.
	filterOpts filterOpts
	ask        bool
	listenHeld map[string]int
	snapshot   *Snapshot // the deny_read enumeration as Prepare froze it, nil when none (DenyReadSnapshot)
	linkExempt []agent.LinkExemption
}

// LinkExemptions are the files the ruleset holds although they have several names, under ADR 0174 D5's store
// exemption: run_start.link_exemptions. nil when there are none.
func (h *Handle) LinkExemptions() []agent.LinkExemption { return h.linkExempt }

// LandlockRuleset returns the ruleset fd for landlock_restrict_self; ok is always true for this tier
// and fd is -1 after Close.
func (h *Handle) LandlockRuleset() (int, bool) {
	if h.fds == nil { // zero value (I7)
		return -1, true
	}
	return h.rulesetFD, true
}

// SeccompFilter returns the assembled program for seccomp(SET_MODE_FILTER, NEW_LISTENER); the
// caller must not mutate it.
func (h *Handle) SeccompFilter() ([]bpf.RawInstruction, bool) {
	if len(h.filter) == 0 {
		return nil, false
	}
	return h.filter, true
}

// NetworkGuarantees names only the client guards this filter installs. Landlock
// port rights never establish kernel destination admission by address.
//
// SocketFamilies is the filter's socket arm (ADR 0018 (1)): under a net: section it decides every socket(2) and
// socketpair(2) on their scalar arguments, in the kernel, and io_uring, the one other way a run makes a socket, is
// ENOSYS. A run whose io_uring a root tier's plane admits (Run.IOUring) makes sockets the filter never sees
// (IORING_OP_SOCKET), so the filter alone guarantees nothing there; enforce/cgroup adds the plane's socket_create.
func (h *Handle) NetworkGuarantees() backend.NetworkGuarantees {
	guarded := len(h.filter) != 0 && h.filterOpts.strictNet
	return backend.NetworkGuarantees{SocketImportsDenied: guarded, ListenersDenied: guarded && !h.filterOpts.listenersAllowed,
		SocketFamilies: len(h.filter) != 0 && h.filterOpts.socket.Restricted && !h.filterOpts.ioUring}
}

// PlaneFilter is SeccompFilter less the notifications the run's decision plane decides in the kernel, for a tier
// whose plane loaded and attached hooks, named as bpf.PlaneHook.Name names them:
// an fs mutation whose every form a loaded hook decides, the open family's write arm when
// file_open and path_mknod are loaded, truncate(2) when path_truncate is, and the attribute families a deny_write set
// has notified when every attribute hook is, and a TRACEME when ptrace_traceme is. dropped names what was left out
// (the table's syscall names, with "open-write", "truncate", "attributes" and "ptrace-traceme" for the four arms),
// empty when nothing was, and
// then prog is SeccompFilter's own. Nothing is left out with an fs ask entry, and under record: full the open
// family is kept (planeSkips).
// The caller decides whether the plane is live for this run; hooks it did not load keep their notifications.
func (h *Handle) PlaneFilter(hooks map[string]bool) (prog []bpf.RawInstruction, dropped []string, err error) {
	if len(h.filter) == 0 {
		return nil, nil, nil
	}
	skip := planeSkips(hooks, h.filterOpts.full, h.ask)
	skip.recvmsg = h.recvmsgInPlane(hooks)
	if !skip.any() {
		return h.filter, nil, nil
	}
	o := h.filterOpts
	o.plane = skip
	if prog, err = assembleFilter(NativeArch(), o); err != nil {
		return nil, nil, err
	}
	t, err := tableFor(NativeArch())
	if err != nil {
		return nil, nil, err
	}
	for _, s := range t.Notify {
		if skip.names[s.Name] {
			dropped = append(dropped, s.Name)
		}
	}
	if skip.writeOpens {
		dropped = append(dropped, "open-write")
	}
	if skip.truncate && h.filterOpts.abi >= minTruncateABI {
		dropped = append(dropped, "truncate")
	}
	if skip.attrs && h.filterOpts.guardAttrs && !h.filterOpts.gateWrite {
		dropped = append(dropped, "attributes")
	}
	if skip.traceme && h.filterOpts.traceme {
		dropped = append(dropped, "ptrace-traceme")
	}
	return prog, dropped, nil
}

// recvmsgInPlane reports whether the filter may leave recvmsg(2) to the plane: the run's net.assurance is kernel (its
// filter denies recvmsg at all) and the plane reports socket_recvmsg attached (ADR 0128). Without both the
// filter keeps its ENOSYS. A run that starts the open deputy is no exception: the hook passes the
// deputy by the identity the launcher writes into the run's slot before Arm (cgroup.Handle.ExemptDeputy), and refuses
// every other task's control receive. cgroup's fillPlane makes the same choice for the slot's flag (importsDenied), and
// the two stay in step.
func (h *Handle) recvmsgInPlane(hooks map[string]bool) bool {
	return len(h.filter) != 0 && h.filterOpts.strictNet && hooks[HookSocketRecvmsg]
}

// PlaneImportsFilter is SeccompFilter with recvmsg(2) left to the plane's socket_recvmsg, which refuses a receive
// that carries a control buffer in the kernel (ADR 0128), and every other arm kept: it is the filter of a
// run with net.assurance: kernel whose plane reports that hook attached, whether or not the run also uses the plane's
// fs answers (PlaneFilter). left is false, and prog SeccompFilter's own, when the run keeps the filter's ENOSYS
// (no strict assurance, or no such hook).
func (h *Handle) PlaneImportsFilter(hooks map[string]bool) (prog []bpf.RawInstruction, left bool, err error) {
	if !h.recvmsgInPlane(hooks) {
		return h.filter, false, nil
	}
	o := h.filterOpts
	o.plane = planeSkip{recvmsg: true}
	if prog, err = assembleFilter(NativeArch(), o); err != nil {
		return nil, false, err
	}
	return prog, true, nil
}

// Attach is a no-op: tier 1 has no cgroup-keyed kernel state.
func (h *Handle) Attach(uint64) error { return nil }

// Detach is a no-op for the same reason.
func (h *Handle) Detach() error { return nil }

// Close releases every held fd and the ruleset fd, best effort with the errors joined; a second call
// is a no-op returning nil (I7). Only the launcher's bookkeeping is released. A held number that no
// longer names the file it was opened on, or a ruleset number that no longer names a ruleset, is
// reported and left open, not closed (closeAll, closeRuleset, I12).
func (h *Handle) Close() error {
	if h.fds == nil { // zero value or already closed (I7)
		return nil
	}
	errs := []error{h.fds.closeAll()}
	if h.rulesetFD >= 0 {
		errs = append(errs, closeRuleset(h.sc, h.rulesetFD))
	}
	h.rulesetFD = -1
	h.fds = nil
	return errors.Join(errs...)
}

// Capabilities is the run's own matrix: the backend's ABI-conditioned row with fs.deny_read cleared
// when any deny_read entry was left unenforced under a writable parent (R4).
func (h *Handle) Capabilities() backend.Set { return h.caps.Clone() }

// PlaneHeld is the held O_PATH descriptor of a path Prepare held under that name (Run.Plane's keyed paths among
// them): the decision plane's fill reads each keyed inode from it. The handle keeps owning it;
// ok is false for a path it holds no descriptor for, one that did not exist included, and after Close.
func (h *Handle) PlaneHeld(path string) (int, bool) {
	if h.fds == nil {
		return -1, false
	}
	i, ok := h.fds.paths[path]
	if !ok || h.fds.open[i].FD < 0 {
		return -1, false
	}
	return h.fds.open[i].FD, true
}

// PlaneListenParent lends the declaration's dedicated held parent descriptor.
// It is identity-only; the parent's neutral rule is carried by PlaneHeld.
func (h *Handle) PlaneListenParent(path string) (int, bool) {
	if h.fds == nil {
		return -1, false
	}
	i, ok := h.listenHeld[path]
	if !ok || i < 0 || i >= len(h.fds.open) || h.fds.open[i].FD < 0 {
		return -1, false
	}
	return h.fds.open[i].FD, true
}

// BuiltinRefusals reports whether the child installs ADR 0113's terminal layer.
func (h *Handle) BuiltinRefusals() bool { return h.builtin }
