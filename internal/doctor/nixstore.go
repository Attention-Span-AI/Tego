// SPDX-License-Identifier: AGPL-3.0-only

package doctor

import (
	"fmt"
	"path/filepath"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// An optimised Nix store (ADR 0174 D5). With auto-optimise-store, or nix.optimise.automatic, every store file with a
// twin has a second name in /nix/store/.links, the glibc loader included. A run holds a multiply linked loader while
// a deny_read folder is enforced (every run: the built-in ~/.tego row exists from the first) only under D5's
// conditions; before them every run exited 125 while doctor said Ready. Doctor asks the same question of the loader
// the system's own shell names, and says the answer: optimised or not, and whether the conditions hold there. Where
// they do not, the tier-1 row fails, since every tier composes tier 1's ruleset and no run would start.

// Check-time inputs; tests point them at a fixture, since the host running them has no store.
var (
	doctorNixStore = agent.NixStore
	// doctorNixShells are the shells whose loader doctor examines, in order: NixOS's system profile, then /bin/sh,
	// which NixOS also points into the store.
	doctorNixShells  = []string{"/run/current-system/sw/bin/sh", "/bin/sh"}
	doctorStoreFacts = agent.StoreLinkFactsAt
)

// nixStoreFinding is what doctor says about the Nix store: empty when there is none or its loader cannot be found;
// held is false when a run's loader would be refused there, and why names the condition that fails.
type nixStoreFinding struct {
	loader string
	nlink  uint64
	held   bool
	why    string
	facts  agent.StoreLinkFacts
	// mountType is the mount table's type for the store's mount (ext4), which statfs's magic cannot name apart from
	// ext2 and ext3; "" when the table could not be read.
	mountType string
}

// nixStoreLoader finds the store loader the system's shell names and examines it: ok is false when there is no store
// or no shell of it.
func nixStoreLoader() (nixStoreFinding, bool) {
	var none nixStoreFinding
	if dir, err := isDir(doctorNixStore); err != nil || !dir {
		return none, false
	}
	for _, sh := range doctorNixShells {
		bin, err := filepath.EvalSymlinks(sh)
		if err != nil {
			continue
		}
		interp, err := agent.ReadInterp(bin)
		if err != nil || interp == "" {
			continue
		}
		ld, err := filepath.EvalSymlinks(interp)
		if err != nil || !agent.UnderStore(doctorNixStore, ld) {
			continue
		}
		return examineStoreLoader(ld), true
	}
	return none, false
}

// isDir reports whether p is a directory.
func isDir(p string) (bool, error) {
	var st unix.Stat_t
	if err := unix.Stat(p, &st); err != nil {
		return false, err
	}
	return st.Mode&unix.S_IFMT == unix.S_IFDIR, nil
}

// examineStoreLoader decides D5's conditions for ld, without a contract (a deny_read folder inside the store is a
// contract's, which compile names). It asks the path: doctor holds no descriptor, and a run asks its own again.
func examineStoreLoader(ld string) nixStoreFinding {
	f := nixStoreFinding{loader: ld}
	facts, st, err := doctorStoreFacts(ld, doctorNixStore)
	if err != nil {
		f.why = fmt.Sprintf("it cannot be examined (%v)", err)
		return f
	}
	f.nlink = uint64(st.Nlink)
	if f.nlink == 1 {
		f.held = true
		return f
	}
	facts.UnsearchableParent = agent.StoreParentsSearchable(doctorNixStore, ld)
	f.facts = facts
	f.why = agent.StoreLoaderRefusal(doctorNixStore, ld, facts, nil)
	f.held = f.why == ""
	if mt, _, err := agent.ReadMountSnapshot(doctorMountInfo); err == nil {
		f.mountType, _ = mt.FSType(doctorNixStore)
	}
	return f
}

// line is the finding's sentence for the tier-1 row.
func (f nixStoreFinding) line() string {
	switch f.nlink {
	case 1:
		return fmt.Sprintf("Nix store not optimised (its loader %s has one name)", f.loader)
	case 0:
		return fmt.Sprintf("Nix store: its loader %s cannot be examined: %s", f.loader, f.why)
	}
	fs := f.facts.FSName
	if f.mountType != "" {
		fs = f.mountType
	}
	sysctl := f.facts.ProtectedHardlinks
	if sysctl == "" {
		sysctl = "unreadable"
	}
	if f.held {
		return fmt.Sprintf("Nix store optimised (its loader %s has %d names): a run holds such a loader, on the store's own mount (%s), owned by root "+
			"in the initial user namespace, mode %#o, and records it in run_start.link_exemptions; fs.protected_hardlinks=%s (recorded, not required)",
			f.loader, f.nlink, fs, f.facts.Mode&0o7777, sysctl)
	}
	return fmt.Sprintf("Nix store optimised (its loader %s has %d names), and a run refuses such a loader because %s: every run with a deny_read folder "+
		"(the built-in ~/.tego row included) exits 125 at every tier", f.loader, f.nlink, f.why)
}

// nixStoreFix is the fix for a store whose loaders a run refuses.
const nixStoreFix = "start tego in the machine's own user namespace (not inside a container or unshare -U), on an installed system whose " +
	"/nix/store is a local disk (a live ISO's overlay store does not qualify); see the NixOS page, section \"An optimised store\""

// checkNixStore adds the Nix store's finding to the tier-1 row (CheckLandlock), and fails that row where the store's
// loaders would be refused, before the tiers are derived from it. A machine with no store is untouched.
func (st *probeState) checkNixStore() {
	f, ok := nixStoreLoader()
	r, have := st.byID[CheckLandlock]
	if !ok || !have || !r.OK {
		return
	}
	r.Detail += "; " + f.line()
	if !f.held {
		r.OK, r.Fix = false, nixStoreFix
	}
	st.byID[CheckLandlock] = r
	for i := range st.results {
		if st.results[i].ID == CheckLandlock {
			st.results[i] = r
		}
	}
}
