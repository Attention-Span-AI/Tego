// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/attention-span-ai/tego/pkg/policy/execmatch/rows"
)

// A live.fence.exec entry on a system with a Nix store (ADR 0125 decision 2, ADR 0174 D3).
//
// On such a system every program name leads through links into one build of its package, and the build's path changes
// at each update, so an entry that had to be that path (liveExec's rule elsewhere) stopped matching the program the
// agent starts. An entry may therefore be a program's name, or a path through links, when every folder and link on the
// way is root's alone to change and the chain ends in a store file (the walk of D3, rootChain). The fence then holds
// that store file, not the name: the kernel grant, the live refusal and the launcher's stat all land on one file that
// only root names, and a lift lets that file run and nothing else. The name is looked up again at the next run's
// compile, so the entry follows an update; a run that is alive keeps the build it started with.
//
// A name leads through the first PATH folder that has it, and that folder must not be in the store: a dev shell puts
// store folders first, and which store folders it holds is the project's choice, which the agent can often edit. It is
// refused and never skipped to a later folder. Nothing here applies off a store (liveExecStore reports store false),
// where the rules of liveExec stand as they were.

// fenceHeld is one exec fence entry held as a store file.
type fenceHeld struct {
	pos Pos
	// written is the entry as written; file the store file the fence holds (LiveEntry.Value).
	written, file string
	// reached is the path the entry was found at or written as, before its links were followed.
	reached string
}

// fenceNixOS says whether the machine is NixOS, for the advice a refusal gives (a declarative install). A seam for
// tests.
var fenceNixOS = func() bool {
	_, err := os.Stat("/etc/NIXOS")
	return err == nil
}

// nixStorePresent reports whether the Nix store exists on this machine.
func nixStorePresent() bool {
	fi, err := os.Stat(wrapperStore)
	return err == nil && fi.IsDir()
}

// fenceStoreEntry is a fence entry liveExecStore held.
type fenceStoreEntry struct {
	// file is the store file the entry leads to; reached the path the entry was found at or written as; written the
	// entry's text; byName whether it was a program name.
	file, reached, written string
	byName                 bool
}

// liveExecStore decides a live.fence.exec entry on a system with a Nix store. store false leaves the entry to liveExec's
// rules as they are everywhere else: no store here, or an entry that does not lead into it. With store true, ok says
// whether the entry is held; a refusal has been reported.
func (k *compiler) liveExecStore(raw string, pos Pos) (fenceStoreEntry, bool, bool) {
	e := fenceStoreEntry{written: raw}
	if !nixStorePresent() || strings.TrimSpace(raw) == "" || strings.ContainsAny(raw, " \t") || strings.HasSuffix(raw, "/") {
		return e, false, false
	}
	switch {
	case !strings.Contains(raw, "/"):
		e.byName = true
		at, found := k.findOnPATH(raw)
		if !found {
			d := k.ds.errorf(pos, CodeExecNotOnPath, "live.fence.exec %q is not an executable on the run's PATH", raw)
			if k.rt.PATH == "" {
				d.fix("the run's PATH is empty: env.pass must include PATH (or env.set PATH=...)")
			} else if _, set := k.rt.Set["PATH"]; set {
				d.fix("searched the entries of env.set PATH (an env.set value is not shown)")
			} else {
				d.fix("searched: %s", k.rt.PATH)
			}
			return e, true, false
		}
		e.reached = at
	case filepath.IsAbs(raw):
		e.reached = filepath.Clean(raw)
		if fi, err := os.Stat(e.reached); err != nil || fi.IsDir() {
			return e, false, false
		}
	default:
		return e, false, false
	}
	real := k.resolve(e.reached)
	if !UnderStore(wrapperStore, real) {
		if setID(real) {
			k.ds.errorf(pos, CodeLiveFenceEntry, "live.fence.exec %q resolves to %s, a set-id program outside %s; a program that changes user cannot be a fence entry", raw, real, wrapperStore).
				fix("remove it; run it outside Tego")
			return e, true, false
		}
		return e, false, false
	}
	switch {
	case !UnderStore(wrapperStore, e.reached):
	case e.byName:
		k.ds.errorf(pos, CodeLiveFenceEntry, "live.fence.exec %q is found first in %s, a folder in the Nix store, as a dev shell (nix develop, nix-shell) puts there: which build it holds is chosen by the project's files, which the agent may be able to edit, so a name cannot lead there", raw, filepath.Dir(e.reached)).
			fix("start the run outside the dev shell, so the name leads through the system profile or the per-user profile (/etc/profiles/per-user/<name>), where root decides what it leads to while the agent cannot write the configuration's folder ([nixos-config-writable]), or write the store path it leads to now (%s), which names this build only", real)
		return e, true, false
	case real != e.reached:
		return e, false, false // a link that starts in the store: liveExec's refusal, with its words
	default:
		e.file = e.reached // a store path written whole: the file itself, as before names were accepted
		return e, true, true
	}
	if why := RootOnlyWritable(0, 0, hookInitialNS(), k.agentMayBeRoot()); why != "" {
		k.ds.errorf(pos, CodeLiveFenceEntry, "live.fence.exec %q goes through links that only root can change, and %s", raw, why).
			fix("write the store path it leads to now (%s), which names this build only", real)
		return e, true, false
	}
	file, why := (&wrapperWalk{}).rootChain(e.reached)
	if why != "" {
		k.ds.errorf(pos, CodeLiveFenceEntry, "live.fence.exec %q cannot be held as the program it leads to: %s, so you or the agent could change which program it names before the next run", raw, why).
			fix("%s", fenceOwnChainAdvice(real))
		return e, true, false
	}
	if !UnderStore(wrapperStore, file) {
		k.ds.errorf(pos, CodeLiveFenceEntry, "live.fence.exec %q leads to %s, outside %s", raw, file, wrapperStore).
			fix("write the store path of the program, or remove the entry")
		return e, true, false
	}
	if k.fenceRefuseStoreFile(raw, file, pos) {
		return e, true, false
	}
	e.file = file
	return e, true, true
}

// findOnPATH searches the run's PATH for name as execvp does, and returns the first match; a folder of the store is
// reported as found there, for the caller to refuse, never passed over.
func (k *compiler) findOnPATH(name string) (string, bool) {
	if k.rt.PATH == "" {
		return "", false
	}
	return (&execBuilder{k: k}).searchPath(name, strings.Split(k.rt.PATH, ":"))
}

// fenceOwnChainAdvice is the fix for a name that leads through a folder or link the person owns.
func fenceOwnChainAdvice(real string) string {
	how := "install it for every user, in a profile only root can change"
	if fenceNixOS() {
		how = "install it the declarative way (environment.systemPackages or users.users.<name>.packages)"
	}
	return how + ", or write the store path it leads to now (" + real + "), which names this build only"
}

// setID reports whether the program file p has a set-id bit.
func setID(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0
}

// fenceRefuseStoreFile refuses the store file a name or link entry reached when it cannot be held: it is not a file
// compile derives (storeFile), or it is one program file under many names (a core tool), which a fence entry would hold
// whole. It reports whether it refused.
func (k *compiler) fenceRefuseStoreFile(raw, file string, pos Pos) bool {
	if why := storeFile(file); why != "" {
		if setID(file) {
			why = "a set-id program"
		}
		k.ds.errorf(pos, CodeLiveFenceEntry, "live.fence.exec %q resolves to %s, which cannot be held: %s; a program that changes user cannot be a fence entry", raw, file, why).
			fix("remove it; run it outside Tego")
		return true
	}
	var st syscall.Stat_t
	if syscall.Stat(file, &st) != nil {
		return false
	}
	if dispatcherFile(file, &st) || fenceRowMulticall(raw) || fenceRowMulticall(filepath.Base(file)) {
		k.ds.errorf(pos, CodeLiveFenceEntry, "live.fence.exec %q is one of the core tools, which on this system are one program file (%s): a fence entry would hold every one of them", raw, file).
			fix("list %s in exec.allow and keep it blocked with tego block <run> exec %s until you need it", raw, raw)
		return true
	}
	return false
}

// fenceRowMulticall reports whether name is a tool whose row is a multi-call program (the identity rule of
// execIdentities).
func fenceRowMulticall(name string) bool {
	r := rows.Builtin().Lookup(name)
	return r != nil && r.Multicall
}

// fenceNames are the names a deny entry may speak for a held entry by: what was written, the file's own, and every
// name the file has in the folder it lies in and the folder it was reached in (fileNames), as the wrapper walks compare
// a derived file. place is where a link leads (compiler.place).
func fenceNames(s fenceStoreEntry, place func(string) string) []string {
	names, _ := fileNames(s.file, s.reached, place)
	if s.byName {
		names = append(names, s.written)
	}
	return names
}

// toolPeers are the names, other than w, that an exec.deny entry of w refuses as well because its tool is theirs
// (toolOf): python3 refuses python3.13. A fence entry that takes such an entry out is refused: the live layer holds
// one name and one file, not a tool.
func toolPeers(w string) []string {
	r := rows.Builtin().Lookup(w)
	if r == nil {
		return nil
	}
	var out []string
	for _, n := range append([]string{r.Tool}, r.Names...) {
		if n != w {
			out = append(out, n)
		}
	}
	return out
}

// followFenceWrappers is D3's walk for each held fence entry, after every contract entry's, so a file a contract entry
// and a fence entry both reach stays the contract's rule. What it derives is granted at the fence line's position, which
// markLive lists as the entry's images: refused until the entry is lifted, and run with it. The kinds an entry's files
// need (condition 3 of D3) come from the contract's exec.allow names, never from the fence, and the exec.deny and
// exec.ask lists it is compared with are the copy's, where the entry took its own deny out.
func (b *execBuilder) followFenceWrappers() {
	k := b.k
	if len(k.fenceHeld) == 0 {
		return
	}
	var dirs []string
	if k.rt.PATH != "" {
		dirs = strings.Split(k.rt.PATH, ":")
	}
	kinds := b.contractKinds()
	b.fencing = true
	defer func() { b.fencing = false }()
	speak := b.speakers(dirs)
	for _, h := range k.fenceHeld {
		w := &wrapperWalk{b: b, entry: h.written, pos: h.pos, kinds: kinds, speak: speak, source: "live.fence.exec", fence: true}
		if h.reached != h.file {
			// A note, as D3's: it says what the entry holds and asks nothing.
			k.ds.warnf(h.pos, CodeLiveFenceEntry, "live.fence.exec %q holds %s (reached through %s), looked up again at each run's start; a lift lets that file run", h.written, h.file, h.reached).plainNote()
		}
		if why := RootOnlyWritable(0, 0, hookInitialNS(), k.agentMayBeRoot()); why != "" {
			w.warn("%s %q: what its program starts is not followed: %s", w.source, h.written, why).
				fix("add the programs it starts to exec.allow by hand")
			continue
		}
		if why := storeFile(h.file); why != "" {
			w.warn("%s %q resolves to %s, which is not followed: %s", w.source, h.written, h.file, why).
				fix("add the programs it starts to exec.allow by hand")
			continue
		}
		w.followDerived(h.file, []string{h.file}, 0)
		// A file another rule already grants is not this entry's to hold, so the note leaves it out. Under the contract's
		// own rule it runs before the lift; under an earlier fence entry's it is refused until that entry is lifted.
		var held []derivedFile
		for _, d := range w.found {
			if b.addDerived(h.written, d, w.pos) {
				held = append(held, d)
			}
		}
		w.found = held
		if lines := w.foundLines(); len(lines) > 0 {
			k.ds.warnf(w.pos, CodeWrapper, "live.fence.exec %q resolves to the store wrapper %s, so these files are held with it, refused until it is lifted and allowed with it: %s",
				h.written, h.file, strings.Join(lines, ", ")).plainNote()
		}
	}
}

// contractKinds are the kinds of general interpreter and multi-call program the contract's own exec.allow names by
// name (D3 condition 3). A path entry names none, so the fence's entries, which join exec.allow as paths, add none.
func (b *execBuilder) contractKinds() map[string]bool {
	kinds := map[string]bool{}
	for _, e := range b.k.c.Exec.Allow {
		if w := strings.TrimSpace(e); w != "" && !strings.ContainsAny(w, "/ \t") {
			if kind := wrapperKind(w); kind != "" {
				kinds[kind] = true
			}
		}
	}
	return kinds
}

// fenceStoreWarnings is storePathWarnings' words for a store path written whole in live.fence.exec: it works until the
// next update or garbage collection.
func (k *compiler) fenceStoreWarnings(entries []string, key string) {
	for i, e := range entries {
		if !storePathPattern.MatchString(e) {
			continue
		}
		k.ds.warnf(k.pos(key+"."+strconv.Itoa(i)), CodeStorePath, "live.fence.exec %q names one build in /nix/store: after the next update a lift grants the old build, which the agent's program no longer reaches, and after a garbage collection the run cannot start", e).
			fix("write the program's name, which each run resolves again")
	}
}

// listedNames is names joined, cut after n with how many more there are.
func listedNames(names []string, n int) string {
	if len(names) <= n {
		return strings.Join(names, ", ")
	}
	return strings.Join(names[:n], ", ") + " and " + strconv.Itoa(len(names)-n) + " more"
}
