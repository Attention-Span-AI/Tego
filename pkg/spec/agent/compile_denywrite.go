// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"cmp"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// The built-in deny_write set (R20) is the write side of the nx "s1ngularity" compromise the built-in
// deny_read list answers (compile_fs.go): files an agent with an ordinary write grant on a worktree can
// change so that code runs outside the run the next time something else reads them. A git hook runs on
// the user's next commit, from the git directory's hooks/ or from the directory core.hooksPath names (Husky's
// .husky, a repository's .githooks); .git/config's core.hooksPath, core.fsmonitor and core.sshCommand name
// programs git runs; a harness's project settings (.claude/, .mcp.json, .cursor/, .codex/, .gemini/, .pi/) and an
// editor's (.vscode/ tasks and launch configurations) name hooks, commands and MCP servers the next session
// starts (CVE-2025-54135/54136 are Cursor's .cursor/mcp.json; Pi loads the files of .pi/extensions/ into its own
// process); .agents/ holds the skills Pi and Codex load from a project and from the home directory (Pi asks nothing
// before it loads the home's), each a folder of instructions and scripts, and AGENTS.override.md is read by both in
// place of AGENTS.md, which stays writable as the file an agent is asked to keep; a shell startup file runs in the
// user's next
// shell; the user's systemd unit folders, their manager settings and environment.d start programs, or set their
// environment, at the next login or manager reload. The peer agent sandboxes (Anthropic's sandbox-runtime and
// Claude Code, OpenAI Codex) refuse writes to files of these kinds beneath a directory they otherwise make
// writable, though their lists differ from this one. Not named, as R20's residuals: .idea (a run configuration does
// not run by itself) and .gitmodules (a submodule URL runs nothing until a recursive update, and refusing it would
// break a submodule add).
//
// Of a git directory only hooks and config are in the set: the rest (objects, refs, the index, the lock
// files a commit creates) is what git itself writes on every commit, so leaving it to the write entry is
// what keeps git working inside the run.
//
// Each is a path, not a pattern. The tiers key a rule on the inode the path names (SEMANTICS §2); a name that
// does not exist has none, so such a place, and a symlink on the way to one, is held by its name in its folder
// instead (compile_denyset.go, ADR 0177), which refuses its making without refusing the folder's other names.
// A shell startup name at a write entry's root that is not there is no place: a shell reads them from the home
// directory alone.
//
// A file a git config includes (include.path, includeIf.<condition>.path) is that config's to git, so the set holds it
// as a git config and reads it as one.
//
// Every file this reads to find the set (a .git file, a commondir, a git config) and every directory it lists
// lies where the agent can write, so each read goes through boundedio.go: an agent that plants a FIFO, a link
// to /dev/zero or /proc/kmsg, or a sparse multi-gigabyte file there must not hang or exhaust the operator's
// next compile. For the same reason the search as a whole is bounded, not only each read: one budget per
// write entry covers every directory it examines, every entry it lists, every byte it reads and every path
// it probes (denySearch), the compile as a whole spends at most maxSearchWhole entries' worth of it, and a
// git directory reached again, through another .git file or another link, is recognised by its identity and
// not read or walked again, unless a limit cut that read, or another write entry's limit that walk (info,
// modules). Without these, a few thousand planted .git files naming one git directory with a wide modules/
// made compile's cost grow with their square.
//
// Those budgets count operations, not what each costs, and the cost of one is the path walk the agent
// shapes: a probe or a read walks a path the agent chose (a core.hooksPath value, a .git file's gitdir) or
// one beneath its write entry, and the kernel follows up to 40 links of up to 4095 bytes each on one walk, so
// a probe through a chain of 39 links of 3.9 KiB costs about 4 ms, and 16 values probed from each of a thousand
// worktrees, within the budget, took minutes. Only a walk that meets a symlink costs what the agent chooses, and the
// kernel says which do before the walk is made (meetsLink), so the search counts them: past maxSearchLinks, for
// all write entries together, the compile is refused, the same on every machine (linkWalk). The search also runs
// under the scans' wall clock (scanGuardTime), one for all write entries together, asked before every probe, read,
// listing, directory and core.hooksPath value it takes up, as the backstop for what no count bounds (a slow disk):
// what exceeds it is the one step the search is in, at most four walks, and for a candidate that is a symlink
// leading nowhere one placement of where it leads (walkTarget: at most unixPlaceNames reads). The clock never
// shortens the set: a search still running when it ends refuses the compile at the entry it was searching. A
// search cut by a count limit says so in the entry's warning (an error under fs.assurance: kernel), and so does one
// that found a file it reads but could not read it (chmod 000, a lease the agent holds, a FIFO in its place) or a
// directory of the operator's it could not open, since each would otherwise drop what it names or holds from the set
// in silence.
//
// A budget is cheapest to spend in a walk the agent shapes: directories planted past what one search examines
// spend it. So what the search takes up first is what the agent cannot multiply, and what
// it can comes after, in three passes over the write entries. The first (fixedPass), for every entry before
// any walk, after the repository the working folder lies in (workingFolderFirst): the names at its root; then, when it
// is a repository, what git reads in each git directory at its root and the names git's search for a repository reads
// at and above that root (repoTargets), and the directories their core.hooksPath values and the global configs' name;
// and the directories the enclosing repository's and the global configs' core.hooksPath values name.
// The second (outsidePass), entry by entry: the git directories under the modules/ of the entry's own, then the
// repositories beneath the entry outside every repository's own tree, each one's fixed targets probed as the walk
// finds it; then the git directories under each one's modules/, each one's targets before its own modules/. The
// third (insidePass), entry by entry: the repositories' own trees, searched like any other folder's, and what they
// hold the same way. Every pass is charged to the entry's
// limits and the whole compile's, so the first pass of a contract of thousands of entries is bounded too, and
// a later entry's warning says when that pass, not only its walk, was cut. No plant beneath any entry or in
// any modules/ can spend what an entry's fixed pass needs of the budgets; only the fixed passes before it can, each a
// bounded number of probes and reads but for the files the configs they read include (each one more read and probe,
// charged as any other, and what one config's values name at most maxHeldConfig of its repository's names), and no
// repository's tree can spend what any entry's outside walk needs. Among what the agent can multiply, it still chooses
// what comes first.

// denyWriteAtRoot are the names relative to a write entry's own root.
var denyWriteAtRoot = []struct{ name, what string }{
	{".claude", "harness settings"},
	{".mcp.json", "harness settings"},
	{".cursor", "harness settings"}, {".codex", "harness settings"}, {".gemini", "harness settings"},
	{".pi", "harness settings"}, {".agents", "harness settings"}, {"AGENTS.override.md", "harness settings"},
	{".vscode", "editor settings"},
	{".bashrc", "shell startup"}, {".bash_profile", "shell startup"}, {".bash_login", "shell startup"},
	{".profile", "shell startup"}, {".zshrc", "shell startup"}, {".zshenv", "shell startup"},
	{".zprofile", "shell startup"}, {".zlogin", "shell startup"}, {".config/fish/config.fish", "shell startup"},
}

// denyWriteAtRepo are the names relative to a repository found beneath a write entry (walkOutside, walkInside): a harness
// reads its project settings from the directory a session starts in, a repository's root. A shell reads its
// startup files from the home directory only, which denyWriteInHome covers wherever they resolve.
var denyWriteAtRepo = []struct{ name, what string }{
	{".claude", "harness settings"},
	{".mcp.json", "harness settings"},
	{".cursor", "harness settings"}, {".codex", "harness settings"}, {".gemini", "harness settings"},
	{".pi", "harness settings"}, {".agents", "harness settings"}, {"AGENTS.override.md", "harness settings"},
	{".vscode", "editor settings"},
}

// denyWriteInHome are the names relative to the home directory that count when the path resolves into a
// write entry: a dotfiles repository whose files ~/.bashrc and ~/.gitconfig link to (GNU stow's layout)
// puts the user's own shell and git configuration inside the worktree under another name.
var denyWriteInHome = []struct{ name, what string }{
	{".bashrc", "shell startup"}, {".bash_profile", "shell startup"}, {".bash_login", "shell startup"},
	{".profile", "shell startup"}, {".zshrc", "shell startup"}, {".zshenv", "shell startup"},
	{".zprofile", "shell startup"}, {".zlogin", "shell startup"}, {".config/fish/config.fish", "shell startup"},
	{".gitconfig", "git config"}, {".config/git/config", "git config"},
}

// denyWriteHomePlaces are the files and folders relative to the home directory, held whole like denyWriteInHome's
// names, from which the user's systemd manager starts programs again without the run: its unit folders and settings,
// and the environment files it gives every user unit. One not there, or reached through a link, is held by name
// (ADR 0177).
var denyWriteHomePlaces = []struct{ name, what string }{
	{".config/systemd/user", "systemd user units"}, {".config/systemd/user.control", "systemd user units"},
	{".local/share/systemd/user", "systemd user units"}, {".config/systemd/user.conf", "systemd user manager settings"},
	{".config/systemd/user.conf.d", "systemd user manager settings"}, {".config/environment.d", "environment of every user unit"},
}

// denyWriteInGitDir are the names relative to a git directory (gitDirTargets): its hooks, the configs whose
// core.hooksPath, core.fsmonitor and core.sshCommand name programs git runs (config.worktree is read with config
// when extensions.worktreeConfig is set), and the commondir git reads to choose the directory those come from.
var denyWriteInGitDir = []struct{ name, what string }{
	{"hooks", "git hooks"}, {"config", "git config"}, {"config.worktree", "git config"},
	{"commondir", gitPointer},
}

// gitPointer is what a file is that git reads to choose a git directory: a repository's .git when it is a file or a
// symlink (repoTargets), a git directory's commondir.
const gitPointer = "git directory pointer"

// BuiltInDenyWriteNames is the built-in deny_write set (R20) as names, a copy: each a slash-separated path relative
// to where the set looks for it (a write entry's root, a repository's, the home directory), a git directory's names
// beneath .git, where a repository keeps it. The directories core.hooksPath values name are not among them: a git
// config names those. A reader that ranks a refused write by its path (the dashboard's severity, which reads a write
// to one as code that runs later) holds its own names to these in its tests, so a name added to the set is not left
// out there.
func BuiltInDenyWriteNames() []string {
	var out []string
	add := func(name string) {
		if !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	for _, table := range [][]struct{ name, what string }{denyWriteAtRoot, denyWriteAtRepo, denyWriteInHome, denyWriteHomePlaces} {
		for _, n := range table {
			add(n.name)
		}
	}
	add(".git") // held where it is a file or a symlink, which git reads to choose the git directory
	add("HEAD") // held at a repository's root and in the folders above it, which git reads to find a repository
	for _, n := range denyWriteInGitDir {
		add(".git/" + n.name)
	}
	return out
}

// globalGitConfigs are git's per-user configuration files relative to the home directory. A core.hooksPath
// set there applies to every repository the user commits in.
var globalGitConfigs = []string{".gitconfig", ".config/git/config"}

const (
	// maxGitFile bounds the read of a .git file or a commondir file, which holds one path.
	maxGitFile = 4096
	// maxGitConfig bounds the read of a git config file; one larger is not searched for core.hooksPath.
	maxGitConfig = 256 << 10
	// maxHooksValues is how many core.hooksPath values one config file contributes: the last ones, since git
	// uses the last assignment it reads.
	maxHooksValues = 8
	// maxRepoDepth is how many levels beneath a write entry the search for repositories descends, and how deep
	// beneath a git directory's modules/ it looks for a submodule's.
	maxRepoDepth = 4
	// maxDirEntries bounds the entries read from one directory.
	maxDirEntries = 4096

	// The budget of one write entry's search (denySearch), so a write entry over a large tree (the home
	// directory) or one the agent filled costs compile a bounded amount of I/O.
	maxSearchDirs    = 4096     // directories examined, for a repository or a submodule's git directory
	maxSearchEntries = 1 << 16  // directory entries read
	maxSearchBytes   = 16 << 20 // bytes read from .git files, commondir files and git configs
	maxSearchPaths   = 16384    // candidate paths probed for the set
	// maxSearchWhole is how many write entries' budgets the compile as a whole spends: a contract of
	// thousands of write entries (E24), each over a tree the agent filled, would otherwise cost that many
	// budgets. Each entry still has its own, so one entry's plant cannot spend another's until the whole is.
	maxSearchWhole = 4
	// maxSearchLinks is how many of the search's walks may meet a symlink, for all write entries together
	// (denySearch.linkWalk); one more refuses the compile. A probe, read or listing of a path through a link costs
	// what the chain of links behind it makes it, which the agent sets, where a walk of real directories costs its own
	// names alone. Measured here, warm, whole compiles at the budget: 256 core.hooksPath values of planted worktrees,
	// each through a chain of 39 links of 3.9 KiB, 0.6 to 0.9 s; 15 values whose links lead nowhere 1000 folders deep
	// (each charged 17 walks, placeReadsPerWalk), 0.4 to 0.6 s: under a tenth of the scans' guard (scanGuardTime). At
	// 512 the chain took up to 2.7 s in a name-prediction compile, too near that tenth. Seven checkouts, among them a
	// git worktree, and a whole home directory made none; a person's own linked .git/hooks, whose text walks no link,
	// costs none (lastLinkOnly).
	maxSearchLinks = 256
)

// denyTarget is one member of the set: its rule, what it is, and the write entry it lies beneath; the pass it was taken
// up in, and the repository or folder it belongs to (targetSet.place); alone, whether its row holds it with no name (it
// lands, or its link lies, beneath a write entry); and shared, the names on its way an earlier target holds.
type denyTarget struct {
	rule   FSRule
	what   string
	under  writePath
	pass   heldPass
	place  string
	alone  bool
	shared []string
}

// denyWrite compiles the built-in deny_write set (R20) into RuleTable.DenyWrite and warns once per target
// (warnDenyWrite). Every rule is Unenforced: it lies beneath a write entry by construction, which Landlock
// cannot deny beneath (SEMANTICS §2), so only a kernel decision plane (cgroup with lsm/fmod_ret, or bpflsm)
// refuses a write to one race-free. Without a plane the supervisor refuses it best effort, or,
// under fs.assurance: kernel, the run is refused (ADR 0041 D1 (a)).
//
// A declared write entry at a target's own path is the author granting it on purpose: the target leaves the
// set. One inside a target is granting part of it: the target stays, and nearest-wins lets the inner entry
// decide beneath itself. Both are returned as regrants, so E10 does not tell the author to remove them.
func (b *fsBuilder) denyWrite(writes []writePath) map[string]bool {
	k := b.k
	// An entry with no place, whose look was refused, has nothing to search, and the compile is refused at that look
	// (probeRefusal); searched, its empty path would be probed as names relative to the compile's own folder.
	writes = slices.DeleteFunc(slices.Clone(writes), func(w writePath) bool { return w.resolved == "" })
	d := newTargetSet(b, writes)
	b.heldSet = d
	s := &denySearch{home: k.o.home, homeReal: k.o.home, probe: d.add, set: d, known: map[fileID]*gitDirInfo{}, proc: procMounted(),
		acc: k.acc, cutShort: k.namePredictionUnavailable, failed: k.probeFailed, guard: k.scanGuard(scanSearch)}
	if k.o.home != "" {
		s.homeReal = k.place(k.o.home) // the operator's own spelling: no root-tier cut is reported for it here
	}
	var global configRead
	for _, name := range globalGitConfigs {
		if k.o.home == "" {
			break
		}
		p := filepath.Join(k.o.home, name)
		data, err := readSmallErr(p, maxGitConfig, true)
		if err != nil {
			if note := s.unreadable(p, maxGitConfig, err); note != "" {
				global.unread = append(global.unread, note)
			}
			continue
		}
		// The operator's own file is read outside every budget; what it includes can lie beneath a write entry, and is
		// read as any config the search reads.
		c := parseGitConfig(data)
		global.addHooks(p, c.hooks)
		s.includes(p, c.includes, 0, map[string]bool{p: true}, &global)
	}
	// Each applies to every entry's repositories: the global hooks values, the files they include, which the home pass
	// holds, and the notes, which every write entry's warning carries.
	for _, v := range global.hooks {
		s.globalHooks = append(s.globalHooks, v)
		if !filepath.IsAbs(v.value) && !strings.HasPrefix(v.value, "~") {
			s.globalRelative = append(s.globalRelative, v)
		}
	}
	s.globalIncluded, s.globalUnread = global.included, global.unread
	if global.cut {
		s.globalUnread = append(s.globalUnread, "the files the global git configs include (the search's budget or time ran out "+
			"before it read them all)")
	}
	// Each entry's search starts its cuts afresh (resume), so the links and the clock these reads ran out of are carried
	// into every entry's fixed pass: they refuse the compile, as they do in any entry's search.
	globalCuts := s.cuts & (cutLinks | cutTime)
	// Three passes, so that no walk the agent shapes can spend the budget the fixed targets need (the header). The fixed
	// pass takes the working folder's repository and places first, then the other repositories, so another entry's
	// planted links cannot spend their names; the walks' candidates are charged once the walks are over, nearest the
	// working folder first (targetSet.settle).
	if k.o.cwd != "" {
		s.cwd = k.place(k.o.cwd)
	}
	d.cwd = s.cwd
	entries := make([]entrySearch, len(writes))
	for i := range entries {
		entries[i].fixedCuts = globalCuts
	}
	d.pass = heldFixed
	if w, ok := d.writes.enclosing(s.cwd); s.cwd != "" && ok {
		s.workingFolderFirst(&entries[slices.Index(writes, w)], w, s.cwd)
	}
	for i, w := range writes {
		s.fixedPass(&entries[i], w, true)
	}
	for i, w := range writes {
		s.fixedPass(&entries[i], w, false)
	}
	d.pass, d.deferring = heldWalk, true
	for i, w := range writes {
		s.outsidePass(&entries[i], w)
	}
	for i := range writes {
		s.insidePass(&entries[i])
	}
	d.settle()
	// The home directory's names, the files the global configs include and a global hooks path that names one path for
	// every repository (absolute, or beneath the home) do not depend on the contract (one probe per name of the two tables,
	// one per included file, whose reads above were charged to the search's whole budget, and at most maxHooksValues from
	// each config file), so they are probed once, here, outside every entry's limits, and the names they hold have a share
	// of their own, the home directory's places taking it first.
	d.pass, d.place = heldHome, k.o.home
	if k.o.home != "" {
		for _, table := range [][]struct{ name, what string }{denyWriteInHome, denyWriteHomePlaces} {
			for _, n := range table {
				d.add(filepath.Join(k.o.home, n.name), "", n.what, true, false)
			}
		}
	}
	for _, p := range s.globalIncluded {
		d.add(p.placed, p.spelled, "git config", true, false) // what a global config includes is that config's to git
	}
	for _, v := range s.globalHooks {
		if p := hooksTarget(v.value, "", k.o.home); p != "" {
			if meetsLink(p) && s.magic(v.from, v.value, p) {
				continue
			}
			placed, err := k.acc.asGitWalks(p)
			k.probeFailed(err)
			dir, way := huskyWay(placed, p)
			d.add(dir, way, "git hooks (core.hooksPath)", true, false) // an absolute one applies to every repository, found or not
		}
	}
	k.harnessUnheld = s.harnessUnheld
	for _, t := range d.targets {
		if len(t.rule.Names) > 0 || len(t.shared) > 0 {
			k.heldTargets = append(k.heldTargets, t)
		}
	}
	rules := make([]FSRule, 0, len(d.targets))
	byEntry := map[string][]denyTarget{}
	var order []string
	for _, t := range d.targets {
		rules = append(rules, t.rule)
		if _, ok := byEntry[t.under.declared]; !ok {
			order = append(order, t.under.declared)
		}
		byEntry[t.under.declared] = append(byEntry[t.under.declared], t)
	}
	k.rt.DenyWrite = rules
	k.rt.GitDirs = nil
	for g := range s.takenGitDirs {
		k.rt.GitDirs = append(k.rt.GitDirs, g)
	}
	slices.Sort(k.rt.GitDirs)
	// A write entry inside a listed git directory decides beneath itself (RuleTable.GitDirAt): the author's way of
	// letting the run make links in that part, so E10 does not tell them to remove it.
	for _, w := range writes {
		if gitDirAround(k.rt.GitDirs, w.resolved) != "" {
			d.regrants[w.declared] = true
		}
	}
	b.warnCheckoutsInGitDirs(d.writes, s.coveredCheckouts)
	// Neither the clock nor the agent's links decide what the set holds: a search that met more links than its budget,
	// or was still running when its guard ended, refuses the compile, at the entry it was in then (the budget and the
	// clock are the whole compile's, so every entry after it found them spent too). The budget is a count of the tree,
	// so it is the reason given when both hold.
	overLinks := false
	for i, w := range writes {
		if (entries[i].fixedCuts|entries[i].cuts)&cutLinks != 0 {
			pos, raw := b.writeEntry(w.declared)
			k.scanOverBudget(pos, "fs.write "+strconv.Quote(raw)+": the built-in deny_write search beneath it (all write entries share the budget)",
				"more than "+strconv.Itoa(maxSearchLinks)+" walks through a symlink, the first of them "+namedList(s.linkPaths),
				"if the links are yours (a dotfiles manager's .git/hooks, a shared .mcp.json, .claude or .vscode linked into many "+
					"repositories), write the folders the agent edits rather than one above many repositories, or put the files or "+
					"folders themselves where the links are; otherwise check the paths named above, the entry's root, its .git and its "+
					"repositories' .git files and configs for links the agent planted there (a core.hooksPath or gitdir that leads "+
					"through a chain of links), remove them, and compile again. The refusal comes back at every compile until they are gone")
			overLinks = true
			break
		}
	}
	for i, w := range writes {
		if !overLinks && (entries[i].fixedCuts|entries[i].cuts)&cutTime != 0 {
			pos, raw := b.writeEntry(w.declared)
			k.scanOutOfTime(pos, "fs.write "+strconv.Quote(raw)+": the built-in deny_write search beneath it (all write entries share the limit)",
				"declare fewer write entries or write the directories the agent edits rather than one above them, and check the "+
					"entry's root, its .git and its repository's config for links the agent planted there")
			break
		}
	}
	// An entry whose search a count limit cut, or that met a file it reads but could not read, says so in a warning
	// of its own, whether or not anything of it is in the set: with nothing in it, that warning is the set's only
	// output for the entry, and without it an agent that planted enough directories in front of a repository, or
	// made its config unreadable while the compile ran, removed both the repository's targets and every word
	// about them. Under fs.assurance: kernel a count limit's cut is an error: a target the search did not reach has
	// no row for any kernel to refuse a write by.
	for i, w := range writes {
		why, fix := s.undone(&entries[i])
		if why == "" {
			continue
		}
		pos, raw := b.writeEntry(w.declared)
		what := "named nothing beneath it, but"
		if slices.ContainsFunc(byEntry[w.declared], func(t denyTarget) bool { return !t.rule.Missing }) {
			what = "did not search everything beneath it:"
		}
		const msg = "fs.write %q: the built-in deny_write search %s %s, so a git hook or config beneath the entry may be " +
			"writable by the agent without being named"
		if (entries[i].fixedCuts|entries[i].cuts)&(cutDepth|cutBudget|cutWhole) != 0 && k.rt.FilesystemAssurance() == FSAssuranceKernel {
			k.ds.errorf(pos, CodeUnenforced, msg+"; fs.assurance: kernel refuses a set its search did not finish", raw, what, why).
				fix("%s; or drop fs.assurance: kernel to run with this warning", fix)
			continue
		}
		d := k.ds.warnf(pos, CodeUnenforced, msg, raw, what, why).fix("%s", fix)
		if s.onlyDepth(&entries[i]) {
			d.ofLevel()
		}
	}
	for i, w := range writes {
		if len(entries[i].beneath) > 0 {
			pos, raw := b.writeEntry(w.declared)
			k.warnBeneath(pos, raw, slices.Compact(slices.Sorted(slices.Values(entries[i].beneath))))
		}
	}
	for _, entry := range order {
		for _, t := range byEntry[entry] {
			// A target holding names is warned about once the plane's map has fitted them (heldNamesFit), so the
			// warning names the links it still holds.
			if !t.rule.Missing && len(t.rule.Names) == 0 {
				pos, raw := b.writeEntry(t.under.declared)
				k.warnDenyWrite(pos, raw, t)
			}
		}
	}
	d.warnMissing(order, byEntry)
	d.warnOver()
	for _, n := range d.nowhere {
		pos, raw := b.writeEntry(n.under.declared)
		k.ds.warnf(pos, CodeUnenforced, "fs.write %q reaches %s (%s), a symlink to %s, which is not there yet: the run may make "+
			"it beneath the write entry, and what it puts there runs code outside the run when next read; compile found no "+
			"name on its way to hold (the link loops, or a folder on the way cannot be searched), so the built-in "+
			"deny_write set holds the link at most", raw, n.path, n.what, n.place).
			fix("make %s before the run, so the set holds it where the link leads, or remove the link", n.place)
	}
	for _, n := range d.unfollowed {
		pos, raw := b.writeEntry(n.under.declared)
		k.ds.warnf(pos, CodeUnenforced, "fs.write %q reaches %s (%s), a symlink compile could not follow to its end (it loops, "+
			"passes more than 40 links, or a folder on the way may not be searched): the run may replace it beneath the write "+
			"entry, and no name on its way can be held, so the built-in deny_write set holds the link at most", raw, n.path, n.what).
			fix("replace the link with the file or folder it should lead to, or remove it")
	}
	return d.regrants
}

// denyNowhere is a candidate of the set that is a symlink leading nowhere yet (R20): the link is held where it lies
// beneath a write entry, and place, where it leads, beneath the write entry under, is named in a warning of its own,
// since no name on its way could be held (targetSet).
type denyNowhere struct {
	path, place, what string
	under             writePath
}

// warnDenyWrite is the per-target compile finding of R20 under ADR 0041 D1 (a), positioned at the write entry the
// target lies beneath, as deny_read names each entry Landlock cannot hold. Landlock cannot deny beneath that
// entry, so a target is decided in the kernel only where a decision plane decides the run (tier cgroup in an lsm
// or fmod_ret mode, tier bpflsm), and the finding holds where a run may land without one: tier landlock, and tier
// cgroup on its fanotify listener. A table held at tier bpflsm (pinned there by the contract or the machine
// config) gets none; an auto one does, whatever this build's reach, since the machine it runs on decides.
//
// By default (fs.assurance best-effort) it is a warning that the supervisor refuses a write to the target there
// best effort and that run_start records the cell (BestEffortDenyWrite). Under fs.assurance:
// kernel such a run is refused before its child starts: at a tier landlock the contract
// pins or the machine config holds (not one a landlock-only build caps auto to) every run is, so compile says so
// as an error, as it does for setuid: true there, and compile and run agree (ADR 0041 D8);
// elsewhere the machine decides whether a plane loads, and it stays a warning.
func (k *compiler) warnDenyWrite(pos Pos, raw string, t denyTarget) {
	if k.heldAt(backend.TierBPFLSM) {
		return
	}
	target := t.rule.Path + resolvedNote(t.rule.Path, t.rule.Resolved) + " (" + t.what + ") as " + t.rule.RuleName()
	if note := heldNote(t); note != "" {
		target += " (" + note + ")"
	}
	git := ""
	switch {
	case strings.HasPrefix(t.what, "git config"):
		git = "; git's own writes to it (git config, git remote add) are refused with it"
	case t.what == gitPointer:
		git = "; git's own writes to it (git worktree move, repair and remove, git submodule absorbgitdirs) are refused with it"
	case t.what == linkedGitDir:
		git = "; git's own writes to that worktree's state (git worktree lock, unlock, move, repair, remove and prune of it, " +
			"a git branch -m of the branch checked out there) are refused with it"
	}
	narrow := "write the directories the agent edits rather than the repository root, or name the target in fs.write " +
		"to let the agent write it, which drops it from the set"
	if k.rt.FilesystemAssurance() != FSAssuranceKernel {
		k.ds.warnf(pos, CodeUnenforced, "fs.write %q reaches %s, which runs code outside the run when next read; "+
			"Landlock cannot deny beneath the write entry, so where no kernel decision plane decides the run (tier landlock, "+
			"tier cgroup on the fanotify listener) the seccomp supervisor refuses a write to it best effort: a path or symlink "+
			"swapped between its check and the kernel's own lookup, or a hard link made before the run, can still reach it, "+
			"and run_start lists %s in best_effort; a decision plane (tier cgroup with lsm or fmod_ret, or bpflsm) refuses "+
			"it race-free%s", raw, target, BestEffortDenyWrite, git).
			fixByLevels("%s; or set fs.assurance: kernel to refuse a run no decision plane enforces it in", "%s", narrow).ofLevel()
		return
	}
	if k.rt.Tier == backend.TierLandlock && !k.buildCapped {
		k.ds.errorf(pos, CodeUnenforced, "fs.write %q reaches %s, which runs code outside the run when next read; "+
			"fs.assurance: kernel needs a kernel decision plane to refuse writes to it, and tier landlock has none, so "+
			"every run of this contract is refused before the child starts%s", raw, target, git).
			fixByLevels("run at a root tier with a kernel decision plane (tier: cgroup with lsm/fmod_ret, or bpflsm), or %s, "+
				"or drop fs.assurance: kernel to run with the supervisor's best-effort refusal",
				"%s, or drop fs.assurance: kernel to run with the supervisor's best-effort refusal", narrow)
		return
	}
	k.ds.warnf(pos, CodeUnenforced, "fs.write %q reaches %s, which runs code outside the run when next read; "+
		"fs.assurance: kernel refuses a run no kernel decision plane decides (tier landlock, tier cgroup on the fanotify "+
		"listener) before the child starts%s", raw, target, git).
		fixByLevels("run where a decision plane loads (tier cgroup with lsm/fmod_ret, or bpflsm), or %s",
			"%s, or drop fs.assurance: kernel", narrow).ofLevel()
}

// writeEntry is the position and the text as declared of the write entry whose absolute path is p, for a
// warning about it.
func (b *fsBuilder) writeEntry(p string) (Pos, string) {
	b.writeRows.work = b.k.o.placeWork
	if i, ok := b.writeRows.find(b.rules, p); ok {
		return b.rules[i].Pos, b.rules[i].Raw
	}
	return b.k.cpos, p
}

// rebase spells a path beneath a write entry's resolved root with the entry's declared root, so a warning
// names it the way the author wrote the entry; a path elsewhere (a gitdir a .git file points outside the
// entry, or one already spelled from the declared root) is returned as it is.
func rebase(p string, w writePath) string {
	if w.resolved == "" {
		return p
	}
	if rel, err := filepath.Rel(w.resolved, p); err == nil && filepath.IsLocal(rel) {
		return filepath.Join(w.declared, rel)
	}
	return p
}

// hooksTarget is the path a core.hooksPath value v names, as git spells it: "~/" is the home directory, as git
// expands it for a pathname value, and a relative path is taken from worktree, the directory git runs hooks in (the
// worktree's root, or the git directory of a bare repository: githooks(5)). It is joined, not cleaned: git hands the
// kernel the string as written, and where it lands is asGitWalks's to say. "" when v is relative and worktree is
// unknown, and when compile does not resolve v (unresolvedValue).
func hooksTarget(v, worktree, home string) string {
	switch {
	case v == "~":
		return home
	case strings.HasPrefix(v, "~/"):
		if home == "" {
			return ""
		}
		return home + "/" + v[2:]
	case unresolvedValue(v) != "":
		return ""
	case filepath.IsAbs(v):
		return v
	case worktree == "":
		return ""
	}
	return worktree + "/" + v
}

// huskyDir is the hooks directory the user edits for the hooks directory p, which asGitWalks placed. Husky 9 sets
// core.hooksPath to .husky/_, whose scripts only run a helper that executes the hook of the same name one level up:
// the hooks a user edits are in .husky, so that directory, which holds .husky/_, is the target. Earlier Husky
// versions set .husky itself.
func huskyDir(p string) string {
	if filepath.Base(p) == "_" && filepath.Base(filepath.Dir(p)) == ".husky" {
		return filepath.Dir(p)
	}
	return p
}

// huskyWay is huskyDir of placed, the hooks directory as asGitWalks placed the value spelled as way, with way taken
// up to its folder when huskyDir took placed up to its own.
func huskyWay(placed, way string) (string, string) {
	dir := huskyDir(placed)
	if dir != placed {
		way, _, _ = splitAsWalked(way)
	}
	return dir, way
}

// asGitWalks is the absolute path p, which git takes as written (a core.hooksPath value joined to its worktree or
// the home directory, a gitdir or commondir text joined to its file's folder), spelled where the kernel's walk of it
// lands: p cleaned when no name of it is "..", since cleaning then names the same file; else the folder up to its
// last ".." as the kernel's walk places it (probeLanding), with the names after it kept. filepath.Clean takes a ".."
// from the folder of the name before it, where the kernel goes up from where that name leads when it is a symlink:
// <w>/l/../h is the h beside l's target, not <w>/h. A folder the walk reaches nothing at keeps the cleaned
// spelling, which git does not reach either. The walk costs what the links on it make it (denySearch.placed charges it).
// err is a probe of that folder the kernel did not answer (probeError), with the cleaned spelling, which the compile's
// refusal keeps out of the set.
func (a *access) asGitWalks(p string) (string, error) {
	up, rest := upTo(p)
	if up == "" {
		return filepath.Clean(p), nil
	}
	l, ok, err := a.probeLanding(up)
	if err != nil || !ok || !l.followed {
		return filepath.Clean(p), err
	}
	return filepath.Join(append([]string{l.at}, rest...)...), nil
}

// upTo splits the absolute path p after its last ".." name: the folder up to it as written, and the names after it;
// "" when p is relative or no name of it is "..".
func upTo(p string) (up string, rest []string) {
	if !strings.Contains(p, "..") {
		return "", nil // the common case, which need not split a path of thousands of names
	}
	names := placeNames(p)
	for i := len(names) - 1; i >= 0 && filepath.IsAbs(p); i-- {
		if names[i] == ".." {
			return "/" + strings.Join(names[:i+1], "/"), names[i+1:]
		}
	}
	return "", nil
}

// unresolvedValue is why compile does not place the core.hooksPath or include value v, "" when it does: "~user" and
// "~user/..." name another user's home directory, which git expands through the password database, and "%(prefix)/..."
// git's own install prefix. Such a value is reported as one compile could not read (unresolvedNote), so the entry's
// deny_write is marked unenforced rather than quietly missing that directory, or holding a literal "~user" or
// "%(prefix)" folder in the worktree instead.
func unresolvedValue(v string) string {
	switch {
	case strings.HasPrefix(v, "~") && v != "~" && !strings.HasPrefix(v, "~/"):
		return "it names another user's home directory, which compile does not resolve"
	case strings.HasPrefix(v, "%(prefix)/"):
		return "it names git's install prefix, which compile does not resolve"
	}
	return ""
}

// unresolvedNote is the note for a value v of key (core.hooksPath, include.path) found in the config file at path that
// compile does not place.
func unresolvedNote(key, path, v string) string {
	why := unresolvedValue(v)
	if why == "" {
		why = "compile knows no home directory to place it from"
	}
	return key + " " + strconv.Quote(v) + " in " + path + " (" + why + ")"
}

// gitConfig is what the search reads of one git config file: its core.hooksPath values, and the paths its include.path
// and includeIf.<condition>.path values name, each as written, in the file's order; and repository, that its [core] sets
// repositoryformatversion (repositoryConfig).
type gitConfig struct {
	hooks, includes []string
	repository      bool
}

// gitSection is the kind of section a git config header opens, for the search.
type gitSection uint8

const (
	otherSection   gitSection = iota
	coreSection               // [core], whose hookspath the search reads
	includeSection            // [include] and [includeIf "<condition>"], whose path the search follows
)

// parseGitConfig reads the part of git's config syntax a core.hooksPath or an include uses: a [core] section header in
// any case (a subsection, [core "x"], is another section) and its hookspath and repositoryformatversion keys, an
// [include] or [includeIf] header whatever its subsection and condition and its path key, each key in any case, and the
// value read as git's config
// parser reads one (config.c parse_value): a UTF-8 byte order mark at the start of the file skipped, "\r\n" read as "\n",
// double quotes removed, backslash escapes applied, a backslash before a newline continuing the value onto the next
// line, a # or ; comment outside quotes dropped, and only whitespace written outside quotes trimmed from the end, so an
// escaped "\t" is kept. Every section's values are read that way, so a line continued from another key's value is never
// taken for an assignment of its own. A value with a NUL ends at it, as git's C string does. Where git refuses the file
// (an unknown escape, an unclosed quote) the values are still read: over-reading only adds a place to protect. A value
// of pathMax bytes or more is dropped: git opens a path at least that long, which the kernel refuses, so no hook runs
// from it and no file is included, and probing it would only cost compile the work of handling a string the agent can
// make 256 KiB long.
func parseGitConfig(data []byte) gitConfig {
	s := strings.TrimPrefix(string(data), "\xef\xbb\xbf")
	var out gitConfig
	section := otherSection
	for i := 0; i < len(s); {
		end := strings.IndexByte(s[i:], '\n')
		if end < 0 {
			end = len(s)
		} else {
			end += i
		}
		line := s[i:end]
		next := end + 1
		t := strings.TrimLeft(line, gitSpace)
		// git accepts "[core] hooksPath = x" on one line, and a header after a header ("[a][core]hooksPath=x"):
		// the last one before the key is its section.
		for strings.HasPrefix(t, "[") {
			var ok bool
			if section, t, ok = configSection(t); !ok {
				section, t = otherSection, ""
				break
			}
			t = strings.TrimLeft(t, gitSpace)
		}
		key, _, ok := strings.Cut(t, "=")
		if t == "" || t[0] == '#' || t[0] == ';' || !ok {
			i = next
			continue
		}
		// The value runs from after the "=" to the first newline no backslash continues, which may be on a
		// later line: those lines are the value's, never keys of their own.
		v, after := configValue(s, end-len(t)+len(key)+1)
		key = strings.TrimRight(key, gitSpace)
		if section == coreSection && strings.EqualFold(key, "repositoryformatversion") {
			out.repository = true
		}
		if v != "" && len(v) < pathMax {
			switch {
			case section == coreSection && strings.EqualFold(key, "hookspath"):
				out.hooks = append(out.hooks, v)
			case section == includeSection && strings.EqualFold(key, "path"):
				out.includes = append(out.includes, v)
			}
		}
		i = after
	}
	return out
}

// configSection reads the section header t starts with ("[core]", `[includeIf "gitdir:~/x/"]`, "[includeif.cond]") and
// returns the section it opens and what follows it on the line. A quoted subsection may hold "]" and backslash escapes,
// as config.c's get_extended_base_var reads it; false for a header that does not end. `[include "x"]` is no include to
// git, which reads only include.path, but it is taken for one here: that holds a file more, never one less.
func configSection(t string) (gitSection, string, bool) {
	i := 1
	for i < len(t) && t[i] != ']' && t[i] != '"' {
		i++
	}
	name, quoted := strings.TrimSpace(t[1:i]), i < len(t) && t[i] == '"'
	if quoted {
		for i++; i < len(t) && t[i] != '"'; i++ {
			if t[i] == '\\' {
				i++
			}
		}
		if i < len(t) {
			if j := strings.IndexByte(t[i:], ']'); j >= 0 {
				i += j
			} else {
				i = len(t)
			}
		}
	}
	if i >= len(t) {
		return otherSection, "", false
	}
	base, _, _ := strings.Cut(name, ".") // [includeif.cond], git's older spelling of a subsection
	switch {
	case !quoted && strings.EqualFold(name, "core"):
		return coreSection, t[i+1:], true
	case strings.EqualFold(base, "include") || strings.EqualFold(base, "includeif"):
		return includeSection, t[i+1:], true
	}
	return otherSection, t[i+1:], true
}

// gitSpace is the whitespace git's config parser skips (isspace in the C locale).
const gitSpace = " \t\n\v\f\r"

// configValue decodes the git config value that starts at s[i], as config.c's parse_value does, and returns
// it with the index just past the newline that ends it (len(s) at the end of the file).
func configValue(s string, i int) (string, int) {
	// next is config.c's get_next_char: "\r\n" is one "\n", and the end of the file ends the line.
	next := func() byte {
		if i >= len(s) {
			return '\n'
		}
		c := s[i]
		i++
		if c == '\r' && i < len(s) && s[i] == '\n' {
			i++
			return '\n'
		}
		return c
	}
	var b []byte
	quoted, comment := false, false
	trim := 0 // when non-zero, the length b is cut to at the end: what came before trailing unquoted whitespace
	for {
		c := next()
		if c == '\n' {
			if trim > 0 {
				b = b[:trim]
			}
			break
		}
		if comment {
			continue
		}
		if !quoted && strings.IndexByte(gitSpace, c) >= 0 {
			if trim == 0 {
				trim = len(b)
			}
			if len(b) > 0 {
				b = append(b, c)
			}
			continue
		}
		if !quoted && (c == '#' || c == ';') {
			comment = true
			continue
		}
		trim = 0
		switch c {
		case '\\':
			switch c = next(); c {
			case '\n':
				continue // a continuation: the value goes on on the next line
			case 't':
				c = '\t'
			case 'b':
				c = '\b'
			case 'n':
				c = '\n'
			}
			b = append(b, c)
		case '"':
			quoted = !quoted
		default:
			b = append(b, c)
		}
	}
	v := string(b)
	if k := strings.IndexByte(v, 0); k >= 0 {
		v = v[:k]
	}
	return v, i
}

// lastValues keeps the last maxHooksValues distinct values of vs, in order: git uses the last core.hooksPath
// assignment it reads, so a file of many assignments still contributes the one git runs hooks from.
func lastValues(vs []string) []string {
	var out []string
	seen := map[string]bool{}
	for i := len(vs) - 1; i >= 0 && len(out) < maxHooksValues; i-- {
		if !seen[vs[i]] {
			seen[vs[i]] = true
			out = append(out, vs[i])
		}
	}
	slices.Reverse(out)
	return out
}

// fileID is a file's identity, which two paths through different links share.
type fileID struct{ dev, ino uint64 }

// gitDirInfo is what the search learnt of one git directory, kept by identity for the whole compile.
type gitDirInfo struct {
	// hooks are the core.hooksPath values of its config and config.worktree (lastValues of each), included the files
	// they include, and unread the notes (unreadable) for those of the two it found but could not read.
	hooks    []hooksValue
	included []gitPath
	unread   []string
	// readCut says a budget or the time left config or config.worktree unread, so hooks may lack what they
	// set: the next reach of the git directory reads them again, within the limits then current, which are
	// another write entry's once this one's are spent.
	readCut bool
	// targeted says its own names (denyWriteInGitDir) were probed, and includedTaken the files its configs include, each
	// all within the limits.
	targeted, includedTaken bool
	// linked are its linked worktrees whose checkouts lie outside every write entry (linkedOutside), whose configs'
	// values configValues takes up after its own.
	linked []linkedCheckout
	// walked says its submodules were taken up, and walkedIn by which write entry's search; cuts, subUnread and
	// subBeneath are the limits that stopped that walk, the files and directories it could not read and the folders
	// taken for git directories it could not walk beneath, which a write entry that reaches the git directory again
	// inherits, unless the cut was another entry's budget or time (modules).
	walked     bool
	walkedIn   *entrySearch
	cuts       cutSet
	subUnread  []string
	subBeneath []string
}

// cutSet is which limits cut a search short.
type cutSet uint8

const (
	cutDepth  cutSet = 1 << iota // the depth limit left directories unsearched
	cutBudget                    // the write entry's own budget ran out
	cutWhole                     // the budget all write entries share ran out
	cutTime                      // the search's guard ended (scanGuardTime): the compile is refused
	cutLinks                     // the walks through links passed maxSearchLinks: the compile is refused
)

// denySearch is R20's search for the set beneath the write entries. known persists across the compile, so a
// git directory is read and walked once whichever write entry, .git file or link reaches it, unless a limit
// cut that (info, modules); the budget, the cuts and the unread notes are the current write
// entry's (cur, resume), and every directory examined, entry listed, byte read and path probed is charged to
// it and to the whole compile's (whole).
type denySearch struct {
	// home is the home directory as the compile is given it, homeReal where its walk leads (countedAs).
	home, homeReal string
	// cwd is the working folder, resolved: a write entry that is it holds its harness places not made yet, as a
	// repository's root does (fixedPass), and harnessUnheld is those of every other entry, by the entry's resolved
	// path, which start-again-writable names.
	cwd           string
	harnessUnheld map[string][]heldPlace
	// probe takes up a candidate (targetSet.add): made says one not there is held by its name too, spelling that the
	// path is spelled through a .git link; it answers how many reads a placement of where a link leads nowhere made.
	probe func(path, way, what string, made, spelling bool) (placeReads int)
	// set is the target set probe adds to, told which repository or folder the search takes up (at) and when the walk's
	// candidates are harness places (foundRepo); nil in a search a test builds by hand.
	set   *targetSet
	known map[fileID]*gitDirInfo
	// takenGitDirs is the git directories taken up beneath a write entry, placed (RuleTable.GitDirs).
	takenGitDirs map[string]bool
	// coveredCheckouts are the checkouts of linked worktrees that lie beneath a write entry, each named back by its .git
	// file (linkedOutside); compile warns for each that lies in a listed git directory (warnCheckoutsInGitDirs).
	coveredCheckouts []string
	// proc says /proc/self/fd is there, through which every probe and read goes (boundedio.go).
	proc bool
	// globalHooks are the core.hooksPath values of the global configs and the files they include, globalRelative those of
	// them a repository's worktree places (the rest name one path for every repository, which the search probes once,
	// denyWrite), globalIncluded the files the global configs include, placed, and globalUnread the notes for those of
	// these files that could not be read, which every write entry's warning carries.
	globalHooks, globalRelative []hooksValue
	globalIncluded              []gitPath
	globalUnread                []string

	// acc is the compile's (access.refused): a listing, read or probe a place of the agent's own refused refuses the
	// compile.
	acc *access
	// cutShort is compiler.namePredictionUnavailable: a listing, read or probe of the search that a permission failure
	// cut short is one root finishes, so a root-tier prediction is unknown (ADR 0043).
	cutShort func(path string, err error)
	// failed is compiler.probeFailed: a look at a path the kernel did not answer refuses the compile (fail).
	failed func(err error)

	cur          *entrySearch
	entry, whole spend
	// guard is the search's wall clock, one for all write entries together (compiler.scanGuard). A search a test
	// builds by hand has the zero guard, which never ends.
	guard  scanGuard
	cuts   cutSet
	unread []string
	// beneath are the folders taken for git directories under a modules/ whose walk a budget left undone (cutBeneath).
	beneath []string
	// linkPaths are the first paths charged to the link budget, for its refusal to name.
	linkPaths []string
	// gitLinks are the .git symlinks gitDirLink followed to a git directory, by their place.
	gitLinks map[string]gitLink
	// ways are the git directories a gitdir or commondir named with a "..", by where they were placed, and the value as
	// git joined it, whose walk names the links on the way to their targets (pointer, gitDirTargets).
	ways map[string]string
}

// spend is what a search has spent of its budget; links only the whole compile's (maxSearchLinks).
type spend struct {
	dirs, entries, paths, links int
	bytes                       int64
}

// entrySearch is one write entry's search, carried from the pass over the fixed targets (fixedPass) to the
// passes over the walks (outsidePass, insidePass): the budget it has spent, the cuts of the fixed pass and of the
// walks, the unread notes, the git directories at its root, whose submodules the second pass takes up, and the
// repositories' trees the second pass leaves to the third.
type entrySearch struct {
	spend           spend
	fixedCuts, cuts cutSet
	unread, beneath []string
	gitDirs         []string
	gitDirInfos     []*gitDirInfo
	isRepo          bool
	// inRepo says the entry is a repository or lies in one.
	inRepo bool
	// harness says the entry is a repository or the working folder, whose harness places not made yet are held.
	harness bool
	// inside are the folders the repositories' own trees begin at, which the outside pass queued for the inside one.
	inside []walkDir
}

// heldPlace is a place at a write entry's root that no row holds, and what it is.
type heldPlace struct{ path, what string }

// resume goes on with e's search: its budget as it left it. The whole compile's goes on, and so does the guard's
// clock, which started with the search.
func (s *denySearch) resume(e *entrySearch) {
	s.cur = e
	s.entry = e.spend
	s.cuts = 0
	s.unread, s.beneath = e.unread, e.beneath
}

// at tells the target set that what the search probes next belongs to place, a repository's root, a git directory under
// modules/ or a folder: the warning for places not held names it, and in the walks each place spends its own part of
// the names' share (maxHeldRepo).
func (s *denySearch) at(place string) {
	if s.set != nil {
		s.set.place = place
	}
}

// pause keeps what the pass spent of e's budget, and its cuts, as the fixed pass's or the walk's.
func (s *denySearch) pause(e *entrySearch, fixed bool) {
	e.spend = s.entry
	if fixed {
		e.fixedCuts |= s.cuts
	} else {
		e.cuts |= s.cuts
	}
	e.unread, e.beneath = s.unread, s.beneath
}

// fixedPass probes, for write entry w, every target whose number is fixed whatever the agent plants: the
// names at the entry's root, the targets of the repository the entry is (the hooks, config and
// config.worktree of each git directory at its root, and the directories their core.hooksPath values and
// the global configs' name), and those of the repository it lies in (enclosing). The enclosing repository is
// taken up whether or not the entry's root holds a .git: git run from that repository's root uses its own hooks,
// whatever a folder beneath it holds. Every entry's
// fixed pass runs before any entry's walk (denyWrite), so a plant beneath one entry, or in a git directory's
// modules/, cannot spend the time these need, only what is left after them. They are still charged to the
// entry's budget and time and to the whole compile's, since the agent sets what each walk costs and a
// contract can hold thousands of entries (E24).
//
// It runs twice per entry (first, then not): the first time it finds whether the entry is a repository and probes the
// targets of a repository and of the working folder (harness), the second those of every other entry, so their names
// are taken from the share first.
func (s *denySearch) fixedPass(e *entrySearch, w writePath, first bool) {
	if !first && e.harness {
		return
	}
	s.resume(e)
	s.at(w.resolved)
	if first {
		s.unread = append(s.unread, s.globalUnread...)
		// Out of time, gitDirs answers nothing and the entry is taken as no repository; the names at its root, enclosing
		// and the walk pass are then out of time too, and each cut is noted.
		e.gitDirs = s.gitDirs(w.resolved)
		e.isRepo = len(e.gitDirs) > 0
		e.harness = e.isRepo || (s.cwd != "" && w.resolved == s.cwd)
		if !e.harness {
			s.pause(e, true)
			return
		}
	}
	for _, n := range denyWriteAtRoot {
		// A session starts at a repository's root or in the working folder, where its harness reads its settings: one not
		// made yet is held there by name (ADR 0177). At another folder's root only what is there is a target, and
		// start-again-writable names the rest. Each is counted where the entry's own spelling leads (countedAs).
		p, counted := filepath.Join(w.declared, n.name), filepath.Join(w.resolved, n.name)
		made := e.harness && n.what != whatShell
		if !made && n.what != whatShell {
			if _, err := s.look(counted, false); errors.Is(err, unix.ENOENT) {
				if s.harnessUnheld == nil {
					s.harnessUnheld = map[string][]heldPlace{}
				}
				s.harnessUnheld[w.resolved] = append(s.harnessUnheld[w.resolved], heldPlace{path: p, what: n.what})
			}
		}
		s.probeFor(p, "", counted, n.what, made, false)
	}
	if e.isRepo {
		e.gitDirInfos = s.repoTargets(w.resolved, e.gitDirs)
	}
	root := s.enclosing(w.resolved)
	e.inRepo = e.isRepo || root != ""
	if root != "" && !e.isRepo {
		s.discoveryUpTo(w.resolved, root)
	}
	s.pause(e, true)
}

// discoveryUpTo holds the names git's search for a repository reads (discoveryNames) in the folder dir, which lies in the
// repository whose root is root, and in each folder above it up to that root that a write entry covers: git run in dir
// would take a .git made in any of them before the repository's own.
func (s *denySearch) discoveryUpTo(dir, root string) {
	for ; dir != root && s.covered(dir); dir = filepath.Dir(dir) {
		s.discoveryNames(dir, true)
	}
}

// workingFolderFirst takes up, before every other fixed target, the repository the working folder cwd lies in, where
// that lies beneath the write entry w whose search e is (or is its root): its targets, and the harness and editor places
// at its root, which a session started at that root reads; then the working folder's own places (cwdPlaces). The person
// works in that repository, so no other entry's or repository's names can spend the share before it. They are charged
// to that entry and taken from the fixed share.
func (s *denySearch) workingFolderFirst(e *entrySearch, w writePath, cwd string) {
	s.resume(e)
	for dir := cwd; w.resolved != "" && isAncestorOrSelf(w.resolved, dir) && !s.outOfTime(); dir = filepath.Dir(dir) {
		if gds := s.gitDirs(dir); len(gds) > 0 {
			s.repoTargets(dir, gds)
			s.at(dir)
			for _, n := range denyWriteAtRepo {
				s.add(filepath.Join(dir, n.name), n.what)
			}
			break
		}
		if dir == w.resolved || dir == filepath.Dir(dir) {
			break
		}
	}
	s.pause(e, true)
	if cwd != w.resolved {
		s.cwdPlaces(e, cwd)
	}
}

// cwdPlaces probes the harness and editor places of the working folder cwd, which lies beneath the write entry whose
// search e is: a session started there reads them, so one not made yet is held by name, as at the root of an entry
// that is the working folder (fixedPass). Where it lies in a repository, so are the names git's search for one reads in
// the working folder and in each folder above it up to that repository's root that a write entry covers
// (discoveryNames): git run there would take a .git made in any of them. They are charged to that entry and taken from
// the fixed share.
func (s *denySearch) cwdPlaces(e *entrySearch, cwd string) {
	s.resume(e)
	s.at(cwd)
	for _, n := range denyWriteAtRoot {
		if n.what != whatShell {
			s.add(filepath.Join(cwd, n.name), n.what)
		}
	}
	if root := s.enclosing(cwd); root != "" {
		s.discoveryUpTo(cwd, root)
	}
	s.pause(e, true)
}

// outsidePass takes up what the agent can multiply beneath write entry w outside every repository's own tree: the
// submodules' git directories under the modules/ of the entry's own git directories, then the repositories the walk
// of the folders no repository holds finds (walkOutside), each one's fixed targets probed when the walk finds it, and
// their submodules after the walk. The repositories' own trees are left to insidePass, which runs after every entry's
// outside pass.
func (s *denySearch) outsidePass(e *entrySearch, w writePath) {
	s.resume(e)
	if s.outOfTime() {
		// The fixed passes spent the time: nothing beneath the entry is searched, and the cut is its walk's.
		s.pause(e, false)
		return
	}
	for i, gd := range e.gitDirs {
		s.modules(gd, e.gitDirInfos[i])
	}
	var found []repoAt
	e.inside = s.walkOutside(w.resolved, e.inRepo, s.foundRepo(&found))
	s.foundModules(found)
	s.pause(e, false)
}

// insidePass searches the repositories' own trees beneath write entry w that its outside pass queued (walkInside): a
// repository nested in another, which such a tree rarely holds, is taken up as the outside walk takes one up.
func (s *denySearch) insidePass(e *entrySearch) {
	s.resume(e)
	if len(e.inside) == 0 || s.outOfTime() {
		s.pause(e, false)
		return
	}
	var found []repoAt
	s.walkInside(e.inside, s.foundRepo(&found))
	s.foundModules(found)
	s.pause(e, false)
}

// foundRepo is the walks' callback for a repository found: its fixed targets and the harness names at its root are
// probed at once, and it joins found for its submodules (foundModules).
func (s *denySearch) foundRepo(found *[]repoAt) func(repoAt) {
	return func(r repoAt) {
		r.infos = s.repoTargets(r.path, r.gitDirs)
		s.harnessPlaces(r.path)
		*found = append(*found, r)
	}
}

// harnessPlaces probes the harness and editor places at the root of root, a repository a walk found, out of their own
// share of the names (heldHarness): six a repository, they would otherwise spend what git reads in the repositories found
// after it.
func (s *denySearch) harnessPlaces(root string) {
	if s.set != nil {
		defer func(p heldPass) { s.set.pass = p }(s.set.pass)
		s.set.pass = heldHarness
	}
	s.at(root)
	for _, n := range denyWriteAtRepo {
		s.add(filepath.Join(root, n.name), n.what)
	}
}

// foundModules takes up the submodules of each repository a walk found.
func (s *denySearch) foundModules(found []repoAt) {
	for _, r := range found {
		for i, gd := range r.gitDirs {
			s.modules(gd, r.infos[i])
		}
	}
}

// repoTargets probes the fixed targets of the repository whose worktree is worktree and whose git directories are gds:
// first what git reads whatever a config says, its .git when that is a symlink (gitLinkSpelled; a .git file gitDirs
// holds), each git directory's own names (gitDirNames), and the names git's search for a repository reads at its root
// and in the folders above it (repoDiscovery); then what the configs name, the files each git directory's configs
// include and the directories their core.hooksPath values name (configValues), and those the global configs' values
// name. It returns what the search knows of each git directory, nil for one that is not a directory, for the submodule
// walk that follows.
func (s *denySearch) repoTargets(worktree string, gds []string) []*gitDirInfo {
	s.at(worktree)
	s.gitLinkSpelled(worktree)
	infos := make([]*gitDirInfo, len(gds))
	for i, gd := range gds {
		infos[i] = s.gitDirNames(gd)
	}
	s.repoDiscovery(worktree, gds)
	s.at(worktree)
	for _, in := range infos {
		s.configValues(in, worktree)
	}
	s.addHooks(s.globalRelative, worktree)
	return infos
}

// repoDiscovery holds the names git's search for a repository reads at the root of the repository whose worktree is
// worktree and whose git directories are gds, and in each folder above it a write entry covers (setup.c,
// setup_git_directory_gently_1, reads them in each folder from the one git runs in up to the root): where the
// repository's .git is a folder, or a symlink that leads to no file, the root's HEAD; where the repository is its root
// itself (a bare repository), the root's .git; and in each folder above, both (discoveryNames). Where the .git is a file,
// nothing: git takes the git directory it names, or stops.
func (s *denySearch) repoDiscovery(worktree string, gds []string) {
	dot := filepath.Join(worktree, ".git")
	mode, err := s.look(dot, false)
	if err == nil && mode == unix.S_IFLNK {
		if m, err := s.look(dot, true); err == nil && m == unix.S_IFREG {
			return
		}
		mode = unix.S_IFDIR
	}
	switch {
	case err == nil && mode == unix.S_IFDIR:
		s.discoveryNames(worktree, false)
	case errors.Is(err, unix.ENOENT) && slices.Contains(gds, worktree):
		s.at(worktree)
		s.add(dot, gitPointer)
	default:
		return
	}
	for dir := filepath.Dir(worktree); s.covered(dir); dir = filepath.Dir(dir) {
		s.discoveryNames(dir, true)
		if dir == filepath.Dir(dir) {
			break
		}
	}
}

// covered reports whether a write entry covers the folder dir, so the run can make a name in it.
func (s *denySearch) covered(dir string) bool {
	if s.set == nil {
		return false
	}
	_, ok := s.set.writes.enclosing(dir)
	return ok
}

// discoveryNames holds, in the folder dir, the names git's search for a repository reads there (repoDiscovery): its .git
// when dotGit (gitName), then its HEAD, present or not. A HEAD that is there and reads as one git's test takes
// (headValid) is held with the commondir, objects and refs that test reads after it, where they are not there, or are
// there but no folder: what the run could make so that git takes the folder for a git directory.
func (s *denySearch) discoveryNames(dir string, dotGit bool) {
	if dotGit {
		s.gitName(dir)
	}
	s.at(dir)
	head := filepath.Join(dir, "HEAD")
	s.add(head, gitPointer)
	if !s.headValid(head) {
		return
	}
	for _, n := range []string{"commondir", "objects", "refs"} {
		p := filepath.Join(dir, n)
		if mode, err := s.look(p, true); err == nil && mode == unix.S_IFDIR && n != "commondir" {
			continue // git's test finds it there already: the folder's layout says whether git takes it (gitDirs)
		}
		s.add(p, gitPointer)
	}
}

// headValid reports whether the HEAD at path is one git's test of a git directory takes (setup.c validate_headref): a
// symlink whose text starts with refs/, or a file whose first bytes are "ref:", blanks and refs/, or an object name in
// hex. One that is not there is none; one compile cannot read counts as one.
func (s *denySearch) headValid(path string) bool {
	mode, err := s.look(path, false)
	switch {
	case err != nil:
		return false
	case mode == unix.S_IFLNK:
		text, err := readLink(path)
		return err != nil || strings.HasPrefix(text, "refs/")
	}
	data, err := s.read(path, maxHeadRead, false)
	if err != nil {
		return true
	}
	if rest, ok := strings.CutPrefix(string(data), "ref:"); ok && strings.HasPrefix(strings.TrimLeft(rest, gitSpace), "refs/") {
		return true
	}
	return len(data) >= 40 && strings.Trim(string(data[:40]), "0123456789abcdefABCDEF") == ""
}

// maxHeadRead is how much of a HEAD git's test reads (validate_headref's buffer, less its NUL).
const maxHeadRead = 255

// gitLinkSpelled holds the repository's .git when it is a symlink to a git directory, which git reads to choose it: at
// the link's own place, never where it leads (the git directory, which git writes on every commit), by the git
// directory's targets spelled through it, which hold the link as a name on their way (ADR 0177). The hooks and the
// config are probed so even where they are not there yet, so a git directory of HEAD, objects and refs alone still
// holds its link. A link whose text walks no link of its own costs its text alone, so these probes count at the git
// directory's own spelling; one whose walk was charged (gitDirLink) costs what its chain makes it on every probe
// through it, so each is counted on its own spelling.
func (s *denySearch) gitLinkSpelled(worktree string) {
	dot := filepath.Join(worktree, ".git")
	if l, ok := s.gitLinks[dot]; ok {
		for _, n := range denyWriteInGitDir {
			made := n.name == "hooks" || n.name == "config"
			p, counted := filepath.Join(dot, n.name), filepath.Join(l.gd, n.name)
			if l.charged {
				counted = p
			}
			s.probeFor(p, "", counted, n.what, made, true)
		}
	}
}

// left is what the write entry may still spend of one kind of the budget: the entry's own left of max, or
// the whole compile's left of maxSearchWhole times max, whichever is less. out says the whole compile's was
// the smaller, for the cut that follows when it runs out.
func left(entry, whole, max int64) (n int64, out bool) {
	e, w := max-entry, maxSearchWhole*max-whole
	if w < e {
		return w, true
	}
	return e, false
}

// cut records that a budget stopped the search: the whole compile's when whole says so, else the entry's own.
func (s *denySearch) cut(whole bool) {
	if whole {
		s.cuts |= cutWhole
		return
	}
	s.cuts |= cutBudget
}

// outOfTime reports whether the search's guard has ended, and records it. It is asked before each operation, so
// the search overruns the guard by one at most.
func (s *denySearch) outOfTime() bool {
	if s.guard.over() {
		s.cuts |= cutTime
		return true
	}
	return false
}

// linkWalk charges path's walk to the whole compile's link budget when it meets a symlink (meetsLink), before the
// probe, read or listing that walks it: what such a walk costs is the chain of links behind it, which the agent sets.
// A walk whose only link is its last name, and whose text walks no other, costs that text alone, as a walk of real
// folders does, and is not charged (lastLinkOnly). false when the budget had none left, which refuses the compile
// (cutLinks, denyWrite).
func (s *denySearch) linkWalk(path string) bool {
	return !meetsLink(path) || lastLinkOnly(path) || s.chargeLink(path)
}

// lastLinkOnly reports whether the walk of path meets a symlink at its last name alone, and that link's text, walked
// from its folder, meets none: a person's linked .git/hooks, a dotfiles config, the repo tool's links into its object
// store. The walk then reads two strings of under PATH_MAX each through real folders, whatever the tree holds.
func lastLinkOnly(path string) bool {
	dir, _, ok := splitAsWalked(path)
	if !ok || meetsLink(dir) {
		return false
	}
	text, err := readLink(path)
	if err != nil {
		return false
	}
	rest := text
	if !filepath.IsAbs(text) {
		rest = dir + "/" + text
	}
	return len(rest) < unix.PathMax && !meetsLink(rest)
}

// linkWalkAs is linkWalk for the walk of path, asked at counted, the same path spelled from where links the operator or
// the author chose lead (countedAs, a write entry's resolved root). Where counted passes PATH_MAX and path does not,
// the kernel refuses counted before any walk, so meetsLink would answer no link for a walk the probe makes: path is
// asked instead.
func (s *denySearch) linkWalkAs(path, counted string) bool {
	if len(counted) >= unix.PathMax && len(path) < unix.PathMax {
		counted = path
	}
	return s.linkWalk(counted)
}

// chargeLink charges one walk through a link, made for path; false, and the compile refused, when the budget had
// none left.
func (s *denySearch) chargeLink(path string) bool {
	if s.whole.links >= maxSearchLinks {
		s.cuts |= cutLinks
		return false
	}
	s.spendLinks(1, path)
	return true
}

// spendLinks charges n walks through a link, made for path, to the whole compile's link budget, and keeps the first
// paths charged for the refusal to name. Past the budget the compile is refused (cutLinks).
func (s *denySearch) spendLinks(n int, path string) {
	if len(s.linkPaths) < maxUnreadNamed && !slices.Contains(s.linkPaths, path) {
		s.linkPaths = append(s.linkPaths, path)
	}
	if s.whole.links += n; s.whole.links > maxSearchLinks {
		s.cuts |= cutLinks
	}
}

// namedList is the paths in a sentence, each quoted, since the agent can choose a path's names (a comma, a newline):
// `"a"`, `"a" and "b"`, `"a", "b" and "c"`.
func namedList(paths []string) string {
	quoted := make([]string, len(paths))
	for i, p := range paths {
		quoted[i] = strconv.Quote(p)
	}
	if len(quoted) < 2 {
		return strings.Join(quoted, "")
	}
	return strings.Join(quoted[:len(quoted)-1], ", ") + " and " + quoted[len(quoted)-1]
}

// placeReadsPerWalk is how many reads of a placement (walkTarget, for a candidate whose link leads nowhere) are
// charged as one walk through a link: each read walks the place reached so far, so a placement 1000 folders deep
// (about 1000 reads) costs about 25 ms here, 1.5 ms for each walk it is charged, where one probe through a chain of
// 39 links of 3.9 KiB costs 2.5 to 4 ms.
const placeReadsPerWalk = 64

// limitNote says which limits c holds cut a pass of the search, for a warning; "" when none did.
func limitNote(c cutSet) string {
	var why []string
	if c&cutDepth != 0 {
		why = append(why, "stops at "+strconv.Itoa(maxRepoDepth)+" levels, leaving directories below that unsearched")
	}
	if c&cutBudget != 0 {
		why = append(why, "ran out of its budget of "+strconv.Itoa(maxSearchDirs)+" directories, "+
			strconv.Itoa(maxSearchEntries)+" directory entries ("+strconv.Itoa(maxDirEntries)+" from one directory), "+
			strconv.Itoa(maxSearchBytes>>20)+" MiB of git files and "+strconv.Itoa(maxSearchPaths)+" candidate paths")
	}
	if c&cutWhole != 0 {
		why = append(why, "ran out of the budget all write entries share, "+strconv.Itoa(maxSearchWhole)+" times one entry's")
	}
	// cutTime and cutLinks have no note: they are no cut of the set, the compile is refused for them (denyWrite).
	return strings.Join(why, " and ")
}

// onlyDepth reports whether the depth limit is all that the search of e left undone (undone): how far the set reaches in
// the tree as it is, which no start need repeat in full, where a spent budget or an unread file may be the agent's doing.
func (s *denySearch) onlyDepth(e *entrySearch) bool {
	return e.fixedCuts == 0 && e.cuts == cutDepth && len(e.unread) == 0 && s.proc
}

// maxUnreadNamed is how many unreadable files one warning names; the rest are counted.
const maxUnreadNamed = 4

// undone says what the search of one write entry left undone, for its warning: each pass a limit cut, the
// fixed targets' (fixedPass) named apart from the walk's, since a cut there leaves the entry's own or its
// enclosing repository's hooks unnamed, not only repositories beneath it; the files it found but could not
// read (deduplicated here, since each worktree that reaches a git directory inherits its notes); and a /proc
// it could not use. "" when it did all it set out to. fix is what the operator can do about each.
func (s *denySearch) undone(e *entrySearch) (why, fix string) {
	var whys, fixes []string
	if note := limitNote(e.fixedCuts); note != "" {
		whys = append(whys, "the search of the names at its root and of the hooks directories and configs of the repository it is or lies in "+note)
		fixes = append(fixes, "declare fewer write entries, and check the entry's root, its .git and its repository's config for links the agent planted there, then compile again")
	}
	if note := limitNote(e.cuts); note != "" {
		whys = append(whys, "the search for repositories and submodules beneath it "+note)
		fixes = append(fixes, "write the directories the agent edits rather than one above them, so the search reaches every repository beneath the entry")
	}
	var names []string
	seen := map[string]bool{}
	for _, n := range e.unread {
		if !seen[n] {
			seen[n] = true
			names = append(names, n)
		}
	}
	if len(names) > 0 {
		list := names
		if len(list) > maxUnreadNamed {
			list = append(slices.Clone(list[:maxUnreadNamed]), strconv.Itoa(len(names)-maxUnreadNamed)+" more")
		}
		whys = append(whys, "it could not read "+strings.Join(list, ", ")+", which can name a git directory or a core.hooksPath")
		fixes = append(fixes, "check that nothing the agent left behind changed those files (their mode, a lease or lock a process still holds, a FIFO or link in their place), then compile again")
	}
	if !s.proc {
		whys = append(whys, "/proc is not mounted, and every probe and read of the search goes through /proc/self/fd, so it resolved and read nothing")
		fixes = append(fixes, "mount /proc")
	}
	return strings.Join(whys, "; and "), strings.Join(fixes, "; ")
}

// warnBeneath says at the write entry raw (pos) that a budget left the search beneath folders under a git directory's
// modules/ undone (cutBeneath), folders taken for git directories themselves, beneath which a submodule's git directory
// may lie unnamed. Under fs.assurance: kernel it is an error: what such a folder holds decides whether the set names
// what lies beneath it.
func (k *compiler) warnBeneath(pos Pos, raw string, folders []string) {
	msg := "fs.write %q: the built-in deny_write search ran out of its budget beneath %s, folders under a git directory's " +
		"modules/ that are git directories themselves, so the hooks and config of a submodule's git directory beneath them " +
		"may be writable by the agent without being named"
	fix := "write the folders the agent edits rather than one above them, and check those folders for what the agent left " +
		"there, then compile again"
	if k.rt.FilesystemAssurance() == FSAssuranceKernel {
		k.ds.errorf(pos, CodeUnenforced, msg, raw, placesNamed(folders)).fix("%s", fix)
		return
	}
	k.ds.warnf(pos, CodeUnenforced, msg, raw, placesNamed(folders)).fix("%s", fix)
}

// unreadable is the note for a file the search reads that exists but could not be read, "" for one that is
// absent (a git directory has no config.worktree unless one is made) or a read a budget or the time cut
// (limitNote says those). A git config, config.worktree, .git file or commondir the agent made unreadable
// (a FIFO or a link to a kernel file in its place, a size past the bound) would otherwise drop what it names from
// the set in silence. One of the agent's own whose mode takes its owner's read away, or a folder of its own on the
// way that its owner may not search (access.refused), and one of its own a process holds a lease on refuse the
// compile instead (fail): the agent can make them so, and undo it in a later run. Without /proc every read fails,
// which undone says once instead.
func (s *denySearch) unreadable(path string, limit int64, err error) string {
	if err == nil || errors.Is(err, errSearchCut) {
		return ""
	}
	if s.cutShort != nil {
		s.cutShort(path, err) // root reads it: a root-tier prediction is unknown
	}
	if !s.proc {
		return ""
	}
	var pe *fs.PathError
	if errors.As(err, &pe) {
		err = pe.Err
	}
	var why string
	switch {
	case errors.Is(err, unix.ENOENT), errors.Is(err, unix.ENOTDIR):
		if _, err := s.look(path, false); err != nil {
			return "" // nothing there, or a look the machine failed, which refuses the compile
		}
		why = "a symlink that leads nowhere"
	case errors.Is(err, errOverBound):
		why = "larger than the " + strconv.FormatInt(limit>>10, 10) + " KiB it is read to"
	case errors.Is(err, unix.EAGAIN):
		if s.leasedOwn(path, err) {
			return ""
		}
		why = "a lease or a lock is held on it"
	case permission(err):
		if d := s.acc.refused("read", path, err, needRead); d.refusal != nil {
			s.fail(d.refusal)
			return ""
		}
		why = err.Error()
	default:
		why = err.Error()
	}
	return path + " (" + why + ")"
}

// leasedOwn refuses the compile for a file the search could not read because a process holds a lease or a lock on it
// (err, EAGAIN), when the file is the agent's own: a process of the agent's can hold one past its run, while the
// compile runs, and let go once it is done. A look at the file's owner the machine failed refuses it too. false for
// another account's file, which keeps its note.
func (s *denySearch) leasedOwn(path string, err error) bool {
	var st unix.Stat_t
	if serr := walking(func() error { return sysStat(path, &st) }); serr != nil {
		f := s.acc.failure("stat", path, serr)
		s.fail(f)
		return f != nil
	}
	if !s.acc.owns(st.Uid) {
		return false
	}
	s.fail(&probeError{op: "read", path: path, err: err})
	return true
}

// unlisted notes a directory the search could not open, as unreadable notes a file: a directory hides every
// repository beneath it. One of the agent's own whose mode takes its owner's read or search away refuses the compile
// instead (access.refused): the agent can make it so, and give it back after the compile. Another account's is noted
// only when this user may still search it, since a name inside it is then reached by its name; a lost+found or a
// container's storage that this user can neither list nor search is not the agent's doing, and naming it on every
// compile would say nothing. As root the search is refused nothing by mode on a local file system.
func (s *denySearch) unlisted(dir string, err error) {
	if s.cutShort != nil {
		// Whoever owns it: root lists a folder of any owner, so a root-tier prediction is unknown (the review's 0711
		// project folder of another account), while the note below is for the folders the agent can reach.
		s.cutShort(dir, err)
	}
	if !s.proc || errors.Is(err, unix.ENOENT) {
		return
	}
	if errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.ELOOP) {
		// No folder there, or a link in its place, which the walk does not follow: the folder's own answer where a second
		// look gives it too (access.answerHolds), else the tree changed under the listing, which refuses the compile.
		s.fail(s.acc.failureOf("open", dir, err, needList))
		return
	}
	var pe *fs.PathError
	if errors.As(err, &pe) {
		err = pe.Err
	}
	var partial *partialListError
	if !errors.As(err, &partial) && permission(err) {
		d := s.acc.refused("open", dir, err, needList)
		switch {
		case d.refusal != nil:
			s.fail(d.refusal)
		case d.other && d.searchable:
			s.unread = append(s.unread, dir+" (another account's directory it may search but not list: names inside it are still reachable by name)")
		case !d.other:
			s.unread = append(s.unread, dir+" (a directory it could not open: "+err.Error()+")")
		}
		return
	}
	var st unix.Stat_t
	if err := retrying(func() error { return sysLstat(dir, &st) }); err != nil {
		s.fail(s.acc.failure("lstat", dir, err)) // the note would be lost
		return
	}
	if !s.acc.owns(st.Uid) {
		return
	}
	if partial != nil {
		s.unread = append(s.unread, dir+" (a directory it listed only in part: "+partial.err.Error()+")")
		return
	}
	s.unread = append(s.unread, dir+" (a directory it could not open: "+err.Error()+")")
}

// add probes path for the set, charged to the budget, a place not there held by its name too (targetSet.add); false
// when a limit left it unprobed.
func (s *denySearch) add(path, what string) bool {
	return s.probeFor(path, "", path, what, true, false)
}

// addWay is add for a path placed from way, the path as git spells it (placed): the links way walks before a ".." are
// held as names on the target's way, which the placed spelling no longer walks.
func (s *denySearch) addWay(path, way, what string) bool {
	return s.probeFor(path, way, path, what, true, false)
}

// probeFor is add for a path spelled through a link the author or the operator chose (a write entry declared
// through a linked folder, the home directory's own spelling) or one git reads to choose a git directory (spelling: a
// .git link, held by the row at this spelling), probed as spelled and counted against the link budget at counted,
// the same path spelled from where those links lead: what the author's links cost is not the agent's to set, and a
// .git link's walk is charged where it is read (gitDirLink). way is addWay's, "" for path itself. made says a place not
// there is held by its name too. A placement the probe makes of where a link leads nowhere is charged by its reads.
func (s *denySearch) probeFor(path, way, counted, what string, made, spelling bool) bool {
	if s.outOfTime() || !s.linkWalkAs(path, counted) {
		return false
	}
	if n, whole := left(int64(s.entry.paths), int64(s.whole.paths), maxSearchPaths); n <= 0 {
		s.cut(whole)
		return false
	}
	s.entry.paths++
	s.whole.paths++
	if reads := s.probe(path, way, what, made, spelling); reads > 0 {
		s.spendLinks((reads+placeReadsPerWalk-1)/placeReadsPerWalk, counted)
	}
	return true
}

// examine charges one directory examined; false when the budget or the time has none left.
func (s *denySearch) examine() bool {
	if s.outOfTime() {
		return false
	}
	if n, whole := left(int64(s.entry.dirs), int64(s.whole.dirs), maxSearchDirs); n <= 0 {
		s.cut(whole)
		return false
	}
	s.entry.dirs++
	s.whole.dirs++
	return true
}

// list lists dir through listStored, charged to the budget.
func (s *denySearch) list(dir string) []os.DirEntry {
	es, _ := s.listUpTo(dir, maxDirEntries)
	return es
}

// listUpTo lists at most max entries of dir, charged to the budget; more says entries were left unread, and
// is a cut only when max was the budget's, not the caller's.
func (s *denySearch) listUpTo(dir string, max int) (es []os.DirEntry, more bool) {
	if s.outOfTime() || !s.linkWalk(dir) {
		return nil, true
	}
	n, whole := left(int64(s.entry.entries), int64(s.whole.entries), maxSearchEntries)
	if n <= 0 {
		s.cut(whole)
		return nil, true
	}
	es, more, err := listStored(dir, int(min(int64(max), n)))
	if err != nil {
		s.unlisted(dir, err)
	}
	s.entry.entries += len(es)
	s.whole.entries += len(es)
	if more && (max == maxDirEntries || n < int64(max)) {
		s.cut(whole && n < int64(max))
	}
	return es, more
}

// deeper reports whether dir, which the search does not descend into because it is at the depth limit,
// holds a directory the search would have taken up: it reads at most 64 of its entries, and a directory with
// more than that is taken to hold one, since the entries read are the file system's first, not all of them.
func (s *denySearch) deeper(dir string) bool {
	es, more := s.listUpTo(dir, 64)
	for _, e := range es {
		if e.IsDir() && e.Name() != ".git" && e.Name() != "node_modules" {
			return true
		}
	}
	return more
}

// errSearchCut is what read answers when a budget or the time, not the file, left it unread.
var errSearchCut = errors.New("the search's budget or time ran out")

// read is readSmallErr charged to the budget. When what is left of the budget is below limit, the read is
// bounded by what is left, and a file refused for its size then counts as a cut, not as the file's own.
func (s *denySearch) read(path string, limit int64, follow bool) ([]byte, error) {
	if s.outOfTime() || !s.linkWalk(path) {
		return nil, errSearchCut
	}
	n, whole := left(s.entry.bytes, s.whole.bytes, maxSearchBytes)
	if n <= 0 {
		s.cut(whole)
		return nil, errSearchCut
	}
	data, err := readSmallErr(path, min(limit, n), follow)
	if n < limit && errors.Is(err, errOverBound) {
		s.cut(whole)
		return nil, errSearchCut
	}
	s.entry.bytes += int64(len(data))
	s.whole.bytes += int64(len(data))
	return data, err
}

// repoAt is a repository found by the search: its root, the git directories gitDirs found there, and what
// the search knows of each (repoTargets), for the submodule walk that follows the walk for repositories.
type repoAt struct {
	path    string
	gitDirs []string
	infos   []*gitDirInfo
}

// walkDir is a folder the walk for repositories takes up, depth levels beneath its write entry. installed says it is, or
// lies in, a folder of installed packages (installedPackages).
type walkDir struct {
	path      string
	depth     int
	installed bool
}

// installedPackages reports whether path is a folder that package managers fill: the cache the setup gives them in a
// project (.tego/cache), or a Python environment. The search takes such a folder up like any other, but its depth limit
// is no cut the warning names there: these trees go deeper in every project. node_modules is not searched at all.
func installedPackages(path string) bool {
	switch filepath.Base(path) {
	case ".venv", "venv":
		return true
	case "cache":
		return filepath.Base(filepath.Dir(path)) == ".tego"
	}
	return false
}

// walkOutside searches beneath root, a write entry (inRepo: a repository, or a folder in one), breadth first, the folders
// no repository holds, for directories in which gitDirs finds a git directory, down to maxRepoDepth levels, without
// descending into a .git directory, node_modules, a symlink or a folder of the kernel's (listStored), within the budget and the time, and hands each
// repository to found as it finds it, so one found early is taken up before the rest of the walk can spend the time.
// It returns the folders the repositories' own trees begin at, root when a repository holds it, for walkInside.
//
// A repository is searched beneath too (walkInside): only a folder's name ends the walk, never what it holds. Every
// entry's outside walk comes before any entry's inside walk (denyWrite): a repository's tree rarely holds another
// repository and can be large, and it must not spend the budget before the folders beside it, and the other entries'
// folders, are searched.
func (s *denySearch) walkOutside(root string, inRepo bool, found func(repoAt)) (inside []walkDir) {
	start := walkDir{path: root, installed: installedPackages(root)}
	if inRepo {
		return []walkDir{start}
	}
	queue := []walkDir{start}
	for len(queue) > 0 {
		d := queue[0]
		queue = queue[1:]
		if d.depth == maxRepoDepth {
			if !d.installed && s.deeper(d.path) {
				s.cuts |= cutDepth
			}
			continue
		}
		for _, e := range s.list(d.path) {
			if !e.IsDir() || e.Name() == ".git" || e.Name() == "node_modules" {
				continue
			}
			if !s.examine() {
				return inside
			}
			p := filepath.Join(d.path, e.Name())
			next := walkDir{p, d.depth + 1, d.installed || installedPackages(p)}
			if gds := s.gitDirs(p); len(gds) > 0 {
				found(repoAt{path: p, gitDirs: gds})
				inside = append(inside, next)
			} else {
				queue = append(queue, next)
			}
		}
	}
	return inside
}

// walkInside searches the repositories' own trees that begin at the folders of queue as walkOutside searches the rest,
// handing each repository nested in them to found. Within a repository's tree the depth limit is not a cut the warning
// names: nearly every repository's tree goes deeper, and the warning would name it on every compile of every such entry
// for what is at most a repository nested in another.
func (s *denySearch) walkInside(queue []walkDir, found func(repoAt)) {
	for len(queue) > 0 {
		d := queue[0]
		queue = queue[1:]
		if d.depth == maxRepoDepth {
			continue
		}
		for _, e := range s.list(d.path) {
			if !e.IsDir() || e.Name() == ".git" || e.Name() == "node_modules" {
				continue
			}
			if !s.examine() {
				return
			}
			p := filepath.Join(d.path, e.Name())
			if gds := s.gitDirs(p); len(gds) > 0 {
				found(repoAt{path: p, gitDirs: gds})
			}
			queue = append(queue, walkDir{path: p, depth: d.depth + 1})
		}
	}
}

// info is what the search knows of the git directory gd, read on first reach: nil when gd is not a directory.
// The identity is stat's, following links, so every path to one git directory finds the same info, and each
// write entry that reaches it is told which of its configs could not be read. Configs a limit left unread
// (readCut) are read again on the next reach, within the limits then current: another write entry's plant
// that spent its own time on the way to this git directory must not leave its core.hooksPath unread for the
// entry whose repository it is.
func (s *denySearch) info(gd string) *gitDirInfo {
	if !s.linkWalk(gd) {
		return nil
	}
	var st unix.Stat_t
	if err := walking(func() error { return sysStat(gd, &st) }); err != nil {
		s.fail(s.acc.failure("stat", gd, err))
		if s.cutShort != nil {
			s.cutShort(gd, err) // a folder on the way this user may not search: root's walk reaches the git directory
		}
		return nil
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return nil
	}
	id := fileID{uint64(st.Dev), st.Ino}
	in, ok := s.known[id]
	if ok && !in.readCut {
		s.unread = append(s.unread, in.unread...)
		return in
	}
	if !ok {
		in = &gitDirInfo{}
		s.known[id] = in
	}
	in.hooks, in.included, in.unread, in.readCut, in.includedTaken = nil, nil, nil, false, false
	for _, name := range []string{"config", "config.worktree"} {
		var r configRead
		p := filepath.Join(gd, name)
		s.readConfig(p, &r)
		for _, v := range r.hooks {
			v.config = p
			in.hooks = append(in.hooks, v)
		}
		for _, inc := range r.included {
			inc.config = p
			in.included = append(in.included, inc)
		}
		in.unread = append(in.unread, r.unread...)
		in.readCut = in.readCut || r.cut
	}
	s.unread = append(s.unread, in.unread...)
	return in
}

// maxIncludeDepth is how deep git follows includes (config.c's MAX_INCLUDE_DEPTH): a config that includes deeper is one
// git refuses to read.
const maxIncludeDepth = 10

// configRead is what the search learnt of a git config file and of the files it includes (readConfig): their
// core.hooksPath values, each with the file that sets it; the included files, placed, for the set to hold; the notes for
// files it found but could not read and values it does not resolve; and cut, that a budget or the time left one unread.
type configRead struct {
	hooks    []hooksValue
	included []gitPath
	unread   []string
	cut      bool
}

// gitPath is a path git reads from a value: placed where the kernel's walk of it lands (placed), and spelled as git
// joins it, whose walk names the links to hold before a ".." (addWay); config is the git config git reads itself that
// holds or includes the value, for a repository's (info).
type gitPath struct{ placed, spelled, config string }

// readConfig reads the git config file path for the search, and the files it includes as git reads them (includes).
func (s *denySearch) readConfig(path string, r *configRead) {
	s.readConfigAt(path, 0, map[string]bool{path: true}, r)
}

// readConfigAt reads the config path, included at depth (0 for a file git reads itself), into r: its last
// maxHooksValues core.hooksPath values, then what it includes.
func (s *denySearch) readConfigAt(path string, depth int, seen map[string]bool, r *configRead) {
	data, err := s.read(path, maxGitConfig, true)
	switch {
	case errors.Is(err, errSearchCut):
		r.cut = true
		return
	case err != nil:
		if note := s.unreadable(path, maxGitConfig, err); note != "" {
			r.unread = append(r.unread, note)
		}
		return
	}
	c := parseGitConfig(data)
	r.addHooks(path, c.hooks)
	s.includes(path, c.includes, depth, seen, r)
}

// addHooks takes the last maxHooksValues of vs, the core.hooksPath values of the config file path, into r.
func (r *configRead) addHooks(path string, vs []string) {
	for _, v := range lastValues(vs) {
		r.hooks = append(r.hooks, hooksValue{value: v, from: path})
		if unresolvedValue(v) != "" {
			r.unread = append(r.unread, unresolvedNote("core.hooksPath", path, v))
		}
	}
}

// includes follows the include values vs of the config file path, included at depth, as git does (config.c
// handle_path_include): each names a file git reads as if it stood where the include does, whatever an includeIf's
// condition (holding more is safe), "~/" from the home directory and a relative one from path's folder. Each is placed as
// git's walk lands (placed), held (r.included) and read once (seen: a cycle ends), depth first, down to maxIncludeDepth.
// Each read, and each walk through a link that places a value, is charged to the search's budgets; one a budget or the
// clock left undone marks the read cut (r.cut), and the links and the clock refuse the compile.
func (s *denySearch) includes(path string, vs []string, depth int, seen map[string]bool, r *configRead) {
	for _, v := range vs {
		if s.outOfTime() {
			r.cut = true
			return
		}
		p := hooksTarget(v, filepath.Dir(path), s.home)
		if p == "" {
			r.unread = append(r.unread, unresolvedNote("include.path", path, v))
			continue
		}
		if meetsLink(p) && s.magic(path, v, p) {
			continue
		}
		placed, ok := s.placed(p)
		if !ok {
			r.cut = true
			return
		}
		r.included = append(r.included, gitPath{placed: placed, spelled: p})
		if depth < maxIncludeDepth && !seen[placed] {
			seen[placed] = true
			s.readConfigAt(placed, depth+1, seen, r)
		}
	}
}

// gitDirTargets probes the fixed targets of the git directory gd for one worktree: its own names (gitDirNames), then
// what its configs name (configValues). worktree is the directory the repository's hooks run in, where a relative
// core.hooksPath is resolved; "" for a submodule's git directory found under modules/, whose worktree the search reaches
// separately. It returns what the search knows of gd, nil when gd is not a directory or the time is out.
func (s *denySearch) gitDirTargets(gd, worktree string) *gitDirInfo {
	in := s.gitDirNames(gd)
	s.configValues(in, worktree)
	return in
}

// gitDirNames probes the names git reads in the git directory gd whatever its configs say (denyWriteInGitDir: its hooks,
// config, config.worktree, which a linked worktree reads when extensions.worktreeConfig is set, and commondir), once per
// git directory, and returns what the search knows of gd, nil when gd is not a directory or the time is out. They are
// probed before anything a config names (configValues), which the agent can multiply.
func (s *denySearch) gitDirNames(gd string) *gitDirInfo {
	if s.outOfTime() {
		return nil
	}
	in := s.info(gd)
	if in == nil || in.targeted {
		return in
	}
	if placed, ok := s.placed(gd); ok && s.covered(placed) {
		if s.takenGitDirs == nil {
			s.takenGitDirs = map[string]bool{}
		}
		s.takenGitDirs[placed] = true
	}
	// Each add runs whatever the one before it answered; the names count as probed only when all were. Each one not there
	// is held by its name: git reads a commondir, a config.worktree and a hooks folder made later as if they had been there
	// all along.
	ok := true
	for _, n := range denyWriteInGitDir {
		way := ""
		if w, spelled := s.ways[gd]; spelled {
			way = w + "/" + n.name
		}
		ok = s.addWay(filepath.Join(gd, n.name), way, n.what) && ok
	}
	ok = s.linkedOutside(gd, in) && ok
	in.targeted = ok
	return in
}

// linkedCheckout is a linked worktree of a git directory: its own git directory dir, under the git directory's
// worktrees/, and its checkout.
type linkedCheckout struct{ dir, checkout string }

// linkedOutside holds, for each linked worktree of the git directory gd whose checkout lies outside every write entry,
// that worktree's own git directory gd/worktrees/<id> whole, as one row: git run in the checkout reads its commondir and
// its config.worktree (a config.worktree is read once the repository sets extensions.worktreeConfig, which any git
// sparse-checkout does), and git worktree repair, prune and remove go by its gitdir. The checkout's .git file, which
// names that git directory, is not the run's to change, and no walk beneath a write entry reaches the checkout. A
// worktree counts only where the checkout its gitdir names has a .git file that names it back: one the agent made would
// need a .git file it cannot write. They are kept in in.linked; false when a probe ran out. A checkout beneath a write
// entry whose .git file names its worktree back is noted in coveredCheckouts instead.
func (s *denySearch) linkedOutside(gd string, in *gitDirInfo) bool {
	in.linked = nil
	wts := filepath.Join(gd, "worktrees")
	if mode, err := s.look(wts, false); err != nil || mode != unix.S_IFDIR {
		return true
	}
	ok := true
	for _, e := range s.list(wts) {
		if !e.IsDir() {
			continue
		}
		if !s.examine() {
			return false
		}
		dir := filepath.Join(wts, e.Name())
		dotGit, found := s.pointer(filepath.Join(dir, "gitdir"), "", false)
		if !found {
			continue
		}
		if s.covered(filepath.Dir(dotGit)) {
			if checkout := filepath.Dir(dotGit); s.namesBack(dir, dotGit) && !slices.Contains(s.coveredCheckouts, checkout) {
				s.coveredCheckouts = append(s.coveredCheckouts, checkout)
			}
			continue
		}
		if !s.namesBack(dir, dotGit) {
			continue
		}
		ok = s.add(dir, linkedGitDir) && ok
		in.linked = append(in.linked, linkedCheckout{dir: dir, checkout: filepath.Dir(dotGit)})
	}
	return ok
}

// namesBack reports whether the checkout's .git file dotGit names the linked worktree's git directory dir, so the
// checkout is one git uses for that worktree.
func (s *denySearch) namesBack(dir, dotGit string) bool {
	back, found := s.pointer(dotGit, "gitdir: ", false)
	placed, ok := s.placed(dir)
	return found && ok && back == placed
}

// gitDirAround is the innermost of the placed git directories gitDirs that holds p strictly beneath it, or "".
func gitDirAround(gitDirs []string, p string) string {
	in := ""
	for _, g := range gitDirs {
		if len(g) > len(in) && g != p && isAncestorOrSelf(g, p) {
			in = g
		}
	}
	return in
}

// warnCheckoutsInGitDirs warns, at the write entry above it, for each checkout of a linked worktree that lies in a
// listed git directory (a bare repository that keeps its worktrees' checkouts inside itself) and that no write entry
// inside that git directory covers: the git directories' rule on links (GitDirLinkRule) holds in that checkout as in the
// rest of the git directory, so a symbolic link a tool or git's own checkout makes there in a run is refused. A write
// entry that names the checkout lifts the rule beneath it (RuleTable.GitDirAt), which the warning names; for a checkout
// in a folder git keeps its own files in, such an entry would lift it for those too, so the warning says to move the
// checkout. A warning: it changes no rule.
func (b *fsBuilder) warnCheckoutsInGitDirs(writes *writeIndex, checkouts []string) {
	k := b.k
	for _, c := range slices.Sorted(slices.Values(checkouts)) {
		gd := gitDirAround(k.rt.GitDirs, c)
		if gd == "" || slices.ContainsFunc(writes.list, func(w writePath) bool {
			return w.resolved != gd && isAncestorOrSelf(gd, w.resolved) && isAncestorOrSelf(w.resolved, c)
		}) {
			continue
		}
		w, ok := writes.enclosing(gd)
		if !ok {
			continue
		}
		pos, raw := b.writeEntry(w.declared)
		spelled := rebase(c, w)
		d := k.ds.warnf(pos, CodeGitDirCheckout, "fs.write %q: %s, the checkout of a linked worktree, lies in the git directory %s, "+
			"where a run may make no symbolic link (git-dir-link), so a link a tool or git's own checkout makes in it is refused",
			raw, spelled, rebase(gd, w))
		if keeps := gitKeepsIn(gd, c); keeps != "" {
			d.fix("move the checkout out of %s, where git keeps its own files, with git worktree move: a write entry that "+
				"names it there would let the run make links among those files", rebase(keeps, w))
			continue
		}
		d.fix("add %q to fs.write: a write entry inside a git directory lets the run make links beneath it, and the rest "+
			"of the git directory keeps the rule", spelled)
	}
}

// gitKeepsIn is the folder of the git directory gd that holds p, or is p, when git or a common tool keeps its own
// files in it, or "".
func gitKeepsIn(gd, p string) string {
	rel, err := filepath.Rel(gd, p)
	if err != nil {
		return ""
	}
	top, _, _ := strings.Cut(rel, "/")
	if slices.Contains(gitDirFolders, top) || slices.Contains(gitStateFolders, top) {
		return filepath.Join(gd, top)
	}
	return ""
}

// gitStateFolders are the folders git makes in a git directory while an operation is under way.
var gitStateFolders = []string{"rebase-merge", "rebase-apply", "sequencer"}

// linkedGitDir is what a linked worktree's own git directory is to the set (linkedOutside).
const linkedGitDir = "git directory of a linked worktree"

// configValues probes what the configs of the git directory whose info is in name: the files they include, which are
// their configs to git, once per git directory, then the directory each core.hooksPath value names for worktree
// (addHooks). Each spends the names of the config git reads itself, at most maxHeldConfig of the place's.
func (s *denySearch) configValues(in *gitDirInfo, worktree string) {
	if in == nil {
		return
	}
	if !in.includedTaken {
		ok := true
		for _, inc := range in.included {
			s.from(inc.config)
			ok = s.addWay(inc.placed, inc.spelled, "git config") && ok
		}
		s.from("")
		in.includedTaken = ok
	}
	s.addHooks(in.hooks, worktree)
	for _, l := range in.linked {
		s.configValues(s.info(l.dir), l.checkout) // its config.worktree, read in that checkout
	}
}

// from tells the target set which git config's values the search probes next (targetSet.from), "" when it probes none.
func (s *denySearch) from(config string) {
	if s.set != nil {
		s.set.from = config
	}
}

// modules takes up the submodules of the git directory gd, whose info is in: first the fixed targets of each
// submodule's git directory found under modules/ (gitDirTargets), then each one's own submodules. It runs
// once per git directory, and a write entry that reaches gd again inherits the cuts and unread notes of the
// walk that took it up; except that a walk another write entry's budget or time cut is taken up again,
// within the limits of the entry that reaches it now, since those limits were not this entry's.
func (s *denySearch) modules(gd string, in *gitDirInfo) {
	if in == nil {
		return
	}
	if in.walked && (in.cuts&^cutDepth == 0 || in.walkedIn == s.cur) {
		s.cuts |= in.cuts
		s.unread = append(s.unread, in.subUnread...)
		s.beneath = append(s.beneath, in.subBeneath...)
		return
	}
	in.walked, in.walkedIn = true, s.cur
	cuts, unread, beneath := s.cuts, s.unread, s.beneath
	s.cuts, s.unread, s.beneath = 0, nil, nil
	subs := s.submodules(gd)
	infos := make([]*gitDirInfo, len(subs))
	for i, sub := range subs {
		s.at(sub)
		infos[i] = s.gitDirTargets(sub, "")
	}
	for i, sub := range subs {
		s.modules(sub, infos[i])
	}
	in.cuts, in.subUnread, in.subBeneath = s.cuts, s.unread, s.beneath
	s.cuts, s.unread, s.beneath = s.cuts|cuts, append(unread, s.unread...), append(beneath, s.beneath...)
}

// addHooks adds the directory each core.hooksPath value names for worktree (hooksTarget). The time is asked
// before each value, not only in add: a value can be 4 KiB, and the thousandth worktree to reach one git
// directory would otherwise still clean and join its values after the time ran out.
func (s *denySearch) addHooks(values []hooksValue, worktree string) {
	defer s.from("")
	for _, v := range values {
		if s.outOfTime() {
			return
		}
		p := hooksTarget(v.value, worktree, s.home)
		if p == "" {
			continue
		}
		if meetsLink(p) && s.magic(v.from, v.value, p) {
			continue
		}
		placed, ok := s.placed(p)
		if !ok {
			return
		}
		dir, way := huskyWay(placed, p)
		s.from(cmp.Or(v.config, v.from))
		s.probeFor(dir, way, s.countedAs(dir), "git hooks (core.hooksPath)", true, false)
	}
}

// placed is asGitWalks(p) for the search: the walk it makes of the folder up to p's last "..", when p has one, is
// charged to the link budget like any other (linkWalk); false when the budget had none left, or the kernel did not
// answer that walk (fail).
func (s *denySearch) placed(p string) (string, bool) {
	if up, _ := upTo(p); up != "" && !s.linkWalkAs(up, s.countedAs(up)) {
		return "", false
	}
	placed, err := s.acc.asGitWalks(p)
	if err != nil {
		s.fail(err)
		return "", false
	}
	return placed, true
}

// fail hands err to the compile's refusal (failed) when it is a look at a path the kernel did not answer: an errno of
// the machine's, not of the path's, or a place of the agent's own refused it (access.failure). The search goes on with
// "nothing there" for that path, and the
// refusal keeps what it finds out of any table.
func (s *denySearch) fail(err error) {
	if err != nil && s.failed != nil {
		s.failed(err)
	}
}

// countedAs is the path p, which the search probes, spelled from where the operator's home directory leads when p
// lies beneath its spelling (homeReal): the links of the home's own spelling are the operator's, not the agent's, so
// they are not counted against the link budget (probeFor). Every other path is counted as probed.
func (s *denySearch) countedAs(p string) string {
	if s.home != "" && (p == s.home || strings.HasPrefix(p, s.home+"/")) {
		return s.homeReal + p[len(s.home):]
	}
	return p
}

// submodules lists the git directories of gd's submodules, which git keeps under gd/modules/<name> (a name
// can hold slashes, so down to maxRepoDepth levels); a submodule's own submodules are under its modules/ in
// turn, which modules reaches when it takes up each one.
//
// A submodule's name can begin with another's (vendor and vendor/lib), so one git directory can lie in another, and the
// walk goes on beneath a folder it takes for a git directory: only a folder's name ends it, never what it holds, or a
// folder that only claims to be a git directory would hide the ones beneath it. Beneath one, git's own folders
// (gitDirFolders) are passed over unless they are git directories themselves. Where a budget cuts the walk beneath a
// folder taken for a git directory, that folder is named (beneath), and the compile says so (warnBeneath).
func (s *denySearch) submodules(gd string) []string {
	var out []string
	var walk func(dir string, depth int, in string)
	walk = func(dir string, depth int, in string) {
		if depth > maxRepoDepth {
			if s.deeper(dir) {
				s.cuts |= cutDepth
			}
			return
		}
		es, more := s.listUpTo(dir, maxDirEntries)
		if more {
			s.cutBeneath(in)
		}
		for _, e := range es {
			if !e.IsDir() {
				continue
			}
			p := filepath.Join(dir, e.Name())
			if !s.examine() || !s.linkWalk(p) {
				s.cutBeneath(in)
				return
			}
			switch {
			case s.isGitDir(p):
				out = append(out, p)
				walk(p, depth+1, p)
			case in != "" && dir == in && slices.Contains(gitDirFolders, e.Name()):
			default:
				walk(p, depth+1, in)
			}
		}
	}
	walk(filepath.Join(gd, "modules"), 1, "")
	return out
}

// gitDirFolders are the folders git and its common tools keep in a git directory (gitrepository-layout; git-lfs's lfs,
// git-annex's annex), none of which holds a submodule's git directory: its own submodules' are under modules/, which
// modules takes up apart.
var gitDirFolders = []string{"objects", "refs", "branches", "hooks", "common", "info", "remotes", "logs", "modules",
	"worktrees", "rr-cache", "reftable", "lfs", "annex"}

// cutBeneath notes that a budget left the walk beneath the folder in, taken for a git directory, undone ("" for none).
func (s *denySearch) cutBeneath(in string) {
	if in != "" && s.cuts&(cutBudget|cutWhole) != 0 && !slices.Contains(s.beneath, in) {
		s.beneath = append(s.beneath, in)
	}
}

// enclosing is the repository a write entry lies in: git, run in the entry (or, for an entry that is a repository
// itself, at that repository's root), finds it
// by walking up to the nearest directory holding a .git (or being a git directory), and runs its hooks from
// the directory its core.hooksPath names, which can lie beneath the entry (Husky's monorepo layout sets
// frontend/.husky/_ in a repository whose frontend/ is the write entry). The walk takes one lstat or two per
// ancestor; the configs it reads are charged to the budget, and only a hooks directory beneath a write entry
// joins the set, as everywhere. It returns the repository's root, "" when it found none.
func (s *denySearch) enclosing(entry string) string {
	for dir := filepath.Dir(entry); ; dir = filepath.Dir(dir) {
		if s.outOfTime() {
			return ""
		}
		if gds := s.gitDirs(dir); len(gds) > 0 {
			for _, gd := range gds {
				s.configValues(s.info(gd), dir)
			}
			s.addHooks(s.globalRelative, dir)
			return dir
		}
		if dir == filepath.Dir(dir) {
			return ""
		}
	}
}

// gitName holds the name .git in the folder dir, which lies in a repository, while nothing is there or a symlink is
// (ADR 0177's held names): git uses the nearest .git above the folder it runs in, so one there chooses the repository,
// its hooks and its config, for a person working at dir or beneath it. git init and git clone . are refused there with
// it. A link that leads to a folder makes dir a repository, whose targets hold the link on their way (repoTargets); one
// that leads nowhere, or to what is no folder, is held as the link.
func (s *denySearch) gitName(dir string) {
	s.at(dir)
	dot := filepath.Join(dir, ".git")
	mode, err := s.look(dot, false)
	link := err == nil && mode == unix.S_IFLNK
	if link {
		if gds := s.gitDirs(dir); len(gds) > 0 {
			s.repoTargets(dir, gds)
			return
		}
	}
	if link || errors.Is(err, unix.ENOENT) {
		s.add(dot, gitPointer)
	}
}

// gitDirs lists the git directories whose hooks and config a write entry rooted at root can reach: the
// entry's own .git directory; the gitdir a .git file names (a linked worktree or a submodule); the git directory a
// .git symlink leads to (gitDirLink); root itself when it is a git directory (a bare repository, or a .git directory
// named directly); and the common directory each of them names (commondir), where a linked worktree's hooks and
// config live. The caller keeps only what lies beneath a write entry. Nothing once the search is out of time.
func (s *denySearch) gitDirs(root string) []string {
	if s.outOfTime() {
		return nil
	}
	s.at(root)
	var gds []string
	dot := filepath.Join(root, ".git")
	mode, err := s.look(dot, false)
	if errors.Is(err, unix.EACCES) {
		s.unlisted(root, err) // root cannot be searched, so whether it holds a .git is not known
	}
	if err == nil {
		switch mode {
		case unix.S_IFDIR:
			gds = append(gds, dot)
		case unix.S_IFREG:
			// git reads it to choose the git directory: held whether or not it reads as a pointer at this compile, since
			// git reads it again at its next command.
			s.add(dot, gitPointer)
			if gd, ok := s.pointer(dot, "gitdir: ", false); ok {
				gds = append(gds, gd)
			}
		case unix.S_IFLNK:
			if gd, ok := s.gitDirLink(root, dot); ok {
				gds = append(gds, gd)
			}
		}
	}
	// git tests the root itself only once its .git is no git directory (repoDiscovery), by its layout; the root's config
	// counts for one only where it has no .git, since a root with one holds its HEAD, so its layout cannot be made
	// (discoveryNames), and its config, which the agent can write, would spend the repository's names.
	if s.gitLayout(root) || (errors.Is(err, unix.ENOENT) && s.repositoryConfig(root)) {
		gds = append(gds, root)
	}
	// git reads every git directory's commondir, not only a linked worktree's (gitrepository-layout): where one is,
	// the config and hooks git uses are the common directory's. The order is the one git reads them in: the .git's
	// git directory before the root, each before its common directory.
	out := slices.Clone(gds)
	for _, gd := range gds {
		if cd, ok := s.pointer(filepath.Join(gd, "commondir"), "", true); ok && cd != gd {
			out = append(out, cd)
		}
	}
	var once []string
	for _, gd := range out {
		if !slices.Contains(once, gd) {
			once = append(once, gd)
		}
	}
	return once
}

// gitDirLink is where the symlink dot, root's .git, leads, resolved, when that is a folder, or the git directory the
// .git file it leads to names: git follows the link, so the repository's hooks and config are that directory's. The
// walk through dot is charged as followLink says.
func (s *denySearch) gitDirLink(root, dot string) (string, bool) {
	follow, charged := s.followLink(root, dot)
	if !follow {
		return "", false
	}
	l, ok, err := s.acc.probeLanding(dot)
	if err != nil || !ok || !l.followed {
		s.fail(err)
		return "", false
	}
	gd := l.at
	mode, err := s.look(gd, false)
	if err == nil && mode == unix.S_IFREG {
		// A link to a .git file (a linked worktree's or a submodule's), which git reads as that file, its gitdir taken
		// from the link's own folder: the link and the file are held, both of them read to choose the git directory.
		s.add(dot, gitPointer)
		return s.pointer(dot, "gitdir: ", true)
	}
	// The folder is the git directory whatever it holds: what makes it one to git (HEAD, objects/, refs/) can be moved
	// away in one run and put back in the next, after a hook was written there.
	if err != nil || mode != unix.S_IFDIR {
		return "", false
	}
	if s.gitLinks == nil {
		s.gitLinks = map[string]gitLink{}
	}
	s.gitLinks[dot] = gitLink{gd: gd, charged: charged}
	return gd, true
}

// gitLink is where a .git symlink leads, a git directory, and whether the walk through it was charged to the link
// budget (followLink): its text walks a link of its own.
type gitLink struct {
	gd      string
	charged bool
}

// followLink is whether the walk through the symlink link, in the folder dir, may be made: true when the link's own
// text, walked without links from dir, meets none (the link alone costs its text), or when that walk is charged to
// the link budget like any other (chargeLink), which charged says. The kernel reads the text from dir, whatever the two
// make together: a joined spelling past PATH_MAX, which meetsLink is refused before any walk, says nothing of the links
// on it, so that walk is charged too. A link that is no longer one (EINVAL) or gone is not followed; a read the machine
// failed refuses the compile (fail), and so does a text whose walk passes a link of the process walking it (magic).
func (s *denySearch) followLink(dir, link string) (follow, charged bool) {
	text, err := readLink(link)
	if err != nil {
		if !errors.Is(err, unix.EINVAL) {
			s.fail(s.acc.failure("readlink", link, err))
		}
		return false, false
	}
	rest := text
	if !filepath.IsAbs(text) {
		rest = dir + "/" + text
	}
	if len(rest) < unix.PathMax && !meetsLink(rest) {
		return true, false
	}
	return !s.magic(link, text, rest) && s.chargeLink(link), true
}

// hooksValue is one core.hooksPath value and the config file that sets it; config is the git config git reads itself
// that is or includes that file, for a repository's (info).
type hooksValue struct{ value, from, config string }

// magic reports whether the walk of joined, the value git reads in the file from (a core.hooksPath, a gitdir or
// commondir text, a link's text) joined as git joins it, passes a link of the process that walks it
// (throughMagicLink), and refuses the compile for it, naming the file and the value (fail): git walks such a value
// from where it stands when it reads it, which compile cannot place. Asked only for a walk that meets a link.
func (s *denySearch) magic(from, value, joined string) bool {
	if !throughMagicLink(joined) {
		return false
	}
	s.fail(&probeError{op: opMagic, path: from, value: value})
	return true
}

// pointer reads the one path a .git file ("gitdir: <path>") or a commondir file ("<path>") holds, relative
// to the file's directory when it is not absolute, placed where the kernel's walk of it lands (placed), as git
// resolves it (real_path). The read is bounded at maxGitFile (I6): a file that is
// not regular, or is larger, is not a pointer, and one that exists but could not be read is noted
// (unreadable), since the git directory it names is then not searched. follow says whether a final symlink
// is followed; the .git file is not, since the caller's Lstat found a regular file there. A path whose walk passes a
// link of the process walking it refuses the compile (magic).
func (s *denySearch) pointer(file, prefix string, follow bool) (string, bool) {
	data, err := s.read(file, maxGitFile, follow)
	if err != nil {
		if note := s.unreadable(file, maxGitFile, err); note != "" {
			s.unread = append(s.unread, note)
		}
		return "", false
	}
	line, _, _ := strings.Cut(string(data), "\n")
	line = strings.TrimRight(line, "\r")
	if !strings.HasPrefix(line, prefix) || len(line) == len(prefix) {
		return "", false
	}
	value := strings.TrimPrefix(line, prefix)
	p := value
	if !filepath.IsAbs(p) {
		dir := filepath.Dir(file)
		if way, ok := s.ways[dir]; ok {
			dir = way // a commondir is joined to its git directory as git spelled that
		}
		p = dir + "/" + p
	}
	if meetsLink(p) && s.magic(file, value, p) {
		return "", false
	}
	placed, ok := s.placed(p) // git takes the path as its walk lands, real_path's
	if _, known := s.ways[placed]; ok && !known && hasDotDot(p) {
		if s.ways == nil {
			s.ways = map[string]string{}
		}
		s.ways[placed] = p
	}
	return placed, ok
}

// isGitDir reports whether dir is a git directory to the set: it has the layout git accepts (gitLayout), or a config
// that says it is a repository's (repositoryConfig). The layout alone would not do: HEAD, objects/ and refs/ can be
// moved away in one run and put back in the next, after a hook was written there, while the config an earlier run's
// table held is one the agent could not take away.
func (s *denySearch) isGitDir(dir string) bool {
	return s.gitLayout(dir) || s.repositoryConfig(dir)
}

// repositoryConfig reports whether dir holds a git config whose [core] sets repositoryformatversion, as git init, git
// clone and git submodule write in every git directory they make. The read is charged as any other. Of a config an
// earlier run's table held, the run can take the read away only by its mode or a lease, which refuse the compile where
// the file is the agent's (unreadable); any other failure (a link leading nowhere or to a folder, a file past the bound)
// says no repository's config is there, and is not noted, since every folder the walk examines is asked.
func (s *denySearch) repositoryConfig(dir string) bool {
	p := filepath.Join(dir, "config")
	if mode, err := s.look(p, false); err != nil || (mode != unix.S_IFREG && mode != unix.S_IFLNK) {
		return false
	}
	data, err := s.read(p, maxGitConfig, true)
	if err != nil {
		if permission(err) || errors.Is(err, unix.EAGAIN) {
			s.unreadable(p, maxGitConfig, err)
		}
		return false
	}
	return parseGitConfig(data).repository
}

// gitLayout reports whether dir has the layout git accepts as a repository directory: a HEAD file and
// objects/ and refs/ directories, either of them a symlink to one (the repo tool's git directories share their
// objects so), which git's access() follows and so does this, the walk charged as followLink says.
//
// cutShort, when set, hears a probe a permission failure refused (a folder this user may not search): root's walk
// finishes it, so a root-tier prediction is unknown (compiler.namePredictionUnavailable).
func (s *denySearch) gitLayout(dir string) bool {
	lstat := func(p string) (uint32, error) {
		mode, err := s.look(p, false)
		if err != nil && s.cutShort != nil {
			s.cutShort(p, err)
		}
		return mode, err
	}
	head, err := lstat(filepath.Join(dir, "HEAD"))
	if err != nil || head != unix.S_IFREG {
		return false
	}
	for _, d := range []string{"objects", "refs"} {
		p := filepath.Join(dir, d)
		mode, err := lstat(p)
		if err == nil && mode == unix.S_IFLNK {
			if follow, _ := s.followLink(dir, p); !follow {
				return false
			}
			mode, err = s.look(p, true)
		}
		if err != nil || mode != unix.S_IFDIR {
			return false
		}
	}
	return true
}

// look is the file type at path (statMode) for the search, stat's when follow is set, else lstat's; a failure that is
// the machine's, not the path's, refuses the compile (fail), and the search goes on as if nothing were there.
func (s *denySearch) look(path string, follow bool) (uint32, error) {
	mode, err := statMode(path, follow)
	op := "lstat"
	if follow {
		op = "stat"
	}
	s.fail(s.acc.failure(op, path, err))
	return mode, err
}
