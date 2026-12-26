// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/pkg/policy/fsplan"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// Implicit entries every RuleTable carries (R9): the run directory (keyed on
// the ledger root, since the run id does not exist yet), the contract file,
// and the two kernel filesystems.
var implicitPaths = []string{"/sys/fs/cgroup", "/sys/fs/bpf"}

// hostStateDir is where tego keeps its host-wide state: build locks, the slot table (ADR 0034). No write
// entry may cover it (R10).
const hostStateDir = "/run/tego"

// builtInDenyRead is the built-in deny_read list relative to the home
// directory (SEMANTICS §1); .env files under the project root are added by
// envFiles. Entries that do not exist are skipped silently.
//
// The credential rows are one per class of secret that a published attack on developer machines
// actually collected. The nx "s1ngularity" compromise (nx 20.9.0-20.12.0, 21.5.0-21.8.0, August
// 2025) drove the developer's own agent CLI to harvest SSH private keys, GitHub tokens via
// `gh auth token`, npm credentials from ~/.npmrc and .env files, and exfiltrated them to public
// repositories. Reads are allowed by default here (SEMANTICS §1; the README: "reads are logged,
// not prevented, unless a path is in deny_read"), so this list is the whole defence against that
// recon step, and .ssh alone covered one of its four credential classes.
//
// Granularity follows where the secret lives: a file where the credential is the file
// (~/.npmrc, ~/.git-credentials, ~/.docker/config.json, ~/.kube/config), a directory where the
// credential is one of several files in it (~/.config/gh holds hosts.yml, ~/.config/gcloud holds
// credentials.db and access_tokens.db). A row that matches nothing compiles no rule and no diagnostic: builtIn
// records it in RuleTable.AbsentDenyRead instead, and the Landlock ruleset enumerates the directory it would
// appear in, so a file created there during the run is refused (ADR 0067 D3).
//
// The agents' own token stores and the stores of the tools an agent runs beside follow (ADR 0067): an agent under
// tego reads no harness's login, its own harness's included, which gets its credential from a variable its profile
// passes instead. Tego's own copy of the sign-ins it saves for those variables (~/.config/tego/agent.env) is a row too,
// as the file, not the folder: the folder also holds the registry's contracts and the list of what Tego made, which
// stay readable (TestTegoWrittenSecrets holds every file Tego writes with a secret in it to this list). A row is here only where the tool's vendor names the location; docs/spec/builtin-deny-read.md
// cites each, and names the rows left out, for want of a citation or, as Maven's settings.xml, because the file
// configures every build of its tool.
//
// Each row also has a family (SSH keys, logins, browser profiles) in builtInDenyReadFamilies, which a page that groups
// the list reads; a new row is added there too (TestBuiltInDenyReadFamilies).
var builtInDenyRead = []string{
	".ssh", ".aws", ".netrc", ".gnupg",
	".npmrc", ".git-credentials", ".config/gh", ".docker/config.json", ".kube/config", ".config/gcloud",
	".claude/.credentials.json", ".claude.json", ".claude/backups", ".codex/auth.json",
	".gemini/oauth_creds.json", ".gemini/.env", ".gemini/mcp-oauth-tokens.json",
	".pi/agent/auth.json", ".pi/agent/mcp-auth.json",
	".copilot/config.json", ".copilot/mcp-oauth-config", ".copilot/mcp-secrets",
	".azure", ".config/op", ".password-store", ".pypirc", ".cargo/credentials", ".cargo/credentials.toml",
	".terraform.d/credentials.tfrc.json", ".vault-token", ".pgpass",
	// The long tail, under the same rule: the desktop keyrings (GNOME Keyring, KWallet), MySQL's option and login
	// path files, the s3cmd, boto and rclone configurations, the RubyGems and Composer credentials, Maven's master
	// password, and the doctl, hub, glab, flyctl, Supabase and OCI CLI logins.
	".local/share/keyrings", ".local/share/kwalletd", ".my.cnf", ".mylogin.cnf",
	".s3cfg", ".boto", ".config/rclone/rclone.conf", ".rclone.conf",
	".gem/credentials", ".local/share/gem/credentials", ".config/composer/auth.json", ".composer/auth.json",
	".m2/settings-security.xml", ".config/doctl/config.yaml", ".config/hub", ".config/glab-cli/config.yml",
	".fly/config.yml", ".supabase/access-token", ".oci",
	// sops's default age key folder (its own documentation names it). The places outside the home that NixOS's secret
	// managers write to are builtInDenySystem's.
	".config/sops/age", ".config/sops-nix/secrets",
	// Tego's own copy of the sign-ins `tego start` saves (internal/cli agentEnvRel): one line per variable, so the
	// file is the credential. ADR 0067: the vendors' stores above are denied, and this
	// copy of the same tokens is denied too.
	".config/tego/agent.env",
	// The folders `tego setup` keeps an agent's own login in, with that agent's settings and sessions beside it
	// (internal/agentknow KeptLogins). The rules of the agent the login is for name the folder in fs.write, and the row then
	// leaves their list (keptLoginOpened): every other agent of the account is refused it.
	".local/share/tego/codex-chatgpt", ".local/share/tego/codex-api-key",
	".mozilla/firefox", ".config/google-chrome", ".config/chromium",
	".config/BraveSoftware", ".config/microsoft-edge", ".config/vivaldi", ".config/opera",
	// Other channels and packagings of the same browsers: Chrome beta and unstable, Edge beta and dev,
	// the snap profiles Ubuntu ships Firefox and Chromium as, and the flatpak app data directories.
	".config/google-chrome-beta", ".config/google-chrome-unstable", ".config/microsoft-edge-beta", ".config/microsoft-edge-dev",
	"snap/firefox/common/.mozilla", "snap/chromium/common/chromium",
	".var/app/org.mozilla.firefox", ".var/app/org.chromium.Chromium", ".var/app/com.google.Chrome",
	".var/app/com.brave.Browser", ".var/app/com.microsoft.Edge", ".var/app/com.vivaldi.Vivaldi",
}

// envFile limits for the built-in .env scan of the project root.
const (
	envScanMaxDepth   = 6
	envScanMaxEntries = 50000
	// envScanMaxLinks is how many .env files that are symlinks the scan resolves; a tree with more refuses the compile
	// (builtIn). The kernel's walk of a link follows up to 40 more links of up to 4095 bytes each, so the agent that
	// planted it sets what one resolution costs; a regular .env file sits in folders the scan listed, whose names it
	// read, and costs a walk of them alone. 256 links each into a chain of 39 links of 3.9 KiB compile in 1 to 2 s
	// here, warm, in a name-prediction compile, which walks each twice: under a tenth of the scans' guard
	// (scanGuardTime), so the guard does not decide for a tree within the budget on a machine ten times slower. An
	// honest tree has a few such links at most: none in this repository, none in any checkout on the development
	// machine.
	envScanMaxLinks = 256
)

// fs compiles the fs: section (R6, R7, R9, R10, E8, E9, E10) plus the
// built-in deny_read list, the Landlock unenforced marker and, beneath the
// write entries, the built-in deny_write set (R20, RuleTable.DenyWrite).
func (k *compiler) fs() {
	k.rt.FSAssurance = FSAssuranceBestEffort
	if k.c.FS != nil && k.c.FS.Assurance != "" {
		k.rt.FSAssurance = k.c.FS.Assurance
	}
	mt, err := k.mountTable()
	if err != nil {
		k.ds.warnf(k.cpos, CodeMountWarning, "mount metadata unavailable: %v", err)
	}
	for _, warning := range mt.networkMountWarnings() {
		k.ds.warnf(k.cpos, CodeMountWarning, "%s", warning)
	}
	b := &fsBuilder{k: k, mt: mt}
	ledger := k.abs(k.m.LedgerRoot.Value)
	if k.m.LedgerRoot.Value == "" {
		ledger = ""
	}
	b.implicit(ledger)
	b.implicit(k.rt.ContractPath)
	for _, p := range implicitPaths {
		b.implicit(p)
	}
	c := k.c
	if c.FS == nil {
		// R6: no fs: grants no write and adds no declared entry. The built-in deny_read
		// list is governed by deny_read's own tri-state (SEMANTICS §1, "no deny_read:"),
		// not by whether the author typed an fs: key at all: a contract with no fs: has
		// no deny_read: either, so the credential list applies. Only the explicit
		// deny_read: [] disables it, and that route warns at Load (deny-read-disabled).
		// Attaching the list to the presence of fs: made the protection vanish silently
		// on the most common contract shape, and made "unrestricted writes plus the
		// credential denies" inexpressible.
		b.findAgentsLinks(nil)
		b.builtIn(nil) // no write entry exists, so nothing can be Unenforced
		b.tegoOwn(ledger, nil)
		b.nameEntries()
		k.rt.FS = b.rules
		return
	}
	if len(c.FS.Write) == 0 { // R6: fs: {} — every write refused
		// Resolved is set like every other entry's: "/" resolves to itself, and a rule
		// carrying an empty Resolved would compare as "" in any containment check that
		// reaches it (agent.FSRule.Resolved, E8).
		b.rules = append(b.rules, FSRule{Path: "/", Kind: FSImplicit, Resolved: "/"})
	}
	b.userDW = b.resolveDenyWrite(c.FS.DenyWrite)
	writes := b.writes(c.FS.Write, ledger)
	placed := newWriteIndex(writes, k.o.placeWork)
	b.compileDenyWrite(placed)
	b.searchDenyWriteLinked(placed)
	b.declared(c.FS.Watch, "fs.watch", FSWatch, writes)
	// SEMANTICS §1's tri-state, all three arms: absent -> the built-in list; `deny_read: []` ->
	// disabled, and that is the route that warns (deny-read-disabled); populated -> the declared
	// entries **plus** the built-in list. R6 says "only the explicit `deny_read: []` disables it"
	// and R5 makes deny_read the one list that never loses entries; treating a populated list as a
	// replacement meant one narrow project entry silently dropped ~/.ssh, ~/.aws, ~/.netrc,
	// ~/.gnupg, the credential files and the .env scan, with no diagnostic anywhere — the same
	// fail-open the tri-state exists to prevent, reached by the likelier contract.
	if len(c.FS.DenyRead) > 0 {
		b.declared(c.FS.DenyRead, "fs.deny_read", FSDenyRead, writes)
	}
	// The tri-state is read off the merged slice, the same value Canonical writes down (R13), so
	// the contract.yaml a run leaves behind recompiles to the deny set the run had. A file's
	// `deny_read: []` that the extends union outvoted leaves the list on, and Load says so
	// (denyReadSwitch).
	if c.FS.DenyRead == nil || len(c.FS.DenyRead) > 0 {
		b.builtIn(writes)
	}
	b.tegoOwn(ledger, writes)
	b.standardDevices()
	b.nameEntries()
	k.rt.FS = b.rules
}

// tegoOwn adds R6a's read denies, which no deny_read value removes: tego's own directory (the one
// holding the chain anchor, ~/.tego: the machine config, the price table, the profiles, tego.log), ~/.tego
// under the compile's home where the anchor is elsewhere (an adoption's table, compiled against the agent
// owner's home, ADR 0055), the ledger root, and the host state (/run/tego). R10 kept the agent from writing
// them, and nothing kept it from reading them: every run's events.jsonl and blobs, whose argv, headers and,
// under record: full, model bodies a stricter run could then read what a looser one had recorded. R10 also
// keeps every write entry off them, and off the home's ~/.tego beside an anchor elsewhere all but one above it
// (the home), so Landlock can enforce these; that one, under such an entry, is marked unenforced at tier landlock
// like any nested deny, and an entry at or inside it is a contradiction.
//
// The price table and the profiles directory are tego's own wherever the machine config's prices: and
// profiles: put them: each is denied by its resolved path, the price table as
// the file it is, when it is not under a directory already denied.
//
// A deny attaches to a path that exists; `tego run` makes the ledger root and the anchor's directory
// before it compiles. A directory that also holds what the run needs — the contract, the working directory
// or a write entry, as a ledger root of /tmp or a data disk shared with projects does — is not denied, and
// says so (ledger-readable): denying it would deny the agent its own project.
func (b *fsBuilder) tegoOwn(ledger string, writes []writePath) {
	k := b.k
	var own []string
	if k.o.chainAnchor != "" {
		own = append(own, filepath.Dir(k.o.chainAnchor))
	}
	// ~/.tego under the compile's home too, where the anchor is elsewhere: an adoption compiles against the agent
	// owner's home while the anchor and the ledger are the adopter's (ADR 0055 Decision 5), and the owner's own
	// records (its earlier runs, its machine config and log) stay denied as its own launched run denies them. Where
	// the anchor is in it, the entry above already covers it.
	if k.o.home != "" {
		own = append(own, filepath.Join(k.o.home, ".tego"))
	}
	if ledger != "" {
		own = append(own, ledger)
	}
	own = append(own, hostStateDir)
	var files []string // own entries that may be a regular file rather than a directory
	if k.m != nil {
		if p := k.m.Prices.Value; p != "" {
			own = append(own, p)
			files = append(files, p)
		}
		if p := k.m.Profiles.Value; p != "" {
			own = append(own, p)
		}
	}
	needed := []string{k.resolve(filepath.Dir(k.rt.ContractPath)), k.resolve(k.o.cwd)}
	if k.o.home != "" {
		needed = append(needed, k.resolve(k.o.home))
	}
	for _, w := range writes {
		needed = append(needed, w.resolved)
	}
	have := b.denyReadPaths()
	var added []string
	for _, p := range own {
		rp := k.resolve(p)
		if rp == "" || rp == "/" {
			continue
		}
		mode, err := statMode(rp, true)
		if f := k.acc.failure("stat", rp, err); f != nil {
			k.probeFailed(f) // "not there" would leave tego's own records out of the table
			continue
		}
		if err != nil || !(mode == unix.S_IFDIR || mode == unix.S_IFREG && slices.Contains(files, p)) {
			continue
		}
		if slices.ContainsFunc(added, func(a string) bool { return isAncestorOrSelf(a, rp) }) {
			continue // inside one already denied: ~/.tego/runs under ~/.tego
		}
		if i := slices.IndexFunc(needed, func(n string) bool { return n != "" && isAncestorOrSelf(rp, n) }); i >= 0 {
			k.ds.warnf(k.cpos, CodeLedgerReadable, "%s holds tego's own records and also %s, which the run needs, so it is not read-denied: the agent can read every run's ledger in it",
				p, needed[i]).
				fix("give ledger_root a directory of its own, outside the project and every write entry")
			continue
		}
		added = append(added, rp)
		if have[p] {
			continue
		}
		have[p] = true
		r := FSRule{Path: p, Kind: FSDenyRead, BuiltIn: true, Resolved: rp}
		if fi, err := os.Lstat(rp); err == nil {
			b.meta(&r, fi, rp, Pos{})
		}
		b.unenforced(&r, writes)
		b.rules = append(b.rules, r)
	}
}

type fsBuilder struct {
	k     *compiler
	mt    *mountTable
	rules []FSRule
	// writeRows finds a write entry of rules by its path (writeEntry).
	writeRows writeRows
	// globs is what is left of the bounds of the compile's glob expansions, made at the first glob.
	globs       *globBudget
	writeGrants *fsplan.Grants
	// declNames and builtInNames are the name entry candidates (ADR 0043) of the declared deny_read globs and of the
	// built-in .env list.
	declNames, builtInNames []NameDenyRule
	// userDW is the contract's fs.deny_write entries (ADR 0071), resolved before the write entries are compiled: a
	// write entry beneath one reopens it, which is no redundant entry (E10).
	userDW []userDenyWrite
	// heldSet is the built-in deny_write set's targetSet, which finds and charges the names of the fs.deny_write entries
	// that are not there (holdDeclared).
	heldSet *targetSet
	// nameGlobWarns is the glob warning of each declared deny_read glob that became a name entry candidate, which
	// laterCoveredWarnings rewrites once the caps kept its entry.
	nameGlobWarns []nameGlobWarn
}

// nameGlobWarn is a candidate glob's warning: where it sits in the diagnostics, and the files it matched (-1: none).
type nameGlobWarn struct {
	raw     string
	pos     Pos
	diag    int
	matches int
}

// implicit adds one Access-0 entry; a missing path is fine (the run creates
// the ledger root; /sys/fs/bpf may be absent), but metadata is probed when
// it exists.
func (b *fsBuilder) implicit(p string) {
	if p == "" {
		return
	}
	r := FSRule{Path: p, Kind: FSImplicit, Resolved: b.k.resolve(p)}
	if fi, err := os.Lstat(r.Resolved); err == nil {
		b.meta(&r, fi, r.Resolved, Pos{})
	} else {
		r.Missing = true
	}
	b.rules = append(b.rules, r)
}

// writePath is one compiled write entry as the checks downstream need it: the
// resolved subtree the kernel will govern, which is what every containment
// question is asked of, and the declared name, which is the string the author
// can find in their own contract when a diagnostic has to name it (E8: "the
// declared path and its target when the two differ").
type writePath struct{ declared, resolved string }

// writes compiles fs.write: the entry may be missing when its parent exists
// (run creates it), a deeper missing chain is path-missing (E9), an entry
// containing the ledger root, the contract file, the chain anchor or another
// of tego's own targets, or a link on the way to one, is a contradiction
// (R10, ADR 0059), and an entry beneath another is redundant (E10)
// unless it grants inside the built-in deny_write set it computes here (R20).
// Returns the write entries, declared and resolved, for the unenforced check.
func (b *fsBuilder) writes(entries []string, ledger string) []writePath {
	k := b.k
	paths := make([]string, 0, len(entries))       // as declared: what E10's redundancy walk is about
	resolved := make([]writePath, 0, len(entries)) // symlink-resolved: what every containment check is about
	grants := make([]FSRule, 0, len(entries))
	set := make(map[string]int, len(entries))
	// Both sides of the R10 comparison are resolved, not just the entry: an admin who symlinks
	// ledger_root onto a bigger disk inside the project would otherwise put the ledger inside a
	// write entry with no diagnostic (E8).
	//
	// The chain anchor is the third: every run's head is checked against it, so an agent that can
	// rewrite it can make a truncated ledger verify. It sat beside the ledger root until the anchor
	// moved to ~/.tego, and an entry covering it then covered the ledger root too;
	// with any other ledger_root, `fs.write: ["~"]` would otherwise hand the agent chain.log.
	// The contract is the file the next run reads (ADR 0059): an entry at or over it as declared or where its path
	// leads, or over a directory holding a link its path's walk follows (below), would let the agent rewrite or
	// repoint the contract its next run loads. Its directory and the directory its path led to were the targets, and
	// only the links on the way to those were walked: fs.write [./agent.yaml] compiled, and so did an entry over the
	// directory of a link in the middle of agent.yaml -> l1/x.yaml -> l2/real.yaml.
	targets := []writeTarget{
		k.r10Target("the run directory", ledger, "move ledger_root outside every write entry, or narrow the entry"),
		k.r10Target("the contract file", k.contractWalked, k.contractFix()),
		k.r10Target("the chain anchor", k.o.chainAnchor, "narrow the entry: the chain anchor must stay out of the agent's reach"),
	}
	// tego's runtime parent, $XDG_RUNTIME_DIR/tego, holds every run's private directory: a write entry over it
	// reached every other run's CODEX_HOME and last-refusal mirror. The run's own CODEX_HOME is
	// granted by the run itself, never by an entry (R10a).
	runtimeParents := make([]string, 0, len(k.o.runtimeParents))
	for _, declared := range k.o.runtimeParents {
		t := k.r10Target("tego's runtime directory", declared,
			"name the directories the agent needs instead: the run grants its own CODEX_HOME under it by itself (fs.codex_home)")
		runtimeParents = append(runtimeParents, t.path)
		targets = append(targets, t)
	}
	// R9's kernel implicits are never writable from inside the run (SEMANTICS §2), and neither is tego's
	// host state (/run/tego, ADR 0034). Landlock unions rules along a path and crosses mount points, so an
	// entry covering /sys/fs/cgroup granted write on the run's own cgroup files, which at tier 1 the agent's
	// uid owns: with fs.write: ["/sys"] the agent raised its own pids.max and memory.max and wrote another
	// cgroup's cgroup.procs (R10).
	for _, p := range append(slices.Clone(implicitPaths), hostStateDir) {
		targets = append(targets, k.r10Target("tego's kernel or host state", p,
			"name the directories the agent needs beneath it, never /sys/fs/cgroup, /sys/fs/bpf, /run/tego or an ancestor of them"))
	}
	// The machine config's layer files, the price table, the profiles directory and the user registry's agents/ and
	// skills/ wherever the machine config puts them: an agent that rewrites a layer chooses the registry, the
	// profiles, the prices and the ledger root of the runs after it ($TEGO_CONFIG names a file anywhere, and
	// ~/.tego/config.yaml may be a link into a dotfiles tree; ADR 0059), one that rewrites the price table prices
	// every model at $0 for the runs after it, one that rewrites the profiles widens every contract that extends a
	// profile, and one that rewrites the registry chooses the contract of every later
	// `tego run <name>` the user registry answers. The registry directory itself is not one:
	// only agents/ and skills/ are read, and a registry: set wide (~) would otherwise refuse every entry beneath it.
	var ownDirs []struct{ name, path string } // an entry strictly inside one of these is refused too
	if k.m != nil {
		for _, l := range k.machineLayerPaths() {
			targets = append(targets, k.r10Target("the machine config", l,
				"narrow the entry, or move the machine config's layer file ("+config.EnvConfigVar+", ~/.tego/config.yaml) outside it"))
		}
		const moveMachine = "narrow the entry, or move the machine config's prices:, profiles: and registry: outside it"
		if p := k.m.Prices.Value; p != "" {
			targets = append(targets, k.r10Target("the price table", k.asWalked(p), moveMachine))
		}
		if p := k.m.Profiles.Value; p != "" {
			t := k.r10Target("the profiles directory", k.asWalked(p), moveMachine)
			ownDirs = append(ownDirs, struct{ name, path string }{t.name, t.path})
			targets = append(targets, t)
		}
		if r := k.m.Registry.Value; r != "" {
			for _, sub := range []string{"agents", "skills"} {
				t := k.r10Target("the user registry's "+sub+"/", k.registryDir(r, sub), moveMachine)
				ownDirs = append(ownDirs, struct{ name, path string }{t.name, t.path})
				targets = append(targets, t)
			}
		}
	}
	// tego's own binaries (WithOwnBinaries): an entry over one lets the agent replace what runs outside its contract next.
	ownBinaries, pathShadows, own := k.ownBinaries(b.mt)
	targets = append(targets, ownBinaries...)
	k.backingFiles(b.mt, &own, targets)
	k.rootOnlyOutcome(&own, entries)
	// An overlay's layer beneath one of them shows its content: an entry at, over or inside the layer rewrites it.
	for _, l := range own.layers {
		t := k.r10Target(l.name, l.path, "name the folders the agent needs instead: an agent that can write here can replace tego, and the next run would run its code")
		ownDirs = append(ownDirs, struct{ name, path string }{t.name, t.path})
		targets = append(targets, t)
	}
	// A target is reached by the kernel's walk of its declared path, which looks a name up in every directory it passes,
	// its last name's included, so a write over any of those directories is one as well: it lets the agent make that
	// name a symlink, a directory or a file of its own, and so choose where the next walk lands. That is the directory
	// holding a link the walk follows (registry: ~/.config/tego with tego a link into a dotfiles tree, and an entry
	// over ~/.config), and as surely one holding a name a later ".." leaves (<w>/sub/x/../../reg, and an
	// entry over <w>/sub), a name not there yet, or a name of a link's own text. With no "..", every such
	// directory is at or above the target or a link the walk follows, so no other entry is refused. What R10
	// cannot see by name, the loaders refuse: a file read from agents/ or the profiles directory never leads out of it,
	// and a policy file with a second name is not loaded (config.CheckTrusted, config.CheckOneName; ADR 0059).
	// A target no walk places (a loop of links on its path, a directory on the way this process cannot search) is
	// compared with no entry: its spelling is not where the kernel's walk of it lands, so no comparison would show an
	// entry stays off it. With any write entry declared, the contract is refused instead.
	// Every target's other places on the mount table are targets too (ADR 0059).
	targets = k.aliasTargets(b.mt, targets)
	if len(entries) > 0 && b.mt.probed && b.mt.err != nil {
		// Fail closed: without the whole table no comparison shows an entry stays off a target's other mounts, or off
		// a kernel control filesystem mounted beneath it.
		k.ds.errorf(k.pos("fs.write.0"), CodeContradiction, "fs.write: the mount table cannot be read whole (%v), so no write entry can be shown to stay off tego's own files by another mount, or off a kernel control filesystem (R10)", b.mt.err).
			fix("retry where /proc/self/mountinfo is readable, holds at most %d mounts, stays the same while it is read and has one root "+
				"mount at / (the namespace root is a mount point: bind-mount a chroot's root onto itself before entering it), or remove "+
				"the write entries", maxMountRows)
	} else if len(entries) > 0 && own.unseen != "" {
		// Fail closed: where compile cannot see every name of tego's binaries, no comparison shows an entry stays off them.
		// A layer under /nix/ is the store of a NixOS test machine or a live image, an overlay whose lower layer the initrd
		// mounted where only root can look (the NixOS row, round five); the cause and the line that works are said here.
		hint := ""
		if strings.Contains(own.unseen, "/nix/") {
			hint = "; if this is a NixOS test machine or a live image, its /nix/store is an overlay: in a NixOS test set " +
				"virtualisation.writableStore = false; in the machine's configuration (an installed system's store is not an overlay)"
		}
		k.ds.errorf(k.pos("fs.write.0"), CodeContradiction, "fs.write: %s, so no write entry can be shown to stay off tego's binaries (R10)", own.unseen).
			fix("make the named binary candidate inspectable (fix inaccessible folders or broken links), install tego on a plain filesystem this compile can see, or remove the write or ask grants%s", hint)
	}
	if len(entries) > 0 {
		for _, t := range targets {
			if t.declared != "" && !t.placed {
				k.ds.errorf(k.pos("fs.write.0"), CodeContradiction, "fs.write: compile cannot place %s %s where the kernel's walk of it lands, so no write entry can be shown to stay off it (R10)",
					t.name, t.declared).
					fix("make %s resolvable (no loop of links on its path, every directory on the way searchable), or remove the write entries", t.declared)
			}
		}
	}
	// And an entry inside tego's own trees is one too, though it contains none of the targets: inside another
	// run's directory under the ledger root it writes that run's record, and inside the directory that holds
	// the chain anchor (~/.tego) it writes the machine config, the price table and the profiles future runs
	// load. The ledger root itself can be a large shared directory (/tmp in a test, a data disk) that holds
	// projects too, so only a path inside one of its run directories counts there.
	// ledger is the ledger root itself (fs: k.m.LedgerRoot), so its run directories are directly under it. This took
	// its parent, from when the value was a run's own directory, so the rule refused nothing for a ledger root outside
	// the anchor's directory (TestCompileHoldsProtectedDirectoriesThroughMounts).
	ledgerRoot := k.resolve(ledger)
	tegoDir := ""
	if k.o.chainAnchor != "" {
		tegoDir = filepath.Dir(k.resolve(k.asWalked(k.o.chainAnchor))) // a relative test hook's where the run opens it
	}
	// And ~/.tego under the compile's home where the anchor is elsewhere (an adoption's table, compiled against the
	// agent owner's home, ADR 0055 Decision 5): it holds that owner's chain anchor, machine config and earlier runs,
	// which R6a read-denies (tegoOwn). An entry at or inside it would drop that deny (tegoOwn's needed) and hand the
	// agent those records to read and write, where the owner's own launched run refuses the same entry (it contains or
	// lies inside that run's anchor directory). An entry above it keeps the deny, nested (marked unenforced at tier
	// landlock), as the home is an ordinary write entry when the anchor is elsewhere. Only a directory that is there,
	// as tegoOwn denies only one: an adoption makes it before it compiles.
	ownerDir := ""
	if k.o.home != "" {
		p := filepath.Join(k.o.home, ".tego")
		d := k.resolve(p)
		unknown := func(why string) {
			if len(entries) > 0 {
				k.ds.errorf(k.pos("fs.write.0"), CodeContradiction, "fs.write: compile cannot examine the agent owner's tego directory %s (%s), so no write entry can be shown to stay off it (R10)", p, why).
					fix("restore access to %s or repair its links, or remove the write or ask grants", p)
			}
		}
		if d == "" {
			unknown("its path walk cannot be placed")
		} else if d != tegoDir {
			if fi, err := os.Stat(d); err == nil && fi.IsDir() {
				ownerDir = d
			} else if err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, unix.ENOTDIR) {
				unknown(err.Error())
			}
		}
	}
	if len(entries) > 0 {
		b.requireProtectedIdentity(k.pos("fs.write.0"), targets, ownerDir)
	}
	for i, raw := range entries {
		key := "fs.write." + strconv.Itoa(i)
		pos := k.pos(key)
		p := k.abs(raw)
		r := FSRule{Path: p, Kind: FSWrite, Access: AccessWriteSet, Raw: raw, Pos: pos, Resolved: k.resolve(p)}
		if k.isProjectTemp(p) {
			r.ProjectTemp = k.resolve(k.o.cwd)
			if !k.projectTempFolders(pos, raw, p) {
				continue
			}
		}
		if !k.tegoFolder(pos, raw, p, r.Resolved) {
			continue
		}
		_, err := os.Stat(p)
		switch {
		case err == nil:
			b.metaDeclared(&r, pos)
		case errors.Is(err, fs.ErrNotExist):
			if hasGlobMeta(p) {
				// A write entry is a path, never a pattern (SEMANTICS §2 expands deny_read and watch only):
				// marked missing, the run would create a directory literally named "*" and grant only it.
				k.ds.errorf(pos, CodePathMissing, "fs.write %q: %s does not exist, and a write entry is not a glob", raw, p).
					fix("name the directory instead: fs.write: [%s] covers everything beneath it", globFreeDir(p))
				continue
			}
			if missing := firstMissing(p); missing != p && !slices.Contains(k.o.plannedDirectories, p) && r.ProjectTemp == "" {
				k.pathMissing(pos, "fs.write %q: parent %s does not exist (run creates only the entry itself)", raw, missing).
					fix("mkdir -p %s", filepath.Dir(p))
				continue
			}
			// A link to nothing stats as missing, but the run's mkdir finds the name taken: it passed here and the run
			// stopped on "path vanished since compile", for a path that never existed.
			if fi, lerr := os.Lstat(p); lerr == nil && fi.Mode()&fs.ModeSymlink != 0 {
				k.ds.errorf(pos, CodePathMissing, "fs.write %q: %s is a symbolic link to nothing, and a run creates a directory, not a link's target", raw, p).
					fix("create what the link names, or remove the link and let the run create the directory")
				continue
			}
			r.Missing = true
			if pfi, perr := os.Lstat(filepath.Dir(r.Resolved)); perr == nil {
				b.meta(&r, pfi, r.Resolved, pos)
			}
		default:
			k.ds.errorf(pos, CodePathMissing, "fs.write %q: %v", raw, err)
			continue
		}
		if why := b.mt.grantUncertainty(r.Resolved); why != "" {
			k.ds.errorf(pos, CodeContradiction, "fs.write %q: %s, so compile cannot show this grant stays off protected files (R10)", raw, why).
				fix("make the named mount's position and visibility unambiguous, then compile again, or remove the write or ask grant")
		}
		if b.mt.probed && b.mt.err == nil {
			if _, _, ok := b.mt.placeOf(r.Resolved); !ok && !b.mt.unlinkedAt(r.Resolved) {
				k.ds.errorf(pos, CodeContradiction, "fs.write %q: compile cannot place the grant %s by mount identity, so it cannot show the grant stays off protected files (R10)", raw, r.Resolved).
					fix("compile and run where the namespace root is a mount point and /proc/self/mountinfo includes the grant's filesystem, or remove the write or ask grant")
			}
		}
		if where := b.mt.controlFS(r.Resolved); where != "" { // R10 by mount identity: a kernel control filesystem
			d := k.ds.errorf(pos, CodeContradiction, "fs.write %q%s reaches %s, a kernel control filesystem, whatever path names it: the agent could change other runs and itself through it",
				raw, resolvedNote(p, r.Resolved), where)
			d.fix("name the folders the agent needs instead, none of which may hold or be a mount of cgroup, bpf, proc, sysfs or another kernel filesystem")
			d.overlap = true
		}
		k.checkUnlinkedMounts(b.mt, targets, pos, raw, r.Resolved)
		k.warnOverlayBacking(b.mt, own, pos, raw, r.Resolved)
		if at := b.mt.fuseMount(r.Resolved); at != "" {
			k.ds.warnf(pos, CodeMountWarning, "fs.write %q reaches FUSE mount %s: compile cannot tell whether a different filesystem exposes protected data here", raw, at).
				fix("do not expose tego's protected files through a mirror inside a write or ask grant")
		}
		if why := refusedFS(own.linked, r.Resolved); why != "" { // R10 by file identity: names no table lists
			d := k.ds.errorf(pos, CodeContradiction, "fs.write %q%s: %s; a write through one of its other names would replace what the next run runs",
				raw, resolvedNote(p, r.Resolved), why)
			d.fix("install a fresh copy of tego with one name, outside every write entry (a copy is a new file; the installer, or cp, makes one), and run that one, leaving the other names, a backup's or a store's, as they are; or keep the write entries off that filesystem. A file only root may write is refused only where the agent may gain root's ids")
			d.overlap = true
		}
		for _, target := range targets {
			if target.path != "" && isAncestorOrSelf(r.Resolved, target.path) { // R10
				d := k.ds.errorf(pos, CodeContradiction, "fs.write %q%s contains %s %s%s; Landlock cannot deny beneath an allow",
					raw, resolvedNote(p, r.Resolved), target.name, target.declared, resolvedNote(target.declared, target.path))
				d.fix("%s", target.fix)
				d.overlap = true
				continue
			}
			if target.path != "" && target.placed {
				// By file identity: a bind mount or another mount of the target's filesystem at or beneath the entry
				// shows the target, or a directory above it, under another name (ADR 0059).
				if over, _ := b.mt.reaches(r.Resolved, target.path); over {
					d := k.ds.errorf(pos, CodeContradiction, "fs.write %q%s reaches %s %s through another mount of its filesystem; Landlock grants a write through every mount beneath an entry",
						raw, resolvedNote(p, r.Resolved), target.name, target.declared)
					d.fix("%s", target.fix)
					d.overlap = true
					continue
				}
			}
			if name, link := target.nameHeldBy(r.Resolved, b.mt); link {
				d := k.ds.errorf(pos, CodeContradiction, "fs.write %q%s holds the symlink %s on the way to %s %s%s: the agent could point it elsewhere",
					raw, resolvedNote(p, r.Resolved), name, target.name, target.declared, resolvedNote(target.declared, target.path))
				d.fix("%s", target.fix)
				d.overlap = true
			} else if name != "" {
				d := k.ds.errorf(pos, CodeContradiction, "fs.write %q%s holds %s, a name on the way to %s %s%s: the agent could make it a symlink elsewhere, and the next walk would follow it",
					raw, resolvedNote(p, r.Resolved), name, target.name, target.declared, resolvedNote(target.declared, target.path))
				d.fix("%s", target.fix)
				d.overlap = true
			}
		}
		inside := ""
		switch {
		case tegoDir != "" && tegoDir != "/" && isAncestorOrSelf(tegoDir, r.Resolved) && !isAncestorOrSelf(r.Resolved, tegoDir):
			inside = "tego's own directory " + tegoDir
		case ownerDir != "" && isAncestorOrSelf(ownerDir, r.Resolved):
			inside = "(or is) the agent owner's tego directory " + ownerDir + ", that owner's own records (R6a)"
		case ledgerRoot != "" && inRunDir(ledgerRoot, r.Resolved):
			inside = "a run directory under the ledger root " + ledgerRoot
		case insideOwn(ownDirs, r.Resolved) != "":
			inside = insideOwn(ownDirs, r.Resolved)
		case insideAny(runtimeParents, r.Resolved) != "":
			// A run's private directory, its own included: the run id is not known at compile, and the run grants its
			// own CODEX_HOME by itself.
			inside = "tego's runtime directory " + insideAny(runtimeParents, r.Resolved) + ", where every run keeps its private directory"
		default:
			// Beneath them is no better than over them: an entry inside /sys/fs/cgroup is another cgroup's
			// files, its limits and its cgroup.procs, and one inside /run/tego is the host state a later
			// launcher trusts.
			for _, p := range append(slices.Clone(implicitPaths), hostStateDir) {
				if rp := k.resolve(p); rp != "" && isAncestorOrSelf(rp, r.Resolved) && !isAncestorOrSelf(r.Resolved, rp) {
					inside = "tego's kernel or host state " + p
					break
				}
			}
		}
		if inside == "" {
			inside = b.insideByPlace(r.Resolved, insidePlaces{tegoDir: tegoDir, ownerDir: ownerDir, ledgerRoot: ledgerRoot,
				ownDirs: ownDirs, runtimeParents: runtimeParents})
		}
		if inside != "" {
			d := k.ds.errorf(pos, CodeContradiction, "fs.write %q%s lies inside %s", raw, resolvedNote(p, r.Resolved), inside)
			d.fix("remove the entry: the agent must never write tego's own files")
			d.overlap = true
		}
		kernelFSWrite(k, pos, raw, p, r.Resolved)
		warnPathShadow(k, pos, raw, p, r.Resolved, pathShadows)
		if _, dup := set[p]; dup {
			continue // exact duplicates were warned at Load
		}
		set[p] = i
		paths = append(paths, p)
		resolved = append(resolved, writePath{declared: p, resolved: r.Resolved})
		b.rules = append(b.rules, r)
		grants = append(grants, r)
	}
	if !k.askScope { // a question names the place a write would reach, whatever led there
		left := b.writeLinks(grants)
		paths = slices.DeleteFunc(paths, func(p string) bool { return left[p] })
		resolved = slices.DeleteFunc(resolved, func(w writePath) bool { return left[w.declared] })
		b.rules = slices.DeleteFunc(b.rules, func(r FSRule) bool { return r.Kind == FSWrite && left[r.Path] })
		maps.DeleteFunc(set, func(p string, _ int) bool { return left[p] })
	}
	regrants := b.denyWrite(resolved)
	denied := b.denied()
	for _, w := range resolved {
		if denied.strictlyAbove(w.resolved) {
			regrants[w.declared] = true // nearest wins: it grants beneath an fs.deny_write entry (ADR 0071)
		}
	}
	if !k.askScope {
		// A top-level entry at an existing .env file is the author's way to let the agent use it (ADR 0043 D3: it
		// leaves the built-in list, and no name entry covers it), not a narrower duplicate to remove.
		for _, r := range b.rules {
			if r.Kind == FSWrite && !r.Missing && r.Pos.File == k.top && isEnvFile(FoldName(filepath.Base(r.Resolved))) {
				if fi, err := os.Lstat(r.Resolved); err == nil && !fi.IsDir() {
					regrants[r.Path] = true
				}
			}
		}
	}
	b.redundant(paths, set, regrants)
	return resolved
}

// Every active R10 target and directory its walk reads is relevant: without a
// device/place identity no comparison can establish separation from any grant.
// Absent binary overlay layers and known mounts with unlinked roots retain their separate backing limit.
func (b *fsBuilder) requireProtectedIdentity(pos Pos, targets []writeTarget, ownerDir string) {
	if !b.mt.probed || b.mt.err != nil {
		return
	}
	seen := make(map[string]bool)
	check := func(p, what string) {
		if p == "" || seen[p] {
			return
		}
		seen[p] = true
		if _, _, ok := b.mt.placeOf(p); !ok && !b.mt.unlinkedAt(p) {
			if why := b.mt.uncertaintyAt(p); why != "" {
				what += " (" + why + ")"
			}
			b.k.ds.errorf(pos, CodeContradiction, "fs.write: compile cannot place %s by mount identity in this namespace, so no write entry can be shown to stay off it (R10)", what).
				fix("compile and run where the namespace root is a mount point and /proc/self/mountinfo includes the filesystem holding %s (bind-mount a chroot root onto itself before entering it, or run outside the chroot), or remove the write or ask grants", p)
		}
	}
	for _, t := range targets {
		if t.declared == "" || !t.placed {
			continue // path-walk uncertainty has its own refusal above
		}
		check(t.path, t.name+" "+t.path)
		for _, h := range t.held {
			check(h.dir, "directory "+h.dir+" read on the way to "+t.name+" "+t.declared)
		}
	}
	check(ownerDir, "the agent owner's tego directory "+ownerDir)
}

// kernelFSWrite warns about a write entry on /dev itself: one on /dev grants every device node the uid can open, the
// terminals of its other sessions among them (E38). A single device file (/dev/null, which the starter grants) or
// /dev/shm is not /dev and is not warned about. procfs, which this warned about too, is a kernel control filesystem a
// write entry may not reach by any path under ADR 0059 (mountTable.controlFS), and
// /sys is one as well.
func kernelFSWrite(k *compiler, pos Pos, raw, p, resolved string) {
	if resolved == "/dev" {
		k.ds.warnf(pos, CodeKernelFSWrite, "fs.write %q%s grants writes to every device node this uid can open, the terminals of its other sessions among them, not to storage",
			raw, resolvedNote(p, resolved)).
			fix("name the device files the agent needs instead, such as /dev/null or /dev/shm")
	}
}

// insidePlaces are the directories R10 refuses a write entry inside of (writes), for insideByPlace.
type insidePlaces struct {
	tegoDir, ownerDir, ledgerRoot string
	ownDirs                       []struct{ name, path string }
	runtimeParents                []string
}

// insideByPlace is the inside rules of writes compared by file identity (mountTable.reaches): an entry that lies inside
// one of tego's own directories, or a run directory under the ledger root, through another mount of that directory's
// filesystem, or that holds a mount showing part of one's tree (a bind of the profiles directory with a grant on one of
// its folders, a bind of a run directory). Unknown identities are refused before
// these comparisons by requireProtectedIdentity and the grant's place check.
func (b *fsBuilder) insideByPlace(entry string, pl insidePlaces) string {
	mt := b.mt
	inside := func(d string) bool {
		if d == "" || d == "/" {
			return false
		}
		_, in := mt.reaches(entry, d)
		return in
	}
	switch {
	case inside(pl.tegoDir):
		return "tego's own directory " + pl.tegoDir + ", through another mount of it"
	case pl.ownerDir != "" && ownerReached(mt, entry, pl.ownerDir):
		return "(or is) the agent owner's tego directory " + pl.ownerDir + ", through another mount of it"
	case inRunDirByPlace(mt, entry, pl.ledgerRoot):
		return "a run directory under the ledger root " + pl.ledgerRoot + ", through another mount of it"
	}
	for _, d := range pl.ownDirs {
		if inside(d.path) {
			return d.name + " " + d.path + ", through another mount of it"
		}
	}
	for _, d := range pl.runtimeParents {
		if inside(d) {
			return "tego's runtime directory " + d + ", where every run keeps its private directory, through another mount of it"
		}
	}
	for _, p := range append(slices.Clone(implicitPaths), hostStateDir) {
		if rp := b.k.resolve(p); rp != "" && inside(rp) {
			return "tego's kernel or host state " + p + ", through another mount of it"
		}
	}
	return ""
}

// ownerReached reports whether a write entry reaches the owner's tego directory through another mount: at or inside
// it by file identity, or over it through a mount beneath the entry. An entry over its own spelling keeps R6a's nested
// deny (marked unenforced at tier landlock); one over another name of it does not even carry that, so it is refused.
func ownerReached(mt *mountTable, entry, ownerDir string) bool {
	over, in := mt.reaches(entry, ownerDir)
	return in || placeIs(mt, entry, ownerDir) || over && !isAncestorOrSelf(entry, ownerDir)
}

// placeIs reports whether a and b are the same place by file identity.
func placeIs(mt *mountTable, a, b string) bool {
	da, pa, ok1 := mt.placeOf(a)
	db, pb, ok2 := mt.placeOf(b)
	return ok1 && ok2 && da == db && pa == pb
}

// inRunDirByPlace is inRunDir by file identity: the entry, or a mount beneath it, lies in (or is) a run directory
// directly under the ledger root, as the root's filesystem places them.
func inRunDirByPlace(mt *mountTable, entry, root string) bool {
	if root == "" {
		return false
	}
	devL, placeL, ok := mt.placeOf(root)
	if !ok {
		return false
	}
	if devE, placeE, ok := mt.placeOf(entry); ok && devE == devL && inRunDir(placeL, placeE) {
		return true
	}
	for _, m := range mt.mounts {
		if !m.unlinkedRoot() && mt.visible(m) && m.dev == devL && m.point != entry && isAncestorOrSelf(entry, m.point) && inRunDir(placeL, m.root) {
			return true
		}
	}
	return false
}

// insideAny is the first of dirs that path lies strictly beneath, "" when none (a dir of "" or "/" never counts).
func insideAny(dirs []string, path string) string {
	for _, d := range dirs {
		if d != "" && d != "/" && isAncestorOrSelf(d, path) && !isAncestorOrSelf(path, d) {
			return d
		}
	}
	return ""
}

// insideOwn is the first of tego's own directories that path lies strictly inside, named with its path, or "".
func insideOwn(dirs []struct{ name, path string }, path string) string {
	for _, d := range dirs {
		if insideAny([]string{d.path}, path) != "" {
			return d.name + " " + d.path
		}
	}
	return ""
}

// inRunDir reports whether path lies in (or is) a run directory directly under root: its first component
// below root is a run id.
func inRunDir(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return false
	}
	first, _, _ := strings.Cut(rel, string(filepath.Separator))
	return identity.RunID(first).Valid()
}

// resolvedNote is the clause a diagnostic appends when symlinks take a declared
// path somewhere else, so the reader sees both the entry as written and the
// subtree the rule really governs (E8). Empty in the ordinary case, where the
// two are the same and a note would be noise.
func resolvedNote(declared, resolved string) string {
	if resolved == "" || resolved == declared {
		return ""
	}
	return " (resolves to " + resolved + ")"
}

// madeForProgram reports whether p is a folder that rules name although another entry may cover it, because a run makes
// a missing folder its fs.write names: one in the project's own .tego, where variables of the same rules point (TMPDIR,
// the caches, an agent's own folder), or one a package manager fills (cargo stops at a target it has to make itself).
func (k *compiler) madeForProgram(p string) bool {
	switch filepath.Base(p) {
	case "node_modules", "target", ".venv":
		return true
	}
	return strings.HasPrefix(p, filepath.Join(filepath.Clean(k.o.cwd), ".tego")+"/")
}

// redundant warns on a write entry beneath another write entry (E10):
// O(n·depth) by walking each path's ancestors against the set. An entry in
// regrants is not redundant: it lies at or inside a built-in deny_write
// target (R20), where it is the author's way of letting the agent write there,
// and "remove the narrower entry" would take that back; nor is one the run
// makes for a program (madeForProgram).
func (b *fsBuilder) redundant(paths []string, set map[string]int, regrants map[string]bool) {
	for _, p := range paths {
		if regrants[p] || b.k.madeForProgram(p) {
			continue
		}
		for anc := filepath.Dir(p); ; anc = filepath.Dir(anc) {
			if i, ok := set[anc]; ok {
				pos := b.k.pos("fs.write." + strconv.Itoa(set[p]))
				b.k.ds.warnf(pos, CodeRedundantRule, "fs.write %s is already covered by entry %d (%s)", p, i+1, anc).
					fix("remove the narrower entry")
				break
			}
			if anc == "/" || anc == "." {
				break
			}
		}
	}
}

// declared compiles fs.watch and fs.deny_read: every entry must exist (R7);
// a glob expands to its existing matches (SEMANTICS §2), none is a warning.
func (b *fsBuilder) declared(entries []string, key string, kind FSKind, writes []writePath) {
	k := b.k
	for i, raw := range entries {
		pos := k.pos(key + "." + strconv.Itoa(i))
		p := k.abs(raw)
		if e := k.baselineMember(baselineIndex(key, i)); e != nil {
			if e.State == config.LayerAbsent {
				b.absentBaseline(e, writes)
				continue
			}
			// Baseline values retain their kernel walk. Cleaning before a symlink
			// followed by '..' would silently hold a different object.
			p, _ = k.walked(e.Expanded)
		}
		// A file whose own name holds a glob character ("lit[1].txt") is that file, not a pattern: an entry
		// naming it read as a glob that matched nothing, and the file stayed readable.
		_, literalErr := k.look(p, false)
		if kind == FSDenyRead {
			k.namePredictionUnavailable(p, literalErr)
		}
		if hasGlobMeta(p) && literalErr != nil {
			// filepath.Glob has no recursive **: "g/**/s.json" matched one directory level, silently, and a
			// file two levels down stayed readable. Refused rather than read as something it is not.
			if strings.Contains(p, "**") {
				k.ds.errorf(pos, CodeSchema, "%s %q: ** is not a recursive match here, only one directory level", key, raw).
					fix("name the directory that holds the files (a directory entry covers everything beneath it)")
				continue
			}
			if b.globs == nil {
				b.globs = newGlobBudget(k.scanGuard(scanGlob))
				b.globs.probeFailed, b.globs.acc = k.probeFailed, k.acc
			}
			// A watch grants and withholds nothing; only a deny_read expansion decides a root tier's answers.
			b.globs.cut = nil
			if kind == FSDenyRead {
				b.globs.cut = k.namePredictionUnavailable
			}
			matches, stop, err := b.globs.expand(p)
			if err != nil {
				k.ds.errorf(pos, CodeSchema, "%s %q: bad glob: %v", key, raw, err)
				continue
			}
			if stop != globWhole {
				b.globCut(pos, key, raw, kind, stop, len(matches))
				if kind == FSDenyRead || stop == globTime || stop == globRefused {
					continue
				}
			}
			candidate := false
			if kind == FSDenyRead {
				n := len(b.declNames)
				b.nameGlob(p, raw, pos) // a whole expansion only: one cut short does not compile
				candidate = len(b.declNames) > n
				b.denyReadGlob(p, raw)
			}
			if candidate {
				b.nameGlobWarns = append(b.nameGlobWarns, nameGlobWarn{raw: raw, pos: pos, diag: len(k.ds.list), matches: len(matches)})
			}
			if len(matches) == 0 {
				k.ds.warnf(pos, CodeGlobNoMatch, "%s %q matches nothing now; files created later are not covered", key, raw)
				continue
			}
			// SEMANTICS §2: a glob covers the files that exist when the contract is compiled; one whose name entry the
			// caps keep covers files created later at tiers cgroup and bpflsm too (laterCoveredWarnings).
			k.ds.warnf(pos, CodeGlobNoMatch, "%s %q covers the %d file(s) that exist now; files created later are not covered", key, raw, len(matches))
			sort.Strings(matches)
			for _, m := range matches {
				b.addDeclared(m, raw, pos, kind, writes)
			}
			continue
		}
		if _, err := os.Stat(p); err != nil {
			if missing(err) {
				k.pathMissing(pos, "%s %q: %s does not exist", key, raw, p).
					fix("create it or remove the entry; run refuses to start for a missing %s entry", kind)
			} else {
				k.pathMissing(pos, "%s %q: %s could not be looked at (%s)", key, raw, p, errnoText(err)).
					fix("name a place this user may look at, or remove the entry")
			}
			continue
		}
		b.addDeclared(p, raw, pos, kind, writes)
	}
}

// globCut says a glob's expansion stopped short of its bounds (compile_glob.go). A deny_read glob a count cuts short
// is an error: the files it did not reach would stay readable under an entry that names them, so the contract does
// not compile, fail-closed. A watch glob a count cuts short warns, since a watch grants and withholds nothing
// (SEMANTICS §7). An expansion still running when the scans' guard ends refuses the compile for either kind: the
// clock never decides which files a glob covers. A folder it could not list is named, with why: one of another
// account's this user may not list is the error of this user's own run, and, in a table that answers root-tier
// predictions alone (RootTiersOnly), the prediction's unknown, since root lists it (ADR 0043); a listing the machine
// failed says to compile again.
func (b *fsBuilder) globCut(pos Pos, key, raw string, kind FSKind, stop globStop, found int) {
	why, fix := "", "name the directory that holds the files instead (a directory entry covers everything beneath it)"
	switch stop {
	case globRefused:
		return // the probe's refusal says why (probeRefusal)
	case globEntries:
		why = "read the " + strconv.Itoa(globScanMaxEntries) + " directory entries all of this compile's globs may read, and left more unread"
	case globTime:
		b.k.scanOutOfTime(pos, key+" "+strconv.Quote(raw)+": the glob's expansion (all of this compile's globs share the limit)", fix)
		return
	case globMatches:
		why = "matched more than the " + strconv.Itoa(globMaxMatches) + " files all of this compile's globs may cover"
	case globUnread, globWhole:
		u := b.globs.unread
		if u.denied && b.k.o.rootTiersOnly {
			return // the expansion told the prediction of the folder (namePredictionUnavailable)
		}
		why = "could not list " + u.dir + " (" + errnoText(u.err) + ")"
		if !u.denied {
			fix = "compile again; if it is refused again, find what keeps the kernel from listing " + u.dir +
				": a FUSE mount whose daemon has ended answers ENOTCONN (unmount it), and memory, open files, a disk's or a network file system's errors the rest"
		}
	}
	if kind == FSDenyRead {
		b.k.ds.errorf(pos, CodeUnenforced, "%s %q: the glob's expansion %s, so a file it matches would not be denied", key, raw, why).
			fix("%s", fix)
		return
	}
	b.k.ds.warnf(pos, CodeGlobNoMatch, "%s %q: the glob's expansion %s, so it covers only the %d file(s) found before it stopped", key, raw, why, found).
		fix("%s", fix)
}

// missing reports whether err, a stat's, says nothing is at the path: ENOENT, or a name on the way that is no folder.
func missing(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, unix.ENOTDIR)
}

// errnoText is err's text without the path an *fs.PathError repeats, and a partial listing's as "listed only in part".
func errnoText(err error) string {
	var partial *partialListError
	if errors.As(err, &partial) {
		return "listed only in part: " + partial.err.Error()
	}
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return err.Error()
}

func (b *fsBuilder) addDeclared(p, raw string, pos Pos, kind FSKind, writes []writePath) {
	r := FSRule{Path: p, Kind: kind, Raw: raw, Pos: pos, Resolved: b.k.resolve(p)}
	if kind == FSDenyRead {
		b.k.walkCut(p)
	}
	// A deny of / has no parent to enumerate, and would deny the run everything. Judged
	// on the resolved path, so a symlink to / is refused as / is; the Landlock backstop fails closed on the same.
	if kind == FSDenyRead && filepath.Clean(r.Resolved) == "/" {
		b.k.ds.errorf(pos, CodeSchema, "fs.deny_read %q%s denies the whole filesystem, which no tier can enforce and no run could start under", raw, resolvedNote(p, r.Resolved)).
			fix("name the directories to deny beneath /")
		return
	}
	b.metaDeclared(&r, pos)
	if kind == FSDenyRead {
		b.unenforced(&r, writes)
	}
	b.rules = append(b.rules, r)
}

// builtIn adds the built-in deny_read list: a row for each entry that is there, an absent row for one that is not
// (absentBuiltIn), never a diagnostic for a missing one. A walk the path's own answer ends otherwise (a loop, a name
// past the kernel's limits, a folder of another owner's or one a security module refuses) is held as one that is
// there, where its walk leads, so no answer of the path's leaves an entry without a row; a stat the machine failed,
// or a folder of the agent's own that may not be searched, refuses the compile (access.failure).
func (b *fsBuilder) builtIn(writes []writePath) {
	have := b.denyReadPaths()
	for _, rel := range builtInDenyRead {
		if b.k.o.home == "" {
			break
		}
		p := filepath.Join(b.k.o.home, rel)
		if b.keptLoginOpened(p) {
			continue
		}
		if _, err := statMode(p, true); err != nil {
			if f := b.k.acc.failure("stat", p, err); f != nil {
				b.k.probeFailed(f)
				continue
			}
			b.k.namePredictionUnavailable(p, err)
			if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) {
				b.absentBuiltIn(p, writes, have)
				continue
			}
		}
		b.addBuiltIn(p, writes, have)
	}
	for _, p := range b.k.existingSystemRows() {
		b.addBuiltIn(p, writes, have)
		b.k.rt.BuiltInRows = append(b.k.rt.BuiltInRows, p)
	}
	// The project root is usually where the agent writes, so it chooses how many .env files there are and where each
	// links, and the kernel's walk through a link costs what the chain of links behind it makes it (a few ms through 39
	// links of 4 KiB). So the tree decides what the scan does: more than envScanMaxLinks links refuse the compile
	// before any is resolved, on every machine alike. The scan's guard covers the listing and the resolution together
	// (I6), as the backstop for what no count bounds (a slow disk).
	guard := b.k.scanGuard(scanEnv)
	roots := envScanRoots(b.k.rt.ContractPath, b.k.o.cwd)
	b.envNames(b.envNameScopes(roots))
	// A write entry of the top-level contract file at a .env file the scan finds drops it from the list (ADR 0043
	// D3); kept as a set, since the scan can find tens of thousands of files.
	topWrites := map[string]bool{}
	for i := range b.rules {
		if r := &b.rules[i]; r.Kind == FSWrite && r.Pos.File == b.k.top {
			topWrites[r.Resolved] = true
		}
	}
	// Each root is listed where its walk lands: a listing follows no final link, and a working folder can be spelled
	// through one (a shell's keeps the link it was entered by).
	listed := make([]string, 0, len(roots))
	for _, r := range roots {
		listed = append(listed, b.k.place(r))
	}
	found := envFiles(b.k.acc, listed, guard, b.k.namePredictionUnavailable)
	for _, f := range found.failed {
		b.k.probeFailed(f)
	}
	cut, late, unread := found.cut, found.late, found.unread
	b.k.envTemplates = found.templates
	if len(b.builtInNames) > 0 {
		b.builtInNames = BuiltInEnvEntries(b.builtInNames[0].Scopes, found.templates...)
	}
	overLinks := found.links > envScanMaxLinks
	for _, p := range found.files {
		if late = late || guard.over(); late || overLinks {
			break
		}
		res := b.k.resolve(p)
		if topWrites[res] && b.envWriteDrop(p, res) {
			continue
		}
		b.addBuiltInResolved(p, res, writes, have)
	}
	// The project root is usually where the agent writes, so what fills it before the next compile is the
	// agent's choice: a scan cut short in silence let a planted directory of names, or of links, hide a .env
	// from the list.
	if cut {
		b.k.ds.warnf(b.k.cpos, CodeUnenforced, "the built-in deny_read scan for .env files under %s read its %d directory entries and left more unread, so a .env file among them is not in the list and nothing refuses reading it",
			strings.Join(roots, " and "), envScanMaxEntries).
			fix("name the .env files in fs.deny_read, or run from a directory with fewer entries")
	}
	if len(unread) > 0 {
		more := ""
		if len(unread) > 1 {
			more = " and " + strconv.Itoa(len(unread)-1) + " more"
		}
		b.k.ds.warnf(b.k.cpos, CodeUnenforced, "the built-in deny_read scan for .env files under %s could not read %s%s, so a .env file in it is not in the list and nothing refuses reading it",
			strings.Join(roots, " and "), unread[0], more).
			fix("name the .env files in fs.deny_read, or make the directory readable")
	}
	// The clock never decides which .env files are in the list: a scan still listing or resolving when its guard ends
	// refuses the compile. (Until 2026-12-18 it went on with the files reached in 2 s and a warning.) What ends either
	// refusal is less to list and resolve under the roots, nothing else: the scan reads every .env file there whatever
	// fs.deny_read names, so the advice says that, and that an agent that writes there can have planted them. Links
	// past the budget are a count of the tree, which a listing the guard cut short only lowers, so they are the reason
	// given when both hold.
	where := strings.Join(roots, " and ")
	if overLinks {
		b.k.scanOverBudget(b.k.cpos, "the built-in deny_read scan for .env files under "+where,
			strconv.Itoa(found.links)+" .env files that are symlinks, more than the "+strconv.Itoa(envScanMaxLinks)+" it resolves",
			"remove the .env links under "+where+" that were planted there (an agent that may write there can make thousands, each "+
				"through a long chain of links), or, if the links are yours, replace them with the files. The refusal comes back at "+
				"every compile until they are gone, a run of this contract cannot remove them because it is refused before it "+
				"starts, and naming the files in fs.deny_read does not end it: the scan counts them all the same")
	} else if late {
		b.k.scanOutOfTime(b.k.cpos, "the built-in deny_read scan for .env files under "+where,
			"remove what slows the scan under "+where+": .env files or links to them that were planted there (an agent that may write there can "+
				"make thousands, each through a long chain of links), or folders with very many entries. The refusal comes back at every compile "+
				"until they are gone, a run of this contract cannot remove them because it is refused before it starts, and naming the files in "+
				"fs.deny_read does not end it: the scan lists and resolves them all the same")
	}
}

// denyReadPaths is the set of paths the table's deny_read rules name. A populated deny_read list is
// compiled alongside the built-in one, so an author who spells out a path the built-in list also covers
// gets one rule, not two: the duplicate would decide identically but be printed twice and carried into the
// ledger's rule field twice. A set, not a scan of the table per entry: the .env scan finds up to
// envScanMaxEntries files where the agent writes, and a scan each made that quadratic, 49000 planted
// .env.<n> files costing the compile seconds for it.
func (b *fsBuilder) denyReadPaths() map[string]bool {
	have := map[string]bool{}
	for i := range b.rules {
		if b.rules[i].Kind == FSDenyRead {
			have[b.rules[i].Path] = true
		}
	}
	return have
}

// addBuiltIn appends one entry of the built-in list, resolved like any other
// so the unenforced check sees the subtree it governs (E8), unless have, the
// deny_read paths already in the table, names it; have gains it.
func (b *fsBuilder) addBuiltIn(p string, writes []writePath, have map[string]bool) {
	if have[p] {
		return
	}
	b.addBuiltInResolved(p, b.k.resolve(p), writes, have)
}

// addBuiltInResolved is addBuiltIn with p's resolution already made.
func (b *fsBuilder) addBuiltInResolved(p, resolved string, writes []writePath, have map[string]bool) {
	if have[p] {
		return
	}
	have[p] = true
	r := FSRule{Path: p, Kind: FSDenyRead, BuiltIn: true, Resolved: resolved}
	if fi, err := os.Lstat(r.Resolved); err == nil {
		b.meta(&r, fi, r.Resolved, Pos{})
	} else {
		b.k.namePredictionUnavailable(r.Resolved, err)
	}
	b.unenforced(&r, writes)
	b.rules = append(b.rules, r)
}

// grants is the containment index of the write entries, built once.
func (b *fsBuilder) grants(writes []writePath) *fsplan.Grants {
	if b.writeGrants == nil {
		paths := make([]string, len(writes))
		for i, w := range writes {
			paths[i] = w.resolved
		}
		b.writeGrants = fsplan.NewGrants(paths)
	}
	return b.writeGrants
}

// absentBuiltIn records a built-in row that does not exist in RuleTable.AbsentDenyRead (ADR 0067 D3), with the name
// the Landlock ruleset leaves ungranted for it (AbsentRow.At), so a file created there during the run is refused. A row
// that is a symlink leading nowhere yet is recorded by the place the link leads (danglingPlace): Landlock decides on
// the file the link reaches, so that is the name to leave ungranted, and a login writing through the link makes its
// file there. A row whose name a write entry covers is left out: the write
// grant reaches it whatever the ruleset enumerates, and compile already warns for one that exists there; one an
// exec.allow directory covers is left out after exec() (denyReadUnderExecDirs). A row whose name is there but whose
// walk no placement ends (a link no walk places) is held as one that is there (addBuiltIn); one beneath a file has no
// name anything can be made at.
func (b *fsBuilder) absentBuiltIn(p string, writes []writePath, have map[string]bool) {
	if !filepath.IsAbs(p) {
		return
	}
	res, ok := b.k.danglingPlace(p)
	if !ok {
		_, err := statMode(p, false)
		if f := b.k.acc.failure("lstat", p, err); f != nil {
			b.k.probeFailed(f)
			return
		}
		switch {
		case errors.Is(err, unix.ENOENT):
			res = b.k.resolve(p)
		case errors.Is(err, unix.ENOTDIR):
			return
		default:
			b.addBuiltIn(p, writes, have)
			return
		}
	}
	if res == "" || !filepath.IsAbs(res) {
		return
	}
	b.k.walkCut(res) // the place's walk: absentAt stops at a directory it may not search
	at, ok := absentAt(res, b.k.look)
	if !ok {
		return
	}
	if g := b.grants(writes); g.FirstCover(at) >= 0 || g.FirstCover(res) >= 0 {
		return
	}
	b.k.rt.AbsentDenyRead = append(b.k.rt.AbsentDenyRead, AbsentRow{Path: p, Resolved: res, At: at})
}

// unenforced marks a deny_read entry that lies at or below a write entry:
// the Landlock ruleset cannot deny beneath an allow (SEMANTICS §2); root tiers
// still enforce it, and at tier landlock held reads do (ADR 0069). The write
// entry that covers it is kept for heldReads, which says what the tier does
// with the target once fs.reads is known.
func (b *fsBuilder) unenforced(r *FSRule, writes []writePath) {
	// The same path as a write entry and a deny_read entry reads two ways: Evaluate lets the write win the
	// tie, tier 2's open decision lets the deny win (equal length), and nothing said so. Neither reading
	// is the author's plainly, so it is a contradiction, as the tiers would otherwise disagree. Every write
	// entry is asked first: the ancestor check below returns at the first enclosing entry, so asking both in
	// one pass missed the contradiction whenever a broader write entry was listed before the equal one.
	for _, w := range writes {
		if w.resolved == r.Resolved {
			d := b.k.ds.errorf(r.Pos, CodeContradiction, "deny_read %s%s is also a write entry (%s)",
				r.Path, resolvedNote(r.Path, r.Resolved), w.declared)
			d.fix("deny a path beneath the write entry, or drop one of the two")
			if r.BuiltIn && b.keptLogin(r.Path) {
				d.fix("name %s in fs.write of the rules file itself, not in one it extends: this is the folder of one agent's login", w.declared)
			}
			d.overlap = true
			return
		}
	}
	// The held-object plan applies this same indexed containment decision to
	// descriptor names at Prepare; I5 compares its result with this prediction.
	if i := b.grants(writes).FirstCover(r.Resolved); i >= 0 {
		r.Unenforced = true
		// Both paths are named as declared, with the target appended when a symlink
		// takes them elsewhere (E8): naming only the resolved write entry pointed the
		// author at a path that appears nowhere in their contract, which is precisely
		// the entry they have to edit (heldReadsDiagnostics).
		if b.k.nestedWrite == nil {
			b.k.nestedWrite = map[string]writePath{}
		}
		b.k.nestedWrite[r.Path] = writes[i]
		return
	}
}

// metaDeclared records the mount metadata of the path the rule governs (E8:
// the O_PATH open follows symlinks, so a symlinked entry is described by its
// target's filesystem — Lstat'ing the link itself reported the link's own
// device and suppressed exactly the mount-point, overlay and btrfs warnings
// R7 exists to emit).
func (b *fsBuilder) metaDeclared(r *FSRule, pos Pos) {
	if fi, err := os.Lstat(r.Resolved); err == nil {
		b.meta(r, fi, r.Resolved, pos)
	} else if r.Kind == FSDenyRead {
		b.k.namePredictionUnavailable(r.Resolved, err)
	}
}

// meta fills mount, filesystem and device from path — the resolved form of
// the entry — and warns on a mount point, overlay layer or btrfs
// (SEMANTICS §2 "Identity").
func (b *fsBuilder) meta(r *FSRule, fi os.FileInfo, path string, pos Pos) {
	r.Device = deviceOf(fi)
	// ADR 0043 D6 (d): what a covered file's row may be compacted on, from the Lstat already made. A folder's link
	// count is its number of subfolders: it moves whenever a run makes one, so the table holds none.
	if r.Regular = fi.Mode().IsRegular(); r.Regular {
		r.Nlink = nlinkOf(fi)
	}
	m, isPoint, ok := b.mt.lookup(path)
	if !ok {
		return
	}
	r.Mount, r.Filesystem, r.IsMountPoint = m.point, m.fstype, isPoint && fi.IsDir()
	r.FileMountPoint = isPoint && !fi.IsDir()
	r.Overlay = m.fstype == "overlay"
	r.Btrfs = m.fstype == "btrfs"
	if pos.Line == 0 {
		return
	}
	note := resolvedNote(r.Path, path)
	switch {
	case r.IsMountPoint:
		b.k.ds.warnf(pos, CodeMountWarning, "%s%s is a mount point (%s): the rule applies to the mounted filesystem's root", r.Path, note, m.fstype).plainNote()
	case r.Overlay:
		b.k.ds.warnf(pos, CodeMountWarning, "%s%s is on an overlay filesystem: rules on its upper or lower layers never apply to the merged tree", r.Path, note).ofLevel() // true of every path of a container
	case r.Btrfs:
		b.k.ds.warnf(pos, CodeMountWarning, "%s%s is on btrfs: subvolumes carry their own device numbers", r.Path, note).ofLevel()
	}
}

// firstMissing walks down from / and returns the first segment of p that
// does not exist (E9), or p itself when only the leaf is missing.
func firstMissing(p string) string {
	parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
	cur := "/"
	for _, seg := range parts {
		cur = filepath.Join(cur, seg)
		if _, err := os.Lstat(cur); err != nil {
			return cur
		}
	}
	return p
}

// registryDir is the user registry r's directory sub (agents or skills) as the registry's lookup opens it: under r as
// given, never cleaned, since filepath.Join removes a ".." with the link before it, where the lookup's walk goes up
// from the link's target. R10 and OwnReadable resolve and walk it as the lookup does.
func (k *compiler) registryDir(r, sub string) string {
	return strings.TrimSuffix(k.asWalked(r), "/") + "/" + sub
}

// writeTarget is one of R10's targets: a path no write entry may contain (writes), as declared and as placed, the walk
// that places it, and the fix a refusal names.
type writeTarget struct {
	name, declared, path, fix string
	placed                    bool       // path is where the kernel's walk of declared lands (walkTarget); "" declares none
	held                      []heldName // every name that walk reads, its symlinks first
}

// heldName is a name a target's walk reads, the directory it is read in, and whether it is a symlink the walk follows.
type heldName struct {
	name, dir string
	link      bool
}

// contractFix is what to do where a write entry holds the contract file. Saved rules lie where an agent in its project
// cannot write them, so what is wrong there is the folder the run starts in, the home folder most often.
func (k *compiler) contractFix() string {
	contract := k.resolve(k.rt.ContractPath)
	switch {
	case k.m == nil || k.m.Registry.Value == "" || !isAncestorOrSelf(k.resolve(k.registryDir(k.m.Registry.Value, "agents")), contract):
		return "save the rules where the agent cannot write them, then start them by name: tego rules import <file>, tego run <name>; or narrow the entry"
	case k.o.cwd != "" && isAncestorOrSelf(k.resolve(k.o.cwd), contract):
		return "go to the agent's project first (cd <its folder>): ./ is the folder you are in, " + k.o.cwd + " now, and it holds the saved rules; or narrow the entry"
	}
	return "narrow the entry: the saved rules must stay out of the agent's reach"
}

// r10Target is the target declared, placed by its walk (walkTarget): where the kernel's walk of it lands, its
// directories made or not yet and a final symlink leading nowhere yet followed to where it leads, since
// the target's loader follows it, whether or not /proc is mounted; and every name the walk
// reads on the way. One no walk places keeps its declared spelling and is not placed: writes refuses
// every write entry against it, since no comparison with that spelling shows the entry stays off it. A relative
// declared path (a test hook's chain anchor) is taken against the compile's working directory, as its loader opens it.
func (k *compiler) r10Target(name, declared, fix string) writeTarget {
	if declared != "" {
		declared = k.asWalked(declared)
	}
	w := k.walkTarget(declared)
	t := writeTarget{name: name, declared: declared, path: w.place, fix: fix, placed: w.placed}
	for _, l := range w.links {
		t.held = append(t.held, heldName{name: l, dir: filepath.Dir(l), link: true})
	}
	for _, n := range w.names {
		if !slices.Contains(w.links, n) {
			t.held = append(t.held, heldName{name: n, dir: filepath.Dir(n)})
		}
	}
	return t
}

// nameHeldBy is a name the target's walk reads in a directory reached by the write entry (resolved), by path or
// through another mount of that directory, and whether it is a symlink the walk follows: a name the agent could replace there, and with it where the walk lands. A
// symlink is named first, since the walk follows its text as well; else the first such name in walk order. "" when
// the entry holds none of them.
func (t writeTarget) nameHeldBy(entry string, mt *mountTable) (string, bool) {
	for _, h := range t.held {
		over, _ := mt.reaches(entry, h.dir)
		if isAncestorOrSelf(entry, h.dir) || over {
			return h.name, h.link
		}
	}
	return "", false
}

// isAncestorOrSelf reports whether anc == p or anc is a directory above p. It allocates nothing: R10 asks it for every
// write entry against every directory each target's walk reads (writes), thousands of times in a large contract.
func isAncestorOrSelf(anc, p string) bool {
	if anc == p || anc == "/" {
		return true
	}
	return len(p) > len(anc) && p[len(anc)] == '/' && strings.HasPrefix(p, anc)
}

func hasGlobMeta(p string) bool { return strings.ContainsAny(p, "*?[") }

// globFreeDir is the deepest ancestor of the absolute path p none of whose components holds a glob
// character: the directory a write entry written as a pattern should name.
func globFreeDir(p string) string {
	for hasGlobMeta(p) && p != "/" {
		p = filepath.Dir(p)
	}
	return p
}

// envScanRoots is where the built-in .env scan starts: the project root, which is the directory of the
// contract file (`tego init` writes agent.yaml there, and a contract is kept with the project it confines),
// and the directory the run starts in, which relative entries resolve against (E28) and where the agent
// works. The scan was rooted at the working directory alone, so `tego run ../agent.yaml` from a
// subdirectory, or a run started in src/, left the project root's .env readable. The working directory
// comes second and is left out when it is the contract's own directory.
func envScanRoots(contractPath, cwd string) []string {
	var roots []string
	if contractPath != "" {
		roots = append(roots, filepath.Dir(contractPath))
	}
	if cwd != "" && (len(roots) == 0 || filepath.Clean(cwd) != roots[0]) {
		roots = append(roots, filepath.Clean(cwd))
	}
	return roots
}

// envFiles lists .env and .env.* files under roots, skipping example files and dependency directories,
// breadth first from every root at once, envScanMaxDepth levels below each, and reading at most
// envScanMaxEntries directory entries in all; cut says entries were left unread, late that the scan stopped
// at the guard's end. A directory reached twice, a working directory inside the contract's for one, is read once. The
// roots are usually where the agent writes, so each directory is read through listDir with what is
// left of that budget (I6): filepath.WalkDir read every entry of a directory before any bound was checked,
// so a directory of millions of cheap hard links was listed in full. The files come sorted, symlinks last and
// counted: resolving a symlink is where a planted chain of links costs time, so the caller holds their number to
// envScanMaxLinks before it resolves any.
//
// unread names each directory the scan listed only in part, or, of the agent's own, could not open, with the error: a
// .env file in it is missed as surely as one past the budget (envDirUnread). A directory of the agent's own whose mode
// takes its owner's read or search away refuses the compile instead (failed, access.refused).
//
// failed, when not nil, is told every directory that could not be listed, with the error: an offline root-tier
// prediction passes compiler.namePredictionUnavailable, since root lists another user's directory too and finds the
// .env files and links in it (ADR 0043).
func envFiles(a *access, roots []string, guard scanGuard, failed func(path string, err error)) envListing {
	var (
		out, unread []string
		cut, late   bool
		failedLooks []error
		templates   []string
	)
	type dir struct {
		path  string
		depth int
	}
	left := envScanMaxEntries
	var links []string
	queue := make([]dir, 0, len(roots))
	for _, r := range roots {
		queue = append(queue, dir{r, 0})
	}
	seen := map[string]bool{}
	for len(queue) > 0 {
		d := queue[0]
		queue = queue[1:]
		if seen[d.path] {
			continue
		}
		seen[d.path] = true
		if left == 0 {
			cut = true
			break
		}
		if guard.over() {
			late = true
			break
		}
		es, more, err := listStored(d.path, left)
		if err != nil && failed != nil {
			failed(d.path, err)
		}
		if err != nil {
			note, lookErr := envDirUnread(a, d.path, err)
			if note != "" {
				unread = append(unread, note)
			}
			if lookErr != nil && len(failedLooks) < maxProbeRefusals {
				failedLooks = append(failedLooks, lookErr)
			}
		}
		left -= len(es)
		cut = cut || more
		for _, e := range es {
			p := filepath.Join(d.path, e.Name())
			if e.IsDir() {
				if !IsEnvSkipDir(e.Name()) && d.depth+1 < envScanMaxDepth {
					queue = append(queue, dir{p, d.depth + 1})
				}
				continue
			}
			if isEnvFile(e.Name()) {
				if e.Type()&fs.ModeSymlink != 0 {
					links = append(links, p)
				} else {
					out = append(out, p)
				}
			} else if e.Type().IsRegular() && isEnvTemplate(e.Name()) {
				templates = append(templates, e.Name())
			}
		}
	}
	sort.Strings(out)
	sort.Strings(links)
	sort.Strings(templates)
	templates = slices.Compact(templates)
	return envListing{files: append(out, links...), links: len(links), cut: cut, late: late, unread: unread, failed: failedLooks,
		templates: templates[:min(len(templates), envTemplatesMax)]}
}

// envListing is what envFiles found: files, sorted, the symlinks among them last (links of them); cut says entries
// were left unread, late that the scan's guard ended the listing, unread the directories listed only in part, failed
// the first unread directories that refuse the compile, as many as its refusal names (envDirUnread); templates the
// names of the template files among the regular ones (isEnvTemplate), at most envTemplatesMax.
type envListing struct {
	files     []string
	links     int
	cut, late bool
	unread    []string
	failed    []error
	templates []string
}

// envDirUnread is the note for a directory listDir's err left unlisted when a .env file there could be unfound and
// readable to the agent, "" for none: one that is gone or no directory is not one, and neither is another account's
// that this user may not search either, since nothing in it opens by its name. failed refuses the compile: a directory
// of the agent's own whose mode takes its owner's read or search away (access.refused), one a second look finds there
// after all (access.answerHolds), or a look at the directory's owner the machine failed, which would lose the note.
func envDirUnread(a *access, dir string, err error) (note string, failed error) {
	var partial *partialListError
	switch {
	case errors.As(err, &partial):
		return dir + " (" + listErrText(err) + ")", nil
	case errors.Is(err, unix.ENOENT):
		return "", nil
	case errors.Is(err, unix.ENOTDIR), errors.Is(err, unix.ELOOP):
		// No folder there, or a link in its place: the folder's own answer where a second look gives it too
		// (access.answerHolds), else the tree changed under the scan, which refuses the compile.
		return "", a.failureOf("open", dir, err, needList)
	case permission(err):
		d := a.refused("open", dir, err, needList)
		switch {
		case d.refusal != nil:
			return "", d.refusal
		case d.other && !d.searchable:
			return "", nil
		case d.other:
			return dir + " (" + listErrText(err) + "; another account's folder that this user may search, so a .env file in it " +
				"is still reachable by its name)", nil
		}
		return dir + " (" + listErrText(err) + ")", nil
	}
	var st unix.Stat_t
	if err := retrying(func() error { return sysLstat(dir, &st) }); err != nil {
		return "", a.failure("lstat", dir, err)
	}
	if !a.owns(st.Uid) {
		return "", nil
	}
	return dir + " (" + listErrText(err) + ")", nil
}

// listErrText is listDir's error without the path an *fs.PathError repeats.
func listErrText(err error) string {
	var partial *partialListError
	if errors.As(err, &partial) {
		return "listed only in part: " + partial.err.Error()
	}
	var pe *fs.PathError
	if errors.As(err, &pe) {
		err = pe.Err
	}
	return "could not open: " + err.Error()
}

// isEnvFile is the built-in .env scan's predicate, case-exact: `.env`, and `.env.<x>` but the example files and the
// templates. It is made of the built-in name entries' own literals and exceptions (ADR 0043), so the two cannot
// drift (FuzzEnvNameRuleMatchesScan).
func isEnvFile(name string) bool {
	if name == builtInEnvExact {
		return true
	}
	return strings.HasPrefix(name, builtInEnvPrefix) && !slices.Contains(builtInEnvExcept, name) && !isEnvTemplate(name)
}

// denyReadUnderExecDirs extends R4 to exec.allow directory grants. An exec grant carries READ_FILE as well
// as EXECUTE (the kernel opens a program O_RDONLY|__FMODE_EXEC, so EXECUTE alone never satisfies file_open),
// and Landlock grants an access when any rule on the path grants it. A deny_read target beneath a granted
// directory is therefore readable in the Landlock tier exactly as it is beneath a write entry, and must be
// reported the same way. Runs after exec(), which is where directory grants are resolved.
func (k *compiler) denyReadUnderExecDirs() {
	type execDir struct{ declared, resolved string }
	var dirs []execDir
	for _, r := range k.rt.Exec {
		if r.IsDir {
			// Resolved on both sides for the same reason as the write check: the grant lands
			// on the directory's target inode, not on the name (E8).
			dirs = append(dirs, execDir{declared: r.Path, resolved: k.resolve(r.Path)})
		}
	}
	if len(dirs) == 0 {
		return
	}
	paths := make([]string, len(dirs))
	for i, d := range dirs {
		paths[i] = d.resolved
	}
	grants := fsplan.NewGrants(paths)
	// An absent built-in row's name beneath a directory grant is not left out of the Landlock ruleset (fsplan.Build
	// marks it unenforced, and the grant's READ_FILE reaches it), so it is not one the tier models refuse.
	k.rt.AbsentDenyRead = slices.DeleteFunc(k.rt.AbsentDenyRead, func(a AbsentRow) bool {
		return grants.FirstCover(a.At) >= 0 || grants.FirstCover(a.Resolved) >= 0
	})
	for i := range k.rt.FS {
		r := &k.rt.FS[i]
		// An fs.ask_read entry an exec directory covers is refused, not warned (askReadEnforced).
		if r.Kind != FSDenyRead || r.Unenforced || r.AskRead {
			continue
		}
		if j := grants.FirstCover(r.Resolved); j >= 0 {
			dir := dirs[j]
			d := dir.declared
			r.Unenforced = true
			if k.mayLand(backend.TierLandlock) && r.AliasOf == "" { // another name is refused instead (otherNamesEnforced)
				// Both paths as declared, each with its target when a symlink takes it elsewhere
				// (E8): the check compared resolved paths, and naming only the declared ones showed
				// the author two paths that look disjoint.
				dnote := resolvedNote(d, dir.resolved)
				k.ds.warnf(r.Pos, CodeUnenforced, "deny_read %s%s is unenforced in the landlock tier: exec.allow grants %s%s, which carries read access to its whole subtree",
					r.Path, resolvedNote(r.Path, r.Resolved), d, dnote).
					fixByLevels("pin a root tier, name the binaries instead of the directory, or move the secret outside %s%s",
						"name the binaries instead of the directory, or move the secret outside %s%s", d, dnote).only(backend.TierLandlock)
			}
		}
	}
}

// execResolved records where each exec grant lands (ExecRule.Resolved): the rule keeps the spelling it
// resolved to, which may pass through a link, and the grant follows it (enforce-landlock R5 holds each rule's
// path without O_NOFOLLOW). Evaluate matches both, as the tiers do (R15).
func (k *compiler) execResolved() {
	for i := range k.rt.Exec {
		if r := &k.rt.Exec[i]; r.Path != "" && filepath.IsAbs(r.Path) {
			r.Resolved = k.resolve(r.Path)
		}
	}
}

// execInsideDenyRead warns about an exec grant that lies strictly inside a deny_read target the Landlock tier
// enforces. The grant keeps an fd of its own with READ_FILE (I11 (1)), so at tier 1 the
// file, or a directory entry's whole subtree, stays readable through the deny_read; the root tiers and tier 2's
// listener refuse those reads. Evaluate answers the same (execReadGrant; R15). A grant
// enclosing the target is denyReadUnderExecDirs' case, and one at the target itself fails Prepare (E32 (c)).
func (k *compiler) execInsideDenyRead() {
	if len(k.rt.Exec) == 0 || !k.mayLand(backend.TierLandlock) {
		return
	}
	for i := range k.rt.FS {
		r := &k.rt.FS[i]
		// An exec grant inside an fs.ask_read entry is refused, not warned (askReadEnforced).
		if r.Kind != FSDenyRead || r.Unenforced || r.AskRead {
			continue
		}
		target := r.Governed()
		for _, x := range k.rt.Exec {
			at := x.Resolved
			if at == "" {
				at = x.Path
			}
			if at == "" || at == target || !isAncestorOrSelf(target, at) {
				continue
			}
			what := "the binary stays"
			if x.IsDir {
				what = "every file beneath the directory stays"
			}
			k.ds.warnf(r.Pos, CodeUnenforced, "deny_read %s%s does not cover exec grant %s%s in the landlock tier: an exec grant carries read access, so %s readable",
				r.Path, resolvedNote(r.Path, r.Resolved), rawOr(x.Raw, x.Path), resolvedNote(x.Path, x.Resolved), what).
				fixByLevels("pin a root tier, or install the binary outside %s", "install the binary outside %s", r.Path).only(backend.TierLandlock)
		}
	}
}
