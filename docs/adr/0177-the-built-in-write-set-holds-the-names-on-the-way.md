# ADR 0177: the built-in deny_write set holds the names on the way to a target

Status: **accepted 2026-12-25** (proposed 2026-12-19); built, and run as root in a guest (Ubuntu 25.10, 6.17, the lsm-bpf
boot, the plain and the BPF build) at tier landlock, tier cgroup in lsm and fmod_ret modes and on the fanotify listener,
and tier bpflsm: every held case refused, every name beside them writable (see Proof). Amends agent-contract R20,
SEMANTICS §2's paragraph on the built-in `deny_write` set and the header of `pkg/spec/agent/compile_denywrite.go`. No contract field and no record field changes:
the names are compile output (`agent.FSRule.Names`), and a refusal is named by the target's rule, as before. The table is
read back in one place, run_start's baseline replay facts (`baselineRecordFacts`, which carry the deny_write rows): the
names are left out of them, so the record keeps its shape, and a replay reproduces every coverage cell without them,
since neither a baseline entry's membership nor its cell reads them (`TestBaselineReplayFactsLeaveHeldNamesOut`).
Amended the same day after review (round 2): decisions 1, 2, 3 and 6, and the what-stays-open list. Amended
2026-12-21 after review (round 4): decisions 2 and 6. Amended 2026-12-24 (last section): the contract's own
`fs.deny_write` entries not there yet are held the same way, two targets that are one file are one row, and a plane asks a
write-open for the held names.

## Context

The built-in `deny_write` set (R20) names what a write entry reaches that runs code outside the run when something else
next reads it: git hooks and config, harness and editor settings, shell startup files, the user's systemd units and
`environment.d`. Each target is a row keyed by the inode where its walk lands (SEMANTICS §2), and a target that is a
symlink is held at the link's own place too (2026-10-25). Two kinds of name on the way have no inode row of their own:

- a symlink the walk follows before the target's own last name, in a folder a write entry covers (a dotfiles setup:
  `~/.config/systemd` a link into `~/dots`, with `fs.write: [~/.config]`);
- a target not there when compile runs, which has no inode: the set left it out, since refusing its making seemed to
  mean refusing making anything in its folder, the write entry itself.

A real folder on the way needs nothing more: removing it means emptying it, and the rows the plane keys from the target up
to the write entry refuse its rename.

The plane can already hold one name in a folder without holding the folder: ADR 0113's built-in names
(`decide.PlaneRows.Protected`, rule tag 0x8000 with an fs row, `bpf/decide_builtin.h`). Every modifying hook asks them
(unlink, rmdir, mkdir, mknod and so an `O_CREAT` open, symlink, the truncates, link and rename at either end), walking from
the object's dentry to its parents, so a name made later and anything made beneath it are refused, and the folder's other
names keep what the write entry grants. ADR 0043's name entries do not fit: they decide files only, anywhere beneath a
scope.

## Decision

1. **Which names.** For each candidate of the set compile walks its path as a loader's open takes it (`walkTarget`) and
   holds, in their folders: each symlink the walk follows whose folder lies beneath a write entry, and the first name the
   walk finds not there, when its folder lies beneath a write entry. A write entry the run makes itself is walked into. A
   real folder on the way needs no name. A file (or another non-directory) where the way needs a folder is held as a name
   not there is, with what would lie beneath it, since the run could remove it and make the folder. A name longer than a
   protected row keys (107 bytes) is held as the nearest folder above it that fits and whose own folder a write entry
   covers, with all beneath it, which holds more. A name held with what lies beneath it is `HeldName.Missing`. The names
   ride on the target's row (`agent.FSRule.Names`, `agent.HeldName`).
2. **Which targets.** A candidate that is there and has such a name on its way keeps its row and gains the names; one
   that is not there becomes a target held by its names alone (`FSRule.Missing`): the home directory's places, the
   harness and editor names at a repository's root (a write entry that is one, and each one the search finds beneath an
   entry) and in the run's working folder (the compile's cwd) whenever it lies within a write entry, the entry itself
   or a folder beneath it, repository or not, since a harness reads its project settings from the folder a session
   starts in; a git directory's hooks, config, config.worktree and commondir (the folder a `.git` symlink leads to is
   the git directory whatever it holds, and a bare repository or a submodule's git directory under `modules/` is one while
   its config sets `core.repositoryformatversion`; the submodule search goes on beneath a folder it takes for a git
   directory, since one submodule's git directory can lie in another's); for a linked worktree whose checkout lies
   outside every write entry, its folder under the repository's `worktrees/`, whole, as one row (a worktree counts
   where its checkout's `.git` file names that folder back); a file a git config includes; the names git's
   search for a repository reads, where they are not there: the `HEAD` at the root of a repository whose `.git` is a
   folder or a symlink, the `.git` at a bare repository's root, and the `.git` and `HEAD` in each folder above a
   repository that a write entry covers, and in a write entry's root and the working folder that lie inside a repository
   and each folder between them and that repository's root; a `HEAD` there that git would take holds the `commondir`,
   `objects` and `refs` beside it too; checkout and rebase work as before; a `core.hooksPath` folder; and the place a
   link of the set leads to when it is not there yet. Not a target when not there: a harness or editor name at the root
   of another write entry that is no repository, which the `start-again-writable` warning names when that entry has one
   (an entry over the home directory's places), and a shell startup name at a write entry's root, since a shell reads
   its startup files from the home directory alone. A write entry at a target's own place still lifts it (R20), names
   included.
3. **Root tiers.** Each name is one `Protected` row, tagged 0x8000 with the fs row the plane keys at the name itself
   (`PlaneRows.heldNames`), whose modification question is the target's, so a refusal names the target's rule. The plane
   keys a row at each held name and at each folder above it up to its write entry, and those folders refuse a rename
   (`planeIndex.dwBelow`), a folder a link's text leads through included. The plane keys each spelling once: compile
   records the links each deny_write row's spelling passes through, held or not, the row declared, built in or the
   machine baseline's (`FSRule.Through`, compile output only, left out of the record), and a spelling beneath a held link or one of those,
   at any depth, needs no row of its own. No BPF program changes. Prepare pins the folder as for ADR 0113's names;
   a folder gone since compile climbs to the first folder that is there, which holds more, never less.
4. **Tier landlock and tier cgroup on the fanotify listener.** The supervisor's R15c predicate
   (`agent.RuleTable.DenyWriteTarget`, `DenyWriteNameTarget`, asked through `decide.FSIndex`) refuses, best effort, on the
   copied pathname (`agent.HeldName.Reaches`), as for every target there. `compile --test` answers the same in every
   column (`Evaluate`; the bpflsm column through `PlaneRows.HeldAt` and the rows above).
5. **What a person reads.** A link held on the way is named in its target's own warning. The targets not there yet
   are named, once per write entry, where `fs.assurance: kernel` asks the kernel to refuse their making: an error at a
   tier landlock the contract pins or the machine holds, as for every target (ADR 0041 D1 (a)), and a warning where the
   machine decides. By default compile says nothing of them: none is the person's file, a repository's root has some
   almost always, and run_start's `best_effort` already lists `deny_write/default` where the supervisor holds them.
   `tego compile` notes them once per write entry, with the lift (`[held-not-there]`), and prints them in its table,
   marked missing. Nothing at a table held at tier bpflsm. The lift is the same: name the place itself in `fs.write`;
   `tego rule` and the dashboard's "Act on this", which never change a built-in refusal, name that place.
6. **A budget.** The plane keeps at most 256 name and listener rows a run (`PlaneListenRowsMax`, `agent.PlaneNameRows`),
   shared with the contract's Unix listeners and ADR 0113's names. Each kind of candidate has a share no other kind
   spends: 64 names for the fixed targets, the working folder's repository and places taken first, then the other
   repositories' and the working folder's, then the other entries'; 104 for what git reads in the repositories and
   submodules the walks beneath the entries find, at most 8 for one repository, so the first ones found cannot spend
   what the others need; 32 for the harness and editor places at those repositories' roots; 32 for the home directory's
   places, then the files the global configs include, then the global `core.hooksPath` values. The walks' names are
   charged once the walks are over, the places beneath the entry the working folder lies in first, nearest the working
   folder first, then each entry's, nearest its root first, and among places as near, the one made first (its birth
   time, then its inode number); a place's name decides nothing. Where the file system keeps no birth time (NFSv3, many
   FUSE mounts, ext4 made with 128-byte inodes) the order among places as near is by inode number alone, which a run
   can influence. Repositories the agent makes beside the person's come
   after them; one it makes nearer the working folder, or makes of a folder older than the person's, still comes first,
   and the warning below names the places it then leaves unheld. In each repository the names git reads whatever its
   configs say come first; what one git config's include and `core.hooksPath` values name spends at most 4 of its
   repository's names. Measured (2026-12-20, and again 2026-12-21): the built-in refusals' names take 20 rows of the map; a clone found
   beneath an entry costs 3 names of git's (`commondir`, `config.worktree` and the root's `HEAD`) and 6 harness and editor
   places (9 since ADR 0181 added three), a checkout of the repo tool's 5 and as many, so the walks' share holds what git reads in about 34 clones or 20 such
   checkouts beneath one entry; none of the 245 configs of this machine's repositories names a place not there (Husky's
   `core.hooksPath` before its install, or an included file a checkout lacks, would need one each), so 4 holds four such
   places for one config and, with its repository's own three names, stays within the 8 one repository spends. With every
   share full, 4 rows of the map are left for the contract's Unix listeners: a fifth gives way to the names as below.
   One target holds at most four links on its way, its name not there first. Past a share, past a config's part, past
   the cap, or past a name no folder above it can stand for, a target keeps its row where the row holds it alone and is
   not held by every name on its way; past the map with the listeners and ADR 0113's names (`heldNamesFit`), the walks'
   names give way first, their harness places' before git's, then the fixed targets', then the home directory's. Compile
   says so at the write entry, naming the first 20 repositories and folders whose places it does not hold and counting
   the rest, and the git configs whose values it left out: a warning, an error under `fs.assurance: kernel`.
7. **No link in a git directory** (*added 2026-12-21*). The names git keeps in a git directory are many and not fixed
   (a reflog per branch), so this rule is on the folder and not on names: compile lists every git directory the
   search takes up beneath a write entry (`RuleTable.GitDirs`), and in each one no symbolic link may be made, and no
   rename or hard link may put one at a name there or bring in anything from outside every such git directory (rule
   `git-dir-link`, asked after every other rule, so a link in `hooks/` stays its target's). The plane keys each git
   directory as a row; every row at or beneath one carries the bit `PlaneGitDir` (0x2) of the row's `pad2`, which the
   symlink, link and rename hooks read from the walk, and their refusal's rule is 0x1000 with the row's position. The
   supervisor asks the same of where the task's walks land, best effort at tier landlock as for the set's targets
   (below). The list is not the set's: a write entry that names a git directory does not take it off. *Amended
   2026-12-22:* a write entry that lies strictly inside a listed git directory decides beneath itself, as one inside a
   target of the set does (`RuleTable.GitDirAt`; the entry is a row of its own, and no row at or beneath it carries
   `PlaneGitDir`): the rule holds in the rest of the git directory, and a move from such an entry into the rest counts
   as one from outside. The lift depends on the names of decisions 2 and 3: a folder between the git directory and such
   an entry keeps its own name by the `.git` and `HEAD` held in the entry's root (in a checkout, by its `.git` file),
   as far as their share goes (decision 6), and not by this rule. A change to those names or their share must keep that,
   or make this rule refuse a rename of such a folder. A bare repository that keeps the checkout of a linked worktree
   inside itself holds that checkout in its git directory, so a tool's links there and git's own checkout of a tracked
   link were refused with no entry to lift it; compile now warns (`git-dir-checkout`) at the write entry for each such
   checkout that no entry inside the git directory covers, naming the checkout as the entry to add, and the contract
   lifts it by that entry. For a checkout in a folder where git keeps its own files (`logs`, `refs`) the warning says to
   move the checkout instead, since such an entry would lift the rule for those files too. Old behaviour: a git
   directory had no rule of its own beside the set's targets in it; new: the rule above, and a contract needs no change,
   except that one whose write entry is such a bare repository adds its checkouts to `fs.write` for their links. What a
   person may meet: git makes a link in a git directory only to test the file system when it makes a new repository
   there, so a submodule the repository's config already names, cloned for the first time in a run, gets
   `core.symlinks` false and its links are checked out as files (measured 2026-12-22 with git 2.51.0; before, as
   links); `git config core.symlinks true` in it and a new checkout restore them. A link that was there when the run started
   stays. The plane's rename hook cannot tell an exchange, so where the new name exists it asks the rule both ways, as
   it does REFER: a rename over a link that was there, and one out of a git directory over a file outside it, are
   refused at the tiers with a plane and allowed by the supervisor and by `compile --test`'s columns. The comparison of
   two compiled tables (`pkg/spec/agentdiff`) holds the list in its filesystem protection family and cannot order a
   change of it: a git directory more refuses links in it and lets its files be moved into the others, so where a
   repository appears or goes beneath a write entry between two compiles, that family reads "cannot classify"; so does
   a change of the write entries inside the listed git directories (`RuleTable.GitDirLifts`), which the filesystem
   family reads as no wider when a write entry above covers them.

## What each tier holds, and what stays open

- **Tier landlock** cannot deny a name inside a folder it grants: Landlock unions the entry's rights over the subtree. The
  supervisor refuses on the copied pathname, best effort, so a sibling thread that rewrites the name, or a link swapped
  between its check and the kernel's lookup, can still pass, as for every target of the set; `fs.assurance: kernel`
  refuses such a run. Tier cgroup on its fanotify listener is the same.
- **Root tiers with a plane** hold the names race-free. A place another process makes during the run is held for every
  making, removal, rename and truncate beneath it, but a write-open of a file that process put there is not asked of the
  names (`file_open` keys inodes only); `compile --test`'s bpflsm column refuses that write-open too, stricter than the
  kernel. *Closed 2026-12-24 (last section).*
- **Mount aliases** of a target (another name the mount table gives its file) carry no held names: at tier landlock a
  held link spelled through a bind mount is not matched by its spelling. The plane keys inodes and holds it.
- **A held name below a write entry the run makes** (`fs.write: [~/.local, ~/.local/share/systemd]` with the latter not
  there) climbs at Prepare to the first folder that is there, the made entry's own name included, so the run cannot make
  its own write entry there; naming the place, not a folder above it, avoids it.
- **Not in the set, as before:** the desktop's autostart folder, `~/.local/bin` and the files under `~/.ssh` (compile warns
  `start-again-writable`; the 2026-12-18 decision), a relocated `XDG_CONFIG_HOME`, the git directory of a repository the
  run makes itself, and a declared `fs.deny_write` entry that is not there (ADR 0071; the same rows could hold it, not done
  here; *since 2026-12-24 they do, last section*).
- **Not held when not there:** a harness or editor folder at the root of a write entry that is neither a repository nor
  the working folder (decision 2): a session started in that folder would read what the run made there. Holding them
  would refuse making those names in every write folder (a build output, a temporary folder) and add them to every
  contract's set; naming them in a warning of their own would warn at every output folder. So they are named only inside
  a `start-again-writable` warning the entry has anyway, and another such entry gets no word about them (GAPS C91 (3)).
- A link whose walk loops or passes 40 links, or a folder of another account's on the way that compile cannot search,
  holds no name; compile names such a link in a warning of its own. A folder of the user's own that its owner may not
  search refuses the compile (docs/OPERATIONS.md, "When the kernel does not answer for a path").
- **One file under two names** (two targets that are hard links of one file, two held names that are one symlink) is
  keyed under each name, and the plane keys one row per file (GAPS C91 (11)). *Closed 2026-12-24 for two rows that answer
  alike (last section).*

## Rejected

- **R10 refusals of these places**: every contract that writes `~/.config` or `~/.local` would stop compiling.
- **Holding the folder a link leads to**: holds everything beneath the link (a linked `~/.local/share` would hold every
  program's data), and holds no place that is not there.
- **Refusing the combination at compile**: a repository's root has a harness name not there almost always.
- **A finding for every place not there, informational at tier landlock**: one more finding in nearly every contract's
  compile, about places that are not the person's files, with nothing to do about them but a lift. `tego compile`'s note
  (decision 5) is one line per write entry and no finding: `rules check` and the goldens do not count it.

## Proof

- Compile: `TestTheSetHoldsTheNamesOnTheWay`, `TestNamingAPlaceInFSWriteLiftsItsName`, `TestPlacesNotThereUnderAssuranceKernel`,
  `TestHeldNamesHaveABudget`, and for the amendment `TestPlantedChainsSpendNoRepositorysNames`, `TestALongNameIsHeldAboveIt`,
  `TestAFileWhereTheWayNeedsAFolder`, `TestTheHomePlacesComeBeforeTheGlobalHooks`, `TestTheWorkingFolderHoldsItsHarnessPlaces`,
  `TestHeldNamesFitThePlaneWithTheListeners`, `TestBaselineReplayFactsLeaveHeldNamesOut` (`pkg/spec/agent`); for the
  2026-12-21 amendment `TestTheNamesGitLooksForAreHeld`, `TestGitsOwnNamesComeFirst`,
  `TestOneConfigSpendsAtMostItsShare`, `TestThePersonsRepositoriesComeFirst` and `TestTheWarningNamesTwentyPlaces`, and
  in `internal/policy/decide` `TestThePlaneHoldsTheNamesGitLooksFor`.
- The model and the plane's rows: `TestPlaneHoldsTheNamesOnTheWay`, `TestHeldNamesAtEveryTierOfTheModel` (a link reached
  through another link's text, every column agreeing), `TestAHeldNameWhoseTargetHasNoRowStillLoads`,
  `TestThePlaneKeysTheNamesCompileCounts`, and the index against the scan with random names, `TestTargetIndexMatchesScan`
  (`internal/policy/decide`); the plane's own check on real layouts, `TestThePlaneHoldsNamesOnTheWay`
  (`internal/runtime/enforce/cgroup`).
- Real runs, as root in a guest, both builds: `TestIntegrationDenyWritePlacesHeldByName` at tier landlock and
  `TestRootDenyWritePlacesHeldByName` at tier cgroup (lsm, fmod_ret, fanotify) and bpflsm, each run held to its
  column's plane.

## The contract's own entries, 2026-12-24

**1. An `fs.deny_write` entry that is not there is held by the names on its way** (GAPS C91 (6); amends ADR 0071
decision 4), at every tier, with the rows of decisions 1, 3 and 4: each link its walk follows and the first name not
there, in the folders a write entry covers. A refusal names the entry.

- *Before:* such an entry in the contract file was an error (`path-missing`), and one from a profile or a preset was a
  warning (`unenforced`) with nothing held, so the run could make the place.
- *Now:* the contract compiles, and the run may not make the place, put anything there, or replace a link on the way.
  The entry's ordinary best-effort warning says that the place is not there yet, `tego compile` notes it at tier bpflsm,
  and an entry only an `fs.ask` scope covers has a warning of its own at every tier (`path-missing`), so a misspelled entry
  still shows.
- *What a person must change:* rules whose run is meant to make a place a profile or preset names must take the entry
  out, or make the place first and leave the entry off.
- *Rules that compiled before and are an error now.* Both are entries of a profile or preset that are not there, which had
  a warning:
  - one beneath a write entry, under `fs.assurance: kernel` where the run is held at tier landlock (`unenforced`). It is a
    rule now, and that setting asks for a kernel plane for each, as it did for an entry that is there. Run at a root tier,
    drop the setting, or take the entry out. The same setting makes an entry no name can hold an error at every tier.
  - one that is a link to a write folder the run makes itself (`contradiction`). It is placed where the link leads now, as
    a link to a folder that is there was: one rule refuses the place and the other grants it. Remove one of the two, or
    name the part of the folder the run may not write.
- Nothing else changes for rules that compiled before: an entry that is there keeps its row, and an entry neither a write
  entry nor an `fs.ask` scope covers has none.

What follows from holding a name:

- Where the folder above the entry is not there either, the first name not there is held with all that lies beneath it:
  `./ci/deploy.yml` with no `ci/` holds `ci/`. A folder is all the plane can key, and the folder is not there to key.
  A file where the way needs a folder is held with what would lie beneath it, as in the set.
- A write entry that the run makes itself is not on the way: the run makes it before the names are pinned, and an entry
  inside it is held in it.
- A name is asked before nearest wins. So an entry whose held name has a write entry or an `fs.ask` scope at or beneath
  it is not held, since the name would refuse there what the contract grants.
- An entry only an `fs.ask` scope covers is kept from every approval by its path, there or not.

**The share.** The entries have 32 names of their own (`maxHeldDeclared`), beside the shares of decision 6; a name the
set holds already costs none. An entry is held whole or not at all, since the person named it. One that is not held is
said at the entry, with the reason: past the 32 (since 2026-12-24 with how many are used and how many the contract asks
for), a name longer than 107 bytes, more than four links on the way, a way that loops, or the grant above.
That is an error from the contract file, as before, and from a profile a warning, which is an error under `fs.assurance: kernel`. An entry that is not held covers no other: one that lies at or beneath its place
is held by its own names, or said too. With every share full and such entries beside them the names pass the map of
256; the walks' names give way first and the entries' last. A contract with no such entry holds the names it held. A
machine baseline's entry that is not there is still not held, and is warned of: the baseline binds an inode's identity.

**2. Two rows that are one file are one row to the kernel** (GAPS C91 (11)). Two `deny_write` targets that are hard links
of one file, and two held links that are one symlink, no longer keep the plane from holding the table: tier bpflsm
refused such a run and tier cgroup ran it on the listener. The rows are written once when both hold a `deny_write` target
and would answer every question alike (`decide.PlaneRow.OneFile`); a refusal through either name may name either entry.
Two rows that answer differently, a `deny_read` on one of the names for one, are still a table no plane holds, because
the kernel could keep only one of the answers. Whether two names are one file is the kernel's to say, never the numbers
`stat` gives: two files of an overlay can share those. So each name is held at a descriptor of its own, and the fill
takes a duplicate only where the kernel found the other row at that inode.

**3. Where a plane decides, an open for writing asks the names too** (GAPS C91 (2)). A file another process put at or
beneath a held name while the run runs has no row of its own, since rows are keyed at the start. `file_open` asks the
names of the opened file's folders as every other modifying hook does, and refuses with the entry's rule, as
`compile --test`'s bpflsm column says.

- *Before:* the open was judged by the write entry above the place.
- *Now:* it is refused, for the built-in set's places and for the contract's own. An open for reading asks nothing new.
- *What a person must change:* nothing in the rules. A run that wrote to such a file while another program kept making it
  needs that place out of the entry, or a write entry that names a built-in place.
- *Cost:* no new map and no new program. The hook stays below `path_rename` and `path_mknod`, the plane's largest
  path-walking programs, and every program under its budget, on Linux 5.14, 6.1, 6.8, 6.17, 6.19.10, 7.0 and 7.2
  (measured 2026-12-24).

*Proof.* Compile: `TestAnEntryNotThereIsHeld`, `TestAnEntryNotThereInAWriteFolderTheRunMakes`,
`TestAnEntryNoNameHoldsIsReported`, `TestAnEntryNotThereUnderAssuranceKernel`, `TestAnEntryNotThereBesideABuiltInOne`,
`TestTheContractsOwnEntriesGiveWayLast`, `TestAnEntryNothingHoldsCoversNone`, `TestAnEntryNotThereInAnAskScope`,
`TestAnEntryNotThereInAnAskScopeIsSaid` and `TestAProfileEntryNotThereThatIsAnErrorNow` (`pkg/spec/agent`),
`TestCompileNotesTheContractsOwnEntryNotThere` (`internal/cli`), and `TestPiPageHoldsEveryInstructionFile`
(`examples/agents`) for the line docs/user/pi.md gives. The model and the rows:
`TestADeclaredEntryNotThereAtEveryColumn` and `TestTargetIndexMatchesScan` (`internal/policy/decide`),
`TestPlaneHoldsDenyWriteEntriesThatAreOneFile` and `TestCheckPlaneFillTakesTwoNamesOfOneTarget`
(`internal/runtime/enforce/cgroup`), `TestPlaneFSRowsOfOneFileHoldTheirOwnDescriptors`
(`internal/runtime/enforce/landlock`). Real runs: `TestIntegrationDeclaredDenyWriteNotThereYet`,
`TestRootDeclaredDenyWriteNotThereYet`, `TestRootDenyWriteEntriesThatAreOneFile` and
`TestRootDenyWriteOfAFileAnotherProcessMade` (`internal/runtime`), the root ones with the supervisor's early refusal left
out, so only the plane can refuse.
