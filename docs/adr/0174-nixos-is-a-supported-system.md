<!-- SPDX-License-Identifier: AGPL-3.0-only -->

# ADR 0174: NixOS is a supported system, and what a store-based layout changes in what Tego allows

Status: **accepted 2026-12-09**; D1 to D11 are built in this tree and were run on NixOS 26.11 in a guest on 2026-12-09; D12, D16 with its extension, D5's amendment, the any-name deny rule and the one rule for files with several names are built and were run in a guest on 2026-12-09; D13 is decided (the socket stays refused) and built, and D14 is built: both were run in a guest on 2026-12-09; D20 is built and was run on NixOS 26.11 on 2026-12-16 at all three levels (record revision 43's new member; its section says what was run); D15 is built and was run on NixOS 26.11 on 2026-12-10 (record revision 43): a directly started wrapper (`tego watch -- gh --version`) and one started through a shell learn `bash` (the kind entry, with the "wider" note) and the command's name `gh` with no store path, and the learned file ran at all three tiers; a name shadowed by a script in a folder the user owns learns paths, and the learned file ran; a contract learned from a build in a Nix dev shell compiled and built once the session's temporary folder was moved into the project as the proposal's line says (the line is printed for the dev shell's own folder name since a later change; that run applied the recipe by hand); D17 is built in this tree (2026-12-17): the Rust core tools are decided by the names a start could run under; run in Ubuntu guests on 2026-12-20, not yet on NixOS; D23 (an allow of one Rust core tool) is built in this tree (2026-12-22) and was run in guests that day, plain starts only: its section says what is built and what is not. D3 and D5 ran at all three tiers: the optimised store with the six-case contract gave the same verdicts as a stock store, and thirteen wrapped tools started by name (`gh`, `cargo`, `nvim`, `claude`, `rustc`, `pip`, `aws`, `npm`, `npx`, `yarn`, the `python3` environment, `uv`, `docker`); `gcc` is not followed. Each decision says what is built and what is left.

## Context

Until December 2026 Tego had never run on NixOS. Three sessions of live tests on a stock NixOS 26.11 (kernel 6.18.66,
Landlock ABI 7, LSM list `lockdown,capability,landlock,yama,bpf,ima`, cgroup v2), measured on NixOS 26.11 in December
2026 with v0.2.0-rc.7, and a reading of the tree gave these facts.

What holds as it is: install from a release layout, the guide with the demonstration agent, the write, read, network and
program rules at the no-root tier with their record lines, both root tiers (stock NixOS boots with `bpf` in its LSM
list), the dashboard, removal and a reboot.

What NixOS is that the other systems are not:

1. No `/usr/bin`, no `/bin` beyond `sh`. Every program is a file under `/nix/store/<hash>-<name>/`, reached through
   symlink chains owned by root (`/run/current-system/sw/bin`, `/etc/profiles/per-user/<user>/bin`) or by the user
   (`~/.nix-profile`, which comes before the system's on `PATH`). The hash changes at every update.
2. Most programs are wrappers: a short bash script ending in `exec` of the real program (nixpkgs' makeWrapper), a small
   compiled program carrying its generator line `makeCWrapper '<target>'` (makeBinaryWrapper), or a script whose `#!`
   names an interpreter of another build. The core tools are one multi-call file. Of 16 tools tried under a name-only
   `exec.allow`, 14 needed one to three `/nix/store/<hash>` entries.
3. With `auto-optimise-store` or `nix.optimise.automatic` (both off by default, common in practice), identical store
   files are hard links of one inode: every one has a second name in `/nix/store/.links` (`root:root 755`, about 205,000
   files after optimising, each `root:root 444` with 2 links, listable and readable by every user). The glibc loader,
   `bash`, `python3` and the core tools go from 1 link to 2. Every run of a dynamic program then ended with status 125
   at all three tiers ("ELF loader is refused ... with 2 hardlinks, whose aliases cannot be excluded from deny_read
   directory"), for a fresh user too (the directory named was `~/.tego`), while `tego doctor` said Ready.
4. On an installed system `/nix/store` is a read-only bind mount of the root's ext4 (`/dev/vda1[/nix/store] ext4
   ro,nosuid,nodev`): its own mount entry, the root's device; `stat -f` prints its type as `ext2/ext3` (one statfs magic
   for ext2, ext3 and ext4). The store directory is `root:nixbld 1775`. A hard link from a store file into the home
   folder fails with `Invalid cross-device link`, for root too. `/etc` is mostly symlinks into the store; system units
   cannot be written by hand.
5. Any user can ask the Nix daemon (root, outside every contract, with the network) to fetch, build and install. A
   Nix trusted user (`nix.settings.trusted-users`) is root-equivalent for the store.
6. Secrets have their own places: `/run/secrets` (sops-nix), `/run/agenix`, `/run/keys`, age keys under `~/.config`.
7. User namespaces are refused inside a run at the first and third tier (`landlock-topology CLONE_NEWUSER`), but Tego
   itself may be started inside one (a container, `unshare -Ur tego run`).

## D1. The scope helper is found in three fixed places

`/usr/bin/systemd-run`, `/bin/systemd-run`, `/run/current-system/sw/bin/systemd-run`, in that order, never through
`PATH` (ADR 0142's amendment stands). Every symlink and directory from `/` to the file a candidate resolves to, and the
file, are owned by root with no group or other write bit (the root-owned sticky store directory excepted), and the file
is a regular file. `/run/current-system` is replaced only by root (system activation).

**Built** (`internal/guide/scope_runner.go`: `SystemdRunPath` takes the three places in order, `systemdRunPath` judges each,
and `walkTrusted` resolves the path one component and one link at a time and checks every directory on the way with
`trustedDir`; tests `TestSystemdRunPathAcceptsNixOSChain`, `TestSystemdRunPathJudgesTheWholeChain`,
`TestSystemdRunPathRelativeLinksAndLoops`, `TestSystemdRunPathFollowsALinkChainToItsRootOwnedEnd`). Run on NixOS: `tego setup`,
`tego run` and `tego doctor` from an SSH login open the user scope with no wrapper.

## D2. A contract names programs, not builds

A bare name is bound at the start of a run to the file the name resolves to on the run's `PATH`; this survives an
update (measured). A literal `/nix/store/<hash>-...` path in a contract is a compile warning (`store-path`): it names one
build. A run that is alive keeps the programs it started with. Measured on a real `nixos-rebuild switch` while a run
slept, at all three tiers, for a plain program allowed by name (`hello`) and for a tool derived through a wrapper
(`python3` from a `withPackages` environment): the run that was alive cannot start the changed program, by name or by
its new store path (`exec-not-allowed`, exit 126), and a run started after the switch can, with no change to the
contract. There is no tier difference. A long-lived agent is therefore started again after an update; the service unit of
the NixOS module is restarted on a switch (D10), and the NixOS page says so for runs started by hand. D3's derived files
go stale the same way.

**Built** (the `store-path` warning in `pkg/spec/agent/compile_storepath.go`, the page's advice). Measured as above on NixOS.

## D3. A wrapped program allowed by name starts

For an `exec.allow` entry written as a bare NAME whose resolved file is a store wrapper, compile follows the wrapper, at
most three files deep, and grants what it finds as rules derived from that entry, under these conditions and no
wider:

1. A name is followed only when every symlink and every directory from `/` through the `PATH` directory to the file is
   owned by root and not writable by group or others (the root-owned sticky store directory excepted). A name reached
   through `~/.nix-profile`, `~/.local/state/nix/profile` or anything else the user owns is not followed. Support
   condition: no untrusted account is a Nix trusted user.
2. What is derived is an exact store path: a rule that matches its file at every tier and never by name, so it adds
   no tier-3 name row. Every path a wrapper names (its `#!`, its target) is a clean literal store path; it is followed
   by the walk of condition 1 (every folder and link root's, not writable), a link inside the store is followed and the
   rule names the file it reaches (nixpkgs' full `nodejs` names its `node` as a link into `nodejs-slim`), a link out of
   the store is refused; the file reached, and the wrapper itself before it is read, is a regular store file owned by
   root with no group or other write bit, no set-id bit and no file capabilities. An `exec.deny` or `exec.ask` entry that
   speaks for the file by ANY of its names keeps it out: the name it was reached by, each symlink in its folder (and in the
   folder it was reached in) that resolves to it, each hard link there, its real name, each without a leading dot and a
   trailing `-wrapped`, each compared by its tool as the exec matcher keys entries (`python3.14` is `python3`'s); or whose
   command resolves on the run's `PATH` to the file's inode. A deny or ask always wins. *Amended 2026-12-09* (the review of
   D12 and D16, condition 2, applied here): until then only the reached file's own name and its kind were compared, so a
   deny by a link name missed and an ask was not compared at all, while a deny of any shell (`dash`) removed a derived
   `bash` that has no such name and the run stopped at its start. A kind is not a name. (An `exec.deny`
   entry cannot hold a path at all: load refuses one, since a deny matches every file of a name.)
3. A derived file that is a general interpreter or a multi-call program is granted only when `exec.allow` already
   names, by bare name, a program of the same kind. The kinds are a small explicit table: shell (`sh`, `bash`, `dash`,
   `zsh`, `ksh`, `ksh93`, `mksh`, `ash`, `fish`, `tcsh`, `csh`), Python (`python*`, `pypy*`, free-threaded `python3.14t`
   included), Node (`node`, `nodejs`), Bun, Deno (each its own kind), Perl, Ruby, PHP, Lua, Tcl (`tclsh*`, `wish`,
   `expect`), Guile, awk, `env`, and multi-call (`coreutils`, `busybox`, `toybox`). A `#!` interpreter is an
   interpreter whatever its name: one whose kind is not in the table (`nu`, `pwsh`) is never derived, and the warning
   names it and says to add it by hand; only an `exec` target whose name is not in the table is a program, derived
   without a kind entry (its name is the wrapper's own). So `[gh]` alone is not followed into the
   build's bash and warns with the name to add; `[bash, gh]` derives it. The grant is the interpreter itself: the agent
   can then start it directly with any script, exactly as with the name the author wrote. A derived script whose own
   interpreter cannot be derived is not derived either, so no run fails at preparation for a derived file; for the same
   reason a script at the depth limit (three files below the entry) is not derived.
4. Strict parsers. A script wrapper is a script whose `#!` is a shell, with exactly one `exec` word in the whole text,
   at column 0 of its last non-blank line, at the top level (no open quote, block, continuation or here-document before
   it; no backslash-newline and no `$'...'` quoting anywhere; no `eval`, `source`, alias, `function` keyword or trap
   anywhere), of the form `exec [-a WORD] TARGET ...`, where TARGET is a
   literal store path with no `$`, backquote or backslash. A compiled wrapper is an ELF of at most 1 MiB with exactly one
   `makeCWrapper '` string, at the start of a line of the docstring makeBinaryWrapper embeds, naming a literal store
   path. The target's file name, without a leading dot and a trailing `-wrapped`, equals the wrapper's own file name
   (`gh` and `.gh-wrapped`, `python3.14` and `python3.14`, `nvim` and `nvim`, `docker` and `docker`), or the target is
   a general interpreter of condition 3's table, derived as a `#!` interpreter is (*amended 2026-12-22*, below). A script whose
   `#!` is not a shell (npm's `node`, `.aws-wrapped`'s Python) contributes its interpreter only. A `#!/usr/bin/env`
   script is not followed. Anything else is not followed and is named in a warning with what to add by hand. An ELF
   with no `makeCWrapper` string, or larger than 1 MiB, is a program: its rules are exactly what they were. One form is
   not caught and fails closed on purpose: a command named by a variable (`e=exec; $e /nix/store/...`) is not counted as
   an `exec`, so the last line's target (a file named as the wrapper, or an interpreter of a kind `exec.allow` names) is
   derived while the shell runs the other program, which no rule grants and the run refuses at its exec.
5. `tego rules check` prints, for each entry it followed, a `wrapper` note with each derived file and its level
   (`interpreter`, `makeWrapper target`, `makeCWrapper target`), and a `wrapper` warning for each file not followed.
   Each derived rule carries its entry and chain; an exec it admits is recorded under the entry's rule, `exec[gh]` for
   the target and `exec[gh].interpreter` for the `#!` interpreter (a start of which may be the agent running that
   interpreter directly with a script of its own, never to be read as `gh` running), so
   `tego rules learn` proposes the name; `run_start.derived_execs` lists each derived file with its entry, level and
   chain, so a reader finds why by the line's path.

Not followed, by design: an entry written as a path or with command words (`"gh pr list"`); a program a wrapper starts
later by name through a `PATH` it prefixes (`aws` and `uname`, which at the root tiers may also need the prefixed store
copy); a compiler's helpers (`cc1`, `collect2`, `as`, `ld`, Go's `compile`, `asm`, `link`), which are not wrappers. Measured
under name-only lists at the first tier: a C build needed 8 entries, a Rust build 10, a Go build 4.

Per tier, nothing new decides: derived rules are ordinary exact exec rules. At the first tier Landlock holds each derived
file and its loader (D5) and the supervisor matches its path; a wrapper's `#!` interpreter is then covered by an exact
rule, so preparation no longer refuses it. The second tier inherits that ruleset and its listener matches the path. The
third tier keys the inode and, the rule not being by name, adds no name row.

For the 14 wrapped tools measured, by their recorded first and last lines: `gh`, `cargo`, `nvim`, `claude`, `rustc`
(beside a shell), `pip`, `aws` (beside a shell and a Python), `npm`, `npx`, `yarn` (beside `node`), the `python3`
environment, `uv` and `docker` are followed; `gcc` is not (two `exec` lines on branches, last line `fi`).

Measured with a real Claude Code session under a names-only list: every tool started by name except the agent
itself, nixpkgs' `claude` wrapper, and the run ended with exit status 126 with no word of why. `claude` beside `bash`
is now followed to `.claude-wrapped`, whose other names the agent starts (`ugrep`, `bfs`) are the same file. A run whose
command ends with exit status 126 after a refused program start says, under its closing line, which file was refused
and under which rule (`internal/cli/runsummary.go`, `execRefusedLine`).

**Built** (`pkg/spec/agent/compile_wrapper.go`, `run_start.derived_execs`, the exit-126 sentence). Run on NixOS 26.11 in a
guest, 2026-12-09, at all three tiers: the thirteen tools above start by name beside the kinds they need, `gcc` is not followed,
and each case that is not followed has its warning (a `#!` that is a store link to a shell under another name, a last line
whose `exec` hides behind a backslash, `#!/usr/bin/env`, a kind not named). A wrapper that is not followed has one
warning and no note saying it was; a named target that is itself a link to another store file is followed to the real
file, which has another name.

### A wrapper's exec target that is an interpreter of a named kind (amendment of condition 4, 2026-12-22)

**Before.** Condition 4's name rule decided every `exec` target: a target not named as its wrapper was not followed,
with the warning "is not named as the wrapper is", whatever it was. nixpkgs' `pi` (Pi 1.6.0) is wrapProgram's script
over `.pi-wrapped`, makeWrapper's script whose one line is `exec ".../nodejs-24.22.3/bin/node" .../cli.js "$@"`. D3
followed `pi` to `.pi-wrapped` and stopped at `node`, so `exec.allow: [pi, bash, node]` started Pi only when the
`node` on `PATH` was that very file (the same nixpkgs); with another `node` the run ended with exit status 126 at the
package's, and with none on `PATH` the name `node` stopped the run at its start (`exec-not-on-path`). The fix was the
store path by hand, which names one build. The same shape is common in nixpkgs: a Node or Python tool whose wrapper
starts its interpreter with the tool's script.

**After.** An `exec` target whose name fails the name rule is derived when its name, without a leading dot and a
trailing `-wrapped`, is a general interpreter of condition 3's table, `env` and the multi-call programs excepted, and
the file it reaches has a name of the same kind (`nodejs/bin/node`, a link to `nodejs-slim/bin/node`; `python3`, a
link to `python3.14`). It is derived exactly as a `#!` interpreter is: at level `interpreter`, only when `exec.allow`
already names a program of that kind by name, recorded as `exec[pi].interpreter`, and under every other condition
unchanged (a clean literal store path, the root-owned walk of condition 1, a root-owned regular store file with no
write bit for group or others, no set-id bit and no file capabilities, the deny and ask rule by any name, at most three
files below the entry, the wrapper's own strict parse). When the list does not name the kind, the target is not derived
and the warning is condition 3's, which names the name to add (`add node to exec.allow`). A bare name must be on the
run's `PATH`, or the run stops at its start; so when no `node` is there, the warning (condition 3's for a `#!`
interpreter too) says so and gives the store path of the interpreter, which names one build, or a `node` to install and
name. It gives only the second where the path would not be enough: the interpreter is itself a wrapper (the `python3` of
a `withPackages` environment), whose program needs a rule too, or an entry with words constrains its tool. There is no
`wrapper` warning when `exec.allow` already allows that very file by its path: nothing is derived, since the wrapper
starts it under the author's own entry, and the `store-path` warning, that such an entry names one build, stays. (An
entry with words, `"<path> --version"`, allows the file with those words only, so there the `wrapper` warning stays.) A
target of no kind, `env` or a multi-call file keeps the old warning and is not followed. A path named as an interpreter
that leads to a file of another kind or of none (a `bash` that is a link to `busybox`) is not followed either; its
warning names both. The walk of a `live.fence.exec` entry follows the same rule, and its kinds come from the contract's
`exec.allow`, as before: with `[bash, node]` there, a fence entry `pi` holds the package's `node` too, refused until the
lift and allowed with it, when `exec.allow` does not already allow that file. It does when the `node` on `PATH` is the
package's own file (both from one nixpkgs) or another `exec.allow` entry's wrapper starts it: the agent can then start
that `node` before any lift, and the note of what the entry holds leaves it out. An interpreter that the wrappers of two
fence entries start is held by the first of them in the list: it stays refused until that entry is lifted, so a lift of
the second alone does not allow it, and the second's note leaves it out too. Without `node` in `exec.allow` the file is
not derived and the warning is the one above.

**Why.** Condition 3 already grants a `#!` interpreter of another build beside a name of its kind (npm's `node`
beside `[node]`); an interpreter a wrapper starts by `exec` is the same grant reached by the other form nixpkgs
writes. The name rule stays the guard for every target that is not an interpreter, so a wrapper that starts an
unrelated program is still not followed; `env` and the multi-call files are never derived as an `exec` target of another
name.

**What it grants, stated.** The agent can start the derived interpreter directly with any script, as with the name
the author wrote; that file can be another version than the `node` on `PATH`, with its own built-in modules or
module path. That is the grant condition 3 already makes for a `#!` interpreter, and the reason the kind must be named.

**What a user writes.** Nothing changes for a contract that worked. `exec.allow: [pi, bash, node]` (or the kind
names the warning lists) now starts nixpkgs' `pi` whichever `node` is on `PATH`, but one must be there, as for every bare
name; a store path added by hand for the package's `node` can then go. With no `node` on `PATH` the store path stays, in
place of the name (it names one build). A list that leaves out the kind gets what it got before: the run ends with exit
status 126 at the interpreter, and `tego rules check` says what to add. A contract
that relied on such a target staying refused (`[pi, bash, node]` where the author meant only the `node` on `PATH`) now
admits the package's `node` as well: write that `node` as a path in place of the name (a path names no kind, so no
interpreter is derived beside it; it names one build), or leave the wrapper's name out.

**Built** (`pkg/spec/agent/compile_wrapper.go`, `interpreterTargetKind` and `target`; tests
`TestWrapperExecTargetInterpreterOfANamedKind`, `TestWrapperExecTargetInterpreterStaysNarrow`,
`TestWrapperExecTargetShellAndCompiledForms`, `TestWrapperExecTargetInterpreterAllowedByItsPath`,
`TestWrapperKindAdviceWithoutTheNameOnPATH`, `TestFenceExecWrapperInterpreterImage`,
`TestFenceExecWrapperNoteNamesOnlyWhatItHolds`; a run with no `node` on `PATH` and the fence's two cases were not tried
on NixOS). Run on NixOS 26.11 in a guest, 2026-12-22, with Node.js 22 on `PATH` and packages that start their own Node.js 24: nixpkgs' `pi` and `svgo` (makeWrapper) and `prettier` (makeBinaryWrapper) start at the
first tier beside `bash` and `node`, where the build before the amendment is refused at that `node`, and `pi` starts at
the two root tiers too; without `node` in the list each is refused there and the check names `node`; a copy of `pi`'s
wrapper and a link to it in a write entry are not followed. At the root tiers the interpreter's start is recorded as
`exec[node]`: an entry matches by name there, before the derived rule is asked.

## D4. The Nix daemon's socket is a named host socket

It is refused by default at every tier, as every host socket is (measured: `net-not-allowed`, or `host-sockets` with no
`net:` section; `nix-shell` and `nix-env` fail). With the socket allowed, a run with no host allowed fetched from the
internet through the daemon, sent a project file's text out in a fetch's address, and had the daemon's builders run
programs outside the contract; the record held only the connect lines. It joins the known host sockets, whose refusal
names it, and a contract that allows it gets a compile warning (`daemon-socket-escape`). `rules learn` leaves it out and
says so, as for a container socket. A finding `daemon-socket-escape` is decided by the socket's inode and resolved path,
not by the entry's text (a symlink, another socket path in the environment, a `unix://` store all reach it); its text
says that a trusted Nix user is root. It is not made a harder refusal than other host sockets: the same switch governs
Docker's.

**Built**: the socket's name in a refusal and in `host_sockets` (`pkg/spec/agent/compile_nix.go`, `compile_hostsock.go`;
`NixDaemonWhat`); the finding decided by resolved path and inode (`daemonSocketEscape`, `daemonSocketOf`; tests
`TestDaemonSocketEscape`, `TestDaemonSocketId`); `rules learn` leaving it out and saying so (`internal/check/learn/classify.go`;
`TestNixDaemonSocketIsLeftOutAndSaysWhy`). The refusal's sentence reaches `tego events` (the line ends with it in brackets), the
receipt's refused list and the dashboard (the line page and the run, Refusals, Live and detections rows). Run on NixOS at all
three tiers. Places where the person's next command runs outside Tego (user units, home-manager's and nixpkgs' configuration
folders, the user's flake registry and profiles, `.envrc`) as built-in write refusals are left for a later record.

## D5. A file with several names, owned by root

Four places refuse a file whose link count is above one. They defend different things, and only two change.

- **The ELF loader** (`internal/runtime/enforce/landlock/exec.go`, `linkedLoader`). Its path is chosen by a binary's
  content, and its grant lands on the inode: if the inode is also a file inside an enforced `deny_read` directory, the
  denied name itself becomes readable. A loader with more than one link, while such a directory exists, is held when
  ALL of these hold, read from the held descriptor (no path is resolved again), and refused as before otherwise, the
  refusal naming the condition that failed and no longer advising a single-link loader for a store file:
  - its resolved path, as `/proc/self/fd` names the held descriptor (refused when it cannot be read), is beneath
    `/nix/store`, and it lies on the mount that holds `/nix/store` itself (statx's mount id, equal on both). This
    departs from the review's wording, "the mount whose point is `/nix/store`": the store may be a plain folder of the
    mount that holds it (Nix on another distribution, or NixOS with `/nix` as its own ZFS dataset or btrfs subvolume).
    It is safe because the argument that makes the grant harmless is that the inode has a world-readable store name
    only root can make, which holds whether or not the store is a mount point; a mount inside the store (a bind of
    another file system at `/nix/store/x`) has another mount id and is still refused. The record names the real mount
    point, so a reader can tell the two cases apart;
  - that file system is a local disk by its statfs magic: ext4 (the magic ext2 and ext3 share), xfs, btrfs, zfs,
    bcachefs, f2fs; not overlay (a live ISO's store), not FUSE (its server reports any owner and link count), not a
    network file system;
  - its owner is uid 0 and Tego runs in the initial user namespace (`/proc/self/uid_map` is the identity map of every
    uid); in any other namespace uid 0 may be another user and the hold is refused. Measured on NixOS 26.11: a launch
    from `unshare -Ur` is refused earlier, by the machine configuration's trust walk (`/` owned by the overflow uid,
    `[config-untrusted]`), so this check is the hold's own, proved by its unit tests;
  - it has no group or other write bit and no set-id bit, it is world-readable, and every folder between the store and
    it is searchable by every user (its content is public through its store name, which is what makes the grant
    harmless);
  - no enforced `deny_read` directory resolves at or beneath `/nix/store`: a protected folder inside the store is
    readable by every local user and Tego cannot protect it, so the run is refused and says so.

  The existing check that the loader is not the inode of a denied FILE stays, and runs first. Only root makes a name in
  the store, and the optimiser links store files with store files only (in `/nix/store/.links`), so a second name of
  such a loader is another world-readable store file. `fs.protected_hardlinks` is not a condition (root goes round it;
  the agent never runs as root); it is recorded.
- **The harness hook's own program** (`WithHarnessHook`, `internal/runtime/harness_grant.go`): the risk is the agent
  rewriting the hook's bytes through a name under a write entry. A program, or its loader, with several links is
  accepted by the test the tree already has for "the agent cannot change this file" (`compile_own.go`): owned by root
  in the initial user namespace, no group or other write bit, and the agent cannot be root (no root launcher without a
  sudo user, no `setuid: true`). The mount and the layers beneath the file are still held to the run's entries. No
  sysctl.
- **The identity of a command pattern** (`compile_execcommands.go`) is NOT changed: there "more than one link" stands for
  "may be a multi-call file" (ADR 0048), and an exemption would change verdicts on Ubuntu, whose core tools are one
  root-owned file with over a hundred links (`exec.deny: [rm]` would refuse `ls`).
  *Amended 2026-12-09:* NixOS's core tools are one coreutils file under symlink names (link count 1),
  so interpretation 2 read every exec of it as the denied tool by its identity: `exec.deny: [rm]` refused `ls`, `ln` and
  every other applet, at all three tiers (`exec.deny[rm] ls ... via=identity`). The same holds for a busybox system. See
  "Multi-call files with symlink names" below.
- **A held read's alternate file** (`ask_alternate.go`) is NOT changed; its refusal now names the store's cause when the
  file is a store file ("copy the file and name the copy").

**Amended 2026-12-09.** On a host whose store is optimised, the loader
inside a NixOS test machine has two names, on the machine's overlay store (the default) or on the host's store shared as
virtiofs (`writableStore = false`), and every run ended 125 at both settings ("it is not held because the store's file system
is overlay (or fuse), not a local disk file system"). Such a loader is also held when, besides every condition above
(unchanged, the denied-file inode check first):

- the mount table's type of the mount with the loader's statx mount id is `overlay`, `9p` or `virtiofs`, and the statfs magic
  agrees (overlayfs, v9fs, FUSE): decided by the table's type, never the magic alone, since virtiofs reports FUSE's magic. A
  user's own FUSE mount is typed `fuse` or `fuse.<subtype>` in the table and no user can make a row typed `9p` or `virtiofs`,
  so a plain FUSE store stays refused;
- no enforced `deny_read` folder lies on the loader's file system, nor, for an overlay, on the file system of a layer
  folder its options name that can be examined: decided by MOUNT, the mount-table row of the loader's mount (statx mount
  id) against the row of each folder's mount (from the held folder's descriptor), never by a file's st_dev (round sixteen
  measured, in a test machine with the default store, the glibc loader file at 0:36 while `/nix/store`, its folders and
  the overlay's row show 0:34: an overlay without xino gives files their layer's number).

The argument is D5's own: the inode's other names are store names only root makes, and a protected folder is on another
superblock. It is not a test machine's alone: any store on an overlay, 9p or virtiofs mount made by root in the initial
user namespace qualifies (a live image, a container with Nix run by root). Residual: on an overlay whose layers lie on
different file systems without `xino`, a file reports its layer's device; if those layer folders are not visible here (a
rootful container's), no deny folder is found on them and the loader is held; such an overlay is root's, and the store
names in it are the image author's, the same trust as D5's local disk. The record's `fs_type` for such an item is the mount table's type (`overlay`, `9p`, `virtiofs`). **Built**
(`StoreLoaderRefusal`, `SharedStoreFS`, `DeniedOnStoreFS` in `pkg/spec/agent/storelink.go`; `MountRecord` carries each row's
type and layers; the loader hold in `internal/runtime/enforce/landlock/exec.go`; tests `TestStoreLoaderSharedStore`,
`TestDeniedOnStoreFS`, `TestStoreLoaderSharedStoreHeld`). `tego doctor` reads the same decision. Not yet run in a guest.

`run_start.link_exemptions` carries one item per exempted file: the site, the path, device and inode, link count,
owner, mode, the mount and its file system, and the sysctl's value. `tego doctor` on a system with a Nix store examines
the loader of the system's shell: it says whether the store is optimised and whether these conditions hold there, and
where they do not it fails the first tier's row with what to do, so its Ready is true.

**Built** (`pkg/spec/agent/storelink.go`, the loader, the hook in both places, the record, doctor). Run on NixOS 26.11 in
a guest, 2026-12-09, at all three tiers: on an optimised store the six-case contract gave the same verdicts as on a stock
store, the loader and `bash` had two names, each exempted file is in the start line's `link_exemptions`, a `deny_read` folder
inside the store is still refused, and a loader outside the store is refused with its cause.

### Multi-call files with symlink names (amendment of ADR 0048 (2), 2026-12-09)

What the link-count rule defends, in this record's words: interpretation 2 reads an exec of the very file a ruled name
resolves to as that tool whatever name it is started under, which catches the same program under a name the deny does
not list (a distribution's `gnurm`, a link or bind mount of another name). That is right only for a file that is one
program. A multi-call file is many programs and picks one by the name it is started under, so its identity would read
every applet as the ruled one; ADR 0048 recognises such a file by its link count (Ubuntu's uutils file has 115 hard links)
or its dispatcher name, and decides it by name alone. The agent cannot add a hard link to a root-owned file
(`fs.protected_hardlinks`), so every walked name of a linked root file is a name root made. A symlink the agent makes is
different: it adds a name, but the kernel walks through it, so the walked name stays the target's, and the symlink's
name is seen only as the requested pathname and as argv[0], both the agent's to choose anyway.

Decided: a ruled command's resolved file of one link gets no identity reading when its own name is a multi-call
dispatcher's (`coreutils`, `busybox`, `toybox`) and the file and its folder are owned by uid 0 with no group or other
write bit (`dispatcherFile`, in `execIdentities` and the live table's `liveToolIdentity`), unless an `exec.allow` entry
constrains that tool with words (then every applet is still read as the tool, the earlier NixOS answer). The program then
picks its applet from argv[0] (GNU's single binary: the last component, `lt-` stripped; busybox: argv[0]'s basename),
from argv[1] after its own name (`--coreutils-prog=`, `busybox rm`), or, for uutils, from the pathname; the matcher reads
each of those (interpretations 1 and 4 and the 2026-11-11 multicall readings), and every exec of the file walks to the
name `coreutils`, which the matcher reads as the dispatcher row. What each tier sees at the start, and whether it can be
forged:

- **Basic (landlock) and the fanotify fallback of Plus:** the supervisor copies the pathname and argv from the agent's
  memory and walks the path itself (the walked name and identity are its own). A second thread can rewrite argv[0] after
  the copy (R5, ADR 0048 (6): `exec.rules/argv` is a disclosed best-effort cell, an allow is never counted as enforced).
  The identity reading was no stronger here: its decision is on the path the supervisor walked, which a link or
  descriptor swapped in the same instant changes. A refusal is exact on the copied facts either way.
- **Plus with a plane, and Max:** the exec pin (ADR 0048 (3) P2) binds the basename of the requested pathname, the final
  dentry name, the identity and the first argv strings the decision read; an exec whose facts changed is refused before
  user code. An exec of a dispatcher file is guarded (its walked name ends in `utils`), so its argv is pinned.

- **Only for programs whose way of choosing is known (2026-12-09, after the second code review).** Measured, round
  sixteen: with `pkgs.uutils-coreutils-noprefix` first on PATH, `ln -s "$(command -v rm)" work/x; ./work/x f` removed
  the file under `deny: [rm]` at all three tiers. uutils 0.13.0 (read 2026-12-09, `src/bin/coreutils.rs`,
  `src/common/validation.rs`) chooses the program path as AT_EXECFN, or argv[0] when AT_EXECFN starts with `/proc/` or
  `/dev/fd/` or names a `#!` script, and when that name's stem picks no utility it reads the TEXT of a link at that path
  (`utility_from_symlink`): a name no exec fact holds, and one the pin cannot hold (a link flipped after the decision would
  be a new best-effort cell at the plane tiers). A first fix read the names of the links on the requested path; the
  second review showed starts through `/dev/fd/N` with argv[0] a link, and `#!` lines naming one, still bypassed it. Both
  that fix and its extra lookup on every start (which sent every NixOS bare-name start to the component walk at the root
  tiers) are reverted. Decided instead: the identity reading is dropped only for a file recognised BY CONTENT as GNU's
  single-binary coreutils (`--coreutils-prog-shebang=`, `unknown program`, `Execute the PROGRAM_NAME built-in program`)
  or BusyBox (`applet not found`, `BusyBox is copyrighted by many authors`), with neither `uucore` nor `uutils` in it
  (`dispatcherKind`; a bounded read of the root-owned file at compile). Read 2026-12-09 from their sources, and in part
  not established (see D18): GNU's `coreutils.c` takes argv[0]'s last component; whether it reads argv[1] or
  `--coreutils-prog[-shebang]=` for every name it has no program for or only for a name ending in `coreutils`, and whether
  it drops a leading `-`, was not checked against the version NixOS ships, and nothing built on it depends on it;
  BusyBox's `appletlib.c` takes argv[0]'s basename with
  one leading `-` dropped, and argv[1] after a name starting `busybox`, else "applet not found"; neither reads a link.
  uutils, toybox (whose `main.c` readlinks argv[0]) and any file not recognised keep the identity reading: under
  `deny: [rm]` every start of the file is refused, `ls` too, the earlier safe answer, with a compile note
  (`exec-multicall`) saying why. Who controls the bytes: the file and its folder are root's, so the content is root's or
  the package author's; a file that claims GNU's markers while choosing another way is a hostile package, the same trust
  as choosing PATH, outside what a contract defends.

- **One rule at any link count (2026-12-09, evening).** Measured on NixOS 26.11: on an optimised store the Rust core
  tools' file has two names, and ADR 0048 (2)'s older rule ("more than one link: a multi-call file, decided by name")
  applied before the content check was asked, so every bypass above ran `rm` under `deny: [rm]` again, with no note
  (the flip race won about half the time at Max). Decided: the link count no longer decides. A file is decided by the
  command's name only when it is GNU's coreutils or BusyBox by content (or the ruled tool's own row is a dispatcher);
  every other file keeps the identity reading at any link count, so a deny or ask of one of its names covers every start
  of it, with a note naming the file, why (Tego cannot tell how it chooses what to run) and what to do. This is stricter
  on other systems, never looser: on Ubuntu's Rust core tools (one file of over a hundred hard links) `deny: [cat]` now
  refuses `ls` too, the verdict the earlier rule existed to avoid; it was the verdict that let a link's text pick the
  program. A command pattern with words keeps its words: a deny of `cat -n` on such a file refuses every start with those
  words (`ls -n` too) and leaves `ls x` alone. The allow side is unchanged: an allow of one name admits the file, as the
  `exec-multicall` note says. New test `TestOneRuleAtAnyLinkCount`.
- **Off the Nix store, several names are decided by name again (2026-12-09, night).** The full gate on Ubuntu 25.10
  (`/usr/bin/ls -> ../lib/cargo/bin/coreutils/ls`, one Rust file of 115 hard links) failed: the tree's own deny-list
  tests (`exec: {deny: ["id"]}`) refused `mkdir`, `sleep` and every other core tool. A deny-list that stops `mkdir` would
  be removed by its author, which protects nothing. Decided, replacing the rule above for one case only: (1) GNU's
  coreutils or BusyBox by content: by name, anywhere, at any link count, no warning; (2) an unrecognised file under the
  Nix store: the identity reading, and the link count is not consulted there (a second link is the optimiser's,
  `/nix/store/.links`, not a name of the program), so the bypasses above stay closed on NixOS, optimised or not; (3) an
  unrecognised file outside the store with several hard links (the Rust core tools on Ubuntu, `bzip2`, `perl`): by the
  command's name, ADR 0048 (2)'s rule as before, and every deny or ask entry naming one of its names gets a compile
  warning (`exec-multicall`, not a note): "a program with N names (hard links), and Tego does not know how it chooses
  what to run: this entry refuses rm by name, and a start arranged through a link whose text names rm can pass
  (measured with a copy of the Rust core tools)", fix "for a deny that holds, deny every name of that file, or use GNU's core
  tools"; a deny still beats an ask of the same name; (4) an unrecognised file outside the store with one name: the
  identity reading. Case 3 is a stated limit, D17. **Built** (`severalNamesOffStore` in
  `compile_execcommands.go`, read by `execIdentities`, `liveToolIdentity` and the note; tests
  `TestSeveralNamesOffTheStore`, one case each, and `TestMulticallIdentityUnchangedByStoreLinks` restored as it stood
  that morning, with the warning added). *2026-12-10:* the Rust core tools are recognised by content (uutils' crate
  and its multi-call format string), and Ubuntu's build by its check that a start's name is the walked link's; for
  that build the words are a note that says what the entry covers, with no clause about a link's text, which that
  build refuses itself (D17).

So for GNU's and BusyBox's files every tier decides by name as soundly as it decides Ubuntu's linked GNU file; every
other file of the core tools in the Nix store, at any link count, keeps the identity decision, and outside the store a
file of several names is decided by name with the warning (D17). What an attacker who controls PATH gains: on NixOS any user the Nix daemon serves can put a root-owned file
named `coreutils` (any content) in the store; a PATH that leads a denied name to it makes that deny one by name only,
which is the same trust as choosing PATH, since that PATH could as well lead an allowed name to any program: nothing new.
Off NixOS the change alters verdicts wherever a ruled name resolves to a root-owned one-link `coreutils`, `busybox*` or
`toybox*` file (Alpine, busybox and toybox containers, a single-binary coreutils image): before it, `execIdentities` kept
one tool per inode, the last entry's, so `deny: [rm]` could refuse every applet, the shell included, depending on entry
order; the changelog and the page say so under their own heading. A busybox shell that is itself allowed runs applets
inside its own process (R1 of ADR 0048's busybox row), so a deny of one applet does not reach `sh -c 'rm x'` on a build
with the standalone shell. Residuals, stated on the page: the walked name `coreutils` is read as the dispatcher, so an applet whose
argv[1] is the denied name (`ls rm`) is refused too (more refusals, never fewer); a user-owned file named `coreutils`
keeps the identity reading (its name is the agent's to change). **Built** (`pkg/spec/agent/compile_execcommands.go`
`dispatcherFile`, `dispatcherKind`, `live_commands.go`; tests `TestDenyOfOneAppletOnASymlinkedDispatcher` (ls, ln, mkdir run; rm refused
by name, by argv[0], `lt-rm`, `--coreutils-prog=rm`, a link the agent makes), `TestDispatcherIdentityKeptWhereItMustBe`,
`TestDispatcherFileChecks`, `TestDenyOfOneAppletOnBusyboxAndToybox`, `TestUnrecognisedDispatcherKeepsTheIdentity` (the three
bypass shapes on a uutils-shaped file, toybox, a look-alike), `TestGNUDispatcherByNameOnly`).
Not yet run in a guest. This amendment gets its own review.

A file under the identity reading carries every ruled name that resolves to it, never the last one written: a deny of
any of them refuses every start of the file before any ask is raised and whatever an allow says, and an ask of any of
them asks for every start no deny refuses (`exec.ask` is reserved, so that start is refused with
`completion_unsupported`, its line naming the entry, `exec.ask[cat]`, `command_via` `identity`, and the start's own name in
its path and argv). Before, `execIdentities` kept one tool per file and entries are written allow, deny, ask, so
`ask: [cat]` after `deny: [rm]` turned every refusal of the Rust core tools' file into an ask. **Built**
(`execmatch.IndexOptions.IdentitiesMore`, `ExecCommands.IdentitiesMore`, read by `live_commands.go`; test
`TestEveryRuledNameOfAFile`). The note `exec-multicall` prints for every deny or ask entry whose file has several names,
also when an allow entry names the same command first (`bzip2`, `bunzip2`, `bzcat`: `TestDenyNoteOnAnyFileOfSeveralNames`).

### A start a deny kept out is recorded under that deny (2026-12-09)

Round sixteen: `exec.deny: [cc1]` beside `package:gcc`, `[ld.bfd]` beside `package:ld` and `[.gh-wrapped]` beside
`[bash, gh]` rightly stopped the build, but the refused start read `unmatched` (no rule grants a file compile left out).
Compile keeps, for each file it left out of a derived or `package:` grant because of a deny or ask entry, that entry's
rule (`RuleTable.ExecKeptOut`; for an ask entry `exec.kept-out-by-ask[<entry>]`, since nothing asks: the start is
refused), and the decision that refuses an exec no rule grants uses it, by the path it was given and never resolved
again, in place of `unmatched`: the
supervisor's (`decide.execVerdict`), the plane's column (`PlaneEvaluator`) and the fanotify listener's (`decideExec`).
Round eighteen measured the labels still `unmatched` at all three tiers: the supervisor decides an unlisted image itself
(`compiled.decideExec`) and never asked the decision core; its own refusal now names the entry too. **Built**; tests
`TestExecKeptOutIsRefusedUnderItsDeny` (through the supervisor's own decision, which failed as the guest did),
`TestKeptOutStartIsLabelledByItsDeny` (three tiers), `TestKeptOutExecIsLabelledByItsDeny`, `TestKeptOutFilesAreRecorded`.

## D6. Trust walks stay as they are

The machine configuration and the general contract are read only through a walk with no group or other write bit;
`/nix/store` has one. The NixOS module therefore delivers them as real files (`environment.etc.<name>.mode` copies
instead of linking; measured: the linked form ends every run of every user with `[config-untrusted]`, the copied form is
read); the home-manager module copies at activation (a contract that is a store symlink is refused by the registry,
measured). The refusal's message names the cause on NixOS and the option that fixes it (`environment.etc."tego/config.yaml".mode
= "0644";` for the machine configuration, `pkg/spec/config/trust.go`; for a contract file that is a store link,
`internal/registry/storelink.go`). Reading store symlinks in these
walks is left for a later record: it changes a security check for a convenience the modules already give. `tego scan`'s
reading of system units on NixOS (every unit is a store symlink) is a limit the NixOS page names.

**Built**: the refusal's NixOS wording (test `TestUntrustedStoreLinkFixNamesTheNixOSOption`) and the modules in `nix/`
(`module.nix`, `hm-module.nix`), D10's. Run on NixOS: the copied configuration is read, the linked form is refused with the
message, and a contract delivered by home-manager is a real file after activation.

## D7. NixOS's secret places join the built-in protected list

An absolute row is compiled only when the place exists at compile; the mechanism for absent rows is never used for
them. Rows: `/run/secrets`, `/run/secrets.d`, `/run/secrets-for-users`, `/run/secrets-for-users.d`, `/run/agenix`,
`/run/agenix.d`, `/run/keys`, `/var/lib/sops-nix`, the per-user places of home-manager's sops-nix and agenix under the
user's runtime directory, and `~/.config/sops/age/`. (Shipped: `secrets.d`, `agenix` and `agenix.d` under the
runtime directory; the home rows `~/.config/sops/age` and `~/.config/sops-nix/secrets`.) Not added: `~/.config/age/` (no vendor names
it), `~/.config/nix/nix.conf` (the tool cannot work without reading it), `/etc/nixos` (agents are rightly asked to edit
it; the page says to deny it when secrets are kept there). `/run/credentials/<unit>` is open. The record's start line
names the built-in rows that matched. A deny row that resolves into the world-readable store gets a warning. The change
is announced: on any system, inside a container, `/run/secrets` (Compose and Swarm secrets, a Kubernetes service-account
token) is then refused unless the contract says otherwise.

**Built** (`pkg/spec/agent/builtin_system.go`: the eight absolute rows in `builtInDenySystem`, `builtInDenyRuntime` for
`secrets.d`, `agenix`, `agenix.d` under the runtime directory, and `existingSystemRows`, which compiles a row only where the
place exists; the home rows `~/.config/sops/age` and `~/.config/sops-nix/secrets` in the built-in home list;
`run_start.builtin_rows`; the `store-deny-read` finding for a row that resolves into the store, one finding per row;
tests in `builtin_system_test.go`). Run on NixOS 26.11 in a guest at all three tiers with the real sops-nix module and three
secrets: `/run/secrets`, the generation folders and the agenix and sops-nix places were refused, a new generation made by
a real `nixos-rebuild switch` during a run was refused too, a place made as root during a run was refused in that run by the
run's snapshot, and the next run listed it in `builtin_rows`. `/run/credentials/<unit>` stays open.

## D8. No new preset revision

Measured under `tego/no-secrets`: locale, curses, TLS in curl, Python and git, `xdg-open` and `man` all work without
`LOCALE_ARCHIVE`, `TERMINFO_DIRS`, the certificate variables and `XDG_DATA_DIRS`. Only `NIX_PATH` is missed, and only by
Nix's own commands, which a contract has to allow on purpose anyway (D4); the NixOS page names the one line.

**Built**: the page names the one line (`env: {pass: ["NIX_PATH"]}`).

## D9. The guide installs agents the NixOS way on NixOS

The vendor's installer for Claude Code gives a program NixOS cannot start without `nix-ld` (measured: it stops on the
stub loader, and works with `programs.nix-ld.enable = true;`). On NixOS the guide names the package (`claude-code`,
`codex` in nixpkgs, both found by the guide and started under the contract it writes at the no-root tier) and the
one-line ways to get it.

**Built** (`internal/cli/setup_guide_search.go`, `notFoundNotes`; test `TestNotFoundNotesNameTheFoldersAndTheNixOSWays`): the guide
and the install step name the folders searched and the two NixOS ways. Run on NixOS: the vendor's installer finished with
`programs.nix-ld.enable = true;` and `claude --version` ran under the contract. Not built: the guide does not install an agent
through Nix itself; it names the ways.

## D10. Delivery

The installer works on NixOS and says the NixOS line for `PATH`. Beside it the tree carries `flake.nix`: the two
programs built from source exactly as a release builds them (`tego-control` first, its SHA-256 stamped into `tego`, no
stripping or patching afterwards), a NixOS module (`programs.tego.enable`, the package on `PATH`, the dashboard's user
unit, an agent's service that restarts on a switch, real files under `/etc/tego`), a home-manager module, and a check
that boots a NixOS test machine and runs the enforcement cases. A store-installed `tego` needs D5's hook condition; the
flake's check asserts the stamped hash of `tego-control` against the bytes installed; `tego update` refuses for a store
install and says what to do instead.

**Built**: the installer's `PATH` line; `flake.nix` and `nix/` (`package.nix`, `module.nix`, `hm-module.nix`, `test.nix`); the
check of the stamped hash (`scripts/check-control-pin.sh`); `tego update` and `tego uninstall` know a Nix-installed Tego
(`internal/platform/nixos/store.go`: `HowInstalled`, `UpdateLines`, `RemoveHow`) and give that install's own commands; two
guards, `nix/version` (`scripts/release.sh tag` refuses while it names another version) and `nix/go.sum.sha256` (the staleness
check of `scripts/regen.sh`). Run on NixOS: the module, the home-manager module and the check. Open: `aarch64-linux` is evaluated
and not built; no public CI job runs the flake's check.

## D11. Proof

A NixOS row joins every release proof beside Ubuntu, Debian and Fedora: install by the release's own line, the guide,
the enforcement cases, the root tiers, removal with nothing left, a system switch with Tego installed, an optimised
store, and the wrapped tools. A NixOS lane joins the kernel matrix. The flake's own check runs in that row.

**Built**: a NixOS row exists and passed on this tree, five lives (installer, flake, home-manager, an optimised store, an
update), 94 checks; it is run by hand before a release. Not built: the NixOS lane of the kernel matrix.

## D12. A stable way to name a store package's helper programs: `exec.allow: [package:<name>]`

A compiler started through its wrapper still starts helpers no wrapper names (D3): under a names-only list a C build
needed 4 store paths beside its names (unwrapped `gcc`, `cc1`, `collect2`, binutils' `ld`), Rust 3, Go 3,
each naming one build, which `tego rules learn` writes and must write again after an update.

Decided 2026-12-09 (a design and an adversarial review of that day; the review's nine conditions, binding, as final text): an `exec.allow` entry
`package:<name>` resolves `<name>` once, at the start of the run, on the run's `PATH` through D3's root-owned chain
(condition 1 of D3, unchanged) to a store file, and grants, as exact store-file rules, the programs of one toolchain package:

1. **Toolchains only, the ones measured in a real build.** The name's package must hold `nix-support/orig-cc` naming a gcc
   package, or `nix-support/orig-bintools` naming GNU binutils (then that package is the one granted), or hold
   `share/go/pkg/tool/` (Go), or the name's wrapper, followed by D3, must reach a target whose package holds
   `lib/rustlib/` (rustc: the name is then also in `exec.allow`); cargo needs none (D3 follows it). What the handed-off
   package is, is decided by an allow-list of its content (`handoffIs`): gcc holds the folder `libexec/gcc/` and the
   regular file `bin/gcc`; GNU binutils the regular files `bin/ld.bfd` and `bin/as`. Content, not the store directory's
   name: both are chosen by whoever wrote the package (root's configuration or a flake's author), but the content is what
   the entry grants, and those files are what gcc and GNU binutils are made of (clang's package has neither; LLVM's
   binutils have no `ld.bfd`). Anything else is a compile error `package-not-toolchain` saying what `package:` is for: no
   `package:git`, `python3`, `nodejs`, `perl`, `coreutils`, `busybox`, `nix`, and **clang is decided-not-built** (the
   code review of 2026-12-09: clang's unwrapped package holds `clang-repl`, and LLVM's `lli` where present, which run
   compiled code inside their own process with no program start for what they run). And whatever package passes, a
   program whose name is one of `clang-repl`, `lli`, `gdb`, `gdbgui`, `gdbserver`, `lldb`, `lldb-server`, `rust-gdb`,
   `rust-gdbgui`, `rust-lldb` (with a version suffix), by any name the file has, is never granted (`inProcessRunner`;
   rustc's three debugger launchers were found granted in a later run). Widening the table is a new ADR line with a measurement.
2. **Never a file another exec entry speaks for.** A file is not granted, and is listed as left out, when an `exec.deny` or
   `exec.ask` entry names any of its names (the name it was reached by, each link in its folder that resolves to it, each
   hard link there, its real name, each without a leading dot and a trailing `-wrapped`, compared by tool) or its command
   resolves to the file's inode, its names including every path the walk of the package's folders saw with the same device
   and inode (a second pass after the walk: `bin/a` and `libexec/x/b` are one file's two names); when any of its names is
   of a general-interpreter or multi-call kind (`wrapperKinds`, `busybox` and `toybox` by prefix) that
   `exec.allow` does not name; or when any of its names is the tool, or a `<tool>-*` name, of a tool a command pattern of
   `exec.allow`, or an `exec.deny` or `exec.ask` entry, names. The same any-name rule applies to D3 (D3 condition 2).
3. **The hand-off is a real store directory.** The `orig-*` file passes D3's `storeFile`, is at most 4 KiB, holds exactly one
   line (a trailing newline allowed) matching `/nix/store/<32 base-32 characters>-<name>` with nothing after it, naming a
   directory that `lstat` (no link followed) finds directly in `/nix/store`, owned by uid 0 with no group or other write bit,
   not the name's own package. One hop. Otherwise the entry grants nothing and warns `[package]` naming the file and why.
4. **Membership by real path.** A link in a helper folder is followed through root's chain, and the file it reaches is
   granted only when its real path lies beneath the granted package; the link's text is never judged.
5. **Folders.** `bin/`, `libexec/` (recursive) and `share/go/pkg/tool/` (recursive); no `sbin/`, no `lib/`. Measured
   (measured 2026-12-09 on NixOS 26.11): rustc's `lib/rustlib` holds `rust-objcopy` and proc-macro `.so` files, and the real
   Rust build needed `rustc`, a linker and `collect2` only, so `lib/rustlib` is not read; no `.so` file is
   granted anywhere (gcc's `liblto_plugin.so` has an execute bit). A script among the files is granted only when a rule
   already grants its `#!` interpreter (rustc's `rust-gdb`, `rust-gdbgui`, `rust-lldb` start `/bin/sh` of another build:
   left out unless that is granted), so no run stops at its start for a file this entry added.
6. **Exact-file rules only.** `ByName` false, `Derived.Level` `package`, never a name row; a file another rule already grants
   keeps that rule and its name.
7. **Limits at compile.** At most 512 programs and 8192 folder entries per entry (`package-too-large` naming the folder);
   the third tier's exec rows counted as the plane counts them, one per distinct path (two hard links are two rows) plus one
   per bare name, against 1024 where the run may land at a root tier; and the first tier's descriptors (exact paths,
   loaders, fs rules) against the open-file limit the run will hold (one under the hard limit, less the Landlock
   builder's reserve), each an error naming the count, both limits and how many to remove.
8. **Record.** `run_start.packages`: per entry the name, the file it resolved to, the package and how it was reached, the
   count of granted programs and the SHA-256 of their sorted paths (each followed by a newline), and the first 32 files
   left out with why; a left-out file whose name or reason the record cannot hold is counted, never listed, and an item
   that still cannot be written is counted in `packages_omitted`, so the field never stops the start line. `tego rules check` prints one note per entry (the package, the count and the first twelve names,
   what was left out); a start through it is recorded as `exec[package:<name>]`; the compiled table holds every path.
9. **Dev-shell warning.** In a folder a dev shell is made from (the working directory or a folder above it up to the
   repository's root that holds one of `flake.nix`, `flake.lock`, `shell.nix`, `default.nix`, `.envrc`, `devenv.nix`;
   every such folder when the launcher runs inside a Nix shell: `IN_NIX_SHELL`), every contract whose write or ask
   entries cover a place where one of them is or would be gets `dev-shell-writable`, with or without `package:`: the agent can create the
   `flake.nix` an `.envrc` saying `use flake` runs at the person's next prompt (the code review's finding of 2026-12-09;
   a missing `flake.lock` alone is not named, since it starts nothing).

Measured package sizes (NixOS 26.11): gcc-16.2.0 25 executable files (`bin` 18, `libexec` 7), binutils-2.46
18, go-1.27.4 10, rustc-1.99.1 `bin` 5 and `libexec` 1 (and `lib/rustlib` 19, not read), clang-21.1.8 35 (not covered); a contract naming
gcc, binutils, go, rustc and cargo comes to 80 rows (61 programs without the `.so` files); no set-id file, no capability, no
general interpreter by name in any of them. Per tier nothing new decides: each granted file is an exact rule, as D3's are.

**Built** (`pkg/spec/agent/compile_package.go`: `followPackages`, `handoffTarget`, `walkPackage`, `packageBudgets`,
`devShellWritable`; `compile_speaks.go`, the any-name rule; the entry form in `validate.go`; the record member in
`pkg/spec/record`; tests in `compile_package_test.go`, `TestRunStartPackages`, `TestPackagesAndRootOnlyOnRunStart`, the
readers' `TestViewsReadNixOSRunStartFields` and `TestDashboardReadsNixOSRunStartFields`, chain vector 159). Not yet run in a
guest; the NixOS page gives the three real builds rewritten. `tego rules learn` does not yet write `package:` (D15).

## D13. Name-service lookups through nscd: decided, it stays refused (built)

On NixOS glibc asks `nsncd` first (`/var/run/nscd/socket`). The socket is refused like every host socket, and the program falls
back to its own resolver, which the run admits; a fetch that works still records several refused connects to it, and a user or
a host that only an NSS module knows does not resolve inside a run.

**Decided (2026-12-09, after an adversarial review that signed it with one condition): the socket stays refused by default and
stays out of the admitted resolver class.** Admitting it would let every run reach, through a daemon outside the run, whatever
`/etc/nsswitch.conf` names (directory servers, multicast on the local network, systemd's machine and user databases), which compile
cannot judge and the record cannot show: a default whose reach depends on the machine's NSS configuration is the shape ADR 0070
removed for host sockets. A filter of read-type requests is a new binary-protocol parser in trusted code, on tier 1 behind a relay
the supervisor would have to put between the agent and the daemon, and it would filter the small part (classic nscd's cache) and not the real question,
which NSS sources a hosts request reaches. A new key is not needed: under a `net:` section the existing `unix:` entry is the switch.
The admission therefore exists already, and what is built makes it a named choice.

Built: (1) a refused connect to the socket carries its description in every contract shape, and SSSD's sockets
(`/var/lib/sss/pipes/nss`, `pam`, `ssh`, `sudo`, `autofs`) are named host sockets with one sentence each (`compile_hostsock.go`);
SSSD's user pipe is a routine lookup like nscd's (`internal/check/syslookup`). `tego rules learn` leaves the socket (and SSSD's user pipe) out of a learned contract and says why in a comment (`internal/check/learn`, `TestNameServiceSocketIsLeftOutAndSaysWhy`), as it does for the Nix daemon's. A link to the socket as the entry is the daemon by identity and gets the note with one more clause: programs connect to the socket's own path, which the link's text does not allow, so the entry should name that path (measured on NixOS 26.11 in December 2026). (2) A compile note (`name-service`,
`pkg/spec/agent/compile_nameservice.go`) on a `net.allow` or `net.ask` entry that reaches the socket, naming what the run can then
ask and the sources `/etc/nsswitch.conf` names for passwd, group, initgroups, hosts, services and netgroup, as of that compile
(read through the link NixOS makes it; when unreadable the note says so). (3) An entry beside `net.dns.mode: off` or `broker` is an
error (`contradiction`) where the socket exists on the machine and a warning where it does not: the two contradict. It is the one
trap: a contract that compiled before does not now, and the changelog says so. The entry is decided by identity, as D4's
daemon-socket finding is: its declared path, the place it resolves to, and the socket's device and inode, so a link, a bind mount or a
hard link of the socket is the same socket. Not built: the nsncd/nscd distinction (the peer's executable is another user's
process, unreadable), recording the request names, a key for a contract with no `net:` section (it adds a `net:` section).
Tests: `TestNameServiceEntryNamesWhatItReaches`, `TestNameServiceNoteReadsThroughALinkAndSaysWhenItCannotRead`,
`TestNameServiceSocketIsDecidedByIdentity`, `TestNameServiceBesideDNSOffOrBrokerIsAContradiction`, `TestSSSDSocketsAreNamedHostSockets`.

To measure later on NixOS (not run): with `services.avahi.nssmdns4` and a peer answering `<name>.local`, a default contract's
`getent hosts <peer>.local` is empty and a fetch of an allowed host works; with the entry added the note names the `hosts:` sources
and both lookups answer; with `net.dns.mode: off` the compile fails naming the entry; on classic nscd (`services.nscd.enableNsncd =
false`) a client's `GETFDHST` receives the cache's descriptor, the residual that the page says in words.

## D14. A preset for Nix dev shells: `tego/nix-dev-shell` (built; run on NixOS 26.11 on 2026-12-09)

Measured in a dev shell: a C build needs `PKG_CONFIG_PATH`, or `NIX_CFLAGS_COMPILE` with `NIX_LDFLAGS` and
`NIX_CC_WRAPPER_TARGET_HOST_<triple>`, and a temporary folder the contract lets the run write (the shell points `TMPDIR` and its
three siblings under `/tmp`); none of the 69 names a dev shell adds looks like a secret.

**Decided and built (2026-12-09; an adversarial review signed all 29 names and struck none on security grounds):** a fifth preset,
`tego/nix-dev-shell`, revision 1 (`pkg/spec/presets/v1/nix-dev-shell.yaml`, ADR 0068's amendment of that date), used beside
`tego/no-secrets`. It sets only `env.pass`: the 26 names a dev shell's compiler, linker and `pkg-config` wrappers and build tools read,
with one line of reason each in the file, and the three wrapper role names of the second system (`aarch64`), listed by name because
`env.pass` takes no pattern. It deliberately passes none of `TMPDIR`, `TMP`, `TEMP`, `TEMPDIR` (they point under `/tmp`; a preset sets
no `env.set` and no write entry, so the contract sets a temporary folder with `env.set` as an ABSOLUTE path, which Nix requires), none of the
shell's script texts and none of the derivation's attributes. The release freezes it (`released`). Not built: a per-run private temporary
folder (`fs.temp: run`, a separate record: it needs a decision on where the folder lives, a size-bounded tmpfs or a folder on disk
beside the ledger), the guide adding the preset when `IN_NIX_SHELL` is set.
Tests: `TestNixDevShellRevisionOne`, `TestNixDevShellLeavesTempNames`, `TestNixDevShellDisjointFromNoSecrets` (`pkg/spec/presets`),
`TestNixDevShellPresetComposesBesideNoSecrets`, `TestNixDevShellPresetAloneNeedsPath` (`internal/cli`), and the compose goldens.
To measure on NixOS: the dev shell of the earlier measurement (`gcc zlib pkg-config python3.withPackages nodejs`) under the contract
`extends: [tego/no-secrets, tego/nix-dev-shell]`, `fs.write [./out/, ./.tego/tmp/]`, `env.set TMPDIR`: a pkg-config build and
`gcc z2.c -lz` both exit 0 at Basic and Max; inside the run the environment holds the 25 and the present preset names and no `TMP`,
`TEMP`, `TEMPDIR` or `shellHook`; without the `env.set` line `gcc` stops on `/tmp`.

## D15. `tego rules learn` writes a name where a name reaches the very file (built; run on NixOS 26.11)

Measured: in a dev shell a learned contract held 11 entries, all store paths, which a compiler change makes stale (the proposal
failed at launch, exit 126, when the shell's compiler became `gcc14`).

**Decided (2026-12-09, after an adversarial review that signed it with four conditions) and built (2026-12-10, record revision
43):** the record gains `run_start.exec_path`, the PATH directories compile resolved the contract's bare names on, with
`exec_path_from` (`inherited` or `env.set`) and `exec_path_omitted` (a PATH past 128 directories or 4096 bytes in one is not
written, and says so); the launcher writes it from the compiled table, nothing is computed per exec. `tego rules learn` then
proposes, for each program the run started, the first of: the entry that admitted it in that run (`exec[N]`,
`exec[N].interpreter`, `exec[package:N]`); a bare name that resolves, on the absolute directories of the recorded PATH (an empty
or relative one is never searched), to the very file started (`agent.ResolveExecName`, the same search compile makes; same device
and inode); the kind name a store wrapper's interpreter needs (`agent.ExecKind`; D3 condition 3), as an item of its own that
says it is wider than the one file the run used; a `package:<name>` entry for a proposed name's toolchain helpers, only where
the compile accepts it and with the number of files it grants beyond those the run used (D12 condition 1); a root profile path;
and the store path last, with the `store-path` warning's words. **Learn then compiles its own proposal** (the CLI's
`learnExecAdmission`: the entries on the recorded PATH, offline, as `tego run` will) and adds back, by its path, any program the
compile does not admit, so a learned contract admits what the run did. A record without the PATH (below revision 43, a run with
none, or an omitted one) keeps the paths and the exec section says names could not be checked; a compile that fails does the same.
The conditions: (1) the stored record holds the PATH, and every surface that gives the stored record itself
gives it unedited: `tego events --json` and `--raw`, the CI bundle's copied `run/events.jsonl`, the dashboard's JSONL download and its
"exactly as written" panel; every summary leaves it out: the receipt, the event table, learn's proposal, the dashboard's rendered pages
and fields, and the bundle's display copy `run_start.json` (`action/scripts/collect.sh`, checked by `handoff.py`). The bundle as a whole
therefore holds the PATH, in its copy of the ledger, which cannot lose it without breaking the chain. (2) A kind name is its own item,
with its note. (3) A `package:` entry is proposed only where the compile accepts it, with its extra-file count. (4) A name found
through a place its user owns (`~/.nix-profile`) says so in its note, since that user, and so the agent, can change where it leads.
**What a name admits (review of 2026-12-10, read from the code, not run on a kernel):** the rule for learn is that a proposal admits
at most what ran or says exactly where it is wider. A bare `exec.allow` name is a by-name row at the third tier, but the Landlock
ruleset every tier installs handles EXECUTE and grants it only per exec entry (the inode of each file the name finds on the PATH, its
loader, a directory entry), and a write entry grants no EXECUTE while exec is restricted: a file of that name the run writes under
`fs.write` cannot start at Basic, Plus or Max (at Plus there is no by-name match at all); the plane's by-name row alone would admit
it, and the column is the plane intersected with Landlock. So learn keeps names, and every name note (the entry the run's rule named,
a name the PATH reached, the kind name) says it binds to the files the PATH finds for it each time a run starts, which can be more than
the one file the run started, which layer bounds it, and the cure: write the path. A name is never written when the recorded PATH
reaches it through an empty or relative element (that element is the project folder), and a name whose own program the compile does not
admit is dropped.
**Measured on NixOS 26.11, 2026-12-10, before the changes below:** learn wrote a name for a program a shell or another program started when that name reached the file that ran (`bash -c 'gh --version'` learned `bash` with the wider note and `gh`, no store path); for a directly started wrapper (`tego watch -- gh --version`) it wrote the wrapped file's store path and no name; for a name shadowed by a script in a folder the user owns it wrote paths; a learned file ran in each of these cases. Two limits: no names for a directly started wrapper, and a contract learned from a build in a Nix dev shell did not grant the shell's temporary folder, so the build failed in gcc.
**Changed after that, and measured on NixOS 26.11, 2026-12-10:** (1) The compile follows a wrapper only beside a name of its interpreter's kind, so the command's own name alone admitted nothing and learn never tried it; it now tries the command's name together with the kinds of the interpreters its wrapper's `#!` line names, and keeps the pair only when the name adds a file the kinds alone do not admit. `tego watch -- gh --version` now learns `bash` (the kind entry, with the note "wider than the one file the run used") and `gh` with its wrapper note, no store path, and the learned file ran with exit 0 at all three tiers; through `bash -c` the same. (2) A program written by its path because its own name reaches another file on the recorded PATH (a script named `gcc` in a folder you own, first on the PATH) says so in its note, on a store path and on a root profile path alike: a name `gcc` would admit that script, and not the programs that ran. That case keeps paths, and the learned file ran. (3) A write outside the workspace in a folder every user can write (`/tmp`, `/var/tmp`, `/dev/shm`) is still never an entry; for a folder named as one session's own its "observed, not allowed" line says what to add and where (make `./.tego/tmp/`, add it to `fs.write`, add `env: {set: {TMPDIR: "${TEGO_PROJECT_DIR}/.tego/tmp"}}`). A name is a session's own when it begins `nix-shell` or `nix-build`, or ends after its last dot, dash or underscore in a random part of mktemp's kind: six or more letters and digits holding a digit, or an upper-case letter after the first beside a lower-case one (`nix-shell.jwKfXm`, `tmp.Xy3kQ9aB`; not `codex-daemon-1000`, `newroot`, `pytest-of-tego`). The record holds the folder the run wrote in and no environment's names, so learn cannot say which variable named it: the line says "if a program chose this folder as its temporary folder". On the guest the dev shell's folder was `/tmp/nix-shell.jwKfXm/`, which the first patterns missed, so the line was not printed there: the run applied the recipe by hand, and with it the build compiled, linked and ended with the right closing line. The line is printed for that name since a later change, shown by a unit test with the guest's name and not yet seen on a guest. The tests build the store chain with the real `Compile` over a store folder of their own (`agent.SetWrapperSeamsForTest` and `learn.SetLstatForTest`, tegotesthooks; the fixture stands in root's ownership for the tree, since a test cannot make root's files, and holds the two bash files a NixOS machine has, the interactive bash the profile leads to and the plain bash the wrappers' `#!` lines name), and assert the notes as printed, the learned command, and that the compiled proposal admits every start of the run: `TestLearnWritesNamesForADirectlyStartedWrapper`, `TestLearnWritesNamesForAWrapperStartedThroughAShell`, `TestLearnKeepsPathsForAShadowedNameAndSaysWhy` (`internal/cli/learn_wrapper_testhook_test.go`), `TestWritesInASharedTempFolderAreNotAllowedAndTheRunGetsItsOwn`, `TestSessionNameRule`, `TestWritesInTheGuestsDevShellFolderGetTheirOwnFolder`, `TestLearnedFileOfADevShellBuildCompilesWithItsOwnTemporaryFolder`.
Why the direct case differs from the unit fixtures: the real compile admits the command's own wrapper and its interpreter through the
run's command, so only the wrapped file is left unadmitted and learn's check adds it back by path; the fixtures of
`internal/check/learn` model the compile and did not see it. The cause of the earlier empty list was a wrapper's same-argv re-exec read
as one PATH search; a chain is now a search only when every attempt has one file name. A file the run wrote and then started is left
out of exec.allow with a sentence, and the closing line of a run that ends 126 on it says a run under rules cannot start a file it wrote.
Tests: `TestLearnWritesANameThatReachesTheFile`, `TestLearnUsesTheEntryRuleUnderAContract`, `TestLearnKeepsThePathWhenTheNameIsShadowed`,
`TestLearnAddsTheKindAWrapperNeeds`, `TestLearnWritesPackageForHelpers`, `TestLearnSelfCheckAddsBackUnadmitted`,
`TestLearnOldLedgerKeepsPaths`, `TestLearnSaysWhenANameLeadsThroughAPlaceYouOwn` (`internal/check/learn`),
`TestLearnWritesNamesWhereANameReachesTheFile`, `TestNoCommandPrintsARunsPath` (`internal/cli`), `TestRunStartNamesThePathNamesWereResolvedOn`
(`internal/runtime`), `TestRunStartResolversAndExecPath` (`pkg/spec/record`). Not built: rewriting an existing contract's paths;
names from a ledger before revision 43. (Amended 2026-12-10: the dashboard's "Make a contract from this run" and its Least privilege tab write the same proposal as the command, checked by the same compile, `learn.CompiledAdmission`.) To rerun on NixOS: `tego watch -- gh --version` then `tego rules learn` (`bash` and `gh`, no store path) and `tego run` of the learned file; `tego watch -- bash -c 'gh --version'`; a `gcc` script in `~/shadow` first on the PATH, `tego watch -- gcc --version` (paths, each saying the name `gcc` reaches the script); the C build in `nix develop` (names, and the line for `/tmp/nix-shell.XXXXXX/` with the advice, which is the one thing not yet seen printed).

## D16. A NixOS test machine's overlay store

Measured: the default writable store of a `nixosTest` machine is an overlay (lower layer virtiofs at
`/nix/.ro-store`, upper a tmpfs) whose options name its layers as the first stage saw them (`lowerdir=/sysroot/nix/.ro-store`),
which this namespace does not show. The own-files check (R10, `layerClosure`) maps that absent spelling through every mount
whose root is `/` (`layerGuesses`), and one such row is systemd's credentials tmpfs for journald,
`/run/credentials/systemd-journald.service` (`root:root 0500`, parents `0755`): the guess beneath it gets `EACCES`, and every
run with a write entry ended 125 (`... cannot be examined (permission denied) ... [contradiction]`); a run with none exited 0.
`layerGuesses` keeps a guess only where the mount holding it is the row that made it, so the place is inside that tmpfs's own
file system, not a second mount of the lower layer; `EACCES` hides an `ENOENT`.

Decided (adversarial review, conditions A to H, all binding): such a place is a stated limit, not a refusal, when ALL hold, and
every other case refuses exactly as before:

- A. It is a guess (`layerGuesses`, carried through the closure as the row it was mapped through), never a layer the
  options name, a backing source, or a place `Aliases` or `Beneath` gave.
- B. The guess's own row is `tmpfs` or `ramfs` by the mount table, and no other row has its point strictly beneath D, the
  folder only root can search (a row there could be a real mount of a layer).
- C. Walking `/` to D with `lstat`, every component is a folder (no link at all: narrower than the review, which allowed a
  root-owned link) owned by uid 0 with no group or other write bit, on a local disk or memory file system by its statfs magic
  (ext4, xfs, btrfs, zfs, bcachefs, f2fs, tmpfs, ramfs: narrower than "not FUSE or a network file system"), and held by a row
  the table does not type `fuse*`.
- D. D is owned by uid 0 with `mode & 0o011 == 0` (no group or other search, and no ACL entry can grant one: named entries are
  masked by the group class), the walk's first `EACCES` is at D's child, and compile's euid is not 0.
- E. Tego runs in the initial user namespace.
- F. The agent cannot be root (`agentMayBeRoot`: no root launcher without a sudo user, no `setuid: true`), and the launcher's
  permitted, effective and ambient capability sets hold none of `CAP_DAC_OVERRIDE`, `CAP_DAC_READ_SEARCH`, `CAP_FOWNER`,
  `CAP_SYS_ADMIN` (measured: every set zero inside a run at all three tiers, the bounding set full, NoNewPrivs 1).
- G. No write or ask entry, declared or the runtime's own (tego's runtime folder, which holds the run's `CODEX_HOME`), is at,
  over or inside D.
- H. One mount-table snapshot decides (the compile's own); `tego rules check` prints a note (`own-root-only`) naming the place,
  D with its mode, and the row's point and type; the run's start line lists it in `run_start.root_only_places`.

Why it is safe: the kernel's permission check on D refuses every lookup beneath it to the agent (never uid 0, no capability)
at every tier before Landlock or the BPF LSM is asked; G keeps every grant off D, so even a later `chmod` by root opens no
grant there; the real other names of the lower layer stay in the closure when they can be examined, and the absent-layer
fallback (GAPS C65) still compares every storage mount a write entry reaches. The residual is C65's: another file system
instance showing the same bytes, reached by no mount row.

**Extended 2026-12-09 afternoon** (a stock test machine was measured still refused: tracefs, debugfs, bpf and
pstore, kernel file systems with a root 0700, 1700 or 0750 folder, and `/run/keys`, ramfs root:keys 0750, are guessed
places too; the adversarial review's ruling of that afternoon, binding, as final text):

- (1) **No guess through a kernel interface mount.** A guess lies inside the guessing mount's own file system, and none of
  the types of the tree's `KernelFilesystems` inventory with a mount type (tracefs, debugfs, bpf, pstore, proc, sysfs,
  securityfs, configfs, efivarfs, cgroup, cgroup2, mqueue, fusectl, devpts and the rest) holds another file system's
  regular files, for any user or for root, so `layerGuesses` makes no guess through such a row; the folder's mode is not
  consulted. Never for a memory type (tmpfs, ramfs, hugetlbfs, devtmpfs hold real pages), an overlay, FUSE, network or
  disk type. Only guesses: a layer the options name stays as before, and the check that the mount holding a guess is the
  one that made it stays. `tego rules check` prints one note naming the mounts no guess was made through. A write entry on
  such a mount is refused by R10's kernel-type rule (tested).
- (2) **Condition D, "the mode explains the refusal for THIS caller"** (`rootOnlyModeExplains`): D owned by root, the
  caller not root, no other-search bit, and either no group-search bit, or (only at the first tier, where the agent runs
  with the launcher's own credentials) D's group is none of the caller's four `Gid:` values and `Groups:` in
  `/proc/self/status`, read once with the capabilities; and no POSIX ACL on D (`system.posix_acl_access` answers ENODATA
  or EOPNOTSUPP; any other answer keeps the refusal; applied whatever the group bit, stricter than the ruling). C still
  forbids group or other write on D. The note and `root_only_places` carry D's gid when the group branch decided.
- **Condition I** (for the extension and for the D16 above): no other mount-table row shows the guessing row's file
  system (same device), unless no write or ask entry, declared or the runtime's, is at, over or inside that row's point. G
  keeps grants off D; I keeps them off every other path to the same file system (a bind of `/run/keys` into a writable
  project). One mount-table snapshot for all of it.
- B is one function (`rootOnlyRowType`), D another, each with its table test.

`virtualisation.writableStore = false;` stays the recommended setting for test machines; a machine with a second
logged-in or lingering user has `/run/user/<uid>` (tmpfs, 0700, that user's), which neither rule admits (measured: 125; D21 below
admits it).
A user who is in D's group needs no exception: the user can search D, the guessed place answers ENOENT and is absent like
any place that is not there (measured: exit 0). Measured on a stock test machine with nothing unmounted:
exit 0 at Basic on a plain and an optimised host, `root_only_places` the two credentials folders and `/run/keys` (gid 96),
the note naming twelve kernel mounts; an ACL, a bind of `/run/keys` into the write folder, a tmpfs under
`tracing/instances` and a write entry on `/sys/fs/bpf/` refused. A refusal by one of these conditions names its cause in
a clause (an access-control list is set on the folder; another mount shows the same file system and a write entry
reaches it).

**Built** (`pkg/spec/agent/compile_rootonly.go`: `rootOnlyGuessAt`, `rootOnlyWalk`, `rootOnlyModeExplains`,
`rootOnlyRowType`, `rootOnlyReached`, `rootOnlyOutcome`; `kernelInterfaceType` in `kernelfs.go`; tests
`TestKernelInterfaceTypesMakeNoGuess` on the 26 rows of that machine, `TestGuessUnderAGroupFolderTheCallerIsNotIn`,
`TestRootOnlyModeExplains`, `TestRootOnlyRowType`, `TestRootOnlyTwinRow`, `TestKernelTypeWriteEntryRefused`;
`compile_own.go`: `layerClosure`, `layerGuesses`; the record member in `pkg/spec/record`; tests
`TestGuessUnderRootOnlyMemoryMountIsAbsent` on the measured table, `TestGuessUnderRootOnlyRefusals` one case per condition,
`TestRunStartRootOnlyPlaces`; the existing mount-table and C65 tests pass unchanged). The pages say what works in a test
machine; `virtualisation.writableStore = false;` is no longer needed. Not yet run in a guest with this build.

## D17. The Rust core tools decided by name (built 2026-12-17; run in Ubuntu guests on 2026-12-20)

A current Ubuntu ships the Rust core tools (uutils) as one file of 115 hard links outside the Nix store, and Tego decides
such a file by the command's name (D5's amendment, case 3), so a deny of one of its names refuses that name and a start
arranged through a link whose text names it can pass; `tego rules check` warns on every deny or ask entry that names
one. How it is passed was measured on NixOS 26.11 in December 2026, with an earlier build that decided that file by name:
a start through a chain of links, `/dev/fd/3` started under a link's name, a script whose interpreter line names a link,
and a link flipped after the start was read each ran `rm` under `deny: [rm]` (uutils 0.13.0 reads the text of the link
its argv[0] path names). Deciding that file by name soundly would take Tego modelling exactly which names that program
reads, per version, and refusing every start whose choice it cannot predict: a start through a path the agent can
write, a start whose argv[0] and path name differ, a start through `/dev/fd` or `/proc`, a script whose interpreter line
names the file. Reading the whole file instead refuses every core tool on Ubuntu under a deny of one, which no
deny-list author keeps. Not built. To decide: whether that model is worth its upkeep against GNU's core tools, which
Tego already decides by name.

*2026-12-10.* A design and its adversarial review of 2026-12-10 found two starts that met no deny of a core tool, and
the narrow part is built. The matcher now reads (a) a start of the Rust core tools' file under a walked name that is
no tool of the build installed (Ubuntu 25.10's 0.2.2 links its file as `relpath`, which runs the tool its first
argument names; measured) also as that tool, with the rest as its arguments, guarded so the decision reads that
argument; and (b) a one-link file whose walked name ends `coreutils` as a multi-call image, so a prefixed name
(`uutils-rm` on NixOS's prefixed package, a one-link `uutils-coreutils`) is read as its tool. Any other one-link name
is a program of its own (`devutils.sh rm`, `toolbox rm`, `distrobox rm`); BusyBox and toybox keep their own rows.
Every exec of a run with command rules is decided by the supervisor at all three levels, and the plane only refuses
more (`landlock/filter.go` notifies execve and execveat whatever the plane decides, and the supervisor's fast handover
needs a run without command rules). At Plus with the plane and at Max the argument the decision read is pinned, and a
start whose argument changed after the decision is refused by the kernel. At Basic, and at Plus without the plane, it
is a copy (ADR 0048 R5): a refusal is exact, and a second thread can rewrite an argument after an admit, as for every
start. A deny or ask whose name leads to another file (GNU's) while a Rust core tools file holding that tool is
installed beside it: for Ubuntu's checked build, which runs only the walked link's tool, nothing more is read and one
note says the entries cover that file as their tool; for a build without that check, which can take its tool from a
link's text, the entry keeps that file's identity, so every start of it is read as the ruled tool (the whole-file
reading the store's Rust core tools get), and the note says so with its fix (deny nothing of that file, remove that
package, or allow the file whole). Compile's words follow the build: Ubuntu's build gets a note that says what the
entry covers and names no link's text, which that build refuses itself; a build without that check keeps the warning.
**Built** (`execmatch.Row.Argv1Names`, `multicallImage` in `multicall.go`; `readDispatcherKind`, `uutilsBeside`,
`keepIdentity` in `compile_execcommands.go`, read by `NewLiveCommands` too; tests `TestMulticallNameThatIsNoTool`,
`TestMulticallPrefixedOneLinkFile`, `TestD17ProbeLines`, `TestOneLinkUtilsProgramIsNoCoreTool`,
`TestRelpathPinsItsFirstArgument`, `TestRustCoreToolsWords`, `TestUnpatchedRustToolsBesideGNU`). Not yet run in a
guest. The full rule, deciding every start of the Rust core tools by the names it could run under, is designed and
reviewed but not built then (it is built below, 2026-12-17). Also open then: a start through an executable deleted by a package update
during the run; a copy of the file, the known limit for files the run may write, and a hard link of it where
`fs.protected_hardlinks` is 0; `exec -a` with a name that is no tool on a 0.2.x build without Ubuntu's check.

*2026-12-17 (the full rule; conditions 3 to 7 of the adversarial review of 2026-12-10).* A file compile recognises as the
Rust core tools (uutils' own markers, root's file in a folder root owns, no group or other write bit, one of two builds:
Ubuntu's, which exits unless the name a start chose is the name of the link the kernel walked, and one without that
check) is decided by its identity, the (dev, ino) the walk reached, and by every name a start could run under; it gets no
whole-file identity reading. The names a start could run under (candidates) are AT_EXECFN's last component and argv[0]
(the walked name when argv[0] is empty); for a `#!` interpreter that is the file, the script's pathname and the `#!` path;
for a loader's program, the exec's pathname and the program's argv[0]. Each candidate's file stem (Rust's `file_stem` of
`file_name`, written again in `programStem`) is *resolved*: it is a key of the build's table (`Row.Keys`, 118 names, the
keys of every build read) or a key after a prefix ending in an ASCII byte that is neither a letter nor a digit, the key
is one of the names root links the file under in its folder (L), and no longer key ends the stem: that tool, with argv[1:];
or it ends `utils` or `box`: the tool argv[1] names (the dispatcher row, `--coreutils-prog=`); or it is *unresolved*. A
start with an unresolved candidate is read as every ruled tool of the file, once with argv[1:] and once with argv[2:], so a
deny of `rm` refuses a link named `x`, `/dev/fd/3` under an argv[0] that picks no tool, `exec -a foo`, a script whose own name is no tool, `relpath`, and
a name with a Unicode letter before the key; the verdict is recorded under the entry that met it (`command_via`
`multicall`), with no new rule id and no new record field. The tools other than the ruled ones keep running (`exec.deny:
[rm]` leaves `ls`, `mkdir`, `cat` running on NixOS, which refused them before). A worded entry (`deny: ["rm -r"]`) reads
the same way: an unresolved start `./x -f v` is read as `rm -f v` and `rm v` and admitted, `./x -r t` is refused; on a
file read as a whole before, `ls -r t` is admitted now. *Ubuntu's build (amended 2026-12-20):* the rule does not rely on that build's own check that a start's name is the name
of the link it went through. A start of it is read as a start of the build without the check is, by every name it could
run under in the builds that ship, from each build's program-path order (0.2.2 reads argv[0], and the executable's name
when argv[0] is empty; 0.10.0, and 0.12.0 as Ubuntu's patch context shows it (its source is not kept), read AT_EXECFN, or
argv[0] when their last components are the same, when AT_EXECFN lies under `/proc/`, or when it opens as a script):
AT_EXECFN, argv[0] and the walked link's name, where an empty argv[0] picks no tool. AT_EXECFN is the kernel's spelling
(`Facts.Filename`, `execpin.FilenameOf`, which the pin holds too); a descriptor's own `/dev/fd/<n>` and a name under
`/proc/` are no names (amended 2026-12-20: no build takes a tool from them; 0.10.0 exits on `/dev/fd/<n>`, whose stem
is digits, and reads argv[0] under `/proc/`, 0.12.0 does the same or reads argv[0] for both (its source is not kept, and
`multicall.go`'s comment credits it with the `/dev/fd/` arm), and 0.13.0 and main read argv[0] for both), so a start by
descriptor or through `/proc/self/fd/<n>` is decided by argv[0] and the walked link; `/dev/fd/<n>/<path>`, an execveat
of a relative path, is read by its stem. For a `#!` interpreter that is the file, the `#!` path and the walked link's name
are read so, and the script's own pathname by 0.10.0's rule (every key the name ends with, no separator needed; a name
that ends with none makes 0.10.0 and 0.12.0 exit, and 0.2.2 does not read it): under `exec.deny: [rm]` a
`#!/usr/bin/env python3` script named `build.py` runs and one named `rm.py` is refused. That rule holds only for the
versions it was read from (amended 2026-12-20): compile reads the version from the file's own ELF package note
(`packageNoteVersion`; 25.10's and 26.04's files carry one), and only 0.2.2, 0.10.0 and 0.12.0 read a script's name by it
(`uutilsSuffixBuilds`); Ubuntu's build of any other version, or one with no note, reads the script's name by the full
rule, as 0.13.0 may read a link's text for a name that picks no tool, so `build.py` is refused there. A program a loader
runs is read by every name it could run under, the loader's pathname included. *The tools a file holds (amended
2026-12-20):* a file holds every key of the builds read, linked or not (Ubuntu's file holds `kill`, `hostname`, `more`,
`uptime` and `b3sum` with no link of their own); a deny or ask of such a key recognises the packaged file, through its
packaged folder or as `coreutils` on the run's PATH, also when the key's name leads to another program (procps' `kill`)
or to none, and a start under a name that is such a key picks no tool, so it is read as every ruled tool. The 2026-12-17 reading, which kept only the names equal to the walked link's where that check
was taken to be in force (the narrowing), is withdrawn, and with it the facts it read (a mount root, whether the run can
read `/proc/self/exe`). An image whose inode has no link left has no identity: known by a core tool's name and its deleted
link, it is read as a recognised file once any file was. *Gate by identity (condition 4):* a recognised file is read whatever its
walked name, link count or folder, never by the name; when `fs.protected_hardlinks` is 0 at the run's start, a start of
the inode under a walked name that root did not link in the file's folder (L) and that picks no dispatch is read as every
ruled tool. The sysctl is read once at the start and used; a run with command rules that recognised such a file records it
(`run_start.core_tools_protected_hardlinks`, an optional member of revision 43; any other run's
`run_start` is unchanged), so a reader of the record sees why a start was read as every ruled tool. A second member,
whether the launcher could read `/proc/self/exe`, was taken out of 43 on 2026-12-20 before any release wrote it: no rule
read it once the narrowing was withdrawn. *Not covered, stated (condition 6):* the rule covers starts of the packaged, root-owned file. A copy, a memfd copy
or a file the run may write is the other rule (R2, the copy residual: a copy named `x` on Ubuntu's build runs the tool
argv[1] names, measured 2026-12-10, and is read by name only); a hard link the agent makes where `fs.protected_hardlinks`
is 0 is read as every ruled tool unless its walked name is one root linked; `exec -a` and argv are copies at Basic and Plus
without the plane (R5). *What the guard does (2026-12-17, amended 2026-12-20):* every start of a recognised file that holds a ruled tool is
guarded, admitted or not, on either build and in every form (the file itself, a `#!` interpreter, a program a loader
runs); where the exec pin is held by the kernel (Plus with the decision plane, and Max) a guarded start whose tracer is a
task of a run (`tego_tracer_in_a_run`: the tracer's cgroup is one of the run set's, or the tracer cannot be read) and every
ptrace peer of its task are refused, so a tracer of the run cannot change the names a start runs under after the
decision; a tracer outside every run (a person's `strace -f tego run ...`) keeps the start, since no rule of a run reaches
it (amended 2026-12-20; the tracer cannot change during the exec, as attaching takes the exec's `cred_guard_mutex`, and
work started outside the run on the agent's behalf is GAPS C12's). At Basic and Plus without the plane the pin is best
effort and a tracer can still change them (the limit of every command rule, GAPS C31). What a program loses, on Ubuntu's
build under a deny or ask of one of its tools: a start under an argv[0] that picks no tool, or another tool than its link
(`exec -a`, an empty argv[0]), is refused when that name picks no tool or a ruled one; a `#!/usr/bin/env` script whose
own name ends with a ruled tool's name is refused (and every script whose name picks no tool, on a version of the build
not read); and at the pinned levels a start of any tool of that file traced by a program of the run is refused (`strace -f`
or a debugger that follows forks, inside the run). The keys of 0.10.0, 0.12.0 and main come from the Ubuntu packages' link
lists and the applet lists already read, not from their Cargo.toml (not read): a name outside the table picks no tool, so
a start under it is read as every ruled tool the table holds, while a deny of a tool outside the table reads nothing of
the file (a newer build's keys are added to the table before that build is claimed). Allow-by-tool for the Rust core tools is its own item (no design then; decided and built 2026-12-22 as D23, which changes the rest of this sentence); `exec.allow` still bounds
nothing past the file there, and a tool an allow entry constrains with words keeps the whole-file reading on the file.
**Built** (`pkg/policy/execmatch/uutils.go`: `UutilsFile`, `uutilsResolve`, `uutilsStartOf` (the names a start could run
under), `addUutils`, `addUutilsSuffix`; `execmatch.Row.Keys`, `rows.uutilsKeys`; `Facts.ImageDeleted`, `HardlinksProtected`;
`recogniseUutils`, `sameFileNames`, `uutilsBeside` in `compile_execcommands.go`; `hostfacts.go` in the supervisor; tests
`TestUutilsResolve`, `TestUutilsKeysHaveNoSeparator` and its failing twin, `TestUutilsUbuntuBuildIsReadByEveryName`,
`TestUutilsScriptsThroughEnv`, `TestUutilsRustCoreToolsOnNixOS`, `TestUutilsGateIsByIdentity`, `TestUutilsUnprotectedHardLinks`,
`TestUutilsUnlinkedOldCopy`, `TestUutilsLoaderRoute`, `TestUutilsEveryStartOfARuledFileIsGuarded`,
`TestUutilsAdmitImpliesNoRuledToolCouldRun` and its loader and `#!` twin, whose oracle reads each build without its own
check of the name (on a build without the check, Ubuntu's of a version read, and Ubuntu's of a version not read, under a
deny of rm and cat and under a deny of kill), `TestUutilsUnlinkedKeyIsHeld`, `TestUutilsStartByDescriptorOrUnderProc`,
`TestUutilsScriptNameRuleIsTiedToABuildRead`, `TestRustCoreToolsAreReadByTheirNames`,
`TestRustCoreToolsHoldToolsWithNoLinkOfTheirOwn`, `TestRustCoreToolsBuildIsReadFromThePackageNote`,
`TestPackageNoteVersion`, `TestExecCommandUutilsFacts`, `TestExecCommandUutilsByDescriptor`,
`TestExecPinGuardsEveryStartOfTheRustCoreTools`, `TestExecPinGuardsAScriptAndALoaderOfTheRustCoreTools`, and the BPF
source test `TestExecPinRefusesATracerOfARun`). *Run in guests 2026-12-20* on Ubuntu 25.10 (0.2.2) and 26.04 (0.10.0)
at Basic, Plus and Max under `exec.deny: [rm]`: every start form of the rows was refused with the tree kept, and `ls`, a
`#!/usr/bin/env python3` script and a shell's tools ran. Still owed in a guest: NixOS 26.11 with the no-prefix and the
prefixed package (the 200 tries at Basic and Max, the loader route; condition 7).

## D18. An allow of one core tool admits that tool only, where the core tools are one GNU file (built 2026-12-15)

Measured on NixOS 26.11 (coreutils 9.12) at Basic, Plus and Max with the build before this decision: under
`exec.allow: [bash, git, ls]` every core tool a child started ran (`rm`, `mkdir`, `dd`, `env`, `true`), each recorded
`allow exec[ls]`; on Debian the same contract refuses them, since there each tool is a file of its own and Landlock grants
EXECUTE per file. On NixOS, and on images built with `coreutils-single`, the core tools are one GNU file, so a grant of
one name was a grant of every program the file holds, and so was any other grant that reached it. Under `[bash, git]`
with a command whose first line is `#!/usr/bin/env node`, a child's `rm` was refused only because NixOS's `/usr/bin/env`
is another GNU file (`coreutils`, while the profile's tools are `coreutils-full`): the interpreter grant admitted that
other file whole, under any name a start gave it (read from the code: the floor admits by the walked inode and path,
`internal/runtime/supervisor/exec.go` `execGranted`; not run in a guest).

**Decided** (the design's option B with the nine conditions of its adversarial review, before the release that first
publishes NixOS support). This amends D5's "The allow side is unchanged" and, for GNU's file only, ADR 0048 (2)'s
exception that a tool an allow entry constrains with words reads every applet of a dispatcher file as that tool.

1. Every grant that reaches a GNU single-binary coreutils file (recognised by content, root's with its folder:
   `dispatcherFile`) names the program it starts the file as: an `exec.allow` entry's name, the command's, an MCP
   server's, a script's `#!` interpreter's (`env`), a wrapper-derived file's (the name the `#!` line or the wrapper's
   target spells), a `package:` folder's link name, the command `tego run` was given. Compile records, per file, the
   union of those names (`RuleTable.CoreFiles`); a grant named `coreutils`, or a directory entry holding the file, keeps
   it whole. Each GNU file is constrained by the grants that reach it, so two store paths of coreutils in one contract
   are two constraints.
2. Such a table has command rules (`ExecCommands.HasRules`), so the supervisor decides every exec, the run asks to be
   pinned (`ExecFactsDecided`), and the start line lists `exec.rules/argv` wherever no pin holds the facts;
   `exec.assurance: kernel` refuses those levels.
3. A start of a constrained file is admitted only when the program GNU runs, gnulib's `last_component` of argv[0]
   exactly (trailing slashes kept; `install` read as `ginstall`; nothing stripped), is one of its names. Every other
   start is refused `exec.args[<name>]`, list `unlisted`: a name GNU does not run as a tool (a leading `-`, `lt-`, a
   trailing `/`, an empty argv[0]) and every dispatch through argv[1] (`coreutils rm`, `--coreutils-prog[-shebang]=`),
   unless the file is whole. The decision reads argv[0] alone, so it does not depend on how GNU treats an unknown name.
4. The allow side of such a start reads that one program and no other reading (its requested name, its walked name
   `coreutils` with argv[1] as an applet, its identity); deny and ask entries keep every reading.
5. The file's identity guards every stage: the image, each `#!` stage (whose argv[0] is the `#!` path) and a dynamic
   loader's program (the argv[0] the loader gives it), so each such start is guarded, its argv[0] pinned at the pinned
   levels, and the task's memory closed to tracing there.
6. The constraint is keyed on the file compile stat'ed; a run whose exec grant holds a GNU file the table does not name
   (a system switch between the compile and the run's start) stops before the agent starts.
7. The words follow the start line, not the level names: the note says where the rule holds (where the start line
   does not list `exec.rules/argv`) and what a program of the run that can trace another, or rewrite its own arguments
   from a second thread, can do where it does; that `fs` decides what is changed, and that an allowed program can load
   its own code. A grant only a `#!` line made is named as that script's interpreter, not as an entry.
8. `tego rules learn` proposes each name the run started the file under and checks its proposal by that name; it never
   writes the file's path, which would admit every program it holds.
9. A start refused this way is named in the run's closing lines with what to add; `tego rules check`'s note, doctor's
   line and the changelog say the stricter meaning.

What holds at which level: at Plus with the decision plane and at Max (where the start line does not list
`exec.rules/argv`), the kernel holds each start of the file to the name that was decided and refuses tracing of a
guarded task, so only the granted names start. At Basic, and at Plus on the fanotify fallback, the decision is made on
the supervisor's copy of argv[0], as every command rule there: a refusal is exact, and a program of the run that can
trace another, or race a second thread, can still start any core tool from the file (ADR 0048 R5, and its table row on
tracing a guarded process). That is never looser than before, when no effort was needed.

One start is outside this at every level: a dynamic loader run directly (`ld.so <program>`) opens its program operand by
path after the decision, and the pin binds the loader's argv, not the operand's identity (ADR 0048 (7), GAPS C31). The
name rule is as strong there as that stated limit, and no stronger: a program started through the loader is decided as
granted, then the file the operand names when the loader opens it runs.

Stays a limit: BusyBox, toybox and the Rust core tools keep the whole-file rule and its note (BusyBox can run applets
inside an allowed shell's or launcher's own process; toybox and some uutils builds read a link's text). An allowed
interpreter or the agent's own runtime can still remove files as `fs` allows, and a start can load code of the
agent's into an allowed program (preload variables, a shell's loadable builtins); a dynamic loader's program operand is
not pinned (ADR 0048's loader residual). This rule decides which programs start, not what is changed.

**Built** (`pkg/policy/execmatch/applets.go`, `pkg/spec/agent/compile_corefiles.go`, the supervisor's
`heldCoreFiles`, `internal/check/learn`, the words in compile's note, doctor and the run's closing lines; tests
`TestAllowOfGNUFileIsByName`, `TestGNUFileAllowReadsOneName`, `TestGNUProgram`, `TestImplicitEnvGrantAdmitsOnlyEnv`,
`TestInterpreterGrantOfAnotherCoreFile`, `TestEveryGrantOfAGNUFileNamesItsProgram`, `TestTwoGNUFilesAreEachConstrained`,
`TestCommandRulesFollowFromAConstrainedGNUFile`, `TestConstrainedCoreFileDecidesEveryExec`,
`TestHeldCoreFileMustBeTheCompiledOne`, `TestCommandFactsCoreFile`, `TestCoreFileNoteSaysWhatStarts`,
`TestLearnProposesEachCoreToolByName`). Not yet run in a guest. Measured before it: NixOS's own wrappers (gcc's, cargo,
go, gh, npm, git) started no core tool at Basic in the guide's builds; the Rust build's one, `mkdir`, came from the
person's own command, which its contract lists.

## D19. A contract learned in a Nix dev shell runs in it with no hand step, and the rename refusal says what is true (built 2026-12-16)

D15 left a manual step: a dev shell points `TMPDIR`, `TMP`, `TEMP` and `TEMPDIR` at a new `/tmp/nix-shell.XXXXXX/` each session,
learn never writes an entry for a folder every user can write, and so a contract learned from a build in the shell failed at `gcc`
until a person made `./.tego/tmp/`, added it to `fs.write` and set the variable. **Decided** (the design's option B of
2026-12-15, with the six conditions of its adversarial review; the review wins where they differ):

1. **Learn** (`internal/check/learn`) gives the run `./.tego/tmp/` in `fs.write` and sets all four variables to
   `${TEGO_PROJECT_DIR}/.tego/tmp` in `env.set` when a write went to a session's folder under `/tmp`, `/var/tmp` or `/dev/shm`
   (`sessionName`), there is a workspace, the run's working directory is inside it, and neither is at or beneath one of those
   roots nor inside tego's own state folders. Otherwise it prints D15's line. The record does not say which variable a program
   read, so all four are set; `NIX_BUILD_TOP` is not (the preset says nothing in a run writes there). The env section has no
   `pass`, so env is as open as it was without a section, which the header says. The entry's note states the costs: the folder
   persists and grows, its files count toward the compile's 50000-entry scan for `.env` files (it reads `.tego/tmp`: nothing
   skips it), and a socket under it has 107 bytes of path. A learned contract carries no `env` of its source contract, so there
   is no author's choice to keep.
2. **The run makes the folder** (`landlock.builder.projectTemp`; the table marks the entry, `FSRule.ProjectTemp`, set by compile only
   for the exact path `<working directory>/.tego/tmp`). The working directory is opened by `beneath.Root` (no link on its path;
   `RuleTable.Workdir` is resolved at compile), `.tego` and `tmp` beneath it by `beneath.Walk`. A missing one is made by
   `mkdirWrite` (`mkdirAs`: the dropped uid and gid and no capabilities, or this process at Basic), mode 0700, never as root and
   then a chown. Each folder is checked on its descriptor: a directory, the agent's own (`.tego` may be root's), no write bit for
   group or others; anything else stops the run with a sentence naming the folder. The grant is then opened by path, as every
   write entry is, and refused unless its descriptor is the (device, inode) that was checked, so a link or a rename put at
   `.tego` or `tmp` after the check moves nothing. Nothing is made in a working directory its group or every user can write (a
   run from `/tmp`, a project folder with mode 775): for a folder of the person's own the sentence gives `install -d -m 700 .tego .tego/tmp`
   (mode 0700 under any umask; `mkdir -p` made 775 under umask 002, which the next run refuses, *amended 2026-12-16*), for a working directory in or
   beneath `/tmp`, `/var/tmp` or `/dev/shm` it gives no command; a sound folder that is there is used.
   A file system with no owners (vfat, exfat, NTFS, and FUSE where ntfs-3g or exfat-fuse mounts) is named in the refusal, for a missing `.tego` too. A folder the run made gets a `.gitignore` of `*`,
   written as the agent; a folder that was there does not. Compile accepts the missing `.tego` for this entry alone and refuses
   a `.tego` or `tmp` that is a link or a file.
3. **Not decided here:** `fs.temp: run` (D14's private temporary folder per run, outside the project), which is the answer for a
   project the author wants untouched.

Tests (each seen to fail without its condition): `TestProjectTempIsMadeAsTheAgentBothFolders`, `TestRootProjectTempIsTheDroppedUsers`,
`TestProjectTempKeepsItselfOutOfGit`, `TestProjectTempRefusesDotTegoLink`, `TestProjectTempRefusesTmpLink`,
`TestProjectTempRefusesAnotherUsersFolders`, `TestProjectTempRefusesWritableFolders`, `TestProjectTempRefusesASwapBeforeTheGrant`,
`TestProjectTempRefusesDotTegoSwappedBeforeTheGrant`, `TestProjectTempIsNotMadeInAWritableWorkingDirectory`,
`TestProjectTempRefusesAWorkingDirectoryThatIsALink`, `TestProjectFolderWhyNamesFileSystemsWithoutOwners`
(`internal/runtime/enforce/landlock`), `TestProjectTempCompilesWithoutDotTego`, `TestProjectTempExceptionIsExact`,
`TestProjectTempRefusesLinksAndFiles`, `TestNameMoveArmOf`, `TestCargoTargetNote` (`pkg/spec/agent`), `TestProjectTempMakesNothingWhereALinkWasPutAfterTheLook` (landlock), `TestIntegrationRunMakesItsTemporaryFolder` (`internal/cli`), `TestRunSummaryRenameLinesFollowTheArm` (`internal/cli`), `TestRefusedRenameWordsFollowTheArm` (learn), `TestDevShellRunGetsATemporaryFolderAndTheFourVariables`,
`TestNoTemporaryFolderWithoutAWorkspace`, `TestNoTemporaryFolderWhenTheWorkingDirectoryIsUnderASharedRoot`,
`TestNoTemporaryFolderOutsideTheWorkspace`, `TestNoTemporaryFolderInsideTegosStateDirectory`,
`TestNoProposalHoldsAnEntryUnderASharedRoot`, `TestTemporaryEntryIsNotWiderThanTheNeed` (`internal/check/learn`).

**Run on NixOS 26.11 on 2026-12-16** (kernel 6.18.66, Nix 2.35.6): in `nix develop`
(gcc, zlib, pkg-config, cargo), `tego watch -- make`, `tego rules learn` and the learned file run in the same shell with no edit
exited 0 at Basic, Plus and Max, `.tego` and `.tego/tmp` owned by the user (mode 700, not root, at Plus and Max too), `.tego/tmp/.gitignore` of `*`, and
`git status --porcelain` showed nothing from `.tego`. A project under `/tmp` got no entry; the learned file run from `/tmp` stopped with
the sentence. The attacks on the creation were each refused at the three levels (a link at `tmp` or `.tego`, a folder of another
account, mode 777 or 770, a working directory others can write, `/tmp` itself); a race that exchanged `.tego` with a link to a folder of
the user's 0.2 to 4 million times while 30 runs started granted the link's folder in no run. The first build of this change showed a
stray `tmp` in the user's own folder at Plus, because the mkdir followed a link put in the window after the look; the folder is now
made beneath the descriptor (`mkdirat`), and the victim stayed empty at all three levels. A vfat project is refused with the file
system named. Python's `multiprocessing.Manager` under the folder worked at a `TMPDIR` of 70 bytes and failed (`EOFError`) at 88, at all three levels.

**The words of the rename refusal** (ADR 0043 D5, no enforcement change; the review of Gap 1 signed option A with four conditions).
D5 refuses a directory rename when a name entry covers files beneath it where it is and would not where it goes, in three ways: it
takes a dependency-folder name, it passes beneath a dependency folder, it leaves the folders the rule covers (the run's working
directory and the contract's). The words say so: at Plus and Max (the plane, or the supervisor's best effort where there is none),
for a folder inside the project, naming the `.env` rule and the other name rules, with Basic's sentence (the rename is allowed; a
secret present at launch stays unreadable under its new name where held reads serve the run, GAPS A11; one made during the run
and moved there does not). Cargo makes `target` by renaming a new folder to it, so its first build is refused whenever `target/`
is missing, in the folder it builds from; there is no `CARGO_TARGET_DIR` advice, since a build tree can pass the 50000-entry
bound of the `.env` scan, which at Basic is the protection. The `reason` file's sentence for the agent (`pkg/spec/reason`) comes from a refusal that holds one place and no arm, so it names
all three as facts; a receipt's refusal holds both ends (`old -> new`) and the rule names the scope, so the closing line of
`tego run` and `tego rules learn` read the arm (`agent.NameMoveArmOf`, replaying D5's three tests in order: leaves the scope,
passes beneath a dependency folder, takes its name) and give each its own words: `mkdir -p target`, in the folder the build runs
from, and again whenever it is missing, only for the first. `tego compile` notes a `Cargo.toml` with no `target` at Plus and
Max (`cargo-target-missing`). Measured on NixOS 26.11 at Plus and Max (cargo 1.99.0, 2026-12-16): the first `cargo build` with no
`target` stops with "failed to create directory .../target: Permission denied" and the refused rename is in the record; after
`mkdir -p target` the build exits 0; after `cargo clean`, which removes `target/` ("Removed 22 files"), the next build is
refused again; in a workspace, building from a member's folder makes `target` at the workspace root, not beside the member.

## D20. A run's start says when a dev shell's names lead to other files than in the last run here (built 2026-12-16)

A Nix dev shell puts bare `/nix/store/<hash>-<package>/bin` folders first on `PATH`, and the project's `flake.nix` (or
`flake.lock`, `shell.nix`, `default.nix`, `.envrc`, `devenv.nix`) chooses which build each holds. A run that may write one of
them changes, for the person's next `nix develop` and so for the next run, which file an allowed bare name binds to; D3's
root-owned chain decides only whether a wrapper is followed, never which file the name found. Measured on NixOS 26.11 at
Basic, Plus and Max (2026-12-16): the edit is admitted at every level, the shell rebuilds without a question, and the next run
starts the other file with no line about it. Two designs and an adversarial review of both settled what to build.
**Decided: option A, as the review words it, and nothing that refuses or asks.**

1. **The start record carries the file each name was bound to** (`run_start.exec_bound`, with `exec_bound_omitted`; the
   member is added to revision 43, which no release had written then, so no revision number is used up; `spec/record/v1/README.md`).
   Only bare `exec.allow` names whose file lies in a `/nix/store` folder that `PATH` names directly as an absolute element
   are listed (`RuleTable.StoreBindings`), at most 64, sorted. The record keeps the files, so the comparison is between files
   Tego saw, not a `PATH` searched again later (a collected store folder would otherwise make a later folder's file look like
   the old one).
2. **At a run's start** (`internal/cli/runnames.go`, `internal/check/devnames`), when the table has such a name, the last run
   of the same contract file in the same working folder is found in the ledger (newest first, at most 400 runs read). If it
   bound the same name in a store folder to another file, one block is printed before the agent starts: the name, the old file
   and the new one with what the new file is, the runs that wrote one of the six files since (the newest 60 runs are read,
   and it says when older ones were not), or that no Tego run did, and what the comparison does not cover. Up to eight names
   are listed, then one line counts the rest (after `nix flake update`). When the last run's file is gone from the store the
   line says Tego cannot say whether the name changed; it does not search on for another file. Nothing is printed on a first
   run, with no name in a store folder, with no Nix store, when the last run's record has no such member (a ledger written
   before it), or when no name differs. A name found in a store folder in one run and elsewhere in the other is not compared.
3. **The words** never say approved, accepted, protected, pinned or detected and never read as "unchanged": the baseline is
   the last run here, not anything the person chose, and silence is stated to say nothing about the names it does not compare
   (a name the last run did not have, a name found in the person's own folders, the second run after a change, the contract,
   the data a program reads). It speaks after the person's shell has already run the project's code, and the run starts.
4. **The standing `[dev-shell-writable]` warning** gains the clause that the start line says when a name now leads to
   another program and says nothing about names found in the person's own folders.
5. Agents the NixOS module runs have a fixed `PATH` (`nix/module.nix`, `agentPath`) with no store folder, so they print no
   such block.

**Considered and not built: option B, a remembered record per folder that refuses a run, or asks at a terminal, when a
name leads to another file.** The review found that such a record is trusted on first use, so a name the record never held
(a package added to the shell that carries a `git`) starts with no question; that the folders the person owns
(`~/.nix-profile/bin`, `~/.local/bin`) are not compared, and the same edit can have the person's next shell fill them; that the
person's next shell runs the project's code (a `shellHook`) before any question can be asked, and that code can also rewrite the
person's contract at Plus and Max, where the contract is the person's file; and that a shell has several identities
(`devShells.default`, `.ci`, `nix shell`), so most questions would be about the person's own changes. It would need more than
a record: a decision about root-held contracts at Plus and Max. It is not built; a later design can still add a stored record
on the same `exec_bound` member.

**Run on NixOS 26.11 on 2026-12-16** (kernel 6.18.66, Nix 2.35.6; a release layout of that day's build) at Basic, Plus (`sudo -E`)
and Max (`sudo -E`), with a project whose dev shell held `jq` and twelve programs from a local path input, one contract of
fourteen names and one of `jq` alone: run 1 printed no block; the agent edited `flake.nix` and `flake.lock` (both admitted) and the
person re-entered `nix develop`; run 2 printed the block with the old and new `jq`, "now a shell script", and run 1 as the writer of
`flake.lock` and `flake.nix`; the person's own edit gave run 3 the block with "No run's record names a write to the files it is built from since then"; run 4, with nothing
changed, printed nothing; after the last run's `jq` package and its dependents were removed from the store (`nix store delete
--ignore-liveness`) run 5 said the file is no longer in the store and that Tego cannot say whether `jq` changed; after a real
`nix flake update` of the input the twelve programs came from, run 6 listed eight names and "and 4 more names"; the `jq`-only
contract run outside a dev shell, before and after the person edited the flake, printed nothing. The first build of this change
printed the block as one line with a backslash and an `n` between its sentences, because the filter that makes a record's text safe
to print writes a newline as an escape; each line is now filtered on its own. A run written by the build before this change (no
`exec_bound`) and one written by this one were read by `tego events` (table and `--json`, which keeps the stored bytes), `tego
receipt`, `tego events --verify`, the closing summary and the dashboard's run page and line page (HTTP 200 for both, the new member
labelled, the old record without it). Not tried: a record of revision 42 in a guest (a unit test reads one), direnv, the module's agents.

Tests (each seen to fail without its point): `TestStoreBindings` (`pkg/spec/agent`), `TestRunStartExecBound`
(`pkg/spec/record`: refused below 43, validated, read from a line), `TestRunStartNamesTheFilesStoreFolderNamesBoundTo`
(`internal/runtime`), `TestFindPreviousIsTheNewestRunOfThisContractInThisFolder`, `TestFindPreviousReadsARunWrittenBeforeTheRecordHeldTheFiles`,
`TestCompare`, `TestKind`, `TestWritersNameTheRunThatWroteAShellFileSinceThePreviousRun`, `TestWritersReadOnlyTheNewestRuns`,
`TestNoticeWords`, `TestNoticeListsUpToTheBoundAndCountsTheRest` (`internal/check/devnames`), `TestNameNoticeSaysWhenAStoreNameLeadsElsewhere`,
`TestWriteNameNoticeReadsNoLedgerWithoutAStoreName` (`internal/cli`), `TestDevShellWritableWithoutPackage` (`pkg/spec/agent`, the
clause), and a reader of the start line with a new record and an old one: `TestViewsReadARunStartWithAndWithoutExecBound`
(`internal/check/viewtest`: verification, status, drift, measure, receipt, learn, `tego events`),
`TestTheRunPagesReadARunStartWithAndWithoutExecBound` (`internal/control/ledgerview`: the run, its line page and its receipt).

## D21. Another user's runtime folder is taken as out of reach (built and run on NixOS 26.11, 2026-12-17)

D16 left one case refused: a test machine with the default writable store and a second user who is logged in or lingers. The
guess for the overlay's lower layer then falls in `/run/user/<uid>` (a tmpfs of that user's, mode 0700), which neither of D16's
rules admits because its owner is not root. A test of a user service usually has both, so every run with a write entry ended
125 (measured). A design with two options and an adversarial review of it settled the case: option B, with the
review's four conditions, and option A's words for every case B does not admit. **Decided.**

What is admitted. A guessed place under a folder D owned by a user other than root is taken as absent, with D16's note and
record line, when D16's conditions A to I hold with these replacements:

- B1. D is the guessing row's own mount point (`D == m.point`), the row's root is `/`, its type is tmpfs or ramfs, and no other
  row has its point strictly beneath D (a row at D itself that hid the guessing row would hold the guess back, as for any covered place). So D is the top of a whole memory file system, never a folder a user made inside a
  shared one. In `rootOnlyWalk`, only D itself may be owned by another user (and never `/`); every folder above D keeps C
  (`/`, `/run`, `/run/user`: root's, no group or other write, a local or memory file system, no link).
- B2. D's owner is not 0, not the no-owner value, none of the launcher's four `Uid:` values in `/proc/self/status`, and not the
  uid the agent will run as, read where the launch reads it (`config.InvokingUID`, the same source as `agentMayBeRoot`);
  `mode & 0o077 == 0` (no group or other bit at all, narrower than D16's `0o011`); and no POSIX ACL. The mode, the owner and
  the ACL are read of one object: the ACL is asked by path without following a link, and the folder's device and
  inode, read again after the answer, must be the ones the walk lstat-ed.
- B3 to B4. E, F, G, H and I as in D16: the initial user namespace, an agent that cannot be root and a launcher with no
  capability that passes a folder's permission check, no write or ask entry at, over or inside D, one mount-table
  snapshot, and no other row of the same file system reached by a write or ask entry. Compile as root keeps the refusal.
- B5. The record: each `run_start.root_only_places` item gains the optional member `owner_uid` (absent when root owns D). It
  is added to record revision 43, which no release had written then, so no revision number is used up (`docs/VERSIONING.md` §2:
  an optional member, refused below 43, read exactly by `Event.ValidateAt`). A record and a CI receipt are shared, so the
  member puts another local user's uid in them; `spec/record/v1/README.md` says so. `tego rules check` prints a note that
  names the folder as another user's runtime folder and its uid.

What the safety rests on. D16 had two layers: the kernel's permission check on D, and G and I, which keep every write and ask
entry off D and off every other row of its file system, enforced by Landlock at every level and by the plane at Plus and Max.
For another user's folder the first layer is not Tego's to promise (the owner can change the folder's mode), so **for such a D,
G and I are the only layer**, and any feature that adds write or ask reach after compile must ask them again. Today none does
(a live block or lift only takes away from the contract or restores it; `tego grant` and the dashboard's grant add only
read, net or exec fence entries, since the fence has no write kind (`pkg/spec/agent/live.go`, ADR 0125 decision 2), and only at
Plus and Max (`LiveTierCheck`, same file), whose compile runs as root and never reaches this branch; an approval is for an
operation under a compiled ask scope; an alternate lies beneath a write entry or an ask scope). The table's own check is now explicit: `agent.RuleTable.AnotherUsersFolderAt`
and `AnotherUsersFolderReach` (`pkg/spec/agent/rootonly_reach.go`) are asked by the supervisor's policy check (a table with a write or
ask entry that reaches such a folder, or another row of its file system, is refused), by an ask scope's lookup (`fsAskRule`: a
place there is no ask scope) and by an alternate (`alternateRefusal`: no alternate, read or write, lies there). The reads
of that folder are its owner's business and not R10's.

Which compiles reach this branch. The run compiles in the process of `tego run`, as the user it was started by. At Plus and
Max that is `sudo "$(command -v tego)" run`, so compile's euid is 0, D16's condition D refuses the exception, and root's walk meets no
`EACCES` there (the guess is examined or absent): the branch is reached at Basic, and by `tego rules check`, the dashboard and
`tego setup`, which compile as the user for every tier they predict. No start at a root level compiles as the user first
(`internal/cli/run.go` compiles once, in that process). The guest row at Plus and Max therefore proves that nothing changed there.

Stays a limit, stated: (1) another file system instance showing the same bytes that no mount row names (C65's residual); (2) the
trust that a root-made `/run/user/<uid>` is a fresh tmpfs: logind mounts a new instance at login, which Tego cannot check, and a
root-made bind of an older one is a second row of that device and meets I; (3) availability: any local user who can add a mount
(a FUSE mount by `fusermount3` on a folder it owns) can make another user's write runs end 125 on such a machine, since a row
beneath D or a non-memory row refuses; this is an availability limit and no write route, and it held before this decision;
(4) a user's folder that is not a whole memory file system, or has a group or other bit or an ACL, keeps the 125; (5) the dashboard's note about such a folder is a prediction made as the dashboard's own user (the compiling process's uids), and the run compiles again as its own user.

Words for every case that stays refused (`anotherUsersRuntimeWords`): after the clause that names the cause (the owner is a uid
this launch holds, a group or other bit, a row beneath it, it is not the top of its file system, an ACL) the refusal says the
place lies in another user's runtime folder, what Tego needs of it, that this happens in a test machine whose store is writable
while another user is logged in or lingering, and the two cures (`virtualisation.writableStore = false;`, or end that user's
session and linger). When a write or ask entry reaches the folder, the cure named is to narrow that entry.

**Run on NixOS 26.11 on 2026-12-17** (a `runNixOSTest` machine inside a guest, the default writable store, `alice` (1000) who
starts the runs and `bob` (1001) with linger and a login on tty2, so `/run/user/1001` was a tmpfs of its own, mode 0700, owner 1001),
twice: at Basic a run with `fs.write: ["./work/"]` exited 0, `tego rules check` printed the note for `/run/user/1001` ("0700,
uid 1001's ... another user's runtime folder, the whole memory file system") beside those for the credentials folders and `/run/keys`,
and the run's start line held `owner_uid: 1001`; at Plus and Max (`sudo -E` from `alice`) the same run exited 0 and
`root_only_places` was empty (root's compile meets no refusal there). With a write entry `/run/user/` or an ask scope `/run/user/`, and
with a write entry `/run/user/1001/`, a run at Basic ended 125 and the refusal said `another user's runtime folder (/run/user/1001)
cannot be looked into by this user, so no write or ask entry may reach it: narrow the entry so it does not` (other errors of those
contracts, which also hold tego's own runtime folder, came with it); `/run/` ended 125 at all three levels for those other reasons first.
`chmod 0777 /run/user/1001` while a run was in progress, at Basic and at Plus, changed nothing the agent could do: its write there
was refused ("Permission denied") and the file was not made. Not tried: a machine whose second user is not lingering and has no
session, a run as `bob`, Ubuntu and Debian (no store overlay, so no guess: the unit suites cover them).

Tests (each seen to fail without its point; the refusal rows by removing the one condition each tests):
`TestGuessUnderAnotherUsersRuntimeFolder` (admitted at tmpfs and ramfs; a root-owned 0700 folder keeps D16's record; the refusal
rows: the owner is the caller, a saved uid, the agent's uid or the no-owner value; modes 0750, 0701, 0740, 0704; an ACL; a row
beneath it of a kernel type and of FUSE; the row shows part of a file system; not the row's mount point (a folder of the user's
in a shared tmpfs); the folder above it is the user's; `setuid: true`; a capability; compile as root; a nested user namespace; a
write entry over it; an ask entry inside it; a second row of its file system in a write folder),
`TestGuessUnderAnotherUsersRuntimeFolderRefusalsSayWhy`, `TestAnotherUsersRuntimeFolderIsNamed`, `TestRootOnlyWalkAnotherOwner`,
`TestParseLauncherCreds`, `TestPosixACLAsksTheFolderItWasGiven`, `TestAnotherUsersFolderReach` (`pkg/spec/agent`); `TestRootOnlyPlaceOwnerUID`, the fixtures `run-start-root-only-owner-uid` and
`root-only-places.owner-uid-*` (`pkg/spec/record`); `TestPackagesAndRootOnlyOnRunStart` (`internal/runtime`, the writer, and
a ledger below 43 leaves such a place out); the supervisor's re-ask of G and I: `TestPolicyRefusesAGrantThatReachesAnotherUsersFolder`,
`TestAnAskScopeIsNoScopeInAnotherUsersFolder`, `TestNoAlternateLiesInAnotherUsersFolder` (`internal/runtime/supervisor`).

## D22. The start block also says a name a dev shell now supplies or one that moved into your folders, and a run's closing lines say when it changed a dev shell's file (built 2026-12-17)

D20 compared only names that the last run bound in a store folder and this run binds in a store folder to another file. Two
moves it did not say, and one moment it did not use, are now said. **Decided: two additions to D20, both words, neither
asking nor refusing; the larger record that D20 considered is still not built.**

1. **The start record also carries where each other name was found** (`run_start.exec_bound_elsewhere`, with
   `exec_bound_elsewhere_omitted`; added to revision 43, which no release had written then, so no revision number is used up;
   `spec/record/v1/README.md`, in one commit). For each bare `exec.allow` name that the run bound outside a store folder of its
   `PATH`: the name and one of `system` (every directory and link on the way to the file is root's and none is writable by a
   group or others), `yours` (the first place on the way that is not so is owned by the user who started the run) or `other`
   (owned by someone else, or the way could not be examined); never a path. At most 64, sorted, no name also in `exec_bound`;
   refused below revision 43 and by the Go validator when malformed. The Rust verifier reads a `run_start` as members and needs no
   change. It is written by every run on a machine that has a `/nix/store`, in a dev shell or not, because the run that first
   enters a dev shell has to find the last run's answer there; a machine with no store writes none, so a run on such a machine is
   what it was.
2. **At a run's start** (`internal/cli/runnames.go`, `internal/check/devnames`) the ledger is read on a machine with a store for
   any contract that has a bare name (D20 read it only when a name lay in a store folder), and a last run that bound no name in a
   store folder is compared too. Besides D20's line, the block says a name that a store folder now supplies and the last run found
   elsewhere ("now chosen by your dev shell"), and a name now found in a folder of the user's own that the last run found in a dev
   shell's folder or in a place that was not the user's ("now found at <file>, in your own folders, which an install of yours or your
   shell can fill"); a name found in the user's folders in both runs is not compared, and no file in them is read. The block's last
   sentence names what is not compared: a file changed inside the user's folders, a change made before the last run, names past 64,
   variables that tell programs where to load code from.
3. **At a run's end** (`internal/check/devnames/shellfiles.go`, `internal/cli/runsummary.go`, the dashboard's Receipt page): the
   closing lines say, one line for each folder, which of the files a dev shell is made from the run changed ("changed": a removal
   or a rename counts), read from the receipt's own lists of files (no second count): `flake.nix`, `flake.lock`, `shell.nix`,
   `default.nix`, `.envrc`, `devenv.nix`, `devenv.yaml`, `devenv.lock`, `devshell.toml`, a `sources.json` in a `nix` or `npins` folder
   and a `*.nix` file under a folder that holds one of them. The command it names to read them (`git -C <folder> diff HEAD -- <files>`, and
   `git -C <folder> log -p -- <files>` for a commit the run made; the folder is quoted like the names, so they read the right files
   from any folder) still shows a change after the run staged or committed it. When the run's
   contract could write those files (`RuleTable.DevShellWritable`, set where `[dev-shell-writable]` fires) and its record cannot say
   what it changed (record off, allowed writes not recorded at the tier, a cut list, a record that lost events or cannot say whether
   it did, no summary), the line says it cannot say whether this run changed them instead of nothing; with a change listed and
   events lost it adds that there may be more. A name or folder with a control or bidirectional character is written as an escape,
   in the terminal and on the page alike. The dashboard takes a shell file at or above the run's working folder as the
   sign, since a record does not hold what the contract could write.
4. **The words** never say approved, accepted, protected, pinned or detected and never read as "unchanged"; the pages
   (`docs/user/nixos.md`, `docs/GAPS.md` C87) list what the lines do not see.

5. **A path entry makes one name mean the system's program.** `exec.allow: [/run/current-system/sw/bin/jq]` in place of `jq`:
   a stand-in that the dev shell puts first on `PATH` is another file, which no entry allows. Measured at Basic (below); the
   page and the `[dev-shell-writable]` fix say it.

**Run on NixOS 26.11 on 2026-12-17** (kernel 6.18.66, Nix 2.35.6; a release layout of that day's build) at Basic, Plus (`sudo -E`)
and Max (`sudo -E`), 92 checks, none failed: a run outside a dev shell wrote `exec_bound_elsewhere` for `bash` and `jq` (class
`system`), no path; the next run inside `nix develop` printed "now chosen by your dev shell" for both, "the last run here found it in
the system's folders"; the run after it printed nothing; a `jq` copied to `~/.local/bin` first on `PATH` printed "now found at
<file>, in your own folders" and recorded `yours`, and the same again printed nothing; a `devShells` switch printed the names that
changed. Closing lines: a redirect, a rename over `flake.lock`, a `git checkout`, a removal, a grandchild's write, `*.nix` and
`sources.json` files under the folder each printed the line for exactly those files; a staged and a committed change was shown
by `git diff HEAD` and `git log -p` where `git diff` showed nothing for the staged one; record off said it cannot say; a read-only
run printed nothing; the dashboard's Receipt page (Basic) showed the same sentence; a fresh home and a fresh clone with no terminal
printed it for a `flake.lock` write. Not seen: a file changed through another name than the one recorded. A path entry refused the stand-in `jq` at Basic. `shellHook` ran as the person on
`nix develop -c` and `nix-shell`, not on `nix shell`. Not tried: direnv (not in the image), Debian, a record of revision 42 in a
guest, the NixOS module's agents.

Tests (each seen to fail without its point): `TestRunStartExecBoundElsewhere` (`pkg/spec/record`), `TestFileClass` and
`TestElsewhereBindings` (`pkg/spec/agent`), `TestRunStartNamesElsewhereOutsideAShellOnAMachineWithAStore` and
`TestRunStartNamesNoElsewhereOnAMachineWithNoStore` (`internal/runtime`), `TestCompareWhere`, `TestNoticeWordsForTheNewKinds`,
`TestShellLines*` (`internal/check/devnames`), `TestNameNoticeSaysANameNowChosenByTheDevShellWhenTheLastRunBoundNoneThere`,
`TestNameNoticeSaysANameNowInYourFolderWhenThisRunBindsNoneInAStoreFolder`, `TestNameNoticeSaysASystemNameNowInYourFolder`,
`TestWriteNameNoticeReadsTheLedgerOnAMachineWithAStoreAndNeverWithout`, `TestClosingLines*` (`internal/cli`),
`TestTheRunPageShowsTheSameLineAsTheClosingLines` (`internal/control/web`).
`TestNameNoticeSaysANameNowInYourFolderWhenThisRunBindsNoneInAStoreFolder` was not seen to fail against either old early return: it
calls the comparison directly (`nameNotice`), so it holds the comparison of a name found in a folder of the person's own, and the
start's gate for a run that binds none in a store folder is held by `TestWriteNameNoticeReadsTheLedgerOnAMachineWithAStoreAndNeverWithout`.

**After an independent review of the branch (2026-12-17), changed:** a run whose record lost events, or cannot say whether it
did, now gets the cannot-say line (and "there may be more" beside a listed change), in the closing lines and on the page
(`devnames.LostWhy`); the read-it commands name the folder (`git -C <folder> ...`); the start reads a store file's first bytes
only when, with its links followed, it is a regular file under `/nix/store`, opened without blocking and without following a
last link (a link that leaves the store, a FIFO or a device is "a file Tego could not read", and the file behind such a link is
not read); the block and the page say that the last run's start line is taken as it stands in the ledger folder, unverified,
and that a ledger it cannot read in a few seconds, or a last run past the newest 400, gives no block (which does not mean
nothing changed); the search names the runs from the folder names and opens at most the newest 400 (`ledger.RunRepository.IDs`;
it listed and read the first line of every run folder before); a count of left-out names with no list is valid for
`exec_bound` and `exec_bound_elsewhere` (a run whose every name held a control character wrote one, which `tego verify` and a
resume refused); an unusual character in a folder or file name is written as an escape in the terminal and on the page alike.
Not changed, and stated: a name that moved from the system's or a dev shell's folders into a folder others can write (a group's
or another user's) is not said (the pages list it; the line for it would be the "now found at" line for class `other`, left
out because it changes the block's kinds); the module's agents' journal line is expected from the code, not measured. What a
machine **with no store** reads: no ledger at a start, no `exec_bound_elsewhere` in the start line, and, at a run's end, only
the receipt's lists, plus `lstat` of `.git` and the dev-shell file names in the folders from the working folder up to the
repository root, and of `.envrc` in each reported folder, when a changed file is a `*.nix` or a `sources.json`; nothing when the
run changed none. The dashboard asks with `lstat` whether a shell file lies at or above a run's recorded folder only for a run
whose record cannot say. Tests: `TestLostWhy*`, `TestShellLinesSayTheyCannotSayWhenTheRecordLostEvents`,
`TestShellLinesCommandsNameTheFolderAndShowTheChangeFromAnyFolder` (a real git, from another folder, after a change, a `git add`
and a commit), `TestShellLinesWriteUnusualCharactersAsEscapesNotAsAnotherName`,
`TestShellLinesLookAtTheDiskOnlyWhenAFileOfTheShellChanged` (`internal/check/devnames`), `TestKindReadsOnlyARegularFileUnderTheStore`,
`TestFindPreviousReadsOnlyTheNewestRunsOfALargeLedger`, `TestRunRepositoryIDsNamesTheRunFoldersWithoutOpeningThem`,
`TestClosingLinesSayTheyCannotSayWhenTheRecordLostEvents` (`internal/cli`), `TestTheRunPageSaysItCannotSayWhenTheRecordLostEvents`
(`internal/control/web`), the "count with an empty list" cases of `TestRunStartExecBound` and `TestRunStartExecBoundElsewhere`
(`pkg/spec/record`), each seen to fail with its file as it was.

## D23. An allow of one core tool admits that tool only, where the core tools are one Rust file (built 2026-12-22; run in guests that day, plain starts only)

This is D18 carried to the Rust core tools (uutils: Ubuntu 25.10 and later, NixOS's `uutils-coreutils` packages). It
amends D17's "Allow-by-tool for the Rust core tools is its own item (no design)" and GAPS C63's open allow side.

**Old behaviour.** A grant of one name of that file (`exec.allow: [ls]`, the command, an MCP server's, a `#!`
interpreter's such as `/usr/bin/env`) admitted every start of the link that name leads to, whatever tool the start ran.
On NixOS's packages every tool's name leads to one link of the file, so under `[bash, ls]` a child's `mkdir`, `rm` and
`dd` ran, as with GNU's file before D18 (read from the code: the image floor admits by the walked inode and path; not
run in a guest). On Ubuntu each tool is a hard link of its own and the image floor refused another tool's link already
(SEMANTICS §4, GAPS C63 (a)); a start of a listed tool's link under another name was not decided by Tego.

**New behaviour.** A start of a recognised Rust core tools file that some grant reaches is admitted only when every name
the start could run under (D17's names, `uutilsStartOf`: AT_EXECFN's, argv[0]'s, on Ubuntu's build the walked link's; for
a `#!` interpreter the `#!` path and the script's own pathname; for a loader's program the loader's pathname and the
program's argv[0]) picks one and the same tool, and a grant named that tool. Every other start of that file is refused
`exec.args[<tool>]`, list `unlisted`, `command_via multicall`:

1. a name that picks no tool the file is linked as (a link of another name, an empty argv[0], a key the file holds with
   no link of its own), refused as `coreutils`;
2. a dispatch through argv[1] (`coreutils rm`, a name ending `utils` or `box`), refused as `coreutils`;
3. a tool that no grant named, refused as that tool (the first such, when the names pick several);
4. names that pick more than one tool, each of them granted, refused as `coreutils`: the words of one entry would
   otherwise admit the other;
5. where `fs.protected_hardlinks` is 0, a walked name root did not link in the file's folder; and an image known only by
   a core tool's name whose inode has no link left.

No part of the rule relies on a build's own check of the name: Ubuntu's build is read as the build without that check
is, with the walked link as one more name that must agree. A `#!` script whose interpreter is the file: on Ubuntu's
build of a version read (0.2.2, 0.10.0, 0.12.0; D17) the script's own name is no name when it ends with no core tool's
name, is refused when it ends `utils` or `box`, and else must end only with the interpreter's own tool, so a
`#!/usr/bin/env node` script named `build.js` starts and one named `rm.js` does not; on any other build the script's
name is a name like every other, so such a script is refused unless the contract lists `coreutils`.

A grant spelled `coreutils` (any name ending `utils` or `box`), or a directory entry that holds any link of the file,
keeps the file whole, as in D18. A grant name that picks no tool of the file (`relpath`, an author's own link, a tool of
a newer version) admits nothing and is warned at compile: the builds differ in what such a name runs, so no name can
bound it.

The allow side of an admitted start reads that one tool by its name and no other reading (D18's point 4), so a worded
entry (`allow: ["cat -n"]`) reads that tool's invocation alone. Deny and ask entries keep every reading and decide
first, under their own rule names. Every start whose image, `#!` interpreter or loader's program is such a file is
guarded, whatever its names.

**What holds at which level** is D18's, since this is a command rule like it: where the run's start line does not list
`exec.rules/argv` as best effort, the kernel holds a start to the facts that were decided, and a start of that file
that a program of the run traces is refused (D17's tracer rule; a tracer outside every run keeps it). Where the line
does list it (Basic, the fanotify fallback, a level whose pin could not be proven), the decision is made on the
supervisor's copy: a refusal is exact, and a program of the run that can trace another, rewrite its own arguments from
a second thread as it starts one, or change a link or file a start reads while it starts, can start any core tool from
that file. `exec.assurance: kernel` refuses those levels. That is never looser than before.

**Stated limits.**
- A copy of the file is a program of the run's own: it is decided by its name, as every copied program is, and can
  start any core tool (R2).
- A dynamic loader named in `exec.allow` and started directly opens its program by path after the decision (GAPS C31).
- A name the installed build links without a tool of that name runs the tool its name ends with (on Ubuntu 26.04 nine
  checksum names run `sum`); allowing such a name admits that tool.
- A version newer than those read is decided by the tool names Tego knows; a name it does not know admits nothing.
- These rules decide which programs start, not what they change.

**Reason.** An allow list means on Ubuntu what it means on Debian, and what D18 made it mean on NixOS: the names it
lists.

**What a user of an older contract must change.** On NixOS's packages a contract that ran `mkdir` only because it listed
`ls` lists `mkdir` now; the run's closing lines and `tego rules learn` name each tool to add. On Ubuntu a contract
changes if it started a listed tool's link under another name (`exec -a`, an empty argv[0], a link of its own under a
name that is no tool), listed a name that is no tool (`relpath`), or grants scripts that begin `#!/usr/bin/env` and
whose own names end with a core tool's: `install.sh`, `run_test.sh`, `update.sh` (`date`), `models.py` (`ls`), `vitest`
(`test`). That is the ordinary case of the script rule above, not a rare one: of 243 such scripts on the development
machine (this repository, its node and Python folders) 61 have such a name. Such a script starts through its
interpreter (`bash install.sh`), with a `#!` line that names the interpreter, or under another name; an entry for the
tool its name ends with does not start it, since its names then pick two tools. A contract that grants such scripts by
a folder entry and names `ls` but not `env` lists `env` now. To keep the old meaning, list `coreutils`.
A contract whose start line lists `exec.rules/argv` and that sets `exec.assurance: kernel` is refused there, as with
any command rule. On Ubuntu nearly every allow-list run now has a command rule: the supervisor decides every exec at
the levels with the decision plane too, an execute-only image is refused at Basic (ADR 0048 R13), and at the pinned
levels a program the run traces cannot start a core tool from that file.

**Built 2026-12-22, the rule** (`pkg/policy/execmatch`): the rule in the matcher (`IndexOptions.UutilsTools`, `uutilsAllowed`,
`uutilsRefusal`, the guard, the allow side's reading); tests `TestRustAllowAdmitsOnlyGrantedTools`,
`TestRustAllowAdmitImpliesGranted` and its loader and `#!` twin with the fuzz targets `FuzzRustAllowAdmitted` and
`FuzzRustAllowAdmittedForms`, whose oracle reads each build without its own check of the name,
`TestRustAllowOutsideTheRule`, `TestRustAllowScriptsAndLoaders`, `TestRustAllowGuardsEveryStart`,
`TestRustAllowWordsReadTheToolAlone`, `TestRustAllowNeverLoosensDeny`, each seen to fail with the rule changed.

**Built 2026-12-22, what compile and a run make of it** (`pkg/spec/agent/compile_corefiles.go`, `compile_multicall.go`;
the supervisor's `exec_corefiles.go`; `internal/policy/decide/execcommand.go`; `internal/check/learn`;
`internal/cli/runsummary_coretools.go`, `doctormulticall.go`):

1. `RuleTable.CoreFiles` holds the Rust file beside GNU's (`CoreFile.Kind`), with the tools its grants named. Each grant
   name is read as a start under it is (`execmatch.UutilsGrantOf`): a tool (`uutils-ls` is `ls`), the whole file
   (`coreutils`, a name ending `utils` or `box`), or unknown (`CoreFile.Unknown`), which admits nothing and gets a
   warning. A file is recognised by content and by being root's, as for D17; in the Nix store only under a name ending
   `coreutils`, so an optimised store's two-link files are not each read.
2. A directory entry keeps the file whole when the file lies beneath it, or when its own folder holds a hard link of the
   file (Ubuntu links it as `/usr/bin/coreutils` too, outside the folder of the tools' names). A folder that holds only
   symlinks to the file does not: a directory entry grants what lies beneath it.
3. Such a table has command rules, as in D18's point 2. A worded entry for one tool gets no whole-file identity reading
   on a file held to its tools.
4. A run whose exec grants hold a Rust core tools file the table did not read (a package update between the compile
   and the start) stops before the agent starts, as for GNU's file (D18's point 6); an admitted start is named by the
   entry of the tool it ran.
5. `compile --test` and `compile --exec` decide a start of that file by the file's identity, through whichever hard link
   the row's entry leads to (`CoreFile.OtherPaths`), and by the names as the row spells them (`Action.Spelled`), since on
   NixOS every name leads to a file called `coreutils`. A row whose `#!` interpreter is that file, GNU's or the Rust one,
   gives the identity and the walked name to that stage and never to the script (`RuleTable.CoreStage`). Compile records
   on the rule of a granted script what its `#!` line runs there (`ExecRule.Script`, the chain's first stage), so the
   dashboard's fact for the script is the run's answer too; it reads no file a folder entry or a name alone reaches, and
   the fact for such a program is Unknown under this rule (`internal/policy/entryfact`).
6. `tego rules learn` proposes each tool a run started by that tool's name and never the file's path; a start whose
   name picks no tool is listed as left out. It asks the rules it proposes about each script the run started too: a
   script this rule refuses under its own name is no entry, whatever would grant it, and is listed with the refusal and
   what starts it (`RefusesCoreScript`). The run's closing lines name each tool refused for want of a grant and
   what to add, say of a start whose names picked no one tool only that, and never advise `coreutils`; a refusal that
   is a worded entry's gets no line. A `#!` script refused for its own name is told how to start, never to add the tool
   its name ends with (`TestRunSummarySaysWhyACoreScriptWasRefused`), and compile's note says which scripts are refused
   where the contract grants `env`. Doctor's `multicall` line and its JSON (`rust`) name the layout.

Tests: `TestEveryGrantOfARustFileNamesItsTool`, `TestRustFileWholeAndUnknown`,
`TestCommandRulesFollowFromAConstrainedRustFile`, `TestRustCoreNoteSaysWhatStarts`,
`TestRustCoreWordedAllowReadsTheToolAlone`, `TestHarnessHookKeepsTheRustFileHeld`, `TestIsCoreFile` (`pkg/spec/agent`);
`TestHeldCoreFileMustBeTheCompiledOne` for both kinds, `TestRustCoreFileStartIsNamedByItsEntry`,
`TestExecPinGuardsAConstrainedRustCoreTool`, `TestTheProductRecognisesEachKindOfCoreFile` (the supervisor);
`TestCommandFactsRustCoreFile` (`internal/policy/decide`); `TestLearnProposesEachRustToolByName`,
`TestRunSummarySaysWhyARustCoreToolWasRefused`, `TestDoctorMulticallRustFile` (`internal/cli`). For scripts, on Ubuntu's
layout and on NixOS's: `TestCompileRecordsAScriptOfAHeldRustFile` (`pkg/spec/agent`), `TestCommandFactsCoreFileScript`
(`internal/policy/decide`), `TestAScriptsFactIsTheRunsAnswer` (`internal/policy/entryfact`),
`TestCompileAnswersACoreToolScriptAsTheRunDoes`, `TestLearnListsAScriptTheCoreToolsRuleRefuses` (`internal/cli`).

7. The rules comparison orders a change of the tools a contract grants of such a file, GNU's or the Rust one (ADR 0156's
   amendment of 2026-12-22, `agentdiff.coresAtMost`): a tool added widens and is named, a tool taken away narrows; a file
   that turns from whole to held to names or back, or that only one table holds, stays Mixed. A program of its own added
   beside such a file widens: compile reads every bare entry's file as its tool where the name rule is a contract's
   only command rule, and the comparison leaves out a reading that no entry rules. Tests
   `TestCoreToolOrderingAgreesWithTheDecision`, `TestAProgramAddedBesideACoreFileIsWidened` (`pkg/spec/agent`) and the
   cases of `TestCommandRulesAreOrderedByWhatTheyDecide` (`pkg/spec/agentdiff`).

The live-block index holds only the blocks' deny entries and is asked beside the run's own, which holds the name rule,
so it needs no tools of the file. The baseline-conflict check of a worded allow entry against the machine baseline's
deny entries needs none either: its proofs that two entries cannot meet read the deny side alone. Where every name
leads to one link it reports such an entry whatever the baseline denies, as before D18
(`TestBaselineConflictsBesideACoreToolsFile`).

**Run in guests on 2026-12-22**, at Basic, Plus and Max, plain starts only (no tracer, no raced argument, no changed
link): Ubuntu 25.10 (rust-coreutils 0.2.2), Ubuntu 26.04 (0.10.0) and NixOS 26.11 (`uutils-coreutils-noprefix` 0.13.0,
and GNU's file for D18). The same answers at the three levels:

- under `[bash, ls, cat, env]`: `ls`, `cat`, `env ls` and a link of the agent's named `ls` started; `mkdir`, `rm`,
  `env rm`, `exec -a rm` and `exec -a zz` of `ls`'s file, links named `rm` and `x`, and `coreutils` itself were refused.
  On Ubuntu `exec -a ls` started too and `exec -a cat` was refused, though `cat` is granted (two tools). On Ubuntu 26.04
  `rm` is GNU's, a file of its own, so `mkdir` is the row there;
- with `coreutils` listed, `coreutils rm` (Ubuntu) and `rm` (NixOS) started; under `[ls, "cat -n"]`, `cat -n` started
  and `cat` did not;
- by descriptor (an `execveat` of an empty path), `rm`'s file was refused on Ubuntu under argv[0] `ls` and `rm`; `ls`'s
  file was admitted as `ls`, and 0.10.0 itself then exits, since it reads its tool from `/dev/fd/3`;
- on Ubuntu, with the dynamic loader granted, a start of `ls`'s file through it was refused, `--argv0 ls` or not, since
  the loader's own name picks no tool; and hard links of that file made by the user with `fs.protected_hardlinks` at 0,
  named `mkdir`, `x` and `ls`, were refused, as links no entry leads to;
- `#!/usr/bin/env` scripts named `build.py` and `deploy.sh` started on Ubuntu; `models.py`, `vitest`, `install.sh` and
  `myutils` did not, and `bash install.sh` did. On NixOS's Rust package a script through that package's `env` was
  refused whatever its name, and started with `coreutils` listed;
- `compile --test`'s six rows agreed with the runs, and `tego rules learn` proposed `ls`, `mkdir` and `env` by name;
- on a Debian 13 guest at Basic, as a user, nothing changed: no note, no command rule in the start line, and a script
  named `test.py` ran.

The release before D23 started `mkdir` under `[bash, ls, cat]` on NixOS's Rust package, and each of the scripts above on
Ubuntu 26.04. Every run with the rule listed `exec.rules/argv` as best effort at the three levels, so what the kernel
holds of such a start was not shown by these rows. The cost of the name rule was not separable from the noise of a
shared machine (1000 starts of `true` in the Ubuntu guests took 1.1 to 5.1 seconds with the file held to names and 1.2
to 3.9 seconds with it whole, three runs of each at each level but Basic on 26.04, which was not measured).

**Owed in a guest** (Ubuntu 25.10 and 26.04, at Basic, Plus and Max, with an allow list and no deny entry): a start
whose tracer is a program of the run and one whose tracer is outside it, a start whose own arguments or whose link
change while it starts, and, with doctor's exec pin cell as ADR 0048's amendment of 2026-12-23 has it, a run at Plus and
Max whose start line does not list `exec.rules/argv`, so that the kernel's hold of such a start is seen and not read
from the code. Until then what this decision says of the pinned levels rests on the rows of D17 and on unit tests.

## Consequences

- On any system, the built-in list now also refuses `/run/secrets` and the other absolute secret places of D7 wherever they
  exist (a run inside a container that read a Compose secret before is refused now); nothing else changes on a system
  without a `/nix/store`.
- Two refusals get an exemption that rests on root ownership, a local store mount and the initial user namespace, never
  on a sysctl. A second name a root process made of a file outside the store (a deduplication tool run over `/`) is not
  exempted.
- An `exec.allow` name on NixOS can grant a shell, a Python or a Node, but only where the contract already names one of
  that kind; the grant is that interpreter file, as the name the author wrote is.
- Two optional `run_start` members, `link_exemptions` and `derived_execs` (`spec/record/v1/README.md`): an older reader
  ignores them; every reader of this tree reads them (shared chain vector 157 holds the Go checks and the Rust verifier
  to a line that carries them).
- A contract written on another system works on NixOS when it names programs by name; one with `/usr/bin/...` paths does
  not, there as on any system that lacks the path. The NixOS page says so.
- Not decided here: reading configuration through store symlinks; `tego scan` of system units on NixOS; a graphical
  session; impermanence set-ups where the home folder or `~/.ssh` is a bind mount or a symlink; the remaining
  measurements (home-manager's sops-nix and agenix places, a root-tier run with a ramfs `/run/secrets.d`, systemd's
  varlink sockets).
