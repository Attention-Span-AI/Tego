<!-- SPDX-License-Identifier: AGPL-3.0-only -->

# ADR 0172: Tego keeps a list of what it created outside its own folders, and `tego uninstall --everything` takes exactly that back

Status: **accepted 2026-12-01**. The list, `tego uninstall --everything`, `tego update` and the installer's note are built and
proved in guests (Ubuntu 24.04, Debian 13, Fedora 44). Issue 62 of the public repository.

## Context

An audit of what Tego leaves on a machine after `tego uninstall` with yes to everything found the sample project `~/tego-sample`,
a copy of `~/.bashrc`, three empty folders and linger. All were documented and none harmful, but the machine was not as it was
before Tego. The cause is that nothing recorded what Tego itself had made: a removal that guesses (deleting `~/tego-sample`
because the name matches) can delete the person's work, and one that does not guess leaves things behind.

## Decision 1: Tego writes a line into a list at the moment it makes each thing

`~/.config/tego/created.json` (mode 600, version 1) names: the sample project (the folder when Tego made it, the folders and
files it made inside it, and the SHA-256 of each file it wrote), a copy of a start-up file (with its SHA-256), a folder it had
to create, the `.tego` folder Tego made in a project (`tego init`; since 2026-12-26 also the setup of an agent and a run, where
the folder was not there before), the Node.js folder `tego setup` fetched for an agent (kind `nodejs`,
since 2026-12-23: only `~/.local/share/tego/nodejs`, removed whole; ADR 0181, second amendment), and whether linger was off when
Tego was installed. A thing that
was already there is never listed: it is the person's. The list is written from the code that makes the thing
(`internal/cli/created.go`), best effort: a failure to write it never stops the work, and a thing missing from it is one a
later removal asks about instead of removing.

## Decision 2: the installer leaves a note, and `tego` adopts it

The installer runs before Tego exists and cannot write the list. It appends tab-separated lines to
`~/.local/bin/.tego-created` (the folders it made, the copy of a start-up file with its SHA-256, linger as found), only for the
default folder of an ordinary account. The first `tego` command that runs (`start`, `update`, `uninstall`) adopts the lines and
removes the note. Adoption trusts nothing: a path outside the home, one that is not clean, a digest that is not hex, or a line
of another shape is dropped, and the first reading of linger wins. The same checks run again when the list is used, so a
planted line cannot name something to remove.

## Decision 3: `--everything` removes only what the list names, and only while it is still as Tego left it

`tego uninstall --everything` (with `--yes` in a script) implies `--stop-agents` and `--delete-records` and adds one more group,
asked as a last question (default no) when `--everything` is not given. A file is removed only when its digest is the one
Tego wrote; a changed file is named and asked about again (default keep, and kept with `--yes`); a file Tego did not write is
never touched and keeps its folder. A folder goes only when empty. A link is never followed out of the home, but to the
place a thing had when Tego made it (`at` in the list, *added 2026-12-25*: a person may keep `~/.local/share` on another
disk); what lies anywhere else behind a link stays and is named. Linger is
turned back off only when Tego itself turned it on (an entry with `by: tego`, written when Tego changed the state from off to
on and read it at that moment), by `loginctl --no-ask-password disable-linger`, which Tego runs without sudo; when the
system wants a password the last screen gives the `sudo` line and says linger stays, and says "turn it off", not loginctl's own
"Could not enable linger". The installer's reading ("off" or "on" when Tego was installed) is a reading and proves nothing
about who turned linger on later (the guide only prints the line for the person to type): amended 2026-12-09 after a removal on
NixOS wanted to switch off a linger the person had before Tego. Found on: the removal says nothing about it. Found off, or no
record, and on now: it stays on, with one sentence naming the command. No code of Tego turns linger on today, so no list holds
`by` yet; an older list that holds only the reading is handled the same way. The list goes last, and only
when nothing it names is left. An install from before the list removes what it can show is its own (its backup-copy names,
the two systemd folders it emptied) and asks about the sample project and `~/.local/bin`, default keep.

## Decision 4: `tego update` runs the guide's line and adds nothing

`tego update` says which Tego is installed and where, shows the installer's own line, asks, and runs it. The installer keeps
every check (checksums, publisher, a trial run before it replaces anything). From a release candidate `tego update` runs
nothing without `--version`, and never shows the latest-release line: until the release that follows a candidate is out, that
address serves the OLDER release's own installer, and v0.1.3's installs over a newer Tego without asking. (The first form of
this decision gave a candidate the latest-release line and relied on the installer's question about an older release; only
installers from v0.2.0-rc.3 on ask it. Found in review on 2026-12-01, before the command shipped; the guest proof had served
the new installer at that address.) A `--version` older than the running Tego is asked for with a typed yes by `tego` itself,
for the same reason. Tego looks nothing up: it compares the two names it has. With no terminal it prints the line and exits 2
(a person must act); `--check` only reports.

## Decision 5: units that start Tego are skipped when the program is gone

The example units and the daily clean-up timer carry `ConditionPathExists` on `%h/.local/bin/tego`, so deleting the two
programs by hand leaves no unit that fails or restarts for ever.

## Consequences

- A removal that is complete is a claim the row can test: `row/run.sh` compares the machine after `--everything` and a reboot
  with the clean one, with no allow-list but the operating system's own noise.
- The list is a second place a mistake can be made; it is never trusted more than the files it names (digests, ownership, links).
- Not done: a unit file the person copied before this change has no condition; copying the example again gives it one.

## Amended 2026-12-23: an untouched sample goes with a plain uninstall

**Old behaviour.** The sample project belonged to the last group alone: `tego uninstall` kept it unless the person answered
yes to the last question or gave `--everything`, and the closing text did not name it.

**New behaviour.** A sample that is untouched is part of the removal itself, listed under "Tego will remove", and `--yes`
takes it. Untouched means all of: the list shows that Tego made the folder, every file Tego wrote there is as it wrote it,
nothing else is in it, and no agent left a file in `.tego/claude` or `.tego/pi`. Those last two folders hold an agent's
sessions, settings and a sign-in made inside a run, which are the person's to give up, so they take the last group as
before. A service of the person's that stays also keeps the sample, since it may work there. Any other sample stays as it
did, and the closing text now names it with the reason. `created.json` stays while it names something that stays, and the
closing text says so, as before.

Where an agent left files in the sample's `.tego/claude` or `.tego/pi` and Tego made that `.tego` folder, the closing
line that keeps the sample says that `--everything` deletes those two folders as well, unless `.tego` holds a file of
the person's, and the list that `--everything` shows names them. `--everything` removed them before too.

**What a person with a script changes.** `tego uninstall --yes` now removes an untouched sample. To keep it, put any file
of your own in it.

## Amended 2026-12-01 after review

The list is checked again when it is used, as Decision 2 says, and now in code: a file or folder name inside a sample entry
must be local to that entry's folder (relative, clean, no `..`); a project-state path must be clean, under the home after links
are followed, named `.tego`, and not Tego's own `~/.tego` compared on resolved paths; the list is read with a size cap. An entry
that fails is skipped and named on the last screen, never silently. When `~/.config/tego` is a symbolic link, `--delete-records`
removes the link only and says the folder it pointed to is left as it is. Decision 4 is tightened: `tego update` downloads the
script itself (curl and sh found by absolute path, relative `PATH` entries never used) and runs `sh -s` only on the whole script, so a
cut download says "Not updated" and changes nothing; an exported `TEGO_VERSION` with no `--version` stops it (the typed yes for an
older version cannot be skipped); the installer settings found in the environment are shown before the question and passed on
(`TEGO_TEST_*` and other `TEGO_` names are not), and `TEGO_PREFIX` is always the running program's folder.

## Amended 2026-12-25: a folder in which a feature keeps its data

A feature in a package of its own may keep data where the machine config says, which can be outside Tego's own folders and
outside the home. The kind `folder` does not fit it: that one goes only when it is empty, and only in the home. So such a
feature has a kind of its own, and tells `tego uninstall` with `cli.RegisterFeatureData` which paths in the folder are its own.

- The command that makes the folder writes the line. A folder under `~/.tego` is not listed, since it goes with the records.
  One that root made is not listed either: no account's removal may take it. The feature's note names it with the line that
  removes it as root. The command refuses root as before, removes nothing then, and prints that note too.
- The removal is a step of the last group, so it needs `--everything` or a yes to the last question. Without it the closing
  text names the folder and how to remove it.
- When the list is used, the path must be clean, the folder real and this account's, and the feature must know it as its own.
  Else the entry is named and nothing is touched. Only the paths that the feature names are removed, and the folder when it is
  empty then: a file that somebody put there stays, and is named.

A build without such a feature has no such kind and removes what it did before.
