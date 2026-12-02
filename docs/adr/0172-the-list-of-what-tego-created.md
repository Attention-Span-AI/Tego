<!-- SPDX-License-Identifier: Apache-2.0 -->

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
to create, the `.tego` folder `tego init` made in a project, and whether linger was off when Tego was installed. A thing that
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
never touched and keeps its folder. A folder goes only when empty. A link is never followed out of the home. Linger is
turned back off only when it was off at install, by `loginctl --no-ask-password disable-linger`, which Tego runs without sudo;
when the system wants a password the last screen gives the `sudo` line and says linger stays. The list goes last, and only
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
