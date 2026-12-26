# Rules from what a program did

`tego watch` records a program and refuses nothing. `tego rules learn` reads such a record and proposes rules that allow what
that one run did:

```sh
cd ~/myagent                             # the folder your agent works in
tego watch -- python3 agent.py           # records it; Ctrl-C keeps the record
tego rules learn <run> --save myagent    # tego watch ends with this command, the run filled in
tego run myagent
```

Read the proposal before you use it. It allows what that run did and nothing else, and a run you only watched may have done
something you would refuse. Keep it outside the folder the agent writes in: Tego refuses rules that their own agent could rewrite.

The whole form is
`tego rules learn <run> [--save <name> | --out <file>] [--allow-host <host>[:<port>]]... [--reads on|off] [--workspace <dir>]`.

| Option | What it does |
|---|---|
| `<run>` | The run's id, or its last characters, four or more, when they name one run. |
| `--save myagent` | Writes `~/.config/tego/agents/myagent.yaml`, where `tego run myagent` finds it, and never over a file already there. `--out` writes to a new file you name. With neither, the proposal is printed. |
| `--allow-host <host>` | Writes the host's name in place of its addresses (below). |
| `--reads off` | Rules that `--save` writes record each read they refuse, so it shows in the run's summary. Each opened file then takes about 17 µs more. This leaves it out. |
| `--workspace <dir>` | The folder under which writes may be allowed. Without it: the folder the run started in. |

**Host names.** The record holds the addresses a run connected to and no host names. One name often has several addresses, and a
program may pick another one next time, so a later run can be refused a connection this run made. Name the host the agent uses:

```sh
tego rules learn <run> --save myagent --allow-host example.com
```

Tego looks the name up now and writes `tcp://example.com:443` in place of each address of that name the run reached. A name
that covers none of them is refused, and nothing is written.

## The programs it allows

The rest of this page is about the programs it lists (`exec.allow`), the ports a server opened, and what it leaves out. The
proposal's comments hold one line each, and learn loads the file again before it hands it out: the rules it reads must be
the ones it lists, or nothing is written.

**By path, or by name.** A run recorded before record revision 43 holds no `PATH`, so every program the run started is written by its
path. From revision 43 the start line keeps the directories the contract's program names were resolved on, and learn writes a
program as a name (`gcc`, `gh`) where that name, searched on those directories, reaches the very file the run started. It then
compiles its own proposal and writes by path any program the compile does not admit. If the record holds no `PATH`, or the compile
fails, the exec section says that names could not be checked.

**What a name admits.** Read the note beside each name; it says this. A bare name binds to the files the `PATH` finds for it each
time a run starts, at every tier, and that can be more than the one file the run started (a second `gcc` later on the `PATH`). A file
of that name the agent writes cannot start: Landlock's execute grant, which every tier installs, is by file and bounds the third
tier's by-name rule too. To admit only the file the run started, write its path in place of the name. A name found through a place you
own (`~/.nix-profile`) says so: you, and so the agent, can change where it leads.

**Measured on NixOS 26.11, 2026-12-10.** A directly started wrapper (`tego watch -- gh --version`) and one started through a shell (`bash -c 'gh --version'`) learn `bash` (the kind entry, noted as wider than the one file the run used) and `gh`, with no store path, and the learned file ran at all three tiers. A name shadowed by a script in a folder you own, first on the `PATH`, learns paths, each saying that the name reaches the script (a name would admit the script, not the programs that ran), and the learned file ran. 

**A dev shell's temporary folder.** A write in a folder every user can write (`/tmp`) is never an entry. For a folder a shell or build made for one session (`/tmp/nix-shell.jwKfXm/` in a Nix dev shell) the proposal gives the run `./.tego/tmp/` in its place: that entry in `fs.write`, and `TMPDIR`, `TMP`, `TEMP` and `TEMPDIR` set to `${TEGO_PROJECT_DIR}/.tego/tmp` in `env.set` (the record holds the folder, not the variable that named it, so all four are set); the line for the shell's folder says so. The run makes `.tego/tmp` itself, as the user the agent runs as, and the learned file runs in the same shell with no step by hand (what the run checks, and what the folder costs: `docs/user/nixos-details.md`, "In a dev shell"). The entry is made only when the run's working directory is inside the workspace and neither lies at or beneath `/tmp`, `/var/tmp` or `/dev/shm`; with no workspace, or from such a folder, only the line is printed, with the advice to add the entry and the four variables by hand. **Measured on NixOS 26.11, 2026-12-16**, in `nix develop` (gcc, zlib, pkg-config, cargo): `tego watch -- make`, `tego rules learn` and the learned file run in the same shell with no edit exited 0 at Basic, Plus and Max, with `.tego` and `.tego/tmp` the user's own (mode 700) and nothing of them in `git status`; a project in `/tmp` got only the line, and the learned file of another project run from `/tmp` stopped with a sentence that gave the command `mkdir -p /tmp/.tego/tmp`; a later build (measured on NixOS 26.11 the same day) makes no folder in `/tmp` and says "run from a folder of your own", and for a project folder of your own with mode 775 it gives `install -d -m 700 <folder>/.tego <folder>/.tego/tmp`, after which the next run starts.

**A program the run built.** A program the run wrote itself and then started (`./hello` after a build) is not proposed: a run under rules
cannot start a file it wrote, and an entry for it fails to compile on a tree where it is not built; the proposal lists it as observed,
not allowed, with that reason, and a run that ends 126 on it says so: build it before the run, or run the built program outside this
run. Learn compiles its proposal as a clean tree would (the run's folder, the recorded PATH) and lists any start it still cannot admit.

**The ports a server opened.** Under rules a run opens no TCP port but those `net.listen` names. When the watched agent listened
on one, learn writes the list with everything its programs listened on: with a list in the file, nothing else may listen, UDP ports
and Unix sockets included. A port the system picked is written as port `0`, which admits any free port and no fixed one. More than
16 fixed ports of one address, or 16 Unix sockets in one folder, are named in a comment and not written. A connection of the run to
its own server on a port the system picked is left out, since an entry of `net.allow` needs the port: give that server a fixed one,
or write `own_servers: true` under `net:` ([an agent that runs a server](contracts.md)).
A record made by an older Tego does not show who listened, and the proposal then says so under `ports:`: watch the agent once more.

**A secret read next to a send.** An address the run sent to right after it opened a secret file (a key, a saved sign-in) is left
out, because a leak looks like that in the record. A local socket is on this machine, and a tool that reads its own settings and
talks to its own daemon does the same every day, so a socket is not left out for this reason: a warning names it, because the
program behind it can pass on what it is given.

**Kind names and toolchains.** A wrapped tool whose interpreter needs a kind name (`bash` for `gh`) gets that name as an item of its
own, with a note that it is wider: it lets the agent start that interpreter with any script. A compiler's helpers are written as a
`package:` entry, with the number of files it grants beyond those the run used. Neither is written unless the compile shows it admits
a program the names alone did not.

**The `PATH` is not shown.** A `PATH` names your other projects and tools, so no summary prints it: not the proposal, the receipt, the
event table, the dashboard's pages, nor the CI bundle's `run_start.json`. The stored record holds it, and whatever gives the stored
record itself gives it unedited: `tego events --json` and `--raw`, the bundle's copied `run/events.jsonl`, the dashboard's JSONL
download and its "exactly as written" panel.

The dashboard's "Make a contract from this run" writes the same proposal as `tego rules learn`, names included: it checks them with the same compile, over the machine config the dashboard holds.
