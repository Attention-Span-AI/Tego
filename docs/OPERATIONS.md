# Operations

> **This edition runs rules at Basic (tier `landlock`), with no root.** Plus (tier `cgroup`) and Max (tier `bpflsm`), which
> need root, are not in this edition, and neither are `tego adopt`, `tego agents` and Adjustable mode. What this page says of them
> describes releases up to v0.2.0-rc.7 and builds made after it.

## Machine config
Normative: `spec/config/v0/README.md` (layers, ceilings vs settings, trust rules; an untrusted or invalid layer stops
`tego run` with exit 125 `[config-untrusted]`, which replaced 213). Example there.

## Agents by name: the registry (2026-10-20)
`tego rules check retriever` and `tego run retriever -- <cmd>` find the contract of the agent named
`retriever`:

1. the working directory's `agent.yaml`, when its `name:` is `retriever` (what `tego rules create` writes), or its
   `.tego/agents/retriever.yaml`; then
2. the user registry, `~/.config/tego/agents/retriever.yaml` (the machine config's `registry:` moves it; `""`
   turns it off).

A path still works (`tego run ./agent.yaml`); any argument with a `/` or a `.` is a path. The project is the working
directory only, not its parents: run from the project's root. A name both registries hold (two files) is refused, never
answered by the project's file: an agent you run from your user registry may write the directory you run it in, and
would otherwise choose the contract of your next run. In the folder `tego setup` or `tego claude` linked the name to
(`<name>.project`, beside your rules), the name is your rules, whatever lies in the folder. `tego rules check <name>` prints which file and registry answered;
every run records the file in `run_start.contract_source`.
A refusal names its fix: `agent-not-found` (the files to create, the names there are; for a program's name, as in
`tego run claude`, the rules that start that program, or the command that makes some), `agent-ambiguous` (both
registries hold the name, or the project holds it twice: give the path of the one you mean; or a file in the
working directory has the name: write `./<name>`), `registry-entry` (the
entry's `name:` differs, it is a link out of its `agents/` directory or no regular file, or it lies in `~/.tego`, the ledger
root or the profiles directory, which every run read-denies, and the working directory does not), `config-untrusted` (the entry, `agents/` or the
registry directory is writable by others or owned by another user: `chmod go-w`, common under a `umask` of 002; or
the entry has a second name, a hard link: remove it, or replace the entry with a copy).
No contract may write the user registry's `agents/` or `skills/`: a write entry over `~/.config` (or wherever
`registry:` points) is a `contradiction`, since it would let the agent rewrite what your later runs resolve by name.
`skills/` beside `agents/` is reserved for skills. Keep each contract in `agents/` itself (a relative link inside it
is fine; a link to elsewhere, even elsewhere in the registry, is refused), and copy rather than hard-link it.

**What no run may write (ADR 0059, 2026-10-20).** Whatever decides a later run's boundary is out of every write
entry's reach, by every name it is read by: the contract file (the file itself, not only its directory, and every
link on its path), each layer of the machine config (`/etc/tego/config.yaml`, `~/.tego/config.yaml`,
`$TEGO_CONFIG`), the price table, the profiles and the user registry. A write entry that reaches one, or the
directory of a link on the way to one, is a `contradiction`. And none of these files may have a second name (a hard
link), which no write entry is compared with: `config-untrusted`, unless the file is someone else's and not writable
by you or your group (a root-owned store). `find / -xdev -samefile <file>` lists a file's other names.
`$TEGO_CONFIG` must be an absolute path that does not pass through `/proc`: a relative one, or one like
`/proc/self/cwd/machine.yaml` that the kernel resolves against each process's own working directory, names another
file in every directory a run starts in, so `tego run` refuses it (`config-invalid`, exit 125) and `compile` and
`doctor` skip it with a warning. The same holds for the path settings (`ledger_root`, `prices`, `profiles`,
`registry`, `privileged_binary`). A script that exports `$TEGO_CONFIG` from a work directory it was given makes
that directory absolute first (`work="$(cd "$work" && pwd)"`). A run is kept
off the layers its own command loaded: a run started without `$TEGO_CONFIG` can write the file it names when a write
entry reaches it, so keep that file outside every directory a contract writes (ADR 0059's residual).

## The control binary, tego-control (ADR 0100, 2026-10-24)

The dashboard and the other control commands live in a second binary, `tego-control`, shipped and built with `tego` (`make build` writes
`bin/tego` and `bin/tego-control`). `tego serve` hands off to it, and `tego help` marks every command that does as
`(tego-control)`. Install the two side by side: tego looks for
`tego-control` in its own directory only, never on `PATH` or in the working directory. `scripts/install.sh` installs
both from a release (VERSIONING.md §5), and refuses a pair whose pin does not match.

- **What the handoff checks.** The file must be a regular file (not a link), owned by root or by you, not
  writable by its group or others, executable by you (the execute bit of your class: owner, group or others), and on
  a mount that allows exec, so `chmod a-x` or a `noexec` mount disables tego-control as it would any program; an
  ACL's named entries and a security module's exec rule on the file are not read. tego copies it into a sealed memfd, checks the copy's SHA-256 against the hash
  its own build pinned, and runs the copy, so changing or replacing the file afterwards changes nothing that runs.
  `tego version` prints that hash as `control_sha256`; `tego-control version` prints `sha256`, which must be the
  same, and the same version and commit.
- **Refusals** (one line on stderr, exit 125):

  | Code | Cause | Fix |
  |---|---|---|
  | `control-not-installed` | no `tego-control` beside `tego` | install the `tego-control` of the same release in tego's directory |
  | `control-unpinned` | a `tego` built without the hash (`go build ./cmd/tego`) | build with `make build`, or install a release |
  | `control-mismatch` | the file's hash is not the pin: another build or release, or a changed file | install the pair from one release or one `make build` |
  | `control-untrusted` | a symbolic link, not a regular file, another user's file, a group- or world-writable one, one you may not execute, or one on a `noexec` mount | `chmod go-w`; `chmod a+x` if it is meant to run; install on a mount that allows exec; or reinstall the file |
  | `control-as-root` | `tego <noun>` under sudo, or `tego-control` at euid 0 or with a capability | run it as yourself; `tego-control` never runs as root |
  | `memfd-noexec` | the kernel refuses an executable memfd: `vm.memfd_noexec=2`, or a security module's policy | `cat /proc/sys/vm/memfd_noexec` shows the setting as any user (`tego machine check` reads it only as root); as root, `sysctl vm.memfd_noexec=1` (or 0) |
  | `not-built` | `tego-control <noun>` for a service this build does not have yet (help names these on its "planned, not in this build" line, never as commands) | use `tego status`, `tego events`, `tego approve` and `tego deny` |
  | `not-built`, from `tego adopt`, `agents`, `grant`, `lift`, `restore` or `route` | the command needs Plus or Max, or is not in this edition | do what the sentence says; [TIERS.md](TIERS.md) has the whole answer |

- **Process names.** A handed-off tego-control runs from a sealed memfd: `/proc/<pid>/exe` reads
  `/memfd:tego-control (deleted)`, and the process names itself `tego-control`.
- **Limits.** tego-control, and every process it starts, gets the soft open-file limit (`ulimit -Sn`) tego was
  started with; the raise Go makes inside tego does not carry over. A governed run's agent gets it too, at every tier.

## Privileged path (ADR 0042, 2026-10-05)

The sudo examples use the reader-shell lookup explained in [INSTALL.md](https://github.com/Attention-Span-AI/Tego/blob/main/docs/INSTALL.md#running-with-sudo).
AlmaLinux 9.8's sudo `secure_path` is `/sbin:/bin:/usr/sbin:/usr/bin`; neither a home install nor
`/usr/local/bin` is searched by sudo itself.
For a service account, install both binaries in that account's `~/.local/bin` (the user templates use
`%h/.local/bin/tego`), or use a root-owned shared installation and adjust the units' `ExecStart` paths.
Never point a service account at a copy inside an administrator's private home.

A printed root command also checks the executable and every resolved ancestor up to `/`: owners must be
root or Tego's effective user. World-writable non-sticky directories and missing metadata give no command.
Directory group write is allowed for the effective user's private primary group, or a group with no
members and no passwd primary users, such as an empty Debian staff group. Bounded local passwd/group reads
and the standard-library account lookup determine membership; only files-only NSS sources establish an empty
group. When membership is unknown (directory services, unreadable or oversized files), only the effective
user's primary gid by id is allowed, and the folder must still be owned by that user or root. Known foreign
local members always refuse. This fallback cannot rule out an unseen account sharing that gid. Non-sticky
group-writable folders with an access ACL or unavailable ACL metadata also refuse: a named ACL writer need
not belong to that group. The executable itself must never be group/world writable.
A sticky ancestor such as `/tmp` protects a child owned by root or that user against rename by other users; it does not protect writable file contents. Install Tego in a folder only root or you
can write if a hint is withheld. This checks current permissions; root and the effective user remain trusted.
For root-run Tego, this can conservatively withhold hints for an invoking user's home installation.

A manual `systemd-run --user --scope bash` and Tego's automatic user scope inherit the caller's PATH.
They do not add `~/.local/bin`. For a command started by `sudo -u`, that is sudo's `secure_path` unless
explicitly set. A user service receives its user manager's environment, not a login shell's profile.
The agent template sets `PATH=%h/.local/bin:/run/wrappers/bin:/etc/profiles/per-user/%u/bin:%h/.nix-profile/bin:/run/current-system/sw/bin:/usr/local/bin:/usr/bin:/bin` explicitly; contract
`env.pass` still decides whether PATH reaches the agent. Name programs outside it by absolute path.

- **Start agents without root.** This edition runs rules at tier `landlock` for any user, administrator or not.
- **Granting sudo for tego is granting root**, as membership of the docker group is: the launcher runs as root over
  inputs the invoker controls (contract and profile files, the per-user config layer, the hidden helpers' argv). A
  sudoers entry limited to tego is not a boundary Tego supports, and a service account never gets one: an agent
  that escaped to that account would inherit root. The one exception (FEATURES I9) is a CI runner account that is
  already root-equivalent, on an ephemeral or dedicated runner VM.
- **Run the agent as a dedicated account with no sudo rights**, and start it as that account. A run that is started with `sudo`
  drops the agent to the invoking user with that user's primary group alone, and with that user's `HOME`, `USER` and
  `LOGNAME` where sudo left root's.
- **Capability or setuid copies of tego are refused.** A launcher that gained privilege without being root (a
  `setcap` or setuid copy, a unit that grants it a privileged capability) exits 125
  `[privileged-path-unsupported]` for every command but `version`. A unit's incidental ambient capabilities
  (`AmbientCapabilities=CAP_NET_BIND_SERVICE` and the like) are cleared and the run continues at tier `landlock`,
  with one note.
- **`/run/tego` is root 0700.** A root launcher creates it so. A host that installed the old
  `packaging/tmpfiles.d/tego.conf` line (`d /run/tego 1770 root tego -`) must
  `chmod 0700 /run/tego && chgrp root /run/tego` and remove the line; until then root runs exit 125 with that fix.
- **Each root-tier run's launcher holds memory of its own.** About 30 MB of anonymous memory per run, on top of the program's pages,
  which all runs of one build share (a launcher reads 57 to 73 MB resident, median 70, and about 14 MB of that is what it keeps at
  rest). In test guests of 3 GB, 32 root-tier runs at once took about 1.4 to 1.7 GB of available memory on kernels 6.12 and 5.14,
  so a machine that starts many root-tier runs at once needs that much available before the agents' own memory; these are
  guest measurements, and a hosted machine has not yet shown them.
- **Root units:** the agent runs in `tego.slice/.../run-<id>.scope`, not the unit's cgroup, so the unit's
  `MemoryMax=`, `CPUQuota=`, `TasksMax=`, `systemctl status` and `KillMode=` do not cover it; the contract's
  `limits:` do. `systemctl stop` reaches it through the launcher's SIGTERM forwarding, `stop_grace` and the reaper.
- **The ledger is tamper-evident against the agent, not against the launching user**: the chain anchor sits in the
  user's own `~/.tego/chain.log` (GAPS C9). A record the user cannot rewrite is ADR 0042's trigger T3.
- `users:` is honoured from `/etc/tego/config.yaml` only and read by nothing in this release; `privileged_binary`
  stays parsed and warns that it is not used.

## Watching any command, and answering what it asks (2026-10-06)

`tego watch -- <command> [args]` runs any command, an agent included, as a black box. Tego never needs to know what
the command is. With no contract it only records (observe mode) and no rule refuses anything: every program it
starts, every file it opens (reads included under `record: full`, the default here; `--record summary` leaves reads
out and `--record off` keeps only the run's start and end), every connection it makes, to the same hash-chained
ledger as any run. The fixed syscall guards of a tier-1 run still apply, and are not recorded: 32-bit programs cannot
run; `io_uring`, `openat2`, `clone3` and `open_by_handle_at` answer "not implemented" (programs fall back); the
terminal-input ioctls `TIOCSTI` and `TIOCLINUX` and MPTCP sockets are refused. Truncate, chmod, chown, setxattr and a
unix socket bound to a path are not recorded either.
`tego status|events|drift <run>` read it, and the command prints the run id when it ends. The program's own flags
come after the `--`, untouched, and its exit code is yours.

A recording sets no boundary. Observe mode has no rule that refuses, and a process can still ask another service on the
machine (`systemd --user`, D-Bus, an SSH or GPG agent) to act for it outside the run; `compile` names the sockets in its
warnings, which `watch` prints. To confine the command, write a contract (files, programs, connections, limits, `ask`
scopes) and run `tego watch --boundary agent.yaml -- <command>`, which is `tego run agent.yaml -- <command>`
with the command given on the line. An interactive program works: its terminal, window size and Ctrl-C are the
agent's, as for `run`.

A full-screen agent (Codex, Claude Code) that is killed or crashes leaves nothing behind to undo its terminal modes,
and the shell does not repair them either, because its job, tego, exits normally with 128+n. So when the agent's
stdin, stdout or stderr is a terminal, `run` saves the terminal's modes (termios) before the agent starts and puts them
back once the agent's processes are gone, if they changed. When the agent died by a signal (its own crash, a limit,
the stop_grace kill after Ctrl-C, SIGTERM, SIGHUP or `tego session stop`) or left the terminal in raw mode, it also writes a
short reset to that terminal, never to a pipe or a file: leave the alternate screen, show the cursor, turn the mouse,
bracketed paste and focus reports off, and pop kitty keyboard flags. A tego running in the background, or whose
terminal hung up, leaves it alone. A tego that is itself SIGKILLed repairs nothing: the shell then restores the modes
it saved, not the screen; `reset` or `stty sane` fixes what is left.

Ctrl-Z works as it does without tego. A full-screen agent reads Ctrl-Z as a key and stops itself (Claude Code does)
or its whole process group (Codex and vim do); tego, the shell's job, then stops too: it puts back the terminal modes
it saved, stops with the same signal, and the shell prints `Stopped` and gives you the prompt. `fg` gives the terminal
back to the agent with its modes and resumes it; `bg` (or `kill -CONT`) resumes it in the background without touching
the terminal. A tego that is not in the terminal's foreground, or whose agent has no terminal, does not follow the
stop. A tier-2 run (`--tier cgroup`) cannot be paused with Ctrl-Z, because its listener answers for the whole machine:
the agent goes on at once, and a line on the terminal says so. An agent stopped with `kill -STOP` stays stopped there
until `kill -CONT`. While a run is stopped its `wall` and `stall_after` clocks keep counting.

`nohup tego run ...` keeps the run through a hangup: tego leaves a `SIGHUP` that it started with ignored ignored,
for itself and the agent, as nohup intends. Without nohup, a hangup starts `stop_grace` as SIGTERM does.

A boundary's `fs.ask` and `net.ask` scopes hold the operation (the agent waits) until a person answers from a second
terminal: `tego ask <run>` lists what is held, `tego approve [run] <ask_id>` and `tego deny [run] <ask_id>` answer
it. A held connection is listed with the host the rule names and the address the agent took for it, as in
`www.example.com:443 (192.0.2.7)`. Write such a host as `tcp://www.example.com:443`: with no protocol the entry names
UDP too, and a name lookup, which makes a UDP connect to each address of the host, then asks once for each
(`tego rules check` warns, `ask-names-udp`). That terminal is the person's own, as the run's user (or root, for a run launched with sudo): the run refuses an
answer from inside any run or adoption, a shell under `tego watch` included, and from another cgroup namespace (a
container's), and the request stays held. A record-only `tego watch` agent is not confined, though: it can first move
itself out of its scope, into a cgroup of its own under the person's user service or through `systemd --user`, and
then answer as the person's own software would. `tego watch --boundary` closes both ways. A model request's target is listed as the ledger records it, its path cut
to a public route and its query to `?redacted`. The run id may be left out: `tego ask` alone lists the pending asks of every running run under the ledger root,
one line each led by its run id, and `tego approve <ask_id>`, `tego deny <ask_id>` and `tego alternate <ask_id>
--file <path>` find the running run that holds that id (each run's broker is reached exactly as with the run id
given, its peer check included). `approve`, `deny`, `alternate` and `ask forget` also take the start of an id, `q-` and
at least 6 of its hex digits, when exactly one waiting request (for `forget`, one standing answer) begins with it: two are
both listed and neither is answered, and a run that cannot be asked means the whole id is needed. The command turns the
start into the whole id; a run's broker is only ever sent the whole one. `tego approve` or `tego deny` with no id lists
what waits and answers nothing (ADR 0122, amendment). A running run that serves no ask socket (no ask rule in its contract, or a
watched run) holds no asks: `tego ask` passes over it, `tego ask <run>` says why (`<run> is a watch run, and a
watch run takes no approvals`, or `<run> takes no approvals: its contract has no ask rule`, exit 0), and an answer
named to it says the same, `[not-found]`, exit 1. That sentence is said only of a run whose start record says it served no approvals; a run whose start record says its broker was available and whose socket is gone (the broker closes as the run ends, a moment before the launcher releases the run's lock) is said to take approvals with no socket now, and an answer that meets that moment, or a connection the broker closed under it, is reported from the ledger: the request's answer line if there is one (`ask: request is no longer pending` when it is another's, or `your answer was recorded on line #N` when it is this command's and only its reply was lost), the run's end if its lock is free by then, and otherwise a failure that says the answer may not have been delivered, never an approval reported as given. An answer to a run that has ended says `<run> has ended; nothing
waits for an answer` `[not-running]`, exit 1. `tego ask <run> <ask_id>` for a request that no longer waits (answered,
timed out, or its run ended) prints what the ledger recorded, `<ask_id>: no longer waits: denied by uid:1000 pid:… after
77 ms, line #18` (`--json`: the record), exit 0. A lone argument that is neither kind says `is neither a run id (r-…)
nor an ask id (q-…)` `[usage]`, exit 2. Add `--always` and the answer also stands for the rest of the run (and for the agent's later runs when its contract sets `ask.remember`, below), for the same operation, contract rule and exact
target and no other; every later request it answers is its own `ask` and `answer` pair in the ledger, `by:
standing:<ask_id>`, so nothing is granted or refused unrecorded. A file's key is its path, not how it is opened: an
approved append also covers a later truncate or create of that path. A scored gate request and a `first_write` or
`request` hold are answered once and never remembered. Nobody answering is never a yes: after `ask.timeout` (at most
1 hour, 5 minutes by default) the operation is refused and recorded `ask-timeout`, so an unattended run holds an agent
at an ask for at most that long. For a long unattended run, put the decisions in the contract (what it may do, what it
may never do) and keep `ask` for the few that need a person, answering `tego approve --always` or `tego deny --always`
when you see them so that a retrying agent is not held again. When nobody may be there to answer, `ask.on_timeout:
refuse_always` does the second for you: an ask that times out also refuses the same operation, rule and target at once
for the rest of the run (`by: standing:<ask_id>` of the timed-out ask, reason `ask-timeout`), so an agent that retries
is held once, not once per try (the default, `refuse`, holds every retry for the whole timeout). It is a refusal no
person can lift during the run, and `tego rules check` prints it on the `ask` line. A run keeps at most 256 such refusals,
apart from the 256 standing answers people give, so an agent asking about many paths nobody answers never uses up your
`--always`; past 256 a timeout refuses once again. A timeout's refusal, like an alternate file given `--always`, stands for its run only: it is never kept for the agent's later runs.

**Answers that outlast a restart (`ask.remember`, 2026-12-18).** `ask: {remember: 7d}` (1 minute to 30 days, never longer than the machine's `retention`) also keeps the answers a person gives `--always` for the agent's later runs, so a unit that restarts the agent after `record.max_run_bytes`, a crash of the agent or the planned restart does not ask again for what you already answered. (A launcher lost with its run, by a power cut or `kill -9`, is another matter: the next start ends that run as one that kept no answers, so that restart asks again, once.) The next run reads one line of the agent's last earlier run in `chain.log`, proved by its anchored `run_end`, and takes it only when that line also proves the order: each run says in its closing line which run of the agent was last in `chain.log` when it started, and the run read must be the agent's line just before the next one. A line that came late (`tego gc` anchoring an old run after newer ones), a run of the agent that kept no answers and ended beside it, or a line that came twice for a run of the agent (or for a run whose directory is gone) at or after the line of the run the newest followed, carries nothing; a repeat lying before that line is ignored. After such a stop the next start follows the run before it, so a repeat placed after that line stops that start too, and the third start carries again. It keeps each answer until the moment its request was first held plus `remember`; an answer that has run out is asked again, also in the middle of a run. Everything must be the same as when the answer was given: the agent (its registry name or contract file), what the contract says (any change to it, a `revision:` key included, drops every answer; a comment or spacing does not count), the tego build, the tier, your user, the host, the command given after `--` and the folder. A start that finds any of them changed, a record it cannot read or prove, a later run directory with no readable first line (a power loss can leave one), or a run of the agent that never ended or left no line in `chain.log` (the next `tego run`, `tego stop` or `tego gc` sweep ends and anchors it, as a run that kept no answers) starts with none and says why in a `gap` line, so you are asked again; nothing is ever carried on a doubt, and a run of the agent after the one an answer came from always ends the search. With more than 10000 later runs of other agents in the ledger root a start carries nothing. Answers are also left out of what a run passes on while any block a person placed is in force, waiting or over (`tego block`; a block is dropped at a restart, so an allow given before one must not outlive it), and an allow of a built-in credential path is never passed on. A start is refused, exit 125 `[ask-remember]`, with the cause and the fix, when the run is record-only (`--observe`), when its contract names no agent across restarts (not started from a registry name or a contract file), when the machine's `retention` is shorter than `remember`, or when another run of the agent is live. A run whose folder, host name or other fact the record cannot hold (a control character, an empty name) keeps no answers and says which fact. A run that cannot keep answers (root-only approvals; and, as a second line, an agent that runs as root or whose contract sets `setuid: true`, which the compiler and the launcher already refuse beside `ask`) starts with none and says so, and is not refused. The start line says how many were kept and from which run, `tego ask standing [run]` lists them with where each was given and until when, and `tego ask forget [run] <ask_id>` or `tego ask forget <run> --all` takes back the answers a person gave `--always` (the record says so first and is made durable first, a request that already took the answer has its decision taken and its answer line written before the forget line (its delivery to the kernel may come just after it), and a forget that cannot wait for one says so and writes nothing; a command that gives up waiting says the answer may still be taken back, and `tego ask standing` shows what stands, a forget before the run's record has begun is refused, and a refusal a timeout left or a standing alternate file is not touched). Where only root may answer, a forget follows the same rule as an answer. The dashboard's Approvals page lists them for a live run, with Forget and Forget all. There is no offline forget: `tego ask standing --agent NAME` prints how to start with none, which is to change what the contract says. An answer is for a path, an address or a name, not for an object: an allowed path allows whatever file is at it later, and an allowed address whoever answers there, for as long as `remember` (30 days at most). A run that ends without its closing line, a deleted run record, a run directory that cannot be read (another account's live root-tier run in the same ledger root included), or the same agent on two machines that share a home, carry nothing. Carried answers are as safe as the contract file and Tego's own records are: a program outside Tego's hold that can write them can change what a later run carries, as it can change the contract. `tego watch` and `tego adopt` keep none. Each answer's exact target is repeated in the closing line of every run it is carried through, after the run it came from has been removed.

*A tool that replaces a file in an `fs.ask` folder (ADR 0047, 2026-12-25).* git, `install`, `cp --remove-destination` and
`mv` from another folder delete the old file and then create the new one; some editors move the old file aside first. That
is one question, about the first step, and it says "A yes also lets this program write the file anew: git and other tools
replace a file by deleting it first." After a yes, the next write of that exact name by the same process goes through,
once, and nobody is asked again, so a file is not left deleted because no one was there for a second question. The
ledger's lines of both steps carry that question's id. A no leaves the old file as it was. Some tools still ask twice:

- a program that writes a temporary file and renames it over the old one (`sed -i`, most editors, the write tools of most
  agents): the rename is a question of its own, since it takes a name away. If nobody answers it, the old file is still there;
- a program that moves the old file aside and renames a new one to its place (`sed -i.bak`, `patch -b`, `mv -b`): if nobody
  answers the second question, the old content is at the backup name;
- two programs, as in `rm f; echo x > f` in a shell, and a file that a gate rule scores, where each step has its own score;
- a tool that deletes more than 64 held files before it writes the first of them again (a large `git apply`): the earliest are
  asked about again.

A folder that an agent should write freely belongs in `fs.write`, where nothing is asked.

*Knowing that an ask waits (ADR 0122, 2026-10-26).* A run whose contract can ask prints one line before the agent
starts: `tego run: <run> can hold an operation for your approval; answer from another terminal: tego ask <run>, then
tego approve <run> <ask_id> (or deny), or on the dashboard's Approvals page`. In an interactive session, that line is
the run id to answer with; it stays above the agent's screen once the agent leaves it. At tier `landlock`, when tego
is not root and a root-owned `notify-send` is on its PATH (libnotify; `apt install libnotify-bin`), tego also shows a
desktop notice for each held request, naming the agent, the operation and the run, never the target. tego writes
nothing into the terminal while the agent runs: a full-screen agent owns it, and a byte between two of its writes can
corrupt its screen. Over SSH, at the root tiers, or with no notifier, use the answer line, `tego ask`, or the
dashboard's Approvals page. The machine config's `ask.notify` sets both: `[cli, desktop]` by default, `[cli]` for the
line only, `[]` for neither. `tego ask <run> --json` marks a rule it cut at 64 bytes with `rule_truncated: true`
(a target cut at 128 bytes has `target_truncated`); a cut keeps the start and the end around `…`, so a path keeps its
file name, and `tego ask <run> <ask_id> --json` returns both whole. `covers_create: true` marks a request whose yes also
covers writing the file anew: a program that shows the request to a person says so.

`limits.stall_after` counts what the run sees. At tier `landlock` under `record: summary` or `off` that is not a read;
what the supervisor answers (an exec, a connect, a send, every write-open and path change), a process's exit and a
refusal are. A read gate (`fs.read matches`), an `fs.ask_read` entry or `reason.reads: on` (tier `landlock`) has
every read-open answered by the supervisor, so under `off` a read is activity then, and under `summary` a read gate
gives each read a line. Otherwise an agent
that does nothing but read for `stall_after` (a long scan of a repository, say) is ended as stalled, and
`tego rules check` and `tego run` warn `[stall-reads-unseen]` (a `tego run --observe` too, and `tego run --record`
is what the warning reads, not the contract's `record:`). Choose `record: full`, which records every read (and costs
the disk that saves), a root tier (not an `--observe` run, which uses tier `landlock`'s filter whatever tier you pin),
or a `stall_after` longer than the agent's longest stretch of reading. At a root tier under `record: off` each allowed
open, path change and connect of a run with a `stall_after` stamps a per-run kernel timestamp the stall check reads
every second, so an agent that only reads or writes files is busy there, not stalled, and nothing is warned; under
`record: summary` a root tier counts reads in aggregates flushed every 5 s, so a read can reach the stall check up to
5 s late (keep `stall_after` at 10 s or more there, which compile also warns of). Under `tego run --tier landlock`
the warning offers a root tier only without that flag, which refuses a contract that pins another tier.

*Interactive Claude Code under a boundary, offline (2026-10-06, Claude Code 2.1.290, tier `landlock`).* Four things a contract for the full-screen
Claude Code has to know. (1) With a dummy `ANTHROPIC_API_KEY` and an empty `CLAUDE_CONFIG_DIR` its first act is a
connectivity check that goes straight to `api.anthropic.com:443` and ignores `ANTHROPIC_BASE_URL`; refused, it exits 1
("Unable to connect to Anthropic services"), and a key does not skip it. `{"hasCompletedOnboarding": true}` in
`CLAUDE_CONFIG_DIR/.claude.json` skips it, and then no Anthropic address is tried. (2) The default `net.dns.mode: system`
lets the agent reach the machine's resolver, so a name lookup (api.anthropic.com included) can leave the box even when
every connection is refused; `net.dns.mode: off` closes it, and the forwarder's loopback address needs no name
(at tier landlock from 2026-10-16 for a lookup sent from an unconnected socket too, which was recorded refused and
still sent). (3) It
reads the passwd-database home's `~/.claude/skills` whatever `HOME` says: `fs.deny_read` the real home's agent config
(106 refused reads in one session, none allowed). (4) Its `Write` tool writes a temporary file and renames it over the
target, and the approval of an `fs.ask` write covers the open only. The rename was refused then; since 2026-10-27 it is a
question of its own (ADR 0047), so each write costs two. A standing `approve --always` is keyed on the exact path, and that
temporary name is new every time, so `--always` can never match it. Writes made in place (a shell redirect) are held,
answered and remembered as documented. A folder that it should write freely belongs in `fs.write`.

*A harness's home login is not readable under tego (2026-10-25, [ADR 0067](adr/0067-agent-token-stores-and-credential-rows.md)).*
The built-in `deny_read` list holds the agents' own token stores (`~/.claude/.credentials.json`, `~/.claude.json`,
`~/.codex/auth.json`, Pi's `~/.pi/agent/auth.json` and `mcp-auth.json`, the Gemini CLI's and the Copilot CLI's login files) and the stores of the tools agents run beside
(docs/spec/builtin-deny-read.md lists every row and the vendor document that names it). The run's own harness is not
excepted, so give it a credential through its environment and its state in the project: for Claude Code, pass
`ANTHROPIC_API_KEY`, or with a Pro, Max, Team or Enterprise subscription run `claude setup-token` once and pass the
token it prints as `CLAUDE_CODE_OAUTH_TOKEN`, and set `CLAUDE_CONFIG_DIR` to a project directory
(`examples/agents/claude-code.yaml`); a plain `claude` under tego otherwise starts as not logged in. For `codex exec`,
pass `CODEX_API_KEY`. A contract with no `env.pass` leaves out every variable that looks like a credential (ADR 0067
D5), so name the key in `env.keep` there (`env: {keep: [ANTHROPIC_API_KEY]}`); `tego rules check` warns `secret-env`
with the names a run will leave out (docs/user/environment.md). A contract that wrote the harness's home
state directly no longer works as it did: `fs.write: ["~/.claude.json"]` is now the error `contradiction`, and
`fs.write: ["~/.claude/"]` leaves the login file to the held reads at tier landlock (ADR 0069), with a warning, and a
copy the agent moves elsewhere is readable. Move the state into the
project with `CLAUDE_CONFIG_DIR` (Codex: the launcher's `CODEX_HOME`) instead. A file created during the run directly
in `~`, `~/.claude`, `~/.config`, `~/.local/share` or another directory a built-in row would appear in is unreadable to
the agent until the next run.

*The long tail of credential stores is not readable either (2026-11-02).* The built-in list also holds the desktop
keyrings (`~/.local/share/keyrings`, `~/.local/share/kwalletd`), MySQL's `~/.my.cnf` and `~/.mylogin.cnf`, the s3cmd,
boto and rclone configuration files, the RubyGems and Composer credential files, the key to Maven's encrypted passwords
(`~/.m2/settings-security.xml`), and the doctl, hub, glab, flyctl, Supabase and OCI CLI logins
(docs/spec/builtin-deny-read.md cites each). A tool whose store is refused takes its credential from a variable the
contract passes (`GEM_HOST_API_KEY`, `COMPOSER_AUTH`, `SUPABASE_ACCESS_TOKEN`). Composer, flyctl and doctl stop when their
store exists and cannot be read, whatever their variable says, so for a run that uses one point it at the project:
`COMPOSER_HOME`, `FLY_CONFIG_DIR` with `FLY_API_TOKEN`, or doctl's `--config` with `DIGITALOCEAN_ACCESS_TOKEN`. `~/.m2/settings.xml` and `~/.gradle/gradle.properties` stay readable, since every Maven and Gradle build reads
them: keep repository passwords in variables, not in those files.

*A unix socket under a write entry that the run did not bind is refused (2026-10-16, supervisor R11a).* The agent
reaches the sockets it binds itself under an `fs.write` path with no `unix:` entry (`multiprocessing`, Ray, a local
MCP server it starts). A socket there that existed before the run, or that another program made, is refused with
`EACCES` and a ledger line `rule: unix-foreign`: Codex's interface, for one, connects to a background app-server's
control socket in its `CODEX_HOME`, and a server an earlier, ungoverned session left running runs its commands
outside the run. Start the agent so that it serves itself (Codex: `--no-daemon`), or declare the socket with
`net.allow: ["unix:<path>"]` to reach it on purpose, knowing what the program behind it can do. A line `rule:
unix-origin-unread` means tego cannot tell whose socket it is and refuses: the kernel's socket diagnostics for
`AF_UNIX` (`CONFIG_UNIX_DIAG`, the `unix_diag` module) are missing (`tego machine check` says so on its unix sockets row,
and the run warns at start), the socket's file has an inode number wider than 32 bits (XFS `inode64` on a large
filesystem, tmpfs mounted `inode64`), or the run holds more than 256 unix sockets on which it called `bind` without
the bind taking (tego asks the kernel about at most that many per syscall). On btrfs or overlayfs, where two
subvolumes can number two files alike, it also means that a socket outside the run is bound to a file with the same
inode number as the run's own socket (tego cannot tell the two files apart while that socket lives), that the
filesystem reports no birth time for the file, or that the file was born during the run but not while the run was
binding that socket (more than ten seconds after the bind); a `unix:` entry declares such a socket. A connect to
such a socket also reads `unix-origin-unread` when the network namespace holds more unix sockets than one pass of the
kernel's socket list holds: about 600 that are not connected, for a stream or seqpacket connect, or every unix socket
of the namespace, connected ones included, for a datagram socket's `connect` (`ss -xa | wc -l` counts them), and
when the run's own socket there cannot take the connect, which the kernel would refuse anyway: a stream or seqpacket
`connect` to the run's datagram socket that another socket connected to, or to the run's connected stream socket. Bind
such a socket where the inode number alone tells files apart (tmpfs, ext4, xfs; `$XDG_RUNTIME_DIR` is tmpfs on
systemd hosts), or declare it. A line `rule: unix-bind-unrecorded` means a bind of the run could not be
recorded, so tego cannot say the socket is foreign either: at tier `landlock` a non-dumpable process, such as
`ssh-agent` (it makes itself non-dumpable at start), cannot be read by the unprivileged supervisor, so the socket it
binds is never the run's as far as tego knows. Under a `net:` section it cannot serve from inside the run at that
tier at all (*since 2026-11-01*): its `listen()` is refused `rule: fd-unreadable` and it exits with `unix_listener:
Permission denied` (GAPS C44). Start it outside the run and declare its socket (`net.allow: ["unix:<path>"]`), or run
at a root tier. A datagram to a
name that names nothing fails `ENOENT`, `rule: unix-absent`. A line `rule: unix-ask-scope` (*since 2026-10-19*) is a
`net.ask` `unix:` scope's place reached with no person asked: a datagram addressed there (nobody is asked about a
datagram), or a connect whose name the agent repointed at the scope between tego's two looks at it. A connect is
asked when its name reaches the scope's place — by the scope's path, a relative name, a symlink, a symlinked
directory — whoever bound the socket there; under any other name (a hard link, the name a socket was renamed to) it
is decided there, so the run's own socket is allowed by the write entry and one bound outside the run is refused
`unix-foreign`: connect through the scope's place to be asked, or declare the other name with a `unix:` entry. A
scope spelled through a symlink, also one whose target directory the run makes later, is the place the symlink
leads to. *Since 2026-10-16* a unix name is decided on the socket
it reaches, not on how it is spelled: a datagram or a connect whose name leads through a symlink or a `..` to a
socket outside every entry is refused `rule: unmatched` with `EACCES`, even at a name a `unix:` entry declares, and
one through `/proc/self`, `/proc/thread-self` or `/dev/fd` is refused `rule: path-unreliable` (tego does not
resolve those links as the agent would): name the socket by its own path. *Since 2026-10-17* the name a socket was
bound by decides nothing: a socket of the run's bound through such a link, by a relative name, or by an address a
thread rewrote is still the run's, on btrfs too (it used to read `unix-bind-unrecorded` or `unix-origin-unread`). What stays open: a datagram's name is looked up again
by the kernel when it is sent, so a process of the run that renames a file or swaps a symlink onto that name in
between reaches the socket it then names, and the line reads `allow` with `best_effort: true`; at tier `bpflsm`
under `io_uring: true`, `io_uring` connects and sends to a unix name under a write entry are not decided by tego,
and a socket bound through `io_uring` is refused `unix-foreign` (supervisor R11a).

*Interactive Codex under a boundary, offline (2026-10-06, codex-cli 0.159.2, tier `landlock`; `test/poc/interactive-codex/run.sh`
reproduces it in about six minutes, 80 checks).* The real full-screen Codex ran a whole session with no root and no network, its model a
local stand-in (test/workloads/model-stub/openai_responses.py, a scripted OpenAI Responses API) and no credential but
an obvious dummy key: a command in the workspace, a read of a decoy secret refused by `fs.deny_read` (and shown never
to reach the model), `git push` refused by `exec.allow`, a connection refused by `net.allow`, a write by Codex's own
`apply_patch` tool held until a second process ran `tego approve`, an append answered by `approve --always` and then
at once from the standing answer, a write answered by `deny --always`; all 14 model requests recorded as `ssl_request
source=forwarder`, and no address but the forwarder's loopback listener allowed. Nine things a contract and Codex's
`config.toml` have to say, which Claude Code's do not:

1. **Codex's own sandbox is off, because Tego enforces the contract.** Its bubblewrap sandbox cannot start inside the Landlock
   domain: left on, every command the model asks for fails with `error building bubblewrap command: Permission denied
   (os error 13)`, exit 1, and never reaches the shell; Codex does not exit, it gives the model the error. Use
   `sandbox_mode = "danger-full-access"` and `approval_policy = "never"` in `config.toml`, or
   `--dangerously-bypass-approvals-and-sandbox`, or `-s danger-full-access -a never` (`codex exec` takes `-s` but
   refuses `-a`). Codex then asks nobody; the contract's `ask` is the approval. Its `apply_patch` tool writes in
   place, so an approved `fs.ask` open is all it needs (Claude Code's `Write` renames a temporary file, which is a
   second question).
2. **Run `codex --no-daemon`.** The interface starts a shared background server (`codex app-server --managed-daemon`,
   a control socket under `CODEX_HOME/app-server-control/`) and is its client, so the commands it runs are the
   server's. Under a contract its first step (`sh`) is refused and Codex exits 1 saying "rerun the same command with
   --no-daemon". `features.daemon_auto_start = false` alone only stops it from starting a server: with a stored login
   it still connects to the control socket of one that is already running, and Tego allowed that connect when this
   ran, because a socket under a write entry was taken as the run's own; since 2026-10-16 such a socket is refused
   `unix-foreign` unless a process of the run bound it (supervisor R11a, the paragraph above). A server already running
   is not under Tego; `--no-daemon` makes no such connect.
3. **Switch off what leaves the box on its own:** `check_for_update_on_startup = false`, `[analytics] enabled =
   false`, `[feedback] enabled = false`, `[features] plugins = false`, `remote_plugin = false`, `apps = false`,
   `shell_snapshot = false`. With Codex's defaults and the resolver reachable, its start connects straight to
   chatgpt.com, a GitHub address and raw.githubusercontent.com (its announcement file), runs `git ls-remote` on
   github.com/openai/plugins, probes `bwrap`, starts `lsb_release -a` and `getconf LONG_BIT` in every `PATH`
   directory, and tries the D-Bus session bus; every one of them, refused, is tolerated and Codex reaches its prompt.
   With the switches the only direct connection left is the announcement fetch (no switch stops it), and
   `net.dns.mode: off` kept it from getting an address.
4. **The model goes through the forwarder by a `CODEX_HOME` of the run's own.** Codex ignores `OPENAI_BASE_URL`; with
   a `models` entry of provider `openai` and `capture: forwarder` the launcher writes `$XDG_RUNTIME_DIR/tego/<run
   id>/codex/config.toml` with `openai_base_url` for the listener, then the `config.toml` that the contract's
   `CODEX_HOME` names, and gives Codex that directory. Three consequences: the run grants
   Codex write on that one directory itself (`fs.codex_home[<path>]`, listed in `run_start.runtime_grants`), so the
   contract names no entry for it, and `compile` and the launcher refuse an entry over or inside
   `$XDG_RUNTIME_DIR/tego` (`contradiction`), which would reach the private directory of every other run of the same
   user (until 2026-10-16 a contract had to grant that parent); the user's `auth.json` is
   hidden, so the interactive interface shows its login screen on every run (choose "Provide your own API key"; Codex
   stores it in the run's `CODEX_HOME`, which the run removes at its end, or, when its launcher was killed first, the
   next run you launch under the same `XDG_RUNTIME_DIR` does (`rm -r $XDG_RUNTIME_DIR/tego/<run id>` by hand), and
   reads no key from the environment); and with no `XDG_RUNTIME_DIR` in Tego's own environment an unprivileged
   launcher refuses the run, exit 125, naming the
   fix (log in through a session that sets it, export it as an absolute directory only you can write, or drop the
   `openai` model entry). A root launcher makes no `CODEX_HOME`, runs Codex unrouted and records `gap what=capture
   why=codex-unrouted`; the `models` guard refuses Codex's own calls to the model. A Pi run whose extension was not made
   records `why=pi-unrouted` in the same way.
   **That directory is closed to other users and to the writes of every enforcing run, not to other runs' reads.** No
   enforcing run can write it but its own, and no contract may grant it (above), but while the run lasts (and after
   a killed launcher, until the next launch removes it) an agent of any other governed run of the same user can read
   it, `auth.json` with the key you typed and Codex's `sessions/` included: nothing denies reads of `$XDG_RUNTIME_DIR/tego` by default (an open condition).
   A `tego run --observe` run enforces no file-system rule, so its agent can read *and write* it, `config.toml`,
   `auth.json` and the last-refusal mirror included, and so can any process of yours outside Tego, as with any of
   your files. Until it is closed, while a real key is typed run no other agent of yours, under Tego (observe runs
   included) or outside it, or give each other contract you run meanwhile, enforcing, an `fs.deny_read` entry for
   that directory, `/run/user/<uid>/tego/` (it exists once any unprivileged run of yours has started; such a run
   cannot read its own last refusal there, `TEGO_REASON`, either).
   The other way Codex can be pointed at a local endpoint, a custom provider (`model_provider`,
   `[model_providers.<id>]` with `base_url`, `wire_api = "responses"`, `env_key`), also works through the forwarder:
   pin `forwarder: listen: 127.0.0.1:<port>` in the machine config and put that port in `base_url`; the key is then
   read from the environment, there is no login screen, and `supports_websockets = false` spares Codex's WebSocket
   offers. Two concurrent runs cannot share the pinned port.
5. **Do not list `/proc/self/exe` in `exec.allow`, and do not deny `~/.codex` as a whole.** Codex starts itself as
   `/proc/self/exe --codex-run-as-process-setup` before every command, and `apply_patch` as a shell command is a
   symlink to it: the `command` entry covers both. When this ran, a `/proc/self/exe` entry compiled to Tego's own
   executable (a contract with only that entry let the agent run `tego`), and `tego rules learn` proposed it; since
   2026-10-16 `compile` refuses an entry that is or leads through a `/proc` path (`exec-proc`), and `tego rules learn` lists it as observed, not allowed (the learn section below). Codex's installation is
   `~/.codex/packages`, next to `auth.json`, its history and its sessions, so `fs.deny_read` names the files that
   exist, not the directory.
6. **`net.dns.mode: off` was a record, not a block, for some lookups at tier `landlock` when this ran.** A lookup sent
   from a connected datagram socket is refused (the `connect` fails). A lookup sent with an address from an
   unconnected socket was written to the ledger as refused (`best_effort: true`) and then let through; since
   2026-10-16 it is refused with `EACCES` before it leaves, and a refused line never carries `best_effort` (supervisor
   R13b). In the captured run Codex's start-up lookups were refused outright; its WebSocket
   client's were sent and answered, and the TCP connect to the answer is what was refused. A contract that reaches its
   model through the forwarder needs no lookup from the agent.
7. **A login shell adds one refused line to every command**: `/etc/profile: line 21: /usr/bin/run-parts: Permission
   denied`. Harmless.
8. **A ChatGPT login cannot be made inside a run**: "Sign in with ChatGPT" starts a login server on a local port
   (refused: `failed to start login server: Permission denied`) and "Sign in with Device Code" asks auth.openai.com
   (refused under these contracts). `tego setup` runs `codex login` before the run instead, in a folder no run can reach,
   puts the login into `~/.local/share/tego/codex-chatgpt`, and writes rules that use that folder
   ([user/setup.md](user/setup.md#codex-a-chatgpt-plan-or-an-api-key));
   examples/agents/codex-chatgpt.yaml is the same by hand. For recorded model calls a real API key through the forwarder, or `CODEX_API_KEY` for `codex exec`, is the way;
   examples/agents/codex.yaml is the contract for one through the forwarder (compiled and its rule table tested in
   the repository, never run against the real service; its `fs.write` names `./work/`, not `./`, because a write
   grant that covers `held/` decides before the `fs.ask` for it does), and test/poc/interactive-codex/codex-real-forwarder.yaml and
   codex-real-direct.yaml are two more, compiled and not run, and wider: no `fs.ask` (no `held/` gate), a write
   grant of `./`, and `git`, `ls` and `mkdir` allowed.
9. **`tego rules learn` over a record-only run** of the same session proposed a contract that holds what Codex did and
   flagged the D-Bus session bus as observed, not allowed. When this ran, two kinds of entry in it needed review by
   hand: `/proc/self/exe` (item 5) and two programs that do not exist (`/usr/sbin/cat`, `/usr/sbin/lsb_release`, which
   a failed search of `PATH` left), so it did not compile as proposed. Since 2026-10-16 learn lists both kinds as
   observed, not allowed, and proposes only programs on the machine (the learn section below).

Under `capture: forwarder` the ledger holds each request as its size, headers on an allow-list and digests of its body
and messages, each response in full (the streamed events), and the credential nowhere.

## Holding a read for a person, and answering with another file (2026-10-06)

`fs.ask_read` lists files or directories whose reads wait for a person instead of being refused, at tier `landlock`:

```yaml
tier: landlock            # required: no other tier holds a read
fs:
  write: ["./out/"]
  ask_read: ["~/.aws/credentials", "/srv/secrets/"]
ask:
  timeout: 10m            # nobody answering refuses the read after this (at most 1h)
```

When the agent opens a file under one of them for reading, its thread waits, and `tego ask <run>` lists the read:
`q-... open read /home/me/.aws/credentials`. Answer it from a second terminal:

```sh
tego approve [run] <ask_id>                      # the agent reads the real file (read-only)
tego deny [run] <ask_id>                         # the read is refused (ask-denied)
tego alternate [run] <ask_id> --file fake.txt    # the agent reads fake.txt in its place
```

Add `--always` to any of the three and the answer also stands for the rest of the run (an approval or a refusal also in the agent's later runs when its contract sets `ask.remember`; an alternate never), for a read of the same file
under the same entry, and for nothing else: every later one is answered at once and recorded as its own ask and
answer, `by: standing:<ask_id>`. An alternate given `--always` is the same file each time (tego keeps it open for
the run), checked anew each time.
Nobody answering is never a yes: after `ask.timeout` the read is refused (`ask-timeout`).

`tego alternate` also answers a held `fs.ask` write: the agent then writes into the named file instead of the one
it asked to write (with its own flags: an append appends to it, a truncating open truncates it). Use it to give the
agent a fake credentials file, or to collect a write you want to review before it reaches the real file.

What an alternate may be: an existing regular file, named by an absolute path or a path relative to where you run the
command, with no symbolic link anywhere in the path (name the file by its real path: `tego alternate` refuses a link
and says where it leads), with one link, not on `/proc`, `/sys` or another kernel filesystem, not named `.env` or
`.env.<anything>` but the example and template files, and outside tego's own state (`~/.tego`, the ledger root, `/run/tego`,
`$XDG_RUNTIME_DIR/tego`, the price table and profiles; for a write also the user registry's `agents/` and
`skills/`, which a run may read), the contract file's directory (a file beneath a write entry
there, such as `./out/fake.txt`, is fine) and every path the contract protects (`deny_read` and `fs.ask_read`, a file a
`deny_read` glob or the built-in credential list names even if it was created after the run started, and for a
write the built-in `deny_write` targets), and never a file the contract's `gate` refuses (a score above its `ask`
threshold for the agent's own open of that file, a read gate for a held read, a write gate for a held write, and both for an `O_RDWR` one: a gate
refusal protects a path as `deny_read` does, and no answer lifts it). A file for a held write must also lie beneath a write entry or an `fs.ask`
scope, and is never a git hook or git config, harness or editor settings (`.claude`, `.mcp.json`, `.cursor`,
`.codex`, `.gemini`, `.pi`, `.agents`, `AGENTS.override.md`, `.vscode`), a shell startup file (`.bashrc`, `.zshrc`, ...), `.gitconfig`, or a user systemd unit folder, manager setting or `environment.d` file (`.config/systemd/user`, `.config/environment.d`, ...), wherever it lies: a
stand-in for a write is one the contract already lets the agent write, or be asked to write. The file
given is the one `tego alternate` opened when you ran it: it passes the open file to the run, so renaming or
replacing the path afterwards changes nothing about what the agent gets. It is reopened with the agent's own
credentials, so it can never give the agent a file the agent's user could not open. Tego checks it when you answer,
and a refused one leaves the read pending with the reason, so you can name another file, approve or deny; it checks
again when it delivers it, and if the file was moved into a protected place or removed meanwhile the read is refused
(`ask-unavailable`). Create the stand-in before you answer.

What is held: a read-open of a regular file the listed entry decides. A `deny_read` or a write entry nested inside an
`fs.ask_read` entry decides beneath itself, as nearest-wins says. Listing a directory, an `O_PATH` open and an open for
writing are not held (an `O_RDWR` open of a listed file is refused as a write outside the contract). A file in tego's
own state is refused, never asked.

What `compile` refuses (the run does not start): `fs.ask_read` at tier `cgroup` or `bpflsm`, or with `tier: auto` on a
machine whose highest tier is one of them (pin `tier: landlock`); an entry that is, or lies beneath, a `deny_read`
you declared (an ask never lifts a deny); an entry inside tego's own state; an entry inside a write entry or an
`exec.allow` directory, or holding a program `exec.allow` grants (Landlock could not keep that read from happening
without a hold); an `fs.ask` scope inside an `fs.ask_read` entry; a glob, a missing path and `/`. (An `fs.ask`
scope inside a write entry is only warned: the write entry already allows those writes, so it never asks.) An entry at, or
beneath, a path of the built-in credential list (`~/.aws`, `~/.ssh`, ...) is honoured when the contract file itself
declares it, with a warning that names the built-in entry it relaxes (the read is now held instead of refused), and
every run's `run_start` line lists it under `ask_read_relaxes`, so the record says the default was relaxed; the same
entry from a profile is refused.

Cost: to find the reads it holds, tier 1 is told of every open the agent makes, as under `record: full`. Under
`record: summary` and `off` the ledger still keeps no line for a read that is neither held nor refused.

The record: the ask line names the file the agent asked for (`op: read`); an approval's answer says `approved: true`;
an alternate's answer says `approved: false` (what the agent asked for was not granted) with `alternate: <the file
given>`, its `alternate_dev` and `alternate_ino`, and `by` naming you; the open the answer completed is an `fs` line
with `authority: human`, naming the file delivered, with `alternate_for: <the requested file>` for an alternate. Read
them with `tego events <run>`, which writes such an answer as `alternate <file> (not the file asked for) by uid:...`.
`tego measure` counts them as `alternates`, `tego drift` in the rule's `ALTERNATE` column (never as an allow of the
rule), and `tego rules learn` proposes nothing from them.

Verified 2026-10-06 on the test machine (Linux 6.17, Landlock ABI 7, unprivileged): `internal/runtime`'s
`TestIntegrationAskRead*` and `TestIntegrationAskWriteAlternateWritesIntoTheStandIn` run the real binary on a real
contract and answer from separate `tego` processes (alternate, approve, deny, timeout, and approve, deny and alternate
with `--always`; `tego run --observe` of such a contract is refused, exit 125). The same five tests pass as root in a
KVM guest on the test machine's kernel (`test/vm/root-suites.sh`, the agent dropped to the invoking user).

## Rules history and undo (`tego rules history`, `tego rules undo`, 2026-11-23)

`tego rules history <agent | file> [--json]` lists the changes the dashboard and these commands made to a rules file,
newest first, and `tego rules undo <agent | file> [<id>] [--yes]` gives the text before one of them back. Both are
tego-control's (tego hands them off: `tego rules history` and `tego-control rules history` are the same command) and
both go through `rules.Service` (`History`, `Revert`), the reader the dashboard's Change rules page uses, so the
terminal and the page list the same entries in the same words (`HistoryEntry.What`) and offer Undo on the same entry
(`HistoryEntry.Undoable`: the file still holds the entry's text and it is not undone). The reference is an agent's name,
or a rules file's path; only a file a session under this ledger root ran can be named, as on the page.

- The handoff replaces tego in place (`syscall.Exec`): the terminal, the standard input and the environment reach
  tego-control as they are, which is how `undo` reads the word typed at the terminal (`TestHandoffPassesTheTerminalAndInput`).
- History prints the newest 20 entries (`--json`: all, version 1, with `what`, `direction`, `undone_by` and `can_undo`).
- An undo that only narrows (it gives back the text before a widening) needs no confirmation. One that lets the next run
  do more (it undoes a narrowing, a mixed change or a free edit) prints which change and what it does, and at a terminal
  asks for `undo` to be typed; anything else exits 1, `[not-confirmed]`, with nothing written. Without a terminal it needs
  `--yes` and exits 2 without it.
- A file that holds other text than the change wrote (a later change or an edit by hand) exits 1, `[stale]`, "changed
  since": the older text would lose the later change. With no `<id>` the newest change the file still holds is undone.
- From inside a run, or from a process that cannot be shown to be outside every run, an undo that lets the next run do
  more is refused, exit 1, `[governed]`; an undo that only narrows is not.
- A guard or I/O failure (a journal or a folder that cannot be read, a rules file or its folder that cannot be written,
  a rules file the guards refuse, a cancelled write) exits 125 `[io]`, with nothing written. A name or an id that names
  nothing, too many words, or a change the journal does not hold, exits 2.
- An older text the compiler no longer accepts is refused, exit 1, `[refused]`, with nothing written. With no change
  recorded for the file, `tego rules undo` exits 1, `[no-change]`.
- Ctrl-C at the `Type undo to confirm:` prompt ends it at once, exit 1, `[not-confirmed]`, with nothing written; a word
  typed after the interrupt is not read.
- The journal records the undo with the writer `cli` (`RevertReq.Via`; any other word is refused). Version one does not
  lift the live blocks the undone change placed on running runs: it lists them and the `tego unblock <run> <kind> -- <value>`
  command that ends each. The dashboard's Undo still offers to lift them.

## Learning a first contract from a run (`tego rules learn`, 2026-10-06)

`tego rules learn <run> [--save <name> | --out <file>] [--allow-host <host>[:<port>]]... [--reads on|off] [--workspace <dir>]` (FEATURES C9, E65) reads a finished run's ledger, an observe-only
`tego watch -- <agent>` run for instance, and prints a boundary contract PROPOSED from what the run did: it allows that
and no more. It is deterministic over the record and calls no model. It only ever proposes: you read it, you edit it,
`tego rules check` it, and only then run the agent under it (`tego watch --boundary <file> -- <agent>`). Without `--out`
the proposal is printed; `--out <file>` writes a new file, mode 0600, and refuses to replace one (exit 1 `[exists]`).
Keep the file outside the agent's workspace: tego refuses a contract the agent could rewrite, and `learn` warns when
`--out` is inside one of the proposal's own `fs.write` entries.

`--save <name>` (2026-11-10) writes the proposal as the agent `<name>` of the user registry
(`~/.config/tego/agents/<name>.yaml` by default, the folder made 0700, the file 0600), with `name: <name>`, so
`tego run <name>` finds it. It compiles the proposal first and refuses, writing nothing (exit 1), a name that is not
free from the working directory or from the run's own folder, where its `next:` line runs `tego run <name>` (a name a
registry already resolves, or one `tego run` would find ambiguous there, such as a file of that name in the folder), a
file that would lie inside one of the proposal's own `fs.write` entries, and a proposal that does not compile. A name
that starts with `-` is exit 2, since `tego run` would read it as a flag. It refuses inside a governed run (125
`[governed]`): an agent held by Tego does not save the contract it will be held to; and as root for another user
under sudo (125 `[privilege]`): the file would be root's, in that user's registry, where their own `tego run` cannot
read it. `--reads on` adds `reason: {reads: on}`: at tier 1 a read the contract refuses then has a ledger line
under every record level, at the cost ADR 0077 measured (each read open about 17 µs more). *Amended 2026-11-10:* `--save` writes `reason: {reads: on}` by default, so a newcomer sees, on every run, the read
the contract refused; one stderr line after the save says what it costs (each read open about 17 µs more, the offline
Claude Code workload 19 % slower), and `--reads off` leaves it out. The printed proposal and `--out` keep the
contract's default unless `--reads on` is given, and a contract already saved does not change. The `next:` line of
`tego rules learn <run>` repeats `--workspace` (as a full path), each `--allow-host` and `--reads` when they were given, and
says that the saved contract records refused reads, so its `--save` writes the proposal printed with that one
`reason:` block added; after `--out <file>` it names a file with no `/` as `./<file>`, which `tego run` reads as a
path, never as an agent's name.

`--allow-host <host>` or `--allow-host <host>:<port>` (2026-11-10, repeatable, at most 8) names the service a run
reached at some of its addresses. A watched run's record holds the address a program connected to, never the name it
looked up, so without it the proposal lists addresses, and the next run, which may pick another address of the same
answer, can be refused. Learn looks each name up here, now, within 2 s, through the resolver a run's start uses (Go's
system resolver, as `tego run` compiles with; a machine config's `resolver:` setting names the servers the agent may
ask and changes neither), and writes `proto://<host>:<port>` in place of every TCP or UDP address the run reached that
the answer holds, on the protocols and ports the run used (with `:<port>`, that port only). Each entry's comment says
what the name resolves to here now and which addresses the run reached it covers; tego does not know which name the
run looked up for an address, nor whether the run's own lookup gave the same answer, and on a shared address (a CDN)
an entry by name reaches every site served there. A UDP entry by name allows UDP, QUIC included, to every address of
the name, and keeps the probe note. stderr says, per name, how many addresses it resolves to and what the run reached
there that it now allows, and, for every address still allowed by address, names them and `--allow-host <host>`. When
the leak rule withheld a destination, that line names no `--allow-host` (learn refuses a name that also stands for a
withheld address), and one more warning says which destination was withheld and why, that a run under the contract is
refused it, and the two ways that work, both your own explicit act: write the host's name under `net.allow` in the
saved file, or, after a run under it is refused that connection, `tego rule <run> <line> --allow`, with the line
`tego events <run> --verdict refused` shows (*2026-11-11*: the warning used to name `--allow-host`,
which learn then refused). Nothing re-admits a withheld destination by itself.
Learn never picks a name itself and never asks DNS for the name of an address. Every name given is written where it
covers an address, two names for one address included. The naming comes before the leak rule's withhold, so a name
never admits again an address the rule withheld. Learn writes nothing, prints no proposal and exits 1 (`[allow-host]`)
when a name does not resolve within 2 s (where DNS answers that it does not exist or has no addresses, a run under it
would not start either; a run's start gives each name 3 s, so a slow name may still start one), covers no address the
run reached (the message gives the run's age: the name may be wrong, or its addresses moved), answers with a private
address (RFC 1918, RFC 6598, fc00::/7) the run did not reach under it, or answers with an address the leak rule
withheld. A private address in the machine config's `denied_resolved_addresses` is not counted: no name admits it.
The private check is made at learn time only; what a run allows is decided by the name's answer when that run starts
(agent-contract R18). An address no entry by name admits (loopback, link-local, a cloud metadata address, or one in a
range of the machine config's `denied_resolved_addresses`, which compile drops from a name's answer) stays an address
even when the answer holds it. With `--allow-host`, a machine config that does not load is exit 125
(`[config-untrusted]`): those ranges are then unknown. An address, a pattern, a URL, port 0 or a ninth name is a usage
error (2).
When the proposal still allows addresses and learn's leak rule found no destination the run's secrets may have gone
to (`learn.Proposal.SuggestHosts`), the `next:` line after `tego watch` and after `tego rules learn <run>`, and `tego
setup`'s learn step, say that `--allow-host NAME` allows a host by its name; the command itself runs as printed. For a run
whose secrets may have gone somewhere they do not say it: a name whose answer holds an address learn withheld
is refused, and a suggestion never asks you to name it (*2026-11-11*, a guest walk of ADR 0142's amendment). When learn refuses a name
(exit 1, nothing written), its `next:` line is the same command without the names it refused. Learn leaves the machine's resolver
out of `net.allow` (port 53 of an address whose every line in the record the engine named `net.resolver`, such as
NetworkManager's 10.0.2.3 on AlmaLinux 9.8; a comment under `net:` names it) when another TCP or UDP entry stays:
tego allows the run's resolver itself, before any entry (SEMANTICS §5), so a run on the machine it was learned on
still looks names up. An entry kept there would admit that address
on any network the contract is copied to. With no other TCP or UDP entry (a run that only looked names up), the
resolver stays the address it is, with a note that says why: the Landlock layer of a Tego from before 2026-12-24
grants port 53 only beside a TCP or UDP entry, so without one, from Linux 7.2 (Landlock ABI 10), it may refuse a lookup
the run sends over UDP to an address. This Tego grants port 53 wherever the run has its resolver (ADR 0179), so it needs
no such entry, and you can remove it where every machine that runs the contract has this version. The dashboard
puts it back the same way when it withholds the last such entry. Where it is left out, a run is refused that address
only where its resolver is another one (another network, a changed `/etc/resolv.conf` or machine config `resolver:`
list) or its contract sets `net.dns.mode: off` or `broker`. Port 53 of an address with any other line is proposed
like any connect, and counted as an address to name; the resolver never is, and `--allow-host` with a name that
stands only for it exits 1. *Changed 2026-11-11; until then learn kept the resolver as an address.*

In a terminal, `watch`, `learn`, `run`, `adopt`, `agents`, `test`, `doctor` and `setup` end with a `next:` block on stderr:
a line that starts `next: ` and, on the line after it, the one command to type, indented two spaces. It is guidance,
not output: `TEGO_HINTS=off` turns it off, `TEGO_HINTS=on` turns it on where stderr is not a terminal, and it is never
printed with `--json`, `--no-summary`, inside a governed run or after a usage or tego error. The `reads:` line after a
run's summary is a fact, printed whatever `TEGO_HINTS` says: it is decided from the run's `run_start.reads_notified`
alone and says when a read the contract refused left no line (`reason-off`, `no-supervisor`) or when the record does
not say (a record older than the field). `tego session show --json` carries that field as `reads_notified`. `tego setup`
(2026-11-11, ADR 0142, `docs/user/setup-details.md`) lists the six steps from install to an enforced run, each with the fact that
decided it, and names the next one; it stores its machine check in `~/.tego/state/check.json`, which `tego machine check`
never writes.

What it proposes, and what it never does:
- `command` is the run's. `fs.write` is the directories under the **workspace** (the run's working directory, or
  `--workspace`) that the run wrote to, merged to the outermost, never a broader one and never tego's own state
  (the run's record, the ledger root, `~/.tego`, `/run/tego`); plus `/dev/null` and `/dev/tty` when the run opened
  them. A write outside the workspace is not allowed, only listed, which is usually the agent's own config or cache
  directory: point that inside the workspace and learn again, or give `--workspace` a directory that holds both.
- `exec.allow` is the distinct programs the run started, as absolute paths, except the agent's own first program. The
  record keeps no line for a directory a PATH search tried that holds no such name (`run_end`'s
  `supervisor.exec_missing` counts them), except at tiers cgroup and bpflsm for a directory whose search permission
  the supervisor cannot read for the agent (on NFS, FUSE, ZFS or another filesystem outside supervisor R16b's closed
  list, or behind an access ACL), whose misses keep their lines; of the rest, only the one that ran is listed: the
  attempt whose path is a program on this machine (a regular file with an execute bit, links followed, as `tego rules check` checks a path
  entry), not the last one recorded, since a record taken before 2026-10-16 could hold a search's attempts out of order
  (`/usr/sbin/bash` after the `/usr/bin/bash` that ran) and has a line for each miss. A program that is not on this
  machine when you learn (a search's miss in such a record, a file the run removed) and a `/proc` path
  (`/proc/self/exe`, which `tego rules check` refuses, `exec-proc`; a program that re-executes itself that way is admitted
  by its own entry) are listed, not allowed, so the proposal compiles. A program that makes a mount namespace (`bwrap`,
  `unshare`, `podman`, `runc`, `crun`, `buildah`) is listed, not allowed: it fails inside a Landlock domain, and an
  agent's own sandbox probes it at start-up. *Amended 2026-10-16.*
- `net.allow` is the TCP and UDP endpoints connected to. The ledger holds the address a program connected to, never the
  host name it asked for, so the entries are addresses, a service's addresses change, and the file says how to allow
  it by name instead (`tcp://api.example.com:443`, which tego resolves when the run starts and again every minute;
  "Allow a service by its name" below says which of the name's addresses a run may then reach). DNS to the machine's
  resolver needs no entry. A UDP connect to port 0, 9 or 65535 is a route probe (a name lookup connects a UDP socket to
  each address it got, to choose among them, and sends nothing; the ports are glibc's when the program names no service,
  Go's and musl's): all of them are one `observed, not allowed` line, unless the record has a datagram sent there. The
  record does not show sends on a connected socket, so a UDP connect to an address
  and port the run also reached over TCP is kept, with a note that it may be glibc's own probe (made on the service's
  port) rather than QUIC: remove it unless the agent speaks UDP there. *Amended 2026-10-16.* A proposal that allows an
  address now says so first, in its header and on stderr (and the dashboard's plan from a run says it as a note): one
  name often has several addresses, a program picks among them anew each run, so a later run can be refused a
  connection this run made; write the name instead. A UDP connect on a port the run reached over TCP at another
  address is marked as possibly glibc's probe of another answer of the same lookup, which a later run may use over
  TCP. A run under a contract that allows a host by name records that name on each connect it allowed, and the
  proposal writes the name once, not its addresses of the day. *Amended 2026-11-10.*
- **Dangerous endpoints are never allowed**, only reported as `observed, not allowed`: the D-Bus session and system
  buses, systemd's private socket, gpg-agent and its ssh socket, an ssh-agent socket, X11 sockets, the Docker, Podman
  and containerd sockets, raw sockets, and any unix socket a built-in refusal refuses (any socket under `/run/user/<uid>`,
  tmux, screen and Tego's own sockets), whether or not the run created it.
- `limits` are suggested in comments (memory about twice the run's peak, pids four times, wall three times how long it
  lasted), never written as limits. `fs.deny_read` is never touched: the built-in list applies, so a read the run made
  of a path on it will now be refused. Reads are not listed. `env`, `models`, `capture` and `tier` are not learned:
  the record does not say which variables a program read.
- **A proposal leaves env and reads open, and says so** in its header and on stderr: with no `env.pass` list every
  variable of the launcher's environment reaches the agent but those that look like credentials (a run leaves them out
  unless `env.keep` names them), and the agent can read any file the
  built-in list does not name. A secret it can read can leave through any address the proposal allows. Add `env.pass`
  and `fs.deny_read` yourself. The one `env.keep` a proposal writes is for a run whose command was Claude Code or
  Codex: the sign-in variables Tego knows that agent reads (`CLAUDE_CODE_OAUTH_TOKEN` and `ANTHROPIC_API_KEY`, or
  `OPENAI_API_KEY` and `CODEX_API_KEY`), so the first run under the proposal still hands the agent its own key; the
  header names them. A command that starts the agent through another program (a shell, `npx`) gets none.
- **A place first reached next to a secret read is not proposed** (the leak rule, the same "secret read, then send"
  rule as the dashboard's verdict). An address off the contract whose first contact lies within 5 s and 16
  ledger lines of a secret touch, when the run opened a secret for reading next to such a place, is listed as
  `observed, not allowed`, the file opens with a `# WARNING` line, and stderr says the same. Every such open counts,
  not only the first. A secret is a path by its name (`secretpath`) or by the rule that decided the line. An open for
  reading is the receipt's test (`secretpath.ReadOpen`): a create, an unlink, a rename, a write-only or a failed open
  reads nothing. A watched line carries no return, so the words are "opened for reading, or tried to".
  What the rule cannot do, and the warning or header says: a destination recorded only by host name has no address to
  compare with an entry, so the warning asks you to check every `net.allow` entry; a unix socket is reported and stays
  proposed (it may be the agent's own); port 53 on this machine, a resolver the engine named (`net.resolver`) and the
  system lookup sockets are not judged; port 53 elsewhere is judged and left out with a warning of its own, since the
  port alone says nothing and tego allows the machine's resolvers itself; a place first reached before the read is not caught, nor a secret
  renamed to a plain name and read there; and it goes by file names and closeness, so it proves nothing either way.
  It can also withhold the agent's own service, when the agent reads its token and calls its service at once on a
  watched run: add that address back by hand. Which addresses are withheld comes from the
  recording alone, so two recordings of one agent can withhold different ones: a site that answers from several addresses
  (an IPv4 and an IPv6 one, or a CDN's rotating set), tried in another order or at another time, puts other addresses
  within 16 lines and 5 seconds of the secret read (acceptance 3, 2026-11-11: one walk withheld only an IPv6 probe, the
  next recording `104.20.23.154:443`). `tego learn` over one recording gives the same proposal every time (a test runs
  it 200 times over a record that reaches many addresses; until 2026-11-11 its warnings and counts did not, for an address two leaks stood for, one
  by name and one by address: which leak owned the exclusion followed map order; the addresses kept and left out did not change); the learn warning says the set comes from that recording.
  The receipt of a later run does not yet say that a refused destination was one learn withheld. A watched run is judged on its own here, while the dashboard judges it
  against the enforced run of its pair.
- Every entry says how many times it was seen. The header says which run it came from, that it is a proposal for a
  person to review, and lists what was left out and why. A refused or failed action in the record is never proposed.

The proposal is only as good as the run was representative, and everything the agent did while it was watched is in
it: read every entry. It is built from the agent's own recorded behaviour, so a name with a control character or a
pattern in it is reported, never copied into a list. The file is YAML `tego rules check` reads; paths are as recorded,
and tego follows symlinks when it compiles. Verified 2026-10-06 against the real Claude Code 2.1.290 and Codex 0.159.2
start-up ledgers (internal/check/learn/testdata), and by running a script under its own proposal at tier 1: nothing
refused.

When a learned contract refuses a connect to a destination it withheld,
`tego receipt` and the dashboard's Receipt tab explain it beside that refusal.
The sentence says what this run's contract claims: learn withheld the exact
protocol, address and port after a secret read near a send in the named watched
run. That is a warning to review, not proof of a leak. Only a default-deny
connect refusal qualifies; a missing network operation means connect. Bind, listen, sendmsg and accept get no
such sentence. If you recognize the destination as the agent's own service,
review the printed `tego rule <run> <seq> --allow` command; `--dry-run`
shows its change first, it asks before it writes (`--yes` without a terminal),
and allowing it affects the next run only.

Learn's optional `learn` block is editable history (GAPS C66). A hand edit must
keep the list sorted in byte order, with one distinct canonical TCP/UDP IP
endpoint per line, a nonzero port, no zone and a valid source run id. Use
lower-case compressed IPv6 spelling and write mapped IPv4 addresses as IPv4.
Keep 1 to 100000 endpoints, or remove the whole `learn` key to omit history.
An invalid run id or endpoint list stops contract loading: the error names the
file and line at `learn.run`, `learn.withheld` or `learn.withheld[N]` (zero-based) and says how to fix
it. A valid edit can add, remove or leave stale history, but it grants and refuses
nothing. Changing only history changes `contract_hash`, so it no longer matches
an approval of the old hash. A receipt cannot prove the contract is the proposal
learn wrote, that its claimed source run exists, or that withholding caused the refusal. Edits after
launch do not alter the recorded history. Older learned files have only comments
and get no such sentence; learn the watched run again to write history. Contracts
read from stdin and generated contracts, including `tego watch -- cmd` without
`--boundary`, record no source and get no such sentence. A binary predating this
key refuses it as an unknown contract field.

## Unattended runs: what to put in the contract (2026-10-06)

A run nobody watches ends in one of four ways: the agent finishes, a limit ends it, the kernel ends it (memory,
tasks), or tego stops it because it can no longer keep the record. Everything in between is the contract's. This
section is what the custom-agent proof (test/poc/custom-agent/, run at tier `landlock`, an ordinary user, no root) found a contract for such a run needs. The numbers are measured on one box (Linux
6.17, Landlock ABI 7) with a Python agent that opens about 45 files a second, and say so where they matter.

**Start from the agent's own record.** `tego watch -- <agent>` with no boundary records everything it does; `tego
learn <run> --out <file>` drafts a contract from it. The draft allows what the run did and no more, and the run may
have done what you do not want (the custom agent's draft allowed its `git push` and its connection to a port nobody
should reach, because the record-only run made both): read every entry and delete the ones you did not mean to grant.
It can also list a `PATH`-search miss as a program that ran (`/usr/sbin/bash`, which does not exist; in five of eight
drafts here), which `tego rules check` rejects as `[path-missing]`: delete the line. It never writes `models`, `capture`,
`limits`, `ask`, `record` or `env`, and it adds nothing to `fs.deny_read` beyond the built-in list, so the secrets in
reach are yours to name. Then `tego rules check <contract>` and `tego rules check <contract> --test <table>` (one row per
action the boundary must refuse or allow; nothing runs): put both in the launch script and refuse to start the night
if either fails.

**Route the model through the forwarder, or `tokens`, `cost_usd` and `repeats` count nothing.** Declare the provider
under `models:`, set `capture: forwarder`, leave the model host out of `net.allow`, and have the agent honour the
provider's base-URL variable (`ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`): tego then records every call (`ssl_request`,
`ssl_response`, a `decision` per tool call the model asks for) and counts them, and a connection straight to the
declared host is refused, so the agent cannot spend unseen, only fail. A budget the contract declares with nothing to
count it is refused: `tego rules check` reports it `[budget-unmetered]`, and `tego run` exits 125 `[budget-unmetered]`
before the agent starts, naming the cause and the fix (see "Model budgets need something to count them" below).
`cost_usd` also needs the machine config's price table (`prices:`) with at least one model priced; without one a
declared `cost_usd` budget is refused the same way, and a model the table does not name is charged at the dearest
price it has ("The price table" below; `examples/prices.example.yaml` is one to start from). Only a budget a machine `limits:` ceiling alone imposes runs with nothing to count it, recording
`gap what=record why=budget-unmetered` and drawing an `[unenforced]` compile warning: in a launch script, treat any
`[unenforced]` or `[budget-unmetered]` line as a failure.

**Allow a service by its name; a name follows its addresses for five minutes (2026-12-19, ADR 0176).** A `net.allow`
entry such as `tcp://api.example.com:443` is looked up when the run starts and again every 60 seconds (checked every 5
seconds, each lookup given 3 seconds). The entry admits the addresses of the latest answer, and each address of an
earlier answer for five minutes after tego's last lookup that returned it. So a program that looked the name up a
little earlier, or that dials an address it kept in a cache or a connection pool, is not refused when the name's answer
changes under it; before, each lookup replaced the addresses, and a long run was refused an allowed host now and then.
You do not need the provider's address range beside the name for that.

What it costs, and its bounds: an address stays reachable on the entry's port for up to five minutes after the name
stopped answering it (it was about a minute), so if the address passes to someone else in those minutes the run can
reach them there. One entry keeps at most 32 such addresses, and one run 256 over its `net.allow` entries and its MCP
servers' `url` entries (its `net.ask` entries have their own 256), the ones answered longest ago going first; the latest
answer is always kept whole. `net.dns: {max_stale: <time>}` shortens the five minutes to 60 seconds plus
that time when that is less (`max_stale: 0s`: 60 seconds after the last lookup that returned the address, a few seconds
after the lookup that dropped it); nothing lengthens it. A lookup that fails renews nothing: the latest answer stays, as
before, and earlier addresses still run out. The classes a host name never admits (loopback, the metadata endpoint,
this machine's own addresses, a private address after a public first answer) are refused for an earlier address as
for a latest one, a live block on the name refuses both, and a `net.ask` name follows the same rule: a person is asked
about an earlier address for those minutes. The record's line names the entry and the address, as before; it does not
say whether the address came from the latest answer or an earlier one. At tiers `cgroup` and `bpflsm` (Plus and Max)
the kernel's own rows hold the same addresses and lose an earlier one at tego's next 5-second check after its time,
later while that check's lookups wait on a resolver that does not answer, or while the rows cannot be rewritten (tego's
own log warns); every connect tego decides itself, at every tier, is held to the five minutes exactly. The clock does
not run while the machine is asleep: after a resume an address has the rest of its five minutes.

**An address tego does not know yet is looked up before it is refused (2026-12-25).** Tego does not see the answers
your programs get, so the name can give a program an address that no lookup of tego's returned. When a connect or a send
names such an address on a port the contract allows for a name, tego looks the names of that port up at once, waits for
the answers, and decides again; if the address is among them, the connect goes through. With a resolver on the machine or
its network that takes a few milliseconds. A resolver that does not answer costs one connect 2 seconds, and the connects
after it are not made to wait until the name is answered again. A program that runs everything in one thread (Node,
Python's `asyncio`) stands still for that time, also with a non-blocking socket. The bounds: a name is looked up this
way once in 2 seconds at most, a run starts at most 30 such rounds a minute, connects to at most eight addresses wait at
a time, and an address the names did not answer is refused without another lookup for a minute. The rounds are the run's,
over all ports together: a program that tries many addresses on one port uses them up for the others too. A batch of
datagrams (`sendmmsg`) does not wait: it is refused, and finds the address when it is sent again. This is the same for
`net.ask` names, where a person is then asked, and at every tier; at tiers `cgroup` and `bpflsm`, which need root, the
kernel's rows hold the address before the connect goes on.

**Tego asks before your program does (2026-12-25).** A resolver can give the first one who asks after a cached answer ran
out an address that nobody is given again; a lookup afterwards does not find it. So when a program turns to the machine's
resolver, tego looks the contract's host names up first, and the program's question waits for that, 250 milliseconds at
most. Tego does not read the question, so it looks up every host name of the contract whose last answer is older than 5
seconds (2 seconds for a name whose address has changed in this run), in at most 30 rounds a minute. With ten names that
is ten lookups for a program that asks once. While a program asks all the time it is about 140 a minute when two of the
names change their address, and 300 when all do. However many names there are, it is not more than about 1,200 a minute,
and as many again for addresses that were refused. A resolver
that keeps answers, as `systemd-resolved` does, sends few of them on; with one that keeps nothing they are queries on
your network. A contract without host names, a model's included, and `net.dns: {mode: off}` or `broker`, have none of this.

What is still refused: an address that tego's lookup does not get either. A service that answers every lookup from a large
pool without a resolver's cache between (an object store, some CDNs) can hand your program one address and tego another;
such a service still needs its published range in the contract (GAPS C90). A program that keeps one socket to the resolver
open, or asks a DNS server of its own, is not seen asking.
*Added 2026-12-25:* the refusal says so. On a port the contract allows for a name, the reason the agent reads and the
receipt add that the address is "an address Tego's own lookups of api.example.com did not return" (two names at most are
written out, then how many more). Tego cannot know which name the program meant, so the same words stand beside a
refused address that has nothing to do with the names. The names are those of `net.allow` and `net.ask` on that port, and
the words also stand beside a refusal on a model's port (rule `models.port[...]`). When the lookup had not ended in its 2
seconds, or the run had used its 30 rounds, the words say that instead ("an address Tego did not know for
api.example.com yet: Tego's own lookup had not ended"); the same connect a little later can pass.

**Limits: set each one above the worst healthy night.** The watcher checks a monotonic clock once a second and the
model traffic as it arrives, and ends the run with a `limit` event naming the ceiling and the value, `run_end
reason=limit`, exit 124. From the moment the budget is crossed to the end of the run the forwarder admits no new model request: it answers
one itself with `403`, `Tego refused this request: the run reached its limit (limits.repeats) ...`, records it as a refused
`net` line under rule `limits.<which>` and the limit's reason (`limit-repeats`), and sends nothing to the model (ADR 0037,
2026-11-25 note and its 2026-11-26 note); a request held for an approval, a route or a credential when the limit is crossed is refused when it is
released. No request is admitted once the limit line is recorded. In the record, a request admitted just before can be written after the limit line (its `mono_ns`, the time it arrived, is earlier), and a refusal can be written just before the limit line. If the limit line itself cannot be written, the door stays closed and the run is still ended: the record then holds the refusals, `run_end` with reason `limit`, exit 124, and no limit line. What this does not stop: requests already in flight when the limit is crossed finish and are recorded, and so can
the answers the agent gets in the time the record trails it. A budget is counted from the record, so an agent that calls without pausing keeps being answered until the record has counted the answer that crosses the limit, and nothing is admitted once the limit line is recorded. Measured with a test model that answers instantly: 0 to 4 responses after the limit line on a quiet host, 30 in one run and 118 of 200 calls in another on loaded hosts (the whole loop took about half a second). With a real model, which takes seconds per answer, that is zero or one call. Nothing but the record pipeline's speed bounds that time: its queues are bounded in events, not in time; a
`net.proxy` tunnel (CONNECT or WebSocket) that is already open keeps carrying traffic until the run ends, and such a tunnel is
refused only under `tokens`, `cost_usd` and `repeats` budgets, so a run with only `wall` or `stall_after` can have one open; a
model reached other than through the forwarder (a contract that pins `capture: uprobe`, a host the contract lets the agent
reach directly) is not refused, and its budget still ends the run at the kill. The kernel's limits are the run's cgroup, which every run has, root or not (tier `landlock`
needs a delegated cgroup; a missing controller refuses the run, naming it).

| Limit | At the limit | Measured here |
|---|---|---|
| `wall` | the whole run is killed, 124. A hard cap on elapsed time: the agent working or you typing does not move it; for an interactive session set `stall_after` and leave `wall` off or large | `wall: 12s` ended the run at 12.000 s |
| `stall_after` | no event for that long: killed, 124. A held ask, a streaming model response, a request Tego itself is holding on its way to the model (its own approval, route, credential, connect and TLS work: Tego's time, not the agent's silence; the clock restarts when the connection is ready, and a model that then goes silent still stalls the run) and, when the agent's stdin is your terminal, your typing count as activity (seen up to 8 s late: the kernel stamps a terminal's read time once per 8 s, so keep `stall_after` at a minute or more; tego reads no key) | a hung agent was ended 5.49 s after its last event with `stall_after: 5s` |
| `repeats` | the same tool call from the model that many times in a row (the tool and its arguments text, byte for byte; Anthropic's Messages API and, since 2026-12-17, OpenAI's Chat Completions and Responses APIs): killed, 124; new model requests are refused from the moment the limit is crossed, so none is admitted once the limit line is recorded | `repeats: 6` ended a runaway loop at its sixth call; a healthy loop's longest streak was 1 |
| `tokens` | input plus output tokens of the calls so far, cache tokens excluded: killed, 124. Counted only for the model API styles Tego reads usage from (below); an answer of another style ends the run, 125, saying why | `tokens: 300` ended at 317, the call that crossed it; the value equals the sum of the ledger's own usage |
| `cost_usd` | the same, priced: killed, 124 (the same styles) | `cost_usd: 0.002` ended at $0.002127, equal to the ledger's tokens priced by the table |
| `window` | not a limit of its own: with it, `tokens` and `cost_usd` are totals over the last `window` across every run of the agent, restarts included, and the run that crosses them is killed, 124 (below) | a restart after a run that spent 600 of 1000 tokens was ended at the 1000th of the two, `limit tokens 1100 over 1000` (unit proof on real ledgers; no kernel run) |
| `memory` | the kernel kills inside the cgroup, `run_end reason=oom`, 137 | a hog under `memory: 40MiB` reached the limit 38 times and was killed; peak exactly 40 MiB |
| `pids` | a refused fork ends the run, `reason=pids`, 137 (it does not wait for the agent to cope) | `pids: 16`: the 16th task's fork was refused and the run ended; peak 16 |
| `cpu` | throttled, never killed | `cpu: 0.25` over 6 s of a busy loop: 1.56 s of cpu, throttled 62 times |

**Which limit ended a run.** `tego events <run> --kind limit` shows the limits Tego itself trips: `wall`,
`stall_after`, `repeats`, `tokens`, `cost_usd`, and the machine's `record.max_run_bytes`. `memory` and `pids` are the
kernel's, on the run's cgroup, and write no `limit` line: the run's last line says them, `run_end` with `reason` `oom` or
`pids` (`tego events <run> --kind run_end`, or `end_reason` of `tego session show <run> --json`). A script that asks
whether a limit ended a run reads that reason, which is `limit`, `oom` or `pids` when one did. `oom` says the kernel
killed a process of the run for memory: on a machine that ran out of memory as a whole, that can happen to a run with no
`memory` limit.

Two things the limits do not do. `stall_after` reads events, and under `record: summary` a read of an allowed file is
not an event: an agent that is busy but only reads (a long search, a compile that writes nothing yet) is ended as
stalled after `stall_after` (measured: a reader was ended at 6.0 s of `stall_after: 5s` under summary, and ran its 14
s to the end under full). Use `record: full`, or a `stall_after` longer than twice the longest quiet phase. And a
limit set too low is a surprise at three in the morning: the agent's own peaks are in `tego status` (`resources:`),
which `tego rules learn` turns into a suggestion (twice the peak for memory, four times for pids, three times how long it
ran for wall).

**Decide in the contract; keep `ask` for the few that need a person.** A write under an `fs.ask` directory holds the
agent until `tego approve|deny [run] <ask_id>` or `ask.timeout` (5 minutes by default, 1 hour at most), then is refused,
recorded `ask-timeout`. Nothing remembers a timeout: the next try at the same file is held for the whole timeout again
(measured: 5 tries, 5 holds of 3.00 s, 15.2 s of a 16 s run), so an agent that retries spends the night held. Either
do not list the directory (the write is refused at once, like any write outside `fs.write`), or keep `ask.timeout`
short, and answer the first request of each kind with `--always`: `tego approve [run] <ask_id> --always` or `deny
--always` stands for the rest of that run (and for the agent's later runs when its contract sets `ask.remember`), for that operation, rule and exact target and no other (measured: 2 human
answers, 31 repeats answered at once as `standing:<ask id>`, the slowest in under 1 ms), and every automatic answer is
its own `ask` and `answer` pair in the ledger. A held ask is not a stall. Approvals are for file writes and TCP
connects; running a program is refused, not held.

**What the ledger costs.** One file per run, `<ledger_root>/<run>/events.jsonl`, appended and not rotated (unless the
machine config sets `record.segment_bytes`, which makes the record a row of segment files: "Splitting a run's record
into segment files", below), and capped only when the machine config sets `record.max_run_bytes` (below); `tego events --verify` reads it start to end. Measured over 2.0 hours for this agent: `record: full` (every open, reads included) 53 events a second, 754
bytes an event, 145 MB an hour, so 2.9 GB for 20 hours; `record: summary` (execs, writes, connections, refusals, model
calls) 12 events a second, 29 MB an hour, 0.57 GB for 20 hours. Tego's own process held 18 to 25 MB of resident
memory for either, with no growth over the two hours, a constant descriptor count and 1.8% (full) or 1.3% (summary) of
one core; the agent's recording cost is about 60 us for each open under `full` and 1 us under `summary` (about 17
us more with `reason.reads: on`, which tells tego of every read open at tier `landlock` and writes no line for an
allowed one; ADR 0077). A faster arm,
614 events a second for 71 minutes (2.6 million events, 69% of the events of 20 hours of the slow arm), grew no faster
per event. Size the disk under `ledger_root` for the estimate and twice again, and `retention` (30 days by default)
for what stays. When the ledger cannot take a line (a full disk, a quota; simulated with a file size limit) tego
stops the run rather than let it go unrecorded: the agent is killed, `tego run: the run's record is incomplete ...
[ledger]`, exit 125, and `tego status` reads `lost` because the `run_end` could not be written; what was written
still verifies. Reading the record back scans its bytes in proportion to its size. `status`, `measure` and `drift` fully
decode only the payloads their fold reads; a line the skim declines is decoded as before. The figures below are
historical full-decode measurements from the fast arm's ledger (1950 MB, 2.64 million events): `status` took
24.7 s, `measure` 25.4 s, `drift` 25.5 s and `events --verify` 34.6 s; the 36 s estimate for a 20-hour slow-arm ledger
(3.8 million events) is historical too. Current read times were not measured again on a quiet box. `events --last`
reads from the end and stops at its answer (about 60 us on a 137,200-event run), so its time is the distance from the
end to the answer, not the ledger's length.

**What else can go wrong at night, and what tego does** (each measured):
- the model endpoint goes away: each call it cannot answer is a `gap what=capture why=malformed`, the agent's retries
  are events (so `stall_after` does not fire), and the run goes on; nothing is spent, so no token or cost limit trips;
- the launcher is killed (`kill -9`): the agent dies with it, the run reads `lost` until the next `tego run`, `stop`
  or `gc` sweeps it and ends it `orphaned`, exit 125; its ledger verifies, and a `gap what=record why=launcher-lost`
  says its last lines may be missing, as lines not yet on disk or still in the launcher's queue go with it;
- you stop it: `tego session stop <run>` (or `tego session stop --agent <name>`, every live run of that agent) from another terminal
  ends it at once, `run_end reason=stopped`, exit 143;
- the agent exits while something it started still runs (a `setsid` child, a disowned `npm run dev &`): the run ends
  `stop_grace` after the agent's exit, the rest killed and named in run_end's `detail`, with the agent's own exit
  code (`keep_descendants: true` in the contract keeps the run going as long as any of them lives, for a
  launcher that daemonizes on purpose);
- the machine reboots: the run is over, and nothing resumes it. Start the night from a unit that restarts the whole
  command (below).

**Agents that run all the time: a systemd user unit (2026-10-26).**
`examples/systemd/tego-agent@.service` runs one
agent from your user registry per instance (`tego-agent@retriever` runs `~/.config/tego/agents/retriever.yaml`), each
restart a new run with its own ledger under the same ledger root. `Delegate=yes` asks the user manager to
enable its delegated controllers along the unit's ancestors, including `user@UID.service`. Tego's run scopes
live separately under `user@UID.service/tego.slice`, which then inherits those controllers. On RHEL 9,
delegating cpu to user@ alone did not activate it for that slice; the service request also matters (GAPS B15).
Its exit-status keys follow `tego run`'s exit
codes, checked against `pkg/spec/identity` by `TestUnitTemplateExitStatuses`: a crash, a limit (124) or a kill by memory or pids (137) is
restarted (`Restart=on-failure`, 10 s apart, at most 12 times in 30 minutes); `tego session stop --agent retriever` ends the run
143, which `RestartPreventExitStatus=143 125` keeps from restarting and `SuccessExitStatus=143` leaves inactive, not
failed; `systemctl --user stop` sends SIGTERM to tego alone (`KillMode=mixed`), which forwards it and keeps
`stop_grace`, so an agent that dies of it is 143 too; a run tego refused to start or could not record (125) is not
retried. Checked by hand on the user manager with these keys: a stop by name left the unit `inactive`,
`Result=success`, with no restart; `systemctl --user stop` the same; an agent exiting 7 with two sleeps left behind was
restarted every `stop_grace` + `RestartSec`. The template now uses `tego run --service`: an intentional `tego session stop` exits 143 even when
`stop_grace` expires and the agent is killed. Its ledger still records exit 137 and escalation; a memory or pids kill
still exits 137 and restarts. A run that was asked to stop exits 143 also when a memory kill or a limit ended it first,
and its ledger says what did (*amended 2026-12-25:* it exited 137 or 124, so an agent stopped at its memory limit was
started again). Without `--service`, the normal exit codes remain. A `systemctl stop` is an explicit
stop job and systemd does not restart it. A failed record or chain anchor still exits 125. The user manager runs only while you are logged in unless linger is on (`loginctl
enable-linger $USER`).

**A planned restart, once a day (2026-11-02).** `examples/systemd/tego-agent-restart@.timer` starts
`tego-agent-restart@.service` at midnight, which runs `systemctl --user try-restart tego-agent@<name>`: the agent's unit
is stopped as `systemctl --user stop` stops it (SIGTERM to tego, which forwards it and keeps `stop_grace`) and started
again, so the agent goes on as a new run with a new ledger, and its budgets and standing answers start over, unless its contract sets `limits.window` or `ask.remember`. So do its
live controls: the new run starts from its contract alone, so a `tego session pause` is undone and every live block (`tego
block`, the dashboard's Block now) is dropped, and what was refused live is allowed again wherever the contract allows
it. A block that must outlast the restart belongs in the contract; with a person steering the run live, leave the timer
off.
`try-restart` leaves an agent that is not running as it is, so a `tego session stop --agent` stays a stop and a failed unit
stays failed; a restart missed while the user manager was not running is not made up when it starts. Enable it per
agent, `systemctl --user enable --now tego-agent-restart@retriever.timer`; to move it, a drop-in empties `OnCalendar=`
and sets another (a second `OnCalendar=` alone adds a restart). Checked on the user manager (systemd 257) with the
template's keys and a stand-in for tego that ends 143 on SIGTERM: the restart ended the run and started a new one with
no failure counted (`NRestarts=0`), and left a stopped or a failed unit alone. Two other ways to end a run on time are
not this. `RuntimeMaxSec=` in the agent's unit stops it with SIGTERM at that limit, an agent that dies of it ends the
run 143, which `RestartPreventExitStatus` keeps from restarting, and the unit is left `failed` (`Result=timeout`, no
restart, in the same check), so the agent stays down. A `wall` in the contract's `limits` is restarted, as any limit
(124), but it ends the run with `cgroup.kill`, no SIGTERM first, and records a `limit` each time
(`examples/demo/contracts/always-on.yaml` uses `wall: 1h` so).

**A budget for a day, across restarts (2026-11-24, ADR 0165).** `limits: {cost_usd: 5, window: 24h}` makes `cost_usd`
(and `tokens`) a total over any 24 hours across every run of that agent, so a unit that restarts the agent twelve times
in half an hour spends $5, not $60. The agent is the one `tego run --agent NAME` names (in the project registry, that name
beside its file, so the same name in two folders is two agents), or the contract file's path; `--agent NAME` and the same
file by path are two agents with two budgets, so keep the form your unit uses. A contract tego generated has no name to
count under and is refused, and so is a record-only run (`--observe`): its agent could reach the records the count is read
from. Before the run starts, tego reads the agent's runs that did not end before the window began (proved by the `run_end`
that `chain.log` anchors, not by a file's date) from the ledger and counts every model response in them, checking each
ledger against its line in `chain.log`. A ledger of this agent that was edited or cut, one it cannot read, a run of the agent
still live (two would each count the other as zero), a `retention` shorter than the window (`tego gc` would remove runs the
window counts) and more than 512 MiB of this agent's ledgers in the window each refuse the start, exit 125
`[budget-window]` naming the run: a count that could be low is no cap. To clear a damaged run, restore it from a copy, or
move its directory out of the ledger root (which keeps the record and stops counting its spend); waiting does not help.
Another agent's damaged ledger never refuses a start. A run that ended with no line in `chain.log` (the anchor write
failed) is counted as its own verified chain holds it, and the start logs it. The ledger says what the run counted:
`gap what=limits why=window-carried count=N` right after `run_start` (when N is above 0), `window-unanchored` and
`window-unattributed` beside it when they apply, and the `limit` line's `value` is the window's total, which the record
spec's "A budget over a window" shows how to recompute from the records. What it cannot count is stated in the ADR: spend a
launcher lost when it was killed, responses the record could not write (a `gap` says so), runs a person removed, and a
clock set forward past the window. A restart into a full window is ended at its first model response, so a unit with
`Restart=on-failure` spends its `StartLimitBurst` and stops until `systemctl --user reset-failed` after the window has
room. Reading the ledgers costs about 50 microseconds a line (measured: 100,000 responses, 9.9 s), bounded at 512 MiB
of this agent's ledgers (one to two minutes), so a windowed agent belongs under `record: summary`. A held agent cannot
lower the count by writing: at tiers landlock, cgroup and bpflsm its appends to its own record and to `chain.log` are
refused. Another agent of the same account that runs observe-only is not held, and can hold the window lock or change
its mode; that only makes later starts refuse and never lowers the count.

#### Ledger space for an agent that never stops

A run's record is one file and one hash chain
unless you turn on `record.segment_bytes` (next section), so by default tego does not rotate it while the run lives;
instead the run ends at a size and the unit starts a new one. Set both
in the machine config the agents run under (the template's `TEGO_CONFIG` line, or `~/.tego/config.yaml`):

```yaml
record:
  max_run_bytes: 1GiB   # a run whose record and blobs reach it ends: exit 124, limit which=ledger_bytes
gc_interval: 24h        # at most once a day, a tego run start removes ended runs older than retention
retention: 14d
```

`record.max_run_bytes` is checked at each line the run records (and once a second), so a run passes it by the lines
in flight: a fork loop under `record: full` at a 64 KiB ceiling ended at 65,714 bytes. Blobs, the bodies split out of
large lines and the bodies uprobe capture stores, count, each stored once however often it repeats. The run ends as any limit does, `run_end reason limit` and exit 124, which
`Restart=on-failure` restarts as a new run with its own ledger, 10 s later; at the measured 145 MB an hour of `record:
full` (lines alone: a run's blobs bring the restart closer), 1 GiB is a restart about every 7 hours, and `tego events --verify` on a 1 GiB ledger takes about
19 s, `tego status` about 4 s (the old inference from a 82 MB ledger, measured on a shared machine at load 5 to 9, before and after status skipped the lines whose payload it does not use; its full-decode estimate was about 14 s). These per-GiB estimates are historical; they were not measured again on a quiet box after measure and drift gained their prefilters. `tego status <run>` ends with `ledger: <size> of <ceiling> (record.max_run_bytes)`, so a live run shows
how far it is from the restart (`--json`: `ledger_bytes`, `ledger_ceiling_bytes`). With `gc_interval` set, the first
`tego run` start after each interval runs `tego gc`'s pass (a unit's restart is such a start): it ends a lost run as
`orphaned`, and removes every ended or empty run older than `retention`, never one whose launcher still holds it,
however old. The same pass prunes the rule-change journal (`<ledger_root>/.rule-changes/`) to `retention`, but keeps
every line written since the oldest run still in the ledger root started, and every line that names such a run (a
live block placed on it), so an agent that runs for weeks keeps the changes its page lists and the blocks an Undo must
not lift; and each rules file keeps its newest 20 changes still standing while the file is there. A rules file the
pass cannot look at counts as there: one in a folder you cannot search, or one on a stale mount, which the pass waits
for at most 3 s and at most half of what is left of its 2 s, looking at the other files meanwhile; it prunes the rest
of the journal and logs which files it could not look at (`tego gc` says so on stderr). A pass started as root (`sudo "$(command -v tego)"
run`, as tiers 2 and 3 are) prunes the invoking user's journal as that user, looking at the rules files as that
user too: their uid and their group alone (`SUDO_GID`, else their passwd group, the group a root run's agent gets)
and no capability; a journal of any other user is left to them, which the pass logs. The automatic pass has a
cooperative 2 s budget, checked between runs and journal pruning operations. Temp cleanup precedes `journal.lock`;
the budget is checked before taking that lock. Once held, the journal read, filter and rewrite finish as one
operation, even after expiry, so short passes can commit progress. A blob removal already in progress also finishes.
A blocked filesystem call can delay return indefinitely, so this is not a hard startup timeout. A deadline in journal
pruning stops it at the next check and is logged as "pruning incomplete", including the error's own cause; it never
fails the starting run. A busy lock is named as busy alongside the deadline: the usual lock wait is 3 s, but the
start's remaining 2 s budget ends that wait sooner. Completed pruning stays committed, the journal stays consistent
and leftover blobs or locks can wait for the next pass. The next pass goes on from the oldest run left. If run cleanup spends
the whole budget on every pass, journal pruning can keep being deferred, with a log each time. `tego gc` has no
startup two-second budget; it reports journal errors on stderr and in JSON and keeps exit 0 for these per-item
failures. With no flags it is the same pass and counts as one. A removed run's line stays in
`~/.tego/chain.log` (a line per run, never rewritten), so every run left still verifies, and `tego events <removed
run> --verify` says its anchored ledger is missing rather than that it never ran. Without `gc_interval` nothing is
removed unless you run `tego gc`, and with it nothing is removed while no run starts: an agent that runs for weeks
without a restart makes no pass in that time. So once the runs take 5 GiB or more, `tego status` (not `--json`) and the
dashboard's Runs page say the size in one line, with `tego gc`, the command that removes the old ones: those past
`retention`, 30 days unless you set it. When none is that old, `tego gc --keep 7d` keeps the last 7 days; the line names
both. The size is the records and their blobs. It is counted at most once an hour, and again when the oldest run was
removed or there are fewer, for about 2 s: with more runs than that suffices for, the size is reckoned from those counted
and the line says "about". `tego status` keeps the number in `<ledger_root>/.runs-size`, the dashboard in memory.
With `gc_interval` set, `tego setup` and `tego dashboard` also make that timer for you when they start the dashboard (a transient user timer, `tego-gc`, `systemd-run --user`, running `tego gc` with the dashboard's `TEGO_CONFIG`); one that is already active, such as your own copy of the example, is left alone, and a machine with no systemd user manager has none. `examples/systemd/tego-gc.timer` runs the pass once a day whatever starts (its `tego-gc.service` is `tego gc` with no
flags, so it counts as the start's pass), and makes up a day missed while the user manager was not running
(`Persistent=true`): give the service the agents' `TEGO_CONFIG` line, then `systemctl --user enable --now
tego-gc.timer` (2026-11-02; checked on the user manager: the oneshot unit's pass removed an ended run older than
`retention`, exit 0). A machine config the pass cannot read whole (a layer it cannot open, trust or parse) removes
nothing: `tego gc` reports baseline UNKNOWN with the layer and cause, returns 125, and sweeps/deletes nothing,
since that layer may set the retention or ledger root. It gives missing owner mode bits back first when an agent took them
("Modes an agent took", below). Size the disk for `retention` days of restarts: for the agent above, 3.5 GB a day.

**While it runs.** `tego events <run> --follow` prints each line as the run appends it, checking the chain as it
goes, and exits 0 at `run_end`; a launcher killed mid-run is exit 125 `[run-lost]` rather than a wait that never
ends.

**The Rule column.** It names the entry of the contract that decided a line. A refusal that no entry named reads
`no rule allows it`; the record, `--json` and `--rule unmatched` call it `unmatched`.

**In the morning.** `tego session show <run>` (what it did on one screen: files written, refusals by rule, asks, tokens and
cost, and what the ledger could not cover, which `--json` names by a code a script can match, such as `capture-off`,
`missed-actions`, `messages-dropped` (an MCP message the relay dropped for its size; no action went unrecorded), `model-routes-kept` (the model routes could not be read and the routes read last stayed in force; no action went unrecorded), `ask-repeated` (an ask line repeated an ask id already asked: only the first counts) or `answer-unpaired` (an answer has no open ask: it came before its ask, names an id never asked, or is a second answer, and it is not counted as an answer) or `rules-uncertain`, which says a program the run's rules rely on was skipped or its skip counter
could not be read (ADR 0148); each gap also carries a `level`, `partial` (the ledger supports part of the field, so a
count is a floor or an estimate) or `none` (the ledger is silent on the field, so what is shown for it is not evidence), and a
field with no gap is complete; the receipt, `tego status` and the dashboard say a gap that may have lost actions, a
capture gap and a missing price in the same words, and a run whose agent was given no reason file (every run a root launcher starts: no runtime folder to put one in) in a note, with no entry in the coverage, since no action went unrecorded (`spec/receipt/receipt-v1.schema.json` publishes the receipt);
`--verify` checks the chain too), `tego status <run>` (state, how it ended,
events, `gaps:` and `live changes:` as the record spells them, `in words:` for what they mean, the same reading as the
receipt: whether actions may be missing, what is short if not, and what a person changed, and on a lost run that its
record may stop short; the run's resources), `tego events
<run> --last` (the last refusal, gap or limit), `tego events <run> --kind refused`, `tego drift <run>` (declared
against observed, per rule, with the same `gaps:`, `live changes:` and `in words:` lines, and every exec of a program
held in memory (`fileless`) or that ran a file the run itself wrote (`dropped`: the program, its `#!` interpreter or a
binary a loader ran, listed by the exec's own path), each with whether it was allowed or refused),
`tego measure <run>` (steps, tokens, estimated cost, wall), `tego events <run>
--verify`. In these and every other command that takes a run (`stop`, `ask`, `approve`, `deny`, `block`, `pause` and
the rest), `<run>` can be four or more characters from the end of the run id that no other run under the ledger root
has (`tego session show 28t5cy`), or its start up to four or more characters past `r-<host8>-`, which every run of this
machine begins with (`tego session show r-1a2b3c4d-0dmk`). Like a whole id, they are never read as a directory of that
name in the current directory; `./28t5cy` names that directory, and when there is one, a command that also takes a
run directory prints a note on stderr naming both. The name `tego session list` prints (`tego-sample-7f3a`: the agent,
a dash and the last four characters of the run id) is held to the same rule, so it also works in a directory you cannot
read. A refused `git push` is one refusal per directory of `PATH` that
the agent's own search tried (133 for 7 pushes here), and an exec by name is one event per directory tried: count
actions from the agent's own log and the `decision` events, not from refusals.

**Reading a receipt.** In Connections, a place is where the run connected: an address, a host name, a unix socket or
another socket family. Two kinds of connect are counted apart and never named as a place, in the receipt, in
`tego watch`'s `seen:` line and on the dashboard alike. Routine system lookups (nscd, systemd's userdb and resolved,
the D-Bus buses, a DNS lookup) are JSON `system_lookups`. Routine socket calls that name no place (JSON
`routine_sockets`) are a `connect` with `AF_UNSPEC`, which only resets a socket (glibc's getaddrinfo makes them
while it sorts addresses), the kernel's netlink socket (`family(16)`), where the C library reads the machine's
addresses, and address lookups that cannot send (rule `net.lookup-probe`: a name lookup asks the kernel for a route to
each address it got, on a socket Tego shut for sending first). The dashboard's Receipt tab shows both counts. A refused
one of either kind is listed under Refused actions, and a refused socket call is not counted in `routine_sockets` at
all: the supervisor refuses a send to an `AF_UNSPEC` address, whose interpretation depends on the socket's domain, and a
netlink send that is no route query.
In a record from before 2026-12-25 address lookups are refused. They are UDP connects and sent nothing, so the receipt's
first line and `tego run`'s closing line say them apart from what the agent tried: `refused 1 (no rule allows it 1) and 12 address lookups that sent nothing`. The dashboard's
verdict counts them with the routine lookups. They stay in the list, in the count by rule and in the totals of `--json`.
A UDP connect counts so only when the record is certain: port 0, 9 or 65535 (9 and 65535 from record revision 42 on,
which tells a datagram from a connect).
An observe run continues that `AF_UNSPEC` send instead: an attempted send whose destination and result were not
established. Its line carries rule `net.unspec-send`; the receipt and dashboard list it as a connection to
"unread address, AF_UNSPEC send", observed, and never count it as a routine socket call.
Under a `net:` section tego refuses every `setsockopt(TCP_ULP)`,
whatever the contract says (ADR 0018 (7)); Python's HTTPS on Ubuntu 24.04 tries kernel TLS so through OpenSSL, is
refused once, and falls back to OpenSSL's own TLS. The record names that refusal's rule `unmatched`, and it counts in every total and in `--json`'s `by_rule` as the
record says, but the receipt's words say it is built in ("built in, no rule allows it: kernel TLS ..."), and
`tego run`'s summary and the dashboard's Receipt tab name it `built in: kernel TLS` (`built in: TCP upper-layer
protocol` for another name), not "no rule allows it" alone: no rule can allow it. A run that does not
record refused reads (tier landlock with `reason.reads` off, the `reads:` line after the run) never says "Nothing was
refused.", in the terminal or on the dashboard's Receipt tab: it says "No recorded action was refused; this run does
not record refused reads", and with refusals it adds that a read it refused is not counted.

**Keeping a receipt and checking it later.** `--verify` checks a run against `~/.tego/chain.log`, so it works only
on the machine and account that ran it; in CI that file goes with the runner. When a run ends, `tego run` and
`tego watch` keep its bound receipt in the run's folder as `receipt.json` (mode 0600, the bytes `tego receipt <run> --json`
prints; a file already there is never replaced, and a run whose record could not be completed or that was interrupted
keeps none; `--no-summary` does not stop it), and `--verify` then also compares that file with the record and prints
`Kept receipt: <path> matches the record.`, or exits 1 naming what differs. The chain is checked first, so
the message says the record verified and only the kept copy differs (`[receipt-differs]`): an edited figure, a copy that
names a maker other than the tego that ran the run, any copy in a run recorded before revision 41 (v0.1.3 and
earlier kept none: an agent of such a run could have written it), a file that is no receipt, a link or a pipe. After an upgrade, or from a
build with uncommitted changes or no version stamp, the figures of a copy that names the run's own build cannot be compared
(only the exact build that kept the receipt does), so it says so in one line and exits 0 when the chain verified; such a
build keeps no `receipt.json`. A copy made in a later release's form, which this tego does not read, exits 125 and says
that only the copy is unchecked. In a mode that only records, an agent that can write its run's folder may put a
`receipt.json` there first: the run's end then says once that the name was taken, leaves the file, and `--verify` exits 1
for it. It is a kept copy, not evidence: whoever can write the folder can write both. To keep a receipt elsewhere: `tego session show <run> --json > receipt.json`. The record
is the folder's `events.jsonl`. `tego session show --check receipt.json <run folder> --json` compares these files without
reading chain.log.

New receipts retain `receipt_v:1` and use `binding.v:2`. The binding names the run, complete line count, head,
ended status, record bytes/SHA-256, release version/commit and limits. It also carries the compiled contract hash,
the recorded capability map, the producer executable hash and a checksum of the receipt itself. That last checksum
covers every receipt value except its own field, so editing a total without updating the checksum fails before the
record's totals are recomputed. This is consistency, not authenticity: anyone who edits the receipt alone can
recompute its checksum. Matching the record still requires the separate facts comparison. The compiled hash is
separate from the YAML file's hash and does not include runtime/command grants.

A generic comparison returns `match` or `match-unended`, exit 0. `match-unended` means the record has no `run_end`.
Exit 1 means mismatch, 2 bad usage and 125 that a required check could not run. A missing or unreadable record
now gives `cannot-check` and exit 125 in generic `--check` too, rather than mismatch and exit 1, unless a separate
check failed. Older binding-1 receipts still
check with their original shape and have no receipt checksum; their totals are compared only by `facts`. The
output's `binding_v` says which version was checked. An unknown binding version returns `cannot-check`, exit 125, never a match. A receipt with no binding cannot be checked this way. A receipt of a run whose record is split into segment files (`events.000000.jsonl` and on, a layout a later release writes) is binding 4, which binds the segments joined in order (`chain.bytes` and `chain.sha256` are what `cat events.*.jsonl | sha256sum` prints) and `chain.segments`, how many; a tego from before binding 4 gives it that same `cannot-check`. A run kept in one file is bound as it always was.

**Requiring a completed run.** Keep the launcher's `run-status.json` too. Request it at launch with
`tego run agent.yaml --status-file /absolute/protected/run-status.json`; choose a fresh directory outside the agent's
grants. Its existing parent must be owned by the launcher and mode 0700; the destination must be absent, and no
path component may be a symlink. Tego writes a new 0600 file and atomically renames it through the held parent
directory. `--status-file` with `--observe` is a usage error (2), because that mode does not protect the file from
the agent. With `--service`, every restart using the same path is refused because the destination already exists;
arrange a fresh path for each run. A failed final write returns 125. Then use `tego session show --check receipt.json <run folder> --require-ended --status-file
/absolute/protected/run-status.json --json`. Without an explicit `--status-file`, the checker looks in the run folder
and then its parent. The stricter mode requires `run_end`, a whole record and a matching status with
`removed:true,deferred:false`. A whole record is not the same as `coverage.complete`: a protection level's stated limit,
a list cut at its cap and, for a contract with no `models:`, the token count do not fail it, so a build or test job
passes; every other coverage gap fails it and is named in the `coverage` check ([which gaps
count](../spec/receipt/README.md#which-gaps---require-ended-counts)). It checks the run and kernel cgroup ID against the record. An unreadable record
or an unverified chain/head leaves ended and teardown not checked; unavailable required files give
`cannot-check`, exit 125 unless a separate check failed. Missing or malformed status also gives `cannot-check`,
exit 125; an unended record, deferred cleanup or an explicit removal refusal gives `mismatch`, exit 1. If comparison otherwise passes but a gap that counts is there, the result is `incomplete`, exit 1.
When the receipt was read successfully, its coverage is false and no passing `coverage` check says why that takes nothing
from the record, the text starts with **Incomplete**; JSON says `coverage_complete:false` whenever the receipt's coverage is
false. An unreadable receipt makes no coverage or binding-version statement. JSON `complete:true` is available only after
these ended-only checks pass with coverage true. A generic match keeps `complete:false`. The signed CI bundle still
requires complete coverage.

The status file is an assertion by the launcher about the scope it owned. The copied file cannot let a later reader
inspect that earlier machine. A collector on the run's machine still has to confirm that exact scope is absent.
Pre-scope refusal writes no status. A lost launcher may leave initial `removed:false,deferred:false` status or no
file; a later end marker alone cannot establish teardown. `removed:true` covers only that scope. It says nothing
about a process that left the scope or work through an allowed daemon (GAPS A8). An uncertain tier never claims
confirmed removal. The ten lifecycle checks have not been run in a virtual machine ([the list and the expected results](../spec/run-status/v1/README.md#lifecycle-checks-to-run-in-a-virtual-machine)).

Totals require Linux and the exact release version/commit named by `binding.receipt_by`. A different release,
missing version/commit or an inexact build (`+dirty`, commit `none`) gives exit 125 for totals comparison. The
producer executable hash is outside this build identity; another same-release asset may check it. Its hash is
listed in `not_compared` and must be checked independently against trusted release checksums. Cross-architecture
execution remains unmeasured.

`facts` computes the receipt again and compares every key and value. It takes only the documented inputs the
record cannot supply: price-table cost and unpriced-response numbers, the no-price-table state, and a live run's
clock. Each taken input is validated and listed in `not_compared`; dependent cost text, coverage and timing are
computed again and compared. A mismatch names the differing field before comparing `binding.receipt_sha256`,
so a resealed false total reports the total's field. Cost must be nonnegative, never `-0`; the unpriced count cannot exceed the record's
metered responses. A valid taken price input can change the resulting coverage: setting the only unpriced count
to zero, then recomputing its dependent fields and receipt checksum, can still match. The check reports that input
as taken. Preserve JSON number spellings: changing `1.5` to `1.50` is a mismatch. Binding costs
one more chain walk; a prior 20,002-line measurement was 0.6 s against 0.2 s without binding. These timings were not
remeasured for binding 2. Full coverage still does not establish complete observation, honest execution, authorship,
when the run happened or whether it is the expected job. Retain the receipt's tier, read notes, limits and lower bounds.

`tego session show --verify-ci <evidence> --expect <expected.json> --checksums <checksums.txt>` compares retained
local CI inputs. Supply expectations and release checksums independently of the evidence. This command does
not authenticate the checksums file or check its signature, and both text and JSON output state that limit.
A matching checksums digest means only that the given file matches the manifest. Producer and earlier signer
asset contradictions are mismatches (1); an unavailable checking release, commit or executable identity is
not checked (125 unless a separate mismatch was found). Before a full `match`, text identities are labelled
`Expected (not established):`. Bundle and certificate verification remain unavailable, so local consistency
alone cannot return a full match. Independent expectation/checksum inputs refuse every symlink path component,
including a symlinked `/home`, with exit 125; use their real, unlinked paths.

#### Splitting a run's record into segment files

By default a run's record is one `events.jsonl`. With `record.segment_bytes` set, the run's record is a row of files
instead, `events.000000.jsonl`, `events.000001.jsonl` and on, and the run folder has no `events.jsonl`:

```yaml
record:
  segment_bytes: 128MiB   # at least 64KiB; unset (the default) is one events.jsonl
```

Before it writes a line, the recorder checks whether the file it is writing holds that many bytes. If it does, it makes
the blobs and that file durable, creates the next file (never over one that exists), makes the folder entry durable,
and writes the line there. So a file ends with the line that took it past the size, and the next one starts with the
line after it. It is the same hash chain: the first line of a file carries on from the last line of the one before (`seq`
plus one, `prev` the last id), there is no marker line and no new kind of line, and the files joined, in order, are the
bytes one `events.jsonl` would have held, which `tego events --verify`, `tego receipt`, `tego status`, `tego events
--follow`, the dashboard and the CI receipt step all read as one record (`tego events --raw` writes that joined
record). `chain.log` is untouched: one `<run> <head>` line, as before.

Things to know before you turn it on:

- Whether a run is split is decided when it starts and does not change. A run already holding an `events.jsonl` stays
  one file whatever the setting is; a run started with the setting is split to its end, even if you take the setting out.
- `record.max_run_bytes` counts the whole run (every file and the blobs), not the file it is writing, so a ceiling still
  ends a run, and a run that ends there is still restarted as a new run by its unit. Splitting a record does not bound
  the disk by itself: old files are not removed while the run lives, only with the run (`retention`, `tego gc`).
- A run has at most 1,000,000 files (numbered 000000 to 999999). A run that reaches the last one goes on writing in it and says so once in tego's own
  log. At the smallest size, 64KiB, that is about 64 GB of record; at 128MiB it is more than a run will write.
- A rotation that cannot be made (a full disk, an fsync that fails, a name that is already taken in the run folder) never
  costs a line: the line is written into the file the run has, the cause is in tego's own log (`tego.log`, "the next
  segment was not started"), and the recorder tries again after the file has grown by an eighth of the size, at least
  512 bytes. The record stays valid; the file is longer than the size you set. A failed fsync is not forgotten when
  the retry succeeds: as in a one-file run, the run's end reports it and an approval's sync (`AppendSync`) refuses.
- A recorder that died in the middle of a rotation leaves a record a later recorder (the next `tego run` start's sweep,
  `tego gc`, a reaper) takes up: an empty last file is reused, a half-written first line in it is cut and recorded as a
  gap `torn-tail`, as in a one-file run. A file that is not the last and does not end in a newline is not something a
  crash leaves: the run is not resumed or ended, and `tego gc` says why and leaves the run folder as it is until
  retention removes it. So does a run folder that holds `events.jsonl` beside segments, or segments with a number
  missing.
- An older Tego refuses a machine config that holds the key: it does not know `record.segment_bytes`, and an unknown
  key is a config error (`unknown key record.segment_bytes [config-invalid]`), which stops `tego run`. Any layer may set the key,
  so set it only where every Tego that reads that layer is this version or newer. A parser from before the key, run on a config holding it, gives exactly that
  error. The published builds were not run with the key in their config.
- An older Tego that does read the folders (it was given the run folders, not the setting), tried on run folders this
  recorder split (one ended, one live, and the same one once its launcher was gone): v0.2.0-rc.7 reads them as one
  record (`events`, `events --verify`, `status` and `receipt` answer as they do for a one-file run). v0.1.3 does not
  know the layout: `events` and `receipt` say there is no run record (exit 125), `events --verify` of an ended run
  says its `events.jsonl` does not exist, and `status` shows the run as "never started" (ended) or "running" with no
  events (live), which is wrong. Neither build writes into the folder or adds a line to `chain.log`, and `tego gc` of
  either leaves the runs alone, the one whose launcher is gone included (it keeps its own `.gc-stamp` file at the
  ledger root, as on any ledger root). Keep the setting off for a machine whose runs a v0.1.x Tego reads, and turn it
  on for the agents that need it.
- What is not built: a cache that makes `tego status`, `measure` and `drift` skip the files that are done (they read the
  whole record), and a faster resume of a run's record after a crash. Retiring the oldest files of a live run needs a new
  record revision and is not part of this.

## A contract with no `net:` section (ADR 0179, 2026-12-21)
A contract with no `net:` section gets the section `net: {}` with an entry for each `models:` endpoint the agent
connects to itself (every capture but a pinned `capture: forwarder`): the run reaches its name lookups as
`net.dns.mode` says, Tego's own endpoints (the forwarder's listener, the DNS broker) and those hosts, and every other
connect, datagram and listen is refused as under `net: {}`. `tego compile` and the run's start say so in one warning,
`net-default`, with the fix; a record-only run (`tego run --observe`) refuses nothing and is not given it. To open a
host, name it under `net.allow` (`tego rules learn` proposes the hosts a run used). A service on this machine is a
destination too: a connect to `127.0.0.1:5432` needs that entry, and a port the agent listens on needs a
`net.listen` entry (`tcp://127.0.0.1:8080`). At tier landlock `net.own_servers: true` covers both for the servers the agent
starts itself (ADR 0206; next section). To keep the behaviour of earlier releases, write `net: {mode: open}`, which allows every destination and is
what the next section, written before 2026-12-21, calls a contract with no `net:` section. `host_sockets: true`
takes effect only beside `net: {mode: open}`. A `net:` section you write replaces the default one whole, the
models' entries with it: where the agent connects to its model itself (capture `uprobe` or `off`), name the model's
host in it. Where a section leaves it out, `tego compile` and the run's start warn `model-unreached` with the line to
add, a profile's section included; not where the forwarder carries the call (tier landlock, `capture: forwarder`, or a
provider whose base URL the forwarder sets beside the probes), nor where an address or range entry on the port may
cover the host. `tego rule` and the dashboard's change form refuse the first entry of an absent `net:` section for that
reason and say so; write the section in the file. `tego adopt --boundary` refuses a contract with no `net:` section,
since an adoption cannot hold network rules on sockets made before it: its contract says `net: {mode: open}`.

## The agent's own servers (ADR 0206, 2026-12-25)
`net.own_servers: true` lets a run at tier landlock open TCP servers on this computer's loopback addresses, on any port, and
connect to them and to no other program's. What you see:

- `tego rules check` prints a `servers` line; `--json` has `net_own_servers: true`. At tiers cgroup and bpflsm, which need
  root, the key does nothing and a warning says so (`unenforced`).
- `tego events <run>` shows the binds, listens and connects under the rule `own_servers`. A server that asked for
  `0.0.0.0:3000` got `127.0.0.1:3000`: the bind's line has both (`dst`, `bound`). A client that asks before the server is up gets
  `connection refused`, and its line is allowed with that error.
- A refused connect to `127.0.0.1:5432` with `what: a port that a program outside this run listens on` is not the agent's
  server. Name the address in `net.allow` if the agent may use that program.
- `what: a port that did not lead to a server of this run, so the connection was cut`: the agent's server listened there,
  and the connection still ended elsewhere. A packet filter rule that sends the port away was added while the server ran,
  or another program took the port at that moment. Start the server on another port.
- `address already in use` for a port nobody seems to use (`[the port was in use]` in `tego events`): another program of
  this computer listens on it, perhaps at the other local address (`::1` beside `127.0.0.1`; `ss -ltn` shows both); this
  computer sends the port elsewhere (a node port of Kubernetes, a container's published port); or two servers of the agent
  wanted one port together (`SO_REUSEPORT`), which the key does not allow.
- `address already in use` for every port, or every connect to this computer refused although the server is up: the kernel
  has no TCP socket diagnostics. `modprobe tcp_diag` (as root) loads them. Below Linux 5.14 the key opens nothing.

## Host daemon sockets under `net: {mode: open}` (ADR 0070, 2026-10-25)
A contract with `net: {mode: open}` (before ADR 0179: no `net:` section) keeps every IP destination but reaches only the unix sockets the run itself bound
and Tego's own endpoints (the DNS broker's socket). Every other unix connect or addressed datagram, pathname or
abstract, is refused, `rule: host-sockets`, and the line names the socket and, for a well-known one, what it gives
(`what: the Docker daemon, root-equivalent`). What an agent may have used that is now refused:

- **git over ssh** (`SSH_AUTH_SOCK`), commit signing (gpg-agent), the `docker` and `podman` clients, the session bus
  (`notify-send`, the secret service, `systemd-run --user`) and an X display. Name the one socket the agent needs in
  a `net:` section, which then names the hosts it reaches too, since a `net:` section refuses what it does not name:

      net:
        allow:
          - "github.com:22"
          - "unix:/run/user/1000/ssh-agent.socket"   # the path SSH_AUTH_SOCK holds

- **glibc's lookups:** nscd (`/var/run/nscd/socket`), `nss-resolve` (systemd-resolved's varlink socket) and
  `nss-systemd` (userdb) are refused, and glibc falls back to `/etc/hosts`, DNS and the files, so name and user
  lookups keep working; the refused lines stay in the ledger (on a host with nscd configured, a refused connect for
  each process's first lookup).
- **Interface enumeration** (`getifaddrs`, `if_nameindex`, `getaddrinfo`'s `AI_ADDRCONFIG` source-address query;
  Node's `os.networkInterfaces`, psutil, Go's `net.Interfaces`) works, here and under a `net:` section (ADR 0128): a
  read-only `NETLINK_ROUTE` request to the kernel is relayed as the task, one allow line `dst family(16) proto raw`,
  rule `route-query`, per query. It lets the agent read the host's interface names and MAC addresses, every address,
  the routes and the neighbour table (the other machines on the LAN the host has talked to). That is always on, and most
  of it is in `/proc/net` and `/sys/class/net` anyway; ADR 0128 lists it. A message that changes the network is refused
  `route-change`. Any other netlink message (another process's port id, a multicast group, generic netlink such
  as nl80211 or ethtool) and an `AF_PACKET` socket are refused `host-sockets`. `host_sockets: true` restores them. A
  `net:` section does not: it refuses other netlink protocols at `socket(2)`, `EPROTONOSUPPORT`, so `ss` and `ethtool`
  fail there. Under `net.assurance: kernel` the C library's interface lists work wherever a decision plane runs the run
  (tiers cgroup and bpflsm with `decision_plane` lsm or fmod_ret): the plane's `socket_recvmsg` refuses only a receive on a
  unix socket that carries a control buffer (`EACCES`, a ledger line, rule `socket-import`), so a route socket's reply is
  read and no descriptor can be received; a UDP or TCP control receive passes with no line. A run that holds its opens
  (`fs.reads: held`, or `gate.completion: held`) is no exception since 2026-11-21: its open deputy, which receives with
  a control buffer, is passed by its identity alone (ADR 0128, amended). A run with no plane (tier landlock, or tier
  cgroup on the fanotify fallback) keeps the filter's `ENOSYS` for every `recvmsg`: `if_nameindex` and `getifaddrs` return `ENOSYS` and Node's
  `os.networkInterfaces()` throws there, as before; `tego compile --test` says so under its tiers line. `getaddrinfo`
  goes on, and Go's `net.Interfaces`, which reads with `recvfrom`, works everywhere. `recvmmsg` and `pidfd_getfd` stay
  `ENOSYS`. A refused control-bearing `recvmsg` now returns `EACCES`, where the filter answered `ENOSYS`.
- **The opt-out** `host_sockets: true`, in the top-level contract only (a profile's is ignored,
  `profile-cannot-loosen`), restores the old reach: `compile` warns at the key, naming each well-known daemon socket
  it finds here and what it gives, and run_start records `host_sockets: true`. Prefer the `unix:` entry.

At tier landlock the supervisor performs every connect of such a run on its own copy of the socket, every Fast-Open
send and every send on a connected stream socket, and every addressed datagram it can reproduce exactly. Measured with
`BenchmarkUnixOnlyRelay` on a shared development machine (i7-10870H, 4 CPUs, 5,000 calls, median of 3 runs, 2026-10-25):
an addressed UDP datagram (a DNS query) takes 56.7 µs relayed against 48.3 µs continued, +8.4 µs (supervisor 1,778 to
2,346 B and 18 to 29 allocations per call), and a TCP connect 108.7 µs against 102.7 µs, +6.0 µs (2,118 to 2,611 B, 26
to 34 allocations). A Fast-Open send, a send on a stream socket without a peer and an addressed send on a connected
stream socket (whose address the kernel ignores and no line records) are relayed at the same per-call cost as a
datagram rather than continued; an addressed send on a connected seqpacket socket stays continued (best effort), so
its receiver reads the sender's own pid. Descriptor passing is unaffected: it sends with no address. A resolver
that queries per request pays the relay per query. At tiers cgroup and bpflsm the same relay and Landlock carry the
restriction, best effort until the root tiers carry a kernel program for it (run_start `best_effort` `host_sockets/root-tier`).

## Model budgets need something to count them
A contract's `limits.tokens`, `limits.cost_usd` and `limits.repeats` are counted from the model traffic the run
captures, and `cost_usd` also from the machine's price table. A run whose contract declares one of them and has
nothing to count it with is refused, exit 125 `[budget-unmetered]`, with the cause and the fix: `capture: off`, a
machine `capture:` ceiling of `off`, no `models:` endpoint where the run captures with the forwarder (every
unprivileged run, tier `landlock`, and every `auto` contract under `record: off`), `record: off` under a contract
that pins `capture: uprobe`, or, for `cost_usd`, no price table at the
machine config's `prices:` path (or a table there that lists no model, or prices none: every entry lacks an input or
an output price). `tego rules check` reports the same contract
with a `[budget-unmetered]` warning that says the run is refused. Where the run captures nothing (`capture: off`, or a
machine ceiling of `off`) that is one warning for each of the limits, at its own line, and two more keys get a
`[forwarder-only]` warning, because only Tego's forwarder acts on them: `limits.window`, and `models:` beside a written
`net:` section. Such a run is not refused. A run's start prints both kinds in full, in a terminal too. The other keys
that need the forwarder (`net.http`, `net.proxy`, `credentials:`, `models[].routes`, `models[].tls: false` and
`ask.hold: request`) are errors without it. Until 2026-10-16 such a run went ahead with only an `[unenforced]` compile warning and a
`budget-unmetered` gap, so an unattended night ran with a limit that did nothing. A budget a machine `limits:` ceiling
alone imposes is not refused: the run records `gap what=record why=budget-unmetered binary=<budget>`.
For an unattended run, declare the model endpoint under `models:` and install a
price table before relying on `cost_usd` (next section).

**Which model APIs a token or cost budget counts.** A budget counts the usage an answer states, in the shapes Tego reads, and
which shape an endpoint speaks is what its `models:` entry's `provider` says, never a guess from the answer: Anthropic's
Messages API (`provider: anthropic`; also its OpenAI-shaped chat completions endpoint on that host), and OpenAI's Chat
Completions (`POST /v1/chat/completions`) and Responses (`POST /v1/responses`) APIs (`provider: openai`, on the host the
entry declares: OpenAI's, a gateway's or a local server's that speaks those paths). An endpoint of these two, and of Gemini's
below, is known by how its path ends, since hosts serve the same API under a prefix of their own
(`/openai/v1/chat/completions`, `/api/v1/messages`). Since 2026-12-21 six more styles are read, each by its
own `provider` value: `azure` (Azure OpenAI: `/openai/deployments/{deployment}/chat/completions`, `/openai/v1/chat/completions`,
`/openai/v1/responses`; read as OpenAI's), `mistral` (`POST /v1/chat/completions`, read as OpenAI's), `gemini` (also `google`,
`google-gemini`: `:generateContent` and `:streamGenerateContent` on the Gemini API and Vertex AI; the prompt minus its cached part
plus the tool-use prompt is the input, thinking tokens are output, and a stream is counted by its last chunk when no counter fell
from one chunk to the next), `bedrock` (`POST /model/{modelId}/converse` and `/converse-stream`; `inputTokens` is the uncached
input, the cache counters are the cache reads and writes, the model is the one the path names, and the stream is AWS's binary
event stream, checked by its CRCs), `ollama` (`POST /api/chat` and `/api/generate`; `prompt_eval_count` and `eval_count` of the
object that says `done`) and `cohere` (`POST /v2/chat`; of the billed units and the model's own token counts, the larger, for
input and for output apart, since Cohere bills fewer units than the model used; an answer that states billed units only is
counted at those units, which may be fewer than the model used). An answer billed under a service tier or a per-unit
fee the price table has no row for (Gemini's flex and priority tiers, a Bedrock service tier other than the standard one, Cohere's
search units) is charged at the table's dearest rates, twice those, and recorded unpriced. For an OpenAI-style answer the tokens
counted are the prompt tokens minus the cached ones, plus the completion (or output) tokens, reasoning tokens included in
them; the cached tokens are the cache reads, priced at the table's `cache_read_per_mtok` and not in `tokens`. Tego never
changes a request, so a streamed chat completion is counted only when the client asked the API to state usage in the stream
(`stream_options: {"include_usage": true}`). A Responses answer that closes with `response.incomplete` (cut by
`max_output_tokens`, for one) or `response.failed` is counted by the usage that event states.

**An OpenAI-style stream with no usage to read** (the client cancelled it, the connection broke, or it closed incomplete or
failed with a null usage) is charged a bound where its request gives one: as input the length of the request body in bytes,
which is no less than its count of text tokens, and as output the maximum the request states (`max_output_tokens`;
`max_completion_tokens` or `max_tokens`, times `n`), or the bytes of generated text, reasoning and tool arguments that
arrived where that is more: a server may apply `max_tokens` when the request states `max_completion_tokens`, or the other
way round, or no maximum at all. The charge does not cover what such a server generated and never sent, hidden reasoning
for one; if yours does not apply the maximum, a cancelled call can cost more than it is charged. The record marks both
counts (`usage.input_bound`, `usage.output_bound`), the run goes on, and the bound is what the budget counts. It is far more than such a call
usually spends: a request of 400 KB is charged 400,000 input tokens. A request gives no bound, and the answer is one no
budget can count, when it states no maximum, when it names content the server holds or computes
(`previous_response_id`, `conversation`, `prompt`, an item by reference, an image, audio or a file, a tool the server
runs, a reasoning item), when it holds a member or an item Tego does not know, or when the cut stream holds a tool call
that may not be whole. What a server adds to a request on its own (a system prompt of its own, a model that searches by
itself) is in no request, so a cancelled call of such a model is charged less than it spent.

A stream without usage that ended as it should, a Responses stream with no closing event at all, an answer past the
capture cap (8 MiB), a cut answer with no bound, another path of the API (embeddings, a stored response's retrieval) and an
API of a style no provider value above names spend tokens no budget can count, and a budget that cannot be counted is never silently ignored, so the
run ends at that answer: reason `error`, exit 125, run_end's detail "capture: 1 model exchanges spent tokens no budget could count (POST /v1/chat/completions:
usage unreadable); a token or cost budget cannot be enforced". `tego run`'s closing lines say it in words (the request, that its
usage could not be read, and that the fix is to remove `limits.tokens` and `limits.cost_usd` or to use a model API whose usage
Tego reads; for a stream with no usage it names the client option above), and `tego rules check` warns `[budget-uncounted]`
for a contract that sets one of the two beside a `models:` entry whose provider is not a counted one. The warning is not a
refusal, and it names the entry's line. `limits.repeats` counts the tool calls of an OpenAI-style answer as it counts an Anthropic one, for the Chat Completions
API and the Responses API (Codex's), whole or streamed: a Chat function call, a Responses function call or a Responses custom tool call is one call (a Chat custom tool call leaves the answer unread), and the same
tool with the same arguments text, byte for byte, that many times in a row ends the run. A Chat answer is read from its first choice only. Until 2026-12-17 it counted none of them, so a contract with `limits.repeats`
and an OpenAI-style agent never stopped a looping agent for it; the same contract now does. It also ties each action to the call that caused it (the line's
`attribution.tool_use_id`), which was by time alone: an action is tied to a call when exactly one call is open and none is of unknown state, and the record marks the tie `likely`; with more than one call open, or a window of unknown state, it stays tied by time. A request reports the results after its last message of the user, the system or the developer (each id once, the last 256 at most), and those calls close. An answer whose calls cannot be read (a call with no id or no name, more
than 256 calls, a Chat custom tool call or a call in a choice other than the first, a kind of call the agent runs that Tego does not read, such as `local_shell_call` or `computer_call`, or the
deprecated `function_call` of a chat message) keeps its tokens and records one `unparsed` decision that breaks no streak and
counts no call. The answer's other calls are not counted either, so an agent whose every answer carries such a call (`local_shell_call`, as older Codex models write it) is never stopped by `repeats`, and its actions are tied by time. The Responses API over a WebSocket is not read for calls (a run with a token, cost or repeats budget cannot
open that tunnel at all). OpenAI-style counting is tested against a stand-in written from the provider's reference; a run with a real client has not been made yet.

It counts the tool calls of Amazon Bedrock, Cohere, Gemini and Ollama answers too, whole or streamed. A Gemini or Ollama
call is counted by its name and its arguments as the answer writes them: an id on those wires is optional or absent, and
no request of theirs is read for results, so their actions are tied to calls by time. Until 2026-12-24 `repeats` counted no
Gemini or Ollama call and no streamed Cohere call, so a contract with `limits.repeats` and such an agent never stopped it
for a loop; the same contract now does. An answer with a call that cannot be told (a Gemini call streamed in argument
pieces or in a candidate past the first, a call with no name, more than 256 calls) records one `unparsed` decision and
counts none. These shapes are read from the providers' references; a run with a real client of each has not been made yet.

Under `record: off` the uprobes place no probe, so an `auto` contract captures with the forwarder at every tier, and
its run refuses a direct connection to a `models:` host (`rule: models[<host>:<port>]`), as a tier `landlock` run
does: the agent reaches its model through the forwarder's base URL (`ANTHROPIC_BASE_URL` and its peers). An agent
that ignores that variable fails to reach its model rather than spend past its budget unseen. At tiers `cgroup` and
`bpflsm` under `record: summary` or `full`, a run with a model budget whose probes could not start (a capture object
the kernel refused, a spent `bpf.ring_budget`) is refused `[capture-unavailable]` even though the forwarder runs,
since that table does not refuse a direct connection; `capture: forwarder` is the fix that needs no probe.

An explicit `capture: uprobe` at either root tier with recording enabled is refused at start if the capture
programs cannot start, even without a model budget. Each probe now attempts a failed tail call into an empty
array to avoid a shared private stack on exposed kernels. The loader reads back the loaded instructions and
requires that call. If it cannot read them or the call is missing, the refusal and `tego doctor` say why. Auto
keeps the forwarder available, with the budget checks above. This does not remove the other documented capture
losses. All eight x86-64 kernel rows passed loading, read-back and availability with a disclosed dump-only test
overlay. The corrected check has not been run again on RHEL 9 and Fedora 7.2, nor on arm64.
The Fedora 7.0 BPF-runtime comparison places the extra call's cost within noise, not zero (ADR 0150).

Host hardening can hide the instructions even after a successful load. Measured on Fedora 7.0.14, read-back worked
with `net.core.bpf_jit_harden=0` and `kernel.kptr_restrict=1`; setting both to 2 withheld read-back even from root.
All eight bodies loaded, but the visibility check made uprobe capture unavailable. The error says
`cannot verify capture stack safety: read translated instructions: instructions: restricted by kernel.kptr_restrict
and/or net.core.bpf_jit_harden sysctls`. Doctor still offered the bpflsm tier with 27 of 27 required hooks; its
capture summary said `0 of 6 programs load`, attachment not tested. That count describes availability after
read-back, not a verifier rejection.

Explicit `capture: uprobe` with `record: full` then exited 125 before the agent started, naming the cause and offering
`capture: forwarder` with a `models:` endpoint. Raising `bpf.ring_budget` does not remedy this read-back restriction,
although the generic refusal also mentions ring-budget remedies. With a declared endpoint and no model budget,
`capture: auto` started the forwarder, exited zero and recorded one count-zero `capture/mechanism-unavailable` gap
for uprobe. That observation does not establish capture of direct traffic bypassing the forwarder or every budget
and network-policy combination; the budget checks above still apply.

Keep the hardening settings and use `capture: forwarder` with a declared `models:` endpoint, or relax the blocking
setting only if the host owner accepts the tradeoff. Tego respects host hardening and never works around it.
JIT blinding combined with denied pointer visibility can also hide the stream, including missing `CAP_SYSLOG` with
`kernel.kptr_restrict=1`; that combination was reviewed, not measured here. `kptr_restrict` alone does not imply
failure for an unblinded program. Missing BPF privileges, denied program-info access, decoding errors or an actual
lockdown/LSM denial also make the check unavailable; no separate blanket lockdown refusal is assumed.

## The price table
`limits.cost_usd` is estimated from the YAML file at the machine config's `prices:` path, `~/.tego/prices.yaml` unless
a layer names another, and a run whose contract declares `cost_usd` is refused without one (above). No table is
installed for you. `examples/prices.example.yaml` is one to start from: the Claude API's list prices for every model
Anthropic serves to all accounts, dated by its `updated:` line. Check them against the provider's pricing page and install
it where tego reads it, readable and writable by you alone. That table holds only Claude models.
`examples/prices.providers.example.yaml` is the same for OpenAI's models and the Gemini models whose pages give one price each, read from the
providers' price pages on 2026-12-21 (the file's header names them and what it leaves out: OpenAI's long-context rate, the
Gemini models priced by prompt size or modality, and every Amazon Bedrock, Mistral and Cohere model, whose pages give no model id
beside a price). Tego reads one price file per machine (the `prices:` path), so a person who runs Claude and an OpenAI or Gemini agent
merges the two tables by hand. Install one of the two files, or merge the rows you use: a model a table does not name is charged at that
table's dearest rates, so a merged table charges an unknown Claude model at the dearest rate of the merged table, and one table of
every provider's models charges an unknown model at the dearest of them. A model of another provider is priced
when you add its entry, named exactly as the answer's `model` field reports it (for Amazon Bedrock the `modelId` of the request path,
an inference profile id or ARN as written; for Cohere the request's `model`), in the format below; a model the table does not name is
charged at the table's dearest rates and recorded unpriced, never $0:

```sh
mkdir -p -m 700 ~/.tego
install -m 600 examples/prices.example.yaml ~/.tego/prices.yaml
```

The format (spec/config/v0's `prices`, read by `internal/runtime/limits`):

```yaml
version: 1                      # the only version this tego reads; any other is read as no table
updated: 2026-11-02             # when the prices were last checked; tego keeps it and prices nothing by it
models:
  claude-opus-5-5:              # the model name exactly as the response reports it
    input_per_mtok: 4           # USD per million tokens
    output_per_mtok: 20
    cache_read_per_mtok: 0.20
    cache_write_per_mtok: 5     # 5-minute cache writes
    cache_write_1h_per_mtok: 8  # 1-hour cache writes
server_tool_per_request:
  web_search_requests: 0.01     # USD per request, keyed as the response's usage.server_tool_use names it
```

A model's key is the `model` of its `ssl_response` lines (`tego events <run> --kind ssl_response --json`); for a
Claude model before the 4.6 generation that is the dated snapshot, such as `claude-haiku-4-5-20251001`, whatever alias
the request used. Nothing the table leaves out is charged at $0. A key the format does not name makes the whole table
unreadable, which reads as no table at all, so a misspelt price cannot read as $0. A response the table cannot price (a model it does not name, an entry
without the cache price the response needs, a server tool with no fee, a premium such as fast mode or US-only
inference) is charged at the table's dearest rate for each counter, twice that for a premium, and the run records
`gap why=unpriced-model` once per model. A table whose prices are below the provider's
lets a run spend past its budget; one above ends it early. The table follows the machine config's trust rule: owned by
you or root, not group- or other-writable, in a directory that is not either, and with one name (no hard link);
`tego rules check` warns about one it does not read, and a run of a contract that declares `cost_usd` is then refused.

## Crash and cleanup
- The supervisor holds `runs/<id>/lock` with `flock(LOCK_EX)` for the run; the kernel releases it when the holder
  dies, so "live" is "lock held", with no pid file and no state file. `tego run`, `tego session stop` and `tego gc` sweep:
  for a run with `run_start` and no `run_end` whose lock is free, take the lock, write `1` to `cgroup.kill` if
  `cgroup.events` says populated, append `run_end reason=orphaned`, remove the cgroup directory and
  `$XDG_RUNTIME_DIR/tego/<run>/`. `tego status` never writes: it shows `lost`.
- If the supervisor dies, the agent's main process is killed by `PDEATHSIG`; descendants keep the inherited filter and,
  with the listener closed, every notified syscall fails with `ENOSYS` while Landlock and cgroup limits persist. This is
  fail-closed by design; the sweep collects the tree.
- Programs, maps and links are pinned under `/sys/fs/bpf/tego/<bpf_hash>/` (tier 2) and, for the decision plane, under
  `/sys/fs/bpf/tego/<bpf_hash>-<mode>/` (`lsm` or `fmod_ret`); the build lock is
  `/run/tego/bpf-<bpf_hash>.lock` (root 0700 only; there is no non-root `tegod`, ADR 0042), held `LOCK_SH` by every launcher
  of that build; the last one out takes `LOCK_EX|LOCK_NB`. It does not detach (ADR 0022): it stamps the lock's mtime
  and starts the build's timer (`tego __bpf-linger`, one per build), which removes the build once it has been idle
  for `bpf.linger` (default 5m, `/etc/tego/config.yaml` only), no launcher holds its lock, and its run set names no
  live cgroup. A timer that was killed is started again by the next run of any build once its build is past the
  linger (the timer then removes it, not the run), and by any root `tego session stop`. A root `tego gc` sweeps the same
  way; `tego gc --builds` removes every idle build at once. A removal returns only once the kernel has released the
  build's links (it waits at most 30 s for a program something else still holds), so `gc --builds` and a
  `bpf.linger: 0` run's exit take the kernel's teardown, a few seconds for a build with a plane, and the next run's
  load does not wait for it. A lock cannot go stale. `sudo "$(command -v tego)" doctor` lists every build (`--json`'s `builds`):
  whether a run holds it, how long it has been idle, whether its timer runs (`timer`, `timer_pid`) and so when it
  goes, the memory its programs and maps charge (`memlock_bytes`, the fdinfo `memlock` bpftool shows, each object
  once; `memlock_unreported` counts what the kernel did not report, shown as `n/a`, never 0; the run rings are
  `ring_bytes`), and why a build no launcher holds is kept, inside its linger or past it (`kept`): a run it enforces
  is alive, or its run set cannot be read (`kept_cause` says what the read met, for example a map of another layout
  pinned under its name). `gc --builds` removes neither of those; the first goes once its run's cgroup is gone, the
  second needs root to look at the pins doctor names and remove the build by hand once no run of it lives.
- The ledger is append-only and torn-line tolerant; nothing to repair.
- **Modes an agent took** (2026-11-02). An agent runs as the user who owns `~/.tego` (the config layer, `chain.log`,
  `tego.log` and the default ledger root in it), the ledger root, `$XDG_RUNTIME_DIR/tego` and its own run directory,
  and no Landlock ABI has a chmod right, so it can `chmod 000` them. (From 2026-12-22 a run's supervisor refuses a
  mode, owner or extended-attribute change at or beneath `~/.tego` and `$XDG_RUNTIME_DIR/tego`, the run's own runtime
  directory apart, at tier landlock and on tier cgroup's listener too: best effort, on the name the agent passed. The
  same refusal covers the other places of the built-in refusals, under rule `builtin.host_ipc`: the rest of the user's
  runtime folder `/run/user/<uid>` and the tmux, screen, emacs, nvim, X11 and WSL session folders. A
  ledger root elsewhere is not covered, and what follows still repairs what got through.) `tego run` gives the owner back their rights on
  `~/.tego`, `config.yaml` and `tego.log` before it reads the config, and on `chain.log`, the ledger root, `.live` and
  `$XDG_RUNTIME_DIR/tego` before it compiles, warning `[own-state-mode]` for each; every run gives all of these back
  at its end too, and its own run and runtime directories. `tego gc` gives back `~/.tego`, `config.yaml` and
  `tego.log` before it reads the config too. If a layer is still unreadable or unsafe, gc reports
  baseline UNKNOWN and the cause, returns 125 and sweeps/deletes nothing; the daily unit's journal
  carries the warning. Only the owner's bits are added,
  since someone else could have changed what a directory others can write holds: a `~/.tego` or `config.yaml` made
  group- or other-writable still has every run refused by the config trust check, with its fix (`chmod g-w,o-w`), and
  a `$XDG_RUNTIME_DIR/tego` made so has every run that routes Codex refused, with its own fix (remove it, or export
  `XDG_RUNTIME_DIR` as an absolute directory only you can write), while the other runs go on without a runtime
  directory, so with no `TEGO_REASON` (`tego.log` says why). Each restored mode is a `gap what=record
  why=own-state-mode-restored` naming the path in the run's ledger, which the receipt and `tego status` count as no
  lost action. A root launcher restores none (it reads and writes through any mode); its agent can take the modes of
  your own state above, which your next unprivileged `tego run` restores, so if you launch only as root, restore them
  by hand for your own `tego status`, `events` and dashboard. Restore by hand too a link at one of these names (left
  alone), the directory of a run another user owns, `$XDG_RUNTIME_DIR` itself (at mode
  0 every later run is refused `[run]`: no runtime directory can be made in it), a directory inside a run's runtime
  directory (its `CODEX_HOME`), which otherwise keeps that runtime directory, `auth.json` included, until you log out,
  and the files you write that tego only reads (a `$TEGO_CONFIG` outside `~/.tego`, `prices.yaml`, the profiles and
  the registry): `chmod 700` a directory, `chmod 600` a file. The run directories of your live, orphaned and earlier
  runs (each with its `events.jsonl`, lock file and `blobs/`) are given back by your next `tego run` at its start and by
  `tego gc` (not `--dry-run`), owner bits only. While a run lives, its agent can still take the modes of
  its own run directory, which keeps `tego status`, `events` and `stop` out of it until the next restore: they say the path, its mode
  and the one command, `chmod -R u+rwX '<run directory>'`, which adds your own rights only; or stop such a run
  with Ctrl-C in its terminal or a signal to its launcher. A bad config layer alone does not block those
  observation/stop commands: they report a degraded load with baseline UNKNOWN and the cause.
  Compile, check, launch and rule-decision commands refuse the bad layer. Doctor reports its mode
  problem and repair advice but restores nothing. The decision planes can hold chmod under their
  applicable deny-write rows; Landlock and fanotify cannot, and below a plane the supervisor refuses it on the copied
  name, best effort. See ADR 0144's per-mechanism limits.
- **Another manager's cgroup programs.** A program attached to a cgroup at or above the runs' without
  `BPF_F_ALLOW_MULTI` (`bpftool cgroup attach`'s default) refuses every run's program of that attach type: a root run
  stops before the agent starts (exit 125, `ErrCgroupAttachConflict`), and `sudo "$(command -v tego)" doctor` fails the same program's
  row first. Both name the cause and `bpftool cgroup tree`, which shows the holder; detach it, or attach it again with
  `BPF_F_ALLOW_MULTI`. systemd attaches its own programs that way, so they do not conflict.

## Tracing a run with strace, gdb or ltrace (2026-12-21)

Trace the agent, inside the run: `tego run agent.yaml -- strace -f -o trace.txt <command>`, or `gdb --args <command>`
as the run's command. That works at every level, as any program the contract lets the agent run does; at tiers
`cgroup` with a decision plane and `bpflsm`, the exec pin decides a traced exec of a program a command rule guards
(`exec.pin`, ADR 0048 P2).

Tracing tego itself (`sudo strace -f "$(command -v tego)" run ...`, `gdb -p <tego>`) depends on where the run's file
checks are made:

- **Tier `landlock`, and tier `cgroup` or `bpflsm` with a decision plane** (`tego doctor`: `decision plane: lsm` or
  `fmod_ret`). The kernel decides the run's opens and execs, and no other process waits on tego: a tracer slows or
  stops this run alone. The first root-tier run of a boot checks the kernel, and under a tracer that check's own
  ptrace probes fail, so no plane mode passes and the run takes the fanotify fallback below, where it is refused. Do
  the check untraced first: `sudo "$(command -v tego)" machine warm`, or one run without the tracer.
- **Tier `cgroup` on the fanotify fallback** (`decision plane: fanotify`). Here tego answers the kernel for every open
  and exec on each mount its rules are on, `/` among them, for every process of the machine. A tracer that stops
  tego stops all of those until it lets tego go, and its own opens wait with them, so it never does: `strace -f`
  stopped the machine when it asked the kernel for a socket module, which the kernel loads with `modprobe`, and
  `gdb -p` at its first open of a file. A run started under a tracer is therefore refused before it starts anything:
  `tego does not run traced at this level: process <pid> traces its thread <tid>, ...` (exit 125). To trace tego
  itself, run it at tier landlock: `tier: landlock` in the contract, or `--tier landlock` when neither the contract nor
  the machine config pins a tier (a pin and `--tier` that disagree are refused). A tracer that attaches to a
  tego already running (`strace -p`, `gdb -p`) cannot be refused: do not attach one at this level. If one was, end the
  tracer from a shell that is already open, with that shell's own `kill -9 <tracer pid>` (a builtin, which starts no
  program); tego then answers again, and the opens that waited go on. A new login waits like everything else until
  then. The refusal reads tego's threads in `/proc` (`TracerPid`), which names a tracer only inside tego's own process-id
  namespace.

`ltrace` finds no dynamic symbols in tego, which is a static binary (`Couldn't find .dynsym or .dynstr`), and lets it
run untraced, so the run is not refused; it shows nothing of tego either.

## Sizing the ring budget
Each tier-2 run gets its own ring buffers (ADR 0026): a record ring, and a capture ring when it captures with
uprobes, each `record.ringbuf` bytes (default 2 MiB; a `record: off` run's record ring is a fixed 256 KiB). A ring
charges its size plus its page array in memlock: about 2.1 MB for a 2 MiB ring (an 8 MiB ring charges 8,433,944 B),
so about 4.2 MB for a run that captures. `bpf.ring_budget` (default 256 MiB) caps what every live ring of every build
on the host charges together, about 60 capturing runs at the default size. A run whose record ring would pass it is
refused, exit 125, naming the budget; one whose capture ring would pass it runs without capture, and is refused
`[capture-unavailable]` when it has a `tokens`, `cost_usd` or `repeats` budget, or explicitly requests uprobe capture with recording enabled. `sudo "$(command -v tego)" doctor` shows, in its
tier-2 builds section, how many run rings there are and what they charge against the budget, per build and in all.
Raise `bpf.ring_budget` for more concurrent runs; raise `record.ringbuf` only if runs report `ringbuf-full` or
`ring-buffer-drop` gaps (the reader drains every 50 ms and is woken at an eighth full). A run that captures with uprobes needs
`record.ringbuf` of at least 128 KiB, the room for two of the largest capture chunk; below that it is refused, exit
125, naming the minimum. Both are honoured from
`/etc/tego/config.yaml` only: a user's layer that sets them gets a warning and changes nothing. A launcher killed
before its teardown leaves its rings charged until its build's next run reclaims them.

## Multi-call programs in `exec.allow` (2026-11-11, amended 2026-12-22)
On some systems many commands are one program file, which picks what it does from the name it runs under. How far an
`exec.allow` entry for one name reaches depends on which program it is:

| The program | An entry for one name admits | Where |
|---|---|---|
| The Rust core tools (uutils: Ubuntu 25.10 and later, NixOS's `uutils-coreutils`; `ls`, `cat`, `env` and about 110 more) | that tool only (ADR 0174 D23) | every tier; best effort where the start line lists `exec.rules/argv` |
| GNU's single-binary coreutils (NixOS, `coreutils-single` images) | that tool only (ADR 0174 D18) | every tier; best effort where the start line lists `exec.rules/argv` |
| busybox, toybox | every program the file holds | every tier |
| Another file of several names (hard links) | the names listed; a build that reads `argv[0]` can still run any program it holds through one of them | tiers cgroup and bpflsm; at tier landlock best effort against a raced exec |

For the first two rows each start of the file is read by the names it could run under, and it is refused unless they
pick one tool that a grant names: `exec.args[mkdir]` for a tool the contract does not list, `exec.args[coreutils]`
when the names pick no one tool (`exec -a` of another name, a link of your own called `x`, `coreutils` itself). Every
grant counts by its own name: an `exec.allow` entry, the contract's command, an MCP server's, a script's `#!`
interpreter, and the command given to `tego run` after `--`. An entry for `coreutils`, or a folder entry that holds the
file, admits every tool it holds. Where the run's start line lists `exec.rules/argv` in `best_effort`, a program of
the run that can trace another, rewrite its own arguments as it starts one, or change a link or file a start reads
can still start any core tool from the file; `exec.assurance: kernel` refuses to start such a run.

**Scripts on Ubuntu 25.10 and later.** The Rust core tools can take the tool to run from a `#!` script's own name, so
where `/usr/bin/env` is that file, a script that begins `#!/usr/bin/env` is refused when its own name, without its
extension, ends with a core tool's name other than `env`, even in the middle of a word, or with `utils` or `box`:
`install.sh`, `run_test.sh`, `update.sh` (`date`), `models.py` (`ls`), `vitest` (`test`). `build.py` and `deploy.sh`
start. Listing the tool (`test`) does not help, since the start would then have two. What does: start the script
through its interpreter (`bash install.sh`, `python3 models.py`), give it a `#!` line that names the interpreter
(`#!/bin/bash`), rename it, or list `coreutils` and so admit every core tool. The contract also lists `env` where it
grants such a script through a folder entry: before, a list that named `ls` let the script's `env` start too, since
they are one file. NixOS's `/usr/bin/env` is GNU's and is not concerned; a script there whose `#!` line names the
`env` of `uutils-coreutils` is refused whatever its name. The run's closing lines name each script refused this way
and what starts it.

`tego rules check` notes each such file once, at the first entry that leads to it, with the entries that share it. For
the Rust core tools the note begins:

```
warning: agent.yaml:9:26: the exec entries "ls", "cat" and "env" lead to /usr/lib/cargo/bin/coreutils/ls, the Rust core tools as one program file under 115 names: only cat, env and ls start from it, each by a name that picks it alone; [...] [exec-multicall]
  fix: to let another core tool start, add its name to exec.allow; exec.assurance: kernel refuses the levels where this is best effort
```

Where an entry names the file's dispatcher (`/usr/bin/coreutils`, `busybox`), in any order, the note names that file
instead and says that a listed name admits every program it holds. An entry whose name is no tool of the Rust file (a
link of your own called `x`, the package's `/usr/lib/cargo/bin/coreutils/relpath`) admits nothing and gets a warning.

It is a note: it changes no exit code, and `tego run` prints it only with `-v`, since on such a host nearly every
contract has one. The dashboard's contract check shows it as `tego rules check` does. `tego machine check --verbose` prints
a `multicall` line when the file behind `ls` has more than one link or is busybox, toybox or coreutils, and says which
of the rows above it is; it reads the file and runs nothing. List busybox or toybox only where every program they hold
may run. `exec.deny` command rules read `coreutils rm` and `busybox rm` too (ADR 0048), and an `exec.deny` or
`exec.ask` entry wins over an `exec.allow` entry. `docs/GAPS.md` C63 says what was measured and what is not known, and
SEMANTICS §4 states the rule.

`tego machine check` also prints a `note routing:` line (and `--json` a `routing` key) when a routing table holds `local`,
`broadcast` or `anycast` routes that Tego does not read as this host's: a table that no policy rule the run's own traffic
can match leads to (Cilium's `local default dev lo table 2004` behind a mark), named by number. It reads the
policy rules and routes as a run does, unprivileged, and runs nothing. The same line says so when the rules cannot be read.
Net rules for this host then do not cover a destination only those routes deliver here (GAPS C46).

## Exec command rules
`exec.deny`, `exec.ask` and words after a command in `exec.allow` name what a program is asked to do: a whole
command, a subcommand, or an option set ([ADR 0048](adr/0048-exec-command-rules.md); the per-tool rows are in
`docs/spec/exec-command-rows.md`). `tego rules check` prints each entry's exact reading, the row that read it and what
it also matches; `tego rules check c.yaml --exec 'git -C . push'` shows how one command line is decided in every tier. `compile` is a
static preview: the run is authoritative and fails closed, so `compile` may print `allow` where the run refuses on a
fact it does not read — a `#!` interpreter that is missing or unreadable, an execute-only image, a dynamic loader's
program given by a bare name or reached through a symlink, a second `#!` stage, or the file-identity interpretation
(a renamed or hard-linked tool). `compile` never refuses what the run allows.

Compile warns when a command entry uses more than two leading option dashes or one dash before a long option
name where the tool does not accept that spelling. Tool-defined single-dash long options and short words do not
warn, including `go build -race` and `go test -run Test`. Tools without a known row retain literal option words,
including `find -name file` and `java -jar app.jar`. The warning names the entry and the ordinary spelling it
probably meant. Use that spelling now; a later minor version will reject warned entries. For compatibility, an
extra-dash deny or ask entry keeps every match of the released build and also matches its literal spelling. An
allow entry uses only the literal spelling, and an unknown allow option is invalid for a tool with a known row.

| Recipe | Contract | What it does not cover |
|---|---|---|
| Never push | `exec: {deny: [git push]}` | `git send-pack`, `git http-push`, a git library in the agent's own code, `curl` to the server: bound those with `net` rules to the remote |
| No recursive deletes | `exec: {deny: [rm -r]}` | `find -delete`, `rm` on each file, a script's own unlink: bound them with `fs.write`. Deny `rm -r`, not `rm -rf`: without a tty plain `rm -r` removes the same tree |
| No publish | `exec: {deny: [npm publish, pnpm publish, yarn publish, yarn npm publish, cargo publish, twine upload]}` | a registry write over `curl`; bound it with `net` rules to the registry |
| Read-only git | `extends: base/read-only-git` (examples/profiles) | `git config <key> <value>` and `git branch <name>`, which write by operand count; the built-in `deny_write` set refuses writes to `.git/config` and `.git/hooks`, and the `fs` rules the rest of `.git` |

A deny entry wins over every allow entry, at any specificity; there is no exception syntax. `exec: {deny: [...]}`
with no `allow` key is a deny-list: images stay unrestricted. `exec.ask` is reserved and refuses every match.
Running the dynamic loader directly, `ld-linux-x86-64.so.2 /usr/bin/rm -rf tree`, is decided on the program it loads
(`command_via: loader`); an operand the supervisor cannot read as the loader will, such as a bare name the loader
would search library paths for, is refused `loader-unresolved`, and in a run whose images are restricted the program
must be granted like any image (`loader-program-unmatched`). A start whose arguments differ, in an element or in
their number, between two of the supervisor's reads of them is refused `args-raced` (EACCES): a thread of the agent
changed them while the start waited. In a deny-list run, a linked file in the run's own
generated `CODEX_HOME`, run by its path or through a descriptor, directly or through the loader, is refused
`codex-home-exec`: the run grants that directory for writing, and a copy of a denied program written there would
otherwise run under another name. The run's `hook-state` directory, which a harness provision adds,
is held the same way, refused `harness-state-exec` (added 2026-10-24). It is judged where the kernel says the file lies, so a directory there that the
agent makes unsearchable does not hide one (amended 2026-10-17). A copy there that the agent opens, unlinks and runs
through its descriptor runs fileless, as a memfd copy does (R2 below). Under an allow-list contract the run admits
the harness hook a provision names with its exact argv and nothing else (added 2026-10-25, ADR 0064):
`exec.harness-hook[<tego binary>]` in `run_start.runtime_grants`; any other `tego` command the agent runs is refused
under that rule, exit 126. Compile refuses an `fs.write` entry or `fs.ask` scope at or over the tego binary, the
`tego-control` beside it, the ones PATH finds, and any `tego` or `tego-control` in `~/.local/bin`, `/usr/local/bin`,
`/usr/bin` or `/opt/tego/bin`. Alias and overlay layer comparisons follow exactly the
[compile-time mount boundary](adr/0059-no-run-writes-what-a-later-run-loads.md#compile-time-mount-boundary), including
its refusal of grants affected by ambiguous visibility, unreadable identity or an unplaced protected place. The
message names the mount point or path. Same-point stacking uses parent relationships and supported live checks,
never printed row order. A malformed, unreadable or over-bound mount table refuses every write and ask grant.
A tego binary with a second hard link refuses every write entry on its filesystem, unless only root may write the
file and the agent cannot gain root's ids; install a fresh copy with one name outside every write entry and run that
one. An adopted agent can (it may run a setuid program, since tego cannot set no_new_privs on a process it did not
start), as can one with `setuid: true` or one a root launcher with no sudo user starts, and the error says which.
Identified kernel interface filesystems (cgroup, bpf, proc, sysfs, mqueue, resctrl and the others ADR 0059 lists;
devpts allowed only at `/dev/pts`) refuse grants that reach them. Unreadable running, PATH or standard-install binary
candidates also refuse, with their cause. Closure bounds refuse grants.
Absent binary layers (ENOENT or ENOTDIR), relative overlay layers and unnamed FUSE, eCryptfs, aufs or shiftfs backing
alone refuse no grant. Tego never guesses the base folder of a relative layer; absolute layers of the same overlay
and every visible binary name remain protected. When a FUSE or eCryptfs filesystem holds any protected regular
file, its existing absolute source directory joins the protected closure with visible aliases; entries at, over or
inside it refuse. Relative, missing or non-directory sources remain unplaced. Source text does not clear FUSE or
eCryptfs warnings: FUSE's mounter chooses it, and live eCryptfs lower-directory identity is not established.
Merged root ownership gives no exemption or assurance. With any of these backing limits, compile emits one
`overlay-backing-unknown` warning per write or ask entry that covers, or lies
under, another visible storage mount. The new unplaced classes exclude only their own filesystem device; another
protected filesystem's device can still hold their backing folders. All cases exclude kernel interfaces and memory
directory storage; regular-file binds established by live checks can still warn on memory filesystems;
the absent-only rule also excludes discovered binary overlay devices. Runtime storage or a backing folder on a
memory filesystem also mounted at a writable directory gives no warning (GAPS C65). A single-file mount is exempt
only for absent or relative overlay backing, after live snapshot-bound mount ID, type and size checks and
comparison with every affected protected regular file. A nonempty byte-identical alias refuses, executable or not.
Two empty files prove neither identity nor difference and warn without a byte-alias refusal. FUSE/eCryptfs file binds
never get this exemption: their stored bytes can differ from the visible bytes. Unreadable protected files and
unidentified or changed mount points give no file-bind exemption. The warning names the grant, mount and any protected
file itself directly on unnamed backing. This includes a contract on sshfs or a config layer, even with Tego on ext4. Keep runtime
storage and the whole host filesystem out of writable places. For unnamed backing, keep the folder storing
encrypted or mirrored files out of every write grant: Tego cannot tell whether such a mount shows protected storage.
The warning explains the missing relative base or names the filesystem whose backing folder is unknown. With no
storage mount meeting a grant there is no backing warning; a separate mount advisory may still print.
Runtime tables now replay 2026-11-12 Docker 29.1.3, containerd 2.2.1 and rootless Podman 4.9.3 captures
(kernel 6.8.0-147-generic). The containers have not been run again with this version. See "Why compile now refuses my grant" in
`docs/user/built-in-refusals.md`. A tego installed anywhere else is held only when it is the
one running (`tego run` checks again with its own file). Keep the binary outside them by its other names too (no
bind mount of its directory into one), and give it one link, or the run drops the provision (`harness-hook-writable`)
and the agent learns of refusals through `TEGO_REASON` only. Keep it off a filesystem whose layers, image or device
lie under such an entry too: an overlay's layers, a loop device's backing file and an image the filesystem is mounted
from are checked, and unplaced backing drops the provision (ADR 0064 D2, amended 2026-10-25).
This warns and the ordinary run continues; the hook scan does not share contract compile's backing-warning guarantee.
The real `Run` test reaches that scan through the product provisioner for Claude Code and auto on captured
relative-overlay and FUSE-root tables. Other product harness kinds have no hook provision and skip that scan.
It has not been run on a real kernel.
A layer reached only by another spelling than the overlay's options give (container storage bind-mounted in elsewhere), a second mount of one
network export, and a host share's other names are not seen, so do not place the binary there. A multicall binary that re-dispatches to itself past
the matcher's depth bound (`busybox busybox busybox busybox busybox rm -r`) is refused `command-unresolved` rather
than allowed, since the applet it finally runs could be a denied one; so is an exec whose reading yields more
interpretations than the matcher keeps (32 per exec).

**Residuals, stated plainly** (ADR 0048's R1–R13). Command rules are launch rules: they see execs, not effects.
- R1: a program that does the work in process (a git library, Python or Node code, bash loadable builtins, busybox
  `sh` applets) or talks to the service directly (`curl` to the registry) is no exec of the named command. The
  boundary for effects is the `fs` and `net` rules.
- R2: a copy of a binary under another name is matched by its names; identity covers links and bind mounts of
  one-link binaries only. In deny-list mode beside `fs.write` the agent can copy git and run it, and compile warns
  (`exec-rule-coverage`); restrict images with `exec.allow` to close it. Without a write entry it can still run a
  copy from a memfd or from a deleted file (one written into the run's `CODEX_HOME`, opened, unlinked and run
  through its descriptor: `codex-home-exec` refuses only a file still linked there), recorded `allow` unmatched
  with `fileless`, and map a program's file into its own process, so compile warns on every deny-list (amended
  2026-10-16). A deny entry refuses a command, never the program's code.
- R3: rewriting from outside argv is not read: cargo, gh and aws config aliases, kubectl `kuberc` aliases, and
  environment that changes parsing (`POSIXLY_CORRECT`, `GIT_CONFIG_PARAMETERS`, `NPM_CONFIG_*`). git aliases re-exec
  and are seen; git's autocorrection is read.
- R4: rows are versioned data; a tool release can add an option, an alias or a helper. Unknown options fail closed
  for deny entries; a new helper is refused until its row lists it.
- R5: at tier 1 and the fanotify fallback an allow is the supervisor's copy of argv, and a sibling thread can rewrite
  argv before the kernel copies it again (`TestIntegrationExecRuleRaceTier1` measures it); the cell
  `exec.rules/argv` is in `run_start.best_effort`. A refusal is exact.
- R6: at the plane tiers the kernel holds a pinned run's execs to the decided facts (ADR 0048 P2) only where the
  plane's mode passed doctor's exec pin cell (`plane.exec_pin`); elsewhere, and for a run Prepare could not pin,
  they are R5's case too, and `exec.assurance: kernel` refuses such a run.
- R7: an exec whose verdict depends on argv past 8192 arguments or 128 KiB is refused, naming the bound.
- R8: the gate's `exec matches` reads names and argv only.
- R9: interpreter dispatch covers the named entry points (`python -m pip`, `node npm-cli.js`); code given with
  `-c` or `-e` is not a command.
- R10: options an allow entry does not name are free: `git push origin feature/*` allows `--force`; deny the option.
- R11: an allowed entry's helper closure admits direct use: under `allow: [git fetch]` the agent can run
  `git rev-list` itself; compile prints each entry's closure.
- R12: documented rows are not checked against a binary; compile prints probed or documented on each line.
- R13: an image whose first bytes the supervisor cannot read is refused (`image-unreadable`): its `#!` line could
  name any ruled tool. At tier 1 that means every execute-only file the user cannot read (RHEL's `sudo`, mode 4111).
  At the root tiers the supervisor reads as root, which reads every local file. On an NFS export with `root_squash`
  root reads as the export's anonymous user, and a FUSE mount without `allow_other` or `allow_root` refuses root
  outright: in a run with command rules an image there that the supervisor cannot read or reach does not run
  (`EACCES`), even in a deny-list run. Mount it with `allow_root`, export it without `root_squash`, or run the tools
  from a local copy.
  The `#!` line of every other image is read, so `#!/usr/bin/rm -rf` is `rm -rf` to the rules.

**git's layout.** git re-executes itself and its helpers from its exec-path, which is another file than the `git` on
`PATH`: `/usr/lib/git-core` on Debian and Ubuntu, `/usr/libexec/git-core` on RHEL and a source build. An
`exec.allow` entry naming git grants that directory's `git` and the remote helpers its closure needs, derived from
where the resolved binary lies, and compile prints them.

## Completing the gate's opens in the run (`gate.completion: held`)
A gate's `fs.read` and `fs.write` rules score what the supervisor copied from the syscall, and by default
(`completion: copied`) an open they do not refuse is handed back to the kernel, which reads the pathname again: a
sibling thread that rewrites it in between opens what the gate never scored. That cell is listed in
`run_start.best_effort` as `gate.fs.read/open` and `gate.fs.write/open`. `gate.completion: held`
([ADR 0041](adr/0041-race-free-supervisor-decisions.md) Stage B) closes it: the run starts an open deputy
(`tego __open-deputy`, a process of the run with its Landlock domain, cgroup and credentials, under a seccomp
allowlist and not dumpable), every open of an fs kind the gate can score to `allow` or above (*amended 2026-10-20*, ADR 0007) is pinned by the deputy, decided
on the object pinned, opened by the deputy and delivered, and its ledger line says `gate_facts: held_object`.

```yaml
gate:
  completion: held
  rules:
    - 'fs.read matches "*.env"': 90
```

What it costs and what it leaves:
- Latency: a held open took 2–4× the copied path's median in the measurements (ADR 0041 §Performance, TARGET-MISS),
  which is why it is an opt-in. Only opens of a kind the gate can escalate are held. With TOMOYO active,
  the two bounded fact reads added about 26.50 microseconds per authority check in a Debian 13 guest
  benchmark of the shipped check (five 2-second samples; ADR 0041); end-to-end acceptance remains open.
- The run's processes cannot make Landlock domains of their own (`landlock_*` answer `ENOSYS`): an agent that
  sandboxes its tools with Landlock finds it unavailable. `tego rules check` says so in its gate line.
- A deputy that cannot start fails nothing: the run warns `[held-unavailable]`, decides those opens on copied facts,
  and `run_start.best_effort` keeps the open cells (run_start's `capabilities` row `gate.fs_open_completion` is
  false).
- **Host security authority (SEC08, amended 2026-11-17).** A held file open checks the requesting thread
  against the process opening the file, including before reads, creates, truncates, approvals and alternates.
  AppArmor needs equal full labels and proof that the reader is in the root policy namespace (readable
  `.ns_level` zero). Equal visible profiles in a child namespace can hide different ancestor restrictions.
  SELinux needs equal full contexts and, before potential file creation, equal readable `fscreate` contexts.
  Smack always refuses because the other thread's process rules cannot be queried. With TOMOYO active
  (including Debian's stock kernel), held opens require the checking thread's own domain to be `<kernel>` and
  the first policy-update line to equal the exact 49-byte never-updated kernel line, newline included. Both facts are read afresh; no policy observation is retained between checks or runs; no policy
  loader is needed on a stock Debian install with no policy. An observed domain other than `<kernel>` refuses held opens
  on this machine. If TOMOYO securityfs is unreadable, expose readable
  `/sys/kernel/security/tomoyo/self_domain` and `stat`. Under Docker's default AppArmor profile a bind at
  `/sys/kernel/security` stays unreadable (ADR 0041's round-three evidence), so bind the host's
  `/sys/kernel/security/tomoyo` read-only at another path (`-v /sys/kernel/security/tomoyo:/run/tego-tomoyo:ro`) and
  name it in `/etc/tego/config.yaml` as `tomoyo: {facts_dir: /run/tego-tomoyo}` (a clean absolute path; a user layer's
  value is ignored with a warning). Tego then reads `self_domain`, `stat` and `profile` there and accepts each only
  when it is on securityfs, on a read-only mount whose root is TOMOYO's own directory; a writable bind, another
  securityfs directory (`apparmor/`), a tmpfs copy or a path through a link refuses as before, and `tego doctor` names
  the path read. Each check reads `/proc/self/mountinfo` too, so a held open costs more there. A container that cannot
  be given the bind keeps refusing: there is no TOMOYO contract opt-in and no setting that assumes TOMOYO enforces
  nothing. A nonzero or timestamped
  update line says policy was updated since boot: every held file open on the machine is refused until
  the next restart, even without policy activation (GAPS C75). No host privilege is needed to cause
  this: TOMOYO's built-in initializer rules create a domain and count an update for a program named
  `/sbin/modprobe` or `/sbin/hotplug`. The name is the link's own path, without following the final
  link, from the root of the starting process's mount namespace. A container with a real `/sbin`
  directory, or a local user able to create a user and mount namespace with that layout, can move
  the counter for the whole machine. The refusal returns after a restart if such a program runs
  again. This fails closed: opens are refused, and nothing is opened that should not be. A root tier (cgroup or bpflsm,
  launched by root) recovers: its launcher can read TOMOYO's root-only `profile` and admits a held open when the whole
  profile, read between two reads of the update line, has no mode `enforcing` in any namespace, profile or category
  (ADR 0041 SEC08b); tier landlock's launcher is the invoking user, cannot read it, and keeps the refusal, whose words
  then add "a root tier can prove nothing is enforced, and this tier cannot read TOMOYO's profile". On Debian
  12 and 13, `/sbin` is a link into `/usr`, so the host's modprobe is named `/usr/sbin/modprobe` and
  does not match; the counter was measured at zero after boot and module load/unload. For a machine
  that does not use TOMOYO, the lasting remedy is to omit `tomoyo` from the boot `lsm=` list, retaining
  the other active modules: on Debian, edit the list in `GRUB_CMDLINE_LINUX_DEFAULT` in
  `/etc/default/grub`, run `update-grub`, and reboot. The warning and own log name TOMOYO and the failed fact;
  `tego doctor` reports the current observation. See the TOMOYO residual immediately below (also
  ADR 0041 and GAPS B14).

  What the TOMOYO check leaves:

  (a) A TOMOYO policy activated between an authority check and the open it admits is not noticed for that one open; this requires the machine's administrator to act in that interval. (b) A kernel compiled with its own TOMOYO policy and activation without a loader (`CONFIG_SECURITY_TOMOYO_OMIT_USERSPACE_LOADER`), or with a hand-made built-in policy that predefines its domains, can enforce with a counter that never moved; the shared running-kernel build-configuration reader refuses held opens when it positively reads `CONFIG_SECURITY_TOMOYO_OMIT_USERSPACE_LOADER=y`, while an unreadable configuration changes nothing, and none of the distribution kernels we tested does this (Debian 12 and Debian 13 configurations inspected). (c) A container that hides TOMOYO securityfs refuses held file opens (GAPS C74). (d) The counter can return to its never-updated reading only after its full range of counted updates with the clock set to the epoch, an administrator's deliberate act.

  Differences return
  `EACCES`, `held-label-differs`; unavailable authority facts return `held-label-unavailable` in the ledger,
  with the missing fact in the log and the `[held-label]` warning explaining the requirements.
  The active module list uses `lsm_list_modules(2)` on 6.8+ with securityfs fallback: hiding the securityfs list
  alone does not break matching-label opens when the syscall works and AppArmor depth remains visible.
  Hiding all securityfs on AppArmor also hides depth; proc labels cannot prove stack completeness, so those
  completions refuse by default even for identical visible profiles. A dynamic program under held reads can then fail
  loading libraries. Direct opens and `O_PATH` keep their existing behavior. Differently labelled tasks can
  lose otherwise permitted opens. No label adoption or per-file policy-equivalence query is implemented.
  **Container administrator opt-in:** first establish outside the container that the supervisor reads from the
  root AppArmor policy namespace (for example the host sees its complete label and namespace setup). If
  securityfs cannot be exposed readably, the top-level contract may set
  `fs.apparmor_assume_root_namespace: true` (default false). This accepts the risk that hidden ancestor
  restrictions differ; matching `docker-default` names or enforce mode alone is insufficient evidence. It
  substitutes only for an unreadable depth, never a known nonzero/malformed depth or other missing facts.
  The opt-in is refused in inherited profiles, hashed in the canonical contract, warned at compile/startup,
  and always listed as `apparmor/assumed-root-namespace` in `run_start.best_effort` when enabled. That list
  discloses that the option was enabled, not that every open needed the assertion. Leave it false when the
  administrator cannot establish the assertion or will not accept that residual. The default refusal warning
  names unreadable AppArmor namespace depth, `EACCES` / Permission denied, `held-label-unavailable`, the
  readable-securityfs fix, and this opt-in. An outer seccomp filter must still permit `lsm_list_modules`
  when securityfs cannot enumerate modules; the option never supplies a guessed module list. On a kernel before 6.8 (Debian 12's 6.1) there is no such call to permit, and under Docker's defaults the container's own `/sys` has no securityfs, so the kernel's two answers are both unavailable and, with no list handed in, every held open is refused (`held-label-unavailable`) whatever `tomoyo.facts_dir` or the AppArmor opt-in say: the list is read first. A list can be handed in with the machine setting `lsm.list_file` in `/etc/tego/config.yaml` (a clean absolute path; a user layer's value is ignored with a warning; no key supplies a list inline). It is asked only after the call and `/sys/kernel/security/lsm` both failed, and it is believed only as the host's securityfs `lsm` file bound read-only (`-v /sys/kernel/security/lsm:/run/tego-kernel-lsm:ro`, read-only mount, file exactly `/lsm` in its filesystem), or as the three-line file root wrote in this boot (the image's entrypoint writes `/run/tego-lsm/lsm-list`): owned by root, not writable by group or others, in directories only root can write, no link in the path, not on FUSE or a network filesystem, naming this boot's id, listing names the kernel prints with `capability` among them, and read for a task that is not root and holds none of `CAP_CHOWN`, `CAP_DAC_OVERRIDE`, `CAP_FOWNER` or `CAP_SYS_ADMIN` in its permitted set; each check is repeated at every open. A list file never decides a tier, only held opens: a name missing from a wrong list would switch off that module's label comparison, so a file that fails a check is refused in words that say which. A refusal that remains is on purpose, since a list that cannot be read cannot be assumed to name no label-bearing module; the launch note and `tego doctor` say what each way answered (`lsm_list_modules(2)`, `/sys/kernel/security/lsm` and the list file) and what can be changed. [The container guide](user/container.md#held-file-opens-and-the-list-of-security-modules) has the measured table and the settings of the documented flow.
  Key/socket creation and other operations are outside this file-open check. Previous timing figures predate
  these checks; current performance acceptance remains open.
- Still copied: `O_PATH` opens (`gate.fs.read/o_path`), non-open changes (rename, unlink, chmod and the rest:
  `gate.fs.write/mutation`), and the completion of an `fs.ask` or `fs.ask_read` approval or an alternate, which the
  supervisor makes as the agent's credentials.
- Held opens answer as the agent's own opens would, errno for errno, except where they refuse more: a process that
  made itself not dumpable gets `EACCES` for relative names (the deputy cannot read its working directory); under Yama
  (`kernel.yama.ptrace_scope` 1, Ubuntu's default) an agent's open of its own `/proc/<pid>/mem` is `EACCES`; and an
  open without `O_DIRECTORY` of an idle automount point itself opens the empty autofs directory instead of mounting
  it. Under a read gate a file whose name was removed cannot be reopened for reading through `/proc/self/fd`.

## A secret inside a writable folder: held reads (`fs.reads`, 2026-10-25)
Landlock cannot take a read away from a folder it lets the agent write, so a `deny_read` target at or beneath a write
entry, `./.env` under `fs.write: ["./"]`, was readable at tier landlock. Since
[ADR 0069](adr/0069-held-reads-make-deny-read-true-at-tier-landlock.md) such a run **holds its reads**: the open
deputy (the one `gate.completion: held` uses) completes every open that can read, and the supervisor refuses it on
the object the deputy reached, so `cat`, `grep -r`, `cp`, `tar`, a symlink and `/proc/self/cwd/...` all get
`EACCES` with a `read-denied` line naming the entry, while every other file reads as before.

```yaml
fs:
  write: ["./"]
  reads: auto    # the default: held at tier landlock exactly when a deny_read target lies inside a write entry
  # reads: held   # always held, so a .env.local made during the run is refused too, at every tier
  # reads: direct # never held: the nested target stays readable at tier landlock (warned, recorded)
```

`tego rules check` says which reads are held and why, and warns `[held-reads]` at each nested target; `run_start.fs_reads`
records `held` or `direct` and why, and the capability rows `fs.deny_read.nested` and `fs.deny_read.created_later`
are true only in a run that held them. A `.env`, `.env.<x>` (not the example and template files) or a name a `deny_read` glob covers
that is made during a held run, by the agent or by anyone else, is refused by the name rule.

What it costs and what it leaves:
- **Cost per open.** Before SEC08's label check, a held read cost about 0.05 ms more than a direct one: `BenchmarkHeldReadOpen` measured a p50
  of 52 µs and a p99 of 77 µs (supervisor R22's soft ceiling is 200 µs) on an idle 6.17 host. `grep -r` (ugrep 7.8,
  multi-threaded) over 10,000 small files took 605 ms held against 35 ms direct, the medians of seven alternated runs
  on a 16-CPU host at load 2 to 4: about 57 µs more per open, and 10 of the run's 10,170 notifications took longer
  than 200 µs. A build or a test suite that opens many files pays that per open; `fs.reads: direct`, or keeping
  secrets outside writable folders, avoids it.
- **Moved launch targets stay protected (2026-11-03).** Held reads retain device/inode pins for nested targets
  and denied descendants, so a rename or hard link does not make their bytes readable. A file put at a protected
  name or inside its denied tree later (the agent's own, or another program's) is pinned in turn. A change that
  cannot be followed (one deleted or moved out of sight before the next held read, a directory replaced at a
  protected name, a replaced parent directory) makes the history uncertain: further held reads refuse
  `held-read-identity-unknown` until you restart the run. Lost watches or queue overflow also refuse;
  missing/unreadable targets, remote/FUSE/overlay/unknown watch filesystems (for the target, its folder and its denied tree; a
  folder above them may also be overlayfs, so a container's overlay `/` with the project on a local volume works, while
  a project in the image layer is refused; docs/user/container.md), or more than 8,192 visited names/watches refuse launch. This is the scope of
  `fs.deny_read.moved`. A rename or hard link that would give a file your rules hide a name they do not hide is
  refused as well, best effort, so the next run cannot read it there; a folder's move is refused only when such a file
  was in it as the run started and would lose its rule. Each held read also synchronizes with every watched directory before delivery. Existing performance figures
  above predate these checks; current overhead has not been measured.
- **Refused that a direct run reads:** device files other than `/dev/null`, `/dev/zero`, `/dev/full`,
  `/dev/random`, `/dev/urandom` and terminals (`held-unsupported`): an agent that reads a GPU or another device needs
  `fs.reads: direct` or a root tier.
- **The deputy is required.** A held run whose deputy does not start is refused before it begins (exit 125), never
  run with the target readable; its processes cannot make Landlock domains of their own (`landlock_*` answer
  `ENOSYS`). The same fail-closed host-label check described under held opens applies to every held read:
  a different or unverifiable profile/domain refuses it, even when the contract allows it. The `[held-label]`
  note describes that policy. Where it asks nothing of you (the modules are known, their labels can be compared and
  AppArmor's namespace depth is zero), a run started in a terminal leaves it out and `-v` prints it; where held
  opens will be refused it is always printed. AppArmor is verified in the Ubuntu KVM guest; SELinux and Smack comparison paths
  have unit coverage, with real-policy guest acceptance still open.
- `record: summary` keeps no line for an allowed held read; every refusal has its line and reaches the reason file.

## Directory moves and protected names (C55)

At tiers `cgroup` and `bpflsm`, a directory move that loses `deny_read` name protection is refused even
when both ends are writable and no secret exists in that directory. The built-in `.env` rule starts at the
contract directory and launch cwd. It stops below `.git`, `node_modules`, `vendor`, `target`, `.venv` and
`venv`. Declaring another directory in `fs.write` grants writes; it adds no scan or name scope.

For example, ordinary `pip install --target ./target` with staging in `./tmp`, a broad `fs.write: ["./"]`,
and the contract outside that write hits this limit at the root tiers. Pip may fall back to copying and exit 0;
its recorded rename refusals still mean it did not run without interference. This also occurred in v0.1.0.
Tier `landlock` allows those pip moves: it refuses a folder's move only when a file the rules hide was in the folder as
the run started (A11 below).

One working arrangement retains protection at both ends using the existing contract-directory and cwd roots.
From a project containing a read-only `agent.yaml` and writable `tmp/` and `target/`, pre-create both:

```sh
mkdir -p tmp target
```

Keep other required grants, and write entries relative to the **new launch cwd**, `target/`:

```yaml
fs:
  write: ["../tmp/", "./"]
exec:
  allow: ["python3", "../tmp/", "./"]
```

Then launch from target, with the contract outside the writable paths:

```sh
(cd target && tego run ../agent.yaml -- python3 -m pip install --target . example-package)
```

Set `env.set.TMPDIR` to the **absolute** path of the pre-created staging directory. Rebase other relative
contract entries for that cwd, or use absolute paths. The contract directory covers staging, while cwd covers
target. The matching directory exec grants preserve REFER rights for native modules; retain the programs your
workload needs. No secret waiver or `deny_read: []` is involved. This is the arrangement tested offline with
pip and pytest by KT4. `tego rules learn <run>` explains it after the built-in-name rename refusal and leaves refused
actions out of proposed allows. An alternative is to install under a name such as `site-packages`, within the
existing protection at both ends.

The refusal has three ways, and each has its own cure. A folder renamed to a dependency folder's name (`target`, `node_modules`,
`vendor`, `.git`, `.venv`, `venv`) is the way cargo meets it: cargo makes `target` by renaming a new `target<random>` folder to it,
so the first build at Plus and Max stops with "failed to create directory .../target: Permission denied" (measured on NixOS 26.11,
cargo 1.99.0). `mkdir -p target` in the folder cargo builds from (the workspace root, not the member's folder) is the cure, and it
is needed again whenever `target/` is missing: a fresh clone, after `cargo clean`. A folder moved beneath a dependency folder
(`mv app vendor/app`, pip's staging above) is not helped by making the folder first; the arrangement above is its cure. A folder
moved out of the folders the rule covers (the folder the run starts in, the contract's) is refused so that a protected file does
not leave by moving its folder. At tier `landlock` the rename is allowed unless a protected file was in the folder as the run
started, where held reads serve the run (A11); one made in the folder since then moves with it. `CARGO_TARGET_DIR` set to a
folder inside the project works but is not advised: a build tree can pass the 50,000 entries the compile reads for `.env` files, and
past that nothing refuses reading a `.env` file it did not reach (the compile says so in a warning; "A scan that runs out of
time" below has the scans' counts, and what their clock does).

The limit remains for a broad parent alone, declarations alone, a further dependency boundary below either
root, and moves outside all scopes. Separate deny rows and REFER still apply. Root planes protect their inode
scopes; supervisor pathname checks have their existing race limits. At tier `landlock`, held reads protect
launch-pinned identities, and the supervisor refuses, best effort, to give a hidden file a name the rules do not
hide; a hidden file made in a folder since the run started still leaves with the folder (GAPS A11). Keep secrets outside writable
folders; this remedy for ordinary pip work does not close that separate residual.

## A scan that runs out of time (2026-12-18)

A compile (`tego compile`, `tego rules check`, `tego run`, the dashboard's Preview and Save) reads four kinds of
places that an agent may have filled, to find what the contract's rules cover there:

| scan | what a count bound cuts | said as |
|---|---|---|
| the expansion of `fs.watch` and `fs.deny_read` patterns | 50,000 directory entries and 4,096 matches, all patterns together | `deny_read`: an error; `watch`: a warning |
| the built-in scan for `.env` files under the project and the folder the run starts in, kernel file systems such as `/proc` and `/sys` left out | 50,000 directory entries, 6 levels | a warning: a `.env` file past them is not refused |
| the built-in `deny_write` search beneath each write entry (git hooks and configs) | per entry 4,096 directories, 65,536 entries, 16 MiB of git files, 16,384 paths, 4 levels; four entries' worth for all | a warning at the entry; an error under `fs.assurance: kernel`. The levels are not said for an entry inside a repository, nor beneath `node_modules` (not searched), `.tego/cache` or a Python environment (`.venv`, `venv`): these trees go deeper in every project |
| the search for files with another hard link beneath `deny_write` folders (not at tier landlock) | 32,768 entries, 16 levels, 256 files | a warning; an error under `fs.assurance: kernel` and for a baseline entry |

The counts decide what a scan covers: the same tree, listed in the same order, gives the same rules whether the
machine is idle or busy. A directory that holds more entries than a count has left is cut in the order the file
system lists it, before any sorting, so which of its entries are covered is that order's: the same on one machine
for an unchanged directory, and not promised to be the same on another file system. A count cut is always said.

Two scans also have a **work budget** (2026-12-19), for the one cost the counts leave to the agent: a walk through a
symlink, which costs what the chain of links behind it makes it (the kernel follows up to 40 links of up to 4 KiB on
one walk). Past a work budget the compile is refused, before the work is done, the same on every machine:

| scan | work budget | what does not count |
|---|---|---|
| the built-in scan for `.env` files | 256 `.env` files that are symlinks | regular `.env` files, however many |
| the built-in `deny_write` search, all write entries together | 256 walks that pass through a symlink (a probe, a read or a listing); placing where a link that leads nowhere would lead counts one more for every 64 names it reads | walks of real folders; the links of a write entry's own spelling and of the home directory's (each probe is counted on the path those links lead to) |

```
error: agent.yaml:1: the built-in deny_read scan for .env files under /home/me/app found 257 .env files that are symlinks, more than the 256 it resolves, so the contract is not compiled: a walk through a link costs what the links behind it make it, which an agent that writes there can choose, so the scan counts such walks instead of timing them, and the same tree is refused on every machine [unenforced]
  fix: remove the .env links under /home/me/app that were planted there (an agent that may write there can make thousands, each through a long chain of links), or, if the links are yours, replace them with the files. The refusal comes back at every compile until they are gone, a run of this contract cannot remove them because it is refused before it starts, and naming the files in fs.deny_read does not end it: the scan counts them all the same
error: agent.yaml:5:11: fs.write "work/": the built-in deny_write search beneath it (all write entries share the budget) found more than 256 walks through a symlink, the first of them "/home/me/app/work/p0/c/hooks", "/home/me/app/work/p1/c/hooks", "/home/me/app/work/p10/c/hooks" and "/home/me/app/work/p100/c/hooks", so the contract is not compiled: a walk through a link costs what the links behind it make it, which an agent that writes there can choose, so the scan counts such walks instead of timing them, and the same tree is refused on every machine [unenforced]
  fix: if the links are yours (a dotfiles manager's .git/hooks, a shared .mcp.json, .claude or .vscode linked into many repositories), write the folders the agent edits rather than one above many repositories, or put the files or folders themselves where the links are; otherwise check the paths named above, the entry's root, its .git and its repositories' .git files and configs for links the agent planted there (a core.hooksPath or gitdir that leads through a chain of links), remove them, and compile again. The refusal comes back at every compile until they are gone
```

The search knows whether a walk passes through a link before it makes it: the kernel answers that from the path's own
names (`openat2` with `RESOLVE_NO_SYMLINKS`). An answer that says nothing of links (a full descriptor table, no
memory) counts as a link. Where `openat2` is refused (a kernel before 5.6, or a seccomp filter that answers `ENOSYS`,
`EPERM` or `EACCES`) the search counts nothing and the clock below alone bounds such walks. An honest tree is far from
both budgets: no checkout on the development machine (seven of them, a git worktree among them, and the whole home
directory as one write entry) had a `.env` link or made the search walk through a link. What a person's own links
cost the search, beneath the write entries: nothing for a walk whose only link is its last name when the link's own
text leads through no other link (a repository's linked `.git/hooks`, a linked `.claude`, `.mcp.json`, `.cursor`,
`.codex`, `.gemini`, `.pi`, `.agents`, `AGENTS.override.md` or `.vscode`, a linked `config` in a `.git` directory, a
`.git` symlink, a `.git` symlink to a `.git` file, a git directory's `objects` or `refs` symlink); one walk for each such link whose text leads through
another link, and one for each `core.hooksPath` value of a repository's config that names a path through a link before
its last name. A `.git` symlink whose text leads through another link costs one walk more for each of the four names
the search probes through it (hooks, config, config.worktree, commondir). A checkout of the repo tool's (its `.git`
links to a git directory whose `hooks` and `objects` link into a shared store, each text through no other link) costs
nothing: 1,000 of them beneath one write entry compile (measured; until this change two walks a checkout refused more
than 128). A `core.hooksPath` in the global config that names one path for every repository (absolute, or beneath the
home directory) is probed once a compile and costs nothing a repository.

Each scan also runs under a clock of 30 seconds. The clock never shortens a result: a scan that is still running when
it ends **refuses the compile**. The error is `[unenforced]`, names the scan, its place and the limit, and says what
to do:

```
error: agent.yaml:6:11: fs.write "work/": the built-in deny_write search beneath it (all write entries share the limit) was still running after its time limit, 30s, so the contract is not compiled: a result cut short by the clock would hold fewer rules on a busy machine than on a quiet one [unenforced]
  fix: compile again; if it is refused again, declare fewer write entries or write the directories the agent edits rather than one above them, and check the entry's root, its .git and its repository's config for links the agent planted there
```

Compile again first: a tree read from a cold disk is read from memory the second time. If it is refused again, do
what the error's `fix:` line says. The refusal comes back at every compile until what slows the scan is gone, and it
ends for one reason only: the scan has less to read, or reads it faster.

| scan refused | what ends the refusal |
|---|---|
| a pattern's expansion | name the directory that holds the files, not a pattern over it |
| the `.env` scan | remove what slows it under the project and the folder the run starts in: planted `.env` files or links to them, or folders with very many entries. Naming the files in `fs.deny_read` does not end it: the scan lists and resolves every `.env` file there whatever the contract names. Past its work budget, the same: remove the planted `.env` links, or replace links of your own with the files |
| the `deny_write` search | fewer or narrower write entries (write the folders the agent edits, not one above them), and no planted links in the entry's root, its `.git` and its repository's config. Past its work budget, the error names the first four paths that spent it: where those links are yours, write the folders the agent edits rather than one above many repositories, or put the files themselves where the links are; otherwise look there, in the entry's root, its `.git` and its repositories' `.git` files and configs for links planted there (a `core.hooksPath` or a `gitdir` that leads through a chain of links) and remove them |
| the linked-files search | a smaller tree beneath the `deny_write` folder, or the files to protect named in `fs.deny_write` in place of the folder |
| the baseline's link inventory | a smaller tree beneath the baseline folder; its error says which bound ended it (levels, entries or the 30 seconds) |

An agent that may write where a scan reads can cause the refusal: 257 `.env` links in the project are enough, and so
are 257 walks through links it planted beneath a write entry (seventeen worktrees whose sixteen `core.hooksPath`
values each pass through a link). **Every later compile of a contract over that tree is then refused until a person
removes them, and the refused run cannot remove them itself, since it is refused before it starts.** That is the
trade this makes: the same plant used to leave built-in refusals out of the run with a warning.

How long a refusal can take: each scan has its own 30 seconds, and the baseline's link inventory has 30 for each
baseline folder; the compile goes on to the next scan after a refusal, so that it names every scan that is too slow.
A tree that slows all four scans holds one compile for up to two minutes, plus half a minute for each baseline
folder that is slow too. A `tego run` whose tier is `auto` does not compile a second time after a refusal of the `.env`
scan, of a pattern's expansion or of the `deny_write` search, which every tier makes (until 2026-12-25 it did, where a
root tier was possible). After the linked-files search or the baseline's inventory it may compile again for the tier it
gets, and so wait twice before the refusal is printed. A dashboard check never waits that long (below).

**Behaviour change.** Until 2026-12-18 each scan stopped after 2 seconds (4 for the `deny_write` search of all
entries) and the compile went on with the rows it had and a warning. A busy machine, or a slow disk, then compiled
fewer built-in refusals than a quiet one for the same contract, and a Save could be refused because its compile was
cut where the Preview's was not. A slow disk can now refuse a compile that used to go on with fewer built-in rows.

What the 30 seconds are measured against, on the development machine (NVMe, warm cache, while a test gate kept its
load average at 10 to 12), a whole compile over a tree of plain files and folders that exhausts one count bound:

| tree | whole compile |
|---|---|
| 50 folders of 1,000 plain names: the `.env` scan lists its 50,000 entries | 0.05 s |
| 49,000 files named `.env.<n>`, each a refusal row | 1.1 to 1.3 s |
| a pattern over 49,000 listed entries with 4,000 matches | 0.17 s |
| `deny_write` search, 17 folders of 4,000 names (entries) | 0.11 s |
| `deny_write` search, 70 repositories with a 256 KiB config (bytes) | 0.04 s |
| `deny_write` search, 2,000 repositories under 8 global hooks paths (paths) | 0.21 s |
| `deny_write` search, four entries of 4,100 folders (all entries' budget) | 0.44 s |
| linked files, 32 folders of 1,000 files beneath a `deny_write` folder | 0.16 s |

The longest is 1.3 seconds, so the clock is 23 times the longest honest compile measured. The counts bound how many
operations a scan makes, not what one costs, and an agent that writes the tree sets that: 16 `core.hooksPath` values
1,500 folders deep probed from 400 planted worktrees took 2.7 to 3.2 s, and 1,000 `.env` links into a folder 1,500
levels deep took 26 s. Such a tree was refused at 30 seconds on a slow machine and compiled on a fast one. Since
2026-12-19 both are past a work budget (above) and refused at once on every machine. The shapes below, within the
budgets, cost less than a tenth of the clock, measured on the same machine at load 5 to 22 (warm); not every tree
within them does: the link budget counts walks through links, and `core.hooksPath` values that name real folders
1,500 to 1,990 levels deep, with no link, from as many worktrees as the paths budget lets one write entry probe (16,384
probes) took 4.5 to 7 s, and four write entries of them 25 to 60 s at load 8 to 12, so for such a tree the clock
decides: a refusal past it, never a shorter set.

| tree | whole compile |
|---|---|
| 256 `.env` links, each into a chain of 39 links of 3.9 KiB (the `.env` budget) | 0.8 to 1.5 s; 1.1 to 2.0 s in a compile that predicts the root tiers' names (it walks each link twice) |
| 256 `.env` links into a folder 1,500 levels deep (1,000 of them took 26 s) | 0.2 s |
| 16 worktrees of `core.hooksPath` values through that chain, 256 walks through a link (the search's budget) | 0.6 to 0.7 s; 0.6 to 0.9 s predicting names |
| 15 values whose links lead nowhere 1,000 folders deep, each placed name by name (17 walks each, 255) | 0.4 s; 0.5 to 0.6 s predicting names |
| 1,000 worktrees of values through the chain, or 16 worktrees of 16 values leading nowhere: refused at the budget | 1.0 s; 0.5 to 0.65 s |
| linked files: 32,000 files in 8 folders beneath a `deny_write` folder 1,400 levels deep (was 3.3 to 5.4 s) | 0.1 to 0.3 s |

The walk from a path to the root used to clean the whole path at every step, and a file beneath a folder was looked
at by its full path, so a deep folder cost the square of its depth; neither does now, and the rows are the same.

Not measured: a cold cache (dropping it needs root) and a network disk. The scans list directories and stat or
resolve only what they find, so their cost on such a disk is about one round trip per directory listed and per file
found: where a round trip costs a millisecond, the linked-file search of 32,768 entries takes about half a minute
and is refused the first time.

Limits that stay: the clock is asked between operations, so one file-system call that blocks is not bounded by it;
the work budgets count what the tree holds when the scan reads it, so a folder an agent swaps for a link while the
compile runs is walked through that link uncounted, and where `/proc` is not mounted a `.env` link is resolved
without the kernel's walk (seconds through a long chain): in those cases the clock decides, as before; and the advice scan for native code under write entries at tiers cgroup and bpflsm (`exec-map`) keeps its own 2
seconds and its warning, since it names folders to add to `exec.allow` and decides no rule. A dashboard check ends
sooner than a scan's clock: it has 3 seconds, up to 20 while its compiler is starved or working, and then says the
check did not finish.

## When the kernel does not answer for a path (2026-12-20)

A compile asks the kernel where each path it compares leads: a write, `deny_read` or `exec` entry, a `.env` file the
scan found, a git hook or config the built-in `deny_write` search looks at, a pattern's folder, and whether a
built-in entry, one of Tego's own folders or a place an absent row is held at is there. A failure that is the path's
own answer (nothing there, a folder on the way that is a file, links that loop or pass 40, a name too long, a folder of
another account's, or one a security module keeps this user from searching) keeps its meaning. Any other failure, an
lstat, an open or the read of `/proc/self/fd` that fails because the machine is short of memory or of open files,
because a disk or a network file system returns an error, because a FUSE mount's daemon has ended (`ENOTCONN`: unmount
it) or a security module answers `EPERM`, **refuses the compile**, naming the first four such paths, each with its
error:

```
error: agent.yaml:1: the kernel did not answer where the walk of "/home/me/app/.env.local" leads (open: cannot allocate memory), so the contract is not compiled: an answer made of the failure would put a rule where this machine's state put it, not where the walk leads [unenforced]
  fix: compile again; if it is refused again, find what keeps the kernel from answering for that path: a FUSE mount whose daemon has ended answers ENOTCONN (unmount it), a security module EPERM, and memory, open files, a disk's or a network file system's errors the rest
```

Compile again first. An interrupted call is retried before it counts as a failure, and so is one ELOOP: the kernel
answers ELOOP now and then for a walk within its 40 links (measured on the development machine, at load 7 to 15: 7
of 460,800 opens of a link at the head of a chain of 40), and a real loop answers it again; where it answers ELOOP
twice, compile counts the links itself, and a walk within 40 is refused the same way. An answer that leaves out what
lies at a path, a folder on the way that is a file, links that loop or a name too long, counts as the path's own only
where a second look at the path, made by another call, gives it too, and so does the listing of a folder the
`deny_write` search, the `.env` scan or a `deny_read` pattern found that answers that it is no folder (or, for the
two scans, a link); where the second look finds the folder or the file there, the tree changed between the two looks
and the compile is refused with the advice to compile again. Three refusals come back at every compile until the tree
changes. A link whose walk ends at a place spelled with 4096 bytes or more is opened by
the kernel, but `/proc/self/fd` cannot name that place, so no rule can be held there:

```
error: agent.yaml:1: the walk of "/home/me/app/.env.local" reaches a place spelled with 4096 bytes or more, which /proc/self/fd does not name, so the contract is not compiled: a rule is held at the place the kernel names, and this one has none [unenforced]
  fix: remove the link that leads there, or move what it leads to nearer to /; the refusal comes back at every compile until then
```

A folder of your own whose mode takes your own search or read away (`chmod 000`, `chmod u-x`, `chmod u-r`) hides what
lies beneath it from compile, and so does a file of your own the `deny_write` search reads (a git config, a `.git`
file, a `commondir`) whose mode takes your read away. Only you can give it back, so a walk, a listing or a read that
meets one is refused, naming it:

```
error: agent.yaml:1: the walk of "/home/me/.docker/config.json" passes "/home/me/.docker", a folder of this user's that its owner may not search or list, so the contract is not compiled: compile cannot see what lies beneath that folder, so it cannot say which rules hold there [unenforced]
  fix: give its owner back read and search on it: chmod u+rx /home/me/.docker (it changes only the owner's own bits); the refusal comes back at every compile until then
```

A file says `chmod u+r`. A lease or a lock a process holds on such a file (one a run left behind can hold it after the
run) refuses the compile until it is let go: compile again then. One look decides each refusal: compile walks the
path again name by name, finds the folder or file that refused, and reads its owner and mode. A folder or file of
another account's keeps its meaning; one of another account's that you may search but not list is named in the
entry's warning, since a name inside it still opens by its name. One of your own whose mode gives you the right keeps
its meaning too (a security module refused, which you cannot change either). Either keeps it only when it, and every
link the second look follows to it, changed before the compile began; one that changed while the compile ran, or a
refusal the second look cannot place on any folder or mode, is refused with the advice to compile again. Another
account's folder that its owner is working in changes while a compile runs, so a walk refused there gives "compile
again" too: compile again once that folder has been quiet for two seconds. Any other refusal that comes back at every
compile then is a security module that refuses a look at the path's last name, a folder the path leaves by `..` that
refuses its search (the refusal names it), or a link on its way whose text spells more than 1024 names.

At tiers cgroup and bpflsm compile runs as root, which reads every local file. A home exported with `root_squash`
judges root as another account, and a FUSE mount without `allow_root` refuses root, so a folder of yours there with the
usual mode 0700 refuses root's walk whatever its owner's bits say; compile is refused, naming it, and so is a folder
whose owner root cannot read either (the root of such a FUSE mount, whether compile looks at the root itself or
beneath it): export the home without `root_squash`, mount it with `allow_root`, or let other accounts in (`chmod o+rx`,
a file `chmod o+r`). A folder or file of another account's whose bits for others let in what root was refused, or
whose group bits do and whose group is one of the agent's (its passwd group, or one the group database lists it in;
every group counts when those cannot be read), refuses the compile too, since the agent may pass where root may not:
a folder at 0750 whose group is the agent's does, and another account's 0750 home whose group the agent is not in keeps
its answer. That folder belongs to another account: ask its owner, or leave it out of the write entries and of the
folder the run starts in.

On a FUSE or network file system the owner compile reads is the one the mount shows, which need not be the account
its server checks. A folder or file there whose owner the mount shows as one it gives an owner it cannot map refuses
the compile, naming it: the overflow uid (`/proc/sys/fs/overflowuid`), 65534, 4294967294 or the uid of `nobody` (NFSv4
shows one of them for every file when the client's and the server's idmap domains differ). Fix the mount's uid mapping
so it shows each file's owner. On these layouts the deny lists are not held beneath a folder whose search or read is
taken away, at the root tiers and at tier landlock: a FUSE or network mount that shows your files under a fixed or
foreign uid (a `uid=` mount option, sshfs without `-o idmap=user`); an export with `all_squash`, or an `anonuid`, whose
anonymous account is none of those uids; and a server with native ACLs (NFSv4, SMB) whose access entries take an
owner's search or read away.
Fix the mount's uid mapping there, export the home without those options, or keep the protected files on a local file
system.

And a git value (a `core.hooksPath`, a `.git` file's `gitdir:`, a `commondir`, a `.git` link's text) whose walk passes
a link that leads where the process walking it stands (`/proc/self/cwd`, `/dev/fd/N`) names one place for compile and
another for git, so compile refuses it, naming the file and the value, whatever compile's own walk answers past that
link; replace the value with the path it should name.

A file the `deny_write` search reads that cannot be read for another reason (another account's, a FIFO or a link to a
kernel file in its place, a size past the bound), and a folder the search or the `.env` scan lists that the machine
fails (short of memory or of open files, a disk's error), is a note in the entry's warning. A `deny_read` pattern whose
folder cannot be listed at all is refused, naming the folder and why, as one a count cut short is: the files it names
would stay readable. That holds for a folder of any owner in your own compile (tier landlock) and for one of your own at
every tier; a listing the machine failed says to compile again; and `tego compile --test --tier cgroup` (or `bpflsm`)
run by you over another account's folder answers "cannot tell without root", exit 125, since root lists it.

## Names made after a run started beside a `deny_read` (2026-10-26)
At tier landlock an enforced `deny_read` is built from one listing, at launch, of each directory above the target:
every name there is granted, the directory itself only lists. A directory or file made in one of those directories
after the run started, and a listed file replaced by a new one (an editor's save by rename), are therefore unreadable
to the agent for the rest of the run, and so is everything beneath such a directory; a new file inside a directory
that existed at launch reads as usual, and `ls` of the new directory still works. With the built-in `~/.ssh` entry
`$HOME` is one of those directories: a top-level entry made in `$HOME` during a long run is unreadable to it.

The record says so: such a read or exec gets `EACCES` from the supervisor and a `refused` line, `read-denied`, rule
`deny-read-snapshot` (`tego events <run> --rule deny-read-snapshot`), where it said `allow` before 2026-10-26. A run
records it wherever it sees opens: `record: full`, held reads, an `fs.ask_read`, a read gate or `reason.reads: on`. Remedy: stop the run
and start it again, which lists the directories anew ; for a 24/7 agent, keep what it must read beneath a directory that exists before it
starts, or put the secret outside the trees the agent works in.

Which directories froze is said under every record mode (2026-11-11), so a refusal that `record: summary` leaves no
line for can still be explained. `tego rules check` prints a `note` line naming them, and `tego run` prints the same note
on stderr before the agent runs:

```text
note: tego run: deny_read lists /, /home, /home/alice once, at launch: a file or directory made directly in one of them during this run cannot be read until it ends (a new run lists them again) [deny-read-frozen]
```

The run's `run_start` records them as `deny_read_frozen` (`{"dirs": [...]}`; past 64 it names the 64 deepest and
counts the shallower rest in `omitted`; `tego events <run> --json | head -1`), and `tego session show` and the dashboard's
Receipt tab name them under Coverage ("Frozen at launch"). The note is printed at the start of every run whose
ruleset listed one, without `-v` too: it weakens no rule, but it tells a person before it happens that a name made there later will be unreadable. A record
from a tego before this change has no such field. The root tiers install the same tier-1 ruleset and their
`run_start` names its directories too; that has not been run in a guest yet (docs/GAPS.md A12).

## Telling the agent why a secret read failed (`reason.reads`, 2026-10-25)
At tier `landlock` under `record: summary` or `off` the seccomp filter tells tego of no read open, so a read of a
`deny_read` file (`cat ~/.ssh/id_ed25519`) gets `EACCES` from Landlock and leaves no line, no entry in the reason file
and nothing for the Claude Code hook to say: the agent sees `Permission denied` and does not learn which rule refused
it. `reason.reads: on` has the filter tell the supervisor of every read open
([ADR 0077](adr/0077-reads-recorded-for-the-reason-channel.md)): an allowed read is let through with no line, and a
refused one writes one `refused` line, `read-denied` under the `deny_read` entry, `mechanism: landlock`, which reaches
the reason file and the hook. The agent's `EACCES` is unchanged.

```yaml
reason:
  reads: on      # record a read Landlock refuses; costs every read open (below)
  # reads: auto  # the default: off, as measured
  # reads: off
```

**Cost, and why the default is off.** `test/bench/read-notify` measured 17 µs more per open (the median; 2 µs an
open without it, a p99 of 60 µs against 3) and the offline Claude Code workload of `test/poc/interactive-claude` 19 %
slower, past the 5 % ADR 0077 allows a default, at load below 2 on a 16-CPU host; two runs on the loaded box measured
19 to 26 µs and 28 to 44 % (ADR 0077's table). `tego rules check` prints a
`reason-reads-off` line with them and the opt-in, and every run's `run_start.reads_notified` says whether its reads were
told to tego and why (`reason`, `reason-off`, `held`, `record-full`, `gate`, `ask-read`, `kernel`, `records-only`,
`no-supervisor`). Turn it on for an interactive agent that should be told why a read failed; leave it off for a build
or a scan that opens thousands of files.

What it does not change:
- A run that already tells tego of reads (`record: full`, an `fs.read` gate, an `fs.ask_read` entry, held reads) records
  such a refusal whatever the key says, and `on` adds nothing there: each refused read is one line.
- A root tier records a refused read in the kernel's record (tier 2's recorder, tier 3's plane): the key is ignored
  there and no decision leaves the kernel plane. An `--observe` run refuses nothing and ignores it too.
- Under `record: off` an allowed read is activity for `limits.stall_after` once reads are told to tego.
- Still unrecorded at tier landlock (spec/reason/REASON-CHANNEL.md §2): the mount family's `EPERM`, a `bind(2)` with no
  `net.listen`, a read when reads are neither told to tego nor held, and another LSM's refusal (recorded `observed`,
  `by: other`).

## Live blocks: refuse something in a running run, now (`tego block`)

`tego block <run> exec|net|path|read|write <value>` refuses a program, a destination or a path in a run that is running, within
about a second, without touching its contract; `tego unblock <run> <kind> <value>` takes the block away again (refused, exit 1 `[governed]`, when
it runs inside a tego run: an agent cannot lift what governs it, ADR 0123; it also refuses inside a container with
its own cgroup namespace, where it cannot tell, as does every `tego rule` write; run them from the host) and
`tego block --list <run> [--json]` shows the run's blocks (also for a run that has ended, where they are no longer
enforced). It is the terminal side of the dashboard's Block now: both write the same file in the run's directory
under the ledger root, which the agent cannot write, and the launcher records each change as a `gap` line
(`tego events <run> --kind gap`). An `exec` value is an absolute path, a directory ending in `/`, or a bare name
(`curl`). An absolute path is matched by name and by the identity of the file it leads to, so it refuses that file
under every name it has: a multi-call program (uutils' coreutils, busybox) is one file, and on a machine whose
`/bin/ls` is one, a block on `/bin/ls` refuses `cat`, `sleep` and every other applet too. `tego block` says so when
it places one ("Note: /bin/ls leads to …, one file with 115 names here …", from the file's link count, or a link
named otherwise that leads to it), names a few of the other names it refuses too, and gives the bare name, which is
matched by name only and refuses that name alone; the dashboard's Block now says so too. A block the dashboard places
from a rules change ("Also apply now" or Apply now, after a program is removed from `exec.allow`) is different: it
refuses what the run's contract grants under the removed entry, which is fixed when the run starts: the file at the
path the entry led to then, by that path, a symbolic link to it, or `/proc/self/fd/N` of a descriptor opened there. A
link under the entry moved later does not move the block. So removing `/bin/ls` leaves `/bin/sleep`, another hard
link of the same file, running where the new rules still allow it (`match: link` in the overlay, version 5; ADR 0124,
amended 2026-11-11). Where an entry the rules keep leads to the same file at the same path (busybox's links all lead
to `/bin/busybox`), the block refuses that file there for both entries, as the whole-file block did; the next run
would run it. A run whose launcher predates it (it makes no `live-link` file in the run directory) gets the
whole-file block. A tego older than this change cannot read a version 5 overlay: its `tego block`,
`tego block --list` and dashboard say the file is invalid ("damaged, or a newer Tego wrote it") and change nothing,
so use the newer tego on that run. When a block refuses
another name of its file, the refused line's rule names the blocked path and its `path` the one that ran; `tego run`'s
summary, `tego session show` and the dashboard's row say so: "/bin/sleep: refused, same program file as /bin/ls, which is
blocked". `tego block` also notes a bare name no folder of its own PATH holds (a
typo, or a program not installed here) and an absolute path that is no file here now; either block still refuses
the program if it appears. An `exec` value may also be a **command**: a bare program name and words, `tego block <run> exec "git push"` (one argument, quoted;
`'...'` or `"..."` keeps a word that holds a space). It refuses what the same text in `exec.deny` would refuse, decided by the
contract's own command matcher, so `git -C . push origin` and `git --git-dir=x push` are the command too, `git status`,
`git stash push` and another program's `push` still run, and a glob word (`npm install --global *`) matches as it does in a
contract. The program is named by its bare name, never a path (an absolute value with a space is still a program path, as
before: `/opt/My Tools/run`). While one stands, tego's supervisor decides every exec of the run itself, at every tier (the
kernel plane's own handover of execs is off), on the copy of argv it reads; like `exec.allow` words that is best effort: a
thread of the agent that rewrites its arguments after the check can still run the command, unless the run's kernel pins
execs (`plane.exec_pin`). Facts the matcher cannot read are refused as an `exec.deny` entry refuses them (`args-unreadable`,
`image-unreadable`), and arguments that differ between two reads are refused `args-raced`. A run whose launcher made no `live-words` mark in its folder (an older tego, or a run still starting) is
refused in words (exit 1, `[launcher-too-old]`) and nothing is written, since the whole-program block would refuse more than
the command; a launcher older than this reads the version 6 overlay as an invalid file ("overlay version 6, want 1 to 5") and
keeps its last blocks. The dashboard's Rules page offers the command's block when you remove an `exec.allow` entry with words
(only if every other `exec.allow` entry of that program is provably disjoint from it: a program allowed bare, or an entry
that may still allow part of it, has the saved change for the next run instead, and the page says which entry) or add one to
`exec.deny` (always: a deny comes before any allow), and the command is not written with a path. Nothing about it is a rules-file key or a new record field: the
gap lines carry `kind: exec` and the words as `value`, and the refusals `live.block[exec:<words>]` (ADR 0171). A live block
for a pattern (`**/.env`) is not built.

A `net` value is `host[:port]`, an IP, a unix socket path or `@name`; a `path` value is an absolute path and
everything beneath it (a relative one is read against the working directory and printed as the absolute path), for
every file action; a value written through a link (`~/link/secret`, where `~/link` leads to `/data`) is resolved
once, when the block is written, and the block refuses the real path too (`/data/secret`; `tego block` and the
dashboard say so, and the overlay entry keeps it as `real`, overlay version 4). The block is in force with its value
alone first; the real path is worked out after it, by one walk with a budget (512 lookups), since a governed
agent can plant the links the walk follows, and added in a second write. When the budget runs out the block refuses
the value as written only, and `tego block` says so. A run whose launcher predates the real path (it makes no
`live-real` file in the run directory) gets the value alone: `tego block` names the path left uncovered and the
command that blocks it. An `exec` value that is a folder (`/opt/link/`, ending in `/`) is resolved the same way
and refuses the programs of the folder it leads to too (overlay version 8, the `live-exec-real` file). An `exec`
value that is the path of one program is matched by that file, under every name it has; a bare name (`git`) is matched
by name. A `read` value is the same, for reads only: an open that reads (`O_RDONLY`, `O_RDWR`, `O_PATH`), and
a rename or hard link with either end at or under it, which would give the file a name outside the block; it is
refused (exit 1, `[reads-unseen]`) on a run whose reads tego does not see, where it would refuse nothing. A `write`
value is the same, for changes only: an open for writing, a create, an unlink, a rename or link at either end, a
mkdir, a mknod, a symlink's own name, a truncate and an attribute change; plain reads go on. For every path kind a
rename of a folder above the block is refused too, so a move cannot carry the blocked files out of its reach. Every
path, `read` and `write` block also covers the other names the mount table gives its file when the run's launcher
first sees the block (a bind of the folder or of a folder above it, WSLg's `/mnt/wslg/distro`; ADR 0011, amended
2026-11-19), under the block's own rule. **Mounts made after that are not seen**: a bind made after the block
was added (or, for the contract's own rules, after the run started) shows the file under a name the block does not
cover, and a block whose other names the mount table could not all list covers those it could, and says so: `tego block` prints a sentence naming the file and the reason, and the run's record gets a `live-block-partial` gap (GAPS C68). A `path`
or `read` block also refuses a watch of what it covers (inotify, fanotify or dnotify, which would report which of its
files are opened and changed; supervisor R36), on a run whose reads tego does not see as well; a `write` block refuses
none. A launcher older than the read and write kinds (a run whose `run_start` has `record_minor` below 24, such as one started
by an older binary) cannot read an overlay holding one: it keeps the blocks it last put in force, writes a
`live-block-unreadable` gap and ignores every later change, `tego unblock` included, until that block is removed. So
`tego block` refuses `read` and `write` on such a run (exit 1, `[launcher-too-old]`; block the `path` instead, which
it enforces), the dashboard does the same, and the Rules page offers such a run a path block for an added
`fs.deny_read` and no write block. After upgrading, rebuild `tego` and `tego-control` together and restart the runs
that should get read and write blocks. At tier 3 (a run whose `run_start` names `decision_plane` `lsm` or
`fmod_ret`) the kernel decides file changes and reads without asking the supervisor, so the launcher puts each `path`,
`read` and `write` block in force in the kernel's decision plane too (ADR 0124, amended 2026-11-21), and makes the run
directory's `live-plane` mark: there a block is **in force** for every change and read the plane decides, a `read`
block may be placed on a run whose supervisor does not see its reads, and the Rules page offers write blocks. On such
a run a block follows the file, not its spelling: a hard link made before a block on that file and a file under a
renamed folder stay blocked (an older hard link to a file inside a blocked folder is not, as at every tier), the rename or removal of a folder or link the block's path runs through is refused, a read block also
refuses deleting or replacing the blocked file, and a block on a path that does not exist yet refuses making its
missing name (and the first missing folder above it). A block keeps every object it landed on until it is removed, so
a file renamed away after the block (by the agent or on the host) stays blocked where it went; each save of a blocked
file by replace (most editors) keeps the old copy blocked and on disk until the block is removed, and about a thousand
of them in one run make the block refuse every change of its kind in the run. A descriptor opened for
writing before the block keeps writing, as everywhere; a write block does not cover a file's timestamps (`touch`) or
its unprivileged inode flags. While any block is on, a file action more than 64 folders below the root is refused as
unresolved anywhere in the run (the plane cannot say no block lies above it). A run whose launcher predates the mark says **partly in force** for a `write` or `path` block, naming
the file changes the kernel decides as not covered, never "in force". A
block only tightens: removing one removes only what it added, never something the contract
refuses. A run that has ended is refused (exit 1, `[not-running]`): nothing would enforce the block; for its next run,
make it a rule of the contract (`tego rule`); `tego unblock` on such a run says its blocks ended with it, and leaves
its overlay as it ended. The dashboard's Block now and Remove make the same checks in the same words (one set,
`liveblock.CheckBlock`, which `tego lift`, `tego grant` and `tego restore` have a twin of in `CheckFence`), so a
Remove posted from a page left open across the run's end is refused too. A block
also outranks a person's answer: a held file open it covers that is waiting for an answer when the block lands is taken
back (its card leaves Approvals; `tego ask` no longer lists it) and refused under the block, and an approval that comes
back after the block landed opens nothing (SEMANTICS §6). A `net` block does the same to a held connect
or UDP datagram (a `net.ask` scope, a gate's ask, a `net.ask unix:` scope, and a first-write hold's ask): the pending
card is taken back within about 50 ms of the block taking effect (the dashboard's answer reads "Withdrawn: a live block
now refuses this") and the connect is refused `live.block[net:...]`; an approval that comes back after the block
landed connects nothing.

A `net` block is on a destination, not on how it is spelled (*since 2026-11-01*). An address is read unmapped and with
no IPv6 scope id, and a block that names this host names all of it: `127.0.0.1:P`, any other `127.x.y.z`, `::1`,
`0.0.0.0`, `::`, `localhost` (or a name under `.localhost`, with no lookup), one of this host's own addresses, or a
host name that resolved to one of these. On the block's port, every connect or send to any of those is refused under
that block, because a server bound to all interfaces answers on each of them and the kernel sends a connect to
`0.0.0.0` to loopback or to the socket's bound source address. So is a datagram to a multicast group, to
`255.255.255.255` or to one of this host's subnet broadcast addresses, which such a server hears too. It costs at most
another local server on the same port, or a group send on it, and a block with no port (`tego block net localhost`)
refuses every group and broadcast send of the run. A group or broadcast address names no host, so a block on
`224.0.0.1:P` refuses that address alone. A block on another machine stays on that machine: it does not follow a
broadcast or group datagram that machine also hears. While tego cannot read this host's addresses at all, a destination
on a block's port is refused, since either may be this host. This host's addresses are read from its interfaces and,
*since 2026-11-02*, from the `local`, `broadcast` and `anycast` routes of the kernel's routing tables its default
policy rules look up (`ip route show table local`, and those routes in tables main and default), so an address of an
AnyIP range (`ip route add local 192.0.2.0/24 dev lo`, or the same with `table main`) is one of its own, a broadcast
address set by hand (`ip addr ... brd`) is one of its broadcast addresses, and a datagram to an IPv6 anycast address
it joined (a forwarding host joins its subnets' router anycast addresses) is refused as a group datagram is; a block
on an anycast address refuses that address alone. Such a route in another table is read when a policy rule you add (`ip rule add from all lookup 100`) leads to its
table and the run's own traffic can match that rule (no `fwmark` the mask covers, `iif` absent or `lo`, a `uidrange`
that holds the run's user; an `oif` or VRF rule counts, since an agent can `SO_BINDTODEVICE` a socket), *since 2026-11-22*; one that only a mark leads to (TPROXY's and
Cilium's tables) is not read, and `tego doctor` names it in a `note routing:` line. Until the tables are first read the interfaces' addresses answer;
once read, the last reading stays in force while they cannot be read again. The `models[]` guard and a `net.allow`
host name's resolved-address check read this host the same way. GAPS C46 lists what the reading of this host's
addresses leaves out.

A `net` block on a host name refuses a connect the contract admits under that name by the name, and every other by the
addresses tego's own lookups of the name answered. Those are every address answered while the block stands (*since
2026-11-02*; before, the last answer alone, and no lookup between changes to the run's blocks): the name is looked up
when the launcher first reads the block, again at each later change to the run's live-block file, and again every
minute on its own, and each answer is added to the ones before; a lookup that fails or answers nothing drops none and
is tried again a minute later. A host is held with at most 64 addresses from those lookups (past that, the one
answered longest ago is dropped), besides what the lookup at the last change answered, which is never dropped. Under a
contract with `net: {mode: open}` (before 2026-12-21, ADR 0179: one with no `net:` section) nothing admits a connect by
name, so those addresses are all a block matches: an address the name's DNS gives the agent before tego's lookups have
answered it, such as a CDN's next rotation, is not refused until one does. A contract with no `net:` section has the
default section now, which refuses such an address like any other it does not list. A removed block takes its addresses with it, and the same block added later starts from a new
lookup. A host an Adjustable run's fence also names (ADR 0125) is held for the whole run, and looked up every five
minutes while no block names it.

A block is matched against the address the supervisor copied from the agent, so what a thread of the agent does after
that check matters (*since 2026-11-01*). While any `net` block exists, every connect and TCP Fast-Open send on an IP
socket is performed by the supervisor on that copy, whatever the contract says, so rewriting the address afterwards
reaches nothing. Two things stay as they were, and a thread racing the check can pass a block through either
(GAPS C47). An addressed datagram is sent by the kernel from its own read of the address: one whose copy the block names
is refused, and one a sibling rewrites after the check is sent there under a line that says `best_effort: true`. And
under a contract with `net: {mode: open}` and `host_sockets: true` (before 2026-12-21, ADR 0179: no `net:` section and
`host_sockets: true`), a connect on a socket that is not IP stays the agent's own, with its own credentials and
Landlock scope: a sibling can rewrite a unix path to one a block names, or swap an IP socket onto the descriptor and
rewrite the address. Under a `net:` section, the default one of a contract with no `net:` section included, and under
`net: {mode: open}` without `host_sockets: true`, the supervisor performs those connects too.

What a block does to the run is said in one word, here and on the dashboard (`tego block --list` prints it beside
each block, `--json` as `state`): **in force** once the launcher has written the gap line confirming it (about half a
second after the write), **partly in force** for a write or path block on a run whose kernel decides file changes and whose launcher
predates putting blocks in the kernel too (`state` `partly_in_force`: the supervisor refuses what reaches it, the
kernel's own answers are not covered; a launcher that makes the run directory's `live-plane` mark puts them there, and
its blocks read **in force**),
**waiting** until then, **refuses changes only** for a path on a run whose reads tego does not
see (held reads, `fs.reads: held`, or `record: full` let it refuse reads too), and **recorded, not enforced** on a
`tego watch` run: a watched run refuses nothing, so a block there is written and marked on each matching line while
the agent goes on, and `tego block` says so: its first line reads `marked` where an enforcing run reads `blocked`
(`<run>: marked live.block[exec:curl]`, then `recorded, not enforced: run <id> is a tego watch run`, exit 0). A
`tego unblock` from inside a run's cgroup is refused (`[governed]`): a governed agent may tighten a run, never loosen
it. A `tego block` from inside a run is refused too unless it names that same run (`a process inside a tego run cannot
change another run's governance`, `[governed]`, exit 1): an agent may narrow its own run, never another's, which it
could starve while the record showed the block as placed from a terminal. The caller's own run is read from
`/proc/self/cgroup`; a caller that looks inside a run but whose run cannot be named is refused whatever it names. A same-uid process can still write the overlay file directly; a `tego watch` agent is unconfined.

### Time limits: a block that ends by itself, and unblock for a while (ADR 0125)

`tego block <run> <kind> <value> --for D` or `--until T` places a block that ends by itself; `tego unblock <run>
<kind> <value> --for D` or `--until T` is an **unblock for a while**: the block stays in the run's overlay, refuses
nothing until the limit, and refuses again from then on. Every run has them, Locked or Adjustable.

- `--for` takes a Go duration plus the units `d` (24 hours) and `w` (7 days): `45m`, `72h`, `3d`, `1d12h`, `7w`.
- `--until` takes `17:00` (today if still ahead, else tomorrow), `tomorrow 09:00`, `Fri 17:00` (the next Friday,
  strictly after now), `2026-11-14 17:00` (this machine's local zone) or RFC 3339 (`2026-11-14T17:00:00Z`). Clock
  times follow daylight-saving changes in the local zone.
- A limit is 1 minute to 400 days ahead; both flags together, an unread spelling or a limit out of bounds is a usage
  error (exit 2) that lists the accepted forms.
- The output keeps its first line (`<run>: blocked live.block[exec:/bin/ls]`) and says the limit on the next one
  (`Time limit: until Fri 31 Oct 17:00 (in 3 days); then it ends by itself ...`). Without a limit the output is
  byte for byte what it was.
- The run's launcher records the end: `live-block-expired` when a block ends, `live-unblock-expired` when an unblocked
  block refuses again (`tego events <run> --kind gap`). The change takes effect at the instant itself; the line follows
  on the launcher's next poll, within 500 ms.
- A block only narrows: a second `tego block` with a limit never shortens a block already held (one with no end, or a
  later end, keeps it, and the output says so). Shortening a block is an unblock. An unblock whose limit is at or
  after the block's own end removes the block for the rest of the run, since it would never refuse again.
- `tego block --list` prints each block's end (`ends Fri 31 Oct 17:00 (in 3 days)`) and, for one unblocked for a
  while, when it refuses again (`unblocked until ...`, state **dormant**); a block past its end is **expired** until
  the overlay drops it. `--json` carries `until` and `dormant_until`. The dashboard's run page, Rules page, Saved page
  and line page show the same states (internal/check/livestatus `StatusAt`): a dormant or expired block is never shown
  as in force.
- These states are read on this machine's wall clock. The launcher ends a block only once its wall clock and
  CLOCK_BOOTTIME have both passed the limit, and ends an unblock for a while once either has. So after a clock change
  the run may refuse longer than a view says, never less; `--list` says so under a list that holds a limit.
- A run started by a tego without time limits (`run_start` `record_minor` below 25) refuses a limit: exit 1,
  `[launcher-too-old]`, with nothing written. Place the block without one, or restart the run.
- A limit stops new access only: what was already read or copied, open files and live connections stay.
- At tiers cgroup and bpflsm, a path, read or write block is held in the kernel in rows, and the kernel's row of a file
  has one start instant for reading, writing and moving it. Where another block shares the file the kernel refuses what
  an unblock for a while lifts from the earliest instant of the row: from now when the other block is in force (a read
  block in force with a write block lifted for a while on the same file keeps refusing writes through the window), and
  from the other block's instant when it comes back first (a read block lifted until 12:05 and a write block lifted
  until 12:10 let writes pass until 12:05 and refuse them from 12:05). A class can also be refused whole for the run
  (a block whose walk gave up, a full block map, all the block ids given out), which holds every lifted block's class.
  The run's launcher says each hold in one `live-unblock-held` gap line (the block's value, what the kernel keeps
  refusing, on how many of its objects or on every file of the run, from when when that is later than now, until when,
  and why), after the unblock's `live-block-removed` line, and writes one `live-unblock-held-ended` line when a hold stops
  before its limit does (the sharing block was removed); a launcher that starts again reads the record to know what was
  said. `tego block --list` prints the hold under the block (`held: ...`; `--json` carries `held`). A refusal in the
  window names the block that is in force, not the one that was lifted. The kernel compares with its own boot clock,
  which a time namespace's boottime offset shifts from the launcher's: a launcher that reads that offset for certain
  gives the kernel the instant on the kernel's clock and makes the `live-plane-clock` mark in the run's folder. One that
  cannot (the offsets file unreadable or malformed, or `/proc/self` not resolving) leaves the block in force, and
  `tego unblock --for` or `--until` of a path, read or write block, like the dashboard's, is refused there in words
  (`[plane-clock]`, exit 1, nothing written): unblock it without a time limit. The check is made only for runs started
  by this build (the run's folder holds `live-plane-held`); a run started by an earlier build (v0.1.3 and the release
  candidates) keeps the earlier behaviour until it is started again. All of these refuse more than the views say,
  never less. A plain unblock, a block with a time limit of its own, and tier landlock are not affected. An older tego
  reading a record with these lines counts them among the gaps of the run's record; this build counts them as live
  changes.

### Adjustable runs: lift, grant, restore (ADR 0125)

A run whose contract chose `live.mode: adjustable` has a **fence**: access the kernel layers allow the run, which
Tego's live layer refuses from the run's first instruction until the operator lifts it. Inside the fence a running
run can be loosened and tightened again without a restart. A Locked run (the default) loosens only from its next run.
The two modes, and what each one's guarantee is, are compared in docs/adr/0125-locked-and-adjustable-modes.md
and docs/user/live-modes.md.

- `tego lift <run> <read|net|exec> <value> [--for D | --until T] [--note TEXT] [--yes]` allows a fence entry that is
  one of the contract's refusals; `tego grant` is the same request, worded for a fence entry that is new access.
- `--note` gives the lift a short text for the record (at most 200 bytes of printable text: no control character, line
  break or tab). It is signed inside the lift's MAC, so it cannot be changed after the lift was signed, written on the
  launcher's `live-rule-lifted` line as `live_block.note` (record minor 41), and shown, never acted on, by the
  terminal, the dashboard's fence row and the receipt. A run whose launcher does not say it reads a note (an older
  tego, or a run still starting: it makes the mark `live-note` in the run directory) refuses the note in words,
  `[launcher-too-old]`, exit 1, and nothing is asked; the same lift with no note is never refused for it. A note that
  is not printable text, or is too long, is exit 2. The dashboard's lift confirm has one optional text input for it.
- `tego restore <run> <read|net|exec> <value>` refuses the entry again, now. It narrows, so it needs no confirmation,
  and from inside a run it may name only that same run.
- Before a lift or a grant, the command says what the run will be able to do, for how long, and: "Enforced by
  Tego's live layer, not the kernel. A time limit stops new access; what was already read or copied, open files and
  live connections stay." An `exec` entry is best effort: a copy of the program under another name runs wherever the
  agent can write and execute.
- At a terminal the person types `lift` (or `grant`) to confirm; anything else exits 1, `[not-confirmed]`, with
  nothing asked. Without a terminal `--yes` is required; without it the command exits 2 and writes nothing.
- The limit is read again at the confirmation: a `--for` span counts from it (the new end is printed when it moved),
  and a `--until` that passed, or came within a minute, while the person typed asks nothing (exit 2).
- The request goes into the run's overlay with a MAC under the run's `live-key`; the run's launcher checks it and
  records what took effect (`live-rule-lifted`, `live-rule-restored`, `live-lift-refused`, and `live-lift-expired` at
  its limit). The command waits up to 3 s for that line and prints it (`<run>: lifted live.fence[read:/srv/billing]`),
  or, when none came, says that it asked and that the outcome is not known yet, with the command that shows it
  (`tego events <run> --last --kind gap`): the launcher of a loaded machine may still act. It reads only the lines
  appended after its request, so a long run's ledger is not read again from the start.
- Refused, exit 1, nothing loosened: `[governed]` from inside any run (an agent can never loosen its own rules);
  `[locked]` on a Locked run; `[outside-fence]` for an entry the run's fence does not list (change the rules; it
  applies from the next run); `[not-running]`; `[no-key]` when the run's key cannot be read; `[launcher-too-old]`
  for a limit on a run whose launcher reads none; and the launcher's own refusals in brackets (`[mac]`,
  `[outside-fence]`, `[locked]`, `[until]`).
- "Permanently" is two steps: the lift, and the same change written into `agent.yaml` with Change rules or
  `tego rule` (previewed, journaled, undoable), so the next run agrees. Change rules says **Live now** on the line of
  a running Adjustable run whose fence lists the widened entry, with a link to the run's fence on the Rules page. An
  addition (`fs.read`, `net.allow`, `exec.allow`) matches only a fence entry that is new access, and a removal
  (`fs.deny_read`, a whole-program `exec.deny`, a bare name included) only one that is a contract refusal: a lift
  that the saved change would not also make for the next run is not offered as its Live now. The Saved page and the
  line page list the change under "Next run" and link to the run's fence.
- A lift does not outlive its run: a new run starts with every fence entry refused.
- **A run launched with sudo is changed live as root.** Its folder is root's until the run ends, so that the
  agent, which runs as you, cannot reach its chain or its live files (ADR 0042); for the same reason your own `tego
  lift`, `grant`, `restore`, `block`, `tego mcp` switch or `tego route` choice cannot open it, and your dashboard, which
  runs as you, cannot lift, grant or block for it (it lists the run and says it could not read it). The changing
  commands say so (the read-only `tego mcp tools` and `tego route list` still print the plain `[io]` failure):
  `tego lift: run r-… was launched as root (with sudo), so its folder is root's until the run ends and only root can
  change it while it runs; repeat this command as root (with sudo), from a terminal outside any run [root-run]`, exit 1, nothing loosened (it used to say `runtime:
  open lock file …: permission denied [io]` and exit 125). Repeat it with `sudo`; the answers to a held `fs.ask` follow
  the same rule (above: "or root, for a run launched with sudo"). Whether a person's own dashboard should be able to
  change a root-launched run is not decided.

## Pause and resume a running run (`tego session pause`, `tego session resume`)

`tego session pause <run>` freezes a running run where it stands; `tego session resume <run>` lets it carry on. The dashboard's run
page has the same Pause and Resume beside Stop run. Both write the pause into the run's live-block file (the same
file, lock and serials as `tego block`), and the run's launcher, which owns the run's cgroup, applies it within
about half a second: it writes `cgroup.freeze` of the run's `agent/` leaf, under its own `run-<id>.scope` (cgroup v2, kernel 5.2 or later;
nothing above the run and not the open deputy's `deputy/` leaf beside it is touched (the agent's signals to that helper are refused too: by the supervisor below Landlock ABI 6, by the kernel from ABI 6, which leaves no record line); a run adopted with `tego watch` has no
leaves and its whole scope is frozen), waits for `cgroup.events` to say `frozen 1`, and records a `gap` line
`enforce: run-paused` naming who asked (`tego events <run> --kind gap`). Resume writes `run-resumed` the same way. A
freeze took about 9 ms on a looping agent, which made no progress while frozen, and works the same on a `tego watch`
run (a freeze needs no contract decision).

While paused, the run's processes neither run nor handle signals. `limits.stall_after` does not count the pause;
`limits.wall` keeps counting (keep demo pauses short: Codex's own model stream may time out after about 30 s of
silence). `tego session stop` on a paused run thaws it first, so it ends as quickly as a running one (`reason=stopped`, not a
stop_grace kill); a SIGKILL still ends a frozen process. A run that ends while paused is thawed as it ends.

A run cannot be frozen while one of its requests waits for a person: the agent's thread waits inside the kernel for
the answer, where the freezer cannot reach it. So answer the request first, then pause. The dashboard offers no Pause
while a request waits, and says why. `tego session pause` asked then gets `pause-failed` (the run keeps running), and the
launcher freezes the run as soon as the request is answered, unless a resume withdraws the pause first. Before it freezes,
the launcher's supervisor stops receiving the agent's checked calls and waits, up to 0.7 s, until every call it has
already received is answered (a held read is answered by the open deputy, a process of the run in a leaf of its own that the freeze does not
reach); the agent's calls that arrive meanwhile wait in the kernel and run, or restart without the agent noticing, after
the thaw. Then it writes one freeze and waits for it until a second after the pause began (never less than 0.3 s after the write). Nothing is frozen while a call is in flight. If the
supervisor cannot drain in time, or the launcher cannot freeze the run (a root-owned scope, a kernel without
`cgroup.freeze`), it writes `pause-failed` once, leaves the run running and tries again after 2 s,
then 4 s, and so on up to every 30 s, until a resume withdraws the pause.

What this does not promise: an agent can keep a pause from taking for as long as it holds one call, such as an open of a
FIFO nobody writes to, a connect to an allowed host that drops packets (about two minutes) or a request waiting for a
person. The record says `pause-failed`, the pause takes when that call ends, and `tego session stop` still ends the
run. Any task of the agent in an uninterruptible disk wait also holds a freeze (the open deputy, in its own leaf, does not), and a call that waits for the deputy's answer while its create the deputy has not finished on a busy disk holds the drain: the pause then says which call it waited for, at what stage and for how long (in the launcher's log line `the run's pause could not be changed`), and is tried again. While a pause that cannot drain is
tried, each of the agent's checked calls can wait up to the 0.7 s drain bound per try. A call the freeze interrupts runs
again after the thaw as if nothing happened; if a signal handler without `SA_RESTART` is pending at the thaw, the call
returns `EINTR` instead (it did not run). A freeze made outside Tego does not drain, and the claim is for x86_64. A freeze that the kernel does not confirm in that time is thawed and reads `pause-failed`, and is tried again after two seconds; that was seen on a machine under heavy load, not on an idle one. A request that starts waiting for a person during the 0.7 s wait is noticed at its end, and the agent's other checked calls wait until then. If the launcher cannot even write the thaw of a freeze it did not confirm, the supervisor receives again with the freeze still written; the next attempt writes the thaw first, and `tego resume` or `tego session stop` thaws too. A resume of a pause that never took writes
`run-resumed` at once. A thaw that fails writes `resume-failed` and is tried again every half second.

`tego status` shows a paused run as `paused` in its STATE column (`pausing` or `resuming` while the launcher has not
answered yet); `--json` keeps `state` as derived and adds `"paused": true` and `pause_pending`. A paused run that has
gone quiet past `limits.stall_after` is not reported as stalled: its STATE stays `paused`, `tego status` exits 0 while
the pause lasts, and the launcher does not count the pause against `stall_after`.

A process inside a tego run is refused (`[governed]`, exit 1), for pause and resume alike, and so is a run that has
ended (`[not-running]`). A same-uid process outside every run can still write the run's `cgroup.freeze` or the
live-block file itself (ADR 0123).

Only a run whose launcher reads a pause can be paused. Such a launcher makes an empty `live-control` file in the run
directory once its live-block poll runs over a cgroup of the run's own; `tego session pause`, `tego session resume` and the dashboard
look for it. A run without it (one an older Tego started, an adopted run, or one with no cgroup of its own) is refused
(`[no-pause]`, exit 1) and the dashboard offers no Pause on it. This matters beyond the pause itself: an older
launcher refuses the whole live-block file once it lists a pause (`live-block-unreadable`), so every later
`tego block` and Block now on that run would stay waiting, and withdrawing the pause would not bring them back. Stop
the run instead.

An agent that keeps a request waiting all the time (it asks again as soon as each answer comes) cannot be paused,
since a waiting request cannot be frozen. Deny it for the run, or stop the run.

If the launcher dies while the run is paused (it is killed, crashes or runs out of memory), the run is lost, and Tego
never thaws it: with no launcher, nothing would decide its held actions or record what it does (ADR 0124, second
amendment of 2026-11-11). At tier cgroup and bpflsm the run's reaper ends it at once with `cgroup.kill`, which ends
frozen processes without letting them run, and records `run_end reason=orphaned`. At tier landlock what is left waits
for a sweep. The last pause line is the last state recorded, not proof the run stayed frozen: `tego session stop` thaws a run
before it signals and writes no line for that, so a launcher killed during a stop's grace leaves a record that says
paused over processes that run. So `tego status` says the last recorded state and reads the run's scope for what is
true now: STATE `lost, frozen` only when the scope is frozen, `lost` otherwise, with a line under the table that says
which (frozen, NOT frozen, empty, or unreadable) and names `tego session stop <run>`; exit 1; `--json` adds
`"launcher_gone": true` and `scope_now`. `tego session pause` and `tego session resume` are refused (`[lost-paused]`, exit 1), and the
dashboard shows Lost, last recorded paused, and points to `tego status` for the scope. `tego session stop <run>` asks its sweep to end what is
left with `cgroup.kill` when needed and close the record (`run_end orphaned`, after a `launcher-lost` gap, as for any orphan), reads
the scope again and says what is left. Stop exits 0 only when the record is closed and that final read confirms
no processes remain (scope absent or empty). Remaining processes, frozen or running, give `[lost-paused]`, exit
125. An unreadable final scope says "cannot tell whether its scope is empty" and uses the same status. Record
closure alone is not a successful stop. `tego gc` and the next `tego run` use the same cleanup. Tego reads a launcher as gone when the run's
lock is free, or when the process its lock line names is gone, has exited, or is another process by its start time,
never by the pid alone; a launcher whose identity cannot be read (a restricted `/proc`) is never taken for gone:
`tego status` shows it `(launcher unknown)` with the check that failed and the fix (make `/proc/<pid>/stat` readable,
or run the command in the launcher's pid namespace), and the run page says so. A scope `tego status` cannot look at is
reported unknown, not empty. Sweep retains an unreadable scope for retry, including a failed cgroup-id or
`cgroup.events` read; it neither ends nor collects the record on that uncertainty. A
same-uid process outside every run can still thaw the scope by writing its `cgroup.freeze` (ADR 0123). Compile checks
write grants reaching cgroup mounts within ADR 0059's
[compile-time mount boundary](adr/0059-no-run-writes-what-a-later-run-loads.md#compile-time-mount-boundary).
Earlier releases admitted write grants covering these cgroup bind mounts.

## Precommit modes (2026-10-28)

`scripts/precommit.sh` has three modes. The policy is fixed: **every merge to main runs the full gate**; the scoped
and docs modes are for in-between checks (an agent's run before it hands a branch over, a merge queue's early
rejection) and never replace it.

| Mode | Command | What runs |
|---|---|---|
| Full (merges) | `make precommit` | Every step on every package, as CI's build-test job. |
| Scoped (in-between) | `make precommit-affected BASE=<rev>` (or `TEGO_PRECOMMIT_SINCE=<rev> scripts/precommit.sh`) | What `tools/affected` selects for the change since the merge base of HEAD and `<rev>` (default `main`). |
| Docs (in-between) | the same command, when only Markdown or a page's entry files (`changes/`, a `.frag` file under `docs/`) changed | `rulecheck`, `check-spdx` and the tests that read Markdown. |

Markdown under a global directory (`scripts/README.md`, `tools/README.md`, `test/vm/*.md`, `.github/*.md`) takes the
full gate like any other file there: the gate's scripts may read it, and the selection does not try to tell. Only the
full gate prints `precommit: every step passed`; the scoped and docs modes end with `precommit: every selected step
passed (<mode> mode since <rev>; not a merge gate)`. `make precommit` and `.githooks/pre-commit` clear an inherited
`TEGO_PRECOMMIT_SINCE`, so a variable left in a shell never turns the merge gate into the scoped check.

**Parallel full gate.** The static checks run first, concurrently (gofmt, the four vets, both golangci-lint
runs, check-spdx, check-licenses, shellcheck, check-skiplists, check-exits, check-fd, rulecheck, isocheck,
actionlint, deadcode-report's ratchet), the lint job (the longest) started first. When they have ended,
every job that runs tests goes side by side, the longest first: the integration tests; the browser tests (`-tags chrome`); the
unit tests; the tegotesthooks tests; and
the script self-tests. `TEGO_PRECOMMIT_JOBS` caps the jobs running at once; the default is
min(nproc/2, GB/2, idle cores/2), where GB is the lower of MemAvailable and the least that any of the process's cgroups has left
(`memory.max` less `memory.current` without its `inactive_file` page cache), idle cores are the CPUs less the one-minute
load average, and the result is never below 1. The gate prints a line before the first step that says what each limit
allowed and which one decided (or that `TEGO_PRECOMMIT_JOBS` did). The browser tests run when `google-chrome` (or
`$TEGO_CHROME`) is on PATH, with the eleven matrix tests named in `matrix` in scripts/chrome-tests.sh left out unless
`TEGO_PRECOMMIT_CHROME=full`; a skip in them fails (the three operator tools that need a person's variables are left
out by name). Without the browser, or with `TEGO_PRECOMMIT_CHROME=0`, the step prints `NOT RUN: <reason>`, the gate
exits 3 and its last line names what did not run and does not say every step passed. Every test
pass gets `go test -p <jobs>` and `-count=1`: go test's result cache rechecks only the files the test process itself
opened, so a test whose verdict comes from a `go build` or `go list` it runs, or from a binary it built (the link
gate in internal/control, askclient's and capture's import checks, examples/supply-chain-demo,
internal/control/web/e2e and the other binary-closure suites), would replay a stale pass. The integration step runs the
packages whose tests the `integration` tag changes, in themselves or in a package they import (`scripts/tag-twins.py` names
them). Every other package has the same test binary in the unit step, which runs all of them: both steps build cgo-free, as
the shipped binary is. `make test` and CI's unit step build as go does by default, and `make
integration` and CI's integration step run every package under the tag. The two golangci-lint runs
share one job: one golangci-lint holds a lock in TMPDIR, and a second waits for it (`run.allow-serial-runners`; without
that it fails after 5 s with "parallel golangci-lint is running"). Two of the script self-tests run it too (check-fd_test.sh and
check-edgelint_test.sh); their job starts when the static checks have ended. Each step's output goes to its own file and is printed in the fixed order, with its duration, whatever finished
first; a passing step that ran tests names its five slowest packages under its line; a step that fails prints its output; a step that is killed (a signal, or its job's shell killed before it
wrote its status), or never reported (its phase never ran), is a FAIL, never ok; a step of an unknown phase is
refused and fails the run; an interrupt stops the running steps and everything they started. `TEGO_PRECOMMIT_JOBS=1` runs the steps one after another in the order they were added
(the order above); its output differs from the old serial gate's only by the durations and the "N job(s) at once"
line. scripts/precommit_test.sh holds the runner to this.

**No process stays behind.** Every step that runs tests runs its command under `tools/leftover`. When the command has ended, what it
started gets ten seconds to end too. A process that is still there then fails the step: the step's output names it with
its number, state, age and command line, and it is ended. Only the step's own descendants are looked at and ended, so a
person's processes and another gate's are never touched. What a test asked the user's systemd manager to start is not a descendant and is not
seen. A test that stops or freezes a process ends it in its own cleanup, which must not wait for the product to do so. To find the
package: `go build -o bin/leftover ./tools/leftover`, then `go test -count=1 -exec "$PWD/bin/leftover" <packages>`.

**A long package runs in parts.** `go test` runs one package's tests one after another, so the longest package decides how long a
step takes. `test/shards.txt` names the long ones with a number of parts, and `tools/testshard` runs that many processes of the test
binary, each with its share of the tests: in `make test`, `make integration` and the gate's
tegotesthooks pass. One part runs at any time; the others share a fourth of the processors as places over every step of this user,
so two gates do not take the machine twice. The step prints each part's time (`testshard: 8 parts: 58s, 61s, ...`). A run that chooses its tests (`-run`,
`-skip`) or writes a profile is not split. Prefer `t.Parallel()` in a package whose tests share nothing (CONTRIBUTING.md); a
row in the table is for the package whose tests change the environment, the working directory or a package variable.

**The tests' files may live in memory.** Many tests write a record or a rules file and wait until the disk has it, and on a busy disk each
such wait holds up every other program on it. `TEGO_TEST_TMPDIR=/tmp make precommit` makes the tests' temporary folder there, in memory
where `/tmp` is a tmpfs (`findmnt /tmp` says so), while go's build work, several GB, stays under `TMPDIR`: the tests of internal/ledger
took 185 s with their files on a busy laptop disk and 47 s in memory. The folder needs a few hundred MB for each step that runs tests;
it is removed when the step ends. Name no folder under `/dev`, `/dev/shm` included: tests that count what Tego does with devices, and
the ones that read a container's own mounts, find their files among them there. Nothing sets the variable by itself.

**Scoped selection.** `go run ./tools/affected -base <rev>` prints the selection and why (`-plan` adds the
directives precommit.sh reads). It lists the changed files (committed, staged, unstaged, untracked, deleted) and
classifies each:

- a global input (go.mod, go.sum, Makefile, `.golangci.yml`, `.github/`, `.githooks/`, `.goreleaser.yaml`,
  `scripts/`, `test/vm/`, `test/e2e/`, `test/*-skips.txt`, `tools/`, `internal/testutil/`, `bpf/`, `internal/bpf/`, `.gitignore`,
  LICENSE, NOTICE, THIRD_PARTY_NOTICES.txt, `LICENSES/`,
  a nested go.mod, a shell script outside a Go package, any `*_test.sh`, a test file that takes its directory on or off
  the tegotesthooks list, a file no package owns or names, a Go file of a directory no build lists): the full gate,
  with the reason printed;
- Go source: the package and every package whose build or test binary depends on it, per build (default,
  integration, tegobpf, integration+tegobpf, tegotesthooks; `go list -e -test -json ./...`, about 4 s for all five);
  a `_test.go` file: that package's tests; an embedded file: the embedding package; testdata or another file under a
  package's directory: its owner's tests (a deleted one, Markdown included: the owner's source, since it may have been
  embedded); a path a test names by literal (the leading literal arguments of a `filepath.Join` or `path.Join` call
  count as one path; a package directory above the test's own, a bare `".."`, is not a read of everything under it),
  or a known reader (`spec/record/` is `pkg/spec/record`'s, `examples/` is `pkg/spec/agent`'s):
  those tests. Scoped mode runs no script self-test, so the files they read are global inputs too:
  `internal/control/web/testdata/edgelint/`, `test/workloads/build/`, `test/workloads/python-httpx/agent.py`, and the
  two Go test files test/vm/fetch-kernel_test.sh reads tables from (`internal/platform/peer/peer_test.go`,
  `internal/runtime/enforce/landlock/integration_abi_test.go`). tools/affected's TestSelfTestFixturesAreGlobal holds
  every file a self-test names, and every fixture, to a global input. precommit_test.sh also holds two rules over the
  tree, which scoped mode keeps by going to the full gate: every `*_test.sh` is in ci.yml, and the tegotesthooks list
  in precommit.sh and ci.yml is the set of directories with test files behind that tag. Each integration build is
  listed both with `CGO_ENABLED=0`, as its tests run, and with go env's setting, as its vet runs, and the two are
  merged.

Two rules add tests whatever changed. The **source scanners** always run: tests that read the tree rather than import
the changed code (a walk, a parse of Go files, a repo-root path, `".."`), found by scanning test code and seeded with
`internal/askclient` TestLedgerTargetSingleSource, `internal/control/linkgate_test.go` and `pkg/spec/agent`
TestLiveOffGolden and `internal/runtime/capture` TestCaptureLinksNoEngine; a test the scan can name runs alone (`-run`), a read it cannot pin to a test runs the package
(benchmarks aside: go test runs none without `-bench`). The **binary closure**: a package whose tests name a module
package by its path (cmd/tego, cmd/tego-control, a test workload: `go build`, `go run`, `go list -deps`), or whose
test binary links a helper whose own code names one, runs when the change reaches that package's dependency closure
in any build (a `./...` or `.../...` pattern names every package under its directory, one the change adds included,
so a test that runs `go list ./...` over its own subtree runs when a new package there links something new), so `examples/supply-chain-demo` and `internal/control/web/e2e` run for a change anywhere under
cmd/tego. A deleted file under a package counts as that package's source (it may have been embedded), and
`test/e2e/`, where the shell self-tests live, is a global input.

When tools/affected gives no plan (a base git does not know, a tools/affected that does not build), the scoped
command runs the full gate. The scoped run then does gofmt, the vets over the affected packages per build, both
golangci-lint runs over the same affected packages (an enum value added in one package breaks `exhaustive` in an
unchanged one that switches over it), check-spdx, check-licenses (a Go-only change can link a new third-party
package), check-skiplists, check-exits, check-fd, rulecheck, isocheck, shellcheck over the changed scripts (a note
when it is not installed), and the selected tests through the same `gated-test.sh`, skip lists and `-count=1` as the
full gate; a build's test and `-run` lines share one job, and the tegotesthooks lines the unit job. What it
cannot see (a test reading the tree by a path built at run time from parts the scan does not recognise, a script a
Go test runs by a computed name) is why merges keep the full gate.

## `make ready`: the checks a branch owes before a merge

`make ready` (`scripts/ready.sh`) runs, as one command with one table, the checks a branch used to be sent through by
hand: gofmt, check-spdx, check-paths, check-skiplists, check-exits, check-fd (its totals held to the merge base),
check-licenses, rulecheck, isocheck, `go build`, `go vet` over the **whole tree** for the default, `integration`,
`tegobpf`, both, `tegotesthooks` and `chrome` builds (a helper another package's tagged files call is not found by
vetting only the packages a change touched), the vets for Windows and macOS, both golangci-lint forms, shellcheck and `regen.sh --check`. Then the tests
that read the whole tree (`./tools/...`, `./scripts/`, `internal/selfbin`, `pkg/spec/record`, `internal/ledger`), the packages the
change reaches, the tegotesthooks packages with no `TEGO_TEST_*` variable set, and the integration tests of the packages
the change reaches with `test/conformance`. Each test run goes through `scripts/gated-test.sh`, so a skip that no list
allows is reported as `UNLISTED`. It is not the gate: it does not run the browser
tests, the dead-code ratchet, actionlint, the root suites or anything that needs a guest.

The checks run in a scratch home with `TEGO_CONFIG` and the `TEGO_TEST_*` variables pointed into it; the integration
step runs as the gate does, with the real home and none of those variables. The quick checks come
first; every check runs even when one failed, prints its line when it ends, and the table at the end names each
check's result (`pass`, `FAIL`, `skip` with the reason, `NOT-RUN` when its tool is missing), seconds and log
(`bin/ready/<time>/`). The status is 0 when all passed, 1 when one failed, 3 when a check could not run, 2 for a bad setting.

**Scope.** The tree-wide checks above always run, and so does `scripts/precommit_test.sh`, which holds the gate's lists
to the tree (a package with test files only `-tags tegotesthooks` compiles is in both hook lists, the precommit gate's
and CI's). The package-scoped ones (golangci-lint, the unit, tegotesthooks and integration tests, the other script
self-tests) follow `tools/affected`'s plan for the change since `BASE`; when the plan says
"full" (a global input changed: `go.mod`, `scripts/`, `tools/`, `internal/testutil/`, the skip lists ...) or there is no
plan, every package runs, as with `FULL=1`. `BASE` is a revision (default `git config ready.base`, else the remote's
default branch `origin/HEAD`, else the local default branch); the change is the tree against its merge base with it,
uncommitted and untracked files included.
`scripts/ready_test.sh` holds these claims over stand-ins.

| Variable | Meaning |
|---|---|
| `BASE` | the revision the change is counted from |
| `FULL=1` | every package and check |
| `HEAVY` | a command that runs each check under a load limit; empty runs them directly |
| `READY_JOBS`, `READY_P` | checks at once within a phase (2), `go test -p` (2) |
| `READY_PHASES` | `static`, `tests`, `integration`, space-separated (all three) |
| `READY_OUT` | the folder for logs and the plan |

## Upgrades
See `docs/VERSIONING.md`. Installs replace by rename; a live run keeps its inode and the child stage execs
`/proc/self/exe`. Pins are keyed by `bpf_hash`, so two builds coexist during an upgrade window. Ledgers are never
rewritten; `compile --upgrade` rewrites contracts once contract version 1 exists, and until then refuses with exit 2
and says so.

## Logs of tego itself
`~/.tego/tego.log` (tegod instances, when a trigger builds them, log to the journal; ADR 0042), rotated at 10 MB, 5 files, `0600`, one structured
line per event with `run=<id>` when a run is involved; never the agent's data, never an event that belongs in the
ledger (dropped ring-buffer events are a `gap` event, a budget hit is a `limit` event, an orphaned run is
`run_end reason=orphaned`). Rotation takes a lock on `~/.tego` that any process of the user's uid can hold,
the agent included; while another process holds it the file grows to at most twice the limit, after which lines
are dropped, and the next rotation begins the new file with how many were. The level is `log.level` in the machine
config. `~` is the invoking user's home from the passwd database, so under `sudo` the log is the invoking user's
and the files a root run creates for it are handed to that user — only files and directories that process itself
created, never one it found already there. `$HOME` is read only by an unprivileged process without `AT_SECURE`
whose uid has no passwd entry; one with no passwd entry that runs with `AT_SECURE` or as root keeps no log.
`-v` (mirror the log to stderr) and `--log-level` are not built yet: they are global flags `cli.Main` would parse
before dispatching a command, and until it does the machine config is the only way to set the level.

## What a message shows of the environment

One rule covers every diagnostic, warning, error, log line and dashboard text (its statement in the code is
`pkg/spec/identity/envtext.go`):

- **Never printed, whatever its length:** the value of an entry of the agent's environment. That is the contract's
  `env` section (`set` and pass-through entries), a harness entry, a credential, and anything read from another
  process's environment. The message names the variable. An entry so malformed that its name cannot be told from
  its value (a secret pasted where a name belongs) is called by its position, and nothing of it is echoed; a bare
  secret that is itself shaped like a variable name (`ghp_abc123`, with no `=`) cannot be told from a name, and is
  shown as the name.
- **Never echoed:** a value that failed validation, of any variable: a run id that is not a run id, a path variable
  that is not an absolute clean path of printable characters (a `TEGO_CONFIG` of `/etc/x/../config.yaml` is read,
  and its messages call it `$TEGO_CONFIG`). The message names the variable, says what is wrong, and says how to
  print the value yourself (`echo $NAME`).
- **Printed where the message is about it:** a place Tego resolved from a location variable and validated (`HOME`,
  the XDG folders, `TMPDIR`, `TEGO_CONFIG` and Tego's other path settings, `TMUX_TMPDIR`, `SCREENDIR`, a `PATH`
  directory), exactly as a place given by a flag or a settings file is printed, and a Tego identifier that passed
  validation (a run id, a parent run id, the invoking uid). You see which file is malformed and which folder could
  not be made.
- **Displays and exports are not diagnostics.** The rule table, the effective settings, merged YAML and JSON show
  what was asked for. The rule table names an entry whose value comes from the caller's environment and says where
  it comes from (an inherited `PATH` reads `PATH, inherited from the caller's environment`); a value written in the
  contract file is shown as the file has it, and the dashboard's editor shows each `env.set` value as
  `(value hidden)`. The machine forms (`--json`, `--merged`, the saved `contract.yaml`, a sighting's JSON line)
  carry values: treat their output as you treat the contract file.

An inherited `PATH` is both a pass-through entry and a list of places: the rule table names it only as inherited,
and an error about a program that was not found lists its directories (`searched: …`), because that message is
about those places; an `env.set PATH` is never printed.

What protects you is keeping secret-capable values out of messages, not hiding places.

## Tego's own network traffic
Past loopback sockets of its own (the self-test, the relays' listeners, the dashboard), exactly these connections and
no others: DNS lookups of the hosts named in a contract or in `tego block <run> net`, and the queries a cooperating
client sends through the DNS broker; an approved `first_write` hold's connection to the address it held; the MCP
relay's requests to a `url` server; the forwarder's upstream connections to hosts in `net.allow`, on the agent's
behalf, in a run with a `models:` list unless capture is `off` or a pinned `uprobe`;
a lookup of the host given to `tego allow`; in a terminal, at the end of a run that was refused a connection, one lookup
of the hosts of each package registry the project's files call for, from Tego's own list, for at most 2 s each (the
line that names `tego allow`);
in a terminal, at the end of a run of Codex, Claude Code or Pi that was refused a connection to port 443 no rule names,
one lookup of `auth.openai.com` for Codex, of `platform.claude.com` for the other two, for at most 2 s (the line that says
to sign in before the run).
`ask.notify: webhook:<url>` sends nothing: no webhook is built, and the machine config accepts the setting with a `config-ignored` warning. The desktop notice (`ask.notify: desktop`, above) is a program on this machine and sends nothing over the network. This setting does not configure the broker's request-timeout semantics. No update check, no
crash report, no usage metrics, no feature flags, and therefore no opt-out to set. Kill test 8 includes: with
`capture: off`, no `first_write` hold and no relayed `url` server, a packet capture over a full run shows no connections
from Tego's pids other than the configured resolver on port 53.

## Data handling (for production deployments)
Where: `<ledger_root>/<run>/`, a `0700` directory with `0600` files, on local disk only. Tego sends nothing anywhere.
What is stored: with `record: full`, every event plus the bodies of model requests and responses as content-addressed
blobs: prompts, tool outputs, and whatever the agent put in them (code, personal data, customer data). With
`record: summary` (the default), no bodies, and fewer events: a read of an allowed file is not an event of its own
([full or summary](user/contracts.md#full-or-summary-record)); file paths, argv, hostnames and ports are still
stored. With `record: off`, `run_start`, `run_end` and every refusal (its path, host:port or argv included); advisory allow and observed events are dropped.
Never stored: `x-api-key`, `authorization`, `cookie` and other credential headers (header allow-list). `env.mask`
is not built (P2): `compile` refuses a non-empty one, so nothing is masked, and a secret passed to the agent in its
environment is recorded wherever the agent puts it (in a request body under `record: full`, in argv).
How long: `retention` in the machine config, default 30 days, applied by `tego gc` to the runs and to the rule-change
journal (`<ledger_root>/.rule-changes/`: the rules texts `tego rule` and the dashboard replaced), which keeps beyond it
what a run still in the ledger root reads (the lines since it started, those that name it) and each rules file's
newest 20 changes still standing while the file is there. `tego rule` given a run directory outside the configured
ledger root journals in that directory's parent, which no pass prunes: remove that journal with those runs.
Who can read: any process running as the same uid. `visibility` is a view filter, not access control; on shared
servers give each service its own uid and `ledger_root`, on an encrypted volume.
Teams with data-protection obligations: keep `summary`, set `retention` by policy, and tell the people whose prompts
and tool outputs a run records what is kept, where and for how long. Tego does not collect consent and cannot; the
operator is responsible for that notice.

## Threat model (the README paragraph)
Tego holds a mistaken or prompt-injected agent to its contract for files, network destinations and new processes,
enforced by the kernel below the agent's code. It does not stop what an allowed interpreter does in its own memory,
and it cannot prevent data the agent may read from leaving through any endpoint the contract allows: ordinary network grants match `host:port` and do not inspect how an opaque endpoint is used. An explicitly configured bounded `net.http` or fixed-model forwarder policy can additionally constrain the supported request facts; it is not arbitrary TLS, repository or database inspection. Data can still leave through requests and endpoints the policy permits, using the agent's credentials. Both published
exfiltrations of this shape left through `github.com:443` rather than an attacker's host (`docs/GAPS.md` A1). It does
not hide the machine: the process sees it, and reads are not prevented unless a path is in `deny_read`. At tier 1,
under the default `record: summary`, a read leaves no line unless the supervisor is told of reads: held reads (the
default `fs.reads: auto` turns them on when a `deny_read` target lies inside a write entry), `reason.reads: on`,
`fs.ask_read` or a read gate. Then a refused read leaves one line (the `deny_read`
row). It never calls a model and never rewrites what the agent does; it refuses, explains and records.

## Contracts found on this machine

`tego contracts [--json] [-v]` lists contracts in the current and recorded project registries, the configured user
registry and contract sources of runs in the selected ledger root. Each row gives its offline check result,
contract hash, last recorded start and tier, and whether that run's canonical contract hash matches today's source.
The scope footer and consulted roots always appear. `-v` (also `--verbose`) gives full hashes, context and warnings.

`tego contracts show <name|path> [--json] [-v]` shows the selected contract's compiled rules and sources. Names
across the catalog must be unique. An explicit path skips discovery, but a saturated helper budget can still
leave that file unchecked. Use a path for an ambiguous name or incomplete discovery. Sources
include file and line, profiles, presets, built-in defaults and machine-config ceilings. Verbose output includes
`tego compile`'s table. JSON names `tego.contracts.v1` and `tego.contracts.show.v1`; see
[the schema](../spec/contracts/v1/README.md) and [the user page](user/contracts.md).

The view writes nothing and adds no rule. It loads machine config with TrustAbort, defers DNS without sending a
lookup, inspects programs on the caller's PATH without executing them, and prepares no backend. Recorded starts
are metadata, not chain-verified proof. Missing owner/project context is incomplete. Exit 0 is a complete check,
1 a contract finding or ambiguity, 2 usage, and 125 unsafe/unreadable input, incomplete discovery or I/O failure.
The systemd agent example already uses the user registry. No separate deployment/service registry exists on this
base, and this command never scans arbitrary systemd units or other homes.

The command carries a 60-second deadline; each contract check and registry scan stops waiting after 5 seconds.
Registry scans, complete source checks and selector walks run in a helper reexecuted from `/proc/self/exe`.
The caller reaps its short launcher before sending any recorded path. One worker serves sequential checks
for one command or for every check belonging to a dashboard page, with a replacement after abandonment.
Guide bootstrap, change-feed and link-reference reads take that page request and session. Credentials are compared
before each request. The worker retains an empty environment. The caller freezes its identity, homes, runtime bases,
IPC paths and working-directory facts before dispatch; selected config snapshots, ledger/registry/profile locations,
anchor and PATH are explicit check inputs. A request without caller context is refused;
secret-environment warnings use names only. Evaluation time is selected before dispatch. Active resolver settings
which cannot be reproduced give added hostnames a cannot-tell preview warning; their values never enter the helper
environment. The next run resolves hosts independently. Frames remain capped at 128 MiB.
At most 32 workers remain alive per effective uid and network namespace across commands and page requests.
Abstract Unix socket reservations survive in inherited fd 2 until actual worker exit. Closing a caller's pipes
cannot release an abandoned worker's shared reservation. Each caller process also has 32 local worker slots.
Concurrent starts can briefly add 32 short launchers. This finite capacity accommodates 16 healthy commands
with 16 slots of headroom, rather than refusing ordinary concurrency at the old four-worker limit.
Reservation squatting can deny service but cannot inject replies. Exhaustion, reservation failure and changed
post-exec credentials all refuse checks; entries remain incomplete and name the reason. See
[healthy-machine measurements and the refusal matrix](testing/contracts-helper-cost.md).
The dashboard routes recorded and user-supplied path work through the same helper from the control binary.
Unavailable entries remain listed, say `cannot tell: this location does not answer (a disconnected or stuck mount?)`
(only after the checker reported it was about to touch the location, five seconds passed, and the kernel's counters for
the checker (`/proc/<pid>/task/<tid>/stat` and `schedstat`, read from the checker's own pid) say it was in uninterruptible
sleep or mostly asleep, neither waiting for a CPU nor running on one for half of the window; a checker
that was starved, waiting on a run queue for at least half of the window and not in uninterruptible sleep, is given another
five seconds, again while it stays starved, to 20 seconds of location time in all for a check or a page, and then says `cannot
tell: Tego's checker was too slow to finish (the machine is very busy); try again`; a checker that was on a CPU for at least
half of the window is given the same extra time and says `cannot tell: the check was still working when its time ran out; try
again` at the cap; where the counters cannot be read (a kernel
built without `CONFIG_SCHED_INFO` has no `schedstat`) it says `cannot tell: the check did not finish in time (a stuck location,
or a very busy machine)`; a checker that was blocked in this computer's own disk or journal (the kernel's `wchan` of its
blocked thread is `jbd2_*`, `ext4_*`, `xfs_log_force*`, `btrfs_commit_transaction*`, `io_schedule*`, `folio_wait_bit*`,
`wait_on_page_bit*` or `blk_mq_*`) is given the same extra time as a starved one, to 20 seconds in all, and then says `cannot tell:
this computer's disk did not finish writing in time (the disk is very busy or nearly full); try again`, and a thread blocked in a network or user-space filesystem, in a name
Tego does not know, or that cannot be read, still gets the mount words, unless every location the check declared is on this computer's own storage (read from `/proc/self/mountinfo`, never from the location: ext4, xfs, btrfs, f2fs, bcachefs, zfs, tmpfs and the kernel's own filesystems, vfat, exfat and squashfs on a device node, and an overlay whose layers are all on such a mount): that check, if its helper has a thread in uninterruptible sleep when the five seconds end, is a disk wait whatever the helper's wait function says (it is hidden for an undumpable process); such a helper is given up to 30 seconds (`StartTimeout`; a dashboard request's own 25 seconds end it first) before the disk words; a helper that is only asleep, or whose counters cannot be read, keeps the words above at five seconds, and a thread readably in a network wait still gets the mount words; a request that finds every helper slot held by checks stuck on this computer's disk gets the disk words, and one holder stuck on a mount is enough for the mount words (ADR 0144, "A local location is a busy disk, not a stuck mount"); a checker that did not
start within 30 seconds on a very busy machine says `cannot tell: Tego's checker did not start in time (the machine
is very busy); try again`, and nothing was asked of the location; a checker that could not start at all says `cannot tell:
Tego's checker could not start: <reason>`, which also asked nothing; a caller that gave up says `cannot tell: the check was
cancelled before it finished`; and while every helper slot of this process is held by a check stuck on a location the
next check refuses at once, in the first words, naming how many earlier checks are stuck, instead of waiting for a slot
that cannot come free; so does a pool held by other processes when every holder is older than any check can live, 115 seconds: it says
`cannot tell: Tego's checker could not start: ... N filesystem helper slots are held by processes older than any check can live`, since
such a holder may be a stuck checker or any other program that holds the slot, and a pool with any younger or unreadable holder keeps the wait). A dashboard page's checks together are bounded by the server's own write deadline less a five second margin (25 seconds of its 30), so a page whose checks wait for a helper slot, a start or a mount is answered with the same words, and its unavailable entries, instead of having its connection closed with no response; the live stream and the commands are not bounded that way. A draft compile is not the location: the helper stops the five seconds while it compiles, the
compile has its own 30 seconds to start and then its own three (the same counters extend them, to
20 seconds in all, for a compiler child that was starved, was working, or waited for this computer's own disk), and one that does not finish says `cannot tell whether the new contract compiles: the check did not finish in time (the
machine is very busy); nothing was written; try again` when its child was starved to the cap, `... did not finish in time;
nothing was written; try again` when it was not (claiming no cause), `... did not finish in time (this computer's disk is
very busy or nearly full) ...` when it still waited for the disk then (said only where nothing but this computer's own storage
is mounted: with a network drive, a user-space filesystem or an automount point in the mount table such a child gets three seconds and
no cause), `... the compiler is busy with other checks ...` for a
full compiler slot and `... Tego's compiler could not run ...` for a compiler that could not start, died or returned no
result, never "does not compile"; and disable changes and trust-dependent actions even when metadata answers but source or profile reads fail.
The Rules page receives a recorded projection before checking the source: two exchanges share one worker and
one overall deadline. If the source or profile read blocks until that deadline, the received rules, redacted
YAML and recorded hits remain visible at copy positions with the unavailable reason. Source comparison is
absent; source edits and trust-dependent actions stay disabled. All loader diagnostics are checked for
unavailable causes, including after an ordinary error. Earlier guard refusal reasons remain visible. This
requires the ledger and copy to answer. The fallback uses recorded text without compiler probes and makes no
fresh compilation or enforcement claim. Timed-out pipe exchanges leave no handler waiting for recovery.
A change already submitted can have an uncertain outcome after a timeout; reload after recovery before retrying.
Late replies are discarded; a worker in a dead mount can remain until recovery. Initial selected config and
ledger I/O, plus caller identity/current-directory capture, remain synchronous and require responsive locations. Actual dead-mount CLI/dashboard process return,
helper disappearance after abort, and root/sudo/other-uid checks have not been tried
([the checks to run](testing/contracts-stuck-mount.md)). A recorded hash is shown
only if it has the SHA-256 format; unknown tiers are labelled `unknown`. The table's `SAME TEXT AS LAST RUN` compares merged text, not effective rules.

The page takes the known view of a run before it reads location metadata and catalogue sources. A catalogue read that blocks
uses the same overall request budget and cannot discard the recorded view or start a replacement worker
after that budget expires. A canonical alias that cannot be resolved may still leave the selection unidentified.


## Entry diagnostics and process-id namespaces (2026-11-18)

Doctor, `machine check`, setup and start keep the original shell while a short-lived user-scope helper may rehearse
placement. `--no-scope` on doctor and setup suppresses that helper. Success replaces only the placement check;
delegation, controllers and atomic cgroup kill must still pass. The stored shell check can say
`through_user_scope: true`. It neither moves the guide nor changes `as.in_user_cgroup`. A failed rehearsal prints
its cause and leaves the in-place report's exit unchanged. Run, watch, test and `machine test` use the existing
handoff; `run --service` retains its own unit. The helper validates the entire environment before readiness, keeps
the first duplicate name, reports a reason byte and never dispatches a rehearsed command. ADR 0142 records the protocol.

Root tiers require the kernel's initial process-id namespace in addition to root in the initial user namespace.
Doctor checks that fact before root-tier cache, pin adoption and functional probes, and does not list or sweep
PID-indexed root state when it cannot establish it. Auto selection can use landlock when its checks pass; an
explicit cgroup/bpflsm selection refuses. Compile and the run-start compiler name that namespace precondition
instead of suggesting another build; a genuinely absent build tier keeps the build warning.
In the WSL 3.0.5 guest the specified trace measured a shell PID of 4058 and BPF TGID of 4299. That explains the LSM plane's descriptor lookup mismatch; fmod_ret also had a separate
`security_key_permission` known-answer failure. Neither is repaired by hiding a failed functional probe.
Ordinary WSL admission remains refused. The first proof was stopped on the unreadable manager namespace; the rule
that replaced it (ADR 0100, amended 2026-11-18) is built and is off on WSL in an ordinary build, where every
command that needs a proven "outside" answers `[governed]` with the reason that the refusal of WSL's own launcher
inside a run is not proven yet. Read that line as "not supported yet", not as a fault of the machine. The other
reasons a person can act on lead their line: no systemd at the top of the cgroup tree, a user session that is not
up yet, and root. See ARCHITECTURE section 13 and GAPS.

WSL doctor reports retain the measured kernel tier but include four pending containment warnings and return a
finding instead of readiness. Setup withholds a ready stored tier for that report. `WSL_INTEROP` is omitted from
enforcing runs; this environment filter alone does not prove launcher containment. See GAPS for the open rows.
