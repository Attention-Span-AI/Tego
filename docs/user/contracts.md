# Find the contracts Tego knows

Run `tego contracts` to see the rules files Tego found for you on this machine. It checks today's files without
starting an agent, adding a rule or changing a file. Use `tego contracts show <name>` to read one contract's rules
with their sources. If a name appears twice, give the file's path, such as `tego contracts show ./agent.yaml`.

`tego contracts` is new in v0.2.0. v0.1.3 does not have it.

The list includes your configured user registry (normally `~/.config/tego/agents/`), the current project's
`agent.yaml` and `.tego/agents/`, contract files named by recorded runs in the selected ledger root, and those
runs' project registries. It lists every place consulted, including absent and unreadable places. A contract that
fails to parse stays in the list, with its first error and the file and line. Missing, unreadable and unsafe files
stay visible too. It does not search the disk or other homes.

The shipped `tego-agent@<name>.service` example uses the user registry, so its contracts already appear there,
including ones that never ran. The list does not ask systemd for unit state or read arbitrary `ExecStart` commands.

Each row shows the name, file, offline check result, contract hash, newest recorded start time, that run's tier and
whether its contract hash matches today's merged contract. `never` means there is no run for this file in the
selected record. It does not mean the file never ran elsewhere. `yes` and `no` compare canonical merged contract
text, including profiles and presets. The text header says `SAME TEXT AS LAST RUN`; it does not compare effective
rules. Comments and formatting do not change that hash. `unknown` means a hash,
tier or today's source is unavailable. `not-enforced` means the last run only observed; it held no rule.

Use `-v` or `--verbose` for full hashes, run ids, working directories, file aliases and every compile warning.
Registry aliases of the same checked file are one contract, as they are when Tego resolves a name. Without that flag,
the list shows the first 12 hash digits. `show` lists each rule's source file and line, distinguishing profiles,
presets, built-in defaults and machine-config ceilings. `show -v` also prints the exact table used by `tego compile`.

These are current-source previews. DNS is deferred with an immediate resolver; no lookup is sent. Program names
use the caller's current PATH and are inspected without executing them. Relative paths use the newest recorded
working directory, or the selected project for a file that has no run. Today's invoking user's passwd home and
machine config supply the remaining context. An unavailable project, unknown recorded owner or a different owner
whose context is not selected makes checking incomplete. Historical files pass the same bounded, no-follow and
ownership guards used by the rules editor. Registry files use the registry's contained, trusted loader, which permits
relative links that stay inside its root. No system service or other user's home is searched, even when run as root.

Hashes are read from run starts without verifying their chains. Equality says nothing about a run's tier,
capabilities, runtime grants or live changes. Use `tego events <run> --verify` to check the record. Launch still checks
the contract and backend at its start. A preview cannot promise that a launch will succeed.

Both commands accept `--json`. The schema names are `tego.contracts.v1` and `tego.contracts.show.v1`, published in
[spec/contracts/v1](../../spec/contracts/v1/README.md). JSON always carries the scope footer and full hashes.

Exit 0 means every listed source checked successfully and names were unambiguous. Exit 1 is a contract finding,
missing file or ambiguous name. Exit 2 is usage. Exit 125 means unsafe or unreadable input, an incomplete check,
or an output failure. An explicit path skips discovery, but a saturated helper budget can still leave that file
unchecked. Selecting by name requires complete discovery; use a path when an unreadable registry prevents
proving the name unique.

Listings retain at most 4,096 contracts and 32 MiB of registry source bytes. Each registry lists at most 4,096
directory entries; run discovery uses the ledger view's run bound and a 32 MiB metadata estimate. Reaching a bound is explicit and returns 125.
The footer always says what is missing: contracts in folders Tego has never seen, and other users' contracts without
root. Root can see additional references in its selected ledger, but the source guards and unknown-owner checks
still apply.

The command carries a 60-second deadline, and each contract check and registry scan stops waiting after 5 seconds.
Cancellation stops waiting for filesystem work; unfinished entries say `incomplete` with a diagnostic and
return 125. Recorded-path checks run in a reexecuted helper, so the command holds no thread in that mount.
One helper serves the checks of a command in sequence. An abandoned helper or a transport/credential refusal needs a replacement.
Helpers retain the caller's credentials, checked before each request, and receive an empty exec environment.
At most 32 workers may remain alive for one effective uid in one network namespace across repeated commands
and dashboard requests. All checks for a page, including its feed, link references and guide bootstrap, share its request and worker. Each worker can briefly have one short launcher too. A kernel reservation lasts until the
worker exits, including after a command stops waiting. Further checks report incomplete when every slot is held.
Late replies are discarded. A worker blocked in a dead mount can remain until recovery. This limit allows
16 simultaneous healthy commands plus 16 slots of headroom; it does not guarantee availability under arbitrary load.
The dashboard uses the same helper from its own binary for recorded paths and user-supplied locations.
An unavailable entry stays listed with `cannot tell: this location does not answer (a disconnected or stuck mount?)`;
source-read EIO, ENOTCONN or timeout has this state even when metadata answers. Those words are used only when the
checker was running, the location did not answer within five seconds, and the checker was not simply kept off the processor by
a busy machine: Tego looks at the checker's own scheduler counters when the five seconds end, and a checker that waited for a
processor for half of them, or that was running on one for half of them, is given five more, up to 20 seconds in all for a
check or a page. If it is still starved then, the
entry says `cannot tell: Tego's checker was too slow to finish (the machine is very busy); try again` (or, for one that was
working the whole time, `cannot tell: the check was still working when its time ran out; try again`), and if Tego cannot read
the counters (a kernel without scheduler statistics) it says `cannot tell: the check did not finish in time (a stuck location,
or a very busy machine)`, which claims neither cause. If the checker was waiting for this computer's own disk to finish a
write (a busy or nearly full disk), it says `cannot tell: this computer's disk did not finish writing in time (the disk is very
busy or nearly full); try again`, after the same extra time (up to 20 seconds in all), because a slow disk answers in the end. A location on this computer's own storage (a local ext4, xfs or btrfs disk, tmpfs, an overlay made of those) whose checker is waiting for the disk (in uninterruptible sleep) when the five seconds end is waited for up to 30 seconds (the dashboard's page limit, 25, ends it first) and then gets the disk words, not the words about a stuck mount. A request that finds every checker slot held by checks stuck on the disk says the disk words too; one slot held by a stuck mount gives the mount words. Everything else keeps the words and the five seconds above: a network or user-space mount, a type Tego does not know, a path no check declared, a checker that is only asleep, and, inside a container, the image's own root (an overlay whose layers are the host's directories; bind and volume mounts are classed as the disk they are on). A local filesystem on a network block device (iSCSI, a mapped device over one, a loop file on NFS) counts as local and so gets the longer wait. A command on a terminal says once on stderr that it is waiting for the disk. When the machine is too busy to start the
checker at all (it has 30 seconds), the entry says `cannot tell: Tego's checker did not start in time (the machine
is very busy); try again` instead: the location was never asked, nothing was changed, and asking again is safe. If the checker
could not start at all, the entry says `cannot tell: Tego's checker could not start:` and why, and when every checker slot is
taken by helpers Tego cannot tell more about, it says how many are alive and that it cannot tell whether they are busy or
stuck. A check that you or your browser cancelled says `cannot tell: the check was cancelled before it finished`. If earlier
checks of this dashboard are still stuck on a location and hold every checker slot, the next check says so at once
(`N earlier checks are still stuck on a location`) instead of waiting. Compiling a draft does not use the five seconds of the
location: when the compile itself does not finish, the page says `cannot tell whether the new contract compiles: the
check did not finish in time (the machine is very busy); nothing was written; try again`, which does not mean the contract is
wrong. A compile child that was kept off the processor gets the same extension (to 20 seconds in all), and so does one that waits for
this computer's own disk, which then says `... (this computer's disk is very busy or nearly full) ...`. Tego says that only where no
network drive, user-space filesystem or automount point is mounted. One that ran out of time without such evidence says `cannot tell whether the new contract compiles: the check did not finish in time; nothing was written; try
again`, a full compiler says it is busy with other checks, and a compiler that could not run says so; none of them says the
contract does not compile. The Rules page loads its
recorded view before checking the source. When that check times out, the received recorded rules, redacted
YAML and recorded hits stay visible with run-copy line positions and the unavailable reason. Source comparison
is absent; source edits and actions that trust the source are disabled. Every source/profile diagnostic is
checked, even when an ordinary error comes first. The ledger and recorded copy must themselves answer. The
fallback parses recorded text without compiler probes and makes no fresh compilation or enforcement claim.
Request cancellation closes pipe waits, leaving no handler
waiting for the mount to recover. If a change was already submitted when its reply timed out, its outcome is
uncertain; reload after recovery before trying it again. Registry creation still writes its final name directly
on this branch, so a submitted failed write may leave empty or partial bytes until recovery.
If caller-specific resolver settings cannot be reproduced for a change preview, added hostnames get a cannot-tell
warning. The next run resolves them independently when it starts.
Initial machine-config and selected-ledger loading, plus caller identity/current-directory capture, remain synchronous and require responsive locations.
This was tested with stand-ins for a stopped mount. A real stopped FUSE server, the recovery after it, and the same as root or
as another user have not been tried ([the checks to run](../testing/contracts-stuck-mount.md)).

Recorded hashes are emitted only as 64 lowercase hexadecimal digits; malformed hashes are omitted. Unknown tiers
read `unknown`. Invalid recorded run ids and run-only names read `unknown` until a valid contract supplies its name.
Text escapes control characters in paths; JSON preserves them through escaped strings. The offline preview uses
today's tier selection and does not restore a recorded run-command grant; sharing one compile path with `tego run`
is open work.

## Full or summary record

A contract's `record:` key (`tego run --record`) says how much of a run is written down. The default is `summary`.

| | `record: summary` | `record: full` |
|---|---|---|
| Programs started, writes, connections, model calls, refusals | a line each | a line each |
| A read of an allowed file | not recorded | a line each |
| Bodies of model requests and responses | not stored | stored, with the prompts and tool output in them |

One case drops a refusal: at tier `landlock` under `summary`, a read that the kernel refuses leaves a line only when
Tego is told of reads (the reason channel, [reason-channel.md](reason-channel.md)).

**Size.** A line is about 0.5 to 0.8 KB, so 10,000 lines are 5 to 8 MB; `full` adds the bodies on top. One agent measured
over two hours wrote 145 MB an hour under `full` (53 lines a second) and 29 MB an hour under `summary` (12 a second).
[Operations](../OPERATIONS.md) has the measurement. The record has no compact form.

## General contract source

Contracts shows **General contract** first. A trusted `/etc/tego/general.yaml` is selected before
passwd-home `~/.tego/general.yaml`. Only safely verified system absence permits user fallback.
An unreadable, unsafe or malformed system source stays a visible problem. It never selects the user file.
`HOME`, project files and `TEGO_CONFIG` cannot redirect this choice. The user file is private (0600),
in a private state directory (0700); its whole placement must be owned by root or the passwd owner and
not writable by others. System placement is root-owned and not writable by others; the file must be
readable by governed users, normally 0644. Relative and absolute symlinks are accepted when the
resolved file and its descriptor-bound containing directory meet the same checks.

The read-only card shows scope, canonical profile-merged hash, exact source-byte SHA-256, selected and
unselected source states, owner, mode, resolved placement and profile digests. A comment edit changes
the raw digest while leaving the canonical hash unchanged. The status says **Source loaded; general
launch not built yet**. This is source inspection, not a compile or an enforcement claim. No editor,
general launch selector, per-agent customisation or new run-record field is included yet.

The machine baseline is shown as **Locked**, with its actual current status. Its configured entries
are **NOT YET APPLIED** to runs on this version. Neither a future general contract nor a customisation
may loosen the baseline. Agents outside a Tego run are not held to these rules. Existing own contracts
keep their rules until you choose to migrate them.

`tego contracts` includes general-source facts when a general is found or cannot be determined. With
neither general source selected it retains the existing list output and exit status. General-source
problems are observations and do not change the check result for existing standalone contracts.
Each read has one budget for the whole profile graph: 8 MiB of source, 128 profile attempts,
16 MiB of expanded work/output, and 64 diagnostics within 64 KiB. Cancellation or budget exhaustion
shows UNKNOWN without a partial loaded result. Profile edits change the merged hash. These read-side
facts do not prove that all dependencies have system publication authority. Future system-scope launches
will read policy only from fixed root-owned locations and ignore user policy overrides with a diagnostic.
Future user-scope launches retain user authority. Policy sources will be captured before compilation and
verified before child release; preparation outputs must meet compiled constraints. Production launch
selectors stay absent until the full enforcement and guest requirements close. The accepted design
requires engine-only values for its listed runtime environment names and forbids engine code-loading
paths/options on exception launches. Future finite system cost limits require a trusted exact model
price from `/etc/tego/prices.yaml` or the built-in table, never the user table. Missing prices will
block launch and system activation/save with the model, limit and repair shown. These checks are not
implemented in this read-only version.

See [ADR 0153](../adr/0153-general-contract.md) for the accepted later customisation and exception rule.


Machine baselines are compiled from the trusted machine config layers. An administrator's
refusal cannot be removed by a contract or a later layer. `tego rules check --merged` still prints the
contract alone; `tego rules check --effective` includes baseline entries expanded for the selected owner.
For a nonempty applied baseline, JSON labels `contract_hash` and `effective_hash` separately.
With no baseline or an empty one, JSON keeps its existing shape and omits `effective_hash`.
Text and JSON show each baseline entry's sources, modeled coverage, conditions and limits;
preparation must verify the actual mechanism.
Contradictory file/command grants,
protected host sockets and explicit or required environment deliveries stop the compile.

This release's compiler can check these entries, but enforcing launches with a nonempty baseline
remain refused until per-mechanism guest proof closes. Slice 6 supplies the record/receipt support.
Recording-only runs do not apply the baseline. There is no command and no page to edit it: write it in the file. See [ADR 0144](../adr/0144-machine-baseline.md) for each entry's limits.
Automatic adoption guards read config and compile the current owner context before each new
adoption, after Tego creates its own directories and strictly reloads the snapshot used for compilation.
Preparation and final admission share a table of named admission checks. Final admission runs every check
in the table marked rechecked after the host-wide migration-lock wait and before any process moves,
including configuration, owner, placement and the chain-anchor file probe. Changed selected-layer identities
or bytes, a changed baseline digest, or unreadable configuration refuse and clean up the pending adoption,
even when its prepared baseline was empty. Snapshot entries retain compiled contract choices, selected
mechanism/probe results/prepared descriptors, immutable boot facts, and the recording-only target home
because it admits no file boundary. The run-directory contract check uses the compiled snapshot; the
skip-counter baseline stays fixed to count skips during the lock wait. Live plane admission is checked
before arming and again under that lock. If a ledger or chain-anchor directory changes resolved placement or device/inode identity,
restart the guard to select that location. Already adopted runs retain their snapshots.
Adoption requires root.

## Limits to know when you write a contract

These are the limits of deny rules at the Basic level (tier `landlock`), the one you get without root, and a few lines
about programs that listen. `tego rules check <contract>` warns where a deny limit applies to your file.

**`fs.deny_write`** takes a file or folder by name; a `*` or other pattern is an error. Inside a folder the agent may
write, it is blocked for ordinary commands; not race-free at the no-root tier. With `fs.assurance: kernel`, a run that
would get only this is refused. The levels that require root are not in this edition.

**`fs.deny_read`** takes a name or a pattern. A pattern is expanded when the run starts, so a file made later may not be
covered. `*` matches within one folder, and `**` is an error: name the folder, which covers everything beneath it. For
an entry inside a folder the agent may write, such as a `.env` in the project, the kernel's rules (Landlock) cannot do
the refusing at this level. Tego then checks each file the run opens for reading and refuses it itself, which costs
about 0.1 ms an open. It also refuses to rename or hard-link such a file to a name your rules do not hide, so the next
run cannot read it there either: `mv .env notes.txt` is refused, `mv .env .env.local` is not. A folder that holds one
may move inside the project, but not to a place where the rule no longer reaches the file. That refusal is best effort:
a program that races it can get past it, and a secret made in a folder since the run started does not stop the folder's
move. With `fs.reads: direct`, such an entry is not enforced, its file may be moved, and `tego rules check` says
`unenforced`.

**An agent that runs a server.** Connections are closed by default, and so are ports. An agent that writes software often
starts a server of its own: `npm run dev`, a test's web server, Flask. One line lets it:

```yaml
net:
  own_servers: true
```

The rules that `tego claude`, `tego codex` and `tego pi` make for a project have this line, except those of a read-only
review. The agent may then run servers on this computer, on any port, and connect to them. It cannot connect to a server that
another program runs, such as your database: for that, name the address in `net.allow`. Its servers are for this computer
only. One that asks for every address of the machine (`0.0.0.0`) gets `127.0.0.1`, and no other machine reaches it. A port
that another program listens on is `address already in use` for the agent.

Know these things before you write it:

- Other programs on this computer, your browser too, can open the agent's servers. A page the agent serves runs in your
  browser, which has no rules of Tego's: the page can send what the agent put into it to any site, and it can send
  requests to other ports of this computer.
- The agent can use any port that is free. While your database is stopped, the agent can take its port, and a program that
  looks for the database there finds the agent.
- Several workers of one server cannot share a port on purpose (`SO_REUSEPORT`, in Node `reusePort`). The second one gets
  `address already in use`.
- A server that asks for one network address of the machine, such as `192.168.1.20`, does not start: `cannot assign
  requested address`. Leave its host setting out, or write `localhost`. For other machines, use `net.listen` (below).
- A program of yours that starts after the agent can still listen on the agent's port number, at the other local address
  (`::1` beside `127.0.0.1`). Then `localhost` leads to one of the two.
- Open the agent's servers as `localhost`. The name of your computer leads to another address, and they do not listen there.

**A port that other machines reach, or one port and no other.** Name it in `net.listen`. With a list in the file nothing
outside it may listen (except by `own_servers`), UDP ports and Unix sockets included, so write them all:

```yaml
net:
  allow: ["127.0.0.1:8080"]           # the agent may call its own server
  listen: ["tcp://127.0.0.1:8080"]    # and the server may open this port
```

Or let Tego write the list: `tego watch` the agent once, then `tego rules learn <run>`.

**Port 0.** Some libraries bind `[::1]:0` when they are imported, to ask the system for any free port. A run refuses
that and counts it. `net.allow` is for connections and does not take port 0; a `net.listen` entry does:

```yaml
net:
  listen: ["tcp://[::1]:0"]
```

`own_servers: true` allows it too, and lets the agent connect to the port it got. `listen` alone does not.
