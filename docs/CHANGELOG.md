# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), one section per tag, each ending in the three
lines `docs/VERSIONING.md` requires so a reader can tell what a binary speaks without pulling it: Record `v` /
Contract schema / Kernel minimums. Versions: [Semantic Versioning](https://semver.org/), `0.y.z` until 1.0
(`docs/VERSIONING.md` section 1).

## v0.2.0 - 2026-12-26

The short version: [what is new, what to check before you update, and what is missing](releases/v0.2.0.md).

**This release has one level, Basic.** The release candidates also had Plus (`cgroup`) and Max (`bpflsm`), the levels that need root, and `tego adopt`, `tego agents`, `tego route` and Adjustable mode. They are not in v0.2.0. The entries below that name them say what changed in the candidates.

This release adds a guided first run (`tego setup`), a way to remove Tego (`tego uninstall`), a basic scan for agents
(`tego scan`), a Windows installer, a rebuilt dashboard and a receipt for CI runs. It also closes a set of security
problems found since v0.1.3 and adds two guards where no problem was shown. If you use v0.1.3 or an earlier release,
read Security and Upgrading from v0.1.3 below, then update and restart your runs: a run keeps the rules of the build
that started it.

### Security

Each entry below, except the first, describes code that is in v0.1.3. Earlier releases were not checked one by one:
treat them as affected too. Two entries, the new namespaces and the approval-socket peer, are guards where no run is shown to have
been affected. Where an entry names a virtual-machine run, it says what that run showed. Where it says unit-tested,
no virtual-machine run has shown it. An entry that says neither makes no claim about a virtual-machine run.

- A run could read the sign-ins you saved with the guide (`tego start` in those candidates, `tego setup` now), and a
  run of one agent was given the others' sign-ins. This is in the v0.2.0 release candidates only, up to and including
  v0.2.0-rc.4; v0.1.3 and earlier have no guide that saves sign-ins and are not affected. The guide saves each sign-in
  you give it (a Claude Code token or API key, a
  Codex API key) in `~/.config/tego/agent.env`. A run's rules refused the agents' own login files but not that one, so
  an agent, or any program it started, could read every saved sign-in and send it anywhere the run's network rules
  allowed, and a run whose rules had no `env:` section was also handed all of them in its environment. That file is now
  refused to every run at every tier, and the copy `tego setup` writes it from is made in `~/.tego`, which every run
  already refuses, so no second copy sits beside it. A run is handed a saved sign-in only when it starts that
  sign-in's agent (Claude Code or Codex) or when its rules name the variable in `env.pass`; a run of any other program
  whose rules name none gets none. Its first lines name the saved sign-ins it did not pass and say how to pass one on
  purpose (name it in `env.pass`, or export it in your own shell). In an Ubuntu 24.04 guest, on
  v0.2.0-rc.4 an agent read the file at tier landlock and, run as root, at tier cgroup (the record shows the open as
  allowed), and a stand-in Claude Code and a stand-in Codex each held both sign-ins; on this build the same reads are
  refused and recorded as refused, and each stand-in holds only its own. What to do: update (run the install line again)
  and start your runs again. If you ran an agent, or code you do not fully trust, while a sign-in was saved, assume it
  could have read the saved sign-ins: make new ones (`claude setup-token` for a Claude Code token, or a new API key
  from the Anthropic console or from OpenAI), save them with `tego setup`, and revoke the old ones with the vendor.
- The program that holds your secrets could be read by other programs of your user. `tego run`, `watch`, `adopt`,
  `start` and `setup` held your environment, your saved logins and the keys they unseal in a process that another
  program of the same user, an agent included, could read through `/proc/<pid>/environ`, `/proc/<pid>/mem`, `ptrace`
  or `pidfd_getfd`. These commands now make themselves non-dumpable before they read an argument, and a process that
  cannot do so starts nothing and unseals nothing (`[undumpable]`). What changes for you: a debugger of your own user
  can no longer attach to a `tego run`, and `tego scan` lists a live run's launcher among the programs it cannot read.
  Root can still read these processes.
- The dashboard's sign-in token and keys could be read by an agent. `tego-control serve` holds them in memory. An agent
  of a run with no Landlock domain (`tego watch` with no `--boundary`, or `--observe`), on a host where Yama
  `ptrace_scope` is 0, could attach to the dashboard. The dashboard now makes itself non-dumpable before it does
  anything else and does not start when it cannot. It still answers asks, and an agent that makes itself non-dumpable
  is still refused for being inside its run.
- A denied file could stay readable, and a protected file writable, through a second name at tier landlock. v0.1.3's
  notice called this a stated alias limit. With your home or project bound somewhere else (a container volume, a bind
  mount, a btrfs top-level volume, WSLg's `/mnt/wslg/distro`), a protected file (`.git/hooks`, `.git/config`, a
  `deny_write` entry) could be written through the other name, and a `.env` or a file a `deny_read` pattern matches
  that appeared during a run that held its reads was not refused under every name. Every deny rule now follows the file under every name
  the mount table gives it, and a write entry's other names count as the same grant. A contract Tego cannot keep this
  way is refused at compile, naming the file and the other name. `tego block` covers the other names of a blocked path.
  Separate file system instances that show the same data, and mounts made after the run starts, remain limits. A run
  that reads direct (the default when nothing denied lies inside a writable folder at its start) refuses a file that
  appears later under no name. The WSL path was proved in a Windows guest, and the bind-mount, btrfs and bound-project
  cases in Linux guests. The other name of a `.env` that appears during a run that holds its reads is covered by unit
  tests, not yet by a guest run.
- A process that connected to a run's approval socket was identified by the cgroup of one thread. That is not a sound
  identity for a peer whose first thread has exited; on the kernels we tested such a peer was already refused by a
  later read, so no kernel is shown where it passed. The peer is now identified by the cgroup of every thread and
  refused when its first thread has exited. Proven in a guest with a real process built that way and with an adopted
  process.
- "Cannot tell whether this shell is inside a run" was treated as outside. In a cgroup namespace that is not the
  machine's first one (WSL, some containers), a command that only a process outside every run may use (approving a
  request, `tego setup`, changing a run's rules) went ahead when Tego could not tell. These commands now proceed only on a
  proven "outside"; "inside a run" and "cannot tell" both refuse, and the refusal says which. Where Tego cannot prove
  "outside" it refuses, and `tego doctor` prints a `run membership` line saying what it found. On ordinary Linux
  nothing changes. This is unit-tested; the WSL cases are in the install guide.
- A live MCP switch or model route written into a Locked run's folder was put in force. On a Locked run (the default),
  a switch looser than the contract's decision, or a model route other than direct, that something other than
  `tego mcp`, `tego route` or the dashboard wrote there is now ignored: the contract decides, and the record has a line
  that says who asked and why it did not take effect. A JSON-RPC batch is decided member by member, so one refused call
  no longer fails the whole batch.
- A live `path`, `read` or `write` block did not stop what the kernel decision plane decides, at tiers cgroup and
  bpflsm. It was reported as in force, but the supervisor never sees the write opens, creates, deletes, renames,
  truncates, attribute changes and reads the plane decides. The block is now put in force in the kernel too. Where the
  launcher cannot make the plane's mark, `tego block --list` and the dashboard say the block is partly in force and
  name what it does not cover. A descriptor opened for writing before the block keeps writing, as at every tier.
- A ring's listen was not refused. Under a `net:` section with no `net.listen`, the `io_uring` listen operation
  (Linux 6.11 and later) on a TCP, MPTCP or SCTP socket passed at tiers cgroup and bpflsm. The decision plane now
  refuses it as it refuses `listen(2)`.
- A route in a table that a policy rule leads to was not counted as this host's. Net blocks, `net to` rules, the
  `models[]` guard and tier 2 could misjudge a destination reached by such a route. The policy rules are now read
  before the routes.
- At tiers cgroup and bpflsm a read the kernel refused could be recorded as `observed`, and under held reads no line
  was written. This concerned a name made beside a `deny_read` target's ancestor after the run started. The line is
  now the one tier landlock writes (`refused`, `read-denied`). A run whose ruleset froze directories without a
  snapshot does not start.
- Uprobe capture could expose a kernel fault, at either root tier. Releases v0.1.x could select uprobe capture through an
  omitted `capture`, `capture: auto` or `capture: uprobe`. On a kernel with the BPF private-stack feature (upstream
  kernels before 6.13 lack it), a JIT that supports it, and a preemption mode that lets concurrent tasks interleave in
  one probe on one CPU, one agent can suffice to trigger the fault. Fedora's measured lazy default was exposed;
  Ubuntu 6.17's measured voluntary default was not. Symptoms include missing or corrupt model exchanges, a budgeted run
  ending `error` (exit 125), or a kernel fault that kills a task and leaves later `tego doctor` calls or probe removal
  hung. A host fault can also affect runs that use another mechanism. Uprobe capture now makes a live tail call into an
  empty array to avoid the collision, and the loader requires that call in the instructions read back from the kernel.
  If the loaded call cannot be confirmed, uprobe capture is unavailable: `auto` keeps the forwarder available, and
  an explicit `capture: uprobe` with recording enabled is refused with the reason, which `tego doctor` reports. Where
  host hardening (`net.core.bpf_jit_harden=2` with `kernel.kptr_restrict=2`, as measured on Fedora 7.0.14) hides the
  instructions even from root, uprobe capture is unavailable and Tego does not bypass the setting: use
  `capture: forwarder` with a `models:` endpoint, or relax the setting only if the host owner accepts the tradeoff.
  A live-call stress of 25,200 exchanges ran with no kernel fault or capture loss. Reruns on RHEL 9 and Fedora 7.2 and
  arm64 acceptance are not done.
- A message could print the value of an environment entry. See Fixed, "A message never prints the value".
- A timed live block was dropped early when the wall clock was stepped forward by more than a day. Its deadline is now
  kept against the boot clock.
- Rules files on a file system that anything outside Linux can edit are refused. `tego run`, `tego rules edit`,
  `tego setup` and the general policy layers now refuse a rules file, or a file it extends, on WSL's Windows drive
  (`/mnt/c`), a 9p or virtiofs share, FAT, exFAT, NTFS or an SMB share, because any Windows program could change it.
  A FUSE file system Tego cannot look up is refused too.
- The filter every run's processes carry already refused a new mount or user namespace; it now refuses a new cgroup
  namespace and a new process-id namespace as well. For a root-level run with `setuid: true` this is a second guard:
  its decision plane already refuses `CAP_SYS_ADMIN` to the agent. Proven in a guest by the record of such a run.
- An agent could take away the owner's rights on run directories with `chmod`. `tego run` (at its start) and
  `tego gc` (without `--dry-run`) give the owner back the rights on the run directories of your live, orphaned and
  earlier runs. A group or other bit is never touched, and another user's directory is left alone.
- **A file your rules hide keeps a name they hide.** A file the rules hide, such as a `.env` in the project, could be
  given another name in one session and read under it in the next. At Basic such a move or hard link is refused now, as
  Plus and Max did already; the refusal is best effort there. `mv .env .env.local` still works, and so does moving a
  folder with a `.env` in it inside the project (ADR 0069).
- **Ways an agent could get past some rules are closed.** The project's own review found them; the security notice for
  v0.2.0 says which releases each one is in, what could happen and what to check after the update. In short:
  - Files that run later (a project's git files, shell start-up files, editor and agent settings, user services) are held
    also where a link leads to them and where they are not there yet. Protection of git files stays best effort.
  - A folder an agent may write does not widen to the place a link in it leads to.
  - A command or option you deny could run in a narrow timing case. At Basic this is rarer now, not closed: command rules
    are best effort there.
  - Where many core tools are one program file, a rule for one tool no longer decides for the others.
  - A preview or an undo no longer calls a change that gives an agent more "narrower", so you are asked to confirm it.
  - Rules made from a run name what came from the run, and never take words of the agent's own choice as rules.
  - The program that shows a desktop notice is started only when every folder and link on the way to it belongs to root.
- An agent can no longer keep your own commands from checking its session by taking every place for Tego's helper programs:
  some are kept for you. This was in the release candidates only.
- A signal to a whole group of processes reaches the processes of the agent's own session and no other, also on Linux
  before 6.12.
- A change that waits for your answer is looked up with the agent's own reach, and nobody is asked about a place the agent
  could not get to itself ([GAPS C106](GAPS.md)).
- The dashboard's pages about every session and the receipt of a CI run no longer say "Nothing refused" where a refused
  read may have left no line. A connection to another address is no longer shown as a name lookup because an earlier
  lookup had the same name.
- The release is built with Go 1.27.5. It fixes six security faults in the parts of Go's own library that Tego uses for
  JSON, web connections and the dashboard's forms (GO-2026-7037, -7038, -7039, -7049, -7051 and -7052). v0.1.3 and the
  release candidates were built with Go 1.27.4. The container image has the newest Debian base too.

### Added

- Record revision 43 adds optional fields, so a record can say more and older records read as they did. Among them: an action
  line that records what a held operation came to names the question it followed (`ask_id`), the start line lists the machine's
  DNS resolvers (`resolvers`), and the start line lists the PATH directories the contract's program names were resolved on
  (`exec_path`: the stored record, and what gives it unedited, holds it; the receipt, the event table, learn's proposal, the dashboard's pages and a CI receipt's `run_start.json` leave it out).
  `tego rules learn` uses the last to write a program as a name where a name reaches the file the run started. See
  `spec/record/v1/README.md`.

- **NixOS.** Tego runs on [NixOS](user/nixos.md), installed with the install line or from a
  [flake](user/nixos-flake.md) with a package and modules for NixOS and home-manager. Tried on NixOS 26.11 in a virtual
  machine, not on a physical computer. A program that nixpkgs wraps (`gh`, `pip`, `cargo`, `npm`, a
  `python3.withPackages` environment) starts when `exec.allow` names it and the shell, Python or Node it needs
  (`[bash, gh]`), and `package:gcc` allows a compiler with its helpers. A run cannot read NixOS's places for secrets or
  use the Nix daemon's socket, and a fix that Tego prints names the NixOS option.

On a Mac:

- `tego setup` copies a project from the Mac into Tego's VM: the project step offers "A folder on my Mac", asks for
  its path, copies it to `~/projects/<name>` and says the copy does not follow later changes on the Mac. The guide in
  the VM asks the Mac's `tego` command, which waits beside it, to make the copy.
- `tego setup` ends by naming the rules file, so you know where to read and edit the contract.
- `tego rules import <file | https link>` saves rules to your saved rules, where `tego setup` offers them; on a Mac
  the file can be on the Mac.
- [examples/agents/sre-agent.yaml](../examples/agents/sre-agent.yaml): Claude Code working on a Kubernetes cluster
  with `kubectl`: reads and four fixes allowed, every other command refused.

Setup:

- `tego rules import <file | https link>` saves a rules file, or one downloaded over https, to your saved rules
  (`~/.config/tego/agents/`). Its name is the file's `name:`, else the file's base name.
- `tego setup` offers "Use saved rules": rules already saved for the agent you picked are used as they are, with no
  copy.
- `tego setup` links the agent to its project (`~/.config/tego/agents/<name>.project`).
- One question wherever something would be replaced (saved rules, a folder copied into the VM, a project link):
  `Overwrite it?`, No by default. Without a terminal nothing is replaced; `tego rules import --force` replaces.

Model budgets:

- `limits.tokens` and `limits.cost_usd` count OpenAI-style model answers (public issue 99). A `models:` entry with
  `provider: openai` has its `POST /v1/chat/completions` and `POST /v1/responses` answers counted, whole or streamed, from the
  usage each states: the prompt (or input) tokens minus the cached ones are the input, the cached ones the cache reads, and the
  completion (or output) tokens the output. This is unit-tested against a stand-in written from OpenAI's API reference (read
  2026-11-26) and, for the Responses stream, the provider's SDK type files; no live provider answer was captured, and the guest
  run of a `ChatOpenAI` agent under a token budget, which would show it stopped at the limit (exit 124), was not made. Tego never
  changes the agent's request, so a streamed chat completion is counted only when the client asked the API for usage in the
  stream; one that did not still ends the run, now saying which client option fixes it. The reference pages the shapes were
  read from, and the shapes not verified, are in ADR 0037's amendment. The record of an Anthropic run is unchanged; every
  run's `run_start.parsers` now also names `openai`. No schema field is added: `provider: openai` was already a valid value,
  and an older build accepts such a contract and ends the run at the first answer. The cost of `cache_write_tokens` is priced at
  the input rate and was not checked against OpenAI's price list; `cost_usd` could come out low if writes cost more.

First run and everyday commands:

- `tego setup` takes a first-time user through four steps: the agent (Claude Code, Codex, a small demonstration agent
  that needs no account, or another program), its login, a project (a test project with a harmlessly poisoned dependency, or your own) and its rules. It shows an
  agent's own install command and where it comes from before it asks to run it. As root it does not run an agent's
  installer: it shows the line to run. It asks before it uses a saved login ("Use your saved Claude Code login?"), and
  logging in again replaces it. Read-only review keeps the project's content read-only: the agent can write only its
  own state folder under `.tego/`, and a project in which that folder is a link is refused.
- A first run needs no account. `tego setup` looks at what is on the machine before it asks which agent to supervise:
  for Claude Code and Codex it notes whether the program is installed and whether a login Tego can pass to it is set in
  your shell or saved by `tego setup`; it starts nothing and contacts nothing to find out. An agent that is installed
  and signed in comes first. When there is none, the demonstration agent comes first, with a line that says why. It is
  a short script of Tego's own that tries one write its rules allow (in a folder named `demo-out`) and one they refuse,
  in the test project, with no login, no network and no secrets: the guide asks nothing more about it, saves it as
  `tego-demo` with rules that let it write in one folder, runs it once, and ends with the commands that show the run. The login question has a way back to the
  first question for a person who has no account for the agent they chose. Proved on a fresh Ubuntu 24.04 guest (45
  of 45 checks).
- The guide keeps one reader on the terminal from its first question to its last. Ctrl-C at a question ends it, and
  while an agent's installer or browser sign-in runs, Ctrl-C ends only that step and the guide asks the question again.
  Leaving the guide, by Ctrl-C at a question, a closing terminal or a signal, ends every program it started (the
  installer and the dashboard it was starting included), puts the terminal back as it was and says `Stopped` instead
  of `Ready`. A terminal with `TERM=dumb` gets numbered questions that end the same way. The Next
  steps list a `PATH` line when the agent was installed to `~/.local/bin` and your shell does not search it.
- `tego run` uses the login that `tego setup` saved (`~/.config/tego/agent.env`) for each variable that is not already
  set in its environment, so the first session works in the terminal the guide ran in. An exported variable wins. A
  saved file that is not your own private file is ignored, with one line that says why. Only the agents' own login
  variables are read from it, as plain text. `tego setup` writes the saved login to that file and to no shell
  start-up file, so a saved login reaches the agent Tego starts and no other program.
- Commands now have a git-style shape over the existing ones: `tego rules create|edit|check|learn`,
  `tego session list|show|stop|pause|resume`, `tego machine check|test` and `tego dashboard`. The older names still
  work. `tego help` lists the common commands and `tego help -a` every one. `tego --version` and `tego -V` print the
  same banner as `tego version`.
- Sessions have names (`tego-sample-dzfa`) that every command taking a run accepts. `tego run` in a terminal prints a
  start line with the session name, the rules file and the dashboard page, and an end line with the number of actions
  blocked.
- `tego setup` in a terminal opens the setup guide; `--json` and `-v` keep the checklist. `tego doctor` and
  `tego setup` accept `--no-scope` to check the current shell without rehearsing entry into a user scope.
- `tego uninstall` removes Tego on Linux and macOS (Windows already had a way). It lists what it will remove and asks
  once (`--yes` for scripts): the `tego-dashboard` unit and the clean-up timer, the installed `tego` and the
  `tego-control` beside it, the line an earlier release candidate's `tego start` added to `~/.bashrc` and the installer's
  `PATH` line (only that exact line, with a backup beside the file), and the dashboard's own files. Your records (`~/.tego`) and contracts
  (`~/.config/tego`) stay unless you answer yes to a second question, and your `tego-agent@` services unless you answer
  yes to a third. Both have their own flags (`--delete-records`, `--stop-agents`), so `--yes` never deletes proof or
  stops an agent. A system-wide install is never touched: the command prints the exact `sudo` lines.
- `tego uninstall --everything` takes away what Tego itself made on your machine, so that it is as it was before Tego (public
  issue 62). Tego now keeps a small list of what it makes outside its own folders, written when it makes each thing: the sample
  project `tego setup` creates (with a fingerprint of every file it wrote), the copies it makes of your start-up files, a
  folder it had to create, a project's `.tego` folder made by `tego init`, and whether linger was off when you installed. With
  `--everything` (and `--yes` in a script), or with a yes to one more question at the end of `tego uninstall` (default no), it removes
  your records, contracts and services as well, then: the sample project while its files are as Tego wrote them (a file you
  changed is named and asked about again, default keep, and a file Tego did not write is never touched), the copies, folders
  Tego made once they are empty, a project's `.tego` folder when it holds nothing of yours, and linger back to off when it was off
  at install (if the system asks for a password, the last screen gives the `sudo` line). It never follows a link out of your
  home, and the list goes last. The list is checked again when it is used: a name inside the sample's entry that leaves its
  folder, or a project path that is not clean, is not under your home or is Tego's own `~/.tego`, is skipped and named on the last
  screen. The last screen says "Nothing that Tego made remains on this machine", or lists each thing that
  stays and why. When `~/.config/tego` is a link into your own dotfiles, `--delete-records` removes the link only and says the
  folder it pointed to is left as it is. Names read from disk are shown with control characters written as escapes. An install from before the list removes only what it can show is its own and asks about the rest, default keep.
- `tego update` updates Tego (public issue 62). It says which Tego is installed and where, shows the installer's own line for your
  system, asks, and runs it: every check stays the installer's, `tego update` adds none and weakens none. It downloads the
  installer script itself and runs it only when all of it arrived, so a failed or empty download says "Not updated: the download
  failed" with a non-zero status and changes nothing. Installer settings found in your environment (`TEGO_BASE_URL`, `TEGO_API_URL`,
  `TEGO_VERIFY`, `TEGO_CHECKSUMS_SHA256`, `TEGO_YES`) are shown before the question and passed on; other `TEGO_` variables are
  not, and an exported `TEGO_VERSION` with no `--version` stops it. With no
  terminal it prints the line and exits with status 2 (a person must type it); `tego update --check` only reports. After an
  update it names the runs still going on the old build, which keep it until restarted. From a release candidate it runs
  nothing until you name the version (`tego update --version vX.Y.Z`), because the latest release can be older than the
  candidate; a version older than the Tego you have needs a typed yes.
- One dashboard per configuration. `tego dashboard` and `tego setup` reuse a running dashboard only after it proves
  that it holds its sign-in link and serves the same ledger and machine configuration. Its log and a saved agent
  login are private files (mode 0600) from the moment they exist.

Finding agents and contracts:

- `tego scan` looks for your running agents, installed candidates and settings metadata and saves a private snapshot,
  with its evidence, its coverage and a JSON form. `tego scan --check` is a no-save check for CI. It reads the
  current folder's `package.json` and `requirements.txt`, and lists configured MCP servers from fixed Claude, Codex and
  Gemini settings and configured systemd user services and timers. `tego scan --advanced` adds explicit discovery
  across the visible users, fixed user and system service and timer paths, cron sources and container ids from cgroup
  names. It drops secret values and says which sources it could not read. Programs of your own whose files it cannot
  read are reported with their count and pids, and make the check exit 3. Tego cannot tell whether these are agents; any
  program can make itself unreadable. With `--allow-unreadable-programs`, exit 0 does NOT mean no agent runs outside
  Tego; exit 3 has the same uncertainty. See `docs/user/scan.md`.
- The dashboard's Agents page lists each recorded run and each program a saved scan saw. Each row opens its own
  detail: where it was recorded or seen, first and last seen, the record check and the next step, and each stage with
  what is and is not known. A stage shows as reached only for a recorded run, never from a scan. See
  `docs/user/agents.md`.
- `tego contracts` finds known contracts, checks today's files offline and lists the newest recorded runs of each,
  without running an agent. See `docs/user/contracts.md`.
- The setup guide's "Find your agents" step ticks from a fresh scan.
- `examples/agents/langgraph.yaml`: rules to start from for a LangChain or LangGraph agent in a Python virtual environment (public issue 90). Tego has no adapter for the library; it holds and records what the agent does to files, programs and hosts, the tools of an MCP server behind its relay, and the model calls that go through its forwarder. A tool that is a Python function inside the agent's own process is not seen as a tool: only what it does to a file, a program or a host is. The example's test checks its rules against what a scripted LangGraph agent's tools do, and a run of that agent under it on Ubuntu 24.04 at tiers landlock and cgroup showed each action allowed or refused and recorded as the rules say; the one exception it found, an MCP server at a root tier, is fixed (public issue 98, under Fixed).

Rules, approvals and the record:

- A live block can name a command's words. Removing an entry such as `git push` from `exec.allow`, or adding it to `exec.deny`,
  on a running run now offers "Also apply now" with a block that refuses what that text in `exec.deny` would, decided by the
  same matcher the contract's command rules use: `git push` and `git -C . push origin` are refused, `git status` and
  another program's `push` still run. `tego block <run> exec "git push"` and the dashboard's Block now take the same
  words, and `tego unblock` lifts it. For a removed `exec.allow` entry the page offers it only when no other `exec.allow`
  entry of that program may allow part of it, and not for a command written with a path; it is also held back where the
  new rules allow every command of the program (the run's own command, an MCP server or a script's interpreter is that
  program, or a path or folder entry grants it and no entry with words of it is left), since the block would refuse more
  than they do, and the page says why it offers none; an added `exec.deny` entry always has it. A script's interpreter
  (a `#!` line) is looked up on the dashboard's own `PATH`, which can only make the page hold a block back that it need
  not. Proved in guests at tiers landlock, bpflsm (lsm), cgroup (lsm) and cgroup (fmod_ret), for command words, a path
  grant and a folder grant. A run started by a Tego that cannot read it is told so (`tego
  block` exits 1, `[launcher-too-old]`), and no block on the whole program is placed in its stead. The command is read
  from the copy of the argument list Tego's supervisor makes, like `exec.allow` words: a thread of the agent that rewrites
  its arguments after that check can still run it. A live block for a pattern such as `**/.env` is still not offered;
  the change is saved for the next run.
- `tego rules history <agent | file> [--json]` and `tego rules undo <agent | file> [<id>] [--yes]` are the dashboard's
  change history and its Undo, from a terminal. An undo that only narrows needs no confirmation. One that lets the next
  run do more asks for `undo` to be typed at a terminal; with no terminal it needs `--yes`. History and undo list a rules
  file once a run on this machine has run it.
- A saved `tego rules edit` goes through the same writer as the dashboard's Change rules. It keeps the old text as
  `<file>.bak` and adds an entry to the history, listed as a free edit of the whole text, so `tego rules undo` gives the old
  text back (a free edit asks for the word `undo`, or `--yes`). The output names the entry, the `.bak` file and the undo
  command. A file the writer refuses (one that is not yours alone, one every user can write, one under Tego's own
  folders), or a machine with no ledger root yet, is saved as before, and the output says it is not in the change
  history and `tego rules undo` cannot give the old text back.
- `tego rules <session>` shows the same rules-in-force view as the dashboard, as text or versioned JSON, with sources,
  hit counts and live state.
- A lift or a grant of an Adjustable run's fence entry can carry a note: `tego lift ... --note "text"`, and one optional
  text input on the dashboard's lift confirm. The note is at most 200 bytes of printable text, signed with the lift, and
  shown but never acted on. A run started by v0.1.3 refuses the note in words.
- `tego events <run> --cells` prints each event as one line of four tab-separated cells (seq, verdict, rule and
  detail), exactly as the table writes them, for a script. With `--json`, `--verify` or `--follow` it is a usage error.
- The receipt has one published schema, `spec/receipt/receipt-v1.schema.json`. Each coverage gap carries a `level`:
  `partial` (some of the field is recorded, so a count is a floor or an estimate) or `none` (the record is silent on the
  field). A gap that may have lost actions is worded the same way in `tego receipt`, `tego status` and the dashboard.
- The receipt and the dashboard separate UDP attempts that sent from those that only connected: a datagram's `net`
  line carries `op: send`, and the receipt counts `datagram_sends`.
- A launch's `run_start` records the kernel limits its scope holds as `applied_limits` (`cpu_max`, `cpu_weight`,
  `pids_max`, and new `memory_max` and `memory_high`), read back after they were written. A boundary adoption records
  the three it writes. An MCP answer or event-stream message the relay drops for its size, and a model-route overlay
  the forwarder cannot read, are gap lines in the record, not only a log line.
- A run that passes its ledger size limit (`record.max_run_bytes`) says by how much: the lines already queued are all
  written, and the record ends with one gap line (`why=ledger-ceiling-overshoot`) with the bytes past the limit.
- Model steps appear on the run timeline and in Logs, with no new record field. The timeline groups consecutive rows of
  one model step under a header such as "After model request N, matched by time (likely)".
- `limits: {tokens: 1000000, window: 24h}` (or `cost_usd`) makes a budget a total over the last 24 hours across every run
  of the agent, so an agent that a service restarts after each limit or crash no longer gets a fresh budget each time.
  The window is 1 minute to 30 days. The agent is the one `tego run --agent NAME` names, or the contract file's path
  (the same name in two project folders is two agents). Before the run starts, Tego reads the agent's earlier runs from
  its record, checks each against `chain.log`, and refuses to start (exit 125, `[budget-window]`, naming the run and the
  fix) when a run of this agent does not verify, when one of its runs is still live, when `retention` is shorter than
  the window, when the contract has no name, in a record-only run (`--observe`), where the agent could reach its own
  record, or when the agent's records inside the window hold more than 512 MiB. Another agent's damaged record never
  blocks a start, and a mode an agent takes from its own lock file in the ledger root (`chmod 000`) is restored when the
  next run starts, as for its run directories. A held agent cannot lower its own count: at tiers landlock, cgroup and
  bpflsm, appends to its own record and to the chain log are refused. A lock file that cannot be opened refuses the
  start and names the `chmod` that fixes it. A run folder that another host made (a ledger root shared between machines)
  is left out of the count without a line, and a folder of another account that the launcher cannot read is left out
  and the record says so (a `gap` line, `window-unattributed`). A run that ended with no `chain.log` line is counted as its record holds it, and the run says so in a
  `gap` line. `run_start` records the window, and `spec/record/v1/README.md` says how to recompute the total from the
  records. Run a windowed agent under `record: summary` (the default): reading costs about 50 microseconds a line.
  The held-agent rules above were proved in guests: all four variants of the test on Fedora's 7.0 kernel and the three
  root variants on kernel 6.17.

Settings and platforms:

- Held file opens work in a container under Docker's defaults when the image's entrypoint hands in the list of security
  modules. Inside such a container Tego could not read which security modules the kernel runs: the default seccomp
  profile answers `lsm_list_modules(2)` with "not implemented", Debian 12's kernel has no such call, and the container's
  own `/sys` has no securityfs, so every held file open was refused. A new machine setting, `lsm.list_file` (read from
  `/etc/tego/config.yaml` only), names a file Tego reads the list from when neither kernel answer can be read: the host's
  `/sys/kernel/security/lsm` bound read-only into the container, or the file the image's `tego-entrypoint` writes as
  root, before it drops its privileges, to `/run/tego-lsm/lsm-list`. The list has a directory of its own, so a root `tego` in the same image keeps `/run/tego` at
  root's mode 0700. Tego believes the file only while root alone can change
  it and only for this boot: root's, not writable by anyone else, in directories only root can write, no link in its path,
  not on FUSE or a network filesystem, written for this boot (a file left from an earlier boot or copied from another
  machine is refused), and read for a task that is not root and holds no capability in its permitted set that could rewrite it. Each check
  is repeated at every open, and a file that fails one is refused in words that say which; held opens then stay
  refused as before. The list decides held opens only, never which tier a machine offers. It is not the only fact a held open
  reads: on a host that also runs TOMOYO (Debian's kernels do) or AppArmor, the host's TOMOYO files must be bound read-only
  and named in `tomoyo.facts_dir`, and the contract must carry `fs.apparmor_assume_root_namespace: true`, as the container
  guide says. Where the entrypoint cannot read
  the list either, it says why; the fix is the settings of `examples/container/compose.yaml` (`SYS_ADMIN` and
  `apparmor=unconfined`), a host kernel 6.8 or later with a seccomp profile that allows `lsm_list_modules`, or a
  contract that holds no opens.
- A machine with `gc_interval` set gets the retention pass without a `tego run` start: `tego setup` and
  `tego dashboard`, when they start the dashboard, also make a daily user timer, `tego-gc`. A timer that is already
  active, including your own copy of `examples/systemd/tego-gc.timer`, is left alone.
- The machine setting `tomoyo.facts_dir` in `/etc/tego/config.yaml` (the administrator's file only) names a read-only
  bind of the host's `/sys/kernel/security/tomoyo` for hosts where Docker's default profile hides the kernel's own
  path. Tego accepts it only on securityfs, on a read-only mount whose root is `/tomoyo`. `tego doctor` names the path
  it read.
- `local_roles: owner_only`, a system-only setting, restricts a qualified root-launched non-root run to once answers
  from root outside every governed run. Same-user terminal and dashboard answers are refused. Stop and restart every
  run started before v0.1.3 before you enable it. See `docs/user/local-approvals.md`.
- A Windows installer: `install.ps1` installs a checksummed native `tego.exe`, which runs Tego in its own `tego` WSL 2
  distribution. `tego dashboard` on Windows opens the dashboard in your browser (PowerShell 5.1, PowerShell 7 and cmd), through a small relay on `[::1]`
  that admits only your own Windows account's programs. `tego dashboard --stop` ends it and, when no run is going, the
  dashboard in Tego's Linux too: the dashboard's own connection kept Tego's Linux running after the relay ended, and
  with no run going Tego's Linux now stops by itself within about 15 seconds of the last command (measured in one
  Windows 11 guest). With a run going `--stop` leaves the dashboard and Tego's Linux up and says how many runs keep it
  up. WSL's mirrored networking is not supported for the browser dashboard: `tego dashboard` asks WSL for its
  networking mode as soon as Tego's Linux is up and says so at once, however long Linux takes to start. When the
  dashboard does not start, the message names the command that reads its log from Windows and shows the log's last
  lines (unit-tested, not yet seen on a Windows PC). A rules file or project folder given as a Windows path (`C:\...`, `/mnt/c/...`, `\\wsl$\tego\...`) is refused
  as before, and in Tego's own distribution the line now says that Tego's Linux does not see Windows drives and where
  to copy the file (in another WSL distribution it says that a Windows path is no Linux path there). `tego
  start` tells you to keep a `tego` command or a Linux shell open while an agent works, because Windows can stop
  Tego's Linux when nothing is attached to it and that ends any run still going. If Windows must restart to finish
  enabling WSL, the line the installer prints to paste
  afterwards keeps a version chosen with `TEGO_VERSION`. The Windows installer is unsigned and not fully qualified; see
  `docs/INSTALL.md` for what was tested.
- The Mac installer checks the VM template and the VM's installer against the selected release before it uses them,
  installs that same version in the VM, opens the dashboard only after a tunnel that belongs to you is confirmed, and
  adds `tego` to fish's `PATH`. Pinning a version on a Mac (`TEGO_VERSION`) needs this release or a later one.
- Enforcing starts print a `[startup-wait]` note after about one second while kernel checks and program preparation are
  pending. Fast starts print none.

CI and verification:

- The built-in `tego/ci` preset records refused read opens at tier landlock by default, denies named CI token
  variables and blocks ordinary `.github/` writes. The CI receipt workflow runs an AI agent in CI with separate run and
  comparison jobs, keeps the agent's exit status and refusal policy, and can be signed through a second reusable
  workflow behind explicit consent to a permanent public log. Receipt binding 2 adds machine-readable teardown status,
  and a local verifier checks a receipt against its record. See `docs/user/ci-receipt.md` and
  `docs/user/ci-verification.md`.
- A run keeps its receipt. When `tego run` or `tego watch` ends, the run's folder gets `receipt.json`: the bound
  receipt, exactly what `tego receipt <run> --json` prints, mode 0600, written once and never over a file or link that
  is already there (the run's end says so in one warning and leaves it). It is not kept for a run whose record could not
  be completed, one that was interrupted, or a build with uncommitted changes or no version stamp. A failure to write it
  is one warning and never changes the exit code. `tego receipt <run> --verify` then also compares that file with the
  record after the chain check. It says whether the copy matches, or, as exit 1, that the record verified and only the
  kept copy differs: an edited figure, a copy that names another tego as its maker than the one that ran the run, any
  copy in a run recorded before revision 41, whose build kept none (v0.1.3 and earlier), a file that is no receipt, or a link or pipe at
  the name. After an upgrade the figures of a copy of the run's own build
  cannot be compared by another build, so it says so and exits 0 when the chain verified. A copy in a later release's
  form exits 125 and says only the copy is unchecked. The CI action reads the receipt from the record, never this file,
  so a `receipt.json` planted in the folder does not fail it. The copy is a convenience, not evidence. Proved in a guest: an upgrade from the published v0.1.3, and
  forged, planted, linked, edited and sudo cases (81 checks).
- A machine baseline (`baseline:` in the machine config) is read, compiled and recorded with its hashes. Enforcing
  launches with a nonempty baseline are refused until every mechanism has its proof. See `docs/user/baseline.md`.

The dashboard:

- The dashboard has a new look in the website's brand, local assets only. Orange means a request waiting for a person.
  Refusals, broken records and warnings for protected reads use red; allowed own-login reads and ordinary allowed
  actions stay neutral. At phone widths five destinations sit at the bottom. List rows show who, state and age; exact
  paths, hashes and identifiers stay in details. The shared request band has one sentence, two equal answers and an
  exact-request Details link, and every request link selects its run and request. A missing selection offers no other
  request's controls. Navigation, Filter pages and decision forms work without scripts.
- Displayed numbers use complete aggregates where available. Incomplete windows, omitted runs, malformed lines and capped
  approval history say at least, explain why and link complete records. A record file that cannot be read says could
  not read, with its reason, instead of showing prefix counts. Runs retains Filter and scoped counts at desktop widths.
  A verified record never implies safety.
- A new contract can be made with Simple Keep and Drop decisions or a Full YAML draft editor, including a blank
  starting point. A save uses the exact bytes that were reviewed. Wider rule families, and changed families Tego cannot
  order, need an explicit review. A review expires 30 minutes after it was made.
- An optional guide walks from the stored machine check to a verified enforcing run, with the real product pages. Hide
  it for good, and show it again from the page.
- Logs: a time range set as "the last hour" is pinned to the times it means when it is set, with a Move to now link;
  the Host filter and facet find destinations that were only ever refused; an IPv6 address on two links keeps its zone.
  A query that cannot be read in full lists no lines and says why. The MCP tools and Model routes pages follow the
  ledger in place.
- A rule change shows the direction the compiled comparison found, not the file text's: a pure refusal reads
  "narrows" and needs no confirmation. Undo lifts only the live blocks it can show that change made.
- `docs/pdf/tego-install.pdf`: one page to print that installs Tego on Linux, a Mac or Windows and shows the first run and the daily commands.
- `docs/pdf/tego-mac.pdf`: one page to print that installs Tego on a Mac and shows one example with Claude Code and one with ChatGPT, whose agent for the terminal is Codex.
- When a run refused Codex's own sign-in, `tego run` ends with one line in the terminal: sign in before the next run, with `tego setup`. The refusal stays.
- Tego keeps every run until you remove it, unless `gc_interval` is set. Once the runs take 5 GiB or more, `tego status` and the dashboard's Runs page say how much in one line, with the commands that remove the old ones: `tego gc`, or `tego gc --keep 7d` to keep only the last 7 days. The size is counted at most once an hour, and again when old runs were removed.
- When an agent ends with an error and a `.env` file that Tego refuses lies in its folder, the lines after the run now name the file and the two ways on: keep it out of the project and pass its variables under `env.pass`, or name that one file under `fs.write`, which also lets the agent change it. Some agent frameworks load `.env` as they start and stopped with only "permission denied".
- `examples/agents/crewai.yaml`: rules for a CrewAI agent, with the two folders CrewAI keeps in the home folder, its temporary folder and its telemetry switch. The agents README also says what LangChain.js needs to stream an OpenAI answer (`tiktoken.pages.dev:443`, or no streaming).
- From one typed line to an agent under Tego: after the install, the installer asks whether to set up your first agent, and the guide ends in one screen where Enter starts it. If your window does not find `tego` yet, the guide shows the one line to run first.
- On a Mac, `tego copy <project>` brings a project of Tego's Linux to a new folder on the Mac, and `tego copy` alone lists them. Every `.git`, links that do not lead to something inside the project and whatever is no file, folder or link are left out, and nothing on the Mac is merged or replaced. Run the install line again on the Mac to get it.
- `tego claude`, `tego codex` and `tego pi` start that agent in the folder you are in, under the rules Tego keeps for it,
  with no question. Every word after the name goes to the agent: `tego claude --resume`. In a folder below the project
  the project's rules are used. `tego run claude` does the same where no rules have that name, and takes `tego run`'s own
  options. A repository's own `agent.yaml` is never used this way, and an agent program that the project itself brings on
  your `PATH` is not started.
- `tego allow <host>` lets the agent of this folder reach one more host from its next start on: it shows the line it adds
  and what that allows, asks once, and keeps the old rules for `tego rules undo`. A run that refused connections ends
  with this command at a terminal. It names the registry when that is a package registry your project uses, GitHub when
  it was GitHub, and the addresses otherwise; to tell, it looks up the hosts Tego knows for these.
- An agent can run its own servers. With `own_servers: true` under `net:` in the rules file, `npm run dev`, a test's web
  server or Flask may listen on this computer, on any port that is free, and the agent can connect to them.
  It still cannot connect to a server of another program, such as your database, and no other machine reaches its servers.
  It works at the Basic level, the one that needs no root, and it is off unless the file says so.
- **[Pi](https://pi.dev), beside Claude Code and Codex.** `tego pi` starts it under rules, and `tego setup` installs it
  for you, with Node.js where there is none (it asks first, downloads from nodejs.org and checks the file). Pi's model
  calls are recorded and counted, the tool servers of your rules are there in its session, and the model is told why
  something was refused. Tried with the real Pi at Basic on Ubuntu 24.04 and NixOS 26.11, with a stand-in for the model.
  [Tego with Pi](user/pi.md). A program of yours that is named `pi` and is another one needs `harness: generic` in its
  rules.
- **Models on this computer.** `models: [{provider: openai, host: 127.0.0.1, port: 11434, tls: false}]` records and
  counts an agent's calls to Ollama, LM Studio or vLLM on this machine.
- `tego scan` and `tego watch` know Pi too, so `tego scan --check` ends with 1 when it finds one outside Tego. For
  another program of that name add `--signature pi=`.
- **An "always" answer can outlast a restart.** With `ask: {remember: 7d}` in the rules, an answer given with `--always`
  holds for the agent's next runs too, for the time you write there (a minute to 30 days). It holds as long as the
  rules, the program, the folder and the version of Tego stay the same. `tego ask standing` lists these answers and
  `tego ask forget` takes one or all of them back; so does the Approvals page.
- **A long record in parts.** `record.segment_bytes` in the machine's settings splits the record of an agent that runs
  day and night into files of that size. Every command reads them as one record. It is off by default: v0.1.3 cannot
  read such a record.
- A page for rules that make the agent wait for your yes: [Let Tego ask you first](user/ask-first.md), with a rules file to copy.
- **`tego approve`, `deny`, `alternate` and `ask forget` take the start of an ask id**: `q-` and at least 6 of its hex
  digits, when one waiting request (or standing answer) begins with them. `tego approve` or `tego deny` with no id lists
  what waits and answers nothing.

### Changed

- The installers end with `Next: tego setup` (an older pinned release still gets `tego start`), and `tego version`
  prints `guide=setup`, the name of the guide this build has. Under it they say to import your own rules first:
  `Have your own rules? Import them first: tego rules import <file | https link>`.
- In a terminal, `tego run` says its rules' warnings in one line with their count (`! 2 notes on how exactly this
  protection level enforces these rules: run with -v to see them`); `-v` and piped output print each in full.
- By an agent's name, `tego run`, `tego rules check` and `tego rules edit` work in the project `tego setup` linked,
  from any folder; `tego run` says `Running in <project> (<name>'s project)` when started elsewhere.
- `tego rules import` and `tego setup`'s rules step check only the rules themselves, not this machine: a program
  they name may be installed later. `tego rules edit` saves an edit naming a program not installed yet and says
  `! <program> isn't installed: install it, then check with tego rules check <name>`. `tego rules check <name>` and
  `tego run` still refuse until it is there.
- On a Mac, a new Tego VM gets 8 GiB of memory (was 4 GiB), enough for a local Kubernetes lab beside the agent. Its disk
  stays 20 GiB and takes up only what is used.
- The Mac installer says the first VM takes about 5 minutes and a 600 MB download (it said 2 minutes, without the
  download), and its fish swims from "Set it up now?" until the VM is ready, through the release check that was
  silent. `tego setup` shows the fish while an agent's installer runs and while a folder is copied from the Mac.
- `tego doctor` answers in at most five lines: whether Tego is ready and at which protection level (Basic, Plus or Max,
  the names the dashboard uses), what to know first, one next step and where the rest is. `tego doctor --verbose` prints
  everything it printed before, on both streams; `--json`, `--require` and the exit statuses are unchanged, and so is
  `tego machine check`, which is the same command. A row that passed but carries a warning (Windows' host reach) is
  tagged `warn`, not `ok`. The scripts and workflows of this repository that read doctor's text now pass `--verbose`.
- A run that ends well in a terminal ends in three plain lines: that it finished and at which level, what Tego did
  (`Refused 1 action · asked you 0 times · wrote 1 file · record verified`) and where the rest is. At Basic
  protection the third line says what that level does not count (reads of protected files are not listed one by one) and
  names `tego receipt`, where the full sentence stays; before, that limit kept the short ending from ever being printed
  at Basic protection. A pipe, a file and `-v` print the detailed summary, as before.
- `tego receipt` starts with an "In short" block and folds the sections that say nothing happened (no connection, nothing
  asked, no stall, tests and model calls this run did not record) into it and one "Not recorded for this run" line;
  `tego receipt --verbose` prints every section. The empty "Sensitive files read" list no longer says "a sensitive file
  may have been read"; it says the same fact without the alarm: Basic protection does not record each file a run reads,
  so the receipt cannot show that no secret file was read, and a stronger level, or `tego run --record full`, records them.
  `--json` and `--verify` are unchanged.
- The guide's closing sentence for the demonstration run is built from the run's own record, so it can no longer
  disagree with the count the run printed. Its Next steps name `tego receipt` and say "run", not "session".

- Record revision 42 (public issue 65): `exec.decision_lost` names only the losses that could have held the attempt's own
  decision (revision 41, written by v0.2.0-rc.1 and rc.2, named the run's), and revision 42 adds `exec.decision_unread` and
  `gap.lost_windows`. This build writes 43 and reads 41 with the old meaning. A v0.2.0-rc.1 or rc.2 build refuses a
  revision 42 or 43 record as unsupported (use v0.2.0 to read it); v0.1.3 reads and verifies a 42 record and ignores the
  new fields. A v0.2.0-rc.1 or rc.2 build shows a start that carries only `decision_unread` as a plain failure, and its
  receipt may say "Nothing was refused."

- The first run no longer reads as if it lost something. At tier landlock the record holds one line saying that reads of
  protected or watched files are not listed one by one (`what=record why=unprivileged-tier`); the record and its checks are
  unchanged, and it is still a gap in the receipt's coverage. `tego run`'s closing lines, `tego session show`, `tego receipt`,
  `tego status`, `tego drift`, the dashboard's Receipt tab and Logs, and the CI receipt's coverage bullet now say it in one
  sentence of their own, "reads of protected or watched files are not listed one by one at this tier, so a read the rules refuse
  may be missing from the refusal count (--record full lists them)", where they said "1 gap in the record (counts are a
  minimum)" and "partial". A real loss keeps its words and is named first. The receipt's coverage gap gains a `class` key
  (`declared-tier-limit`); its code, level and `coverage.complete` are as they were.
  Only the exact line Tego writes gets the calm sentence; the same `why` with a count or a binary, or at a root tier, is read as a
  loss. Receipts kept by earlier builds verify as before: `tego receipt --verify` checks their chain, head and bytes, and their
  figures are compared only by the build that made them. Validate a receipt with the schema of the release that made it: the
  `CoverageGap` object of the v0.2.0-rc.1 schema allows no `class` key, and a validator pinned to it rejects a receipt that
  carries one.
- A budget (`limits:`) that has been crossed now closes the door to new model requests before the run is ended. The run is
  ended with `cgroup.kill`, which lands a moment after the limit is recorded, and an agent that calls the model without
  pausing was still answered in that moment (200 calls in 0.4 s past a `repeats` limit of 3, in one run). From the moment the
  limit is crossed, the forwarder answers each new model request itself with `403` and `X-Should-Retry: false`, records it
  as refused under the rule `limits.<which>`, and sends nothing to the model; a request held for an approval, a route or a
  credential when the limit is crossed is refused when it is released. The door closes before the limit line is recorded.
  No request is admitted once the limit line is recorded. In the record, a request admitted just before can be written after the limit line (its `mono_ns`, the time it arrived, is earlier), and a refusal can be written just before the limit line. If the limit line itself cannot be written, the door stays closed and the run is still ended: the record then holds the refusals, `run_end` with reason `limit`, exit 124, and no limit line. Requests already in flight, and
  the answers the agent gets in the time the record trails it. A budget is counted from the record, so an agent that calls without pausing keeps being answered until the record has counted the answer that crosses the limit, and nothing is admitted once the limit line is recorded. Measured with a test model that answers instantly: 0 to 4 responses after the limit line on a quiet host, 30 in one run and 118 of 200 calls in another on loaded hosts (the whole loop took about half a second). With a real model, which takes seconds per answer, that is zero or one call. Nothing but the record pipeline's speed bounds that time: its queues are bounded in events, not in time, can still be answered. A tunnel (`net.proxy`
  CONNECT or WebSocket) that is already open is not cut and keeps carrying traffic until the run ends; such a tunnel is
  refused only under `tokens`, `cost_usd` and `repeats` budgets, so a run with only `wall` or `stall_after` can have one open.
  How a limit is counted, the `limit` line, `run_end reason=limit` and exit 124 are unchanged.
- A config layer that is present but unreadable, unparsable, or has the wrong owner or mode now stops commands that
  decide what an agent may do, including launch, compile and rule-check commands. Commands that observe or stop keep
  working, and report an UNKNOWN baseline and the cause. The system layer needs a root-owned file without group or
  other write, readable by governed users (normally 0644). While the configuration is unknown, `tego gc` deletes nothing
  and exits 125.
- Compilation applies baseline refusals once, keeps the contract hash, and adds `tego rules check --effective`.
  Contradictory compiled grants, including home and relative spellings, protected sockets and launch environment
  entries, refuse compilation.
- The Linux installer's last line is `tego setup` when the installed `tego` has it. The README's quickstart is four steps
  (install, set up, run, see what happened) and a table of everyday commands.
- `tego run` in a terminal keeps its full summary for accepted risks, failed checks, coverage gaps, incomplete or
  unverified records, record-off runs and abnormal endings, and shows a short success line only when none applies.
  Piped or redirected stderr and `-v` keep the previous output, including the older command names.
- Next-step and `fix` fields in JSON output name the new commands (`tego machine check`, `tego rules check`,
  `tego session show`, `tego rules learn`). A consumer that compares those strings must accept the new names; the old
  commands still work.
- `tego session list` reports an unreadable ledger and exits with an error instead of saying there are no sessions.
- A run that was refused a write to `/dev/null` because no `fs.write` entry covers it (a first rules file such as
  `fs.write: [./]`, then a shell's `> /dev/null`) gets one line under `tego run`'s summary: `/dev/null: refused, no
  fs.write entry covers it (N times); it holds no file: add /dev/null to fs.write so `> /dev/null` works`. A refusal made
  by an entry of the contract, such as a `deny_write`, gets no such line. Since a contract with an `fs:` section may write
  the standard data devices (the entry below), the line appears only where that grant did not apply: under a contract with
  no `fs:` section, or where the host's file at the name is not the device.
- Every contract with an `fs:` section may write `/dev/null`, `/dev/zero`, `/dev/full`, `/dev/random` and `/dev/urandom`
  without naming them, at every tier and with no preset. A rules file with no entry for `/dev/null` used to refuse a shell's `> /dev/null`
  and `2>/dev/null`, the first thing a beginner's script does. The grant is to the device itself, found by its major and
  minor numbers (1:3, 1:5, 1:7, 1:8, 1:9): another file at the same name, a link to another file, a node made with
  `mknod` somewhere else, or a regular file mounted at the name gets none (another one of the five devices mounted there is that device, and its own grant holds under every name). It is the right to write, truncate and
  use ioctl on those five files and nothing on a directory, so nothing can be created, removed or renamed in `/dev`.
  Nothing else under `/dev` is granted: `/dev/tty`, `/dev/ptmx`, the pseudo-terminals and `/dev/shm` still need an entry
  of your own. An entry of your own that names a device or a place over it (`fs.deny_write: [/dev/null]`, `fs.deny_read`,
  `fs.ask`, `fs.watch`) decides it instead, and the refusal names your entry. A record line for an open of one of these
  devices now says `allow` and the rule `builtin.standard_devices` where it said `refused` and `unmatched`, and the Rules
  in Force page lists the grant under Always on. Proved in a guest at tiers landlock, cgroup and bpflsm, where nodes that
  only look like the five devices were refused.
- `tego ask` with no run names a run it leaves out. A run that takes approvals but whose ask socket is gone (it closes
  as the run shuts down), or whose start record cannot be read, was passed over without a word, so a list that left it
  out read as the whole. A note on standard error now names it, or says the run ended while the list was made.
  Standard output, `--json` and the exit code are unchanged, and a run whose contract has no ask rule is still not
  mentioned.
- The dashboard reads big ledgers with less repeated work, and gives the same answers. The first text search in Logs
  builds each run's search text on several cores into a buffer sized first (23 MB allocated for 6 MB of text over 68,000
  lines, where it allocated 42 MB). Logs keeps the facet counts and groupings of a run with that run's version, and the
  program index behind the Process column, `prog:` and the Program facet in each run's own read state. Viewers who open
  the same heavy tab of a run together (Receipt, Least privilege, Unused) share one computation. The Rules page takes a
  live run's program folders from lines already decoded (3.3 ms where it took 18.3 ms, for a run of 55,000 lines), and
  reads the rules change journal through a memo that decodes only the lines added since its last read and checks the
  bytes it serves (about 5 ms where a 20,000-line journal took 122 ms). A run's model listeners share one search of the
  cgroup tree.
- `tego help` says what `tego dashboard` does on each system: it prints the link on Linux and opens the browser on a Mac.
- `tego receipt --check` returns `cannot-check` with exit 125 for a missing or unreadable record, instead of a mismatch
  with exit 1, unless a separate check failed.
- Record validation strict-decodes a present `run_start.contract_source` at every record minor, including older
  ledgers: null, case variants of its keys, wrong types, repeated members and unpaired surrogates inside that object
  are refused. A valid older source without learn history is still accepted.
- Every run writes record revision 43 from its first line, so a live block can come at any time after `run_start`. See
  Upgrading from v0.1.3.
- A pause that failed after the run was paused is read by one rule: `tego status`, `tego session list`, `tego stop` and
  the dashboard now all say the run is paused. `tego status`, the dashboard, the receipt and `tego ask` pair an ask
  with its answer by one rule: the first ask of an id opens the question.
- `stall_after` no longer counts Tego's own latency: while the forwarder holds a model request on its way out (its
  approval, route and credential decisions, its connect and TLS handshake), the run counts as held, as during an ask
  or a pause. A model that answers and then goes silent still stalls the run.
- The reason channel gives each session its own refusals and prints a note at least once. The Claude Code hook reports
  pending refusals at session start and states the whole run's scope in every note. The words say printed, not
  received: Tego cannot see whether the harness passed the note to the model.
- The Lima VM template (`examples/lima/tego.yaml`) shares no Mac folder with the VM. It used to mount the Mac home
  read-only and `/tmp/lima` writable. `docs/INSTALL.md` says how to share one folder on purpose and what an agent can
  then read. A VM made from the older template keeps its mounts until you edit it.
- `tego adopt --release` of an agent that was alone in a transient scope (started with `systemd-run --scope`, or
  launched from a desktop as an app scope) now moves it to a cgroup of its own, `tego-released-<run id>`, under the
  nearest ancestor that lets one be made. It used to leave the agent in the adoption's scope with its limits lifted.
- Rules in force and rule-hit counts follow what ran: an `exec.allow` entry with command words (`git status`) counts the
  allowed lines that name it, not every exec of its program.
- A person's own live command against a run launched with sudo says why it cannot. `tego lift`, `grant`, `restore`,
  `block`, the `tego mcp` switches and `tego route` need the run's folder, which is root's until the run ends. They now
  say the run was launched as root and to repeat the command as root (exit 1, `[root-run]`), instead of
  `permission denied [io]`. The dashboard says why it cannot show or change such a run live.
- The dashboard's Logs, Agents and Rules pages, the contract builder and the rule editor use plain words for what a
  change does, say which rule families a change moves and in which direction, and no longer offer Allow or Ask for a
  refused socket that a built-in refusal always refuses.
- The chain check's specification (`spec/record/v1/CHAIN.md` section 1a) describes a run directory whose record is split into segment files, `events.000000.jsonl`, `events.000001.jsonl` and so on, with no `events.jsonl`: a layout a later release writes. This release's chain check library, and the reader, verifier, state probe and follower beneath it, read such a record as one, and 23 new shared vectors hold the naming rules. `tego events` (the table, `--json`, `--cells`, `--last`, `--verify` and `--follow`), `drift`, `measure`, `status`, `learn`, `receipt <run>` and `receipt <run> --verify`, `session list` and `session show` read such a record exactly as the one file: one test runs each over the same record held as one file and as three segments and compares its output and exit status. `pause` and `resume`, `tego scan`'s check of a run's record, the guide's page check, the rule editor's lookup of a run's line and the restore of your own folder modes read it too, each with a test of its own; a name in a message that was `events.jsonl` reads `events.*.jsonl` for a split run. A split record with a segment missing, a segment that is not a regular file, a segment that does not end in a newline before the next, or both layouts side by side is damaged, and every one of these commands says so and points at `tego events <run> --verify` instead of printing the lines that are there. `tego pause` and `tego status` read the record the way every other command does, and refuse a symlinked `events.jsonl` or one that is a FIFO. `tego scan` reads exactly the file that passed its trust checks, as before, and for a split record exactly the segments it checked, naming no segment made since. `tego receipt` with no run named and the receipt's kept-copy check (`session show --check`) read it too, and so do the CI step and the experimental Rust verifier: a receipt of a split run is binding version 4, which binds the segment files joined in order and says how many there were, and builds that do not read version 4 answer it with exit 125 (a form they do not read), never a match; a receipt of a run kept in one file is written exactly as before (a test compares it against receipts made before the change). `tego events <run> --raw` prints a record's stored bytes exactly (a split record's files joined in order, nothing parsed, dropped or added) and refuses a record whose files' names break it. The CI step exports a split run's record with it as the one ordinary `run/events.jsonl` of the bundle, holds the export to the facts the run's own receipt binds (it fails collection when they differ), and makes the bundle's receipt from that file, so the manifest and the bundle's verifier are unchanged (the bundle of a run kept in one file is byte for byte what it was). The Rust verifier passes all the shared chain vectors, none skipped, and the differential test sends it to both sides. The dashboard reads such a record too: it lists the run, reads it by byte offset as one file, takes a segment a live run starts later as an append (the lines it has read stay, and only the new bytes are read), refuses to show or serve a line from a record that changed since the page was built, and offers its download as the joined record, one ordinary file that verifies. No release writes this layout, so no run you have is affected, and a run that is one file reads and verifies exactly as before (a test compares it against reports made before the change). This release's writer refuses a run directory that holds segment files rather than write into it, and `tego gc` says so of a run it cannot end.
- Loading Tego's programs on several threads is available as a setting, `bpf.load: parallel` in `/etc/tego/config.yaml`,
  and is not yet the default (`serial`, one program after another, as before). A run that finds none of its build's
  programs in the kernel (the first root-tier run of a boot, or one after `bpf.linger` has run out) spends most of its
  start in the kernel checking each program, about 6 seconds of a cold start in a two-CPU test guest. With `parallel`
  the build's maps are created first, on one thread, and the programs are then loaded on up to four threads, each over
  those same maps; runs of one build that start together take turns, the first loading and the others waiting, then
  adopting what it loaded. What is loaded, pinned and attached is meant to be the same, the links are attached in the
  same order, and a program that fails to load leaves nothing pinned and gives the first failing program's error every
  time. `tego doctor` says how each build in the kernel was loaded. Measured figures follow; until then this entry
  claims no saving, and the default stays serial until they show the gain, the equality and the memory use.
- The Linux installer says what it does in plain steps, the way the Windows installer does (public issue 62). A first
  install prints one opening line, what it installs and how much it downloads, one `OK` line for each step (this
  system can run Tego, the download, its checksums, where it was installed), `Tego is installed.` and `Next: tego
  start`. The words about signature tools, build provenance and service units, the addresses of the licence notices and
  the Quickstart, and the note about running Tego as another account are no longer on that screen: when the release's
  publisher was not checked it ends with one line pointing to the guide's section on checking who published a release,
  and `TEGO_VERBOSE=1` prints all of them, with the words of a tool that failed. A download shows a percent line on a
  terminal and nothing extra in a pipe or a file. A second run of the same version fetches only the release's list of
  checksums, hashes the installed `tego` and `tego-control` and, when both are the release's, says `Already up to date`
  and downloads nothing more; a changed or missing program is put right (`Already installed: repairing`), and when the
  list cannot be fetched it says it could not check and does not claim it is up to date. An older install says
  `Already installed: updating <old> to <new>`. When
  something stops the install it says `X` what happened and `Do this:` the one action, and it still ends with the same
  exit status. A retry is for what a retry can cure (a timeout, a lost connection, a server error), never for a missing
  release or a refused download. When this window does not find `tego` yet, the installer prints the one line that
  makes it work here. Every check the installer made is unchanged. The Mac setup's screen is unchanged.
- Behaviour change: the desktop notice for a held file says "write" or "read", as the dashboard does. It said "open".
- Behaviour change: the line the dashboard gives to start a run again now holds the options the run was started with, such as `--tier` or `--record`, but not `--status-file`. `tego run` records them in the run's first line (`start_options`). For an older record, add them yourself.
- Behaviour change: on a `tego watch` run, `tego block` now says "marked" on its first line (`<run>: marked live.block[...]`). It said "blocked", though a watched run refuses nothing.
- **A shell with no terminal no longer adds a refusal to the record.** A shell opens `/dev/tty` when it starts, to find its
  terminal. Where the rules allow that open and the session has no terminal, Tego now answers as Linux does (there is no
  such device) and writes no line; before, it refused the open and recorded it. Every command of a Pi run was such a case.
  An open the rules refuse is refused and recorded as before. You need to change nothing.
- Behaviour change: in Logs, `prog:<name>` also matches the refused starts of that program (`-prog:<name>` leaves them out too), and `-path:<file or folder>` is accepted.
- **A cancelled OpenAI-style stream no longer ends a run with a token or cost limit, where its request says what it can cost.** A stream the client cancelled or a broken connection cut, and a Responses answer that closed incomplete or failed without usage, is charged the length of its request in bytes as input and the maximum the request states as output (or the bytes of text, reasoning and tool arguments that arrived, where that is more), marked in the record as bounds (`input_bound`, `output_bound`), and the run goes on. Limit: a server that applies no maximum the request states may have generated more than it sent, hidden reasoning for one, and that part is not charged. A Responses answer that closes `response.incomplete` or `response.failed` with its usage is now counted by it. A request that states no maximum, or names content the server holds (an earlier response, an image, a server's tool), still ends the run as before (ADR 0037, amendment of 2026-12-24).
- Behaviour change: Block now on a run's page offers "Reads of" and "Changes to", as `tego block` does with `read` and `write`.
- The table of `tego events` and its `--cells` now say `no rule allows it` in the Rule column of a refusal that no entry of the contract named, where they printed `unmatched`. The record, `--json` and `--rule unmatched` are unchanged. A script that matched the word in the table or the cells of a refused line must match the new words, or read `--json`.
- **A `fs.deny_write` entry can name a place that is not there yet.** The run may not make it. Before, such an entry in your
  own rules file was an error, and one from a preset was only a warning. If a run of yours is meant to make a file that a
  preset's `fs.deny_write` names, take that entry out of your rules. Where the folder above the place is not there either,
  the run may not make that folder. Where a file lies in the place of that folder, the run may not change the file. One set
  of rules can hold 32 such names, and `tego rules check` tells you about an entry it cannot hold, and about one that is not
  there in a folder you are asked about, so you can see a name you typed wrong. Two kinds of rules that gave a warning are
  an error now, both with an entry from a preset that names a place not there: rules with `fs.assurance: kernel` at Basic
  protection, which cannot give what that setting asks for (take the setting or the entry out), and an entry that is a link
  to a folder the run makes and may write (take one of the two out). At Basic protection this is blocked for ordinary commands; not race-free at the no-root tier. The
  other levels require root.
- **`limits.repeats` now counts Gemini, Ollama and streamed Cohere tool calls.** A call is counted by its tool name and its arguments as the answer writes them, so an agent of these providers that repeats one call is stopped at the limit, where before it ran on (ADR 0037, amendment of 2026-12-24).
- **A URL in a relayed MCP server's command no longer refuses the server.** A word such as `https://host/app.js` or `--url=https://host/x.php` is no longer read as a script in the run's start folder. A `file://` URL is now read as the file it names, so a command whose `file://` script lies where the run writes is refused. A URL that may stand where an interpreter takes its script is still read as a path, since the interpreter opens it as one; that includes a URL after a file that comes right after an option (`node -r ./hook.js https://...`, also `python3 -u server.py https://...`), so write such a URL with `=` (ADR 0126, amendment of 2026-12-24).
- **A live block on a folder of programs reached through a link refuses the real folder too.** `tego block <run> exec /opt/link/` now also refuses the programs started by their path in the folder `/opt/link` leads to, and the answer names both, as for a path block. A run started by an older tego gets the value alone, and the writer names the folder left uncovered (ADR 0124, amendment of 2026-12-24).
- The record's check now refuses a `live.block[...]` rule, or a gap's `live_block`, in a ledger below record revision 21, which has neither. No released build wrote one (ADR 0124, amendment of 2026-12-24).
- `live_blocks` in `tego rules <run> --json` counts the live blocks in force now. It also counted blocks that had ended, were waiting, or only marked a watched run (ADR 0124, amendment of 2026-12-24).
- **Replacing saved rules is a change like any other.** `tego rules import` and `tego setup` list what the new rules allow more and less before they replace saved rules of the same name, with `--force` too, and an entry they cannot compare, because something it needs is not on this machine or the agent's folder is not known, is named. The old rules are kept as `<file>.bak`, and the replacement is in the change history: `tego rules undo` can give the old rules back once a session here has run that rules file. Before, the old text was gone and nothing was compared. Saved rules that cannot be read are no longer replaced (ADR 0156, amendment of 2026-12-24).
- **`tego rule` compares the rules before and after, and asks before a change that is not narrowing.** It prints the direction the dashboard gives the same change, lists what the next run may newly do, and writes after a yes, or with `--yes`. Before, the direction came from the old run's line, so a change that allowed more could be called "narrows" when the rules had been closed since that run. A script that widens rules this way must add `--yes` (ADR 0156, amendment of 2026-12-24).
- **An edit of a list that two keys share is refused.** When a rules file takes one list for two keys with a YAML anchor and alias, `tego rule` and the dashboard's forms changed both keys and named one. They now refuse the edit, name both lines and say to write the list out in both places; `tego rules edit` is unchanged (ADR 0156, amendment of 2026-12-24).
- An empty `exec: {}` section keeps its meaning over `extends` (ADR 0203). When one file of the chain writes it and another adds a `deny` or `ask` list, the merged contract refuses every program that no file allows, as `allow: []` does; before, the list alone decided. A contract that relied on that writes the programs it needs under `exec.allow`, or takes the empty section out. The contract hash of such a chain changes, so its kept "always" answers are asked again once. Every other contract keeps its hash. A section that holds only other keys (`assurance`, `anonymous`) beside another file's `deny` or `ask` list means what it meant, and Load now says so in one warning at its line.
- Behaviour change: a refusal is no longer told to the agent twice when the run was paused, or the computer slept, just after Tego's hook wrote the note. A hook that was stopped before it finished still leaves its note to the next one, which may tell it twice.
- `tego setup` for Claude Code ends with one line on its first question, "Trust this folder?": choose Yes with the arrow keys, since "No, exit" may be selected and Enter there ends it.
- `tego setup` signs Codex in with a ChatGPT plan (Plus, Pro, Business): it runs `codex login` before the first run, or, where there is no browser (over SSH), the sign-in with a code that you type on another device, and writes rules that use the login. The login is kept in `~/.local/share/tego/codex-chatgpt`: only your account can open it, and every other agent under Tego is refused it. `tego uninstall` removes it. When a sign-in leaves no login, the guide offers the other way too: a browser on the computer you connect from, or a code. `examples/agents/codex-chatgpt.yaml` and the demo kit's rules turn Codex's own sandbox off on the command line, so they work with this login as it is. **Behaviour change:** with an OpenAI API key, the guide no longer asks for the key: Codex asks on its own first screen, since its full-screen program reads no key from a variable. Rules that an earlier `tego setup` wrote for the full-screen Codex could not start it: run `tego setup` again. `codex exec` still gets a saved `CODEX_API_KEY`.
- The start of `tego run` in a terminal prints in full what you must know to be safe: a refusal or a limit of the rules that does not hold in this run, a socket that lets the agent out of the run, and a write entry that can replace `tego` itself. Before, these were only counted. All other notes are one line with their count, where there could be up to three such lines. `-v`, piped output, `tego rules check` and the record hold every note, as before.
- A rules change that touches an MCP server's tools, the web requests of `net.http` or the names and record types of `net.dns` now says whether the next run may do more or less, and names what: "Call the tool delete_repo of the server github". Before, Tego said it could not tell. Another server, another DNS mode and other changes of those sections still say so.
- The dashboard's preview and `tego rules edit` name what a change takes away, not only what it newly allows.
- An undo that only takes away a tool, a web request or a name asks nothing, like the undo of any other change that only added something.
- Removing the last program from `exec.allow` is no longer called a widening of the program arguments, and a `fs.deny_read` or `fs.deny_write` entry at a place that Tego refuses anyway is no longer "cannot tell".
- Behaviour change: the built-in `.env` protection no longer refuses named templates. `.env.<name>.example`, `.sample`, `.template` and `.dist` are read like `.env.example`, so an application that loads `.env.lambda.example` starts. Every other `.env.<name>` stays refused. If you keep a secret under a template's name, add it to `fs.deny_read`.
- Behaviour change: on a `models:` entry with `provider: anthropic` whose host is not Anthropic's own, a `POST /messages` is now read as `/v1/messages`, so its tokens are counted against your limits. Before, its spend was unknown and a run with a token limit ended there. The path sent upstream and the path `net.http` matches are still the client's own. The Vercel AI SDK's Anthropic provider writes this path; give it `baseURL: process.env.ANTHROPIC_BASE_URL + '/v1'`.
- The model routes page now gives, per client, the setting that makes a streamed OpenAI Chat Completions answer carry token counts (`openai` SDK, AutoGen, LangChain, LangGraph, OpenAI Agents SDK in chat mode, LlamaIndex), and what a run with a token or cost limit does without it. The agents README no longer calls `ChatOpenAI`'s default unverified: with a custom base URL it does not ask.
- The contracts page says in one place what `fs.deny_write` and `fs.deny_read` cannot do without root, and that a `net.listen` entry takes port 0. `tego events --help` now says that `--last` is the named run's last refusal, gap or limit, not the newest run.
- `tego rules import`, `tego rules edit` and `tego rules create --force` over a rules file that is there are now refused from inside a run (`[governed]`), as `tego rule` refuses a widening there.
- A published installer now knows which release it belongs to. With no `TEGO_VERSION` it installs the newer of that release and the latest one, and its own release when GitHub does not name the latest, so the install line of a release candidate needs no version in front of `sh`. On a Mac and on Windows the latest release is now read from the releases page, not from GitHub's API, so a shared network's hourly limit no longer stops an install (ADR 0204).
- **Behaviour change:** the closing line of `tego run`, the receipt's first line and the dashboard's verdict no longer count a refused address lookup among the things the agent tried. They say it beside them, for example `refused 1 (no rule allows it 1) and 12 address lookups that sent nothing`. This holds for records you already have. The list of refusals, the counts by rule and every total in `--json` stay as they were.
- **Behaviour change:** a refused address now says when it is not one Tego knows for the names your rules allow on that port: `it is an address Tego's own lookups of api.example.com did not return`. The agent reads this in its reason, and the receipt adds what to do: run it again, or allow the service's address range when its answers keep changing. The record's line has it in `what`.
- On a first install at a terminal the installer now ends with `Set up your first agent now?`, and a yes runs `tego setup`. It is not asked with `TEGO_YES=1` (`-Yes`) or where `CI` is set. A job that has a terminal but no person and no `CI`, such as `docker run -t`, needs `TEGO_YES=1` (ADR 0142).
- The installer and the guide now throw away what was typed before a question was on the screen, so an Enter pressed during a download answers nothing.
- On Windows, a release you did not name is no longer put over a newer Tego without a question, with No as the default, as on Linux and on a Mac.
- **Behaviour change:** `tego block`, Block now and Never allow now take back a request to delete, rename or make a file that is waiting for your answer, as they already did for a file being read. It leaves Approvals, the agent is refused at once and the record names your block's rule. Before, the request stayed there and was refused only after you answered it.
- **Behaviour change:** taking a folder out of `fs.ask` now reads as allowing less when the folder holds files Tego protects, such as `.vscode` or `.bashrc`. Before, the dashboard and `tego rules edit` said the change allowed writes of those files, which nothing allowed. Taking a folder out of `fs.write` names what really opens for those files: a change of their mode, owner or attributes, which a run refuses only inside such a folder. A protected file such as `.env` is no longer said to become readable when its own refusal stays (ADR 0156).
- **Behaviour change:** taking an address out of `net.allow` that the `url` of an MCP server still admits now reads as allowing less: the agent loses UDP to it and keeps TCP. Before, it was said to allow a new destination.
- **Behaviour change:** with `fs.reads: direct`, a write entry added around a refused file now says that the file can be read at Basic protection. Before, this change was said to allow less.
- **Behaviour change:** from inside a run `tego rule` now writes nothing, also when the change would only refuse more. Before, such a change was written into any rules file, another agent's included. Run the same command from a terminal outside every run; `--dry-run` still previews from inside, and `tego block` refuses something in the running run.
- On Windows, `tego uninstall` says where your projects are before it asks to delete them with Tego's Linux, and the
  Windows page says how to bring the work back and why its `.git` folder stays behind.
- On a Mac, the installer names the start-up file before it adds the line that puts `~/.local/bin` on your `PATH`, and asks for that line by itself when only the line is missing. The file gets a backup; a file that cannot be written, or a link out of your home, is left alone and the line is shown.
- A start-up file counts as already adding `~/.local/bin` only when a line in it sets the `PATH`, not when it merely names the folder, as an alias does.
- **Behaviour change:** a program that deletes a file in an `fs.ask` folder to write it anew, or moves it aside first, now asks
  once and not twice. The question says so: `A yes also lets this program write the file anew: git and other tools replace a
  file by deleting it first.` The yes covers one write of that exact name by the same process, and the record shows both
  steps under that question. An answer given with `--always` covers the write each time. A program that writes a temporary
  file and renames it over the old one still asks twice: when nobody answers the second question, the old file is still
  there (ADR 0047).
- Behaviour change: on Windows, a dashboard port outside 8484 to 8499 is opened only after you say yes to it; without a console window it is not opened. `tego dashboard --stop` now says to use an administrator window when the connection was started from one, `tego uninstall` leaves the dashboard open until you have said yes, and the connection's log stays under 1 MiB.
- On Windows, `tego uninstall` and the install guide now give a `robocopy` line that copies a project out of Tego's Linux without its `.git` folder, shortcuts and `desktop.ini`, in place of opening the folder in File Explorer.
- The page about `tego setup` (`docs/user/setup.md`) now follows the guide's questions in order, with what to choose and what to do when it stops. The checklist, the JSON form, SSH logins, service accounts and WSL moved, unchanged in substance, to `docs/user/setup-details.md`.
- Behaviour change: the first `tego claude` (`codex`, `pi`) in a folder shows one screen, taken from the rules themselves:
  what the agent may change, what it never reads, which hosts it reaches and where its login is. Enter starts it, `c`
  changes the project, the rules, the login or the agent, and nothing is written before Enter. Without a terminal,
  `TEGO_YES=1` takes the same rules and says so; it installs nothing and signs nobody in.
- Behaviour change: `tego setup` ends in the same screen and no longer asks for what it finds: one agent that is
  installed and signed in, the project you are in, and Base development rules. Every earlier question is behind `c`. A
  new login is saved without asking; `TEGO_SAVE_LOGIN=0` leaves it unsaved, except Codex's, which is a file
  Codex itself needs. A script that types answers into `tego setup` needs the new order: agent, project, then Enter at
  the screen.
- The install page is now one short page with a section for Linux, macOS, Windows and NixOS. The requirements, every
  stop and its repair, the settings, the test evidence, updating, removing, containers and service accounts are on the
  pages under `docs/install/`.
- `tego session list` shows the running sessions and the newest 20 others, says how many older ones it leaves out, and
  lists all of them with `--all`. It answers in the same short time however many sessions there are: of a session it does
  not show it reads the first and the last line of the record. `tego update` and `tego uninstall` ask the same way whether
  a session is running. `tego session list --json` still lists every session.
- The Base development rules that `tego setup` writes now let the agent reach the package registry your project uses:
  the npm registry for a `package.json` (and Yarn's for a `yarn.lock`), PyPI, crates.io, RubyGems or the Go module
  proxy. Tego looks only at which files are there, never at what they say, and the rules file names the file behind each
  host. `--allow-host @yarn` is a new host group.
- Behaviour change: `tego` alone, typed at a terminal, prints a short page of what you can type here and exits 0: your
  installed agents by name, the dashboard and the help. It asks nothing and writes nothing. Without a terminal it is
  still the usage error, exit 2.
- The Linux installer's last line names the agent you have: `tego claude`, `tego codex` or `tego pi`, to type in your
  project's folder. With none of them it stays `tego setup`.
- On a Mac, `tego claude`, `tego codex`, `tego pi`, `tego allow` and `tego` alone start in the project you set up last,
  as `tego shell` does, in place of the home of Tego's VM. The first screen, the page `tego` prints and the installer's
  end say that `tego setup` copies a folder of your Mac in, and the line for the next time is one you can type on the Mac
  or in Windows. In `tego shell` the folder you are in is taken without a question.
- `tego claude`, `tego codex` and `tego pi` at a terminal ask for the login when the saved rules need one and none is on
  this computer: the start screen of those rules comes first, and Enter signs you in. Before, the agent started and its
  own sign-in was refused inside the run. An agent whose model runs elsewhere, and a start without a terminal, are asked
  nothing. The end of a run that refused Claude Code's or Pi's sign-in now says how to sign in before the next one, as it
  does for Codex.
- A command that Tego does not know is answered with the one you probably meant: `tego claud` names `tego claude`,
  `tego install` names `tego setup`, a program on your PATH is pointed to `tego setup`, and the name of your saved rules
  to `tego run <name>`.
- The example price table (`examples/prices.example.yaml`) has Claude Fable 5.2, Opus 5.6 and Sonnet 5.6, with the prices of
  2026-12-25. Without its row a model is charged at the table's dearest rates, so a budget in dollars ended a run of one of
  them too early. If you installed the table, copy the new one to `~/.tego/prices.yaml`.
- The first screen says exactly what the rules close: "Never reads your saved logins and keys, and this project's .env files",
  in place of "your keys, passwords and .env files". One line more says when Tego could not look through all of the
  project, or when something the rules allow leaves one of those places readable.
- The rules that `tego claude`, `tego codex` and `tego pi` make for a project now let the agent start its own servers on this
  computer, such as `npm run dev`, and connect to them. The start screen says so in the row Reaches. Rules made before do not
  change: add `own_servers: true` under `net:` with `tego rules edit <name>`.
- `tego setup`, and Agent under `c` on the start screen, ask an agent for its version outside the project's folder, and an
  agent's installer runs there too. The Node.js that an agent is started with is looked at as the agent's program is.
- `tego rules edit` with neither `EDITOR` nor `VISUAL` set opens the rules in `nano`, which says on its screen how to save
  and leave, and in `vi` when there is no `nano`.
- The line at a run's start about notes on its rules names the command that shows them (`tego rules check shop`). It said
  `run with -v`, which does nothing for a run started as `tego claude`.
- When a run's rules refused a package registry or GitHub, the last line says that it was an address of theirs, and names
  only the registries the project's files called for when the run began.
- The front page and [each step by hand](https://github.com/Attention-Span-AI/Tego/blob/main/docs/QUICKSTART.md) are
  written anew and are half as long: install, type `tego claude`, read the receipt. The page about `tego rules learn` begins
  with how to use it. The user guide says in plain words what has not been tried on a real system.
- **Setting up the same agent again asks one question less.** When the rules `tego setup` would write are the ones saved
  under that name already, it uses them and no longer asks whether to overwrite them.
- **Rules with no `net:` section no longer reach every host.** Such a run reaches its name lookups, Tego's own local
  addresses and the hosts its `models:` entries name. Everything else is refused, services on this computer and ports of
  its own included. What to do: name each host (`net: {allow: ["api.example.com:443"]}`), or write `net: {mode: open}`
  to reach every destination as before. `tego rules check` and the start of a run say so in one line. Rules that have a
  `net:` section work as before, and a run that only records (`--observe`) refuses nothing.
- **Variables that look like keys stay out of the agent.** Where the rules have no `env.pass` list, the agent no longer
  gets a variable whose name ends in `_TOKEN`, `_SECRET`, `_KEY`, `_PASSWORD` and the like, or whose value is a known
  token, a private key or a URL with a password. What to do: name each one the agent needs in the new list `env.keep`
  (`env: {keep: [GITHUB_TOKEN]}`), its own sign-in such as `ANTHROPIC_API_KEY` included; the rules `tego setup` writes
  do this for Claude Code, Codex and Pi. `tego rules check` and the start of a run name what they leave out, never the
  values. Rules with an `env.pass` list are unchanged, but for Tego's own `TEGO_*` variables: a run sets those itself.
- **A host you allow keeps the addresses it had.** An allowed name admits each address of its earlier answers for five
  minutes more. A program that had looked the name up a little earlier, or kept a connection pool, was refused now and
  then.
- **More of the files that run code later are closed to an agent.** Inside a folder it may write, an agent is now also
  refused changes to `.pi/`, `.agents/` and `AGENTS.override.md` (skills, extensions and instructions that Pi or Codex
  load at their next start), to your systemd user units, to `~/.config/environment.d`, and to more of the files git
  reads for its settings, in a repository inside another one too. One of these places that is not there yet cannot be
  made. At Basic all of this is best effort, as it was for the places before. What to do: rules for an agent that is
  meant to edit one name it in `fs.write`, for example `fs.write: ["./.agents/"]`.
- **A change of mode, owner or attributes of such a place is refused at Basic too**, as a write of it is. A tool that
  runs `chmod` on `.bashrc` in a run gets "Permission denied". The record lists such changes elsewhere, and allows them.
- **An agent cannot read Pi's saved logins** (`~/.pi/agent/auth.json` and `~/.pi/agent/mcp-auth.json`). A Pi run that
  relied on `/login` needs its key in `env.keep` or `env.pass`, as the rules of `tego setup` have it.
- **Ports 8484 to 8499 of this computer are kept for Tego's dashboards.** A run cannot connect to them or listen on
  them, also where its rules name one. It was port 8484 and the one you had set.
- **`bpf(2)` answers "Operation not permitted" inside every run, at Basic too.** A program of a run also cannot ask a
  process outside the run to trace it. A debugger inside the run works as before.
- **On NixOS, and on Ubuntu 25.10 and later, allowing one core tool allows that tool only.** There `ls`, `cat`, `rm` and
  the others are one program file with many names. Tego now decides a start by the name the tool runs under:
  `exec.allow: [ls]` starts `ls` and refuses `rm`, and `exec.deny: [rm]` refuses `rm` and leaves the others running, as
  on Debian. What to do on NixOS: list each core tool your agent starts. The end of a run names the ones it refused, and
  `tego rules learn` proposes them. What to do on Ubuntu: only a script that starts with `#!/usr/bin/env` and whose own
  name ends like a core tool's (`install.sh`, `vitest`) needs a change, and only where the rules list programs: start it
  through its interpreter (`bash install.sh`). The rules of `tego setup` list no programs.
- **A check that cannot look everywhere stops and says where.** When a search for `.env` files or for protected places
  ran out of time, met a folder your account cannot open, or got an error from the disk, `tego rules check` and `tego
  run` went on with fewer built-in refusals. Now they stop, name the place and give the fix, such as `chmod u+rx
  <folder>`. The same folder gives the same answer on a busy computer and on a quiet one.
- **`package:<name>` in `exec.allow` needs a program of that name on the run's `PATH`.** Without one the entry allowed
  nothing, and nothing said so. It is an error now, and a warning while you import or edit rules.
- **A tool server that Tego relays starts the way the run began.** This is about MCP entries with `command:` and
  `tools:`. The server gets the environment and the folder the run started with, and the program file its command led to
  at that moment. A variable or a folder that the agent's own settings give one server does not reach it any more: name
  the variable in `env.pass` or `env.set`, and write paths from the project's folder. A server whose program or script
  lies where the agent may write is refused before the run starts.
- **Only the relay starts such a server.** Another version of it, or its script started another way, is refused. In such
  a run no process may attach to another, so a debugger (`gdb`, `strace`) needs a run of its own.
- **Token and cost limits count more models.** `limits.tokens` and `limits.cost_usd` now read the answers of Gemini,
  Amazon Bedrock, Ollama, Cohere, Azure OpenAI and Mistral, named by the `provider` of the `models:` entry, and OpenAI-,
  Anthropic- and Gemini-style answers under any path, such as Groq's and OpenRouter's. A run with a limit used to end at
  the first such answer. It now goes on up to its limit. Tested with samples, not yet with real clients.
- **`limits.repeats` stops an OpenAI-style agent that repeats one call**, Codex among them. Such calls were not counted
  before.
- Cached prompt tokens in answers from DeepSeek and Moonshot (Kimi) are counted as cache reads. They were counted as
  input.
- A streamed answer whose client leaves at its closing line counts as whole. A run with a limit could end there after
  its last answer.
- **`tego rules edit` says what your edit did:** what the next run may newly do, which part of the file is gone, and
  which changes Tego does not compare. When a copy of the file in the project says something else, it says which of the
  two a run reads.
- **New rules hold a runaway agent.** Rules from `tego setup` and the dashboard now carry `limits:` with 4,096 processes
  and three quarters of the computer's memory. Rules you have are not changed; `tego rules check` mentions it when they
  have neither limit.
- `tego rules check` lists the ports a run may listen on.
- `tego rules learn` writes a program by its name (`git`) where that name leads to the file the run started, and by its
  path only where it does not.
- "Allow next time" for one command that the rules refused (`kubectl set resources`) adds that command and no other.
- A `TMPDIR` that your rules place inside a folder the agent may write is made for the run when it is missing.
- **"No rule allows it".** The agent, the end of a run and the dashboard say this about a refusal that no rule names.
  They said `rule unmatched`, and people looked for a rule of that name. The record, `--json` and the search still say
  `unmatched`.
- **One refused program is one refusal.** A command that is looked for in `/usr/bin` and then in `/bin` was counted
  twice. The record keeps both lines.
- **Making a folder that is there already is not refused.** It answers "File exists", as it does without Tego. `mkdir
  -p` and Node stopped at such a folder.
- A file that is not there is no longer called a secret read: a plain `curl` was reported for looking for its settings.
- The end of a long run comes sooner, because Tego reads the record while the run goes on. The lines count the files of
  the project apart from the agent's own and temporary ones.
- **`tego uninstall` removes the sample project that Tego made when you never changed it.** One with anything of yours
  in it stays.
- **Licence: AGPL-3.0-only.** From this release Tego is under the GNU Affero General Public License, version 3 only. The
  kernel programs under `bpf/` stay GPL-2.0-only or BSD-2-Clause, as you choose. The releases up to v0.2.0-rc.7
  were published under Apache-2.0, and copies of them keep that licence. `tego licenses` prints the texts.
- **A folder in `fs.write` that is reached through a link may need its own name.** When the link is in a folder an
  agent may write (under these rules, or under the rules of another project around it), and it leads out of what the
  rules let the agent write, the rules are refused: name the folder the link leads to. Where it leads to a place
  another entry covers, the entry is left out: to let the agent write something the rules hold back there, such as
  `.vscode/`, name that place itself. What is in the project's `.tego/` folder is granted only as it is there, never
  through a link. An `exec.allow` entry that such a link leads to a place the rules hide is refused too, as is a
  socket in `net.allow` reached that way, and `tego rules check` warns of a `deny_read` or `deny_write` entry that
  goes through one. `tego setup` leaves a `node_modules`, `target` or `.venv` that is a link out of the rules.
- **An agent whose project folder is reached through a link may ask once more.** When agents under other rules may write
  where that link is, `tego claude` there shows its first screen again and says which link it is. Your answer is kept. A
  scheduled `tego run NAME` stops until then, and says what helps.
- The test project of `tego setup` tries to send its made-up secret to `192.0.2.1`, an address kept for examples where no
  computer answers. It used a port of your own computer, which an agent may use for servers of its own now, so Tego refused
  only the read and not the sending.
- `tego session pause`, `resume` and `stop` given a session's name answer with that name (`shop-7f3a: stopped`), not with
  the run id. Given a run id they answer as before.
- A run's start line in a terminal names the rules file and no longer adds `(setup name from file comment: ...)`.
- A plain program or script started at a terminal is no longer told `Saved sign-ins not passed to this run`; `-v`, piped
  output and runs of an agent Tego knows still print the line. A saved sign-in is passed to the same runs as before.

### Fixed

- The dashboard's Receipt tab left out the limits the receipt itself states (public issue 163): that the user who
  started the run can rewrite the record and its receipt together, that lines are not synced to disk during the run,
  that the JSON carries no signature, and, for a watched run, that the record is all there is. "What this receipt can
  vouch for" now lists them, in the words of the receipt's own `binding.limits`, which come from one list.
- The dashboard's run page opened with "No secret read or unexpected send recorded" and a check mark on a run in
  which Tego had refused a connection (public issue 162), and its Receipt tab read "1 connection to 1 place" for the
  attempt that was refused. The first line now names every kind of refusal in one form, "Protected: 1 connection
  refused" (with several kinds, "Protected: 1 secret read, 1 connection and 1 program start refused"), and the Receipt's
  Connections line, in the dashboard and in `tego session show`, tells the connections that were made from the attempts
  that were refused: "1 connection attempt to 1 place, refused." A run that refused nothing keeps its words.
- At tier landlock, listing a `deny_read` folder, or a folder beneath one, was recorded as a refusal though the listing
  went through (public issue 161): the kernel lets the names inside a `deny_read` folder be listed at this tier and
  refuses only its files' contents. The run's refused count, the receipt, `tego session show` and the dashboard counted
  each such listing as a refusal: a test program that listed such a folder and read two of its files ended with "refused
  12" where 3 actions were refused. Such a listing is now recorded `allow`, with the note `(directory: names visible,
  contents refused)`, counted as no refusal and, since it reads no file's contents, as no read of a sensitive file in
  the receipt, the dashboard (its compare page included) and `tego learn`; every read of a file there is still refused
  and recorded as before. A contract with a read rule in `gate:` now has the listing scored, and refused when the rule's
  score says so. Runs that hold their reads or their opens for a read gate, and the root tiers where the decision plane
  decides, refuse the listing itself and record it refused, as before. The tier table in [TIERS.md](TIERS.md) now says
  which tier shows the names.
- In print mode (`claude -p`), a note from Tego at the end of the turn could take the place of the task's answer
  (public issue 147): Claude Code adds a turn for it, and a print-mode run prints its last message. With a real Claude
  Code this happened in one run of two, for a refusal the agent had not asked for. A print-mode run now gets Tego's
  notes after its tool calls and at its start, and none at the end of the turn; the record holds every refusal as
  before.
- A real Claude Code was refused five actions of its own housekeeping on every run, before it did anything it was asked
  for (public issue 146): it keeps the lock files of its installed version under `~/.local/state`, where an agent may
  not write, and every receipt of a healthy run opened with "Refused 5 actions". `tego init --agent claude-code` and
  the agent `tego setup` makes now set `XDG_STATE_HOME` to a folder inside Claude Code's own folder in the project
  (`./.tego/claude/xdg-state`), and the example contracts do the same; a run that touches nothing forbidden then
  refuses nothing. An agent file written by an earlier Tego keeps working and keeps the refusals: add the line
  `XDG_STATE_HOME: "${TEGO_PROJECT_DIR}/.tego/claude/xdg-state"` under `env.set`, or make the agent again.
- The receipt's "Sensitive files read", the dashboard's verdict and `tego learn`'s leak rule counted a path-only open
  (`O_PATH`: a program stats a file or resolves a name, and can read nothing) as a read (public issue 145). With a real
  Claude Code every receipt listed `~/.claude/.credentials.json` as read and allowed, though the rules deny that read
  and none went through. A path-only open is now no read in all three.
- On Windows, `tego uninstall` said it had removed everything and left `%LocalAppData%\Tego` behind, with `tego.exe` and five small
  files, and it dropped the `;` that ended your user command path (public issue 141). It now deletes the whole folder before it
  says so, checks that the folder is gone, and says what is left, and what to do, when it cannot; the command path comes back
  exactly as it was when you changed nothing else after installing. A second run of the install line no longer asks again to add
  the command when it is already there, and an install over what an older uninstall left cleans those files first. If you
  removed Tego with v0.2.0-rc.4 or earlier and the folder is still there, the install guide has one line that deletes it.
- The demonstration counted three refusals on AlmaLinux 9 and Amazon Linux 2023 (two on Fedora) where the guide said one
  (public issue 123). The demonstration's shell is bash there, which opens `/dev/tty` when it starts and, built with AFS
  support as the Red Hat family builds it, opens the file of a refused redirect a second time. The demonstration's rules
  now allow `/dev/tty` (it holds no file) and its refused write runs with noclobber set, so the shell makes one attempt:
  one write allowed, one refused, on every distribution. The refusal is still counted; nothing is hidden.
- A run started from a shell outside your user manager's cgroup (every ssh session's shell) did not print the terminal's
  start and end lines, the `next:` hints or the width fitting, and printed the note about the folders a `deny_read` lists
  at launch before every run. Its output was wrapped twice, which hid the terminal from every check. In a terminal that
  note is gone (the receipt's Coverage and `tego doctor --verbose` keep its fact); `-v` and a pipe print it as before.
- Reading a record written by a newer Tego said "corrupt line 1 ... unsupported revision 43 [ledger-corrupt]", and
  `tego events --verify` said the record does not verify (public issue 124). The record is whole. Every command that reads
  a record now says that a newer Tego wrote it, names both builds and the revisions, says it is not damaged and gives
  the line that updates Tego, with the code `[newer-record]` and exit status 125 (not 1, which says a record does not check out).
- The last row of the guide's Next steps ran into its command ("Supervise an agent of your owntego start").
- The demonstration labels its expected refusal, so the shell's "Permission denied" no longer reads as a failure.

- `tego uninstall` left your services running and said "Tego is removed" (public issue 127). Answering Enter at every question
  kept your `tego-agent@NAME` and `tego-gc` units and still removed the `tego` they run, so after a reboot the service sat in
  "activating auto-restart" for ever. Tego is now removed with the services, or the services stay with the two programs they run: a
  unit is never left to start a program that is gone, and a unit of your own in `~/.config/systemd/user` that runs `tego` keeps
  the programs too. The last screen says "Tego is not fully removed" and lists what remains whenever anything of Tego still
  starts or runs, with the one command that finishes the removal (`tego uninstall --stop-agents`); it says whether linger is
  still on and names `sudo loginctl disable-linger` (only `tego uninstall --everything` turns it back off, and only when it
  was off when Tego was installed). Install guide: "What remains after removal".
- `tego uninstall` removed your saved sign-ins (`~/.config/tego/agent.env`) while a service of yours that logs in with them stayed
  (public issue 62). They now stay with that service, and the last screen says so; `tego uninstall --stop-agents` removes both.
- Deleting the two programs by hand left your `tego-agent@` service and `tego-gc` job failing, or restarting, for ever after the
  next reboot (public issue 62). The example units, and the daily clean-up timer `tego setup` makes, now start only while
  `~/.local/bin/tego` exists: with the program gone systemd skips them quietly and nothing is marked failed. Copy the example
  units again to give an existing copy the line.
- Installing Tego again over records you kept now says so in one line ("Found the records of 3 earlier runs and your saved contracts: kept,
  and used again"), and the installer leaves a small note beside the programs naming the folders and the start-up file copy it
  made, which Tego adds to its own list the first time it runs (public issue 62).
- `tego uninstall` removed `tego-gc.service` and left `tego-gc.timer` enabled (public issue 128). A service and its timer are
  now listed, asked about and removed together, also when the timer is one you wrote yourself (the same name, or a `Unit=`
  line that names the service), and the timer's own stamp file goes with it.
- Removing Tego's line from `~/.bashrc` left the file changed (public issue 129). Exactly what Tego added is removed now: the
  line and the blank line before it (only while that blank line is still directly before it), every other byte and the
  file's permission bits stay, and a file that held only Tego's lines is removed. The copy Tego keeps beside it is named once,
  and `tego uninstall` offers to delete the copies Tego made earlier (`<file>.tego-backup`) with your records. If your
  `~/.bashrc` is owner-only (mode 600) because a release candidate made it so, `tego setup` and `tego uninstall` say that they
  left the mode as they found it and that `chmod 644 ~/.bashrc` is the usual setting.
- After the dashboard was killed (by `kill -9`, or by the kernel when memory ran out), `tego dashboard` stopped working
  (public issue 130). The unit stayed in the failed state and `tego dashboard` exited 125 until you ran
  `systemctl --user reset-failed tego-dashboard`, while `tego doctor` said nothing. `tego dashboard` now clears a failed unit
  of its own name before it starts, and so does the daily clean-up timer's start; `tego doctor` warns about a failed
  dashboard unit with the one command (`tego dashboard`); and `tego dashboard --stop` stops the dashboard on Linux too.
- A root-tier run made `tego status --all` and `tego session list` fail (public issue 131). While a root-tier run (`sudo "$(command -v tego)" run`) is going,
  or after a power cut in the middle of one, its run folder in your records is root's, and `tego status --all`,
  `tego session list`, `tego events`, `tego receipt` and `tego session show` ended with exit 125 and "belongs to uid 0" and
  no next step. A listing now shows that run as "root's run" with the command that reads it (`sudo "$(command -v tego)" session show RUN`),
  lists the others and exits as they say (`--json` carries it under `root_runs`); a command that names that run exits 125
  with `[root-run]` and the same sentence, which also names `sudo "$(command -v tego)" gc`, the command that ends a run lost in a power cut and
  hands its folder back to you. A folder that is not yours is still never read or written by your own `tego`.
- `tego setup` asked you to paste the Claude Code token without saying why on a machine with no `script` command (public issue
  134). It now says in one clause that Tego reads the token through `script`, which the machine does not have.
- Your own Claude Code (or another agent) asked you to log in every time after Tego was installed or removed (public
  issue 121). In the release candidates, saying yes to "Save the login for later sessions?" in `tego start` also added a
  line to `~/.bashrc` that loaded the saved login into every new terminal. Programs you started yourself, Claude Code
  among them, then used that saved token instead of their own login, and removing `tego` by hand left the line and the
  file behind. `tego setup` now writes the login only to `~/.config/tego/agent.env`, which `tego run` reads itself, and
  touches no start-up file. If you used a release candidate, run `tego setup`: it removes the old line, keeps a copy of
  `~/.bashrc` beside it (`~/.bashrc.tego-backup`) and says so. Without Tego, run
  `sed -i.tego-backup --follow-symlinks '/# added by tego start$/d' ~/.bashrc` and `rm -f ~/.config/tego/agent.env`.
  Then open a new terminal, because terminals that are already open keep the variable. `tego run` and `tego doctor`
  say so in one line while the old line is there, and `tego uninstall` removes it as before.
- The Windows installer's administrator step (public issue 62). The helper that enables or updates WSL is passed whole to the elevated PowerShell in `-EncodedCommand` (about 1,850 characters, kept under 2,000), and its result is the exit code (0 done, 10 done and a restart is needed, 20 the WSL step failed, 21 the helper failed). A release name, from `TEGO_VERSION` or read from the network, must be `v`, three numbers and an optional pre-release part of letters, digits, dots and hyphens (no `+build`) before it goes into a URL, a file name or the line printed for after a restart. The Windows sign-in is sent only to the proxy from the Windows settings, never to one named in `HTTPS_PROXY` or `HTTP_PROXY`; a 407 from that one says how to give your own credentials.
- The Windows installer's three faults from its first Windows walk (public issue 62). In Constrained Language Mode it prints its one line and returns exit status 3 with no PowerShell error after it: the stop now comes before anything the mode refuses, and the error handler makes no method call. Every path that prints a command instead of asking (WSL missing, set up or repair, convert from WSL 1, stop running Tego, removal) now returns status 2, not 0. A Tego Linux on WSL 1 is noticed: its version is read from the `wsl --list --verbose` row (the last number, any language) and, if that cannot be read, from the registry's `Flags` (bit 8 is WSL 2: 15 and 7 were seen on a Windows 11 guest, while its `Version` value stayed 2); when they differ the command wins. The administrator note is one line. Tested by Linux stand-ins and a syntax-tree check of the early path; the mode itself and the real registry were not entered on Linux.
- The Windows installer meets more of the machines people have, and says what it cannot do (public issue 62). It reads `wsl.exe`'s output as bytes and decodes it (UTF-16 or UTF-8), so a non-English Windows no longer shows garbled text, and it decides from exit codes, the registry and digits, never from the words of a message; it quotes a profile path with spaces or non-ASCII letters. It stops first, with one line and nothing changed, on S mode, Constrained Language Mode, a Windows build below 19044 (it names the build) and too little disk on the install drive or the drive for temporary files. The native architecture comes from the registry, so an x64 PowerShell on an ARM64 PC gets the ARM64 files. Tested by the Linux stand-ins (a fake `wsl.exe` that writes UTF-16 and UTF-8, and mocks for the registry reads); the registry and S-mode reads were not yet run on a Windows PC.
- The Windows installer's downloads retry and cross company networks (public issue 62). A dropped connection, a busy server or a timeout is tried up to three times with waits of 2 and 6 seconds, one line each; a missing file, a refusal and a distrusted certificate are not retried. Windows PowerShell 5.1 gets TLS 1.2 for the run (its setting is put back), reads `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` as well as the Windows proxy setting, and sends the signed-in user's credentials to the proxy. A failure now says the next step: a network that replaces secure connections, a proxy that wants a sign-in, GitHub's limit on the latest-version lookup (choose `TEGO_VERSION`), or a security program that removed the file. A downloaded file is still checked against the release checksums before use.
- The Windows installer repairs what it can after asking (public issue 62). If Windows cannot start its virtual machine because the Virtual Machine Platform feature is off (the hexadecimal errors 0x80370102, 0x80370114 or 0x8007019e), or WSL is out of date (0x800701bc), it asks, runs the same administrator step as for a missing WSL, then imports again or prints the restart line. Where the Store or Windows Update is blocked, that step retries with `--web-download`. A cancelled administrator prompt (error 1223) says nothing was changed and what to ask an administrator to run. A `tego` distribution found on WSL 1 is converted to WSL 2 after a yes. An answer that is not y, yes, n or no is asked again. Nothing that changes the machine runs without a yes; with no console the one command is printed and the installer stops. Tested by the Linux stand-ins; not yet run on a Windows PC with each fault.
- The Windows installer is short and plain on a first install (public issue 62). It says in two lines what Tego is and what it will do (about 600 MB, about 5 minutes), then prints one line per step (this PC can run it, what was downloaded and how big it was, that the download matches the release's checksums, that Tego's Linux is set up, where Tego is installed), a blank line, "Tego is installed." with the version, and the next command. A download over 20 MB shows its percent and megabytes, and the long Linux step shows its minutes so far, rewritten in place in a console window and one line a minute elsewhere. A second run says "Already installed: updated and checked" or "Already up to date". When the publisher was not checked the closing has one line pointing to the guide's new "Check the publisher" section; when it was, one step line says so. An error prints what happened in one sentence and "Do this:" with the one action; the server's page, the address and the system's own error text are no longer printed (`-Verbose`, or `$env:TEGO_VERBOSE='1'` before the pasted line, prints them, with every check and the Linux installer's own words). The same exit statuses and the same refusals and questions apply. Tested by the Pester suite against real downloads from a local server, and in a Windows 11 guest.
- The Windows installer names a release that has no Windows files (public issue 119). Asked for v0.1.3 or older, or for the latest release when that is one of them, it used to retry and then print the whole web page as its error. It now stops at once with exit status 5: "Release v0.1.3 has no Windows installer: Windows support starts with v0.2.0", and the line to paste for the newest release that has Windows files (read from GitHub's releases list; v0.2.0 when the list cannot be read). A missing file is not tried again, and a missing release says so and where to choose another. Only a dropped connection, a timeout or a server error is tried again.
- The Windows installer no longer writes `;;` into your user command path when the old value already ended in a semicolon (public issue 119).
- The install guide and the README give a Windows line that works (public issue 118). The guide says that Windows support is in testing and has the plain `releases/latest` line, a "What you will see" block and a row for each error a beginner can meet. While the release candidates were the newest builds with Windows files, it named the candidate with `TEGO_VERSION`.
- The Windows installer brings the Linux installer's exit status and message through (public issue 62): "Linux installation did not finish (exit status N)" with the message above it, and the import and provision failures carry their status. Removal asks `wsl --list --quiet` whether `tego` is registered instead of reading an error name from the unregister output. The install guide has an "If something goes wrong" table.
- With `kernel.ftrace_enabled=0`, Tego's kernel check no longer tries to attach programs that need ftrace: `tego doctor` and a root-tier run say that the fentry and fexit hooks and the decision plane's two modes are unavailable and why (an administrator set it; Tego does not change it), and name the fix, instead of attaching them.
- Five lines of a container run read wrong. A second container's `tego doctor` said your earlier run was "minted on host X, not
  this one"; in a container it now says another container or machine that used the ledger made it, and why the ids differ.
  The guide's hello example prints the `[overlay-backing-unknown]` warning, which the guide now shows and explains. The
  dashboard's log said a scan of your processes would count it among the programs it cannot read because the state folder is
  read-only, which the example makes so on purpose; in a container the line now says nothing needs fixing and what the scan does. `tego rules
  create` printed two overlay-filesystem notes before its result and now prints none unless you named a `--write` folder.
  `tego setup`'s recap marked a dashboard that could not start (a Debian with no user session package) with the red cross that
  reads as a failed run; the mark is now the "something to do" one, with the same cure line.
- At a root tier the agent was given no MCP client file (public issue 98). A run started with `sudo "$(command -v tego)" run` (tier cgroup
  or bpflsm, or tier landlock under sudo) with an MCP server under `mcp:` gave the agent `TEGO_MCP_RELAY` and no
  `TEGO_MCP_CONFIG` and wrote one line to Tego's own log, so the agent could not reach its MCP servers through the relay at all:
  no MCP tool was called, allowed or refused, and the record held no `mcp` line. A server the rules declare under `mcp:` could not
  be started around the relay either: that start is refused (`mcp[<name>].relay`) at every tier. The file is now made in a folder of its own, `/run/tego-agent/<run id>`, which
  only root can change: the file is mode 0400 and owned by the account the agent runs as, so that account reads it, no other
  user can, and nobody can add, rename or remove a file beside it. The folder is gone when the run ends. A run whose rules ask
  for the file and have nowhere to put it is now refused (exit 125, naming the fix) instead of starting without it. That
  changes what a run does as yourself too: a run whose rules name an MCP server now refuses to start when `XDG_RUNTIME_DIR` is
  not set, is not an absolute path, does not exist, or is not yours or is writable by others, where it used to start without
  the client file. Each case has its own message and its own fix. Tego decides nothing from the file, so an agent that rewrites its
  copy changes only what its own client starts. Shown in an Ubuntu 24.04 guest with a plain MCP server and a client that reads
  the file, at tier landlock as the user and under sudo and at tier cgroup, and by the root test suite at tier bpflsm, whose guest boot has `bpf` in its security-module list. A LangGraph agent at a root tier has not been run again since.
- A run that a token or cost budget ended because a model answer's usage could not be read now says why on the terminal.
  `tego run` printed only "ended (ended: error)" under its closing line and exit 125, and the reason lay in the record
  (run_end's detail, unchanged). The closing lines now name the request, say that its usage could not be read and that a
  budget cannot be enforced on such answers, and give the two ways out: remove `limits.tokens` and `limits.cost_usd`, or use a
  model API whose usage Tego reads. `tego rules check` (and the dashboard's check) warns `[budget-uncounted]`, not a refusal,
  for a contract that sets `limits.tokens` or `limits.cost_usd` beside a `models:` entry whose provider is not one of the counted
  styles. The exit code and the record are as before. Public issue 99.
- One Ctrl-C is one interrupt. When it reached both the `tego run` command and its launcher, the two could in rare
  orderings count it as two (seen about once in 30 runs on one busy CPU), and the run was then stopped by force, with
  no graceful stop, and its record said a person had forced it. The two processes now each count the interrupts they
  received themselves, and the number of interrupts is the larger of the two counts, so no order of delivery matters.
  The exit codes, the record and the messages are unchanged. Public issue 81.
- In a plain container (`docker run debian:13`, Docker's defaults, no systemd) Tego no longer gives the host's cure.
  `tego doctor`, `tego machine check` and `tego run` told a person to enable systemd user delegation (a `Delegate=`
  drop-in under `user@.service.d`), and `tego start` as an ordinary user said "tego setup: ... on WSL, turn systemd on"
  although the person had typed `tego start`. A process now knows whether it is on a host, on WSL or in a container
  from positive marks only (`/.dockerenv`, `/run/.containerenv`, a `container` variable in process 1's environment,
  and no systemd running as process 1), and in a container the cure says what the example image's entrypoint and
  `examples/container/compose.yaml` give it: the delegated cgroup subtree, `SYS_ADMIN`, `apparmor=unconfined` where
  AppArmor runs and the security-module list handed in, with a pointer to `docs/user/container.md`. The cure is printed
  once in a doctor report. Words only: no check is looser, no tier appears that did not, every exit code stays. A host
  and WSL print the words they printed before; `tego start` and `tego setup` each name their own command (public
  issue 84).
- `docker compose build` of `examples/container/compose.yaml` exits 0 on Docker's containerd image store. The agent and
  dashboard services both built `tego:local`; on docker.io 29 (Ubuntu 24.04) the second build failed with `image
  "docker.io/library/tego:local": already exists` after the image had been built, and on the classic store the build
  left a dangling second image. Only the agent service builds now, and the dashboard service runs the same image with
  `pull_policy: never`, so `docker compose up -d control` before a build stops with an error about the missing local
  image instead of asking a registry for it, and leaves nothing to clean up: the network and three empty volumes it made are
  used by the next `up` (public issue 85).
- The container guide names the packages that give `docker compose` (Debian 13: `docker-compose`; Ubuntu 24.04:
  `docker-compose-v2` and `docker-buildx`; or Docker's own repository), puts the build before the dashboard, gives a
  `tego events <run> --verify` line for the published image (`--user 10001:10001`) and one for an image built as the
  Quick start says (`--user "$TEGO_UID:$TEGO_GID"`; the single 10001 line failed with permission denied there), says that
  an image built from a checkout prints `tego=dev commit=none` while the published image prints the release's version, and
  explains why a second container's `tego doctor` calls the first container's runs "minted on host ..., not this
  one" (public issues 86 and 89).
- When Tego withholds a `sudo` line because a folder of its installation path is group-writable and its group's members cannot be established, one message now names every such folder with one `chmod g-w` for all of them (it named one folder at a time). The check is as strict as before. `tego doctor` prints the long reason once and the other lines refer to it (public issue 87).
- The installer makes the folders it creates on the way to its prefix mode 755 at most (a stricter `umask` is kept), so on Ubuntu `~/.local` and `~/.local/bin` are no longer group-writable and the `sudo` line is shown at once. A folder that already exists is left as it is (public issue 87).
- The installer no longer tells you over SSH to open `systemd-run --user --scope bash` first: `tego run`, `watch` and `test` enter a user scope themselves. It says something only for a login with no user service manager, and, on Debian and Ubuntu with apt, for a manager with no message bus, where the dashboard cannot start (`sudo apt install dbus-user-session`) (public issue 88).
- The Linux installer works the first time on the minimal systems people have, and says in one line what it cannot fix (public issue 62). It downloads with the first of `curl`, GNU `wget` and `python3`, and checks the download with `sha256sum`, `shasum`, `openssl` or `python3`; every one of them checks the server's certificate, fails on an HTTP error and follows redirects only inside https (`curl` runs with `-q`, `wget` with `--no-config` and with its redirects followed by the installer itself, `python3` isolated, so no configuration file or environment setting can turn the check off), a hashing tool is used only after it gives the right digest of nothing, and busybox's `wget`, which does not check a certificate, is not used. A system with none of the three downloaders (the Alpine, Debian slim and Ubuntu base images) gets the one package command to type, and at a terminal the installer runs it for you only after you type `y` (`TEGO_YES=1` never answers that question, and with no terminal nobody is asked). A download that fails the way a retry cures (no connection, a timeout, a body cut short, HTTP 5xx or 429) is tried three times with growing waits, each retry in one line; a checksum that does not match is fetched again twice before it is refused; a web page where a file belongs (a login page, a proxy's refusal) is named as one; a TLS failure names the clock and the CA certificates; a proxy from the environment is named without its password. "Latest" is read from the redirect of the releases page, so GitHub's API rate limit no longer matters (the Mac setup still asks the API); the redirect must name this repository's own tag address, and `TEGO_VERSION`, the redirect and the API's tag must all look like `v0.2.0` or `v0.2.0-rc.1`. When the latest release is older than the `tego` already installed, the installer asks (a typed yes) or stops with the line that names `TEGO_VERSION`.
- The Linux installer says what is in the way of its folder, and repairs what it can. With no `HOME` it takes the home the account database names; a file where `~/.local` belongs, a folder owned by root (an earlier `sudo` install), a mount that will not run programs, a read-only root and a full disk each end with one line and the command to type, never a guess; a relative or `~` `TEGO_PREFIX` is made absolute; the temporary files of an install that was killed are removed; `TMPDIR` that cannot be used falls back to `/tmp`, `/var/tmp` or your home, and `mkdir` stands in for a missing `mktemp`. A home install needs no `sudo` and does not accept it: started with `sudo` for another account and no `TEGO_PREFIX`, the installer changes nothing, says so in two lines with the command to run without `sudo`, and exits 2. A root login installs into root's own home and says so in one line; with `TEGO_PREFIX`, root installs only into a folder that it and every folder above it own and nobody else can write (such as `/usr/local/bin`), and then edits no start-up file and runs no doctor. The installer's working files are made in a private folder inside the install folder and renamed into place with `mv -T` where `mv` has it, and the advice to change a folder's owner is given only for a folder inside your own home. WSL 1 and 32-bit systems are named, with exit 3 and 4. Exit statuses keep their meanings.
- The Linux installer asks before it adds `~/.local/bin` to your `PATH`: one marked line in the file your login shell reads, once, with a private backup (mode 600) beside an existing file, the screen says what it did, and `tego uninstall` removes exactly that line. The installer edits no start-up file as root, never writes through a link that leaves your home, and keeps a link inside it (a dotfile manager's) and the file's owner and mode. `TEGO_YES=1` answers yes without a terminal; with no terminal and no `TEGO_YES`, or a folder chosen with `TEGO_PREFIX`, nothing is written and the line is printed as before. A start-up file that already adds `~/.local/bin` (Ubuntu's does) is left alone. After the install it runs `tego doctor` once when the installed `tego` lists it: a clean doctor adds nothing, a failing one shows its first finding and makes `tego doctor` the next command (it applies no fix: each needs root or a new login), and another `tego` earlier on your `PATH` is named. A clean install on a normal machine prints no more lines than before (12 lines, then 10 on an Ubuntu 24.04 guest whose `~/.profile` already adds the folder). `scripts/install_test.sh` runs the installer against a real local HTTPS server through `curl`, GNU `wget` and `python3`, and against stand-ins for each system above.
- Overview: a waiting request whose sentence does not fit on one line beside its answers now takes the banner's
  full row, with the answers on the row below; a short request stays beside its answers as before. A long sentence
  no longer wraps to a third line at 1280 px with a wider monospace font, or to four or five lines at 768 px.
- The Rules page costs 40 to 60 ms of CPU for each refresh of a run of 55,000 lines, where it cost 400 to 550 ms. A
  refresh made two requests to a helper process, a new process for each, and each read the run's whole record again, so
  the dashboard's own copy of the run was never used. The page now takes the run's counts from that copy, or reads the
  record once, and sends them with its requests. `tego rules` on the command line has no such copy: it reads the record
  once and costs about 200 to 280 ms for 55,000 lines, of which about 150 ms is the scan itself (see Known limits).
  What the page shows is unchanged.
- `tego start` and `tego setup` end with their own exit status when a second signal arrives after the guide has put
  the terminal back. An interrupt and a terminate sent together, or a hang-up as the terminal window closes, could end
  the process with the signal instead of the guide's `Stopped` line and exit 1. The guide now keeps handling INT, TERM
  and HUP until the process ends. This is proved by unit tests, which failed 41 of 54 cases before the change and
  passed all 54 after it, not by a run in a guest.
- On kernels older than 6.2 (Landlock ABI below 3, such as Amazon Linux 2023's 6.1 and Debian 12), a `truncate` that the
  first-tier filter refuses, and an `O_TRUNC` open through a read-only access mode, now leave a `refused` line in the
  record (rule `landlock-no-truncate`). The filter answered `EPERM` itself and wrote nothing. The agent still gets `EPERM`,
  for the same calls, and nothing is truncated. Proved in guests on Amazon Linux 2023 with kernels 6.1 and 6.12, on both
  boots of each.
- A program start that failed with permission denied, whose record of what decided it was lost when the kernel's ring
  buffer overflowed, now says so (public issue 65). Its line carries `decision_lost`, the gaps of the run that lost
  records its decision may be among, and only the losses that could have held it: a start is marked when a stated loss
  fell in the time of that attempt, from the moment the launcher let it continue to the moment it failed, so a start
  that failed with permission denied long after a loss, for a `noexec` mount or a missing execute bit, has no mark. The
  gap lines of those losses say when (`lost_windows`, never narrower than the recorder could tell: a loss it cannot place
  counts for every start it could precede). A start whose attempt could not be matched with its metadata is marked by any
  earlier loss, since its own start is unknown. A start that failed after the recorder read a sample it could not decode,
  or an image open the kernel gave no return for, carries `decision_unread`. `tego events` and the dashboard show it as a
  failure with a lost decision, and the receipt counts it in a figure of its own (`execs_decision_lost`) instead of saying
  nothing was refused. It is still not recorded as a refusal: the record cannot say whether Tego or another security
  module refused it. The CI action's summary says it too (for example, "`3` commands failed with permission denied; the
  record of what decided them was lost, so they are not counted as refusals"). A run that lost no record is unchanged.
  This is record revision 42 (see Changed). The field was shown on real record loss in a guest on Fedora's 7.0 kernel (one
  round lost 1,011 records) before it was narrowed; the narrowing is proved by unit tests with synthetic records and a
  scripted clock and by the drain's own flush readings, and was shown on a real overrun in a guest on Fedora's 7.0 kernel with
  the record ring set to 128 KiB (35 runs of the test in three guest boots lost 1,592 to 85,088 records each): the start
  before the storm and the start long after it carried no mark and no start far from every stated loss window carried one;
  the starts that did carry it lay in or within 3 ms after a window. Every start inside a window carried the mark in the one
  run whose windows were all kept (23 of 23); in the others the loss filled the 32 windows and the nearest were joined, a
  joined window may rightly hold an unmarked start, so for them only the one-sided checks held.
- A stall limit in v0.1.2 and v0.1.3 could stop a run that was still making progress if the supervisor was delayed
  between reading activity and checking the time. The watcher now reads the time first. Runs with no activity still
  reach their stall limit.
- On kernels that list TOMOYO as active with no policy loaded, including stock Debian 12 and 13, v0.1.3 refused every
  held file open (`held-label-unavailable`), so approvals on file reads, held reads and the dashboard's demo did not
  work there. They now complete while TOMOYO is unused. A TOMOYO policy that enforces, or one Tego cannot read, still
  refuses. At the root tiers the launcher reads TOMOYO's profile and admits a held open only when no mode is
  `enforcing`. Tier landlock, whose launcher cannot read the profile, keeps the refusal, and the message now says why.
  `tego doctor` says which proof admitted.
- The doctor's `key_permission` probe no longer fails the lsm mode when the Go scheduler moves its goroutine to another
  thread. Before, a failing probe could report a hook as refused when it was not, and the machine could then run a
  weaker decision plane until the next boot. The failing values were never logged, so the cause is inferred from a loop
  that failed 35 of 30,000 times and 0 of 30,000 with the fix. The probe's key steps now stay on one thread.
- A failure while the doctor prepares a probe row's fixture (its key, socket, helper process or file) is a fault, never
  the hook's answer. Before, a refusal made while preparing the key could read as the hook's own refusal, so the hook was
  never exercised and the row could pass. The row now fails with the step and the cause, the mode is not used by the run
  and nothing is cached. A hardened host's refusal of doctor's own calls gets its own fix text.
- A root run's start-up check stops probing the decision plane's second mode once the first has passed every hook.
  Where `bpf` is in the kernel's security-module list, a cold start probed both of the plane's modes, and a mode's probe
  spends most of its time waiting for the kernel to remove the mode's links. A run that takes the first mode no longer
  probes the second. What a run takes is unchanged: a mode is taken only when every one of its hooks counted, a hook that
  did not pass is checked again on its own before it is reported, and a failed first mode, `bpf.plane: fmod_ret`,
  `tego doctor` and `tego machine check` probe both modes as before. Measured in one test guest (kernel 6.17, four
  virtual CPUs, a busy host, 12 cold launches of each build in alternation, and a control run that changed nothing):
  on a boot with `bpf` in the security-module list the median cold start fell from 22.2 to 17.5 seconds at tier
  cgroup and from 21.7 to 17.9 seconds at tier bpflsm (the quartiles of the two bpflsm sets overlapped by 0.07
  second, so that pair is the weaker evidence). On a boot without `bpf` in the list nothing changed (16.4 and 16.5
  seconds), as designed. A cold start at the root tiers is still slow; see Known limits.
- A mode of the decision plane that fails a row of its probe is probed once more. Two probes that fail the same way are
  recorded and cached as before. Two answers that differ are a fault: the run does not use that mode, nothing is cached
  so the next run probes again, and `tego doctor --json` shows both probes under `plane.modes[].probes`. One false
  answer no longer costs the machine the stronger plane until the next boot. A mode that answers differently every time
  is probed twice on every run. A load or attach error, a failed known answer and a mode that passed are not probed again.
  The unit tests hold this with a stand-in prober, and in a guest on a real kernel a test build forced one probe row to
  fail once and every time and checked each outcome. A probe of one mode took 3.5 to 5 seconds in 6.17 test guests,
  most of it waiting for the kernel to remove the mode's links, so a mode that fails the same way twice adds about that
  once per boot.
- A second `tego approve` or `deny` of one request, answered as the run ends, is told the truth. It was told
  `connection reset by peer [io]` (exit 125) or, for a run whose contract has an ask rule, `takes no approvals: its
  contract has no ask rule`, which was false. It now says what the record proves: another answer is recorded, or yours
  was recorded on line N, or the run has ended.
- The receipt lists a run's refusals in the order the calls were received, not the order the lines reached the ledger.
- `run_start.applied_limits` is the limit that holds. A run placed under a cgroup with a lower `memory.max`,
  `memory.high`, `pids.max` or `cpu.max` than the launcher wrote is held to the lowest ceiling up to the cgroup2 mount,
  and the record now says that ceiling. A member whose ancestors cannot all be read is left out, and the log names the
  file.
- `net.assurance: kernel` no longer breaks the C library's interface lists (`if_nameindex`, `getifaddrs`, Node's
  `os.networkInterfaces()`) at tiers cgroup and bpflsm, including for a run that holds its opens (`fs.reads: held`).
- `tego scan --check` no longer answers "none observed" when it cannot see every process. Inside a nested PID namespace
  (`unshare --pid --fork --mount-proc`, a container) it answers unknown (exit 125), and a process it cannot attribute to
  one uid counts as uncertainty, not absence.
- `tego receipt` no longer prints the reader's home as `~` for a run recorded by another user or on another machine. It
  folds `~` only under the home the run recorded and otherwise prints every path whole.
- `tego dashboard` and `tego setup` reuse a running dashboard. They used to restart it on every call, which signed out
  open tabs.
- The dashboard's live refresh no longer takes away what a person is using: an open "More choices" no longer closes, and
  a click on "Allow for this run" or "Deny for this run" no longer lands on the wrong block when a late note or another
  line arrives. A run with a waiting request is no longer left out at random when the dashboard reads more runs than it
  shows. The ledger reader no longer serves old lines for a file rewritten within one tick of a coarse kernel clock.
- A very busy machine no longer reads as "a disconnected or stuck mount", and a draft compile that did not finish no
  longer says "the new contract does not compile". The checker has its own time to start, and a check that runs out of
  time says `cannot tell` and that nothing was written.
- A background job-group interrupt (`kill -INT %1`) no longer reads as two interrupts for a run started in a user scope
  with piped input, which ended the run at once.
- A run started with sudo prunes the rule-change journal again when a directory above the ledger root may be searched
  but not listed by the invoking user (mode 0711).
- A run ending with reason `signal` or `stopped`, after `tego stop` or SIGINT, SIGTERM or SIGHUP and then killed by Tego
  because `stop_grace` ran out, records the signal that started the stop in `run_end.signal` with `escalated: true`. It
  recorded 9, the kill's own signal. Runs recorded before this release keep 9.
- In a `--observe` run, a send whose address has the family `AF_UNSPEC` is let through, as before, but its line now
  carries the rule `net.unspec-send` and the receipt lists it as observed.
- `tego compile` refuses a `net.ask` entry for a `unix:` socket that a built-in refusal always refuses, as it already
  refused the same entry under `net.allow`.
- `tego learn` over one recording gives the same warnings and counts every time.
- `tego setup` accepts executable absolute program paths. Relative program paths ask for a program name or full path.
- The container guide quotes the refusal `tego run` prints on Docker's default settings (`no enforcement tier available on
  this machine [tier-unavailable] ...`, exit 125), and the install guide's container section ends with the check of the
  record: `tego events <run> --verify` from a fresh container on the same two volumes.
- The Linux installer's last line names `tego` by its full path while the install folder is not on the `PATH` of the
  shell the installer ran in. The Windows installer's closing hint works in PowerShell and in cmd. A cold
  `tego setup` on Windows that does not confirm Linux's user scope in time says to type the same command again.
- On a Mac the installer needs no Homebrew: it asks once and downloads Lima itself (pinned, checked by SHA-256, kept in
  `~/.local/share/tego/lima`), and `tego uninstall` offers to remove that copy when no Lima VM is left. A program of
  yours at `~/.local/bin/tego` is never written over. A second run waits for a first start that is still going, and the
  installer shows how much of the 600 MB Linux image is there. The dashboard opens with GNU tools first on the `PATH`.
- Mac installer messages explain Lima and give the retry command. The installer restores saved terminal
  settings on failures and interrupts. The VM template has only digest-pinned images for Apple silicon and Intel.
  `tego shell` reports usage when given extra arguments. A dashboard tunnel or browser failure after the guide prints a
  retry command and still opens the project shell.
- A message never prints the value of an entry of the agent's environment (the contract's `env` entries, harness entries, credentials, another process's environment), whatever its length: it names the variable, or the entry's position when the entry has no name to tell from its value.
- A value that failed validation is not echoed either: the message names the variable, says what is wrong and how to print it. A folder or file Tego resolved from a location variable (the settings file `TEGO_CONFIG` names, the runtime folder) and a validated run id are printed where the message is about them.
- `tego rules edit` says why the editor did not finish (not found, permission denied, its exit status, the signal that ended it) and no longer blames `EDITOR` for the `vi` it tries when no editor is set.
- The rule table names a `PATH` inherited from the caller's environment instead of printing it; the JSON form carries the value. `tego agents` reports an observed `TEGO_RUN_ID` only when it is a run id.
- Executable paths that hold a space are one program on the dashboard: the Block action, the comparison and the agent recognition read the recorded path and arguments.
- Executable refusal groups use the program name, including recorded executable paths containing spaces.
- Restored live fences keep their refused hosts outside the dashboard's Routine fold; its explanation names the live-block and restored-fence exceptions.
- Mixed watched and enforced Rule facets identify watched lines explicitly.
- Built-in socket contradiction advice names the runtime directory that matched the socket.
- Learn withholds suspicious sockets with a conditional built-in warning when the recording lacks enforcing context, and explains how to check on the agent's machine.
- Unverified single-file memory backing emits the same unknown-backing warning as other unsupported backing.
- Record-only notices and learn advice describe the rules in force and the limits of recording.
- Older product descriptions use rules terminology and include all AI agents.
- `tego stop` of a run that is still starting says so. A run holds its lock before it writes the first line that names
  its agent, and the first start at the root tiers can take seconds to prepare. A stop in that window printed `run has no
  agent id yet [io]` and `still running after 3s (and 3s after cgroup.kill)`, although nothing had failed and no kill had
  been written. It now says the stop is requested and the run is still starting, and the stop stays queued and takes
  effect as soon as the launcher has started the run. It exits 0, as before; a run that has started is stopped as
  before. Checked in guests, in that window, on Fedora and Ubuntu.
- `tego rules undo` run from inside a run, or from a process that cannot be shown to be outside every run, answers with
  the governed refusal (`[governed]`, exit 1) when it cannot list the rules file. A run's own rules can hide the ledger
  root, and the command used to say "no run here has run a rules file yet" (exit 2) before it reached that check. It now
  says why the file could not be listed and that Tego cannot show the undo only narrows, and writes nothing. From a
  process outside every run the usage error is unchanged. Checked in a guest from inside a real Landlock run.
- A desktop's large runtime folders no longer use up the compile step's inventory of named pipes (FIFOs). The inventory
  of the host's runtime and desktop folders counted every entry against one budget of 4,096, and `/run/user/<uid>/gnupg`
  holds a folder for every GnuPG home ever used (4,043 on one machine), so the next real folder (systemd, pulse) was
  refused whole. Files (4,096 entries it reads) and folders (16,384 entries it lists) are now bounded apart. A folder
  past either bound is still refused whole and every named pipe the walk reaches is still refused, so a run is refused
  nothing less than before.
- The demo kit lets a name lookup through avahi (mDNS) work. Its contracts named `/var/run/avahi-daemon/socket`, where the
  library on Ubuntu 25.10 connects to `/run/avahi-daemon/socket`, and a `net.allow` entry for a unix socket admits the
  name as the program spells it. The kit now lists both spellings, each when it exists. A contract of your own still
  needs the spelling its program uses. Checked in guests.
- The words for a security-module list that cannot be read are true for the cause. Under Docker's default settings Tego
  cannot read the kernel's list of active security modules: the default seccomp profile refuses `lsm_list_modules(2)`, the
  file `/sys/kernel/security/lsm` cannot be read either, and Debian 12's kernel 6.1 has no such call. Every held file
  open is refused then, as before. The launch note, the supervisor's log line and `tego doctor` now say what each way
  answered and offer only an option that exists (allow the call in the outer seccomp profile on kernel 6.8 or later, or
  make the file readable; before kernel 6.8 only the file), and doctor says that held opens are refused until the list
  can be read. The old note told a Debian 12 container to permit a call its kernel lacks. No open that was refused is
  allowed. Checked in guests on Debian 12 and Debian 13 with Docker.
- The decision plane's size check follows the kernel it runs on. The root test that holds each plane program to a
  budget of verified instructions failed on Fedora 44's kernel 6.19.10 (100,417 and 59,387 against 95,817 and 57,527),
  because the kernel counts far more verified instructions for the plane's loops from 6.19.4. The programs loaded and attached, the kernel's own
  limit is 1,000,000, and no decision changed. The budget for kernels 6.19.4 to 6.19.y is now the measured count plus
  10 %. The check passed in guests on seven kernels: the mainline builds 6.18, 6.19.3, 6.19.4, 6.19.10 and 6.19.14, and
  Fedora's 7.0 and 7.2. Fedora 44's own 6.19.10 kernel was measured before the change, not after it.
- The decision plane's size check no longer lets its largest program grow unseen. The listener check (`socket_listen`)
  has its own budget of verified instructions, and it was one flat 64,000 for every kernel. Kernels before 7.0 verify it
  in at most 18,892; Linux 7.0 and later count it as about 44,000 with the program unchanged, so a 6.x kernel could take
  three times its count without the test noticing. The budget is now each family's measured count plus 10 % (20,782
  before 7.0, 48,426 from 7.0), and a program whose count the kernel does not give is a failure of the test, not a skip
  on a kernel that reports counts. The same kernels also count the plane's other programs 2 to 5 times higher; they
  stay inside their budgets. No decision changed.
- Root tests now run the rarer paths of live blocks on a real kernel, each with the plane's own counter or the kernel's
  own rows as its control: a block's row whose inode no longer carries its identity refuses, a walk that cannot reach
  the root fails closed, a block that has not begun refuses nothing until its instant and then refuses again, and two
  names of one key refuse alike. They are in the root suites and run on each kernel row there. No decision changed.
- On a phone, the dashboard's week chart of refused actions is drawn by day. 168 hourly bars are under 2 px each at 390
  px and cannot be tapped. At 600 px and narrower the week is up to eight bars, one for each calendar day (the first and
  last may be part days), each a link to that day's refused lines in Logs with a 44 px label and its count. The days add
  up the hourly bars, and from 601 px up the hourly chart is unchanged. The action buttons of a request keep their labels
  whole at 320 px.
- The Several changes at once form on Change rules sends its preview as a form post instead of putting its edits in the
  address. Sixteen entries of a few KB passed the server's 16 KiB header limit, and the browser showed a bare 431 page. A
  preview writes nothing, so a peer inside a run still sees it, without Save. A Save refused because the file moved plans
  the same edits again in place when they are too long to carry back in an address. The single-entry forms are unchanged.
- The dashboard's answer line says what is true when a run's answer socket is gone. It said "the run is not running"
  for a missing socket, which is not known. A run whose launcher is alive but whose socket is absent is now told that
  the socket is gone, the answer was not delivered and the request may still be waiting. A socket with no listener says
  so. Only a run with no live launcher is told it is not running, as `tego ask` already said.
- When an MCP client sends a batch over standard input and one of its calls needs your approval, the calls the rules
  allow now reach the server first. An approval that came back at once could reach the server before them.
- Internal file-check helpers always give their worker slots back to the pool they took them from. A slot returned after
  the pool had been replaced could leave a later check waiting for good.
- A dashboard save or check no longer reads a very busy disk as "a disconnected or stuck mount". The dashboard now tells
  a location on this computer's own disk (ext4, xfs, btrfs, tmpfs and the like, and an overlay made only of those) from
  one that can stop answering because something outside the computer went away (a network or user-space filesystem,
  or a type it does not know), by the filesystem the location is mounted on. A save or check of a local location that
  has not been answered in five seconds, and whose checker is waiting for the disk, is waited for, up to 30 seconds or
  the page's own limit, and if the disk is still not done it is refused with "the disk is very busy or nearly full",
  not the mount's words; reload the contract and its History before trying again, since a submitted save may already
  have reached the file. A request that finds every checker slot held by checks stuck on the disk gets the same
  words; one slot held by a stuck mount gives the mount's. A network or user-space mount, a filesystem type Tego does not know and a checker that is
  merely asleep are bounded and worded as before, and a command on a terminal says once that it is waiting for the
  disk. Inside a container this helps bind and volume mounts, not the image's own root (an overlay whose layers are
  the host's). A local filesystem on a network block device (iSCSI, a mapped device over one, a loop file on NFS)
  counts as local and so gets the longer wait. A disk that is failing rather than busy is still reported as busy
  (public issue 80).
- The dashboard's contract builder no longer says "the contract changed since you looked" when nothing changed (issue 92).
  On a busy machine the check of the project folder could come back busy or not finished, and a Save took that for a
  changed contract. That answer is now kept for a real difference (another folder, name, saved entry or draft, or a
  folder that is gone or replaced). A check that did not finish is the page "The contract check could not finish", with
  its cause; nothing is saved, and the same review can be saved again once the check answers.
  A person's own check also waits for a free compiler slot, for as long as its page request lasts (25 seconds), instead
  of being turned away after a tenth of a second; automatic requests keep the short wait. One test, in which a person's
  Save was turned back while automatic previews ran, failed once on a loaded machine: its cause was found by reading the
  code and has not been reproduced, so this part is a correction by reasoning, covered by a unit test of the wait.
- `tego ask` says which run it skipped and why (issue 93). `tego ask <ask_id>`, `tego approve <ask_id>` and
  `tego deny <ask_id>` skipped a run that was ending without a word, so "no running run holds it" read as "none could":
  standard error now names each such run. `tego ask <run>` of a run whose ask socket is gone says the run has ended or is
  ending and points at `tego events <run>`. Exit codes and standard output are unchanged.
- Ctrl-\ now stops a run the way Ctrl-C does, and the record says so (issue 107). Before, one Ctrl-\ ended a run whose
  agent left on it with "exited with code 0" and `run_end` reason `exit` and no signal, and a second Ctrl-\ did not
  force the stop (0 of 50 tries in a guest, where a second Ctrl-C forced every time). Now one Ctrl-\ starts the stop
  and the end line reads "ended by signal 3" (`run_end` reason `signal`, signal 3), an agent that ignores the key is
  ended by Tego when its `stop_grace` runs out, and a second press of either key within two seconds, in any order,
  ends the run at once, with the same line and exit status as a double Ctrl-C. No record field is new. Ctrl-\ is
  still passed to the agent as before, so an agent that dumps core on it still does. A Ctrl-\ that lands after the run
  has subscribed to its signals and before the agent starts now refuses the start as a Ctrl-C does ("interrupted before
  the agent started; nothing was run"); earlier, and in `tego setup` and the dashboard, it keeps the terminal's default
  (a dump of Go's goroutines, exit status 2). When the first Ctrl-C or Ctrl-\ of a stop arrives while the agent runs
  and standard error is a terminal, `tego run` also prints one line, such as "tego run: stopping: the agent has 10s to
  finish; press Ctrl-C or Ctrl-\ again to end it at once"; it is not printed into a pipe or a log, and not for SIGTERM
  or SIGHUP. This is unit-tested; a run under a real terminal has not yet shown it.
- Ctrl-C and Ctrl-\ read the same in the setup guide and the command list: while a run is up, each asks it to stop, and
  a second press of either within two seconds ends it at once.
- A root-tier run's launcher uses less memory (issue 67). A run that adopts no longer parses the kernel's BTF to learn
  whether its skip counters exist: it reads the answer from the probe cache that `tego doctor` keeps. We measured 32 root-tier
  runs at once in 3 GB test guests that held 0.9 GB of shared memory. On Debian 13's kernel (6.12) the build of the earlier
  release candidate ran out of memory (the kernel killed 3 of the 32) and this build fit, with about 180 MB of available
  memory left; each launcher's share fell from about 47 MB to about 38 MB. On RHEL 9's kernel (5.14) the same happened:
  the earlier build ran out of memory (30 of the 32 finished) and this build fit, with about 115 to 160 MB left; the share
  fell from about 48 MB to about 38 MB. On kernel 6.17 both builds fit, and the saving (40 to 60 MB of about 1.45 GB) is
  within the spread between runs, so we claim none. At 2,560 MB neither build fits on any of the three kernels. See Known
  limits for the sizes.
- `tego setup` as root in a container now says what works there (issue 109). In a plain container root is the default user
  and there is no `sudo`, yet the refusal was the one written for WSL and `sudo` ("run tego as your own user, without sudo")
  and named no page. In a container it now says that Tego does not judge root there and that an ordinary user inside the
  container is what works, as the example image does (its entrypoint starts as root and becomes the `tego` user;
  `docker run --user` or compose's `user:` starts as one), and names `docs/user/container.md`. `tego setup` and `tego run`
  as root say the same there. WSL and a host print the words they printed before.
- `tego doctor` no longer sends you to a hand edit that does not last when `cpu` is available but not enabled (issue 110).
  On AlmaLinux and other RHEL 9 hosts, the `Delegate=cpu memory pids` drop-in alone makes `cpu` available to the user
  manager and leaves it off (`controllers: memory pids; not enabled: cpu`): the user manager turns a controller on for its
  children only when a unit of its own uses it, so a run with `limits.cpu` or `limits.cpu_weight` is still refused at start.
  Step 0 of the service guide now also writes `CPUWeight=100` for the user `app.slice`, which is what makes it turn `cpu`
  on, and doctor's fix names those two settings first; a hand-written `+cpu` in `cgroup.subtree_control` is named only as
  what lasts until the next reboot. The warning itself was true and is unchanged.
- The line for a hidden `lsm_list_modules(2)` no longer tells a current kernel that it is old (issue 111). In a container
  whose runtime hides the call, `tego doctor` said "this kernel is older than Linux 6.8, which added it, or a seccomp filter
  outside Tego hides it" on Linux 6.8 and 6.12, where only the filter can be the cause. The words now follow the running
  kernel: from 6.8 on they say that the kernel has the call and something outside Tego hides it, such as a container
  runtime's seccomp filter, and the fix is to permit the call or expose `/sys/kernel/security/lsm`; before 6.8 they say
  the kernel is older and that only the file can answer. If the release cannot be read, both causes are named, as before.
- The install line on a computer without `curl` (public issue 122). On Alpine, Debian slim and Ubuntu base images the
  guide's line printed `curl: not found`, installed nothing, and the line as a whole exited 0, because the installer
  itself was never downloaded. The guide now says, right under the line, what to do: the same install with `wget` or with
  `python3` (each one line), and the one command per distribution family that installs `curl`; its "If something goes
  wrong" table starts with that row. Each of those lines was run in the matching base image.
- The installer run with `sudo` by an ordinary user (public issue 124). It still changes nothing, and the line it prints
  to run again as yourself now keeps the `TEGO_VERSION` you chose and every other `TEGO_` setting you gave, including those
  `sudo` took out of the environment, so a person installing a named release no longer lands on the latest one. A value is shown only when it is printable
  ASCII without a `!`, and single-quoted when a shell would treat it specially; any other setting is left out of the line
  and the message says it must be typed again.
- A refused file watch reads "watch" on the dashboard, in `tego receipt` and in the `tego events` table, not the name of its system call. The record and the receipt's fields are unchanged.
- A send that a run's verdict names reads "Sent out" in Logs, on the line page and in the CSV download, as on the run's timeline. A row opened in Logs says the same verdict word as the row.
- Compare's run heads and the answered requests in Approvals say the day of a time that is not from today, as the Runs table does.
- **Dashboard: a live block that was placed is no longer called "Not placed" because the answer came late** (ADR 0124, amendment of 2026-11-20). "Also apply now" and "Apply now" place a block through a helper process with a time limit. On a busy disk the block could be in force while the helper's answer came too late, and the page then said "Not placed", with no word of it in the Undo. The page now looks at what the run holds: it shows the block with its state when it is there, says that no answer came when it is not, and says "Not known" when the run's live blocks cannot be read. The Undo names such a block among those it leaves in force. "Block now" on the run's page says that no answer came instead of "Not done".
- In the dashboard's Logs, the keyboard's focus and the kept place now stay with a filter value when the list under Filters reorders, after a choice or as new lines arrive. They moved to whatever value stood at the old position, and after "Leave out" to the next value's Leave out button.
- **A tool call whose answer was too large for the MCP relay now gets an error instead of no answer.** A stdio server's line over 8 MiB is still dropped unread; the client's waiting call is answered with a JSON-RPC error that says the answer was too large and states the limit. Where the relay cannot tell which call the line answered, nothing is answered and the record's line ends `; no waiting call answered`.
- **Two `fs.deny_write` entries may name one file under two hard links.** At the level that decides in the kernel such rules
  did not start, and at the level below it Tego used its slower way. Both levels require root.
- **A place `fs.deny_write` holds stays held when another program makes a file there during the run.** The run may not open
  that file for writing at the levels that decide in the kernel, as the dry check already said. Those levels require root.
- **The rules editor's compile error stays readable when an `env.set` value is short.** A value under 8 bytes is now hidden only where it stands alone, not inside other words. A longer value is hidden wherever it stands, also where values overlap or the message quotes one.
- The line after Block now says "Partly in force" for a path or changes block where the kernel decides the run's file changes and its launcher puts no block there, as `tego block` does. A second block on a watched run says "already marked".
- From Linux 7.2 a run whose contract names no address under `net.allow`, or has no `net:` section, can look names up over UDP. Tego allowed the lookup, and its own Landlock rules, which decide UDP from that version, refused it. **Behaviour change:** under `net.dns.mode: off` or `broker` those rules no longer open port 53 beside an entry that does not name it. No contract that uses Tego's lookups has to change. A contract that writes `net.listen` still needs a UDP entry on port 0 there for such a lookup.
- `tego gc --builds` and the other clean-ups of Tego's kernel programs stop when a capture probe cannot be removed: the programs and maps it uses stay with it, the error says what is left, and the next clean-up finishes the work.
- A run no longer goes without the model calls of a TLS library because an earlier run left probes on it that this one cannot use: when no other run holds the library, the run replaces them. While another run holds it, the run still says the library is not captured, and why.
- **A host's row is marked "After a secret read" when any of its refused connects was.** The dashboard marked a remote host's row, and its destination, from the first connect only, so a later one right after a secret read showed with no mark. The run's verdict now counts the refused connects to that destination as sends.
- A refused write to a hook or a config of a submodule's, a linked worktree's or a bare repository's git directory (`.git/modules/`, `.git/worktrees/`, `<name>.git/`) reads High on the dashboard, as one under `.git/` does. It read Medium.
- The Contracts page lists a rules file once when runs named it through a link to the file and by its own path, under its own path. It was two rows. A link to nothing reads "file gone".
- The new-contract page no longer says a contract can be saved when a folder it would have to make lies behind a symbolic link. The preview names the link; Save refused it before.
- On the dashboard's Logs page, a line a process wrote before it started a program no longer shows the program of an earlier process that had the same process number.
- **The dashboard no longer says that a save failed when only its answer was lost** (ADR 0124). On a busy disk the contract file can hold a change whose answer did not come in time. The page now says so, reads the file and its history again, and shows the change as saved with its Undo, or says that it is not there now. The same holds for an undo and a new contract. Apply now and an answer to a held request no longer say that nothing was done. When the browser loses the dashboard's own reply, the page says that it is not known whether the change was made; it said "Not done".
- An undo that also lifts or puts back live blocks, and whose answer for one of them did not come, now says in whole sentences that it is not known, or that the run does not hold the block now. The history no longer says "not lifted" or "not live" of a block whose end was not recorded.
- Apply now says "Partly in force" of a path block on a run an older tego started where the kernel decides the run's file changes, as Block now does.
- `tego rules learn` and the dashboard's "Make a contract from this run": a proposal's comments hold one line each, and the file is loaded again before it is handed out. If its rules are not the ones the proposal lists, nothing is written and the message says that this is a fault in Tego. Every character a name can hold is written so that the file loads. A proposal larger than a contract may be (1 MiB) says so in place of a file that no command takes. A command whose words hold a line break or an empty word is written so that the file loads; where the file starts another command than the run's, learn warns of it too.
- `tego init` and the dashboard's contract form write a folder name or a command with characters that do not print as one entry.
- **The diff of a large rules file shows the lines that changed.** Past about 2,000 lines, `tego rule` and the dashboard showed a change of one line as the whole file removed and added again. The diff is now the smallest one at any size; when two files differ in too many places to find it, the diff says so.
- **Behaviour change:** `tego rules check` says when a contract has more network addresses, address ranges or socket names than the kernel's tables hold at tiers cgroup and bpflsm, which need root. It names the count, the limit and the list to shorten, and ends with status 1. Before, the check passed and the run was refused at its start. Past half of a table one warning says that two such runs at once do not fit.
- Comparing two sets of rules now takes work that grows with the number of rows, not with its square.
- **Behaviour change:** a contract with many `fs.deny_write` entries no longer prints the same warning for each one. Of more than eight with the same reason, `tego rules check` and a run's start print the first three, how many more there are, and the one fix. Errors are still printed one by one. When entries for places that are not there yet pass the 32 names they share, the finding says how many are used and how many the contract asks for. The check's work now grows with the number of entries and not with its square; what the entries refuse is the same.
- An agent of a run started with sudo had no saved sign-in: Tego, as root, refused the person's own `agent.env` as someone else's file and said "Ignored saved logins" on every such run. It now reads the file as the person who typed `sudo`. The agent gets its sign-in by the same rules as without sudo.
- After `tego rules import`, the `next:` line names the run of the rules just saved, `tego run <name>`, from the project's folder. It named `tego setup`, which writes rules of its own.
- **`tego rules import` takes a rules file that lies in the project itself.** With rules that let the agent write `./`,
  `tego rules import shop.yaml`, a link too, was refused with "contains the contract file" and a path in `/tmp`. The
  rules are now checked as the copy that is saved, and a fault is named in the file you gave.
- Rules that would let the agent change its own rules file are refused as before, and the message now says what to type:
  `tego rules import <file>`, then `tego run <name>`.
- A start no longer warns that the search for Git hooks "stops at 4 levels" for a folder inside a repository, for the
  package managers' cache in the project (`.tego/cache`) or for a Python environment. Every second `tego claude` in a
  project with downloaded packages printed it twice. For any other folder it is one line on a terminal, and
  `tego rules check <rules>` says it in full.
- Rules with `capture: off` send no model request through Tego, so a limit counted from those requests does nothing. `tego rules check` and the start of a run now say so for each such key, at its own line, with what to write instead: `limits.tokens`, `limits.cost_usd` and `limits.repeats` (one warning named them together), and `limits.window` and `models:` beside a written `net:` section (nothing was said). A run in a terminal prints these lines in full; it only counted them before. They are warnings; a run that declares one of the first three is still refused.
- Fixed: a refused connection takes no more memory with 10,000 hosts in the rules than with ten. Every host name was
  read as an address first, for each refused connection.
- Fixed: the Rules page says "also edited outside Tego" for an edit made by hand within two seconds after a saved change
  too, and no longer says it when the saved file was only touched.
- **An edit that adds a program not installed here is no longer recorded as narrower.** `tego rules edit` leaves such an entry out of its comparison, so the change history said the edit allows less. The change is recorded as mixed now, and the output names the entry as not compared. The same holds for a refused write that is gone from the rules of a saved agent with no linked project, when one of the refused write and the folder it lies in is written from the agent's folder and the other in full (ADR 0156, amendment of 2026-12-24).
- Saving a rules change in the dashboard is no longer refused because an ssh agent started or stopped since the preview, on a machine whose session folder (`XDG_RUNTIME_DIR`) is reached through a link.
- `tego setup` and the other commands that write a file of yours under your home folder make missing folders where your own links lead, as before, and refuse a link that takes a folder's place while they write. A link that leads nowhere is now named as the reason; the error said only that the file exists.
- `tego learn --out` warns that the proposal lies inside a folder it lets the agent write also for a project under `/dev/shm`. It left out every write entry that begins with `/dev/`, meant for `/dev/null` and `/dev/tty`. `--save` refuses such a file with the words for this case, and the dashboard's page for a new contract names it too; before, both refused it as a contract that does not compile.
- An agent that floods its record no longer makes lines go missing when the computer stands still for a moment: the watcher of its system calls waits up to five seconds for room in the queue to the record, as the lane for model traffic does, and slows the agent meanwhile. It waited a quarter of a second. What is lost after that is counted in the record, as before.
- The searches for `.env` files and for repositories beneath a contract's folders pass over `/proc`, `/sys` and the kernel's other folders. For an agent that starts in `/`, as in a container with no working folder, they spent their limits there before they reached the project, and the start could be refused ("the tree changed between compile's two looks") because another user's process ended while its folder was read.
- A check of a rules file no longer gives up after 3 seconds while it waits for this computer's own disk. On a busy disk it is given up to 20 seconds, as a check on a busy processor is, and if that is not enough it says that the disk is very busy or nearly full. Where a network drive or another filesystem that can hang is mounted, nothing changes.
- Tego installed in a WSL Linux of your own (an Ubuntu, say) is now updated and removed there with `tego update` and `tego uninstall`, and `tego dashboard` prints its link. They took such a Linux for the one that Tego's Windows installer makes, and sent you to a Windows command that did not exist. The dashboard, the guide and a run's first lines say that a browser on Windows cannot open that link.
- The two demo kits no longer say that their small servers did not start while they are still starting. They counted tries, about three to five seconds, and a computer with a busy disk can need longer than that. They now watch the server itself: one that has ended stops the demo at once, and one that is starting is waited for.
- A receipt no longer says "Wrote 0 files" and "renamed 0" for a run that saved more than a few hundred files by writing a temporary file and renaming it (Python's cache files, many editors, git). Each such save counts as one written file. A list of files still stops at 1,000 paths; its count then says "at least".
- `tego run` in a terminal no longer hides `deny_read: []`, which switches off the list of sensitive files, behind the line that counts warnings. That line now counts only the notes on how exactly this protection level enforces the rules. Every other warning is printed in full: whatever makes a run protect less than the built-in defaults, or says that a rule does not do what it reads as.
- `tego receipt --check ... --require-ended` now passes for a build or test job whose record is whole. It failed for every run of a contract with no `models:`, because no tokens were counted, and because a protection level says what it does not record. What still fails it is named in the output: a lost action, for one. `coverage_complete` and `complete` in `--json` stay false for such a run; the exit status is what a job reads. The signed CI bundle still requires complete coverage.
- The dashboard's page of a run's rules now counts the hits of a `net.listen` rule. It said "No hits seen" while the record held lines that the rule had allowed.
- On an arm64 machine the dashboard's words for an open's flags are now right: it named a folder open and a no-symbolic-link open by the numbers an x86 machine uses. A record copied to a machine of the other kind is still read with that machine's numbers, since no line names the kind of machine.
- The pages now say what `record: summary` keeps and drops and how large a record line is, where a person chooses it; the operations page no longer says summary stores the same events as full. The commands page says that one refusal can show as two lines and where the count is.
- `tego drift` counts a line whose rule carries a note (a folder under `deny_read` that was listed, an `O_PATH` open) on the entry itself; it gave such a line a row of its own and reported the entry unused.
- **Behaviour change:** a name lookup in a run now puts the addresses in the order it does without Tego. A lookup asks the kernel which of its addresses this computer has a route to, by connecting a UDP socket to each on port 0, 9 or 65535 or on the service's own port, and sends nothing. Tego refused that, so a program could try an IPv6 address first on a computer with no IPv6, and the record filled with refusals nobody had caused. Tego now makes the connection for the program on a socket that it first shuts for sending and receiving, for good: it can send nothing to an address your rules do not name, and receives no datagram from it. The record has it as an allowed line with the rule `net.lookup-probe`, and the receipt counts it with the routine socket calls, not as a connection. A program that means to send UDP to one of those three ports, or to a host your rules allow over TCP, needs an entry that says so, as before; without one its first send now fails instead of its connect. Because the address that works now comes first, a host in `net.ask` is no longer asked about once for each IPv6 address on a computer with no IPv6.
- `tego uninstall --everything` also removes what Tego made behind a link of yours that leads out of your home, for example with `~/.local/share` or a project on another disk. Tego's list (`~/.config/tego/created.json`) now keeps where each thing lay. What an older Tego made there stays, and the last screen says why and where it is. Two commands that write the list at the same moment no longer lose each other's line.
- Under `capture: uprobe`, a model's streamed answer that the agent stopped reading at its closing line is no longer recorded as cut off. Its usage is counted, and a run with a token or cost limit goes on.
- When `tego run` refuses a contract because a scan of your files ran past its time or its budget, it no longer makes the same scan a second time first. The refusal now comes after one scan.
- Ctrl-Z in a sign-in or a session that `tego setup` started left a window that took no key. The shell's prompt comes back now, and `fg` returns to the session. On a Mac or Windows, where no shell waits for the guide, the session goes on.
- The dashboard's "Rules file differs" line names a changed profile as a possible cause only when the rules file extends one.
- On Windows, `tego events`, `tego receipt` and the other commands that take a run folder now say what to do with a Windows path such as `C:\...`, as `tego setup` does, where they only said it was not a run.
- On Windows, the setup guide now says that the dashboard it started keeps Tego's Linux running, and that `tego dashboard --stop` ends it.
- `tego run <program>` where no rules file has that name says what to type: the rules that start that program and the folder they belong to, or `tego setup` when there are none. It named files to create. `tego rules check` and `tego rules edit` answer the same way.
- The dashboard no longer rates High a refused write in a folder named `hooks` that is not git's, inside a submodule's path or a project folder named `<name>.git`.
- When the run does not record a `tego lift`, `tego grant` or `tego restore` within 3 seconds, as on a busy machine, the command now says the outcome is not known yet and how to see it. It said the change would apply within a second.
- A rules file that extends one with a `net:` section no longer loses its model without a word: where the agent connects to the model itself and no entry names it, `tego compile` and the run's start warn, with the line to add.
- Behaviour change, on a Mac: the folder that `tego setup` copies into Tego's Linux is now picked in a window on the Mac, not typed in the guide, and only that folder is copied. Your home folder, a folder that holds it, and `Library` and dot folders in it are refused. Over SSH, clone the project in the VM instead. Run the install line again on the Mac to get the new `tego` command. (public issue 192)
- On a Mac, a folder copied into Tego's Linux now keeps its links as links, and nothing they point to is copied with them. A copy that stops halfway leaves no project behind, a replacement that fails keeps the old folder, and a large copy is no longer reported as a Mac that does not answer. (public issue 193)
- On a Mac, a new Linux VM now gets at most half of the Mac's memory, and the installer says how much: 4 GB on a Mac with 8 GB, and still 8 GB from 16 GB up. A VM that is already there keeps its size. (public issue 194)
- A rules file keeps its own name in every form YAML allows. `tego setup` missed the name of a rules file you give it
  when a comment followed it (`name: my-agent # mine`), and used the project folder's name instead; `tego setup` and
  `tego rules import` called a correct file wrong when it began with `---`, a comment before that, or the byte order
  mark some Windows editors write.
- On a Mac, `tego uninstall` says that the projects in Tego's Linux VM, with your agents' work, go too when you let it
  delete the VM. It named only the records and contracts (#204).
- On a Mac, `tego dashboard` and `tego setup` open only a link of the dashboard's own form.
- `tego machine check` tries the system call that every run starts with, `pidfd_getfd`. Docker's default profile refuses
  it in a container without the `SYS_PTRACE` capability; the check said that the machine was ready, and the run then
  failed. It now says what is missing and what to add (#157).
- `tego machine check` as root says when no bpf filesystem is mounted at `/sys/fs/bpf`, which every run at Plus and Max
  needs. It said that the machine was ready, and the run then failed (#157).
- The container page says what Tego needs in a Kubernetes pod, and which pods it does not run in, from a trial on one node
  (#156). It said that nobody had tried.
- `tego setup` gives a second agent in the same project, or in another folder with the same name, a name of its own
  (`app-codex`, `play-app`) and leaves the first one as it is. It asked to replace the first, and after No it offered to
  start the new agent and started the old one.
- `tego uninstall` also removes its own folder `~/.local/share/tego` when the login in it was the last thing there. The
  removal page names Codex's login among what to delete by hand: its steps left that sign-in on the machine.
- Ctrl-Z works in Codex on Linux older than 6.12 (Ubuntu 24.04, Debian 12, Linux in Windows). An agent that signals its own
  process group, as Codex and vim do to stop and a script does with `kill 0`, reaches every process of the run in that
  group and none outside it. Tego refused the whole call there, because `tego run` is in the group too.
- Ctrl-Z no longer freezes the terminal of a run at the cgroup level (Plus). Tego cannot stop there, so the shell never came
  back; the agent now goes on at once and a line says so.
- `tego setup` asks its questions as numbered lines on a terminal that reports no size, such as a serial console. It
  showed no menu there and seemed to hang.
- On a Mac, `tego uninstall` no longer prints `drop_typed: not found` before its questions, and a key typed before a question is on the screen no longer answers it.
- On a Mac, when a step of `tego uninstall` fails, the `tego` command and its `PATH` line stay, so it can be run again. A VM that is up although Lima stopped waiting for it counts as up.
- On a Mac, when Lima does not answer for Tego's VM, `tego uninstall` keeps the VM, names its folder and does not say that everything is removed; with `--delete-records` it removes nothing.
- On a Mac, `tego uninstall` says that it closed the dashboard's tunnel only when the tunnel is closed.
- On a Mac, when Tego's program is missing in the VM, every `tego` command says so and shows the line that installs it again, instead of ending without a word.
- `tego setup` loses no saved login. Saving one agent's login keeps the others' when their file could be read by other
  accounts, and closes it to them; a file that others can change stays as it is, and setup says how to go on. "Log in
  again" keeps the old login until the new one is there.
- An agent's own sign-in starts in an empty folder and not in your project, and no other program that `tego setup` starts
  has a login in its environment.
- A key pressed before a question is on the screen no longer answers it. An Enter typed while `tego uninstall` or
  `tego update` still looked around counted as yes.
- `tego uninstall --everything` names a PATH line that stays, and records that `ledger_root` keeps outside `~/.tego`. It said
  that nothing of Tego's remained. The PATH line now goes when only the Node.js that Tego brought used it.
- The list of `tego uninstall` says when an agent's sessions and sign-in go with a project's `.tego` folder, and a download of
  Node.js that was cut short is removed.
- On Windows, no `tego` command stops any more because the project folder used last cannot be opened or what names it cannot be read. The command starts in your home folder and says so in one line, and running the installer again works too.
- `tego setup` finds a name for a second agent also when the project's folder and the program both have long names.
- A disk that is full at the start of a run no longer leaves an agent with an empty settings file for good.
- `tego update` takes the installer from https addresses only, also when it is sent on to another one.
- After you allow a program to replace a file in an `fs.ask` folder, the file is no longer left deleted (#191). `git apply`,
  `git checkout`, `git stash pop`, `mv`, `install`, `cp --remove-destination` and `tar` delete the old file and then write
  the new one, and Tego asked about each step. When nobody answered the second question, the file was gone.
- On a Mac, an update writes the new `tego` command beside the old one and then swaps it in, so a failed write leaves the old command.
- The installer's package step writes its log as you, not as root.
- Text that comes from the Mac's VM is shown without control characters.
- When `TEGO_BASE_URL`, `TEGO_LATEST_URL` or `TEGO_API_URL` is set, the installer names where it downloads from.
- On a Mac, `tego rules import` works for a file whose path holds a colon, and leaves no copy in the VM when you stop it.
- On a Mac, `tego copy` says when an earlier, cut-short copy left its folder behind.
- On a Mac, `tego` says that it is still waiting when Lima or the VM takes more than a few seconds to answer.
- On Windows, running the installer again now updates Tego also while `tego` is open in another window. If Windows still refuses, the message says to close that window.
- The Windows installer takes its own programs from Windows' folder alone, and its downloads from https addresses only.
- At Basic (tier landlock) the record no longer says `refused` for the listing of a folder that was made during the run at one
  of the built-in protected places. The kernel lets its names be listed and refuses every read of a file in it, as in a folder
  of `fs.deny_read`, and the line now says so. (Part of #169.)
- The installer adds the `PATH` line for bash also when the only file that has it is a `.profile` that a `.bash_profile` hides. Before, it said that `tego` is found from your next login, and it was not.
- At Basic (tier landlock) the record said `allow` when an agent tried to open the environment, the memory maps or another
  private file of a process outside the run (`/proc/<pid>/environ` and the like). The kernel refuses that open, because the
  run may not look into a process that is not its own. The line now says `refused`, and the dashboard offers no rule for it,
  since no rule can open it. (Part of #169.)
- A host in `net.ask` is asked about on the port of the agent's model too. That port is 443 for nearly every model, and
  there Tego refused the connection with nobody asked, whenever the model's traffic goes through Tego (`capture:
  forwarder`, which `auto` picks at Basic). The refusal also named the model as the host, for an address that was not its own.
- A question about a connection names the host your rules ask about beside its address, as in `www.example.com:443
  (192.0.2.7)`, in `tego ask`, on the dashboard, in the receipt and in the live view. It showed the address alone.
- A visit to a host your rules ask about asks you once. A program that looks a name up compares the addresses it got by
  connecting a UDP socket to each, on the service's own port, and Tego refused that or asked about each of them; on a
  computer with no IPv6 it was then asked about every IPv6 address before the one that works. Now a host written as
  `tcp://host:port` is asked about when the program connects to it, and the lookup before asks nothing.
- The dashboard's forms, and `tego rule --ask` for a TCP connection, write `tcp://` before a host to ask about. An entry
  with no protocol names UDP as well: it works as before, and `tego rules check` says that it can ask once for each address
  (`ask-names-udp`).
- `tego rules create` names itself in every message and in the first line of the file it writes; it used to say
  `tego init`, the older name of the same command, which still works. A file that carries the older line is still
  known as Tego's own.
- `tego rules create --write ./` now says what is wrong with it: that folder holds `agent.yaml`, and an agent may not
  change its own rules. It names two ways on: the folders the agent works in, or `tego setup`, which keeps the rules
  outside the project. Before, it printed five long lines about the kernel. The exit code is 2 (a usage error), not 1.
- The hint `add --write src/ for a coding task` is printed only when no `--write` was given.
- A rules file or folder that others may write is refused with the whole command that repairs it, the path included.
- `tego session show tego-sample-7f3a` finds the session whatever the current folder holds. A session's name was looked
  up as a folder first, so the command failed with `permission denied` where you may not read (a service's account in
  another user's home), and a folder of that name was opened in place of the session. A folder now needs `./` in front, as it
  does for a run id, and a note on stderr says so when there is one. This holds for every command that takes a session's name.
- A host your rules allow is no longer refused because its address changed a moment ago. Tego now looks up the host names
  in your rules just before a program asks for a name, so both get the same answer. When a program still connects to an
  address Tego does not know, on a port your rules allow for a host name, Tego looks the names up at once and decides
  again before it refuses. A name question waits a quarter of a second for this at most and a connect 2 seconds; with a
  resolver that answers it is a few milliseconds. Expect more name lookups from Tego: with ten host names, two of which
  change their address, about 140 a minute while a program asks all the time, and 300 when all ten change. A service that gives every caller another address of a large pool can
  still be refused: allow its published range (GAPS C90).
- A refused address on a port you allow for a host name says why: Tego's own lookups did not return it, or had not ended,
  or were used up for that minute. The words also stand beside a refusal on a model's port and name the hosts of
  `net.ask` too.
- Every screen of the dashboard, and `tego ask standing`, name the host beside the address when a program asked to
  connect to a host in `net.ask`. Some showed the address alone.
- An agent that runs as a service stays stopped when you stop it at its memory limit. If the kernel's memory kill, a
  limit or a crash ended the run a moment before `tego session stop` did, `tego run --service` exited with that code, and
  the service manager started the agent again although the command had said "stopped". It exits 143 now; the record still
  says what ended the run.
- Two browser windows that confirm the same change to a rules file: when the answer to the second one is lost on a busy
  disk, its page shows the change with its Undo now. It said that the history had no line for it.
- **An agent that types `tego stop` or `tego gc` reads why it is refused.** Inside a run both ended with an error about a file of Tego's that the run may not open. They now say that a governed agent cannot do this, as the other commands do. A person is served as before, also on a machine where Tego cannot tell whether a process is inside a run.
- Rules learned from an agent that runs a server now let it run its server. `tego watch` records the ports and the Unix
  sockets its programs listen on, and `tego rules learn` writes them as `net.listen`. Before, the learned file named none,
  and the server's first port was refused. A record made by an older version does not show them, and the proposal says so.
- A refused port or socket gets the right advice: `tego rule <run> <seq>` and the dashboard name `net.listen` for it, where
  they named `net.allow` or offered to block a destination.
- A program that binds a Unix socket by a short name or through a link, in a file whose `net.listen` names the socket's
  full path, can listen on it at the Basic level. The bind was allowed and the listen refused.
- A tool that reads its own settings and then talks to its own daemon through a local socket, as Docker's command does, is
  no longer shown as "Secrets left". The run's page names the socket instead, because the program behind it can pass on
  what it is given, and `tego rules learn` says the same. A send to an address, one on this machine too, is judged as before.
- Rules made by `tego setup` and `tego rules create` keep what npm, pnpm, Yarn, uv, Poetry, Cargo, Bundler and Go write
  during an install inside the project (`./.tego/cache/`). These tools stop when they cannot write the folder in the
  home, so an install, or `go get` of a new module, failed with its registry allowed. Rules for Claude Code, Codex and
  Pi have all of these places from the start: in a folder that was empty then, `tego allow @npm` is all that a later
  `npm install` needs. Rules saved before are not changed.
- In the folder your saved rules are linked to, their name always means them: `tego claude`, `tego run shop`,
  `tego allow` and `tego rules edit shop` are no longer refused in `~/shop` because the project holds a program `shop`
  (as `go build` writes it), another tool's `agent.yaml`, or rules named `shop` of its own. Name those by their path:
  `tego run ./agent.yaml`. In every other folder such a name is refused as before.
- `tego claude`, `tego codex`, `tego pi` and `tego setup` put a `.gitignore` into the project's `.tego/` folder, so that
  `git add -A` takes neither the agent's sessions and sign-in nor the package caches there. A run whose rules write below
  `.tego/` makes the folder and this file again where they are missing (`git clean -fdx`, a fresh clone). Your own
  `.gitignore` is not touched, a `.tego/.gitignore` of yours stays as it is, and rules a team keeps in `.tego/agents/`
  stay visible to git.
- The line at the end of a run that refused the agent's sign-in names the way through today's guide: `tego setup`, press
  `c`, choose Login, then "Log in again". It named a question that `tego setup` no longer asks.
- Rules you took once in a folder like `~/Documents` are no longer used for each project in it: `tego claude` in a
  repository below it, or in a folder with a `package.json`, `go.mod` or the like, shows the start screen for that
  project. The packages of a monorepo keep its rules. When the rules of a folder above are used, the start says how to
  get your own: `For this folder alone: tego setup`. `tego allow` without a name follows the same rule.
- `tego claude`, `tego codex` and `tego pi` start although a host of the rules is not found from here, such as a package
  registry in a company network, and say which: `registry.npmjs.org is not found from here: the agent starts without it.`
  When it is the host of the agent's model, the line asks whether the computer is online. `tego run <name>` still ends
  there, unless you add `--offline`.
- Saved rules that cannot be read no longer end `tego setup` and `tego claude` in a list of errors: one line says what is
  wrong, the next one is the `tego rules edit` command that opens their file, and the menu of `c` offers other rules,
  another project or another agent. Another agent's rules with a mistake in them are left alone. `tego setup` and
  `tego allow` take rules whose own `.tego/` folders are gone: the next run makes them.
- Rules chosen under `c` on the start screen (Read-only review, Choose each rule) stay when you then change the project
  or the agent. They went back to Base development.
- `tego claude`, `tego codex`, `tego pi` and `tego setup` ask for the project in a hidden folder of your home (`~/.ssh`,
  `~/.config`, `~/.local/bin`), as they do in the home itself, also where the home is reached by another path (`/home` a
  link to `/var/home`). There they ended in errors, or offered the folder as the project.
- When you take another agent on the start screen, a line says that the words you typed after the first one's name are
  not given to it. A login Tego saves says which line of the file to delete, not the file, which can hold others.
- After the computer slept or changed networks, an agent's next call to its model could wait up to a quarter of an hour:
  Tego kept the old connection, and nothing noticed that it was dead. Tego now asks for a sign of life after 30 quiet
  seconds, and opens a new connection when none comes within 15. The same holds for tool servers reached over HTTP
  (#212).
- A server that closes and starts again at once on its own port no longer gets `address already in use`. This was so for
  a port that `net.listen` names, on a busy computer most of all: Tego gave its copy of the socket back too late.
- Poetry works in a project under the rules that `tego setup` writes. Tego made an empty `.venv` folder for the run,
  which Poetry takes for a broken virtual environment and stops, and virtualenv could not write its own files in the
  home. Such rules no longer name `.venv` in a project the agent may write whole, and virtualenv's files are kept in the
  project's `.tego/cache/`. Rules saved before are not changed: `tego setup` offers to write new ones.
- Text pasted while the start screen waits no longer starts the agent, in a terminal that marks a paste.
- A rules file of your own is saved as the start screen showed it, also when the file changes before you press Enter.
- The Login row says which of Codex's two logins is used: your ChatGPT plan or your API key.
- In a folder whose files you cannot change, `tego claude`, `tego codex`, `tego pi` and `tego setup` say so before they ask
  for the project.
- The line at the start of an agent names `tego setup` as the way to change its rules; `tego rules edit` stays.
- On Windows, `tego` alone prints the same short page as on Linux. `tego shell` opens the shell.
- **A change of rules can be undone even when its time ran out.** When the time for a change ended just after the rules
  file was written, on a slow or busy disk, the change stood but had no line in its history, so `tego rules undo` did not
  find it. The line is now written whenever the file is.
- **The dashboard starts on a slow computer.** `tego dashboard` and `tego setup` gave up after 15 to 20 seconds,
  although it was still starting. They now wait until it is up or has failed, say so, and show the last lines of its log
  when it failed. A script that must not wait puts its own limit in front: `timeout 60 tego dashboard`.
- **A second account on one computer gets a dashboard of its own**, on the next free port.
- **The dashboard on a phone and with a screen reader.** Lists have fewer and shorter lines on a phone, each button is
  named by what it does, the keyboard's place is kept after an answer, and "Pause updates" stops a page from changing
  while you read it.
- `tego pause` holds a run that is just asking for a file. It could fail at that moment.
- `tego claude`, `tego watch`, `tego allow` and `tego run <name>` say so when the terminal's folder does not exist any more,
  because a build or a git command deleted it and made it again, and how to get into the new one. Before, they said that
  there are no rules, or printed the errors of rules for a folder that is not there.
- **`tego uninstall --everything` says that your records go too, and Enter alone keeps everything.** It listed the records
  under "kept", and one Enter then deleted them. The one question now names them, as with `--delete-records`, and only a
  typed `y` is a yes. `--yes` answers for a script, as before.
- `tego uninstall --everything` also takes the copies Python compiled of the test project's own files, so the folder goes when
  you only ran its tests. What it says at the end now names only what it removed.
- The next step after `tego watch` and `tego rules learn` can be typed as printed. It ended in `--allow-host <host>`, which a
  shell refuses as a syntax error; the sentence above the command now says what `--allow-host NAME` does.
- `tego rules check` no longer says of rules `tego setup` wrote that an entry is covered by another and should be removed. The
  folders it named (`./.tego/tmp/`, `./target/`, `node_modules`) are ones the run makes for the agent's programs.
- `tego rules import` takes rules that ask before a file of the project is read (`fs.ask_read: [./key.txt]`). It refused them
  because the file is not there where the rules are checked. The comparison with saved rules says "7d" for a time of seven
  days, where it printed nanoseconds.
- After you paste an API key, `tego setup` and `tego claude` say that the key is in place and that the agent checks it when it
  starts. They said "Logged in" for any key, a wrong one too.
- A session's name that no session has is answered as a name: `no session is named "shop-7f3a"; tego session list shows
  the names`, where `tego session stop`, `pause`, `resume`, `show` and `tego events` said that it is not a run id. A name
  that two sessions have lists both run ids. A mistyped run id is refused as before.
- `tego ask` prints `connect` once on the line of a held connection (it printed `connect connect`); the same for any
  request whose kind of hold and operation are one word. The ask id stays the second word of the list; `--json` is
  unchanged.
- A name no rules have, as in `tego run nope`, says to save a rules file with `tego rules import <file>` or to make rules
  with `tego setup`. It said to create a file in the registry by hand, and where the umask is 002 such a file is
  group-writable and then refused.
- A refused `tego rules edit` says how to go on from the text it kept: `tego rules edit FILE.rejected`, then
  `tego rules import FILE.rejected` for saved rules, or a copy over your own rules file. Editing the kept text and being
  refused again keeps it under the same name.
- The dashboard's "Check this machine" step is ticked off once `tego machine check` has run. On a machine where `tego` is not on
  the dashboard service's own PATH, as after the installer's guide, it said "not checked since this machine started" for ever.
  Run `tego dashboard` once after the update.
- A session whose rules ask for nothing no longer reads as a machine that cannot ask: `tego status` says `ask (started only by
  rules that ask)`, and the dashboard's "This machine" page says "Not used in this run". That page no longer advises a setup
  step for a check that Basic does not provide in this edition.
- `tego uninstall --everything` asks before it removes your services and an agent's sessions, and Enter is a no, also when no
  records and rules are left. Enter used to be a yes there.
- A script of your own that ends with an error under your rules is told which saved sign-ins it did not get, and how to pass
  one. Its start no longer says so each time.
- `tego approve` and `tego deny` given the first characters of an ask id print the request they answer above the answer.
  `tego rules import` takes the file `tego rules edit` kept as `<name>.yaml.rejected` under its first name.
- `tego allow <host> <rules>` works for rules that `tego rules import` saved. It refused them when they let the agent write
  `./`, because it checked them in the folder the saved copy lies in. For the same reason the setup steps of the dashboard
  and of `tego setup` called such rules wrong before their first run. Started from a folder that holds them, the home folder
  for example, saved rules say to go to the agent's project first.
- **A program that looks for a `.env` file that is not there no longer counts as having read a secret.** The record says that
  no file had the name (`absent`, record revision 43), and neither the receipt nor the dashboard lists it as a sensitive read.
- `Watch it live` gives a link only when the dashboard answers, and otherwise the command that starts it: `tego dashboard`.
- `tego uninstall --everything` also removes the `.tego` folder that `tego claude`, `tego codex`, `tego pi` or a session made in
  a project. It knew only the one of `tego init`.
- "Asked you" counts the questions a person was asked. An answer given for always, used again, is counted apart in the receipt.
- A session started with `sudo` names the commands that reach its questions. `tego allow`, typed with `sudo`, says to type it
  without, instead of changing root's rules.
- The start of a command's name, and a slip after `tego rules`, lead to the command that was meant: `tego rules hist` to
  `tego rules history`.
- **The setup guide's last lines are no longer written over older ones.** After a program it had started, and after a run that ended
  by a signal, Ctrl-C included, Tego left the alternate screen even when it was not in use. GNOME's terminals, xterm and the
  Windows console then put the cursor back to the top of the screen. Its place is now saved first (#216).

### Removed

- **The versions before v0.2.0 are outdated, and their files are no longer offered.** All of them have security problems
  that this release repairs. Their notes stay below, so you can see how Tego got here. A copy you have keeps working and
  keeps its licence.
- `tego start` is retired: `tego setup` is the guide, with the same questions. Scripts that typed `tego start` now
  type `tego setup`.
- The inactive business-rules pieces that the release candidates carried (a rule evaluator, its test vectors and its
  design notes) are not part of the open-source release. A contract that names `business_rules` is refused, as it was:
  the run does not start (exit 125) and Tego says that business rules are not part of this build.
- maze is no longer built or released. The release has 13 files instead of 22; the last release with maze is v0.1.3.
- The component notes under `docs/p0` are no longer part of this repository. The repository's checks require the
  seven public specifications under `spec/` instead; the few checks that could only read those notes are skipped
  by name in the skip lists under `test/`.

### Known limits

What this release does not do, or has not proved, in plain words.

- The first root-tier run (cgroup and bpflsm) when nothing of Tego is loaded in the kernel takes ten seconds or more
  before the command starts. Medians of 12 cold launches were 9 to 15 seconds in earlier test guests, 16 to 18 seconds
  in a four-CPU guest on a busy host (measured for this release), and 18 to 25 seconds in a two-CPU guest on a busy
  host (single launches 14 to 34 seconds), where about 13 seconds was kernel CPU for checking and loading Tego's
  programs. It was not measured on a quiet host. The part of the kernel check that is about the kernel's hooks is
  kept until the next boot for every root process of the same binary that holds every capability, whatever its cgroup; a
  different terminal scope or a service checks only its own place, and the time that takes is not measured on a real
  kernel yet (the change is unit-tested). A run started while another root-tier run is
  alive, or within `bpf.linger` (5 minutes by default) of the last one ending, skips the program loads and started in
  about 0.1 seconds in test guests; after that it loads them again, about 6 seconds of the cold start in the 6.17
  guest. Tego prints a `[startup-wait]` note after about one second. In the four-CPU guest, where `bpf` is in the
  security-module list, this release saved about 4 to 5 seconds of it, and elsewhere it changed nothing. Tier
  landlock, the tier an ordinary user runs at, runs no BPF probe, loads no kernel programs and started at once (0.03 to
  0.06 seconds).
- `tego rules` on the command line has a floor near 150 ms for a run of 55,000 lines, because it scans the whole record
  each time. The dashboard's Rules page does not pay it: it reuses the dashboard's own copy of the run.
- A root-tier run's launcher uses memory you should plan for, and we have measured it only in test guests: kernel 6.17,
  Debian 13's kernel 6.12, and RHEL 9's kernel 5.14. One launcher on its own holds about 86 MB on 6.17, about 110 MB on
  Debian 13's kernel and about 100 to 120 MB on RHEL 9's kernel (tier cgroup, 3 GB guest). When 32 run at once, each one's
  share of memory is about 34 MB on 6.17 and about 38 MB on Debian 13's and RHEL 9's kernels, so scale from those shares.
  In 3 GB guests that already held 0.9 GB of shared memory, 32 root-tier runs at once took about 1.40 GB of the guest's
  available memory on 6.17, about 1.65 GB on Debian 13's kernel and about 1.64 GB (tier cgroup) to 1.68 GB (tier bpflsm)
  on RHEL 9's kernel, and all 32 finished. In 2,560 MB guests with the same 0.9 GB, 32 runs did not fit on any of the
  three: the kernel killed launchers or agents (3 to 9 of the 32 on 6.17, 12 to 27 on Debian 13's and RHEL 9's kernels).
  So 3 GB is the smallest size we know holds 32 concurrent runs on all three, and 2,560 MB is known not to. On RHEL 9's
  kernel and Debian 13's kernel, this release is the difference between running out of memory and fitting at 3 GB; on
  6.17 there is no measurable change. Sizes between 2,560 MB and 3 GB, and guests that hold less shared memory, are not
  measured.
- A file that `tego rules edit` saves is in the change history, and `tego rules undo` can undo it, unless the writer
  that keeps the history refuses the file (one that is not yours alone, one every user can write, one under Tego's own
  folders) or the machine has no ledger root yet. Such a file is saved, and the output says it cannot be undone.
- A run started with sudo can be changed live only as root: your own `lift`, `grant`, `block`, `mcp` and `route` say
  "repeat with sudo", and the dashboard cannot show or change such a run.
- Inside Docker's default settings, and on Debian 12, Tego cannot read the kernel's security-module list itself, so held
  file opens are refused there unless the list is handed in: by the image's entrypoint (started as root with the
  settings of `examples/container/compose.yaml`) or by a read-only bind of the host's list named in `lsm.list_file`. A
  container whose entrypoint cannot read the list and has no bind keeps refusing. The launch note and `tego doctor` say
  which way failed and what can change.
- Under heavy record loss, a refused program start can appear in the record as `observed`, `failed: Permission denied`,
  not as `refused`, because the line that names the refusal was lost. The line now says so: it names the gaps of the run
  that lost records its decision may be among (`decision_lost`), and the receipt counts it in a figure of its own,
  neither as a refusal nor as a program that ran. The record cannot say whether Tego or another security module refused
  that start. The line is marked only when a stated loss fell in the time of that attempt; the time of a loss is only as
  narrow as the readings of the kernel's lost counter (one every flush interval, 5 seconds by default, and one at each such
  failed start), so a start that failed within one flush interval plus the recorder's lag after a loss, and began before the
  reading that saw it, can carry the mark though the loss came first, and a loss the recorder could not place counts for
  every start it could precede. The mark on each line is the record's answer; the windows on the gap line are a summary
  that may be wider. A run recorded by v0.2.0-rc.1 or rc.2 (record revision 41) marks every later start after one loss,
  and its receipt says so.
- On kernels older than 6.2 (Landlock ABI below 3), a `truncate` of a file under a live block is refused with `EPERM`, not
  the `EACCES` the decision plane gives. The file is not truncated either way, and the record has a `refused` line for
  it under the rule `landlock-no-truncate`, not under the live block's rule. The same refusal covers a truncate the
  rules allow, because the first-tier filter cannot read the path safely. At tier landlock, a `ftruncate` of a
  descriptor that was opened for writing before a live block began is neither refused nor recorded.
- At tiers cgroup and bpflsm, an unblock for a while (`tego unblock --for` or `--until`) of a path, read or write block
  has two limits left. The kernel's row for a file holds one start instant for reading, writing and moving it, so where
  another block shares the file the kernel refuses what the unblock lifts from the earliest instant of the row: from now
  when the other block is in force (with a read block in force and a write block lifted for a while on the same file,
  writes stay refused through the window), and from the other block's instant when it comes back first (a read block lifted
  until 12:05 and a write block lifted until 12:10 let writes pass until 12:05 and refuse them from then). A class can also
  be refused whole for the run when a block's objects cannot be keyed (a link loop in its path, a full block map, all the
  block ids given out), which holds every lifted block's class. The launcher says each hold in one `live-unblock-held` line
  (the block's value, what the kernel keeps refusing, on how many of its objects or on every file of the run, from when
  when that is later than now, until when, and why), written after the unblock's `live-block-removed` line and shown under
  the block in `tego block --list`, and one `live-unblock-held-ended` line when a hold stops before its limit does; a
  launcher that starts again reads the record to know what was said. A refusal in the window names the block that is in
  force, not the one that was lifted. The kernel also keeps time on a clock that a time namespace's boottime offset shifts
  from the launcher's. A launcher that can read that offset for certain gives the kernel the instant on the kernel's clock.
  One that cannot (the offsets file unreadable or malformed, or `/proc/self` not resolving) makes no `live-plane-clock`
  mark in the run's folder, and `tego unblock` and the dashboard refuse a timed unblock of a file block there in words
  (`[plane-clock]`, exit 1, nothing written: unblock it without a time limit); a timed unblock an older writer placed
  anyway stays refused in the kernel, and its `live-unblock-held` line says the launcher cannot read its time namespace's
  boot offset. Nothing is let through that a block refuses. Runs started by an earlier build (v0.1.3 and the release
  candidates) keep the earlier behaviour until they are started again: no refusal, no hold lines. An older tego counts the
  hold lines among the gaps of a run's record, where this release counts them as live changes. A plain unblock, a block
  with a time limit of its own and tier landlock are not affected.
- Some paths of the plane's live blocks have no run on a real kernel: a run that gives out all 16,383 block ids (the
  class refused whole that ends in is the one the full block map shows on a real kernel; the count itself is a unit
  test), two names whose keys collide over the whole 63-bit hash (the kernel's answer to a key another row holds is
  shown by changing a row's identity in the map instead), and arm64, which has no run at all.
- Inside a container or a private cgroup namespace, the cgroup limits above the container cannot be read, so
  `applied_limits` leaves them out and the log says why. Root-run limits cannot tell btrfs subvolumes apart.
- `tego ask` on a run whose ask socket is gone still exits 1 with `[not-found]` (scripts depend on the code); it now says
  that the run has ended or is ending. It says the same when a live run's socket was removed by hand.
- The reason channel (the Claude Code hook) is tested without a real Claude Code session.
- The CI receipt's signing was not tried with real GitHub permission delegation. On a Mac, this version ran from the
  install to `tego uninstall` on a hosted Intel Mac (macOS 15). On Apple silicon an earlier version was walked through by
  hand, and only the installer's own tests ran for this one. The Windows walk-through ran in a Windows 11 guest
  over SSH on the published v0.2.0-rc.1 files, with the install line fetched over HTTPS from the release; the launcher's
  request to keep a command open was seen in that output, not in a real console window. The walk used no real keyboard,
  mouse or desktop session (so no browser was seen opening), no signed executable, no Windows 10 and no ARM64, and the
  Windows changes made after v0.2.0-rc.1 were checked in a Windows guest once, not walked again in full.
  Windows is unsigned and not fully qualified.
- On Windows, until you type `tego dashboard --stop`, the dashboard started by `tego dashboard` keeps Tego's Linux
  running (measured for 75 seconds, no longer; `tego setup` starts the same unit the same way and was not measured).
  `--stop` was measured in one guest, with the dashboard and with one detached run. It counts the runs of your own
  Linux user that `tego session list` shows: a run it does not count (root's, another account's, one with its own
  `--ledger`, a scheduled agent between two of its runs) no longer keeps Tego's Linux up after `--stop`, so Windows can
  stop it, which ends such a run; keep a `tego` command or a Linux shell open while such work runs, as the sentence at
  the start of `tego setup` says. `--stop` refuses and leaves everything up when `TEGO_CONFIG` is set in Tego's Linux.
  The message of a dashboard that did not start, with the log's last lines, is unit-tested and not yet seen on Windows. A rules path given as `/mnt/c/...` was found in the guest to print the bare refusal, because
  Tego's distribution has an empty `/mnt/c` folder; that is fixed and unit-tested, but was not seen on Windows (the
  other Windows path forms were).
- Root-only local approval (`local_roles: owner_only`) was qualified in one Ubuntu 25.10 guest.
- The update from v0.1.3 was tried with the published v0.2.0-rc.1 files, installed over the network on Ubuntu 24.04 (the
  old runs still list and verify, a new run records and verifies), and with release files built from this release's code
  on Ubuntu 24.04 and Debian 13, the last time on 2026-12-26 with the files of v0.2.0 on Ubuntu 24.04. What the notes say about v0.1.3 reading this
  release's records comes from running v0.1.3's ledger and record code, not its command line.
- A baseline in the machine config is read, compiled and recorded, but an enforcing launch with a nonempty baseline is
  refused. A contract that names `business_rules` is refused at run start.
- A Kubernetes pod under containerd has none of the marks Tego looks for (`/.dockerenv`, `/run/.containerenv`, a
  `container` variable in process 1's environment), so it is told as a host and keeps the host's words: the systemd
  cure there does not apply, and the container guide's settings do.
- `docs/user/container.md` and the install guide's container section describe a Docker flow that was proved on Debian 13
  (Docker 26) and Ubuntu 24.04 (Docker 29) at tier landlock only. The words for an unreadable security-module list were
  also checked on Debian 12. The published image itself was not pulled in those runs: they built it from the repository.
- Three faults were seen once in test guests and not explained: an exec rule's pin missing on Amazon Linux 2023,
  `tego doctor` killed by SIGKILL on Fedora, and a startup stall under SELinux with an isolated cgroup.
- A budget over a window (`limits.window`) cannot count spend that no record holds: what a launcher killed with its
  agent never wrote, responses the record dropped, runs a person deleted, and a wall clock set forward past the window.
  Its count is read from files of the same account, so it relies on the run being held (landlock or above), which keeps
  the agent from writing its own earlier records. A window is refused in a record-only run. An observe-only run of another agent on the same account can hold the
  agent's window lock or change its mode; that only makes later starts of the agent refuse, and it never lowers the
  count. A restart into a full window ends at its first model response, so a service with `Restart=on-failure` stops
  after its start limit until `systemctl --user reset-failed`.
- Two interrupts sent separately to the `tego run` command and to its launcher, rather than from the terminal, count as
  one; send the second to the same process, or press Ctrl-C again. The same holds for SIGQUIT (Ctrl-\): two sent
  separately count as one, and a copy of either key that reaches the `tego run` command after it has stopped listening,
  just after a forced stop, ends it by the default action: status 130 for Ctrl-C, and for Ctrl-\ a dump of Go's
  goroutines and status 2.
- A budget (`limits:`) stops a run by ending it, and from the moment the limit is crossed Tego's forwarder admits no new
  model request (403, recorded as refused, nothing sent to the model): none is admitted once the limit line is recorded,
  though a request admitted just before can be written after it, with an earlier `mono_ns`, and a refusal just before it. Requests already in flight when the limit is crossed still finish and are recorded, and so can the answers the agent gets in the time the record trails it. A budget is counted from the record, so an agent that calls without pausing keeps being answered until the record has counted the answer that crosses the limit, and nothing is admitted once the limit line is recorded. Measured with a test model that answers instantly: 0 to 4 responses after the limit line on a quiet host, 30 in one run and 118 of 200 calls in another on loaded hosts (the whole loop took about half a second). With a real model, which takes seconds per answer, that is zero or one call. Nothing but the record pipeline's speed bounds that time: its queues are bounded in events, not in time. A tunnel (`net.proxy` CONNECT or WebSocket) that is already open keeps carrying traffic until
  the run ends. A model reached other than through the forwarder (a contract that pins `capture: uprobe`, or a host the
  contract lets the agent reach directly) is not refused: its budget ends the run, and calls made before the kill lands are
  still answered.
- `limits.tokens` and `limits.cost_usd` count model answers only in the API styles Tego reads, named by the `models:`
  entry's `provider`: Anthropic, OpenAI, Azure OpenAI, Mistral, Gemini, Amazon Bedrock, Ollama and Cohere
  (`docs/user/model-routes.md`). An answer whose usage Tego cannot read ends the run at that answer, exit 125, with the
  closing lines saying why: for example a streamed chat completion whose client did not ask for usage in the stream
  (`stream_options: {"include_usage": true}`; Tego never changes a request; LangChain's `ChatOpenAI` does not ask with a
  custom base URL, so set `stream_usage=True`), an answer longer than the 8 MiB Tego keeps of a body, or an API of
  another provider. A cancelled or cut OpenAI-style stream, and a Responses answer that closed incomplete or failed
  without usage, is charged a bound when its request states a maximum output, and the run goes on; the record marks it
  (`input_bound`, `output_bound`), and a server that applies no stated maximum may have generated more. With no stated
  maximum, or where the request names content the server holds, the run still ends. Leave `tokens` and `cost_usd` out for
  an agent that calls an API Tego does not read, as `tego rules check`'s `[budget-uncounted]` warning says.
  `examples/prices.example.yaml` prices Claude models only (`examples/prices.providers.example.yaml` has OpenAI's and
  Gemini's); a model the table does not name is charged at its dearest rates. Counting for the styles other than
  Anthropic's has not been run with a real client.
- The receipt counts a refused action as the kernel and Tego saw it, not as the agent meant it. A Python agent that tries
  to start a program that is not allowed shows two refusals (the program is tried under `/usr/bin` and under `/bin`), and
  the agent's Python process makes one bind to `[::1]` port 0 in its first moments, before any tool runs, that a contract
  with a `net:` section refuses (recorded, unattributed), so a run whose tools were refused four times says "refused 6".
- Tego's own test suite has a few load-sensitive tests that can fail on a very busy machine.
- `tego adopt --boundary` can let one program start without the `exec.allow` check. A process that is in the middle of an exec at the moment Tego moves it into the run is not held to the contract's `exec.allow` for that one exec: the kernel checks a program before it loads it, and that check ran before the move. Tego does not stop a process while it moves it, and the run records it, naming the program: a `gap` line `adoption-exec-in-flight` carries the program the process runs after the move, and the process's `exec` line names that program too. The next exec of that process, and every file rule, hold from the move.

### Upgrading from v0.1.3

- Update by running the install line again. A run keeps the rules and the record revision of the build that started it,
  so stop and restart the runs you want under this release's fixes, and stop and start the dashboard the same way.
  Before you turn on `local_roles: owner_only`, stop every run that v0.1.3 or an earlier release started.
- Your records. A ledger says its own revision in `run_start.record_minor`. v0.1.3 writes revision 30. This release
  writes revision 43 on every launch and every adoption, whether or not a live block comes later. Revision 43 holds
  everything that revisions 31 and 39 to 42 add. Revisions 32 to 35 are declared and validated but no release writes
  them, 36 and 38 are reserved and refused, and this build also reads 37. A ledger that v0.1.3 wrote reads and verifies
  in this release unchanged, and no record is rewritten. Guests on Ubuntu 24.04 and Debian 13 showed it: the published
  v0.1.3 was downloaded without an account, its signature checked and installed, two runs were made, and release files
  built from this release's code were installed over it with the installer. The old runs' records and receipts verified
  with the new build, the old runs were listed and the old refusal read, the old chain log stayed the front of the new
  one, and the old rules file compiled and passed `tego rules check`. A new run was recorded, refused what its rules
  refuse and verified, and the old records still verified after it. `tego uninstall` then removed the programs and left
  `~/.tego` and `~/.config/tego` as they were. No dashboard or agent service was running during that update.
- The fields that revision 41 adds are optional and none is removed or renamed: `run_start.home` (the home the run
  resolved), `run_start.applied_limits` (the kernel limits the scope holds), the machine baseline block (when a
  baseline was configured), `run_start.contract_source.learn` (the history `tego rules learn` writes), and on a live
  block's gap line `live_block.addrs` and `live_block.addrs_more` (the addresses a block by name was enforced on) and
  `live_block.note` (a lift's note).
- An older build reading a new record. A v0.1.3 reader reads and verifies a revision 41 ledger: a test that runs v0.1.3's
  ledger and record code on such a ledger read every line and passed the chain check, and the record
  code accepted a lift line with a note. It ignores the fields it does not know, so it shows none of them. A v0.1.3
  launcher refuses `tego lift --note` in words. This build, in turn, refuses a ledger whose `record_minor` it does not
  list (36, 38 or anything above 43) as an unsupported revision. This was checked at the ledger and record layers
  with test code, not with the v0.1.3 command line on a ledger from this release.
- Your rules files. The contract schema stays at `version: 0`, and no field is removed or renamed. It gains two optional
  fields: `learn` (the history `tego rules learn` writes, never a grant) and `business_rules`, which is reserved and refused (see Removed). A rules file
  that compiled under v0.1.3 compiles unless one of these refusals applies: a rules file on a file system that
  anything outside Linux can edit; a grant or deny that Tego cannot keep across the other names of a path (the refusal
  names the file and the other name); a `net.ask` entry for a `unix:` socket that a built-in refusal always refuses;
  on WSL, a grant that would give a run WSL's Windows launcher; and a machine config layer that is unreadable or has
  the wrong owner or mode, which now stops launch and compile commands. `tego rules check` tells you which.
- Scripts. JSON `fix` and `next` fields name the new commands. Compare them with the new names, or keep calling the old
  commands, which still work.

### Record `v`
1 (`spec/record/v1`, record minor 43)

### Contract schema
0 (`spec/agent/v0`; from v0.2.0 fields are only added, `docs/VERSIONING.md` section 3)

### Kernel minimums
Linux 5.14 with Landlock ABI 2 or newer, which is Linux 5.19 or a backport such as RHEL 9's 5.14; tested from 6.1 and on
RHEL 9 and 10, as AlmaLinux 9.8 and 10.2, with what ran where in `docs/TIERS.md` (tier 1: ABI 1 is unsupported,
and features are gated per ABI, see `spec/backend/CAPABILITIES.md`;
tier 2 needs root and cgroup v2; tier 3 needs root and `bpf` in the LSM list). A unix socket under an `fs.write` path is
admitted without a `unix:` entry only with the kernel's socket diagnostics for `AF_UNIX` (`CONFIG_UNIX_DIAG`, built in
or the loadable `unix_diag` module); without them such a socket is refused `unix-origin-unread`, and `tego doctor` says so.
Syscall outcome hooks require readable tracefs event formats with an eight-byte `ret` at offset 16; unsupported
or unverified layouts withhold root tiers. The kernel version minimum is unchanged.

## v0.2.0-rc.7 - 2026-12-04

*Outdated, as is every version below: use v0.2.0 or newer.*

This is the seventh release candidate for v0.2.0, with the changes listed under v0.2.0 above. Since v0.2.0-rc.6 it brings:
one guide, `tego setup` (`tego start`, the name the earlier candidates gave it, is retired and says so);
`tego rules import`, which saves a rules file or an https link to your saved rules, and a guide that offers saved rules
and links an agent to its project, so `tego run`, `tego rules check` and `tego rules edit` by name work there from any
folder; on a Mac, a guide that copies a folder from the Mac into Tego's VM, a new VM with 8 GiB of memory, and an install
that says how long the first VM takes; an example contract for an agent that works on a Kubernetes cluster with
`kubectl`; three fixes from the first runs of a real Claude Code under Tego (a path-only open is no longer counted as a
read of a sensitive file, Claude Code's own housekeeping is no longer refused, and in print mode a note from Tego no
longer takes the place of the answer; public issues 145 to 147); and a record that tells the listing of a read-denied
folder at the no-root tier from a refusal, with a run page that names every refusal (public issues 161 to 163); and a
dashboard whose pages no longer fail to load while a rename whose names hold several arrows waits for an answer (found
by the nightly fuzz job, public issue 198). Known
in this candidate: on a Mac, while `tego setup` runs, the Mac's `tego` command copies the folder the guide in the VM asks
for and does not ask again on the Mac, so run `tego setup` before you start a program you do not trust in the VM
(`docs/INSTALL.md`). Use v0.1.3, or wait for v0.2.0, unless you are testing the release itself.

### Record `v`
1 (`spec/record/v1`, record minor 42)

### Contract schema
0 (`spec/agent/v0`; from v0.2.0 fields are only added, `docs/VERSIONING.md` section 3)

### Kernel minimums
Linux 5.14 with Landlock ABI 2 or newer, which is Linux 5.19 or a backport such as RHEL 9's 5.14; tested from 6.1 and on
RHEL 9 and 10, as AlmaLinux 9.8 and 10.2, with what ran where in `docs/TIERS.md` (tier 1: ABI 1 is unsupported,
and features are gated per ABI, see `spec/backend/CAPABILITIES.md`;
tier 2 needs root and cgroup v2; tier 3 needs root and `bpf` in the LSM list). A unix socket under an `fs.write` path is
admitted without a `unix:` entry only with the kernel's socket diagnostics for `AF_UNIX` (`CONFIG_UNIX_DIAG`, built in
or the loadable `unix_diag` module); without them such a socket is refused `unix-origin-unread`, and `tego doctor` says so.
Syscall outcome hooks require readable tracefs event formats with an eight-byte `ret` at offset 16; unsupported
or unverified layouts withhold root tiers. The kernel version minimum is unchanged.

## v0.2.0-rc.6 - 2026-12-02

This is the sixth release candidate for v0.2.0, with the changes listed under v0.2.0 above. Since v0.2.0-rc.5 it brings:
a budget limit whose gate closes before the breach is logged (a looping agent could be given more model answers for some
milliseconds after its limit); a status that no longer shows the state from before a launch for one look (public issue
142); a dashboard that shows a waiting request once, says "Still checking" for a draft it has not checked yet and never
offers to save one, and names an unchecked record as needing you (public issue 139); a `tego uninstall --everything`
that deletes only through the folder it checked; on Windows an install folder that is emptied item by item, with links
removed as links; small fixes in `tego scan` and `tego doctor`; and the code of scan, the command line, the dashboard, the
doctor and the checks in smaller steps, with no change in what they do. The business-rules pieces that earlier
candidates carried, inactive, are no longer part of the open-source tree: a contract that names `business_rules` is
refused, as it was. Use v0.1.3, or wait for v0.2.0, unless you are testing the release itself.

### Record `v`
1 (`spec/record/v1`, record minor 42)

### Contract schema
0 (`spec/agent/v0`; from v0.2.0 fields are only added, `docs/VERSIONING.md` section 3)

### Kernel minimums
Linux 5.14 with Landlock ABI 2 or newer, which is Linux 5.19 or a backport such as RHEL 9's 5.14; tested from 6.1 and on
RHEL 9 and 10, as AlmaLinux 9.8 and 10.2, with what ran where in `docs/TIERS.md` (tier 1: ABI 1 is unsupported,
and features are gated per ABI, see `spec/backend/CAPABILITIES.md`;
tier 2 needs root and cgroup v2; tier 3 needs root and `bpf` in the LSM list). A unix socket under an `fs.write` path is
admitted without a `unix:` entry only with the kernel's socket diagnostics for `AF_UNIX` (`CONFIG_UNIX_DIAG`, built in
or the loadable `unix_diag` module); without them such a socket is refused `unix-origin-unread`, and `tego doctor` says so.
Syscall outcome hooks require readable tracefs event formats with an eight-byte `ret` at offset 16; unsupported
or unverified layouts withhold root tiers. The kernel version minimum is unchanged.

## v0.2.0-rc.5 - 2026-12-02

This is the fifth release candidate for v0.2.0, with the changes listed under v0.2.0 above. Since v0.2.0-rc.4 it brings:
a security fix: a run could read the sign-ins saved with `tego start`, and a run of one agent was handed the others'
(the first entry under Security above says who is affected and what to do); `tego uninstall --everything`, which also
removes what Tego made outside its own folders, so that the machine is as it was before Tego (public issue 138);
`tego update`; a reinstall that finds your earlier records; services that are skipped, not failed, when the two programs
were deleted by hand; and on Windows a `tego uninstall` that deletes its folder before it says so and puts your command
path back exactly as it was (public issue 141: on v0.2.0-rc.4 the folder could stay when the window or session ended at
once; installing this candidate over it cleans it). Use v0.1.3, or wait for v0.2.0, unless you are testing the release
itself.

### Record `v`
1 (`spec/record/v1`, record minor 42)

### Contract schema
0 (`spec/agent/v0`; from v0.2.0 fields are only added, `docs/VERSIONING.md` section 3)

### Kernel minimums
Linux 5.14 with Landlock ABI 2 or newer, which is Linux 5.19 or a backport such as RHEL 9's 5.14; tested from 6.1 and on
RHEL 9 and 10, as AlmaLinux 9.8 and 10.2, with what ran where in `docs/TIERS.md` (tier 1: ABI 1 is unsupported,
and features are gated per ABI, see `spec/backend/CAPABILITIES.md`;
tier 2 needs root and cgroup v2; tier 3 needs root and `bpf` in the LSM list). A unix socket under an `fs.write` path is
admitted without a `unix:` entry only with the kernel's socket diagnostics for `AF_UNIX` (`CONFIG_UNIX_DIAG`, built in
or the loadable `unix_diag` module); without them such a socket is refused `unix-origin-unread`, and `tego doctor` says so.
Syscall outcome hooks require readable tracefs event formats with an eight-byte `ret` at offset 16; unsupported
or unverified layouts withhold root tiers. The kernel version minimum is unchanged.

## v0.2.0-rc.4 - 2026-12-01

This is the fourth release candidate for v0.2.0, with the changes listed under v0.2.0 above. Since v0.2.0-rc.3 it brings:
a fix for a saved agent login that reached every new terminal (public issue 121: if you used an earlier candidate, run
`tego start` once, or follow the install guide's row for an agent that asks to log in every time); installers for Linux
and Windows that say what they do in a dozen plain lines, check and repair on a second run, and name the one thing to do
when something goes wrong; a five-line `tego doctor` (the full report is `tego doctor --verbose`), a plain ending for
every run and a receipt that starts with a summary; a `tego uninstall` that never leaves a service without its program
and says what remains; a dashboard that starts again after it was killed; and a root-tier run that no longer makes your
own listings fail. Use v0.1.3, or wait for v0.2.0, unless you are testing the release itself.

A security problem in this candidate is fixed in v0.2.0-rc.5 (a run could read the sign-ins saved with `tego start`: the
first entry under Security in the v0.2.0 section). Use v0.2.0-rc.5 or later.

### Record `v`
1 (`spec/record/v1`, record minor 42)

### Contract schema
0 (`spec/agent/v0`; from v0.2.0 fields are only added, `docs/VERSIONING.md` section 3)

### Kernel minimums
Linux 5.14 with Landlock ABI 2 or newer, which is Linux 5.19 or a backport such as RHEL 9's 5.14; tested from 6.1 and on
RHEL 9 and 10, as AlmaLinux 9.8 and 10.2, with what ran where in `docs/TIERS.md` (tier 1: ABI 1 is unsupported,
and features are gated per ABI, see `spec/backend/CAPABILITIES.md`;
tier 2 needs root and cgroup v2; tier 3 needs root and `bpf` in the LSM list). A unix socket under an `fs.write` path is
admitted without a `unix:` entry only with the kernel's socket diagnostics for `AF_UNIX` (`CONFIG_UNIX_DIAG`, built in
or the loadable `unix_diag` module); without them such a socket is refused `unix-origin-unread`, and `tego doctor` says so.
Syscall outcome hooks require readable tracefs event formats with an eight-byte `ret` at offset 16; unsupported
or unverified layouts withhold root tiers. The kernel version minimum is unchanged.

## v0.2.0-rc.3 - 2026-11-30

### Yanked

Withdrawn on 2026-12-01. In this candidate, saving an agent's login in `tego start` also put that login into every new
terminal (public issue 121). Its release files and its tag are removed; use v0.2.0-rc.4 or later. If you installed it, run
`tego start` once with a newer candidate, or follow the install guide's row for an agent that asks to log in every time.

This is the third release candidate for v0.2.0, with the changes listed under v0.2.0 above. Since v0.2.0-rc.2 it brings:
installers for Linux and Windows that recover by themselves or say the one command to run; the kernel check's answer kept
once per boot for the whole machine, so a second terminal or service no longer pays for it again; a record split into
segment files read by every command, the dashboard, the receipt and the CI step (no build writes one yet); record
revision 42; Ctrl-\ as a stop key; and the fixes for what testing of v0.2.0-rc.2 found. A v0.2.0-rc.1 or v0.2.0-rc.2
build refuses a revision 42 record: update it. Use v0.1.3, or wait for v0.2.0, unless you are testing the release itself.

### Record `v`
1 (`spec/record/v1`, record minor 42)

### Contract schema
0 (`spec/agent/v0`; from v0.2.0 fields are only added, `docs/VERSIONING.md` section 3)

### Kernel minimums
Linux 5.14 with Landlock ABI 2 or newer, which is Linux 5.19 or a backport such as RHEL 9's 5.14; tested from 6.1 and on
RHEL 9 and 10, as AlmaLinux 9.8 and 10.2, with what ran where in `docs/TIERS.md` (tier 1: ABI 1 is unsupported,
and features are gated per ABI, see `spec/backend/CAPABILITIES.md`;
tier 2 needs root and cgroup v2; tier 3 needs root and `bpf` in the LSM list). A unix socket under an `fs.write` path is
admitted without a `unix:` entry only with the kernel's socket diagnostics for `AF_UNIX` (`CONFIG_UNIX_DIAG`, built in
or the loadable `unix_diag` module); without them such a socket is refused `unix-origin-unread`, and `tego doctor` says so.
Syscall outcome hooks require readable tracefs event formats with an eight-byte `ret` at offset 16; unsupported
or unverified layouts withhold root tiers. The kernel version minimum is unchanged.

## v0.2.0-rc.2 - 2026-11-26

### Yanked

Withdrawn on 2026-12-01. In this candidate, saving an agent's login in `tego start` also put that login into every new
terminal (public issue 121). Its release files and its tag are removed; use v0.2.0-rc.4 or later. If you installed it, run
`tego start` once with a newer candidate, or follow the install guide's row for an agent that asks to log in every time.

This is the second release candidate for v0.2.0, with the changes listed under v0.2.0 above. It carries the fixes for
what testing of v0.2.0-rc.1 found: on six Linux distributions, in Docker, in a Windows 11 guest and with a LangGraph
agent. Use v0.1.3, or wait for v0.2.0, unless you are testing the release itself.

### Record `v`
1 (`spec/record/v1`, record minor 41)

### Contract schema
0 (`spec/agent/v0`; from v0.2.0 fields are only added, `docs/VERSIONING.md` section 3)

### Kernel minimums
Linux 5.14 with Landlock ABI 2 or newer, which is Linux 5.19 or a backport such as RHEL 9's 5.14; tested from 6.1 and on
RHEL 9 and 10, as AlmaLinux 9.8 and 10.2, with what ran where in `docs/TIERS.md` (tier 1: ABI 1 is unsupported,
and features are gated per ABI, see `spec/backend/CAPABILITIES.md`;
tier 2 needs root and cgroup v2; tier 3 needs root and `bpf` in the LSM list). A unix socket under an `fs.write` path is
admitted without a `unix:` entry only with the kernel's socket diagnostics for `AF_UNIX` (`CONFIG_UNIX_DIAG`, built in
or the loadable `unix_diag` module); without them such a socket is refused `unix-origin-unread`, and `tego doctor` says so.
Syscall outcome hooks require readable tracefs event formats with an eight-byte `ret` at offset 16; unsupported
or unverified layouts withhold root tiers. The kernel version minimum is unchanged.

## v0.2.0-rc.1 - 2026-11-26

### Yanked

Withdrawn on 2026-12-01. In this candidate, saving an agent's login in `tego start` also put that login into every new
terminal (public issue 121). Its release files and its tag are removed; use v0.2.0-rc.4 or later. If you installed it, run
`tego start` once with a newer candidate, or follow the install guide's row for an agent that asks to log in every time.

This is a release candidate for v0.2.0, with the changes listed under v0.2.0 above. It exists to rehearse the release
run: signed binaries, the container image, the published notes and the published download. Use v0.1.3, or wait for
v0.2.0, unless you are testing the release itself.

### Record `v`
1 (`spec/record/v1`, record minor 41)

### Contract schema
0 (`spec/agent/v0`; from v0.2.0 fields are only added, `docs/VERSIONING.md` section 3)

### Kernel minimums
Linux 5.14 with Landlock ABI 2 or newer, which is Linux 5.19 or a backport such as RHEL 9's 5.14; tested from 6.1 and on
RHEL 9 and 10, as AlmaLinux 9.8 and 10.2, with what ran where in `docs/TIERS.md` (tier 1: ABI 1 is unsupported,
and features are gated per ABI, see `spec/backend/CAPABILITIES.md`;
tier 2 needs root and cgroup v2; tier 3 needs root and `bpf` in the LSM list). A unix socket under an `fs.write` path is
admitted without a `unix:` entry only with the kernel's socket diagnostics for `AF_UNIX` (`CONFIG_UNIX_DIAG`, built in
or the loadable `unix_diag` module); without them such a socket is refused `unix-origin-unread`, and `tego doctor` says so.
Syscall outcome hooks require readable tracefs event formats with an eight-byte `ret` at offset 16; unsupported
or unverified layouts withhold root tiers. The kernel version minimum is unchanged.

## v0.1.3 - 2026-11-13

This security release fixes file and command rules, record verification, and the handling of skipped kernel checks.
If you use Tego v0.1.0, v0.1.1 or v0.1.2, upgrade and restart your runs.
The v0.1.1-rc.1 prerelease is affected too.

### Security

- Denied reads at tiers cgroup and bpflsm: a host could already show a denied folder, or part of it, at another
  readable place on the same filesystem. A read through that place could miss the denial. This affects v0.1.0
  through v0.1.2. The fixed build refuses to start where the selected mechanism cannot hold the denial through
  those names. A decision plane still handles whole-folder names on the same filesystem where supported.
  Different filesystem instances that show the same data remain a limit. So do later host mounts, ancestor
  renames and rules that protect names rather than existing paths. Tier landlock keeps its stated alias limit.
  Hosts that already show a home or project folder at a second place, such as Fedora Atomic, toolbox and
  distrobox hosts, can meet this refusal where the selected mechanism cannot hold that second place;
  `tego doctor` names the places it found.
- Protected writes: in v0.1.0 through v0.1.2, a write or ask grant could reach kernel control files or Tego's own
  files through another existing mount. A user-writable Tego binary with another hard link was also exposed.
  An agent could change another run's controls or a binary used by a later run. Compile and run start now refuse
  grants that reach these protected places within the mount analysis's stated limits. Mount changes after compilation, separate
  filesystem instances and backing storage whose identity is not known remain limits. Keep that storage outside
  every write and ask grant. Processes outside Tego still have their ordinary rights.
- Command rules in v0.1.0 through v0.1.2 could miss some subcommand entries in `exec.deny` and `exec.ask` for
  systemctl, go, npm, pip and aws. It matters when the program may run and the contract relies on a subcommand
  entry. These command forms now match; some other tools refuse more commands where their parsing is
  uncertain. Whole-program refusals, file rules, network rules and ordinary OS privileges applied throughout.
  `exec.ask` is still reserved and refuses; it does not ask a person.
- Option-specific npm refusals could be missed, and some npm argument combinations could be admitted under
  an allow entry for another command. Command rules now check the command and options npm reads, including
  value assignments, option spellings and shorthands. Existing conservative refusals remain in place.
- AWS options written as assignments remain options when a preceding option needs a value. Missing values
  refuse constrained command rules; uncertain spellings retain conservative readings.
- Command entries containing an option terminator follow the tool's command, default command and argument
  boundaries. Unknown tools keep literal argument regions. Unestablished allow meanings and unsupported
  separator spellings fail to compile. Refusals of the compared inputs remain (the known limits below name
  one exception), and allow entries retain their prior limits.
  An allow entry does not admit its command when the command line puts `--` before the subcommand; write the command without it.
- This release decides command rules with two readings of each entry and command line: the corrected reading
  and a retained earlier reading kept as a floor. A deny or ask entry applies when either reading matches. An
  allow entry for a constrained program admits a command only when both readings do, and an allow entry the
  retained reading cannot interpret fails to compile, naming the entry. So some commands that an allow entry
  would admit under the corrected reading alone stay refused in this release.
- Known limits of command rules in this release. The reading that `tego compile` prints for a command entry
  is one of the two readings the decision uses; where they differ the decision is the stricter one, so
  the printed reading can show more than is allowed or less than is refused. An entry whose option word
  has an empty name is read as written; earlier versions could read it as a command's only long option, so a
  deny or ask entry written that way no longer matches that option, and compile does not warn:
  write the option's name. The comparison with the released matcher covers generated single-entry
  contracts and pinned cases, not every contract ([GAPS C72](GAPS.md)).
- Since v0.1.0, some Git command entries could miss a built-in run under one of Git's alternative names.
  Deny or ask entries naming `add`, `init`, `fsck` or `blame` were affected, as were entries for commands found in
  Git's helper directory but absent from Tego's command table. The fixed build applies those entries to the
  affected names in Tego's table and helper list. If you rely on these Git command rules, upgrade.
- Ledger roots outside `~/.tego`: versions v0.1.0 through v0.1.2 (including v0.1.1-rc.1) checked the ledger root's
  parent when deciding whether a write grant was inside a run's folder. With such a configured `ledger_root`, a
  grant inside an existing run's folder was not refused and could change that run's record and control files.
  Compile now checks the ledger root itself and refuses these grants, including through another mount of the same
  filesystem within the [compile-time mount boundary](adr/0059-no-run-writes-what-a-later-run-loads.md#compile-time-mount-boundary).
  This defect alone did not let the agent write its own newly created run folder: run start separately
  refuses a direct grant covering that folder. Upgrade if you use a ledger root outside `~/.tego`, and review write
  grants that reach existing run folders.
- Record verification in v0.1.0 through v0.1.2 could accept a record only as far as the line before an altered
  final line. This required write access to the record and no populated anchor entry for that run. Verification
  now checks a closed final JSON value and rejects malformed trailing content. An intact populated anchor
  remains necessary to detect a removed tail. An integrity check does not prove who made a record or that the
  actions in it were allowed.
- Kernel checks at root tiers: in v0.1.0 through v0.1.2, some preempting kernels could skip a program that should
  decide an action, without recording that loss. LSM checks were exposed before Linux 6.2, or before 6.1.54 in
  the 6.1 series, when kernel code could be preempted. The measured distribution defaults did not expose that
  older case. Exec pins were exposed on measured Linux 7.0 configurations. Listener cleanup could skip on
  preempting kernels. A run now reads the relevant skip counters. A detected
  decision skip ends a governed run with reason `error` and a gap saying its rules may not have held. An adoption
  reports the gap without ending the agent. Doctor withholds unsafe LSM modes and kernel exec assurance on the
  affected configurations. Exec pins and listener cleanup can still be skipped. Detection does not undo an
  action. Shared counters can end an unrelated run, and unmeasured vendor kernels remain a limit.

### Added

- In a terminal, `tego doctor`, `test`, `watch`, `learn`, `run`, `adopt` and `agents` end with a `next:` line on
  stderr that names the one command to type next. `TEGO_HINTS=off` turns these lines off, and `TEGO_HINTS=on`
  turns them on where stderr is not a terminal; they are never printed with `--json`. No stdout line changes:
  `tego doctor`'s Ready or Not ready line is on stderr, after its report.
- `tego learn <run> --save <name>` writes the proposed contract, compiled first, to the user registry, so
  `tego run <name>` finds it. It refuses a name that `tego run` would not find alone from the working directory
  or from the run's folder, a name that starts with `-`, and running under sudo for another user. The contract
  it saves has `reason: {reads: on}`, so a read the contract refuses is recorded at tier landlock too and a
  newcomer sees the refusal on every run; one line says what it costs (each read open about 17 µs slower), and
  `--reads off` leaves it out. The printed proposal, `--out` and contracts already saved do not change.
- `tego learn --allow-host <host>[:<port>]` (repeatable, at most 8) names the service a watched run reached at
  some of its addresses. Tego looks the name up now and writes `tcp://<host>:<port>` (`udp://` for UDP) in place
  of each address the run reached that the name resolves to. A later run is then allowed the addresses Tego's own
  lookups of the name return during that run, not only the one this run reached. An address no name may stand for
  (loopback, link-local, cloud metadata, or a range in the machine config's `denied_resolved_addresses`) stays an
  address. It writes nothing and exits 1 when the name does not resolve within 2 s, covers no address the run
  reached, resolves to a private address the run did not reach, or resolves to an address learn withheld after a
  secret read. It never chooses a name itself. When a proposal still allows addresses, stderr names them, and the
  `next:` line after `tego watch` and `tego learn` adds `--allow-host <host>`. The machine's resolver is never
  counted as an address to name (see Changed).
- After a run whose refused reads were not recorded, a `reads:` line on stderr says so, and
  `tego receipt --json` carries `reads_notified`.
- `tego setup` checks the machine from your shell and lists the six steps from install to an agent held by its own
  contract, each with the fact that decided it, then the one command to type next. It asks nothing, starts no
  program and needs no root; `--json` prints one object (`tego.setup/1`) and `-v` says where each fact was read. It
  stores its check in `~/.tego/state/check.json`, used only on the same boot with the same tego build; `tego doctor`
  still writes nothing. The installer ends with the one next command: `tego setup` when the installed tego has
  it, else `tego doctor`. `tego status` with no runs names `tego setup`.
- `tego receipt --json` adds a `binding` block: the run, its line count, its last line's id, whether it ended,
  the size and sha256 of `events.jsonl`, the tego that made the receipt (`receipt_by`) and its limits. No other
  key changes; a script that compares two receipts of one record across tego versions sees `receipt_by` differ.
  Binding checks every line as `tego events --verify` does, so on a long record `--json` takes 2.5 to 3 times
  as long (20,002 lines: 0.6 s against 0.2 s); the text receipt does not bind.
- `tego receipt --check <receipt.json> <run folder>` compares a kept receipt with a copy of its record on any
  machine, without chain.log: exit 0 match, 1 mismatch, 2 usage, 125 could not check (an older receipt, or a
  tego other than the one in `receipt_by`). It does not show that the record is complete or who made it, and
  anyone who can write both files can make a pair that matches.
- Dashboard: a finished run's Tighten tab has "Make a contract from this run". New contract, From a run, saves
  the draft where `tego learn <run> --save <name>` saves it (`~/.config/tego/agents/<name>.yaml`), through the
  same writer and with the same refusals, so `tego run <name>` in the run's folder and the `tego-agent@<name>` unit
  find it; "The project folder" still writes `agent.yaml` there. For the same run the file is the one
  `tego learn --save` writes, but for the header's `leaks:` line: the dashboard judges leaks by the run's verdict,
  not by learn's rule, so it has no such line, and for a run that leaked secrets the two can allow different
  addresses. A "Show refused reads (slower)" switch writes `reason: {reads: on}`: from a run it is on by default,
  as `--reads on` writes it; from presets it is off by default. Each address in a draft from a run says to write
  the host name. The dashboard now says the command line's words: Contracts, not Policies (nav, page titles, New
  contract, the Glossary), and Refused, not Blocked, for what a rule stopped, on the line page, in the built-in
  rules' names and in screen-reader labels too; Block now and live blocks keep their names. Addresses stay
  `/rules`, and `/contracts` leads there.
- At tier landlock a `deny_read` lets the agent read only the names each directory above the target held when the
  run started, so a file or directory made directly in one of them later cannot be read until the run ends; with
  the built-in `~/.ssh` entry, a new top-level entry in `$HOME` is one. Nothing said which directories those were.
  Now `tego run` prints one `note:` line naming them before the agent runs, `tego compile` prints the same note,
  `run_start` records them as `deny_read_frozen` (record minor 30), and `tego receipt` and the dashboard's Receipt
  tab name them under Coverage. What is refused does not change. A reader that does not know the field ignores it.
- `tego compile` notes an exec entry whose program file has more than one hard link, or is busybox, toybox or
  coreutils (`[exec-multicall]`, once per file, naming the entries that share it and its link count). On Ubuntu 25.10
  and later most coreutils commands are one such file, and an entry for one name can admit more than that name: at
  tier landlock, the file by any name to an agent that wins the exec race; on busybox, every applet at every tier.
  It changes no rule, exit code or `--json` table, and `tego run` prints it only with `-v`. `tego doctor` adds a
  `multicall` line on such a host, read from the file's link count and name. `docs/GAPS.md` C63 says what was
  measured.
- The dashboard's Overview shows the steps `tego setup` prints, in the same words: each step's state and fact,
  the one next step with its command to copy, and what is not known. It never checks the machine itself: it reads
  the check `tego setup` stored for this boot and this tego, and says "not checked since this machine started"
  without one. The dashboard also says what `tego receipt` says: the Receipt tab prints its sentences about
  connections and refusals word for word, a run's Refusals tab with nothing refused says the receipt's sentence
  (for a run that does not record refused reads, "No recorded action was refused", not "Nothing refused"), and a
  run's timeline, Refusals tab, Logs and Detections name tego's refusal of kernel TLS `built in: kernel TLS`, not
  "Not in contract". On the Logs page such a line says the receipt's sentence, not "not on the allowed hosts", and
  the Rule facet and By rule count it as `built in: kernel TLS`, as `tego receipt` does; a `rule:unmatched` query no
  longer lists it.

### Changed

- Compile and a root tier's run start now read the mount table through one strict reader. Compile reads the table
  twice and refuses one that changes while it is read, and it refuses a table whose mounts do not form one graph
  with a single root mount at `/`, as in a chroot whose root is not a mount point: every write and ask grant is then
  refused. Compile and `tego doctor` explain that the kernel does not show the filesystem under that root and give
  the remedy: bind the folder onto itself before entering it, or run Tego outside that root. A chroot whose root
  is a mount point, `pivot_root` containers, bubblewrap and `systemd-nspawn` retain ordinary grants. The kernel's
  unlinked-root marker is accepted only with a clean absolute prefix. Unlinked directory mounts remain uncertain:
  reaching write and ask grants refuse, and read-denial startup retains their alias uncertainty. Unlinked file
  mounts retain live protected-file identity checks under both files' snapshot mount IDs. An identity read error,
  failed holding-mount lookup, mount-ID mismatch or missing identity refuses reaching grants; established absence
  or a nonregular protected target needs no file comparison. An unplaced protected target keeps the backing warning.
  Several top candidates at the same mount point remain unknown before live selection, including mounts with the
  same parent and point, so affected grants and listener-decided denied reads retain their refusals.
  All captured and modelled tables in the compatibility inventory lack such siblings and keep their contract
  counts under replay; the merged enforcement path was not run in a virtual machine.
  At run start, mount lookups are checked against the kernel's own mount ids, and overlay layers with a `..`
  component or an ambiguous `upperdir` or `workdir` spelling are not named there either.
- Record timestamps now follow the documented RFC 3339 profile. Newly refused forms are a comma fraction,
  a one-digit hour, offset hour 24 and offset minute 60. Every released Tego writer uses UTC with `Z` and an optional `.`
  fraction, so its records remain readable. A final chunk whose first top-level JSON value has closed is checked
  in full, including its suffix: non-whitespace suffixes are `line-malformed`; permitted JSON whitespace is
  complete and remains covered by the digest, so appended whitespace with a stale id fails. A refused timestamp
  is `line-malformed`, even without the final newline or with a stale digest; a suffix cannot hide it. Reader
  iteration, event views and receipt construction stop with a malformed-record error; receipt checking fails its
  chain step. The dashboard cache counts a terminated malformed line in `Bad` and continues. Its unterminated
  last bytes remain pending until a newline arrives, for valid and invalid timestamps alike.
- Tego v0.1.0 through v0.1.2 share a final-record framing flaw: a record whose last line was altered can verify
  only as far as the preceding line when no populated anchor for the run exists. An intact anchor entry detects
  the resulting head mismatch. Verification now checks a final chunk once its top-level JSON value has closed
  and rejects malformed trailing content.
- At tier cgroup without a decision-plane mode, a `setuid: true` contract with a `deny_read` or protected-name rule
  is now refused before the agent starts. The built-in secret list adds these rules, so ordinary contracts using it
  are refused in this combination. A setuid program can regain mount privileges and reach copied mounts outside
  the listener's marks. Remove `setuid: true`, or use a decision plane only where it holds the whole contract.
- Command patterns preserve option-name dashes beyond the usual one or two. Deny and ask entries keep the
  matches they had in the released build, except for an option word with an empty name (the known limits
  under Security), and also match the literal spelling; allow entries use only the literal
  spelling. Compile warns on more than two leading dashes or one dash before a long option name where the tool
  does not accept that spelling. Tool-defined single-dash long options and short words do not warn, including
  `go build -race` and `go test -run Test`. Tools without a known row keep literal single-dash option words,
  including `find -name file` and `java -jar app.jar`. The warning shows the entry and the ordinary spelling it
  probably meant. Use that spelling now; a later minor version will reject warned entries.
- Allow patterns cannot name selectors the command table discards, such as a Cargo toolchain or a gcloud release
  track. Remove the selector only when every variant may run. Deny and ask entries still cover every variant.
- Unique negated long-option abbreviations now keep their negation. The allow entry `git add --no-f` is now valid;
  a contract containing it previously failed to compile. No shipped example or preset uses these spellings.

- `tego learn`'s proposal opens with a `# WARNING:` line when it allows addresses, since a later run can be
  refused a connection this run made, and writes an entry by host name where the run's record holds the name an
  entry allowed. YAML keys are unchanged.
- `tego learn` no longer lists the machine's resolver in `net.allow` when the proposal has another TCP or UDP
  entry: port 53 of an address where every line of the run's record says `net.resolver`, such as
  `udp://10.0.2.3:53` on AlmaLinux 9.8. A comment under `net:` names what was left out. A run under the contract
  still reaches its resolver, because Tego allows the run's own resolver (from `/etc/resolv.conf`, or the machine
  config's `resolver:` list) before it reads `net.allow`. The entry was not needed where the contract was learned,
  and copied to another network it allowed whatever answers at that address. With no other TCP or UDP entry (a run
  that only looked names up), learn keeps the resolver as before, with a note: without any such entry the kernel
  layer opens no port 53, and from Linux 7.2 (Landlock ABI 10) it may refuse a lookup the run sends over UDP. TCP
  lookups pass, because Tego makes the allowed connect itself (measured at Landlock ABI 4 and 6). A run is now
  refused that address where it was allowed before only when learn left it out and the run's resolver is a different
  one (another network, a changed `/etc/resolv.conf` or `resolver:` list) or the contract sets `net.dns.mode: off`
  or `broker`. Port 53 of an address with any other line in the record is still proposed.
  `--allow-host` with a name that stands only for the resolver now exits 1 and writes nothing.
- `tego adopt --boundary`, and a boundary guard, applies a `cpu`, `cpu_weight` or `pids` limit (the machine config's
  ceiling, or the contract's own) to the agent's cgroup before it moves the agent: the agent is throttled, and a fork
  or a new thread past `pids` fails with `EAGAIN`. The kernel ends no process for them, though a program that cannot
  start a thread may end itself. `tego adopt`'s notice before the adoption says them; a guard does not. It is refused
  (exit 125, `[adopt-refused]`), with nothing moved, when the machine's cgroup root does not enable the controller
  (`cpu` on a stock RHEL 9: the message names the setup), and when the agent's tree holds as many tasks as `pids` or
  more, since its next fork would fail at once: the message gives the count and the limit. A `memory`, `memory_high`,
  `wall` or `stall_after` ceiling still refuses it, named at its file and line: every `tego run` gets that ceiling,
  and an adoption cannot hold it. A budget ceiling (`tokens`, `cost_usd`, `repeats`) does not refuse it: one
  `[unenforced]` warning per budget, and the run records that the budget was not metered. A record-only adoption
  applies no limit, goes on, and warns once for each ceiling. The record does not yet say which limits an adoption
  applied.
- Dashboard: the `landlock-topology` refusal reason reads Run boundary, not Sandbox boundary. The reason code is
  unchanged.
- The sentence that tells an agent about a `landlock-topology` refusal says "it reaches a process outside this run",
  not "a process outside this run's sandbox". The reason code is unchanged.
- `tego doctor`'s capability row `deny read of secret paths` at tier landlock now says that held reads, the
  default, refuse a target under a writable parent, and that `fs.reads: direct` leaves it unenforced. It said
  only "unenforced under a writable parent", which held reads made untrue before v0.1.0. What a run does is
  unchanged.
- Released command rules missed some name interpretations of a multicall program (one file under many names,
  such as uutils coreutils on Ubuntu 25.10 and 26.04). v0.1.3 expands `exec.deny` and `exec.ask` matching to the
  names such a program can pick its behaviour from; `docs/spec/exec-command-rows.md` ("Multicall applets by
  name") states what the matcher reads. Build-specific limits remain: Ubuntu 26.04.1's patched uutils
  refused the affected interpretations (measured); upstream uutils, read from its source, supports them.
  `exec.allow` does not read these names. A deny entry still wins over an allow entry, so a contract
  that denies a utility name may now refuse an exec that an allow entry admits, when one of the exec's names reads
  as that utility.
- A Locked run (the default, and the only mode at tier landlock) is no longer loosened by a live MCP tool switch
  or model route. `tego mcp allow` or `ask` past the contract's decision, `tego route set` to any route but
  `direct`, and the same changes on the dashboard's MCP tools and Model routes pages are refused with `[locked]`
  (exit 1) and the words a lift of a Locked run gets. A tightening, `tego mcp reset` and `tego route clear` still
  apply, and both kinds of change still loosen live on an Adjustable run. The relay and the forwarder do not check
  the mode themselves, so a change written into the run's folder another way still applies
  ([GAPS C39](GAPS.md)). The sentence every Locked refusal prints, `tego lift`'s included, now reads "`<run>` is
  Locked: it keeps to its contract while it runs, so nothing loosens until its next run"; it named the kernel,
  which holds neither a tool switch nor a route. The dashboard's preview of a refused change says "Not done: ",
  as its flash does, and links back to the page.
- In large Docker images and rootless Podman with FUSE, the optional Claude Code refusal hook may not be set up.
  The run continues with a `harness-hook-refused` warning. Refusals remain available through the reason file.
- A command rule's decision uses more memory. An exec of a program that command entries name is now read by two
  readers, the corrected one and the one earlier releases used (see Security above). Against v0.1.2's code on a
  hosted CI runner, the bytes allocated per decision rose by 10.5% for a script, 16.2% for a command with 16
  arguments and 17.4% for one with 128. An exec of a program no command entry names is unchanged, and a decision's
  time stays inside its documented budgets ([BENCHMARKS](BENCHMARKS.md)).

### Fixed

- Refuse root-tier runs whose compiled `deny_read` path entries have an existing mount alias on the same
  filesystem instance that the tier cannot hold. At tier cgroup where the fanotify listener would decide reads, a run
  now refuses to start when a denied folder, or part of it, is visible under such another name. No flag
  overrides this. A selected decision plane still holds whole-folder aliases on that same instance; a part
  mounted outside its denied folder refuses at bpflsm and at cgroup after fallback. The error names the first
  matching paths and places, counts the rest, and gives remedies. Doctor names visible second places for home
  or other built-in protected targets and the affected mechanisms. When an unlinked directory or unclassifiable
  root prevents a complete alias answer, doctor names the mount and says it cannot tell whether the folder is
  visible under another name. Known alias warnings remain, without assurance for the uncertain tree.
  A different filesystem instance showing the same data, such as a second network mount of one export, a FUSE
  mirror or a loop image, is not recognised at any tier. Deny the other path too, or avoid mounting the
  same export twice where agents can read it. For
  recognised network mount types, the same source string on different filesystem devices produces a warning,
  not a refusal. Name-entry scopes receive no alias check. Later host mounts and ancestor renames are not
  tracked (docs/GAPS.md C68).

- Compile and run start preserve carriage returns at the end of overlay layer options. The previous reader
  silently changed those names and could admit write or ask grants through a backing alias when a decoy path
  without the carriage return also existed. The snapshot size bound now counts actual input bytes.
  Binary overlay layers with a parent (`..`) component or ambiguous backslash quoting in `upperdir`/`workdir`
  now refuse write and ask grants, rather than compare a changed path. Use absolute layer paths without those
  ambiguities or install Tego on a plain filesystem. These layouts were not tried in a virtual machine.

- Compile's mount analysis now follows the precise [compile-time mount boundary](adr/0059-no-run-writes-what-a-later-run-loads.md#compile-time-mount-boundary).
  Same-point stacks use parent relationships and supported live checks, including when a mount moved onto another
  appears earlier in mountinfo. Ambiguous visibility refuses affected write and ask grants and names the mount point.
  An unreadable mapped overlay layer candidate refuses rather than disappearing. Malformed mount rows refuse the
  table. Unknown protected or grant identity and binary candidate inspection errors also refuse with a named remedy.
  Ordinary host, CI overlay and workspace-volume fixtures each retain 19 accepted contracts, with exactly 11 volume
  warnings; project-with-chroot retains 17. Checks with moved mounts as root were not run in a virtual machine.

- Compile now holds any `tego` or `tego-control` in `~/.local/bin`, `/usr/local/bin`, `/usr/bin` and `/opt/tego/bin`,
  beside the running and PATH binaries. Alias and binary overlay layer coverage is exactly the
  [compile-time mount boundary](adr/0059-no-run-writes-what-a-later-run-loads.md#compile-time-mount-boundary).
  A binary with a second hard link refuses every write entry on its filesystem, unless only root may write it and
  the agent is not root. Install a fresh copy with one name outside every write entry and run that one. An absent
  host layer alone refuses no grant, regardless of merged ownership. Relative overlay layers and unnamed FUSE,
  eCryptfs, aufs or shiftfs backing have the same stated limit; closure bounds still refuse grants. A write entry over
  a PATH folder searched before tego stays a `path-shadow` warning.
- A paused run whose launcher died (killed, crashed, out of memory) read as plain `lost`. `tego status` now says its
  last recorded state was paused and reads its scope for what is true now: STATE `lost, frozen` only when the scope is
  frozen, and the line under the table says when it is not (a stop thaws a run before it signals, so a launcher killed
  during a stop's grace leaves a run whose record says paused and whose processes run). `--json` adds
  `launcher_gone` and `scope_now`. `tego pause` and `tego resume` refuse such a run (`[lost-paused]`), and Tego never
  thaws it. `tego stop` attempts cleanup with `cgroup.kill`, reads the scope again and says what is left. For this
  lost-paused case it succeeds (0) only after record closure and a final scope read confirming absent or empty.
  Remaining frozen/running processes give `[lost-paused]`, 125; an unreadable final scope says "cannot tell" and
  uses the same status. The dashboard shows "Lost,
  last recorded paused". At tier cgroup and bpflsm the run's reaper already ends such a run at once. A launcher is
  judged gone by its lock and its pid's start time, never by the pid alone; one whose identity cannot be read is no
  longer taken for gone by `tego stop` and the sweep, and an exited launcher not yet reaped is. Sweep also keeps an
  unreadable scope, failed cgroup-id read or failed events read unknown, retaining its record and retry entry until
  cleanup can be confirmed. Retention reclassifies each run through its locked directory before choosing cleanup,
  including a run that started and lost its launcher after an empty sample. Unknown ledger state also keeps the
  record for retry even with a free lock; restore access or repair the record, then repeat GC.
- **Behaviour change:** compile now reads the mount table, and refuses a write entry or ask scope that reaches a
  kernel interface filesystem (proc, sysfs, cgroup, bpf, mqueue, resctrl and the others the docs list; devpts allowed
  only at `/dev/pts`)
  by its mount type, or an alias of one of Tego's own places or a directory read on its path walk, including names
  before `..`, within the [compile-time mount boundary](adr/0059-no-run-writes-what-a-later-run-loads.md#compile-time-mount-boundary).
  Terminal opens through aliases outside `/dev` are also refused by device identity. It read only the usual mount points by name, so a bind
  mount or a second mount of the cgroup filesystem inside a write entry let a run change other runs' cgroups, a
  paused one's freezer included. Ordinary triggers: a container's or chroot's root with its own `/proc` inside the
  granted folder, and a grant on `/dev` itself (`/dev/mqueue` is mounted there). A mount table compile cannot read
  whole and parse strictly refuses every write and ask grant. A FUSE type alone adds a mount advisory;
  identified protected source places and aliases still refuse.
  An absent host layer path (ENOENT or ENOTDIR), a relative overlay layer, or unnamed FUSE, eCryptfs, aufs or shiftfs
  backing alone refuses no write or ask grant. Ordinary grants compile in large Docker image, Podman FUSE and
  encrypted-home layouts. Tego never guesses where a relative layer lives; visible absolute layers and binary names
  remain protected. When a FUSE or eCryptfs filesystem holds a protected regular file, its existing absolute source
  directory joins the protected closure with its visible aliases: grants at, over or inside it refuse. Source text
  cannot establish FUSE backing identity; eCryptfs also keeps its backing warning because live lower-directory identity is not established.
  `..` and ambiguous upper/work quoting still refuse. With any of these backing limits, compile
  emits one `overlay-backing-unknown` warning per write or ask entry that reaches another visible storage mount. For
  relative layers and unnamed backing, another binary's device can still hold the backing folders; only the affected
  filesystem's own device is excluded. All cases exclude the shared inventory's kernel interfaces and memory
  directory storage; regular-file binds established by live checks can still warn on memory filesystems. The absent-only rule also
  excludes discovered binary overlay devices. Runtime storage on a memory filesystem mounted at a writable
  directory gives no warning (GAPS C65). A single-file mount is exempt only for absent or relative overlay backing,
  after live snapshot-bound mount ID, type, size and protected-file difference checks. FUSE/eCryptfs binds never get
  this exemption: stored bytes can differ from visible bytes. Nonempty byte-identical protected-file aliases still
  refuse, executable or not. Two empty files prove neither identity nor difference and warn without a byte-alias
  refusal. Agent fixtures keep Docker's `/etc/resolv.conf`, `/etc/hosts` and `/etc/hostname` binds quiet in the overlay
  classes with replayed `statx` IDs; a real container was not tried. Captured Podman FUSE project grants reach
  no file bind; grants reaching one warn once, including empty `/run/.containerenv`. Unreadable protected files and
  unknown or changed mount points get no file-bind exemption. The warning names the grant, mount and each
  protected file directly on unnamed backing, including a config layer or a contract on sshfs even when Tego
  itself is on ext4: Tego cannot
  tell whether that mount shows the folders holding protected files, with the relative-base or filesystem reason. Keep
  runtime storage and the whole host filesystem out of writable places. For unnamed backing, keep the folder that
  stores the encrypted or mirrored files out of every write grant. No such grant and mount
  means no backing warning; a separate mount advisory may still print. A differently spelled alias may remain
  uncorrelated. Runtime fixtures now replay 2026-11-12 captures from Docker 29.1.3, containerd 2.2.1 and rootless
  Podman 4.9.3 with fuse-overlayfs 1.13 on Ubuntu 24.04, kernel 6.8.0-147-generic. They cover mixed relative lowers
  and absolute upper/work, real option tails and `fuse.fuse-overlayfs`. The alternative `fuse.overlayfs` remains
  synthetic. The captures were made with an older build, and the containers were not
  run again after it.
  The dashboard describes historical paused orphan ends as record closure; those ledger lines alone do not prove
  which cleanup method ran. Stop output also reports record closure without claiming a kill, then reads the scope
  again and says what it shows after the sweep. Record closure alone does not make a lost-paused stop successful:
  processes remaining or an unreadable final scope give `[lost-paused]`, 125.
  "Why compile now refuses my grant" in `docs/user/built-in-refusals.md` explains the warnings and refusals.
  A run whose launcher cannot be judged now reads `(launcher unknown)` in `tego status`, with what
  to do, instead of plain running or paused.
- `tego doctor`, and a run's tier check where it probes the decision plane, could now and then fail a plane mode's
  known answers with "hold /proc/<pid>/root/.../x/xd: no such file or directory" and so not offer that mode. The
  probe's child makes its own mounts on the thread its main is locked to, and doctor sees them through
  `/proc/<pid>/root`, which shows the main thread's mounts only; when Go had moved the child's main off that thread
  first, the mounts were not there. The child now always runs on its main thread, and refuses to start, with the
  reason, if it is not. Seen once in a KVM root suite; a guest test showed the cause by forcing the child off its
  main thread. v0.1.1 has the same flaw (read from the code).
- Over SSH and on a console login, the `next:` lines no longer loop (`tego setup` named `tego doctor`, which named
  itself). Such a login starts outside your user manager's cgroup, where Tego starts no run, not even `tego watch`.
  `tego setup`, `tego doctor`, `tego run`, `tego watch` and `tego test` now say so and name the command that opens
  a shell inside it, `systemd-run --user --scope bash` (your login shell when it is bash, zsh, fish, sh, dash, ksh,
  mksh, tcsh or csh and on `PATH`), and then to run `tego setup` or the command again there. `tego learn --save`
  and `tego agents` do the same where their next step would start a run: they say that command, to type in the
  new shell. Tests check, from an SSH login, a console login and such a shell, that no `next:` line names the
  command that printed it or one that fails from that shell (see the next entry for two more places). `doctor` no
  longer says such a shell "can only record", and `tego test` no longer says "Nothing got through" when no run
  under Tego started. After a reboot, `tego setup` says which place is not checked since the machine started.
  With several contracts, step 5 names the one your newest enforced run used. `tego learn`'s refusal of an
  `--allow-host` name ends with the command without it, and the learn step names `--allow-host` only when no
  secret of the run may have gone to an address it reached, on `tego watch`, `tego learn` and `tego setup` alike.
  Saved contracts call themselves a contract in their header. The dashboard's "Make a contract" opens New
  contract from that run in one click, and its sign-in text names `tego serve`.
- Four more things a new user met (a second guest walk on Ubuntu 24.04, AlmaLinux 9.8 and Fedora 44):
  - `tego learn` for a run that read a secret and then connected out withholds that destination, and its warning
    still said `Name each with --allow-host <host>`, which learn then refuses for that host. The warning now says
    which destination was withheld and why, and the two ways that work, both your own choice: write the host's
    name under `net.allow` in the saved file, or, after a run under it is refused that connection,
    `tego rule <run> <line> --allow`. Nothing re-admits it by itself.
  - On Fedora 44, `sudo "$(command -v tego)" agents` typed inside a `systemd-run --user --scope` shell sent you to open that shell
    again, since sudo there opens a session of root's own. Tego now reads the cgroup of the shell you typed sudo
    in (the nearest parent outside root's own sessions), so from inside the scope it names the step itself, to
    type without sudo. Unit tests check this; it has not yet been run on Fedora.
  - A user with no user manager running (a nologin service account reached with `sudo -u` or `su -s`) was told to
    enable systemd user delegation, and `tego setup` and `tego doctor` named each other. Both now say no user
    manager runs for the user and name `sudo loginctl enable-linger <user>`, with the user's name from the passwd
    database (or the uid, when loginctl would read the name as an option or a uid). On Fedora 44, after that
    command, `tego setup` in the user's scope said `ready: tier 1 (landlock)`. Once the manager runs, a shell that
    has no `XDG_RUNTIME_DIR` (after `sudo -u` or `su`) is no longer left with no command: when `/run/user/<uid>`
    is the user's and holds its manager's socket, the `next:` line is
    `XDG_RUNTIME_DIR=/run/user/<uid> systemd-run --user --scope bash`. Unit tests check these lines; they have not
    yet been run in a guest.
  - For the few seconds before a run's first record line is written, `tego mcp allow`, `tego lift`, `grant`,
    `restore`, `route set`, a timed or read or write `tego block`, and the same dashboard actions said the run is
    Locked (or was started by an older tego). They now refuse with `[starting]`, "... is still starting ...; try
    again in a few seconds", and write nothing; the same command worked seconds later. A first record line that
    is there but is not one this tego can read (a damaged line, or one a newer tego wrote) is refused with
    `[start-unreadable]` instead, with no "try again", since waiting does not change it.

  Tests now also check `sudo "$(command -v tego)" agents` from an SSH login and from inside the scope, and the user with no user
  manager, before and after linger: no `next:` line names the command that printed it, a shell inside the user
  manager is not sent to open one, and `tego setup` and `tego doctor` do not name each other. The `sudo` cases are
  built from the cgroups the guests logged; on Fedora 44 only the command's own cgroup was logged, so the cgroups
  of sudo and of the shell it was typed in are assumed from how sudo opens root's session. Places outside those
  tests are not covered.
- Two more lines for a service account (a third guest walk on Ubuntu 24.04, AlmaLinux 9.8 and Fedora 44):
  - After `sudo loginctl enable-linger svc`, `sudo -u svc -H sh -lc 'exec "$(command -v tego)" setup'` named `XDG_RUNTIME_DIR=/run/user/<uid>
    systemd-run --user --scope bash` and did not say to run it as `svc`. Typed by the administrator in their own
    shell, it opened the administrator's own shell (where `tego setup` then said ready, for the wrong user) on Ubuntu
    and AlmaLinux, and failed on Fedora. When tego was started from another user's shell through `sudo` or `su`, the
    line is now `sudo -u svc XDG_RUNTIME_DIR=/run/user/<uid> systemd-run --user --scope bash`, the name from the
    passwd database and the uid as a number, and the words say to type it in your own login shell and that it opens a
    shell as `svc`, not in yours. `tego doctor`'s `fix:` line and the error line of `tego run`, `watch` and `test`
    name the same command there; before, they named the bare `systemd-run --user --scope bash`. Tego tells that from
    the session's login uid and the owners of the processes above it, not from `SUDO_UID`. Typed by `svc` in its own
    login, the line is as before. A passwd name that starts with `#` (which `sudo -u` reads as a uid) or `+` is
    written as the uid. `tego setup --json` adds `as.scope_as`. That `sudo -u` command, with `tego setup` in place of
    the interactive `bash`, was run in the guests and ran `tego setup` in `svc`'s user manager, ready at tier 1. The
    new words and the choice between the two lines are checked by unit tests; a root test in a guest also ran the
    `fix:` line's choice over the real `/proc`, for a process started by one of another uid, not through real `sudo`.
  - For an account whose name systemd refuses (digits only, such as `4242`, among others), linger starts no user
    manager, and `tego setup` named the same linger command again. `tego setup` and `tego doctor` now say that
    systemd runs no user manager for this account's name, name no `next:` command, and say to run the agent as an
    account whose name starts with a letter. `tego setup --json` gives that step the new `next.rule`
    `check-no-manager-name`. The rules for names are systemd's (systemd.io/USER_NAMES). The digits-only case was run
    in a guest before this change; that the other refused names get no user manager is read from those rules, not
    run; the new lines are checked by unit tests only.
- `tego learn` writes the contract's `name:` in double quotes, as `tego init` does. An agent name that YAML reads
  as a number, a bool or a null (`123`, `true`, `null`) was written bare, so `tego learn --save 123` failed with
  "name must be a string" and `--save null` with "name is required"; both now save.
- `tego receipt` and `tego watch`'s `seen:` line no longer count glibc's `connect(AF_UNSPEC)` resets and the
  kernel's netlink socket as places the run connected to: the first watch of a Python fetch said `most: unspec`.
  They are counted apart as routine socket calls that name no place, as the dashboard already folded them, and
  the dashboard's Receipt tab shows the count. `tego receipt --json` adds `routine_sockets`, and `connections` and
  `connection_tries` no longer count these calls. A refused one, such as a send to an `AF_UNSPEC` address, is
  still counted and listed as a refusal.
- `tego run`'s summary, `tego receipt` and the dashboard's Receipt tab say that the refusal of OpenSSL's
  kernel-TLS probe (`setsockopt(TCP_ULP, "tls")`, refused under every `net:` section) is built in
  (`built in: kernel TLS`), not "not allowed by any rule": no rule can allow it. It still counts as a refusal,
  and `--json` is unchanged.
- `tego receipt` and the dashboard's Receipt tab no longer say "Nothing was refused." for a run that does not
  record refused reads (tier landlock with `reason.reads` off): they say no recorded action was refused and that
  refused reads are not recorded. `tego receipt --check` on a receipt whose `receipt_by` names no tego build says
  so, in place of blank version words; it still exits 125.
- `tego doctor` says when a machine limit ceiling uses a cgroup controller that is not enabled, so that every
  `tego run` is refused at start (for example `limits.cpu` on a stock RHEL 9 host). It names the ceiling, its
  file and line, and the fix. The tier it reports does not change.
- `tego doctor` on RHEL 9 (and Alma or Rocky 9): the kernel line no longer lists Landlock ABI 2 to 6 as missing
  when the kernel answers ABI 6. Its Landlock entries now come from the ABI the kernel reports, as the `landlock`
  line does, and it says "below the upstream tested floor 6.1.0". On a kernel without Landlock it lists every
  Landlock entry. As root, its `cgroup connect_unix` entry follows what the programs check found. For a user whose
  cgroup is not offered cpu, the cgroupv2 line and a refused run's message now start with the administrator's
  steps and say why the user cannot add `+cpu` alone. The tier doctor reports and its exit code do not change.
- The dashboard's Receipt tab of a running run shows its time taken as a clock in all three places (the top
  line, the tile and the chart's axis); the top line and the axis stood still while the tile ticked, and the tab
  was sent again for a change of seconds only.
- Tiers cgroup and bpflsm: a look at a build's lock (the linger timer's, a sweep's) let the lock go by closing
  the file, so a child that the same process started in that moment could hold it until its own program started.
  The timer could then find the build still held and wait one more `bpf.linger` before removing it. Each look now
  lets the lock go explicitly.
- A process reaped while Tego read its `/proc/<pid>/stat` is read as gone, not as a malformed file. The kernel
  writes that line with process group -1, which Tego refused as malformed since v0.1.0: `tego adopt --pid` then
  printed `read process <pid>: ... malformed stat line: pgrp "-1"` `[io]` where it prints `no process <pid>`
  `[adopt-refused]`, and tiers cgroup and bpflsm kept the slot of a launcher reaped during the check until the
  next one. The kernel writes the same line for a live process when a thread other than its leader runs `execve`,
  so the line alone does not say the process is gone. Tego reads the file again: no file means gone, and a live
  line is used. A line that stays this way after three reads is still refused. The stat parser also refuses pid
  0, which no kernel writes.
- The MCP relay and the HTTP ask hold also read `/proc/<pid>/stat` again when its line has process group -1, as
  above. While a thread other than the leader of the process ran `execve`, an MCP relay shim could be refused at
  admission or when its server started, and a held HTTP request could be refused with `ask-unavailable`. A gone
  process, and a line that stays this way after three reads, are still refused.
- The Claude Code hook sometimes told a refusal one request late (once on a CI runner, where the reason file still
  did not list it more than 70 ms after its ledger line). The reason file the hook reads was written after the run
  directory's copy, under one lock, so a slow write there could hold it back; it is now written first. What held it
  back on that runner was not measured, so this may not remove every case. A refusal can still reach the hook one
  request late, at every tier on a busy machine, because its ledger line can be written just after the agent saw the
  refusal; it is then told by the first later hook that finds it in the file, still once. A script that reads
  `$TEGO_REASON` right after a refused call should wait for the refusal to appear.
- On a machine whose core utilities are one program file under many names (Ubuntu 25.10 and 26.04, about 115
  names), the dashboard's "Also apply now" after removing a program such as `/bin/ls` from `exec.allow` refused
  every other name of that file in the running run too, `/bin/sleep` among them, though the new rules still allowed
  them. That block now refuses only what the run was granted under the removed entry: the file at the path the entry
  led to when the run started, by any name that reaches it there. Where a program the rules keep leads to the same
  file by the same path (busybox's links all lead to `/bin/busybox`), it still refuses that file, as before. A block
  you place yourself (`tego block <run> exec /bin/ls`, Block now) still refuses the whole file, and `tego block` now
  names a few of the other names it refuses and how to block one name. When a block refuses another name of its file,
  `tego run`'s summary, `tego receipt` and the dashboard say so: "/bin/sleep: refused, same program file as /bin/ls,
  which is blocked". Runs started by an older tego keep the old block until they end; restart them to get the new
  one. A tego older than this release cannot read such a block's file (overlay version 5): its `tego block` and
  dashboard say the file is invalid and change nothing on that run.
- At the root tiers a run now ends with reason `error`, a `bpf-decision-skip/shared-build` gap and a receipt that says
  its rules may not have held (`rules-uncertain`) when the kernel skips a program that decides its actions, which
  before went unnoticed; a run with no skip is unchanged. An adoption first reports after run_start, then at most
  once a minute plus polling and scheduling delay, without ending. Partial report retries keep only unwritten
  lines, and observed outage openings and recoveries are retained in order, even between reports.
  `tego doctor` no longer offers the plane's LSM mode (tier 3) on a kernel before 6.2 (6.1.54 in the 6.1 series) that
  preempts kernel code, whose BPF trampoline can skip LSM programs too, and on a kernel that preempts kernel code
  (every 7.0 kernel) it says exec rules on argv are best effort, so `exec.assurance: kernel` is refused there
  ([GAPS C53](GAPS.md)). It also warns that listener cleanup can still be skipped on affected or unproven kernels:
  skips are detected, and a detected shared skip ends launched runs relying on it; adoptions report without ending.

### Record `v`
1 (`spec/record/v1`, record minor 30)

### Contract schema
0 (`spec/agent/v0`; the field set may change without notice before v0.2.0, `docs/VERSIONING.md` section 3)

### Kernel minimums
Linux 5.14 with Landlock ABI 2 or newer, which is Linux 5.19 or a backport such as RHEL 9's 5.14; tested from 6.1 and on
RHEL 9 and 10, as AlmaLinux 9.8 and 10.2, with what ran where in `docs/TIERS.md` (tier 1: ABI 1 is unsupported,
and features are gated per ABI, see `spec/backend/CAPABILITIES.md`;
tier 2 needs root and cgroup v2; tier 3 needs root and `bpf` in the LSM list). A unix socket under an `fs.write` path is
admitted without a `unix:` entry only with the kernel's socket diagnostics for `AF_UNIX` (`CONFIG_UNIX_DIAG`, built in
or the loadable `unix_diag` module); without them such a socket is refused `unix-origin-unread`, and `tego doctor` says so.
Syscall outcome hooks require readable tracefs event formats with an eight-byte `ret` at offset 16; unsupported
or unverified layouts withhold root tiers. The kernel version minimum is unchanged.

## v0.1.2 - 2026-11-11

This patch fixes one flaw in how command rules read long command lines. It changes no other code.

### Security

- Command rules (`exec.deny`, `exec.ask`, and `exec.allow` entries with words after the program): Tego decides a long
  command on its first part (32 arguments, or fewer when they pass 8 KiB) when the rest cannot change the answer. In
  three forms the rest could still change it, and the command was decided on its first part anyway, so it ran though
  its whole command line is refused:
  - python's `-m` as the last argument of the first part, with the module after it: an entry on the module, such as
    `deny: [pip install]` or a bare `deny: [pip]`, was not applied;
  - cargo's `--config` or gcloud's `--flags-file` after the subcommand: `--config` can define an alias that runs
    `cargo publish` under another name, and `deny: [cargo publish]` was not applied to it; under `allow: [cargo build]`
    such a `cargo build` ran, which Tego refuses because it cannot tell which subcommand runs;
  - options after the `-c` of sh, bash, dash, zsh or ksh, or after the `-e` of perl or ruby, enough of them that the
    whole command line cannot be resolved (more than 16 ways to read it), which Tego refuses.

  Present since v0.1.0: the new tests fail on trees of v0.1.0 and v0.1.1 (unit tests, not run in a guest). The file
  and network rules, and which programs `exec.allow` lets run at all, were not affected. If you rely on command
  entries in `exec.deny`, `exec.ask` or `exec.allow`, upgrade to v0.1.2. These commands are now read to their end,
  or until no later argument can change the answer. A command that would have to be read past 8192 arguments or
  128 KiB of argument text to be decided is refused (`args-unreadable`), where before it could be decided on its
  first part.

### Record `v`
1 (`spec/record/v1`, record minor 29)

### Contract schema
0 (`spec/agent/v0`; the field set may change without notice before v0.2.0, `docs/VERSIONING.md` section 3)

### Kernel minimums
Linux 5.14 with Landlock ABI 2 or newer, which is Linux 5.19 or a backport such as RHEL 9's 5.14; tested from 6.1 and on
RHEL 9 and 10, as AlmaLinux 9.8 and 10.2, with what ran where in `docs/TIERS.md` (tier 1: ABI 1 is unsupported,
and features are gated per ABI, see `spec/backend/CAPABILITIES.md`;
tier 2 needs root and cgroup v2; tier 3 needs root and `bpf` in the LSM list). A unix socket under an `fs.write` path is
admitted without a `unix:` entry only with the kernel's socket diagnostics for `AF_UNIX` (`CONFIG_UNIX_DIAG`, built in
or the loadable `unix_diag` module); without them such a socket is refused `unix-origin-unread`, and `tego doctor` says so.
Syscall outcome hooks require readable tracefs event formats with an eight-byte `ret` at offset 16; unsupported
or unverified layouts withhold root tiers. The kernel version minimum is unchanged.

## v0.1.1 - 2026-11-11

This patch tightens the built-in refusals around an agent and checks the file identities and security labels
used for approvals. Receipts and the dashboard give more reliable results for long runs, `tego rules` brings the
rules view to the terminal, and release automation adds signed container images alongside the binaries. MCP tool
rules remain a preview, with the limits below.

### Security

- Tiers cgroup and bpflsm, on overlayfs: on kernels that have `file_operations.fop_flags` but keep FMODE_BACKING at
  bit 25 (RHEL 9.8, RHEL 10.0 to 10.2, Linux 6.10 to 6.13, and 6.12 stable before 6.12.105), the decision plane did
  not recognise an overlayfs backing file. An agent could map a file under a write entry readable and `mprotect` it
  executable, which lets it run that file's machine code although no `exec.allow` covers it. A direct executable
  `mmap` was still refused. Present since v0.1.0. The plane now recognises a backing file whether FMODE_BACKING is
  bit 24 or bit 25, which covers every kernel checked from 5.14 to 7.1. Measured on AlmaLinux 9.8 and 10.2 for a
  file already on the overlay mount: the old build allowed it and the new build refuses it. The other kernels in
  the list are read from their headers.
- Syscall outcome hooks refuse loading or adoption unless tracefs proves an eight-byte return at offset 16.
  Doctor and run tier selection withhold root tiers on unverified layouts and retain the reason.
- Enforcing runs refuse protected host IPC, Tego control surfaces and other terminals before grants. Own
  runtime, fixed SSH-agent exceptions, inherited terminals and policy-checked own PTYs work; exact
  container-daemon socket grants warn of escape authority. Root tiers add native Unix peer checks and reject
  `io_uring: true`. Limits remain for inherited descriptors, new outside FIFOs, unlisted server paths and
  datagram/copied-path cases without native checks.
- Held opens require matching complete AppArmor labels with proven root namespace visibility, or matching
  SELinux contexts and `fscreate` for potential creation. Smack refuses: another task's rules cannot be queried.
  Unknown facts refuse approvals and alternates. An unprivileged syscall discovers LSMs behind masked
  securityfs. Containers need them; hidden AppArmor namespace depth gives `EACCES` / `held-label-unavailable` by
  default. Administrators can waive only unreadable depth with `fs.apparmor_assume_root_namespace: true` in the
  top-level contract, accepting hidden-ancestor risk; compile warns and `run_start.best_effort` records it.
- Held reads track protected identities through renames, hard links, replacements and moves, including
  denied-directory descendants. Approvals (including write-only) and alternates recheck opened identities. Lost
  mutation history or unsupported filesystems refuse held reads; new name matches outside the launch snapshot
  and mount changes undone between reads remain limits. Held writes recheck live blocks.
- Record, lock and anchor writers reject hard links for everyone. Owners can still alter records; historical
  readers and garbage collection gain no link-count checks.
- Stdio MCP starts pin the admitted shim's exact child before exec, refusing preexisting children; failed
  registration refuses. `mcp relay *` grants use an authenticated private stage, honoring denies/asks without
  permitting other children or subcommands. Protocols v1/v2 refuse: rebuild launcher and shims together. MCP
  stays a preview (`tego serve --preview` exposes its dashboard link): ptrace/socket-copy authority can bypass
  decisions and their record; alternate command spellings need separate exec rules ([GAPS C50](GAPS.md)).
  Hardening remains [proposed in ADR
  0126](adr/0126-mcp-tool-rules.md#proposed-amendment-2026-11-03-preview-or-security-boundary).
- Boundary adoption arms its empty destination before moving processes. The agent cannot use `CAP_SYS_ADMIN` in
  any user namespace, covering mount changes and mount-namespace installation; missing hook proof refuses
  adoption. Record-only adoption stays unrestricted. Earlier changes, operations past capability checks, outside
  processes, inherited descriptors/mappings and pre-attachment actions remain outside protection. Adoption
  refuses network contracts (`net:`); it cannot enforce them.
- Node rules scan config and dotenv options wherever Node scans them. Expanded parsing needs exact standalone
  Linux x64 builds 20.19.4 or 22.21.1; others keep bounded parsing plus these scans. Unknown builds may miss
  code-loading options; external `NODE_OPTIONS` preloads remain unread.
- The release is built with Go 1.27.4, which fixes GO-2026-6859 in net/http: an HTTP/1 server could crash when a
  handler reads a request body limited by `MaxBytesReader` while response headers are written on another goroutine.
  tego-control's dashboard is an HTTP/1 server on 127.0.0.1 and limits form posts with `MaxBytesReader`; it reads
  each form in the handler's own goroutine, before writing a response.

### Fixed

- On RHEL 9 (AlmaLinux 9.8 tested), systemd turns on the memory and pids controllers by default, but not cpu.
  `tego doctor` failed on that and found no tier, so every enforced run was refused, including runs with no
  limits, for a user and for root. Now only a run that sets `limits.cpu` or `limits.cpu_weight` is refused, at
  start, and doctor and the refusal give the one-time setup that turns cpu on (`docs/TIERS.md`, GAPS B15). A
  `limits.cpu` ceiling in `/etc/tego/config.yaml` gives every `tego run` a CPU limit, so with one they are all
  refused, although `tego doctor` still reports tier landlock for a user. Memory and process limits apply. For
  root, doctor's fix now names a CPU weight on system.slice instead of user@.service, because a hand-written
  `+cpu` in the root cgroup does not last under systemd.
- RHEL 9 root-tier runs with `net.listen` can attach their required bind/listen outcome hooks. Bind, listen
  and exec outcomes use the individual syscall event's BTF context; v0.1.0's listener preparation failed on
  the tested RHEL 9 5.14 layout. No required hook or enforced property is dropped.
- Root-tier recording samples shared tracing skips from the programs executing through active links.
  Receipts and views report `bpf-trampoline-miss/shared-build` as shared skipped executions, with incomplete
  coverage, rather than known lost events. Missing, changed or unreadable attachments/counters report uncertainty;
  skips may belong to other runs or ungoverned tasks, and overlapping runs may count the same skip. Preemptible
  kernels can still lose records (GAPS C53).
- Built-in `.env` rename refusals and `tego learn` explain root-tier pip's name-coverage limit (C55) and its
  measured contract/cwd remedy in [OPERATIONS.md](OPERATIONS.md#directory-moves-and-protected-names-c55).
  Write entries alone add no name coverage; pip's copy fallback can exit 0 while recording rename refusals.
- Kernel-matrix guests prepare delegation and authenticated Unix diagnostics/loop modules; doctor-only checks
  accept combined remedies. Automount tests use the same kernel's native result, and conformance releases
  compile-only fixture trees before kernel tests. The 6.1 plane retains its probe reader and kernel minimum.
- Protected host-server paths that the invoking user cannot traverse no longer prevent startup; reachable
  objects remain pinned and unexpected identity errors still refuse launch. Compiled built-in entry names stay
  the same when host servers are installed or removed.
- Native Unix peer checks use the correct kernel-memory reader, and protected-name walks keep the original
  verifier instruction budget across kernels.
- Permitted overlay copy-up can use kernel-installed filesystem credentials without granting the agent
  CAP_SYS_ADMIN; task-initiated mount changes and trusted xattr operations, including through an io_uring
  personality, remain refused. Missing kernel bind/listen metadata is explicitly disclosed instead of inferred
  from a copied attempt. Frozen bind lookup errors keep supervisor ownership and one observed result with their
  actual errno.
- Interactive Claude examples use short private session socket paths, check the complete path at launch and
  refuse an overlong path with a fix. PTY peer delivery checks filesystem policy, live blocks and gates without
  changing the supervisor's controlling terminal.
- Developer correctness tests synchronize with observed readiness, lock state and peer admission, and bound Unix
  socket fixture paths. Fast-path timing tests retain their original uninstrumented budgets in
  `scripts/timing-budgets.sh`, with separate instrumented unit/race ceilings; production limits are unchanged.
  The VM matrix, run by hand before a release, requires live SELinux/Smack policy fixtures without skips;
  per-PR CI omits these proofs.
- Dashboard event windows, indexes and pending asks have bounded retained state, with partial-history labels and
  explicit truncation. Full-ledger receipts report a limit error rather than an incomplete unanswered-ask count.
  Historical reads may rescan disk; these budgets are not a process memory cap.
- Dashboard live regions retry after a failed refresh even if no new event arrives. Watched-run comparisons
  require matching workspace and agent identity, preserving warnings when that identity is absent or different.
- Receipts, dashboard verdicts and learned rules keep successful read/send pairs together; an unrelated refusal
  no longer creates a leak warning. Proximity remains a heuristic. Newly written refusal/mirror pairs are
  contiguous, and created-link and unanswered-ask totals agree across views; older displaced mirrors can remain
  ambiguous.
- Fresh agent setup generates explicit, portable Claude print-mode and Codex contracts without seeding
  credentials. Codex settings-source notes appear in compile and verbose output, keeping ordinary starts quiet.
- Agent selection with `tego status --agent` uses the newest matching run; `--all` lists every matching retained
  run. Last-run selection skips directories with no ledger file while still refusing unreadable or corrupt
  records. Run abbreviation verification includes anchored runs whose directories have been deleted.
- Suggested block commands quote paths and option-like program names safely. Exec summaries expose fileless and
  dropped-program facts. Service-mode intentional stops return 143 after escalation while preserving actual
  ledger exit status; OOM/process limits and record errors keep their distinct exit codes.
- Demo commands mask Claude OAuth tokens and Anthropic API keys in printed environment assignments while
  preserving their exact argument bytes. Demo resets and developer cleanup require ownership markers and reject
  protected or unmarked paths, including newline-only entries and failed listings. Old unmarked demo state needs
  manual relocation or a fresh path; shell markers guard accidental cleanup, not concurrent hostile path
  replacement. Source builds use a fresh marked BPF toolchain cache and leave the old unmarked cache untouched.
- Release publication preserves the tagged changelog section. The publisher checks the draft against the
  same-run notes artifact immediately before publication, then reads back the body and public status even if
  editing fails. After editing, an error, mismatched body or unverified state fails publication and triggers an
  attempt to restore draft status; a failed restore needs manual inspection.
- A contract string that the YAML writer stored as a block starting with a tab or a line break (a multi-line
  `command` entry, for example) is now saved double-quoted in the run's `contract.yaml`, so the saved copy loads
  back as the same contract when `tego drift` reloads it. Such a contract's hash changes; no other contract's bytes
  or hash change.
- Docs: Microsoft's WSL kernel lists `bpf` in its boot LSM list from 6.18.54.1 (WSL 3.0.3), so tier 3 no longer needs a
  boot change there. INSTALL.md also now says PowerShell must be opened as administrator, and covers Lima's menu, the
  read-only Mac home mount and `--mount-none`.
- A YAML anchor or alias used in `gate:`, `ask:` or `docker:` (a gate rule repeated as `*name`, for example) is
  expanded before the contract is saved, so the run's `contract.yaml` loads back for `tego drift`, and two contracts
  whose gates score differently never share a contract hash. Such a contract's hash changes. Contracts generated by
  `tego watch` and `tego adopt` now load for any program path, including one that starts with a space, a tab or a
  line break.
- Release: the signing step stages each checksummed asset from goreleaser's artifact list and the checksum globs, and
  refuses a missing, duplicate or changed file, so a tag's release job no longer stops on a raw binary or an extra
  file that goreleaser leaves outside `dist/`.
- `tego compile` refuses a `net.allow` `unix:` entry that a built-in refusal always refuses, such as the session bus
  or the systemd user manager, as a `contradiction` naming the entry and the rule (such a contract now fails at launch
  with exit 125 instead of running with an entry that never applied), and notes that `host_sockets: true`
  beside a `net:` section has no effect; `tego learn` no longer proposes such a socket, and
  `docs/user/built-in-refusals.md` shows a one-verb helper for an agent that must restart a service.
- The user service template `examples/systemd/tego-agent@.service` sets `Delegate=yes`. On RHEL 9, once an
  administrator has added cpu to `Delegate=` of `user@.service`, this makes the user manager turn cpu on for the
  service, so its runs can use `limits.cpu`. An interactive run there needs the setup in `docs/TIERS.md` for CPU
  limits (GAPS B15).
- A rule change from the dashboard or `tego rule` on a contract whose text has a lone CR, NEL, LS or PS line break
  looked for each node after that break on the wrong line: it could panic, and a removal could take a comment on the
  next line with it. Such a contract is now written from its YAML tree, as is one in UTF-16.
- A YAML file where a merge key (`<<`) applies to a mapping with a list or a mapping as a key, such as `{<<,[]}`,
  made the YAML decoder panic instead of failing to parse. In the price table it stopped `tego run` and
  `tego measure` with an internal error, and in a contract, a registry entry, a run's saved `contract.yaml` or a
  workspace file it stopped the command or dashboard request that read it. Such a file is now read as one
  that does not parse: a price table is reported as unreadable, and cost is not estimated.
- The reader of `/proc/<pid>/stat` took a line that starts with a negative pid, such as `-1 (a) S ...`, as a process
  with that pid, where it already refused a negative parent pid, process group or thread count. Such a line is now
  refused as malformed. Linux does not write one.

### Added

- The `tego rules` command shows the same rules-in-force view as the dashboard, with text and versioned JSON,
  sources, hits, enforcement details and live state. Before a first run, `rules --last` explains how to start.
  Like the dashboard, this command requires a non-root user.
- Inventoried Node builds resolve ordinary option-heavy commands without spending the ambiguity budget on script
  arguments. A bounded executable-digest cache avoids rehashing stable builds. Numeric names such as `node-22`
  now use the Node row. `--stack-trace-limit` is no longer accepted as a command-rule predicate because the
  inventoried versions disagree on its arity; this does not ban the option itself.
- Release automation publishes `ghcr.io/attention-span-ai/tego` for Linux amd64 and arm64 with the exact
  reproduced `tego`/`tego-control` release binaries, keyless cosign signatures, provenance and an index digest
  in the release notes. Stable releases update version, major.minor and latest image tags; prereleases update
  only their version. Signing alone can request OIDC tokens and runs without checkout, project code or build
  hooks, verifying assets and the image digest first. Publication waits for reproduction, vulnerability scanning
  and signing; exported CI tests check these boundaries. The container base is not claimed reproducible; signing
  failure can leave an unsigned registry image while the GitHub release stays a draft. The install guide covers
  verification and use.

### Record `v`
1 (`spec/record/v1`, record minor 29)

### Contract schema
0 (`spec/agent/v0`; the field set may change without notice before v0.2.0, `docs/VERSIONING.md` section 3)

### Kernel minimums
Linux 5.14 with Landlock ABI 2 or newer, which is Linux 5.19 or a backport such as RHEL 9's 5.14; tested from 6.1 and on
RHEL 9 and 10, as AlmaLinux 9.8 and 10.2, with what ran where in `docs/TIERS.md` (tier 1: ABI 1 is unsupported,
and features are gated per ABI, see `spec/backend/CAPABILITIES.md`;
tier 2 needs root and cgroup v2; tier 3 needs root and `bpf` in the LSM list). A unix socket under an `fs.write` path is
admitted without a `unix:` entry only with the kernel's socket diagnostics for `AF_UNIX` (`CONFIG_UNIX_DIAG`, built in
or the loadable `unix_diag` module); without them such a socket is refused `unix-origin-unread`, and `tego doctor` says so.
Syscall outcome hooks require readable tracefs event formats with an eight-byte `ret` at offset 16; unsupported
or unverified layouts withhold root tiers. The kernel version minimum is unchanged.

## v0.1.1-rc.1 - 2026-11-10

This is a release candidate for v0.1.1, with the changes listed under v0.1.1 in docs/CHANGELOG.md. It exists to
rehearse the release run: signed binaries, the container image and the published notes. Use v0.1.0, or wait for
v0.1.1, unless you are testing the release itself.

### Record `v`
1 (`spec/record/v1`, record minor 29)

### Contract schema
0 (`spec/agent/v0`; the field set may change without notice before v0.2.0, `docs/VERSIONING.md` section 3)

### Kernel minimums
Linux 5.14 with Landlock ABI 2 or newer, which is Linux 5.19 or a backport such as RHEL 9's 5.14; tested from 6.1 and on
RHEL 9 (tier 1: ABI 1 is unsupported, and features are gated per ABI, see `spec/backend/CAPABILITIES.md`;
tier 2 needs root and cgroup v2; tier 3 needs root and `bpf` in the LSM list). A unix socket under an `fs.write` path is
admitted without a `unix:` entry only with the kernel's socket diagnostics for `AF_UNIX` (`CONFIG_UNIX_DIAG`, built in
or the loadable `unix_diag` module); without them such a socket is refused `unix-origin-unread`, and `tego doctor` says so.
Syscall outcome hooks require readable tracefs event formats with an eight-byte `ret` at offset 16; unsupported
or unverified layouts withhold root tiers. The kernel version minimum is unchanged.

## v0.1.0 - 2026-11-03

The first release. Tego runs an AI agent under a contract you write, a YAML file of rules for files, programs
and network hosts, and enforces it from outside the agent: the Linux kernel and Tego's supervisor refuse what the
contract rules out, can hold an action until you answer, and keep a hash-chained record of every run. Tego runs on
Linux (amd64 and arm64); on macOS and Windows it runs inside a Linux VM. It sends nothing home and never calls a model
itself.

### Install

- Linux: `curl -fsSL https://github.com/Attention-Span-AI/Tego/releases/latest/download/install.sh | sh` installs
  `tego` and `tego-control` into `~/.local/bin`, checks them against the release's checksums, and checks who published
  them when `cosign` or a logged-in `gh` is on `PATH`.
- macOS: `limactl start --name=tego https://github.com/Attention-Span-AI/Tego/releases/latest/download/tego.yaml`
  starts an Ubuntu 24.04 VM with Tego installed (`brew install lima` first).
- Windows: `wsl --install -d Ubuntu-24.04`, then the Linux line inside Ubuntu.
- From source: `make build` (Go 1.27). `docs/INSTALL.md` has every route and what each was tested on.

### Added

Contracts

- `tego init` writes a starter contract, from the built-in presets `no-secrets`, `no-prod` and `repo-only-writes` with
  `--preset`; `tego compile` checks one and prints its rule table, and `--test` asks what each tier would do with an
  action; `tego learn` proposes a contract from what a finished run did. Revision 1 of each preset is frozen from this
  release on.
- Rules for files (`fs`), programs (`exec`), network hosts and ports (`net`), environment variables and limits (tokens,
  cost, time, stalls, repeats, memory, processes). A run that passes a limit ends with exit code 124.

Three enforcement tiers, all in the release binary

- Tier 1 (`landlock`), no root: Landlock and a seccomp supervisor. The kernel refuses writes and programs outside the
  contract; Tego's supervisor decides network hosts.
- Tier 2 (`cgroup`), root: BPF programs attached to the run's cgroup, and fanotify. Hosts are decided in the kernel.
- Tier 3 (`bpflsm`), root, on a machine with `bpf` in the boot LSM list: BPF LSM hooks.
- `tego doctor` says which tier a machine gets and prints a fix for each gap; `tego test` shows four harmless actions
  refused at that tier, with no root and no agent.

Live rules and approvals

- An `ask` rule holds a file open or a connection until you answer with `tego approve` or `tego deny`, or in the
  dashboard. Held file reads (`fs.ask_read`) are tier 1 only; `exec.ask` is reserved and refuses.
- A running run can be paused, resumed, stopped and blocked (`tego pause`, `resume`, `stop`, `block`, `unblock`), and
  `tego rule` turns something a run did into a rule. A run in the Adjustable live mode (tiers 2 and 3) can also be
  loosened while it runs (`docs/user/live-modes.md`).
- MCP tool rules: a relay allows, holds or denies single tools of an MCP server, and `tego mcp` changes that live.

The record

- Every run writes a hash-chained record, anchored in `~/.tego/chain.log`. `tego receipt` summarises a run, `tego events`
  prints it and `tego events <run> --verify` checks its chain, `tego drift` compares what was allowed with what was
  used, and `tego measure` counts steps, tokens, cost and time. What the record holds depends on the tier: by default
  tier 1 records programs, writes and connections, and no file reads (`record: full` records reads).

The dashboard

- `tego serve --open` serves a dashboard on `127.0.0.1:8484` for one person: runs, logs, refusals, held requests to allow
  or deny, each run's rules, and stop, pause and block. It runs as `tego-control`, which refuses to run as root.

The agent watcher

- `tego watch` runs any command as a black box and records what it does. `tego agents` lists the agent processes
  running on the machine and `tego adopt` moves one that is already running into a governed run; both need root.

Supported agents

- `examples/agents/` has contracts for Claude Code (print mode and the full-screen interface), OpenAI Codex (API key
  through Tego's forwarder, or a ChatGPT sign-in), a Python agent on the Claude Agent SDK, one on the Anthropic Python
  SDK, a Python retriever with one MCP server, and an agent of your own left to run unattended. Any other agent is an
  ordinary process: write a contract for it, or start with `tego watch`.

Release

- Static binaries for Linux amd64 and arm64, with the tier-2 and tier-3 BPF objects built in. The checksums file is
  signed with cosign (keyless, by this repository's release workflow at this tag) and every file it lists has a build
  provenance attestation; the binaries are built again from the tag on a fresh runner and must match byte for byte
  before the release is published. `install.sh` and the macOS template `tego.yaml` are release assets too, in the same
  checksums file, and the one-line installs take them from the latest release. `tego_0.1.0_licenses.tar.gz` holds the
  licence texts, and `tego licenses` prints them.

### Security

Fixed since the source was first published on 2026-11-02.

- At tier landlock an agent could open a `deny_write` file such as `.git/config` for writing through a symlink whose
  body goes through its own `/proc/self/task/<tid>` and climbs back out. The supervisor now resolves such a link the
  way the agent's own lookup does, and the open is refused.
- A run with a `net:` section can no longer source-route around its contract: `setsockopt` of `IP_OPTIONS`,
  `IPV6_RTHDR`, `IPV6_2292RTHDR` and `IPV6_2292PKTOPTIONS` fails `EPERM`, and a datagram whose control message routes it
  is refused with a `relay-source-routed` line (GAPS C34).
- The built-in `deny_read` list also refuses the desktop keyrings, `~/.my.cnf`, `~/.mylogin.cnf`, `~/.s3cfg`, `~/.boto`,
  rclone's config, the RubyGems and Composer credentials, `~/.m2/settings-security.xml`, and the doctl, hub, glab,
  flyctl, Supabase and OCI CLI stores.

### Fixed

Since the source was first published on 2026-11-02.

- Set up a new agent takes a long form and keeps a comment on the name line; removing an entry listed twice removes
  both; `tego rule` changes read in words in the dashboard's history and undo the right way.
- `tego gc` and the retention pass prune the rule-change journal, keeping everything a run in the ledger root still
  reads and each rules file's newest 20 standing changes.
- The Block now terminal line fills in what the form holds, quoted, and keeps a selection.
- A run can no longer watch what it may not read: inotify, fanotify and dnotify watches of a `deny_read` target are
  refused.
- Live blocks, gate rules and the model guard read this host the same way, local routes included (AnyIP ranges,
  hand-set broadcast and IPv6 anycast addresses).
- `tego init --preset` makes a preset's folders with no link followed, and works inside a tego run.
- An agent that runs `chmod 000` on tego's own files no longer makes its run fail or refuses the runs after it; tego
  gives the owner back the rights it needs, and `tego gc` deletes nothing by a config layer it cannot read.
- The dashboard reads a run whose launcher died as Lost within a few seconds, re-checks a cached chain verdict, and
  keeps a live host block's addresses fresh.
- tego block notes a program whose file has other names (a multi-call coreutils or busybox) and a bare name on no
  PATH folder; the dashboard's Remove on an ended run is refused as tego unblock is.
- The CLI's record views count a refusal once when its mirror line is not next to it, as the dashboard does.
- tego rule and the dashboard's previews warn when a host a change adds does not resolve.
- tego help marks the commands that need root; `tego-control serve --addr` takes [::1]; error pages keep the live
  chrome; file rows offer Block; `compile --test` says which tiers auto leaves out and why.
- tego run's end line names the tier, and every command that takes a run accepts a unique abbreviation of its id; a
  bare short name is no longer read as a local run directory (use ./name).
- The Rules page lists the machine's limit ceilings, net.http, ingress and gate rules and the tier-1 datagram residual,
  counts what the defaults decided, and counts every name of a program's file, git's helpers and a script's interpreter.
- Logs and the line page say "Watched only" for a watched run's lines.
- The line page streams a blob download instead of holding it in memory.
- The demo kit runs under a pyenv or asdf python3 shim and says when a run did not start; the supply-chain demo's proof
  reads `tego events --json`, and its reset never deletes a folder it did not move.
- tego watch and tego adopt name themselves in the run path's messages.
- Logs: the `path:` query key matches whole names, so `path:/a/b` no longer lists `/a/bc`.
- The dashboard words six refusal reasons it showed as bare codes (MCP tool blocked, Sandbox boundary, and the
  credential and model-route codes).
- Never allow from a Deny on a connection opens that connection's own refusal; Make it permanent is offered only where
  the dashboard can change contracts; the Act panel shortens the run's folder and home only as whole paths.
- The dashboard's rule service keeps its listing of the ledger root while the root is unchanged (a Change rules request
  on 5,000 runs: 1.0 ms instead of 21 ms).
- The receipt, the Receipt tab, tego run's end line and tego watch's footer no longer count writes to /dev/null or the
  terminal as files written, and the tile agrees with the end line; `tego receipt --json` codes each coverage gap.
- Approval cards say what a held delete, mkdir, rename or link changes, in words, with both names whole.
- An adoption's reaper and `tego adopt --release` / `tego stop` no longer recreate files in a removed run directory.
- The dashboard's run timeline and line pages chip an ask Asked and an answer Denied, Allowed, Timed out or Withdrawn,
  as Logs does, instead of "Recorded".
- The Rules page says when a run's rules file loads to other rules than the run ran even when nothing dates the change,
  and no longer calls the file of a run that recorded no contract hash changed.
- Compare paints a green Stopped only for what the run's verdict counts; any other refused connection reads Refused.
- `tego doctor` gives its answer first: a `summary:` line names the tier and what each higher tier needs.
- `examples/systemd` ships a daily retention timer and an opt-in daily restart for always-on agents.
- The dashboard's empty pages give commands that run interactive Claude Code and Codex.
- The Rules pages never show an `env.set` value from a broken file or a file of more than one YAML document.
- A run no longer adopts TLS capture probes left over from before the build's BPF maps were re-created, which lost
  that library's capture with no gap; it places its own, or reports a gap while another run still holds the old ones.
- `tego licenses` and `tego-control licenses` print the licence texts and third-party notices each binary embeds.
- `tego drift` lists every exec of a program held in memory or that ran a file the run wrote, with its verdicts.
- `tego compile` warns when `io_uring: true` meets a `net:` section with no `net.listen` at a root tier, where a ring's
  listen goes unrefused.
- `examples/prices.example.yaml` is a price table to start from (docs/OPERATIONS.md "The price table"), every example's
  header names its setup, and the examples compile on a fresh machine after it.
- An empty string is not a default. `tego watch --boundary ""` and `tego adopt --boundary ""` ran the command record-only,
  with no rule, and now refuse to start; `tego receipt ""`, `tego init ""`, `tego compile ""` and `tego run ""` are usage
  errors too, so an unset `"$VAR"` never gets a result for something else.
- `tego run`, `tego watch` and `tego adopt` keep going when the reader of their output leaves: `tego run agent.yaml | head -1`
  no longer replaces the agent's exit code with 141 or ends the supervisor under a live agent.
- A run started from a directory reached through a symlink names its real directory in `run_start`, so `tego learn` and
  `tego receipt` read its writes as inside the workspace.
- `tego events` and `tego receipt` print each time in the zone it happened in, and `--until` in an hour a clock change
  repeats is the next time the clock reads it, in every form. `tego learn` measures a run's length on the monotonic clock.
- A limit below what a run's own start takes is caught at compile: `limits.pids` under 6 is refused, and `limits.memory`
  or `memory_high` under 8 MiB, or a machine ceiling that sets one there, gets a warning.
- The agent keeps the soft `RLIMIT_NOFILE` it was started with.
- `record.max_run_bytes` counts a run's stored bodies as well as `events.jsonl`.
- A message the MCP relay refuses unread, or a line past its size bound, is on the record as a refused `mcp` line.
- Dashboard: a proposal made from a run that leaked never allows the address behind the leak's host name; a refused
  connect to a live-blocked host, or one carrying an IPv6 scope id, is no longer folded away as Routine; and a rule made
  from an IPv6 line is one a contract can hold.
- `tego drift` says what its gaps mean, as `tego status` does, and the dashboard's Rules page says that every run
  can read the machine's network setup (interfaces, addresses, routes and nearby machines).
- The git exec row knows `git reflog write`, `git hook list` and `git multi-pack-index compact`, which git added after
  2.51.0.
- The container image works for any `TEGO_UID`: its home is 0755, so the entrypoint, which runs as root without
  `CAP_DAC_OVERRIDE`, can reach `~/.tego`.
- The open deputy that serves held reads no longer dies under concurrent requests in a tego built with cgo (a plain
  `go build` with a C compiler): glibc's CPU-count read is refused instead of killing it. The release and `make build`
  binaries are static and were never affected.
- A held open in flight when the open deputy is gone is refused `held-unavailable`; it no longer gets the deputy's socket
  error (`ECONNRESET`, `EPIPE`) as its own errno.
- A run's reaper reads only the unified line of `/proc/<pid>/cgroup`, so on a host that also lists a cgroup v1 hierarchy
  a zombie in a sub-cgroup is no longer charged to `limits.pids`, which could end a healthy run as `reason=pids`.

### Tests

- The suite holds on GitHub's hosted runners: kernel 7.0, which refuses an IPv4 source route to an unprivileged task
  itself (CVE-2026-53249), arm64, git 2.56 and the race detector's pace.

### Known limitations

See `docs/GAPS.md`. The ones most likely to matter on the first day:

- Every destination a contract allows is a way for data to leave (A1), and an allowed interpreter can do anything inside
  its own memory (A2).
- At tier 1, under the default `record: summary`, a read that `deny_read` refuses is still refused but leaves no line,
  so a clean receipt says nothing about reads; `record: full` records them. A record-only run (`tego watch` with no
  `--boundary`, `tego run --observe`) has no Landlock rules, so its agent can rewrite its own record.
- Tier 3 needs `bpf` in the boot LSM list, which Ubuntu and the stock WSL2 kernel do not have by default (B1).
- `tego serve` is for one person on one machine. It listens on loopback and refuses to run as root.
- Piping the installer into `sh` runs it before anything can check it (B11); `docs/INSTALL.md` shows how to check it
  first.
- The macOS template and the Windows script have not been run on those systems yet.

### Record `v`
1 (`spec/record/v1`, record minor 29)

### Contract schema
0 (`spec/agent/v0`; the field set may change without notice before v0.2.0, `docs/VERSIONING.md` section 3)

### Kernel minimums
Linux 5.14 with Landlock ABI 2 or newer, which is Linux 5.19 or a backport such as RHEL 9's 5.14; tested from 6.1 and on
RHEL 9 (tier 1: ABI 1 is unsupported, and features are gated per ABI, see `spec/backend/CAPABILITIES.md`;
tier 2 needs root and cgroup v2; tier 3 needs root and `bpf` in the LSM list). A unix socket under an `fs.write` path is
admitted without a `unix:` entry only with the kernel's socket diagnostics for `AF_UNIX` (`CONFIG_UNIX_DIAG`, built in
or the loadable `unix_diag` module); without them such a socket is refused `unix-origin-unread`, and `tego doctor` says so.
