# Presets: rules ready in minutes

A preset is a set of rules that ships inside the `tego` binary.
Your contract (`agent.yaml`) names the presets it wants in `extends:`, then adds what is particular to your project:
its folders, its hosts, its model, the variables it needs. There are five:
- `tego/no-secrets`: the agent cannot read your secret files, and your secret variables never reach it.
- `tego/no-prod`: the agent reaches no network host except the ones your contract names.
- `tego/repo-only-writes`: the agent writes only in the folders your contract names.
- `tego/ci`: records refused read opens at tier landlock, removes named CI token variables,
  and blocks ordinary writes to the workspace's `.github/`. It needs the action's extra checks before signing.
- `tego/nix-dev-shell`: passes the variables a build in a Nix dev shell needs ([Nix dev shells](#nix-dev-shells)).

## The rules `tego setup` offers

| Choice | Presets | What the agent may do |
|---|---|---|
| **Base development** | all three | Change files in the project and use the tools the agent needs. Never read your saved logins and keys, and this project's `.env` files ([the list](#no-secrets)). Connect only to its model's API, the package registries your project uses and the servers it starts itself on this computer. |
| **Read-only review** | all three | Read the project and its git history. Change nothing in the project, except Tego's own folder for the agent's state (`.tego/`). Never read your saved logins and keys, and this project's `.env` files. Connect only to its model's API. |
| **Choose each rule** | the ones you pick | The same building blocks, switched on or off, plus any other hosts you name. |
| **Use my own rules file** | the ones your file names | Exactly what your file says, once it checks. |

A server the agent starts, such as `npm run dev`, is for this computer only: no other machine reaches it. A page it serves
runs in your own browser, where Tego's rules do not hold
([what to know](contracts.md#limits-to-know-when-you-write-a-contract)). Servers work at the Basic level, the one that
needs no root. To take them away, delete the line `own_servers: true` in the rules (`tego rules edit <name>`).

Base development finds the registries by the files in your project folder:

| File | The agent may reach |
|---|---|
| `package.json` | the npm registry |
| `yarn.lock` | the Yarn registry |
| `pyproject.toml`, `requirements*.txt` or `setup.py` | PyPI |
| `go.mod` | the Go module proxy and its checksum database |
| `Cargo.toml` | crates.io |
| `Gemfile` | RubyGems |

What the agent can read it can also send there: npm, crates.io and RubyGems take uploads from anybody with an account, and
other sites can answer at the same addresses. For a project whose source must not leave, press `c` on the start screen,
then Rules, **Choose each rule**, and add no hosts.

Tego looks only at which files are there. It never reads a registry out of them, so a private registry is one you add
yourself: `tego allow registry.example.com`, typed in the project's folder.

To change an agent's rules afterwards: `tego rules edit <name>`. It checks your edit before saving it. To see what
they enforce: `tego rules check <name>`.

## Pick and combine

Name one preset, or several in a list. They set different
rules, so any combination works. This contract runs Claude Code under all three:
```yaml
version: 0
name: my-agent
extends: [tego/no-secrets, tego/no-prod, tego/repo-only-writes]
command: ["claude"]
models:
  - {provider: anthropic, host: api.anthropic.com, port: 443}   # the model, reached through Tego's forwarder
fs:
  write: ["./src/", "./tests/"]        # the folders repo-only-writes lets the agent write
net:
  allow: ["registry.npmjs.org:443"]    # the hosts no-prod lets the agent reach
env:
  pass: ["ANTHROPIC_API_KEY", "NPM_CONFIG_REGISTRY"]   # variables no-secrets would otherwise keep out
```

Keep the `models:` entry and the key variable when you use
`tego/no-prod` and `tego/no-secrets`. The agent reaches its model through Tego's forwarder only when the contract
declares the model under `models:`; without that entry no forwarder starts, and `tego/no-prod` refuses the agent's
connection to its model like any other host. `tego/no-secrets` passes no API key unless `env.pass` names it, and the
forwarder adds none.

Your own entries are added to the preset's: lists join, the
preset's entries first. A name under `tego/` is always the built-in preset; a file of your own under `profiles/tego/`
is never read in its place, and `tego rules check` says so (`shadowed-builtin`). A misspelt preset such as
`tego/no-secret` is an error that lists the names there are:
```
error: agent.yaml:3:10: built-in profile "tego/no-secret" not found: names under tego/ are tego's own profiles, and this binary has none by that name [extends-not-found]
  fix: the built-in profiles are tego/ci, tego/ci@1, tego/nix-dev-shell, tego/nix-dev-shell@1, tego/no-prod, tego/no-prod@1, tego/no-secrets, tego/no-secrets@1, tego/repo-only-writes, tego/repo-only-writes@1; name one of them, or remove it from extends:
```

## Pin a revision

Each preset has numbered revisions. `tego/no-prod` is its newest
revision, so a fix to a preset reaches you with the next release of Tego. `tego/no-prod@1` is revision 1 and nothing
else, whatever release you run: pin when a run must be reproducible across upgrades. A released revision never
changes; a change is a new revision. Every run records the presets it merged (`run_start.profiles` in the run's
ledger): each by the name the contract wrote, the pin included when there is one, and the checksum (sha256) of the
rules merged. For an unpinned name the checksum is what says which revision ran: each released revision's checksum
is listed in Tego's source (`pkg/spec/presets`). Naming one preset both ways, `tego/no-prod` and `tego/no-prod@1`,
merges it once, and `tego rules check` warns `redundant-rule` at the second name.

## See the one rule file

`tego rules check --merged agent.yaml` prints your contract with
every preset laid in: the rules the run enforces, in one file. It is what the run keeps as `contract.yaml`, and its
sha256 is the run's `contract_hash`, so `tego rules check --merged agent.yaml | sha256sum` tells you the hash before you
run. It keeps its `extends:` line, so it is a record to read and compare, not a contract to run in place of yours.

## The limits block

A contract made by `tego setup`, `tego rules create --preset` or the dashboard carries a `limits:` block of two numbers:
`pids: 4096` and `memory:` three quarters of this machine's memory when the file was made, rounded down to a whole
GiB and never under 2GiB. They bound a runaway, a process tree that keeps multiplying or a program that eats the
machine's memory, and not ordinary work: a cold Go build or test compile peaked near 200 tasks on 16 cpus. Change
them in the file. `tego rules create` without a preset writes a starter with its own numbers (pids 512, memory 4GiB).

A contract that `tego rules learn` proposes has no limits block, so it gets the same warning until you add one.

A contract of your own that sets neither `limits.pids` nor `limits.memory`, with no ceiling for them in the machine config,
gets the warning `limits-unbounded` from `tego rules check`, `tego compile` and the dashboard; `tego run` prints it only
under `-v`. It changes nothing: the contract compiles and runs as before, with no cap on its processes or memory.

## What each preset covers, and what it does not

### No secrets

`tego/no-secrets` passes the agent only these variables from
your shell: `PATH`, `HOME`, `USER`, `LOGNAME`, `SHELL`, `LANG`, `LANGUAGE`, `LC_ALL`, `LC_CTYPE`, `LC_MESSAGES`,
`TERM`, `COLORTERM`, `TZ`, `NO_COLOR`, `GOPATH`, `GOROOT`, `GOCACHE`, `GOMODCACHE`, `CARGO_HOME`, `RUSTUP_HOME`,
`JAVA_HOME`, `NVM_DIR`, `PYENV_ROOT`, `VIRTUAL_ENV` and `CONDA_PREFIX`. A token you exported in the shell that starts
the run (`GITHUB_TOKEN`, `AWS_SECRET_ACCESS_KEY`, an API key) is absent from the agent's environment. Its file half
is Tego's built-in list of secret files, which every contract has unless it switches the list off: SSH keys, cloud
credentials (`~/.aws`, `~/.config/gcloud`, `~/.kube/config`), token stores (`~/.config/gh`, `~/.npmrc`,
`~/.git-credentials`, `~/.docker/config.json`), browser profiles and the `.env` files in the project. Those are looked
for six folders deep, among at most 50,000 names; the start screen says when the project holds more names than that.

What it does not cover:
- A variable you add to `env.pass` reaches the agent, and so do the variables Tego sets for the run itself
  (`TEGO_*`, and the forwarder's address when the model is reached through it).
- Your shell's startup files. `HOME` and `SHELL` are passed, so every login or interactive shell the agent starts
  reads `~/.profile`, `~/.bash_profile`, `~/.bashrc`, `~/.zshenv`, `~/.zprofile` or `~/.zshrc` again, and a variable
  exported there is back in that shell's environment. Codex runs each command as `bash -lc`, so under this preset a
  Codex agent's commands still see every token those files export. The files, and your shell history
  (`~/.bash_history`, `~/.zsh_history`), are readable unless you add them to `fs.deny_read`; keep tokens out of them,
  or deny them (a shell that cannot read a startup file reports the error and starts without it).
- A secret kept in a file the list does not name (a key under another name, a token inside a project file) is
  readable unless you add it to `fs.deny_read`.
- A listed secret file inside one of your write folders, a `.env` in `./src/` for example, keeps a name the list
  hides: at tier landlock Tego refuses to move or hard-link it to any other name. That refusal is best effort (a
  program that races it can get past it), and a folder can still be moved with a secret in it that was made since the
  run started. `tego rules check` warns `held-reads`. Keep secrets outside the folders the agent writes.
- A contract that writes `deny_read: []` switches the built-in list off, preset or not; `tego rules check` warns
  `deny-read-disabled`.

### No production hosts

Under `tego/no-prod` every network connection is refused except
to the hosts your contract's `net.allow` names and to the model your contract declares under `models:`, which the
agent reaches through Tego's forwarder. No host is listed by the preset, and no production host is listed by
default anywhere. A contract with no `models:` entry starts no forwarder, so the preset refuses the agent's own
connection to its model (see Pick and combine).

A contract with no `net:` section refuses the same hosts without the preset (ADR 0179), save the hosts its `models:`
names when the agent connects to them itself. What the preset adds is that the contract cannot open the network:
`net: {mode: open}`, which allows every destination, is refused over a preset's `net:` section.

What it does not cover: the machine's DNS resolver stays
reachable (`net.dns.mode` is `system` unless the contract says otherwise), so the agent can look names up, and a
lookup can carry a few bytes to the name server of any domain. A host you list is reachable on its port for whatever
the agent sends it.

### Writes only in your folders

Under `tego/repo-only-writes` every write is refused except in
the folders your contract's `fs.write` names, and to `/dev/null`, which many tools open for writing and which stores
nothing (a contract with an `fs:` section may also write `/dev/zero`, `/dev/full`, `/dev/random` and `/dev/urandom`, which hold no file
either: see below). A write here is a change to a file's contents and the making, removing, renaming or linking of a file or
folder. With no folder in the contract, the agent writes nothing else.

What it does not cover:
- Reads. The agent still reads files outside those folders (other than the secret files above).
- A file's attributes outside the folders. A change of a file's mode is not refused at any tier: `chmod` is recorded
  in the ledger as allowed (rule `unmatched`), and a mode change can make a file writable by other users. A change
  of its owner or group, its extended attributes or its timestamps is not refused at tier landlock, and a timestamp
  change is not recorded at all. The files Tego protects are the exception at every tier: a change of mode, owner or
  extended attributes of one of them (the next point's files, and Tego's own folders) is refused.
- A folder you name is writable in full, apart from the few files Tego refuses beneath every write folder (git's
  hooks and config, and shell startup files such as `.bashrc`, which run programs the next time they are read). In a
  repository it also refuses making the harness and editor settings (`.claude`, `.mcp.json`, `.vscode` and the like) at
  its root while they are not there yet.
- A wide folder such as `~/.config` or `~/.local` also covers the user's systemd unit folders, its settings files and
  `environment.d`. Tego refuses writes to them, as it does for git's hooks, and refuses making the ones that are not there
  yet, or replacing a link on the way to one (a dotfiles folder linked into `~/.config`); the rest of the folder stays
  writable. At tier landlock, which needs no root, that refusal is best effort, not race-free, and with `fs.assurance: kernel`
  pinned to tier landlock a contract with such an entry does not compile. Name the place itself in `fs.write` to lift it.
  `tego rules check` warns `start-again-writable` when a write entry covers places a login, a shell, the service
  manager or an agent session starts programs from and no built-in rule holds them: check that the grant is meant to
  include them, and write the folders the agent needs instead of the wide one. The warning lists them for your contract,
  among them the desktop's login programs, your `~/.local/bin` while it is on your PATH and your ssh login files. When an
  entry has that warning and is neither a repository nor the folder you start the run in, it also names the harness
  settings not made yet at the entry's root, which the built-in set does not hold there; another such entry gets no
  word about them. (`~/.ssh` as a whole cannot be a
  write entry: its keys are refused reads, which `tego rules check` reports as a `contradiction`.)
- To widen writes, name more of the project's folders. `./` itself is refused while the contract file sits in it
  (`contradiction`: the contract file stays out of the agent's reach); with the contract kept outside the project, `./` makes
  the whole project writable.
- A tool that writes its temporary files to `/tmp` is refused there: give it a folder of yours, for example `TMPDIR`
  under one of your write folders.
- Five standard devices are writable in every contract that has an `fs:` section, with no preset and no entry: `/dev/null`, `/dev/zero`,
  `/dev/full`, `/dev/random` and `/dev/urandom`. They hold no file, so `> /dev/null` and `2>/dev/null` work. The grant is
  to the device itself, found by its major and minor numbers: another file at the same name, a link to another file, or
  a node made with `mknod` somewhere else has none. Nothing else under `/dev` is granted. `/dev/tty`, `/dev/ptmx` and
  the pseudo-terminals are not: they are a person's screen, so a tool that needs `/dev/tty` needs the entry. Records show
  an open of one of them with the rule `builtin.standard_devices`. An entry of your own that names a device, or a
  folder over it, decides it instead: a rule of yours that refuses writes there still refuses them.

### Nix dev shells

Use `tego/nix-dev-shell` beside `tego/no-secrets` when you start the agent from `nix develop`, `nix-shell` or direnv on NixOS or
anywhere Nix runs. A dev shell sets variables the compiler wrapper and `pkg-config` need (`NIX_CFLAGS_COMPILE`, `NIX_LDFLAGS`,
`PKG_CONFIG_PATH` and the others); `tego/no-secrets` keeps them out, and a build in the run then fails ("Package zlib was not found",
"zlib.h: No such file or directory"). The preset passes the 29 names a build reads, none of which looks like a secret, and nothing
else of the shell: not its temporary-folder variables (they point under `/tmp`, which a run may not write, and `gcc` stops), not
its script texts, not the derivation's attributes. Set a temporary folder yourself, as an absolute path:

```yaml
extends: [tego/no-secrets, tego/nix-dev-shell]
fs: {write: [./out/, ./.tego/tmp/]}
env: {set: {TMPDIR: "${TEGO_PROJECT_DIR}/.tego/tmp"}}
```

`TEGO_PROJECT_DIR` expands to the absolute project folder. The run makes `./.tego/tmp/`, and `.tego` above it, when they are missing, as
the user the agent runs as and through no link ([NixOS](nixos-details.md), "In a dev shell" lists what it checks and what the folder costs), and
`tego rules learn` of a build run in a dev shell writes this entry and the four variables itself. The values the shell gives these variables reach the programs the agent
starts; the exec allow-list still decides which programs those are. Alone the preset leaves `PATH` out and compile says so; it is
frozen at revision 1 once released, and a name is added only by a reviewed new revision. The full list and the reasons are in
`pkg/spec/presets/v1/nix-dev-shell.yaml`.

### CI

Add `tego/ci` to `extends:` for a CI job, or pin `tego/ci@1`. Run from `$GITHUB_WORKSPACE`, the workspace
root. Combine it with the other presets when you need their environment allow list or network rules.
It grants no write folder, network host or environment variable.

Its `reason.reads: on` records refused read opens under enforced `deny_read` rules at the no-root tier.
Allowed reads are still absent under summary recording. Each read open costs about 17 microseconds more;
the offline workload measured in ADR 0077 was 19 percent slower. Your contract can set
`reason: {reads: off}`. If no other recording mechanism applies, the receipt then says the run did not
record allowed or refused reads. Full recording, held reads and read gates can still record them.
The levels that require root are not in this edition.

The preset denies these exact environment names:

- `ACTIONS_ID_TOKEN_REQUEST_URL`, `ACTIONS_ID_TOKEN_REQUEST_TOKEN`.
- `ACTIONS_RUNTIME_TOKEN`, `ACTIONS_RUNTIME_URL`, `ACTIONS_CACHE_URL`, `ACTIONS_RESULTS_URL`,
  `ACTIONS_CACHE_SERVICE_V2`.
- `GITHUB_TOKEN`, `GH_TOKEN`, `SIGSTORE_ID_TOKEN`, `INPUT_TOKEN`, `INPUT_GITHUB_TOKEN`.

`INPUT_TOKEN`, `INPUT_GITHUB_TOKEN` and `ACTIONS_CACHE_SERVICE_V2` are recalled, to verify on a runner;
the input names depend on the action. The cache switch is configuration, not a credential.
Even an explicit `env.pass` cannot pass one of these names; compile warns `redundant-rule` that the
passed name is removed again by `env.deny`. Setting one through `env.set` is a compile error.
`GITHUB_TOKEN` stays denied because it may be the receipt writer's token. A job that deliberately
gives that authority to its agent needs a different contract without this preset. With no `env.pass` list a run
leaves out other variables that look like credentials unless `env.keep` names them; a secret or an input that
does not look like one needs your own `env.pass` list or `tego/no-secrets`.

Hyphenated names such as `INPUT_GITHUB-TOKEN` cannot be denied by any contract: environment rule
names accept only letters, digits and underscores, starting with a letter or underscore. GitHub keeps
the hyphen in a `github-token` action input. The action must scrub the launcher environment or the
contract must use an `env.pass` allow list that excludes it.

`fs.deny_write: [./.github/]` blocks workflow and local-action changes beneath that directory:
**blocked for ordinary commands; not race-free at the no-root tier**. The levels that require root are not in this edition. If `.github/` is missing under a write grant, the run may not
make it, and compile's `unenforced` warning says that it is not there yet.
A narrower write grant inside it reopens that part. The action must refuse these cases before signing.
Keep write grants to folders such as `src/` and `tests/`, outside protected paths. With a retained denial
beneath a write grant, `fs.assurance: kernel` makes compile fail at tier landlock with `unenforced`
(exit 1). A landlock pin alone uses the ordinary best-effort refusal. Outside every write and ask scope,
the preset denial is redundant and silently omitted, so a missing `.github/` there produces no warning.

This preset cannot locate `$RUNNER_TEMP`, the runner's full `_actions` folder or `$GITHUB_EVENT_PATH`.
Filesystem rules accept `~/`, relative and absolute paths; they do not expand environment variables.
`${TEGO_PROJECT_DIR}` expands only inside `env.set`. The action must supply concrete runner paths and
reject write grants that overlap them, its evidence, runner installation and trusted tools. It must also
keep credentials out of readable files, other processes, inherited descriptors and sockets. The preset
alone does not establish that boundary or make a receipt signed. Whoever controls the workflow can still
fabricate a receipt before signing it.

The runner file-command files named by `GITHUB_ENV`, `GITHUB_PATH`, `GITHUB_OUTPUT`, `GITHUB_STATE`
and `GITHUB_STEP_SUMMARY`, and stdout workflow commands, are not protected by this preset. Writable
command files can change later steps' environment, PATH, outputs, action state or summaries. The action
must protect their concrete paths and control workflow-command parsing while forwarding agent output.
Removing an environment variable does not deny access to its file. See GitHub's
[workflow commands reference](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands).

## Start from tego rules create

`tego rules create --preset` writes an `agent.yaml` that extends the presets you choose and lists your folders and hosts,
each generated line with a comment saying why it is there. Run it in the project folder:
```
tego rules create --preset no-secrets,no-prod,repo-only-writes --write src --write tests \
  --allow-host @npm --allow-host api.example.com --command "claude"
```

What each flag does:
- `--preset <list>`: a comma list of `no-secrets`, `no-prod`, `repo-only-writes` and `ci`, in any order;
  `extends:` lists them in that fixed order. An unknown name is a usage error that lists them.
- `--write <dir>` (repeatable): a folder the agent may write. A missing folder inside the project is created; one
  outside it must exist. An absolute (or `~/`) folder is placed where the links on its way lead: one spelled through
  the link you reached the project by is inside it and written `./x/`, and one a link leads out of the project is
  outside it. `repo-only-writes` with no `--write` and no project marker is a usage error naming `--write`.
  The project folder itself (`--write ./`) is refused: it holds `agent.yaml`, and an agent may not change its own
  rules. Name the folders it works in, or use `tego setup`, which keeps the rules outside the project.
  A folder the command creates, `./.tego/tmp/` among them, is never made through a symbolic link: a link on the way to one
  (a `src` or `.tego` linked elsewhere) stops it, naming the link, and no `agent.yaml` is written; remove the link, or
  replace it with a folder, and run it again. (Making the folder by hand through the link would put it where the
  link leads, and the contract written then would let the agent write there.) That holds for a folder it
  must make: one that already exists, through a link or not, is used where it is, so a `.tego` linked to a folder
  that holds a `tmp/` stops nothing, and `./.tego/tmp/` and `TMPDIR` then lead where the link does, as compile
  resolves every entry: in a project an agent has written, check with `ls -la .tego` that it is a folder before
  running it again.
- `--allow-host <host[:port] | @group>` (repeatable): a host the agent may reach, port 443 when none is given (an
  IPv6 address with a port is written `[::1]:8080`). A
  group (`@github`, `@npm`, `@yarn`, `@pypi`, `@crates`, `@go-proxy`, `@rubygems`, `@maven-central`) is written out as its
  hosts, each with a comment naming the group; `tego rules create --list` prints the groups and the presets.
- `--command <line>`: the agent's command. A line with no shell syntax is split into words; one with pipes, quotes
  or `&&` runs under `/bin/sh -c`. Without it the file holds a short demo: a write in your first folder (allowed), a
  write outside it (refused) and a check that no secret variable reached the agent.
- `--name`, `--force` and the directory argument work as for plain `tego rules create`, which still writes the starter.
  Run again on an `agent.yaml` it wrote, `--preset` leaves the file as it is and says the new flags were not
  applied; edit the file, or add `--force` to replace it.
- A `--write` folder that is, holds or lies inside a path of the built-in `deny_read` list (`~/.ssh`, `~/.aws`, ...)
  is accepted, since you named it, and a note names that path.

When writes are restricted it also adds what the project's
markers need: `./node_modules/` for `package.json`, `./target/` for `Cargo.toml`, `./.venv/` for `pyproject.toml` or
a `requirements*.txt` where the rules do not give the whole project, and `./.tego/cache/` for what a package manager keeps
in your home and stops without: Go (`GOCACHE`, `GOMODCACHE`, `GOPATH`), npm (`NPM_CONFIG_CACHE`), pnpm (`PNPM_HOME`), Yarn
(`YARN_GLOBAL_FOLDER`), uv (`UV_CACHE_DIR`), Poetry (`POETRY_CACHE_DIR`), virtualenv (`VIRTUALENV_OVERRIDE_APP_DATA`),
Cargo (`CARGO_HOME`) and Bundler (`BUNDLE_PATH`, `BUNDLE_USER_CACHE`).
Rules for Claude Code, Codex or Pi (`--agent`) set all of these without looking for a marker, since the agent may start a
project in an empty folder. Packages you installed in your home are not used there: the agent installs them once for this
project. `TMPDIR` goes to `./.tego/tmp/`. Those folders under `.tego/` are added to `.gitignore`; `tego setup` and
`tego claude` write the lines into `.tego/.gitignore` instead and leave yours alone. Before writing, the command compiles
the contract offline, as `tego rules check --offline` would, and when it does not compile prints compile's diagnostics,
exits 1 and writes nothing: no `agent.yaml` and no folder. The paths are relative to the project, so run
`tego rules check` and `tego run` from it.

The file reads top to bottom: what each preset promises, the
`extends:` line, then each section with a comment saying why it is there and each entry with the flag or project
marker it came from, for example:
```
# Where the agent may write; a folder covers everything beneath it. repo-only-writes refuses every
# write outside these entries.
fs:
  write:
    - "./src/"           # --write
    - "./.tego/cache/"   # go.mod: the Go build and module caches
    - "./.tego/tmp/"     # TMPDIR: the agent's temporary files stay in the project
```

Always on, in every contract, made by this command or not: the
host's other local sockets are refused unless the contract sets `net: {mode: open}` and `host_sockets:
true`; the immutable built-in refusals still hold, and the agent cannot gain privilege (`no_new_privs` is set on every run). It can always read the machine's network
setup: interface names and addresses, routes, and the nearby machines it has talked to. Your agent's own needs are yours to
add: `--allow-host` passes a model host straight through, not through the forwarder (use a `models:` entry, as in the
example above, to have tokens counted), its API key goes in `env.keep`, and a home folder it writes needs its own `--write`.
Put the key in `env.pass` only when the file already has a pass list or extends `tego/no-secrets`, which is one: in any
other file, `env.pass` with the key alone would pass that one variable and drop the rest, `PATH` and `HOME` included.
Claude Code's and Codex's own keys are written for you when you choose the agent by name or use the dashboard, and
with `--command` when the file has no pass list ([which variables the agent gets](environment.md)).

Claude Code is the common case. `tego rules create --agent claude-code` and the dashboard's New contract (with a `claude`
command) set `CLAUDE_CONFIG_DIR` to `./.tego/claude/` in the project and grant that folder, so `~/.claude` is never
written. A contract made with `--preset ... --command claude`, or by hand, does not: Claude Code then keeps its state
in `~/.claude`, and its writes there are refused. Give it `--write ~/.claude`, or set `CLAUDE_CONFIG_DIR` to a
project folder the contract writes, as
[the interactive example](../../examples/agents/claude-code-interactive.yaml) does.

## Start from the dashboard

The dashboard (`tego-control serve`) writes the same file without a terminal: Contracts, then
"New contract". A fresh form selects `no-secrets` and `no-prod`; `repo-only-writes` and `ci` start unchecked.
Type the project folder, tick the presets, add the folders it may write and the hosts it may
reach (comma-separated, as `--write` and `--allow-host` take them) and its command, then Preview: the page shows
what the agent may do in plain sentences, every preset laid in, and what `tego rules check --offline` says. Create
makes the folders the file names in the project, never through a symbolic link (one on the way to a folder it makes
is refused, by name; one that already exists is used where it is, as above), writes `agent.yaml` in that folder (never over an existing one) and shows the line to start it, for example
`cd ~/project && tego run agent.yaml`: the command you typed is in the file. "From a run" drafts the file from a finished run instead: it allows
what that run did and no more (`tego rules learn`), except where a run that leaked sent its secrets: that address is left out, and a red notice says so. A draft from a run is saved by default
where `tego rules learn <run> --save <name>` saves it, `~/.config/tego/agents/<name>.yaml`, so `cd <run folder> && tego run
<name>` and the `tego-agent@<name>` unit find it; "The project folder" writes `agent.yaml` there instead. A "Show
refused reads (slower)" switch adds `reason: {reads: on}`: a read the contract refuses is recorded at tier 1 too, and
each read open is about 17 µs slower. From a run it is on by default, as `--save`'s default is; with the original three presets it is off,
as `tego rules create` writes no `reason:` block. The `ci` preset supplies its own read default even
when no block is written. The run page's Tighten tab links to it
("Make a contract from this run"). A new `agent.yaml` is on the Contracts page as "not run yet" until its first run;
a saved registry entry is listed from its first run.


## Choose an agent

`tego rules create --agent claude-code --write src/ --prompt 'Review this project'` writes a
Claude Code print-mode contract for one task, with the three presets, its forwarded model, a separate state
folder and the environment names its login needs. Use `ANTHROPIC_API_KEY`, or run
`claude setup-token` outside Tego and export `CLAUDE_CODE_OAUTH_TOKEN` with that token.
Then run `tego rules check agent.yaml` and `tego run agent.yaml` from this folder.
Without `--prompt`, it asks Claude to describe the project without changing files.
For the full-screen interface use [the interactive example](../../examples/agents/claude-code-interactive.yaml);
its direct model connection works with fresh state, but model bytes are not captured.

`tego rules create --agent codex --write src/ --prompt 'Review this project'` selects Codex exec
with `CODEX_API_KEY`. Set that variable before `tego run agent.yaml`. For a ChatGPT plan
use [`tego setup`](setup.md#codex-a-chatgpt-plan-or-an-api-key), or [the explicit example](../../examples/agents/codex-chatgpt.yaml). Init
reads no keys and calls no model. `tego rules create --list` lists both agents and their setup
steps. A prompt is passed as one argument, never evaluated by a shell. Without
`--write`, only `./out/` and the generated state folders are writable. Add the folders
the task needs, keeping the contract outside every write grant.

Generated cache, temporary and agent state variables use `${TEGO_PROJECT_DIR}`. Tego
resolves it to the run's working folder when compiling, so these paths keep working
after a move or clone. Continue to run the contract from its project folder.

The [built-in refusals](built-in-refusals.md) apply after every preset is combined. Neither
`host_sockets: true` nor an explicit socket allow reopens the session bus, the systemd user manager,
non-SSH GnuPG agents, Tego control sockets or other terminals. An exact container-daemon socket allow
is the documented exception, with an escape warning.

The CI acceptance check is `test/vm/ci-preset-check.sh`, for a disposable guest. `tego/ci` deliberately adds no
write grants. A shell redirection to `/dev/null` works without one: every contract with an `fs:` section may write
the standard data devices (see "Writes only in your folders"). This keeps the preset composable with the caller's selected write policy.
