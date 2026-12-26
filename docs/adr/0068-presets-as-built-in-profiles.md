# ADR 0068: the three presets are built-in profiles under tego/, pinned by revision, and compile --merged prints the one rule file

Status: **accepted 2026-10-25**; implemented 2026-10-25: D1 to D6.
Builds on ADR 0066 D2 and D7; refines agent-contract R5 (the profile name, built-in profiles), limits-check-doctor-cli
R29 (`compile --merged`). Amended by `tego init --preset` (Implementation notes 2026-10-26). Revision 1
of the original three presets sets neither `fs.reads` nor CI `deny_write` entries; the CI amendment below
adds a fourth preset with its own revision 1.

## Context

The rule setup is "pick a preset, then adjust": three presets, each a filled-in set of the rule
templates (`no-secrets` blocks reads of secret files, `no-prod` denies the network except the hosts the user names,
`repo-only-writes` allows writes only in named folders), customizable, compiled to one rule file. ADR 0066 gave the
contract a list `extends` and a reserved namespace `tego/` that only built-in sources serve, and left the built-in
sources to this package. Three questions were open: where a preset's content lives and how a contract reaches it, how
a fix to a preset reaches users without changing what an existing run reproduces, and what "one rule file" is.

## Decision

**D1. Presets are built-in profiles named under `tego/`.** `pkg/spec/presets` holds each preset as a YAML profile
embedded in the binary (`v<n>/<name>.yaml`) and a `Source` that serves it by name in the shape of
`agent.ProfileSource`, without importing `pkg/spec/agent` (Layer 0 data; depguard `presets-are-data`: the standard
library only). The CLI's one constructor registers it by one call line (`internal/cli` `profileSources`,
`c.WithBuiltin(presets.Source{})`, ADR 0066 D7). A contract names a preset in `extends` like any profile, and combines
it with others: `extends: [tego/no-secrets, tego/no-prod, tego/repo-only-writes]`. The presets set disjoint keys, so
every combination loads without `extends-conflict`.

**D2. Revision 1.** `tego/no-secrets` sets `env.pass` to an allow-list of 25 names a toolchain needs (`PATH`, `HOME`,
`USER`, `LOGNAME`, `SHELL`, `LANG`, `LANGUAGE`, `LC_ALL`, `LC_CTYPE`, `LC_MESSAGES`, `TERM`, `COLORTERM`, `TZ`,
`NO_COLOR`, `GOPATH`, `GOROOT`, `GOCACHE`, `GOMODCACHE`, `CARGO_HOME`, `RUSTUP_HOME`, `JAVA_HOME`, `NVM_DIR`,
`PYENV_ROOT`, `VIRTUAL_ENV`, `CONDA_PREFIX`), so a token in an exported variable never reaches the agent; its file
half is the built-in `deny_read` list, on in every contract that does not switch it off, and the preset adds no
entry to it. `tego/no-prod` sets `net: {allow: []}`: every host is refused except the ones the contract's own
`net.allow` names (the lists concatenate) and the model the contract declares under `models:`, reached through the
forwarder; a contract with no `models:` entry starts no forwarder (gap `capture/no-models`), so under `tego/no-prod`
its agent's connection to its model is refused like any other host's, and the presets page's example declares the
model and passes its key (*amended 2026-10-25*: this said "the model reached through the forwarder"
of every contract). The machine's DNS resolver stays reachable (`net.dns.mode` defaults to `system`). `tego/repo-only-writes` sets `fs.write: [/dev/null]`, so every write
outside the contract's own folders is refused; `/dev/null` is there because many tools open it for writing, and a
present `fs.write` is what turns the write side to an allow-list. `TestRevisionOneContents` holds each file to this.

**D3. Revision pins, and the freeze rule.** `tego/<preset>` is the preset's newest revision; `tego/<preset>@<n>`
is revision `n` alone (precedent: Kubernetes Pod Security Standards levels, enforced at a named `enforce-version`).
A fix reaches every unpinned contract with a release, and a pin keeps a run reproducible across releases. A released
revision is frozen: a change is a new revision `v<n+1>/<name>.yaml`, never an edit, and `TestReleasedRevisionsAreFrozen`
holds every revision listed in `released` to the sha256 of its bytes at release. Before the first release carried
the presets, revision 1 was edited in place and `released` was empty; v0.1.0 filled it. The release fills
the table, or does not happen: `make preset-freeze VERSION=vX.Y.Z` runs that test with `TEGO_RELEASE_VERSION` set,
which then fails for every catalog revision `released` lacks and prints the line to add; `scripts/release.sh tag`
runs it before the gate and `release.yml` before it builds (docs/VERSIONING.md §5). The profile-name rule
takes a pin on a `tego/` name only (`@` and a revision from 1 with no leading zero, at most nine digits, in Go and in
the JSON Schema alike): only a built-in profile has revisions, and a directory profile keeps its one spelling.

**D4. A preset carries no `revision` and never loosens.** A preset's rules version is `run_start.profiles` (its name,
pin included, `builtin`, and the sha256 of its bytes, ADR 0066 D6), so a preset sets no `revision` key (which is
`refused-in-profile` anyway, R28). `TestPresetsNeverLoosen` fails a preset that sets `revision`, `host_sockets: true`,
`fs.reads: direct`, `deny_read: []`, a `best-effort` assurance, `io_uring`, `keyring`, `ipc`, `setuid` or
`exec.anonymous: true`, `record: off` or `capture: off`, or any key outside an allow-list of the keys the presets set
with the values they may hold (an empty `net.allow`, the `/dev/null` write entry, `env.pass` names).
This original list and the no-diagnostic-alone check describe the first three presets; the CI amendment
below adds allowed keys and discloses its conditional diagnostics. `env.pass` is the one key through
which a preset widens a contract (the lists concatenate, R5), so no name in it may be credential-shaped (`credentialShaped`: a credential word, a cloud or
secret-store family, an agent socket, a container or cluster endpoint, a URL, a proxy), and revision `n+1` passes
no name revision `n` did not unless `envPassReviewed` names the review that admitted it (`TestEnvPassNeverWidens`).

**D5. An unknown preset names the known ones.** A built-in source may implement `agent.ProfileNamer` (`Names()`),
and a `tego/` name no built-in source holds is `extends-not-found` at its line with the fix listing every name the
listing sources serve, sorted: a typo (`tego/no-secret`) and a revision that does not exist (`tego/no-prod@2`) alike
are answered with the names there are. `presets.Source` lists each preset by its name and by each pin.

**D6. `tego compile --merged` prints the one rule file.** After the contract has loaded and compiled (a contract
with an error prints nothing and exits 1), `--merged` prints `agent.Contract.Canonical()` in place of the rule table:
the merged contract, every profile of its `extends` laid in, which is what the run's ledger keeps as `contract.yaml`
and whose sha256 is `contract_hash` (R13), so `tego compile --merged agent.yaml | sha256sum` is the hash the run will
record (`TestCompileMerged`). It keeps its `extends:` line, which the hash covers; loaded again it would merge the
presets a second time, so it is the record of what a run enforces, not a contract to run in place of `agent.yaml`.
`--merged` beside `--json`, `--test` or `--exec` is a usage error.

**Host groups.** `pkg/spec/presets/hosts.yaml` names the hosts of seven package ecosystems (`github`, `npm`, `pypi`,
`crates`, `go-proxy`, `rubygems`, `maven-central`), served by `presets.HostGroups()` for `tego init --allow-host
@<group>`, which expands a group into concrete `net.allow` entries. A group is never contract syntax:
the contract stays the one readable list of what a run may reach.

## Consequences

- A contract takes a preset in one line and adjusts it in its own: its folders, its hosts, the variables it needs.
- A fix to a preset reaches every unpinned contract with a release; a pinned contract keeps its revision until its
  author moves the pin, and `run_start.profiles` says which bytes each run merged.
- `deny_read: []` in a contract extending `tego/no-secrets` still switches the built-in list off, warned
  `deny-read-disabled`, as in any contract: the preset's file half is the built-in list, and the contract is its
  author's. The presets page says so.
- A contract listing both `tego/no-secrets` and `tego/no-secrets@1` while revision 1 is the newest names one file
  twice: it merges once, under the first name (which alone `run_start.profiles` lists), with one `redundant-rule`
  warning at the second name's line in the contract (*amended 2026-10-25*: the bytes merged twice and
  compile printed one warning per repeated entry inside `<builtin>`, 26 for the three presets). Once revision 2
  exists, `tego/no-secrets` and `tego/no-secrets@1` are two files and merge as two profiles.

## Rejected options

- **Copying a preset's content into `agent.yaml`** (a generator that writes the entries). The contract would carry
  every entry, but a fix to a preset would reach no contract written before it, and nothing would say which preset,
  at which revision, a contract's entries came from. `tego init` still writes concrete entries for what is the
  project's own (its folders and hosts), and names the presets by reference.
- **Installing preset files into `~/.tego/profiles`.** A file there is the user's to edit, so the name would no
  longer mean the shipped content; an upgrade would have to merge or overwrite it; and the run's record would name a
  preset whose bytes nobody can tell from an edit. ADR 0066 D2 already reserves `tego/` against such a file
  (`shadowed-builtin`).
- **A `revision` key in each preset.** It is the top-level file's own (R28), and the pin with `run_start.profiles`
  says the same without a second source of truth.
- **Host groups as contract syntax** (`net.allow: [@github]`). The contract would no longer be the list of hosts a
  run reaches, and a group changing in a release would widen every contract naming it with no edit to any.
- **A pin on every profile name.** A profiles directory has one file per name, with no revisions to pin.

## Implementation notes

- 2026-10-25: built as decided. `pkg/spec/presets` (`Source`, `List`, `HostGroups`, `released`);
  `agent.ProfileNamer`; the profile-name pattern with the pin; `compile --merged`; the end-to-end test
  `TestIntegrationPresetsAtTierLandlock` (unprivileged, tier landlock: a write outside `src/` and an unlisted
  connect refused, each ledger line naming rule `unmatched` with reason `write-outside-contract` and
  `net-not-allowed`; the listed port reached; a planted variable outside the allow-list absent from the agent's
  environment).
- 2026-10-25: D2's "the model reached through the forwarder" held only for a
  contract that declares `models:`; with none no forwarder starts and `tego/no-prod` refuses the model, so D2, the
  preset's comment and the page say so, and the page's example declares the model and passes its key
  (`TestPresetsPageExampleReachesItsModel`). `TestPresetsAloneRefuse` compiles each preset with no `net:`, `fs:` or
  `env:` of the contract's own, so no contract entry stands in for the preset's. D4 holds `env.pass` to
  `credentialShaped` and each later revision to its predecessor (`TestEnvPassNeverWidens`). D3's freeze is enforced
  at the release (`make preset-freeze`). A preset and its pin merge once (Consequences, ADR 0066's note). The page
  carries the "From source" label on every paragraph that names a preset or `--merged`, and rulecheck's
  `unreleasedRe` holds every `docs/user` page to it. The page now discloses, as the engine's specifications already
  did: under `tego/no-secrets`, shell startup files re-export what they export in every login or interactive shell
  the agent starts (Codex runs each command as `bash -lc`) and are readable with the shell history, and a listed
  secret file in a write folder can be moved or hard-linked and read under the new name at tier landlock
  (`held-reads`); under `tego/repo-only-writes`, mode changes are refused at no tier and owner, extended-attribute
  and timestamp changes are not refused at tier landlock (timestamps not recorded); `./` is refused while the
  contract sits in it.
- Known limits (decided here, not built): revision 1 keeps shell startup files readable and discloses
  them, since a login shell that cannot read `~/.profile` loses the `PATH` and toolchain setup a run needs
  (measured: bash reports `Permission denied` and starts without it); the shell history files (`~/.bash_history`,
  `~/.zsh_history`), which no tool needs, are to be denied in the built-in `deny_read` list, not by a preset
  `fs.deny_read`, which `allowedKeys` refuses and which would have to be shown not to switch the built-in list off.
  No table yet gives the per-tier truth of the attribute and timestamp changes. A compile warning for a
  harness command (`claude`, `codex`) with no `models:` under a `net:` that refuses its model needs a per-harness
  model host table, which no package has yet: deferred to `tego init --preset`, which writes `models:` for the detected
  harness.
- 2026-10-26: `tego init --preset <list> [--write <dir>]... [--allow-host
  <host[:port]|@group>]... [--command <line>] [--list] [dir]` writes a contract that extends the chosen presets in
  catalog order. As decided under Rejected options, init writes concrete entries, never a group or a marker: a
  `@group` becomes its `host:443` lines and a project marker its folders (`package.json` `./node_modules/`,
  `Cargo.toml` `./target/`, `pyproject.toml` or `requirements*.txt` `./.venv/`, `go.mod` the Go caches under
  `./.tego/cache/`), plus `TMPDIR` under `./.tego/tmp/`, each line with a comment naming the flag or marker it came
  from. The logic is Layer 2 (`internal/setup`, depguard `setup-never-imports-engine`); `internal/cli` init.go parses
  flags and prints. `setup.Draft` composes and compiles the bytes offline against the machine the caller passes
  (init passes what `tego compile` uses) without creating anything, so the same call serves a dashboard form;
  `setup.CreateContext` makes the folders. Not built: `--agent` and the harness descriptor
  (so no `models:` entry is written for a detected harness, and the compile warning deferred above stays deferred),
  `--prompt`.


### Amendment 2026-11-03: agent setup and movable projects

`tego init --agent claude-code|codex [--prompt <text>]` selects a descriptor in
`internal/setup/harness.go`. With no explicit presets it uses no-secrets, no-prod and
repo-only-writes, and with no write entries it grants `./out/`. It writes the harness,
its model through the capture forwarder, the required environment names and writable
state and terminal paths. It never reads credentials. Claude Code runs one task in
print mode (`claude -p --permission-mode acceptEdits`), accepting an API key
or setup-token; Codex uses `codex exec` with `CODEX_API_KEY`. ChatGPT sign-in remains
an explicit example contract because the forwarder does not capture it. The generated
notes name the credentials and the next commands. `--list` includes these descriptors.
`--command` and `--agent` cannot be combined. `--prompt` is one literal argv element,
including quotes and shell metacharacters; it needs `--agent`. Both agents default to
“Describe this project without changing files.” when no prompt is given. No model is
called by init; the user starts the agent with `tego run agent.yaml`.

Round-2 correction: fresh interactive Claude state performs a direct connectivity
check which ignores the forwarder's base URL (test/poc/interactive-claude/RESULTS.md).
Init therefore selects print mode; it does not seed onboarding or login state. For
the full-screen interface, use examples/agents/claude-code-interactive.yaml, whose
direct model connection is allowed and whose model bytes are not captured.

### Amendment 2026-12-24: Codex's own login in `tego setup`

**Before.** The guide offered Codex one login, an OpenAI API key, which it kept as `CODEX_API_KEY` and passed to
`codex --sandbox danger-full-access`. The full-screen Codex reads no key from a variable
(test/poc/interactive-codex/README.md), and without `--no-daemon` it stops at its first step under rules. A ChatGPT plan
was an example contract to edit by hand.

**Now.** The guide offers two logins, and both are a file of Codex's in a folder of its own under Tego's data folder,
mode 0700, listed for `tego uninstall`: `~/.local/share/tego/codex-chatgpt` and `~/.local/share/tego/codex-api-key`.

- ChatGPT plan: the guide runs `codex login` before the run and outside its rules, since the sign-in listens on a local
  port that a run refuses. It never starts in the kept folder: a run may write anything there, and Codex loads a `.env`,
  settings and hooks from its folder, so a program outside every rule would start from what a run chose. The sign-in works
  in a new folder, `~/.tego/agent-sign-in-*`, which no run can read or write (R6a), with Tego's own `config.toml`
  (`cli_auth_credentials_store = "file"`: the login is a file whatever the machine's settings say). Tego then writes the
  login into the kept folder over whatever has its name there, a link too, and removes the new folder; one a computer that
  went off left behind goes at the next sign-in or at `tego uninstall`.
- What counts is an `auth.json` of the caller's own holding a JSON object that is not empty, whatever the exit status was.
  A sign-in that leaves none changes nothing: the login from before stays.
- Where no browser of the person's reaches this computer (over SSH, a console), the guide runs `codex login --device-auth`
  ([Codex authentication](https://developers.openai.com/codex/auth)): a link and a code for any device. It needs device code
  login switched on in ChatGPT's security settings, which the guide says. A sign-in that left no login adds the other way to
  the choices, since a workspace may allow no codes and a terminal opened at the desk may be used from another computer.
- API key: the guide asks for none and says so. Codex asks on its own first screen, inside the first run, and keeps the
  key in the folder. "Log in again" removes the old key first, since Codex asks only where it finds none.
- Only a folder the guide made itself is in Tego's list, so a removal never takes one the person made by hand; it names it.
  Without the line in the list no login is made. A plain `tego uninstall` takes the login; the settings and sessions beside
  it are the person's to give up (ADR 0172), and go with its last question or `--everything`.
- The command is `codex --no-daemon --sandbox danger-full-access`. `net.allow` holds the hosts of the chosen login only.
  The files of `~/.codex` that hold history, sessions and settings are in `fs.deny_read` when they are there
  (`~/.codex/auth.json` is in the built-in list).
- The two kept folders are rows of the built-in list (ADR 0067, amendment 2026-12-25), which only a contract file's own
  `fs.write` entry for the folder opens. So no other agent of the account reads the login.
- All projects share the folder. What Codex only reads there (`AGENTS.md`, `AGENTS.override.md`, which it reads in place of
  the first, `agents/`, `.env`, `hooks.json`, `hooks/`) is in `fs.deny_write`. Its settings, skills and saved approvals it
  writes itself, so one run can leave some for the next (GAPS C108). Where its settings then look for the login in another
  place, the next `tego setup` changes that one line back, or Codex would ask for a login at every start.
- The table is `internal/agentknow` (`KeptLogins`, `Private`). `TestChatGPTPlanRulesAreOne` holds
  examples/agents/codex-chatgpt.yaml and the Mac guide's page to it. The example keeps its own choices beyond the login:
  its programs, `./work/` and `./held/`, its `ask` and its limits. Setup's come from the rules the person picks there.

**Rejected.** Signing in in the kept folder after removing what is known to matter there (`.env`, `config.toml`): the list
of what Codex loads is Codex's to change. One folder per project with a sign-in each: the person would sign in for every
project; a folder per project that shares the login alone is the better end, and is a debt entry.

**An older contract** keeps working unchanged, and `codex exec` contracts still get a saved `CODEX_API_KEY`. Rules that an
earlier `tego setup` wrote for the full-screen Codex could not start it; run `tego setup` again to replace them.

Generated env.set paths use `${TEGO_PROJECT_DIR}`. At compile time this exact token
expands to the absolute working directory, the same base used by relative fs entries.
No other shell or environment expression is expanded, and the source contract and its
hash retain the token. This keeps Go caches (which need absolute paths), TMPDIR and
agent state paths aligned with their write grants after a project moves. This does not
change the existing rule that a contract is run from its project's directory.

The earlier implementation note's missing --agent, descriptor and --prompt are closed.
Automatic contract selection for an unregistered `tego run claude` remains an owner
choice; this amendment creates explicit contracts and changes no registry precedence.

The installed Codex rehearsal clarified its generated CODEX_HOME comment: it names
settings to copy; the forwarder supplies a writable home for each run. This supported
settings source is an informational compile note (also visible with run -v), rather
than an actionable warning on every start. Overrides of actual runtime-owned values
remain warnings. Init leaves informational notes to the compile command it prints as
its next step, and keeps errors and warnings about weakened enforcement visible.

### Amendment 2026-12-09: the Nix dev shell preset (ADR 0174 D14)

The catalog gains a fifth preset, `tego/nix-dev-shell`, revision 1 in `v1/nix-dev-shell.yaml`, also served as `tego/nix-dev-shell@1`; it is
new, so no released file changes, and its first release adds its hash to `released` by D3's release check. Promise: a Nix dev shell's
compiler and build settings reach the run; its temporary folder, scripts and derivation attributes do not. It sets only `env.pass`, so D4's
allow list gains no key, and `env.pass` stays the one key through which a preset widens a contract: each of its 29 names is held to
`credentialShaped` (`TestNixDevShellRevisionOne`) and the review that admits them is this amendment's (an adversarial review signed all 29 and struck none on security
grounds). The names, each with its reason, are in the file; the 26 a build reads plus the three wrapper role names of each of the
two systems Tego builds for (`env.pass` takes no pattern, and a pattern is rejected: it passes names nobody reviewed and
`TestEnvPassNeverWidens` could not check it). It is used beside `tego/no-secrets`, whose list it does not repeat (the two are disjoint,
`TestNixDevShellDisjointFromNoSecrets`); alone it names no `PATH` and compile says so. Left out, with the reason: `TMPDIR`, `TMP`, `TEMP`,
`TEMPDIR` (they point into `/tmp/nix-shell.*`, which a run cannot write, and `gcc` stops; `TestNixDevShellLeavesTempNames` holds them out of every
revision), the script texts `shellHook` and `buildPhase`, `out`, `outputs`, `NIX_BUILD_TOP`, `NIX_GCROOT`, the derivation's attributes, `HOST_PATH`, `NIX_CC`,
`NIX_BINTOOLS` and `NIX_STORE`. A temporary folder is not a preset's to set (a preset sets no `env.set` and no write entry): the contract
does, with an absolute path. What it allows that is refused today: a launcher's `NIX_CFLAGS_COMPILE` reaches the compiler (a `-B` helper is an
exec the allow-list refuses; a `-fplugin=` is a `dlopen` the agent can already ask of `gcc` on its own command line), and the record
shows the preset in `run_start.profiles` and never a value.

### Amendment 2026-11-11: the CI preset (B1-1)

The catalog gains a fourth preset, `tego/ci`, revision 1 in `v1/ci.yaml`, also served as `tego/ci@1`.
The first three released revision-1 files and their freeze hashes are unchanged. The CI revision is new
for v0.2.0; its first release must add its hash to `released` using D3's existing release check.

D4's allowed key list gains `reason.reads: on`, a nonempty list of literal `env.deny` names and
`fs.deny_write: [./.github/]`. None adds a grant or lowers assurance. The preset sets no `env.pass`,
`env.set`, `fs.write`, `net.allow`, privilege, recording-mode or assurance key. Denials accumulate;
empty lists in the contract cannot remove them. `reason.reads` remains contract-wins (ADR 0077).
An explicit `off` or `auto` withdraws reason notifications. The receipt already reports unrecorded
allowed and refused reads when no other mechanism records them, held by
`TestSensitiveReadsNoteSaysWhatTheRunKept` and `TestNothingRefusedSaysWhatTheRunDoesNotRecord`.
Do not infer completeness from the preset name. Read opens notified for reason record refused reads
under enforced denies, not allowed reads. ADR 0077's measured cost remains about 17 microseconds
per open and 19 percent on its offline workload; no new performance measurement is claimed here.

The environment deny list is `ACTIONS_ID_TOKEN_REQUEST_URL`, `ACTIONS_ID_TOKEN_REQUEST_TOKEN`,
`ACTIONS_RUNTIME_TOKEN`, `ACTIONS_RUNTIME_URL`, `ACTIONS_CACHE_URL`, `ACTIONS_RESULTS_URL`,
`ACTIONS_CACHE_SERVICE_V2`, `GITHUB_TOKEN`, `GH_TOKEN`, `SIGSTORE_ID_TOKEN`, `INPUT_TOKEN` and
`INPUT_GITHUB_TOKEN`. `INPUT_TOKEN`, `INPUT_GITHUB_TOKEN` and `ACTIONS_CACHE_SERVICE_V2` are
recalled, to verify on a runner; the two input names depend on the action. The cache switch is not a
credential; dropping it removes service configuration alongside the old cache and newer results URLs.
`GITHUB_TOKEN` is deliberately denied even when
`env.pass` names it: the agent must not inherit the receipt writer's authority. Passing it still loses
to deny with a `redundant-rule` warning, and setting it is a compile contradiction. A job deliberately
granting that authority must use a different contract without this preset. This list does not cover
arbitrary renamed secrets or all
possible action inputs. A caller-owned allow list or `tego/no-secrets` is still needed. Hyphenated names
such as `INPUT_GITHUB-TOKEN` cannot be denied by any contract: the environment-name schema allows
only letters, digits and underscores, starting with a letter or underscore. The runner preserves the
hyphen in a `github-token` input. The action must scrub the launcher environment or the contract must
use an `env.pass` allow list that excludes it. This was checked against the
[runner input conversion](https://github.com/actions/runner/blob/main/src/Runner.Worker/Handlers/Handler.cs)
and [github-script input](https://github.com/actions/github-script/blob/main/action.yml), not a live runner.

The preset's portable workspace refusal is `./.github/`, relative to the run's working directory; the action
must run from `GITHUB_WORKSPACE`. Filesystem paths support `~/`, relative and absolute forms, but no
shell or environment interpolation. `${TEGO_PROJECT_DIR}` is confined to `env.set`. The runtime temp
directory, full `_actions` tree, event file, runner installation, evidence and tools therefore cannot
be represented portably in this static revision. No guessed runner path or literal dollar expression
stands in for them. The action must supply concrete paths and reject overlapping write grants before
launch. The file-command files named by `GITHUB_ENV`, `GITHUB_PATH`, `GITHUB_OUTPUT`, `GITHUB_STATE`
and `GITHUB_STEP_SUMMARY`, and stdout workflow commands, are not protected by this preset. Writable
command files can change later steps' environment, PATH, outputs, action state or summaries. The action
must protect concrete file paths and control workflow-command parsing while forwarding agent output;
removing a variable does not deny its file. GitHub's
[workflow commands reference](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands)
describes those channels.

Path expansion is a proposal only. One option is three CI-specific whole-path tokens supplied by a
trusted typed compiler option such as `WithCIPaths`; the CLI currently has no such input. Another is
a general deny-only `${ENV:NAME}` expansion from the launcher environment, failing closed when unset.
The general form adds no grant and avoids GitHub names in the contract language. Either needs explicit
validation of absolute paths, target types and resolution, and a record of the resolved inputs. Neither
is implemented or selected. Under ADR 0071, a denial outside every write and ask scope refuses nothing
new: it warns `redundant-rule` in the contract and is silent in a profile. Temp and `_actions` therefore
need nested denials only when a write grant or ask scope covers them; the action must reject broad
grants over signer inputs anyway. Expansion does not make nested denials race-free. A future feature
needs its own spec decision and a new CI preset revision once revision 1 is released.

ADR 0071 still applies: a missing profile target under a write grant warns `unenforced`, a child write
grant reopens its subtree, and a nested denial is blocked for ordinary commands; not race-free at the
no-root tier or on the cgroup fanotify listener. The action must reject missing protected paths and
regrants, and narrow broad grants over signer inputs. With a retained denial beneath a write grant,
`fs.assurance: kernel` makes compile fail at tier landlock with `unenforced` (exit 1); a landlock pin
alone does not. Outside every write and ask scope the profile denial is silently omitted before its
existence is checked, so a missing `.github/` there produces no warning. The preset adds no claim that
environment denial closes credential files, other-process `/proc`, inherited descriptors or sockets.
ADR 0143's signing
boundary and teardown checks are separate work. No signing or hosted-runner result is established by
this amendment.

`TestCIPresetCompileMerged` pins the merged default and the contract's off override, newest and pinned
names. `TestCIPresetKeepsDenialsAndGrants` holds token denials across pass, set and empty deny entries,
and the contract's own restrictions. `TestCIPresetRefusesWorkflowWrites` checks the policy model for
workflow, local-action, new-file and symlink paths under narrow and broad grants.
`TestCIPresetMissingWorkflowDirectoryIsVisible` holds the missing-target warning under a broad grant.
`TestCIPresetKernelAssuranceAtLandlock` checks the retained kernel denial and narrow-grant/ask/pin controls;
`TestCIPresetHyphenatedInputCannotBeDenied` checks the environment-name restriction. The root package
CI documentation tests hold the environment, runner-command and compile-limit disclosures. These are compile
checks, not kernel or runner proofs. No new ADR number is allocated; this amends 0068.
