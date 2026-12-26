# ADR 0067: The built-in deny_read list covers the agents' own token stores and the documented credential stores; compile names secret-looking variables a contract passes

Status: **accepted 2026-10-25**. Implemented 2026-10-25 (D1 to D4). Amends SEMANTICS §1 (the "no `deny_read:`" row) and §9,
agent-contract R6 and R12; adds `docs/spec/builtin-deny-read.md`. No record change. **Amended 2026-12-21** (D5, at the
end): a run leaves out the launcher's variables that look like credentials unless the contract names them; adds
`env.keep` and three optional `run_start` fields.

## Context

Reads are allowed by default (SEMANTICS §1), so the built-in `deny_read` list is the whole defence against an agent
reading a credential outside the project. The list covered the credential classes the nx "s1ngularity" compromise
collected (SSH keys, `gh` tokens, `~/.npmrc`, `.env` files) and browser profiles. It did not cover the stores of the
agents themselves: `~/.claude/.credentials.json` holds a Claude Code login, `~/.codex/auth.json` a Codex login,
`~/.gemini/oauth_creds.json` a Gemini login. An agent under tego could read any of them, its own harness's and every
other harness's, and act as the person on another vendor's account. Nor did it cover the stores of the tools agents
commonly run beside (Azure CLI, 1Password CLI, pass, twine, Cargo, Terraform, Vault, libpq).

The environment has the same gap from the other side. A contract with no `env.pass` hands the agent the launcher's
whole environment, and developers keep `GITHUB_TOKEN`, `AWS_SECRET_ACCESS_KEY` and API keys there. Nothing told the
author.

## Decision

**D1. Rows.** `builtInDenyRead` gains the agents' token stores `.claude/.credentials.json`, `.claude.json`,
`.claude/backups` (the copies of `.claude.json` Claude Code keeps), `.codex/auth.json`, `.gemini/oauth_creds.json`, `.gemini/.env`, `.gemini/mcp-oauth-tokens.json`, `.copilot/config.json`,
`.copilot/mcp-oauth-config`, `.copilot/mcp-secrets`, and the credential stores `.azure`, `.config/op`,
`.password-store`, `.pypirc`, `.cargo/credentials`, `.cargo/credentials.toml`, `.terraform.d/credentials.tfrc.json`,
`.vault-token`, `.pgpass`, all relative to the home directory. The existing granularity rule holds: a file row where
the file is the secret, a directory row where the secret is one of several files. A row that does not exist costs
nothing.

**D2. The citation rule.** A row is kept only where the tool's vendor names the location, and
`docs/spec/builtin-deny-read.md` cites the document for each. A location no vendor document names is dropped and the
page says so: `.config/github-copilot` (named only by third parties) is dropped, and GitHub's documented Copilot CLI
store, `~/.copilot`'s `config.json`, `mcp-oauth-config/` and `mcp-secrets/`, takes its place. Gemini's documented MCP
token file (`.gemini/mcp-oauth-tokens.json`) is added beside its login file for the same reason.

**D3. Patterns, and a row created during the run.** The rows are part of `builtInDenyRead`, which
`builtInDenyReadPatterns` reads whole, so each joins `RuleTable.DenyReadPatterns` whether it exists or not: a person's
alternate naming it, for a held read or a held write, is refused by name (ADR 0057 D2). The patterns refuse alternates
only. A row absent at compile compiles no rule, since nothing exists to key one on, and is recorded instead in
`RuleTable.AbsentDenyRead` as an `AbsentRow`: the row, where its walk lands (for a row that is a symlink leading
nowhere yet, the place the link leads, since that is the file a login writing through the link makes), and `At`, the
first name on that path missing at compile, directly beneath the nearest directory that exists (`~/.codex` for
`~/.codex/auth.json` when `~/.codex` is missing too). A row whose `At` a write or exec.allow directory entry covers is
left out, since that grant reaches it whatever the ruleset enumerates, and so is a row beneath a regular file, where
nothing can be made. The Landlock backend holds `At`'s directory and enumerates it with `At` left out (enforce-landlock
R3, E9), or holds `At` and denies it where it exists by then, so a file created at the row during the run gets no grant
and a direct read of it is refused. Any other state at `Prepare` (the directory gone or no longer a directory, or
either reached through a link compile did not see) fails the run as drift: the ruleset would leave out another name than
the one the models refuse. This holds wherever that ruleset applies: tier landlock, and tiers cgroup and bpflsm, which
compose it. No other mechanism installs the list: a plane row keys an inode and a fanotify mark a mount, and a name with
no inode has neither. The tier models read it (`decide.AbsentRead`): a read at or beneath `At` that the tier's own rule
would allow is refused, `read_denied`, named by the row (`fs.deny_read[<row>]`), in `Evaluate` (`tego compile --test`,
the held open's chain model), in tier 1's advisory verdict and its unrestricted exec verdict, and in tier 2's and 3's
recorder, so the ledger records the refusal the ruleset made and the chain's `-EACCES` is attributed to Tego, not to
another LSM (ADR 0016). No second list of rows exists to drift.

**D4. Warning `secret-env`.** `agent.WithEnviron(os.Environ())` gives `Compile` the launcher's variable names; the
option drops each value before the compiler sees it, and Compile still never reads the process environment. When the
merged contract has no `env.pass` and the names include any of `GITHUB_TOKEN`, `GH_TOKEN`, `NPM_TOKEN`,
`AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, or a name ending, after a prefix
of its own, in `_TOKEN`, `_SECRET`, `_SECRET_KEY`, `_PASSWORD`, `_API_KEY`, `_ACCESS_KEY`, `_PRIVATE_KEY` or
`_CREDENTIALS` (case ignored), Compile warns once at the `env:` key (else line 1). The warning names the variables
sorted and once, and skips a name that `env.deny` removes or `env.set` replaces. It never shows a value, carries the
fix "add env.pass naming the variables the agent needs", and removes no variable (amended: it also
said "or extend tego/no-secrets", a profile the binary did not have then). `tego compile` and `tego run` pass the
option. `tego drift`'s sealed reload does not, since it compares tables, not findings, and neither does an
adoption's compile (`tego adopt`, the guard; amended): the adopted process's environment is its own,
not the adopting process's, and `env:` is refused for an adoption, so the warning would name the wrong variables and
give a fix adoption refuses. Nor does the compile of a contract tego generated (`tego watch` with no `--boundary`;
amended 2026-10-26): it passes the whole environment because tego chose to observe
everything, and its user cannot add the `env.pass` the fix names. The CLI's compiles read the environment through one seam, `launchEnviron`, so its tests
compile against a fixed one rather than the caller's shell (a `CLAUDE_CODE_MESSAGING_TOKEN` in a Claude Code session
failed a test that wants no warning).

**The harness's own store is denied too.** No rule keys on the command being run. A harness gets its credential from
a variable its contract passes (`ANTHROPIC_API_KEY`, or `CLAUDE_CODE_OAUTH_TOKEN` from `claude setup-token`; Codex's
`CODEX_API_KEY` for `codex exec`, or the key typed into the run's own `CODEX_HOME`) and keeps its state in the project
(`CLAUDE_CONFIG_DIR`, the launcher's `CODEX_HOME`). This is what `examples/agents/claude-code.yaml` and `codex.yaml`
already do.

## Rejected

- **Harness-specific exceptions keyed on the command name** (lift `~/.claude/.credentials.json` when the command is
  `claude`). The command name is the agent's to choose: a copy of any binary named `claude` would inherit the
  exception. It would also put Layer 3 knowledge (which harness keeps what where) into the Layer 0 compiler, and every
  harness release could move a file.
- **Leaving `~/.claude` readable** (or the harness's own store only). An agent under tego could then read other
  sessions' logins and other harnesses' credentials. The login is the person's account, not the run's.
- **Stripping secret-looking variables by default.** That silently breaks tools that need them, such as
  `gh pr comment` with `GH_TOKEN`, and a name list cannot tell a needed token from a stray one. The warning tells the
  author. The `tego/no-secrets` preset (ADR 0068) carries an `env.pass` allow-list; when this ADR was written it had not
  shipped, so the fix names `env.pass` alone.
- **Rows for `~/.codex/config.toml` and `~/.gemini/settings.json`, or stripping `oauth.client_secret` from the
  launcher's copy**. Either file can hold an MCP secret, as `~/.claude.json` can, but unlike
  `~/.claude.json` neither holds the login, and each is the harness's working configuration: Gemini CLI reads
  `settings.json` in place, and the launcher copies `config.toml` into the run's `CODEX_HOME` only when no `deny_read`
  covers it (`internal/runtime/codexhome.go`), so a row would take the person's settings out of every Codex run.
  Under tego Claude Code needs no `~/.claude.json` at all (`CLAUDE_CONFIG_DIR`), so that row costs a configured run
  nothing. Editing the copy would make tego parse and rewrite a vendor's format at each release. The page states the
  choice: keep MCP secrets in variables (`bearer_token_env_var`, `env_http_headers`, `env_vars`), or name the file in
  `fs.deny_read`.
- **Warning on an `env.pass` list that names a secret.** Naming a variable in `env.pass` is the author's explicit
  choice, so the warning would be noise on the contracts that already did the work.
- **Private-key names inside the project** (`id_rsa`, `*.pem`) as built-in rows. Test fixtures use them, and a
  built-in or preset `deny_read` can never be removed by an extending contract (R5).
- **Taking the names left out from the Landlock handle at `Prepare`** for the tier models.
  `tego compile --test` runs without a handle, and the supervisor and the recorder are given the table, so the
  prediction would have two sources. Compile names `At` once; the builder installs exactly it or refuses the run.
- **An `FSRule` for the missing name.** Every consumer of `RuleTable.FS` would then meet a rule with no inode: the
  plane rows, the fanotify marks, the print, the run_start line, `tego drift`. The tier models ask `AbsentRead` only
  where their own answer is allow.
- **Letting the builder walk up to whatever exists at `Prepare`** (an earlier code). When a directory vanished
  between compile and the run it left out a wider name than compile recorded, and the ledger said allow for reads the
  kernel refused.

## Consequences

- A contract that runs Claude Code without `CLAUDE_CONFIG_DIR` now has its reads of `~/.claude.json` and
  `~/.claude/.credentials.json` refused; Claude Code then behaves as if not logged in. A Claude subscription user runs
  `claude setup-token` once and passes `CLAUDE_CODE_OAUTH_TOKEN`; an API user passes `ANTHROPIC_API_KEY`.
- Codex, Gemini and Copilot logins kept in the home directory are refused the same way.
- A write entry meets a new file row by R6's existing rules (added;
  `TestWriteEntryAtATokenStoreRow`). One equal to a row that exists, `fs.write: ["~/.claude.json"]` as Claude Code was
  run before `CLAUDE_CONFIG_DIR`, is the error `contradiction` and the contract no longer compiles; `deny_read: []`
  is the only way to drop a built-in row. One above a row, `fs.write: ["~/.claude/"]` or `["~/.cargo/"]`, leaves it
  out of the Landlock ruleset, with a warning (the root tiers still refuse it; since ADR 0069 the held reads refuse
  it at tier landlock under `fs.reads: auto`, warned `held-reads`, and a copy the agent moves elsewhere is not
  refused). The way out is
  `CLAUDE_CONFIG_DIR` or the launcher's `CODEX_HOME`, which keep the harness's state in the project, not a write entry
  in the home directory.
- A run that needs Azure, 1Password, pass, PyPI, Cargo, Terraform, Vault or PostgreSQL credentials gets them from
  variables the contract passes, or from a credential file inside a write or project path the author names.
- `tego compile` prints `secret-env` for most contracts without `env.pass` on a developer machine. That is the intent:
  the warning names what the agent can read.
- The rows' sources are recorded per row, so a vendor that moves a file is a data change with a new citation.
- At tier landlock the directory an absent row would appear in is enumerated (D3): `~` on nearly every machine (a
  row such as `~/.netrc` is absent), and `~/.claude`, `~/.codex`, `~/.config`, `~/.cargo` and the rest where they exist
  without their token. A file or directory created directly in such a directory during the run is unreadable to the
  agent until the next run, as one created directly in `~` already was wherever `~/.ssh` existed. Each entry of an
  enumerated directory costs one rule of the ruleset and 16 bytes of the launcher's memory (*amended 2026-12-22:* it
  cost one held descriptor, within the run's descriptor budget; enforce-landlock E11, ADR 0069). Such a
  file outside every row's `At` (`~/notes.txt` made by the person mid-run) is still recorded allow when its read is
  refused: the models know the names left out, not every name an enumerated directory gains later (enforce-landlock
  E10, SEMANTICS §2). Reads at or beneath a row's `At` are recorded as refused.
- A row whose directory vanishes or becomes a link between compile and `Prepare` fails the run (D3); `tego run`
  compiles right before it prepares, so this is a race with another process, and the next run compiles afresh.

## Implementation notes

- 2026-10-25: `pkg/spec/agent/compile_fs.go` (the rows), `compile_env.go` (`WithEnviron`,
  `secretEnvName`, `secretEnv`, called after `env()`), `diagnostic.go` (`CodeSecretEnv`), `internal/cli/compile.go`
  and `run.go` (the option). Tests: `TestBuiltInDenyReadCoversAgentTokenStores`, `TestAbsentTokenStoreRowsCostNothing`,
  `TestTokenStoreRowsJoinTheAlternatePatterns`, the `TestSecretEnv*` cases and `TestSemanticsDenyReadRowNamesBuiltInList`.
- **Departure from the first wording.** It says a row is kept if "the tool's own documentation" names the
  location. For `.gemini/oauth_creds.json` and the directory of `.terraform.d/credentials.tfrc.json`, the vendor's
  manual names the credential but not its path, and the vendor's own published source names the path
  (`packages/core/src/config/storage.ts`; Terraform's `internal/command/cliconfig`). Both rows are kept on that
  citation: each file is the tool's login token, and dropping either would leave the tool's most common login open. The
  spec page marks both. `.config/github-copilot`, which no GitHub document or source we read names, is dropped by D2,
  and GitHub's documented `~/.copilot` files replace it. `.gemini/mcp-oauth-tokens.json` is added because
  Gemini's docs name it as an agent token store.
- 2026-10-25: D3 said the patterns refused a file created at a row during the run; only the
  alternate guard reads them, and a probe at tier landlock read `~/.codex/auth.json`, `~/.claude/.credentials.json`
  and four more created while the agent ran. `RuleTable.AbsentDenyRead` (`compile_fs.go` `absentBuiltIn`) and the
  Landlock backend's `snapshotAbsent` (`internal/runtime/enforce/landlock/enumerate.go`) now refuse them;
  `TestAbsentRowsAreRecordedForLandlock`, and `TestTokenStoreCreatedDuringRunIsRefused` (internal/runtime, tier
  landlock, unprivileged), which failed with all eleven files read before the change.
- 2026-10-25: `.claude/backups` is a directory row. The page that names `.claude.json` names
  `backups/` too: "Earlier versions of `~/.claude.json`, copied when Claude Code rewrites the file", the five newest
  kept, so the `.claude.json` row was read through its copies. `~/.claude/remote/.api_key` and `.oauth_token`, which
  Claude Code was seen to probe (test/poc/watch-demo/real-agents/README.md), and a legacy `~/.claude.json.backup`
  are not rows: no Anthropic document names them. The spec page lists them under Rows left out.
- 2026-10-25: the fix said "add env.pass, or extend tego/no-secrets", and a
  contract that followed it failed `extends-not-found`. It now says "add env.pass naming the variables the agent
  needs"; the fix may name the preset.
  `TestFixesNameOnlyRegisteredBuiltinProfiles` (internal/cli) reads every fix text in the compiler and the CLI and
  fails for a `tego/` name the binary does not resolve.
- 2026-10-25: an earlier fix refused the reads, but tier 1's ledger recorded each
  `allow`, `unmatched`, `tego compile --test` predicted allow, and at tiers cgroup and bpflsm the chain's `-EACCES`
  was attributed to another LSM (`observed`, `by: other`). `AbsentRow` (`pkg/spec/agent/absentrow.go`) now carries
  `At`; `decide.AbsentRead` is asked by `evalFS`, the indexed `Evaluator`, `execRead`, `AdvisoryFS`, the
  supervisor's unrestricted exec verdict and the recorder's `handleOpen`; `snapshotAbsent` installs `At` or fails the
  run. Tests: `TestAbsentRowReadIsRefusedByEveryModel` (decide), `TestRecorderAttributesAnAbsentRowsRefusalToTego`
  (observe), `TestUnrestrictedExecBeneathAnAbsentRowIsRefused` (supervisor), and `TestTokenStoreCreatedDuringRunIsRefused`
  under `record: full`, which failed with every line `allow`, `unmatched` before the change. The same class, two more
  readers of the table: `tego drift` declares each absent row as the compiler's entry (`declare`), so the refusal is
  reported under a declared name (`TestAbsentRowIsTheCompilersEntry`); and `tego adopt` clears the list
  (`compileAdoptionTable`), since an adopted process runs under no Landlock domain and the recorder would otherwise
  infer refusals the kernel never made (`TestBoundaryAdoptionCompilesAgainstTheAgentOwnersHome`).
- 2026-10-25: a row that was a symlink leading nowhere (`~/.claude.json` linked
  to a dotfiles file not made yet) was not recorded, and a login writing through the link made a file the agent read.
  It is recorded by where the link leads (`danglingPlace`, the walk R10's targets use), which joins the alternate
  patterns too. `TestAbsentRowsNameTheNameLandlockLeavesOut`; the runtime test's `~/.vault-token` link, read before.
- 2026-10-25: `TestAbsentRowLeavesOutTheNameCompilePredicted` and
  `TestAbsentRowDriftIsRefused` (landlock) and `TestTokenStoreMadeBeforeTheRunIsRefused` (internal/runtime) cover a row
  made between compile and the run (denied), a row beneath a regular file (not recorded; the file reads as before), and
  the drift states (refused).
- 2026-12-23: a read of a file that is not there is not a refusal of the hold. With `~/.config` missing, `At` is
  `~/.config` for the rows under it, and tier 1's verdict recorded a plain `curl`'s open of `~/.config/curlrc`, which did
  not exist, as refused by `fs.deny_read[~/.config/gh]`: the lookup fails with `ENOENT` and the ruleset refuses nothing,
  and the receipt, the dashboard and `tego rules learn` then treated it as a secret read (measured on NixOS 26.11, on a
  fresh account). The supervisor now answers such a name, under `At` and not under the row, as if no row were absent,
  when its walk says `ENOENT`, the deputy's walk of a held open (ADR 0069) included. A missing file at or beneath a row,
  and a file made beside it during the run, are recorded refused as before. Tests:
  `TestReadOfAMissingFileBesideAnAbsentRowIsNotRefused`, `TestHeldReadOfAMissingFileBesideAnAbsentRowIsNotRefused`
  (supervisor).
- The long tail (keyrings, kwallet, Maven, Gradle, gem, Composer, `.my.cnf`, `.s3cfg`, `.boto`, rclone, OCI, doctl,
  hub, glab, fly, Supabase) is a later data addition, a data addition under D2.
- 2026-11-02: the long tail added under D2, nineteen rows: `.local/share/keyrings`, `.local/share/kwalletd`,
  `.my.cnf`, `.mylogin.cnf`, `.s3cfg`, `.boto`, `.config/rclone/rclone.conf`, `.rclone.conf`, `.gem/credentials`,
  `.local/share/gem/credentials`, `.config/composer/auth.json`, `.composer/auth.json`, `.m2/settings-security.xml`,
  `.config/doctl/config.yaml`, `.config/hub`, `.config/glab-cli/config.yml`, `.fly/config.yml`,
  `.supabase/access-token`, `.oci` (docs/spec/builtin-deny-read.md cites each; GNOME Keyring's row cites the daemon's
  source, as `.gemini/oauth_creds.json` does). File rows wherever the tool keeps more than its secret in the same
  directory (`~/.fly/bin`, the installed gems, Composer's global packages, `~/.m2/repository`). `.m2/settings.xml` and
  `.gradle/gradle.properties` are not rows, for the reason Rejected gives for `config.toml`: each can hold a repository
  password but configures every build of its tool, and Maven stops on a settings file it cannot read. A consequence: `~/.local` and `~/.local/share` join the directories
  the Landlock ruleset enumerates on most machines, so a name made directly in either during a run is unreadable to it
  until the next. Tests: `TestBuiltInDenyReadCoversTheLongTail`, `TestAbsentLongTailRowsAreRecordedForLandlock`, and
  `TestLongTailStoresAreRefusedAtTierLandlock` (internal/runtime, tier landlock, unprivileged: stores made before the
  run and during it, one in `~/.local/share`).
- 2026-12-01, amendment: Tego's own copy of the sign-ins was missing. `tego start` saves each agent sign-in it is given
  (`CLAUDE_CODE_OAUTH_TOKEN`, `ANTHROPIC_API_KEY`, `CODEX_API_KEY`) in `~/.config/tego/agent.env` (mode 0600; `tego run`
  reads it itself, and the guide no longer writes a line into `~/.bashrc`), and the list denied the vendors' stores of the same tokens but not this
  file: "an agent under tego reads no harness's login" was true of the vendors' copies only. Every run in the v0.2.0
  release candidates up to rc.4 could read every saved sign-in, and send it wherever its network rules allowed. Found by
  reading the code on 2026-12-01 (a security review of the install and sign-in paths), then confirmed in a guest on the
  published rc.4 at tier landlock and at tier cgroup: the open of the file was recorded `allow`, `unmatched`. Rows:
  `.config/tego/agent.env`, a **file** row, family logins. Not the folder: `~/.config/tego` also holds the registry's
  contracts, the project `tego start` set up last and the list of what Tego made, none a credential, and the registry's
  contracts may be read by a program the agent starts (`tego compile <name>`, `tego rules check <name>`). The temporary copy `replaceGuideFile`
  made beside the file (`.tego-save-<random>`, 0600, content written before the rename) is now made in `~/.tego`, which
  every run read-denies (R6a), when that is the same file system: a copy in the folder would have been granted to a
  run that started while a save was in flight, and the rename would then have handed that run the new file's inode.
  The launcher reads the file as before. Two more changes in the same amendment: a run gets the saved sign-in of the
  agent it starts (the contract's harness, resolved as compile resolves it) and any saved sign-in its own `env.pass`
  names (the author's explicit rule, as this ADR already treats a secret named there), and no other, where every saved sign-in was
  put in `tego run`'s environment, and a contract with no `env:` section passed all of them to the agent; and
  `TestTegoWrittenSecrets` fails for any file Tego writes at mode 0600 or 0400 that is not classified, and for a
  classified secret that no row or read-denied folder covers. Tests: `TestBuiltInDenyReadCoversTegoSaveSignIns`
  (present or absent at compile, every enforcing tier), `TestRunSavedLoginsFollowTheRunsAgent`,
  `TestSaveLoginIsStagedInTegoHome`, `TestTegoWrittenSecrets`, and `.config/tego/agent.env` in
  `TestLongTailStoresAreRefusedAtTierLandlock` (internal/runtime, read refused and recorded refused by its row).
- *Amended 2026-12-24:* a run started with sudo reads the saved sign-ins of the person who typed sudo, as that person.
  Such a run works in that person's home (the `SUDO_UID` rule, config R19) and drops the agent to them, but the
  launcher, being root, read `agent.env` as root and refused it as someone else's: every such run said "Ignored saved
  logins", and the agent had no sign-in at tiers cgroup and bpflsm, where sudo by default clears the person's variables
  too. The launcher now reads the file on a thread that holds the person's uid and group and no capability
  (`sys.RunAs`, as the prune of their rule-change journal does), so the owner check, the refusal of a link and the
  mode check judge the file as they do without sudo, and root reads nothing there that the person could not. The
  thread holds the person's own group and no other, so a folder they reach through a second group is refused. The rule
  that picks the sign-ins is unchanged; a run started with sudo now has some to pick from. Root that no sudo started
  reads its own file as itself. The file is read up to 64 KiB, since a program of the person's can grow it while root
  reads; and the launcher makes itself undumpable again on that thread before it reads, because the change of user has
  set the flag to `fs.suid_dumpable` (ADR 0126). Doctor's probe, which a run starts after it has the sign-in, gives its
  children no environment. Rejected: accepting the person's uid in the owner check while root reads, since every folder
  on the way would be opened with root's rights. Tests: `TestRunSavedLoginsThroughSudo` (as root it hands the file to
  another user and reads it as them), `TestRunSavedLogins`, `TestRunAsRunsUndumpable`,
  `TestPlaneChildrenGetNoEnvironment`.

## Amendment 2026-12-25 (D3): what the record says of a folder made at an absent row's place

The ruleset leaves `At` out and gives its directory `READ_DIR`, which Landlock inherits. So a folder made at `At` during the
run can be listed at tier landlock, and every read of a file in it is refused. `decide.AbsentRead` answers for a file; the
line of such a listing said `refused`, `read_denied`, for an open that went through (public issue 169). It is now `allow` by
the row with the marker of a listing (SEMANTICS §1, public issue 161), in the supervisor's line and in the kernel
recorder's: `decide.AbsentListing` answers both. A run that holds its reads refuses the listing in its deputy, and its line
stays `refused`. What the run may do has not changed.

`decide.DirectoryReadThrough` takes whether the path is a directory, so that nobody can ask it about a file.

## Amendment 2026-12-25: the logins Tego keeps for an agent, and the one entry that opens them

`tego setup` gives Codex a login of its own, a file in `~/.local/share/tego/codex-chatgpt` or `codex-api-key` (ADR 0068,
amendment 2026-12-24). Both folders are rows of the built-in list, since the login is the same credential as
`~/.codex/auth.json`, which is one.

Codex itself reads and renews the file there, so its rules must reach what every other agent's must not. The row leaves the
list of a contract whose own file names that very folder in `fs.write`. Nothing else opens it.
A wider entry (`~/.local/share/`) keeps the row, as every wider entry does, and an entry in a profile of the chain is the
error `contradiction`, since a profile cannot remove a built-in protection (R5). This is not the exception keyed on the
command's name that Rejected turns down: no name of a program is looked at, and an agent cannot write the contract file it
runs under. The two rows are the only ones that open this way (`keptLoginOpened`, `pkg/spec/agent/builtin_denyread.go`).

**Tests.** `TestAnotherAgentIsRefusedTheKeptLogin`, `TestTheAgentTheLoginIsForReadsIt`, `TestAProfileDoesNotOpenAKeptLogin`
(`pkg/spec/agent`); `TestTegoWrittenSecrets` (`internal/cli`) holds every login in `agentknow` to a row.

## Amendment 2026-12-21 (D5): a run leaves out the variables that look like credentials

**Old behaviour.** A contract with no `env.pass` handed the agent every variable of the launcher's environment that
`env.deny` and Tego's own names (`TEGO_*`) did not remove. D4's warning named the ones whose names looked like
credentials and removed none. The file half of the credentials was refused by default (D1 to D3) and the variable half
was not: a token exported in the shell reached every agent whose contract did not write a pass list.

**New behaviour.**

1. A run of a contract with no `env.pass` leaves out every inherited variable whose **name** or **value** looks like a
   credential, unless the contract's new list `env.keep` names it. The test is `pkg/policy/credshape`, one list for the
   run, compile and the dashboard's mask (`internal/control/linewords` uses its shapes):
   - a name, case ignored: one ending, after a prefix of its own that is not only underscores (so .NET's
     `Database__Password` is one), in `_TOKEN`, `_AUTHTOKEN`, `_ACCESSTOKEN`, `_SECRET`, `_KEY`, `_APIKEY`,
     `_PASSWORD`, `_PASSWD`, `_PASS`, `_PWD`, `_PASSPHRASE`, `_PAT`, `_JWT`, `_CREDENTIAL`, `_CREDENTIALS`,
     `_CONNECTION_STRING` or `_CONNECTIONSTRING`, except `_PUBLIC_KEY`; the names `PGPASSWORD`, `MYSQL_PWD`,
     `REDISCLI_AUTH`, `BW_SESSION`, `NPM_CONFIG__AUTH`, `SECRET_KEY_BASE`, `DOCKER_AUTH_CONFIG`, `COMPOSER_AUTH`,
     `NEO4J_AUTH`, `ANTHROPIC_CUSTOM_HEADERS`, `OTEL_EXPORTER_OTLP_HEADERS` and its three per-signal forms, `TOKEN`,
     `SECRET`, `PASSWORD`, `PASSWD`, `APIKEY`; a name starting, before a part of its own, `OP_SESSION_`,
     `AWS_BEARER_TOKEN_`, `TF_TOKEN_`, `POETRY_PYPI_TOKEN_` or `CONNECTIONSTRINGS__`; and, in its own case, a
     camelCase name ending in `Password`, `Passwd`, `Passphrase`, `Secret` or `Token` after a lowercase letter or a
     digit, or in `SigningKey`, `PrivateKey`, `SecretKey`, `AccessKey` or `ApiKey` (Gradle's
     `ORG_GRADLE_PROJECT_signingPassword`, `ORG_GRADLE_PROJECT_signingKey`).
     So `GITHUB_TOKEN`, `GH_TOKEN`, `NPM_TOKEN`, `PYPI_TOKEN`, `HF_TOKEN`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`,
     `DOCKER_PASSWORD`, `ANTHROPIC_API_KEY`, `CLAUDE_CODE_OAUTH_TOKEN`, `OPENAI_API_KEY` and `CODEX_API_KEY` are left
     out, and `KEYBOARD_LAYOUT`, `TOKENIZERS_PARALLELISM`, `MAX_TOKENS`, `SSH_AUTH_SOCK` and `PASSWORD_STORE_DIR` are
     not (`AWS_ACCESS_KEY_ID` is not by its name; its value, an `AKIA` key id, is a shape below);
   - a value, spaces around it ignored, that is **as a whole** one of the dashboard's vendor token shapes, a PEM
     private key block (RFC 1421 and OpenPGP header lines such as `Proc-Type:` or `Version:` may stand before its
     body), a URL that carries a password (`scheme://user:password@host`, the user possibly empty as in
     `redis://:password@host`) or a Slack webhook URL. A value
     that only contains a shape among other text is not one: a `PATH` folder can be named like a token. The value of a
     proxy variable (`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, any case) is not checked: a proxy URL with a password is
     how the run reaches the network, and `net.allow` is matched on the proxy (SEMANTICS §5).
2. `env.keep: [NAMES]` names the variables the agent gets from the launcher although they look like credentials. Under
   a pass list its names pass as the list's do, so a profile can name an agent's key without changing the contract's
   mode. It concatenates across `extends` as `env.pass` does; `env.deny` wins over it (warned `redundant-rule`), and a
   `TEGO_*` or forwarder-owned name is dropped from it with the warning `env.pass` gets.
3. A contract with `env.pass` is unchanged: its names pass, whatever they look like. A contract Tego generated
   (`tego watch` or `tego adopt` without `--boundary`) is unchanged too: its run passes the whole environment, since its
   user has no rules to write a keep into. An adoption builds no environment.
4. Compile's `secret-env` warning now names the variables the run will leave out, from names alone (`WithEnviron`
   keeps no value; of each value it keeps only whether it has a credential's shape), with the fix "name in env.keep
   each one the agent needs". It is a warning, so `tego run` prints it: the agent's own model key is often among them.
5. The record says what the run did. Every launch's `run_start` carries `env_filter` (`pass`, `credentials` or
   `whole`) and, under `credentials`, `env_dropped` (the names left out, sorted, at most 64, names only) and
   `env_dropped_more` (the others: past the cap, or a name outside the record's name pattern, which is counted and
   never written). All three are optional and additive within v1 with no new revision: no earlier build left a
   variable out, so a ledger without `env_filter` was written by a build that passed every inherited variable, and an
   older reader ignores the keys. The receipt counts them (`env_dropped`, one line under the outcome).
6. The agent's own key keeps working where Tego writes the contract: `tego rules create`, `tego setup` and the
   dashboard's New contract put every sign-in variable of the command's agent (`internal/agentknow`'s `SignIns`:
   Claude Code's `CLAUDE_CODE_OAUTH_TOKEN` and `ANTHROPIC_API_KEY`, Codex's `OPENAI_API_KEY` and `CODEX_API_KEY`) in
   `env.keep` when the contract has no pass list, whether the agent was chosen by name or its program is the first
   word of the `--command` line, a quoted prompt after it or not (in `env.pass`, as before, when it has one).
   `tego rules learn` writes the same `env.keep` for a run whose command is such an agent, and its header says so; a
   program the table does not know gets none, and a command that starts the agent through another program (a shell,
   `npx`, a leading assignment) is not looked through. `tego run`'s saved sign-ins (the 2026-12-01 amendment) count
   `env.keep` as naming a variable; the agent's own saved sign-in is not loaded for a contract that would leave it
   out, and the run's first lines say so and how to keep it. The example contracts already pass each agent's key in a
   pass list.
7. A rule change is ordered by what the filter passes (`pkg/spec/agentdiff`, `RuleTable.PassesName`): with no pass
   list an unkept ordinary name passes only while its value looks ordinary, so naming it in `env.keep` widens, and a
   pass list that replaces the filter widens for every ordinary name it lists ("Pass these environment variables
   whatever their values look like"), though it narrows everything else (the change is mixed).

**Why.** The default was the one place where the file half and the variable half of the same credential differed: a
token in `~/.config/gh/hosts.yml` was refused, the same token in `GH_TOKEN` was handed to the agent. A warning the
author must read on every compile is weaker than a default the author must opt out of by name, and the opt-out is one
line naming the variable. A pass list stays the stricter choice and is unchanged.

**What a user of an older contract changes.** A contract with no `env.pass` whose agent or tools need a credential
from the environment adds its name to `env.keep`: `env: {keep: [ANTHROPIC_API_KEY]}` for Claude Code with an API key,
`CLAUDE_CODE_OAUTH_TOKEN` for a subscription sign-in, `OPENAI_API_KEY` or `CODEX_API_KEY` for Codex, `GH_TOKEN` for a
`gh` call. `tego compile` lists every name the run will leave out. Nothing else changes, and a contract with a pass
list changes nothing.

**Rejected.**
- Naming the variable in `env.pass`: a pass list passes exactly its names, so naming one credential there would drop
  `PATH`, `HOME` and the rest of an inherit-everything contract.
- A `"*"` entry in `env.pass` meaning "everything": every reader of the pass list (the effective `PATH`, the machine
  baseline's checks, the dashboard's view) would have to learn it, for the same effect as a new list.
- Keeping the harness's own login variables without a name (a `claude` command keeps `ANTHROPIC_API_KEY`): the
  contract's meaning would depend on its command's base name, and the contract hash would not show what the agent
  holds. The explicit list is one line, and Tego writes it where it writes the contract.
- Matching a value that merely contains a shape: a `PATH` holding a folder named like a token would be left out, and
  every program of the run with it.
- Checking a proxy's value: the run would lose its network, or reach past the proxy where the machine allows it.
- A new record revision: the fields are optional, absence has one meaning in every ledger ever written, and a
  revision would make every older build refuse every new ledger.

**Limits (stated in GAPS A21).** The filter acts on the environment the agent starts with, and on nothing else: a
credential in a shape Tego does not know, under an ordinary name, still passes (the shapes are a net, not a guarantee);
a variable that names a credential file (`GOOGLE_APPLICATION_CREDENTIALS`, `KUBECONFIG`) is left out or kept by its
name, and the file is the `deny_read` list's business; a proxy URL's password reaches the agent; a key in the agent's
own settings file is a file; a program the agent starts (a tool server too) has the agent's environment; names are
matched exactly by `env.keep` (an environment's names are case-sensitive) and without regard to case by the filter;
and a generated contract passes everything. The environment of a process outside the run is no part of this decision:
the agent's read of `/proc/<pid>/environ` of the launcher or of another process of the same user is refused by the
run's own confinement at tiers landlock, cgroup and bpflsm, which two rows record (below); a run that only records
refuses nothing.

**Tests.** `pkg/policy/credshape` (`TestNameMarksCredentials`, `TestNameLeavesOrdinaryNames`, `TestValueMarksCredentialShapes`,
`TestValueLeavesOrdinaryValues`, which list the false-positive cases), `pkg/spec/agent` (`TestDropsCredential`,
`TestEnvKeepCompiles`, `TestSecretEnvKeepAndValueShapes`, `TestSecretEnvSilentForAGeneratedContract`), `internal/runtime`
(`TestFilterEnvLeavesOutCredentials`, `TestRunStartRecordsTheEnvFilter`), `pkg/spec/record`
(`TestEnvFilterFieldsValidate`, `TestEnvFilterKeysSpeltOtherwise`), `pkg/spec/agentdiff`
(`TestEnvironmentCredentialFilterOrdering`), `internal/setup` (`TestAgentKeyIsKeptWithoutAPassList`,
`TestCommandOfAKnownAgentKeepsItsSignIns`), `internal/check/learn` (`TestProposalKeepsAKnownAgentsSignIns`), the
receipt's count, setup's goldens, and the saved sign-in cases of `TestRunSavedLoginsFollowTheRunsAgent`. The rows of
another process's environment: `internal/runtime` `TestIntegrationRunCannotReadOtherProcessesEnviron` (tier landlock,
the integration step) and `TestRootRunCannotReadOtherProcessesEnviron` (tiers cgroup and bpflsm, the root suites).
