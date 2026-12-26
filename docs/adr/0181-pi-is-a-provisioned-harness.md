# ADR 0181: Pi is a provisioned harness: its own extension tells the model why, and routes its model calls

Status: **accepted 2026-12-25** (proposed 2026-12-22); built, with unit tests on the host. What was run in guests with
the real Pi is in Proof. Adds the value `pi` to the contract key `harness:` (agent-contract R27, ADR 0062 D2) and to what
`run_start.harness.name` may hold; adds `harness.Run.ModelRoutes`; adds `.pi` to the built-in `deny_write` set (R20)
and two rows to the built-in `deny_read` list (ADR 0067). No record minor, no kernel map and no row format changes.
Amended the same day after review (round 2): D5 (`.agents` and `AGENTS.override.md` join the set, with the count it
costs), D2 (a provision says which model routes it carries), D7 (the guide's installer and its subscription
sign-in), two consequences the first text left unsaid, and the proof. Amended 2026-12-23 (the last section): every
provider's calls take the forwarder, the relay's tool servers are registered in Pi, a refusal is told when Pi would stop,
and `harness.Run.ModelRoutes` is `harness.Run.Models`.

## Context

Pi (https://pi.dev, the terminal agent whose command is `pi`) is a Node.js program with read, write, edit and shell
tools and about forty model providers. Three facts about it decide what Tego has to do, each read from Pi's own pages
and source on 2026-12-22 (Pi 1.11.0):

1. **It has no permission prompts and no limits of its own, by design.** Its security page says it "does not ask for
   approval before every tool call" and tells people to put an operating-system boundary around it (it names
   containers and micro-VMs). Tego is not that boundary: every file the account can read stays readable, and what a
   run may read can leave through any endpoint its rules allow (the README's threat model). What follows for Tego is
   narrower: nothing but the contract decides what a Pi run may write, reach and start, and a refusal is the only
   place the model can learn that a limit exists.
2. **It has no hooks file and reads no base-URL variable.** Its one extension point is a JavaScript or TypeScript
   module loaded into the Pi process, from `~/.pi/agent/extensions/`, a project's `.pi/extensions/`, or a file named
   with `-e` for one invocation. A provider's base URL comes from `<agent dir>/models.json` or from an extension
   (`pi.registerProvider`), never from `ANTHROPIC_BASE_URL` or `OPENAI_BASE_URL`, which is how Tego's forwarder routes
   every other agent.
3. **Its settings folders hold code.** A file in `.pi/extensions/` runs inside the next Pi session with the person's
   rights; `.pi/settings.json` and `.pi/mcp.json` name packages, a shell and MCP server commands; a key in
   `auth.json` or `models.json` may be a `!command` that Pi runs. Its saved sign-ins are `~/.pi/agent/auth.json`
   (API keys and OAuth tokens) and `~/.pi/agent/mcp-auth.json` (MCP servers' OAuth tokens).

Until this decision Pi ran under Tego as "another program": `harness: generic`, no reason reached the model, a
contract with `capture: forwarder` left its model calls unrouted (and, with a `models:` entry, refused), a run with a
write grant on a project could plant an extension for the person's next ungoverned session, and nothing refused a run
the saved sign-ins.

## Decision

**D1. `harness: pi`, detected from a command named `pi`.** `pkg/spec/harness` gains `Pi`; `Detect` returns it for the
basename `pi` and nothing else (`pip`, `pi-hole` and a path that merely holds the letters stay generic). As for
`claude`, a program of that name that is something else writes `harness: generic` or `none`.

**D2. The provision is one extension file, passed with `-e`.** `internal/adapters/pi.Provisioner` returns
`<runtime dir>/tego-pi.js` (made by the launcher, 0444, gone with the run), the hook `tego hook pi --reason <reason
file> --mode json`, and `TEGO_PI_EXTENSION` naming the file. For a resolved `pi` command that starts a session the argv
becomes `pi -e <file>` followed by the person's arguments. A `pi` subcommand (`install`, `remove`, `uninstall`,
`update`, `list`, `config`, `auth`, `mcp`: Pi reads one only as its first argument, `--agent-dir <dir>` apart) starts no
session and is provisioned nothing. A command that is not `pi` itself keeps its argv; a wrapper passes
`-e "$TEGO_PI_EXTENSION"`. Nothing of Pi's own is written: an extension in `~/.pi/agent` or `.pi/` would outlive the run
and load in every later session, governed or not. A file named with `-e` still loads under Pi's `--no-extensions`.
The provision names the model routes its file carries (`harness.Provision.Routes`, D4). Where the run's exec rules do
not admit the hook the launcher drops the provision whole, as for every harness, and for Pi the route goes with it:
the `harness-hook-refused` warning of the run and of `tego rules check` then says so, since under `capture: forwarder`
the model's addresses are refused and the person would see an agent that cannot reach its model with no word of why.

**D3. The reason reaches the model through the hook the Claude Code adapter already has.** The extension starts the
hook with the payload a Claude Code hook gets (`hook_event_name` alone) and reads the same answer
(`hookSpecificOutput.additionalContext`), so `tego hook pi` is `tego hook claude-code` under another word: one cursor
for each harness process, the two-step claim, at-least-once delivery, fail-open (ADR 0063). Three of Pi's events call
it: `tool_result` (the text is added to the result the model reads for that call), `turn_end` where Pi offers its
entries (a message before the next request, for a refusal the reason file listed after the tool's result was built),
and `before_agent_start`, once (the run's facts and what was refused before the first prompt). There is no equivalent
of Claude Code's Stop hook: a refusal listed after a turn's last tool call is told at the next tool call or first
prompt of a later session, and is in the record either way.

**D4. Model calls take the forwarder through the same file.** `harness.Run` gains `ModelRoutes`: the base-URL
variables the run's forwarder sets, each with its listener's URL (nil with no forwarder). The Pi provisioner writes,
for `ANTHROPIC_BASE_URL` and `OPENAI_BASE_URL`, a `pi.registerProvider("anthropic" | "openai", {baseUrl})` into the
extension. The URLs are literals in the file: the extension reads no environment, so a variable of the person's own
that happens to carry one of those names changes nothing. Pi's two built-in providers take a base URL in the form the
variables hold (a bare origin for Anthropic, the versioned API root for OpenAI). Its other providers are not routed
(GAPS).

**D5. `.pi` joins the built-in `deny_write` set**, at a write entry's root, at each repository's root beneath one, in
the working folder, and by name wherever a write alternate names it, beside `.claude`, `.mcp.json`, `.cursor`, `.codex`
and `.gemini`. `~/.pi` is covered the same way when the home is a write entry.

`.agents` and `AGENTS.override.md` join it the same way, as two more names of the same table. Pi loads skills from
`.agents/skills/` in the working folder and the folders above it up to the repository's root, under the trust
decision it saved for the closest of them, and from `~/.agents/skills/` with no question; a skill is a folder of
instructions and scripts. It reads `AGENTS.override.md` in place of the `AGENTS.md` of the same folder, whatever the
project's trust (Pi 1.11.0's `docs/security.md`, `docs/skills.md`, `docs/configuration.md` and source). Codex reads
both names too: read from the strings of the Codex 0.159.2 program on the build machine, not from its pages.
Claude Code 2.1.354 names them only where it imports another agent's files. Neither Codex nor Claude Code was run
against the change. `AGENTS.md` and `CLAUDE.md` are not added: an agent is asked to keep them, and a refusal there
would stop ordinary work. What else stays writable and loads later is GAPS C103 (3).

The count: where a place is not there yet it is held by its name, from a share of the names a run has (ADR 0177 (6)).
A repository with none of its places made took nine names before this decision (six harness and editor names and the
three git reads: its git directory's `config.worktree` and `commondir` and the root's `HEAD`), and takes twelve now.
Which share depends on how the repository is named:

- Each repository a write entry of its own: the fixed share, 64. It holds five such repositories whole, where it held
  seven (`TestTheFixedShareHoldsFiveRepositoriesWithNothingMade`).
- The repositories found beneath one entry (`fs.write: ["~/src/"]` over several clones): their harness and editor
  places have a share of their own, 32 for all entries together. It holds those of three, where it held those of five
  (`TestTheHarnessShareHoldsThreeRepositoriesWithNothingMade`). The names git reads have the walks' share of 104, which
  this decision does not touch.

**D6. `~/.pi/agent/auth.json` and `~/.pi/agent/mcp-auth.json` join the built-in `deny_read` list** (file rows, family
logins; `docs/spec/builtin-deny-read.md` cites Pi's pages). The rest of `~/.pi/agent` stays readable: it holds Pi's
settings and, as Pi's installer lays it out, the Pi program itself. A Pi run gets its sign-in from a variable its
contract names (`ANTHROPIC_API_KEY`, `ANTHROPIC_OAUTH_TOKEN`, `OPENAI_API_KEY` and the rest of Pi's providers page): in
`env.pass` where it has a pass list, else in `env.keep`, since a run with no pass list leaves out what looks like a
credential (ADR 0067 D5).

**D7. Pi is in the tables that name agents.** `internal/agentknow` (its folders, sign-ins, the files that run code
later, and what a run needs: its own folder in the project through `PI_CODING_AGENT_DIR`, `PI_OFFLINE=1`, its
terminal devices, its model hosts and sign-in variables); `tego rules create --agent pi` and `tego init --agent pi`
(print mode, the model through the forwarder); the setup guide's agents; `examples/agents/pi.yaml`. `InCommand`
matches a name under four letters whole, or by its node package's folder, since "pi" is part of `pip`, `copilot` and
`api`.

The guide's install line for Pi is Pi's own (`curl -fsSL https://pi.dev/install.sh | sh`). Pi's installer asks its
questions on `/dev/tty`, so the guide starts every command it runs beside its questions as the leader of a new
session, with no terminal: the installer takes its defaults or, with no Node.js, stops and says so, and the process
group the guide ends on Ctrl-C holds what the line started, but for a process that makes a group of its own (Pi's
installer made none when it was run). A first form put `setsid -w` in the line; that installer was outside the group and
finished after the person had stopped it (seen in a guest, see Proof). The guide offers two sign-ins for Pi, the ones
its rules route. Beside the Claude subscription token it says what Pi's own pages say, that a subscription used through
Pi may be billed as paid extra usage and not from the plan.

## Why

- A kind, not `generic` with a preset: the two things Pi lacks (a place for the reason, a base-URL variable) are both
  per-run facts (the reason file's path, the listener's port), and `-e` is the one way to give Pi a file for one run
  without writing its folders. Only the launcher can make that file where the agent cannot change it.
- The hook is reused, not rewritten in JavaScript: the cursor, the claims and the ownership rules are ADR 0063's and
  are held by its tests, and a second implementation would drift from them. The extension is about a hundred lines
  whose only logic is "start the hook, add its text".
- Literal URLs, not a read of the environment: it keeps the route exactly the run's own, and keeps the extension from
  giving `ANTHROPIC_BASE_URL` a meaning in Pi that Pi itself does not give it.
- `.pi` whole, as `.claude` is: Pi's own "project trust" treats the folder's settings, MCP servers, extensions,
  skills and prompts as one protected set; a bare `.pi/` loads nothing.

## Consequences

- **Behaviour change.** A run whose command is named `pi`, with no `harness:` key, is started as `pi -e <file> ...`
  and run_start says `harness: {name: pi, provisioned: true}`. Until now it was `generic` and its argv was the
  contract's. A program named `pi` that is not Pi must write `harness: generic` (or `none`), or it is handed two
  arguments it does not know. A contract whose `env.set` gives `TEGO_PI_EXTENSION` is refused, as one that gives
  `TEGO_CLAUDE_SETTINGS` is.
- **Behaviour change.** The name decides the saved sign-ins too. The Anthropic sign-ins `tego setup` saved
  (`ANTHROPIC_API_KEY`, the variable Claude Code signs in with as well, and `ANTHROPIC_OAUTH_TOKEN`) are Pi's own for a
  run whose command is named `pi`, where such a run was `generic` and had none of its own. The run gets one that its
  contract's `env.pass` or `env.keep` names; with neither, the run's first lines name it as not passed. The rules
  `tego setup` and `tego rules learn` write for a command named `pi` with no pass list keep Pi's three names. A program
  named `pi` that is not Pi writes `harness: generic` and takes those names out of its rules.
- **Behaviour change.** A write, a create, a rename or a removal of `.agents` or `AGENTS.override.md`, or of anything
  in `.agents`, inside a write entry's root, a repository beneath one or the working folder, is refused, where until
  now the write grant allowed it. This holds for every run, a Codex or a Claude Code run included. A run that is
  meant to write a skill or the override file names it as its own write entry (`fs.write: ["./.agents/"]`,
  `fs.write: ["./AGENTS.override.md"]`).
- **Behaviour change.** A repository none of whose harness and editor places exists is held by twelve names where it was
  held by nine. So five such repositories are held whole where seven were when each is a write entry of its own, and
  three where five were when they lie beneath one entry (D5). A contract with more now gets the warning that some
  places are not held by every name on their way, or is refused under `fs.assurance: kernel`, where it compiled clean
  before. Its author names the repositories the run works in as write entries, not the folder above them.
- **Behaviour change.** A write, a create, a rename or a removal of `.pi` or anything in it, inside a write entry's
  root, a repository beneath one or the working folder, is refused, where until now the write grant allowed it. A run
  that is meant to edit a project's Pi settings names the folder as its own write entry (`fs.write: ["./.pi/"]`),
  which drops it from the set (SEMANTICS §2). `pi install -l` and `pi mcp add -l`, which write `.pi/`, are refused
  inside a run without that entry. A contract that grants the whole home and leaves Pi's folder at `~/.pi/agent` no
  longer lets Pi write its sessions there: give Pi a folder of its own (`PI_CODING_AGENT_DIR`), as the rules `tego
  rules create --agent pi` writes do.
- **Behaviour change.** A read of `~/.pi/agent/auth.json` or `~/.pi/agent/mcp-auth.json` is refused in every enforcing
  run. A Pi run that relied on a sign-in saved by `/login` starts as not signed in: name the provider's variable in
  `env.pass`, or in `env.keep` where the contract has no pass list, as `tego rules create --agent pi` writes it.
- An older Tego refuses a contract that says `harness: pi` (an unknown value of the key), and a reader that lists
  harness names must know one more.
- Not done: Pi's other providers through the forwarder; handing Tego's MCP relay config to Pi; rows for Pi in `tego
  scan` and `tego watch`'s shipped signatures (a closed, versioned catalog: its own change); a Stop-like delivery point.
  Each has a row in `docs/GAPS.md`.

## Proof

Unit tests on the host: `internal/adapters/pi` (the argv, the subcommands, a wrapper, the routes, paths as data),
`internal/adapters/claudecode` `TestPiWordIsServed`, `pkg/spec/harness` (`Detect`), `pkg/spec/agent` (the two rows, the
`.pi` name at a root, a repository, the working folder and in a write alternate), `internal/agentknow`,
`internal/setup` (the composed contract's golden), `examples/agents` `TestPiExample`. For the amendment:
`pkg/spec/agent` `TestTheFixedShareHoldsFiveRepositoriesWithNothingMade`,
`TestTheHarnessShareHoldsThreeRepositoriesWithNothingMade` and the two names in the tests that list the set;
`internal/runtime` `TestADroppedProvisionSaysWhichRoutesGoWithIt`; `internal/cli`
`TestGuideCommandLeadsASessionOfItsOwn`, `TestNoInstallLineLeavesTheGuidesSession`,
`TestPisSubscriptionSignInSaysWhatPiSaysOfIt` and the Pi cases of `TestRunSavedLoginsFollowTheRunsAgent`.

With the real Pi, in guests, at tier landlock, on 2026-12-22 (a release layout of this branch; no account, the model
a stand-in on the guest behind the forwarder):

| Where | Pi | Installed by |
|---|---|---|
| Ubuntu 24.04, kernel 6.8.0-147 | 1.11.0 | Pi's installer, Node.js 22.24.0 from nodejs.org |
| NixOS 26.11, kernel 6.18.66, nix-ld off | 1.11.0 | Pi's installer, nixpkgs' Node.js 24.22.3 |
| NixOS 26.11, kernel 6.18.66, nix-ld off | 1.6.0 | the nixpkgs package `pi-coding-agent` |

On each: `tego rules create --agent pi` and its check; no sign-in (Pi's "No API key found for the selected model",
and no refused line but the installer's lock); a print-mode task with the generated rules (every model request one
the forwarder recorded, an outside write and a `curl` refused and told to the model with target and rule in its next
request); `examples/agents/pi.yaml` (the task, the programs outside its list refused and told, `.pi/extensions`
refused under `fs.deny_write[<project>/.pi]` and told, no `.pi` made); the full-screen interface listing
`tego-pi.js`; a saved sign-in in `~/.pi/agent/auth.json` refused to Pi's shell tool under the built-in row, told,
and in no request; and `test/e2e/reason-pi/run.sh a c x e n` with every check passing. The extension's three events
and `registerProvider` behaved the same in Pi 1.6.0 and 1.11.0.

What the guests changed in this decision's build:

- Pi's installer layout tries `mkdir ~/.pi/agent/install/update.lock` at every start. It is refused and recorded,
  and Pi goes on. Not granted: it is a write into the folder Pi itself is installed in.
- The example's `exec.allow` names what the installer's launcher starts (`sh`, `readlink`, the install folder),
  and `fs.write` names `/dev/pts/`, which Node opens again by name; Pi's needs in `agentknow` gained it.
- Without `PI_CODING_AGENT_DIR`, under rules that do not let Pi write `~/.pi/agent`, Pi stops at start
  (`trust.json.lock`). The generated rules and the example set it.
- The guide's entry for Pi had `needsLoader`; on NixOS with nix-ld off the installer's line installed Pi and it ran,
  so the entry no longer has it.
- nixpkgs' `pi` under an `exec.allow` list needs `pi` named in the list and the package's `node` reachable by the
  name `node` (GAPS C105). *Amended 2026-12-22:* ADR 0174 D3's amendment of condition 4 follows the wrapper to that
  `node` beside the name, whichever build is on `PATH`.

After the amendment, the same day, with a build that holds it (Ubuntu 24.04 and NixOS 26.11, the installer's Pi 1.11.0;
the nixpkgs package's rows were not run again):

- Every row above again, with the same results.
- **The OpenAI route.** The generated rules with the `models:` entry changed to `provider: openai`, a dummy
  `OPENAI_API_KEY` and a stand-in for OpenAI's Responses API (`test/workloads/model-stub/openai_responses.py`): Pi's
  `openai` provider posted to `/v1/responses`, streamed, through the forwarder; four requests, four recorded; the
  allowed write made, the write beside it refused and told in the next request. No OpenAI account was used.
- **The two names.** Under `examples/agents/pi.yaml`, making `.agents/skills/later/` and writing `AGENTS.override.md`
  were refused under `fs.deny_write[<project>/.agents]` and `fs.deny_write[<project>/AGENTS.override.md]` and told;
  neither was made; `AGENTS.md` was written.
- **The guide's installer**, on a pseudo-terminal. Before the fix (`setsid -w` in the line): after "Stopped the
  installer" the installer's shell and `npm ci` were still there, children of pid 1 in a session of their own, and
  ended nine seconds after the guide, the install complete and `~/.local/bin/pi` linked. After it: the line's shell,
  the installer and `npm ci` are in the one session the guide made, with no terminal; four seconds after the stop none
  is left and nothing more is written. Left alone the guide ends with "Installed Pi 1.11.0"; with Node.js off `PATH`
  it shows the installer's "No terminal detected; install Node.js 22.19.0 or newer and npm". The guide also installed
  Claude Code 2.1.355 and Codex 0.179.0 by their own lines in that session (Ubuntu).
- **Pi's own folder held in part** (GAPS C103 (3)(d)): with `extensions/`, `bin/`, `npm/` and `git/` made and named in
  `fs.deny_write`, and again with `settings.json`, `models.json` and `mcp.json` too, Pi started and finished its
  task; a write into `extensions/` was refused and told.
- **The same folder whole**, on Ubuntu in print mode. With nothing held, a skill and an `AGENTS.md`, a `SYSTEM.md` and
  an `APPEND_SYSTEM.md` one run wrote there were in the next run's first request. With `skills/`, `prompts/` and
  `themes/` held beside the four folders, and then nine files too (the three above, `trust.json`, `auth.json`,
  `keybindings.json`, and empty `AGENTS.override.md`, `SYSTEM.md` and `APPEND_SYSTEM.md`), Pi finished its task and a
  write into each was refused and told.
- **One context file a folder**, on Ubuntu in print mode. Pi reads the first of `AGENTS.override.md`, `AGENTS.md`,
  `AGENTS.MD`, `CLAUDE.md`, `CLAUDE.MD`. In a project with `CLAUDE.md` alone its text was in the first request; with an
  empty `AGENTS.md` beside it, it was not; with `AGENTS.md` a copy of it and both held, it was, and a write to each was
  refused and told.

Not run: a session with a real model (it needs a key), an npm install of Pi, an OpenAI account, the root tiers, a
real Codex or Claude Code session with the two new names held.

## Amendment 2026-12-23: every provider's calls take the forwarder, the relay's servers are Pi's, and the end of the work

Three of the four things "Not done" above are done. What Pi offers for each was read in the source of Pi 1.11.0 and seen
in a guest first.

**A1. A request is routed by the address it goes to (replaces D4's last sentence).** The extension replaces the
process's `fetch` with one that sends a request for the host and port of a `models:` entry to that entry's listener, path,
headers and body unchanged. Every provider of Pi's but one calls that `fetch`, those a person defines in `models.json`
included, and Pi keeps a replaced one by its own rule (`src/core/http-dispatcher.ts`). All names of this machine's
loopback count as one address, as the `models[]` guard counts them. Where a host has an entry for more than one API
(OpenRouter, GitHub Copilot, OpenCode), the end of the path chooses. The forwarder counts what its readers read (ADR
0037, amendment of 2026-12-23).

D4's base URLs stay for one case: the entry's own host is a gateway's, or that of Pi's own provider of the entry's API
(`anthropic`, `openai`, and now `google` and `mistral`). Then that provider is pointed at the listener as a base-URL
variable points other agents. Where the host is known to be another provider's, no provider is moved there: with an entry
`{provider: openai, host: openrouter.ai}` a call of Pi's `openai` provider would have carried the OpenAI key to OpenRouter.

`harness.Run.ModelRoutes`, the base-URL variables with their URLs, becomes `harness.Run.Models`: each `models:` entry with
its listener. Six of the eight counted APIs have no variable.

**A2. A provider with no way to the forwarder is named.** `harness.Provision` gains `Unrouted`, sentences that the run and
`tego rules check` print as warnings under a new code, `harness-model-unrouted`: the provider the command chooses
(`--provider`, `--model <provider>/...`) that no entry takes, with the entry that would, and Amazon Bedrock beside an
entry of its own. Bedrock's client signs each request for the host it goes to and has a transport of its own, so it cannot
be routed. The extension says the same in the session for the model Pi's settings or `/model` choose. The run refuses
such calls as it did: nothing here admits a host.

**A3. The servers behind Tego's relay are registered in Pi.** The extension reads the relay's client config in the run's
runtime directory and calls `pi.registerMcpServer` for each server: for this session only, nothing of the person's
`mcp.json` is written. Pi takes an entry of the same name in its own `mcp.json` first. A start of the
declared server is refused around the relay at every tier, as ADR 0126 §4 and its amendment of 2026-12-23 know one,
which costs the session the server; an entry that starts something else, a copy of the script among them, is
another server to the relay, and the tool rules do not decide its calls. So the extension reads the names in Pi's two `mcp.json`
files at the session's start and tells the person which entry stands before the relay's.

**A4. The end of the work (replaces D3's last sentence).** `agent_before_settle` is Pi's last point at which an extension
can add a message and ask for one more turn. The extension asks the hook as Claude Code's Stop hook does: once for a
prompt, and not in print or JSON mode, where the turn would replace the task's answer.

**A5. Pi is in the shipped signatures and the scan's catalog** (ADR 0145, amendment of 2026-12-23).

**Behaviour change.** Under rules with `capture: forwarder`:

- A call of a provider of Pi's to the host of a `models:` entry goes through the forwarder and is counted, where only the
  `anthropic` and `openai` providers' were; it was refused before. Nothing in the contract changes for it.
- A contract that says `{provider: openai, host: <another known provider's host>}` no longer sends Pi's own `openai` calls
  there. Choose that provider in Pi, or name `api.openai.com` in an entry of its own. A gateway's host works as before.
- A run whose contract relays an MCP server has that server's tools in Pi, where it had none.
- When Pi would stop, it may go on for one more turn because of a refusal. A run under a cost limit pays for that turn.

**Rejected:**

- A base URL for each provider (`pi.registerProvider(id, {baseUrl})`): it sets one URL for every model of a provider,
  while OpenRouter, Fireworks, OpenCode and others serve models at several; it drops what Pi reads from the URL (an endpoint's known
  differences, Azure's resource, Vertex AI's project); and it needs the person's `models.json` read by the launcher.
- Writing the relay's servers into Pi's `mcp.json`: the file is the person's, and it would outlive the run.
- Widening the contract to route a provider with no entry: the host a run may reach is the contract's to say.

**Proof.** Unit tests on the host: `internal/adapters/pi`, now with the extension itself run in Node against a stand-in for
Pi (`extension_node_test.go`: the routes by address, the words for an unrouted model, the end of the work, the relay's
servers), `internal/runtime` `TestProvisionerIsToldTheForwardersListeners` and `TestARunWarnsOfModelCallsWithNoRoute`,
`internal/cli` `TestCompilePrintsTheHarness`; each new one fails without its change (`go test -overlay`). With the real Pi
1.11.0 in Ubuntu 24.04 guests and nixpkgs' Pi 1.6.0 on NixOS 26.11, at tier landlock: `docs/user/pi.md`, "What was run",
has the list, with five sessions of a real local model (`test/e2e/pi-session`).

Still not done: GitHub Copilot's and a ChatGPT sign-in's calls were not run (each needs an account); Amazon Bedrock.

## Second amendment 2026-12-23: from nothing to a run

**B1. The setup guide brings Node.js (changes D7).** Pi needs Node.js 22.19 or newer and a fresh Ubuntu 24.04 has none, so
Pi's installer stopped at the guide's first step. The guide now looks for `node` before it offers Pi's installer:

- None on `PATH`: one question, then the release `nodePin` names, from nodejs.org, checked against the sum the program
  carries, unpacked whole into `~/.local/share/tego/nodejs`, and Pi in it by npm with `--ignore-scripts`. Not in `~/.tego`,
  which no run may read. The folder is made beside its place and renamed, so a stop leaves nothing, and the list of what
  Tego made names it (ADR 0172), so `tego uninstall` offers it.
- One that is new enough: Pi's own installer, as before.
- One that is too old: its path and version, and nothing else. A second Node.js first on the person's `PATH` would change
  which `node` their other projects run on, which is not Tego's to do.
- NixOS, with or without nix-ld: the nixpkgs packages, and nothing fetched.

The step belongs to any agent of the guide's table that names a Node.js version (`guideAgent.node`); today that is Pi alone,
since the guide's lines for Claude Code and Codex install programs that bring their own runtime. The pin is renewed by hand
in one place; the comment on `nodePin` says how. Rejected: the distribution's `nodejs` package (Ubuntu 24.04's is 18, and it
needs root), and asking nodejs.org for its newest release (a sum fetched from the same place as the file checks nothing).

**B2. The rules Tego writes for Pi hold what Pi loads later from its own folder.** Until now they made all of `.tego/pi/`
writable, and a person could add the entries by hand. Now `fs.deny_write` names sixteen places there:
`extensions/`, `skills/`, `prompts/`, `themes/`, `bin/`, `npm/`, `git/`, `settings.json`, `models.json`, `auth.json`,
`mcp.json`, `trust.json`, `keybindings.json`, `AGENTS.override.md`, `SYSTEM.md` and `APPEND_SYSTEM.md`.

- *The list is the agent's row* (`agentknow.Needs.Held`), with the text each file is made with, chosen so that Pi reads
  it as if it were not there. `settings.json` alone holds a value: Pi's interface writes its version into a file with none,
  or with an older one, at every start, which a held file refuses each time; the made one names a version no release
  passes, so Pi writes nothing and shows no list of what is new. Another agent's row can have one; the composer, the check
  and the run read the row.
- *Tego makes the places*, because an entry holds only what exists: the commands that write the rules, and each run before
  it compiles (a fresh clone has no `.tego/`). The way is walked with no link followed, what is there is left alone, and a
  root launch makes them as the invoking user. A name that is not on the list stays the `path-missing` error it was. A
  check that starts no run (`tego rules check`, the dashboard) treats a listed place as one the run makes
  (`agent.WithMadeAtStart`).
- *`auth.json` is held.* A key in it may be a `!command`, which Pi runs at a later start, so an open file is a place that
  runs code. The price: `/login` in a run is refused, and a browser sign-in that expires is not renewed inside one. The
  person signs in with a variable, or between runs. The other choice, leaving it open and saying so, refuses less.
- *`mcp-auth.json` stays open*, with `sessions/` and `models-store.json`, which Pi writes itself: it holds tokens by server
  name and address, runs nothing, and the servers they go to are named by `mcp.json`, which is held.
- *Rejected:* holding `.tego/pi/` whole with write entries inside it. Pi takes a lock beside each file it reads
  (`settings.json.lock`), and without the lock it does not load its settings.
- *Old rules* mean what they meant. `tego rules check` names the places they leave open (`[held-places]`).

**B3. The record says when a Pi run has no route to its model.** `gap what=capture why=pi-unrouted binary=pi`, once, where
the run's forwarder has a listener and Pi has no route to one: the hook is not admitted, there is no runtime directory, or
the provision routes to none. Codex has had `codex-unrouted` since its own ADR. The kind is additive in record v1.

**B4. The person sees a refusal the model is told of.** The extension's notes go to the model with `display: false`, since
they are long and repeat what the model needs. In the full-screen interface one line now goes to the person beside them:
the first refusal in the note's own words, with how many there were. A refusal told with a tool's result is not said twice,
since Pi shows that text. Print mode shows nothing more than it did: its output is the task's answer.

**B5. An agent's own folder in a project is the agent's, everywhere the table is read.** `.tego/<agent>/`, which the rules
Tego writes give Claude Code, Codex and Pi in place of a folder in the home, is read as that folder: a saved sign-in in it
is a sign-in, and what the agent loads later from it is that (`agentknow.LoginKind`, `RunsLater`). The entry point of
nixpkgs' package (`pi-monorepo`) is Pi's. The closing lines of a run and the short receipt (`tego session show`) count an
agent's own files and the run's temporary ones (`.tego/tmp/`, the run's runtime directory) apart from the project's:
"wrote 1 file, and 43 in Pi's own folder and 40 temporary". The record and the receipt's list keep every path. An agent's
folder beside the project's files (`.claude/`, `.pi/`) counts as the project's.

**Proof of the second amendment.** Unit tests on the host for each part, each failing without its change (`go test
-overlay`). With the real Pi in guests at tier landlock, from an empty home through `tego setup` to the record: Ubuntu 24.04
with no Node.js, and NixOS 26.11 with no Node.js (nixpkgs' package) and with nixpkgs' Node.js (Pi's own installer);
`docs/user/pi.md`, "From nothing to a run and back", has the list. The model was scripted. The first of these runs changed
two things here: the made `settings.json` got its version (B2), and the temporary files are counted apart (B5). Not run: the
browser sign-in, the root tiers, and the arm64 file of Node.js.
