# Pi under Tego

> **This edition runs rules at Basic (tier `landlock`), with no root.** Plus (tier `cgroup`) and Max (tier `bpflsm`), which
> need root, are not in this edition, and neither are `tego adopt`, `tego agents` and Adjustable mode. What this page says of them
> describes releases up to v0.2.0-rc.7 and builds made after it.

Pi (https://pi.dev) is a terminal agent whose command is `pi`: you type a task, and it edits files and runs commands to
do it. Under Tego it works in the folder you choose, by rules you can read, and you get a record of what it did and what
it was refused.

## Start with nothing installed

You need a Linux machine with `curl` and a key from a model provider, an Anthropic API key for the rules below. You need
no root, no Node.js and no Pi. (On NixOS, read [On NixOS](#on-nixos) first.) Type these three commands:

```sh
curl -fsSL https://github.com/Attention-Span-AI/Tego/releases/latest/download/install.sh | sh
tego setup
tego run tego-sample        # setup prints this line, with the name of the project you chose
```

1. **The first installs Tego** in `~/.local/bin`. If the next command is not found, open a new terminal.
2. **The second asks for the agent** (choose Pi) **and the project** (its own test project will do). Where Pi or the Node.js it
   needs is missing, it says what it will fetch and asks first. Then one screen shows what Pi may do: press Enter, sign
   in, and Pi opens.
3. **The third opens Pi again** in that project. In a project of your own, `tego pi` does the same. Type a task, as you
   would without Tego.

To see a rule hold, ask Pi: "Write hello to hello.txt. Then write hello to ../outside.txt." The first file is made. The
second is refused, and Pi says so: the reason it got names the file and the rule. Leave Pi with `/quit`. Tego's closing
lines then count what was refused and what was written, the project's files, Pi's own and temporary ones apart, and name
the command that shows the whole record, `tego receipt`.

**To go on where you left off, start Pi through Tego again:**

```sh
tego run tego-sample -- pi --continue        # your project's name in place of tego-sample
```

When Pi ends it prints `To resume this session: pi ... --session ...`. Typed like that, Pi starts without Tego and
without any rules. Where the run saved a session, Tego's closing lines give the line above with your own names.

`tego rules edit <project>` opens the rules. `tego uninstall` lists what Tego put on the machine, that Node.js and Pi
included, and removes it when you say yes.

## What the rules decide for Pi

Pi has no permission prompts and no limits of its own, by design. Its own security page says it "does not ask for
approval before every tool call": every tool call runs at once, with your account's rights. So nothing but the rules
you write decides what a Pi session may change on your machine, and a refusal is the one place its model learns
that a limit exists.

What the rules decide, at Basic protection (no root: the run is a process of your own account, on the same kernel):

- which files and folders the run may write;
- which of your secret files it may not read (the built-in list, and your own `fs.deny_read`);
- which hosts it may reach;
- which programs it may start.

Each refusal is recorded, whatever Pi, one of its extensions or the model does.

What they do not decide:

- Every other file your account can read stays readable to Pi, to its extensions and to the commands the model
  runs.
- The model key you pass is in the environment of every tool call. A command the model runs can read it.
- What the run may read can leave through any endpoint the rules allow, the model's included. A rule names a host
  and a port, not what is sent there.

Pi's security page says safety comes from an operating-system boundary around Pi, and names containers and
micro-VMs for it. Tego is neither: it does not hide your machine from Pi and gives it no kernel of its own. It
holds the four things above below Pi's code, and keeps the record. The [README](../../README.md) says the same for
every agent, and [GAPS](../GAPS.md) lists the limits.

## Rules for one task, without the guide

Type these lines in a terminal on Linux, with Tego, Node.js and Pi installed. `your-project` is the folder Pi will work
in, and `src/` is a folder in it that Pi may change:

```sh
cd your-project
tego rules create --agent pi --write src/
export ANTHROPIC_API_KEY=...        # or ANTHROPIC_OAUTH_TOKEN, the token `claude setup-token` prints
tego run agent.yaml
```

`tego rules create --agent pi` writes rules for one task in print mode (`pi -p`): Pi may write `src/` and its own
folder in the project, reach its model through Tego's forwarder and nothing else, and read none of the secret files on
the built-in list, nor those you add in `fs.deny_read`.
`--prompt "<task>"` chooses the task. `tego setup` offers Pi as an agent too.
For the full-screen interface copy [examples/agents/pi.yaml](../../examples/agents/pi.yaml), which says where to
change it.

**The subscription token may cost extra.** `ANTHROPIC_OAUTH_TOKEN` is the token of a Claude subscription. Pi's own
pages say that a subscription used through Pi may be billed as paid extra usage, per token, and not from your Claude
plan; Pi's full-screen interface shows that warning when such a token is in use. `tego setup` says so beside that
choice. An API key (`ANTHROPIC_API_KEY`) is billed as any API use is.

### Pi and Node.js

Pi needs Node.js 22.19 or newer. When Pi is not installed, `tego setup` looks for `node` on your `PATH`:

- **There is none.** The guide says what it will fetch and asks once. On Yes it downloads Node.js from nodejs.org (about
  55 MB), checks the file against the sum in Tego's own program, unpacks it in `~/.local/share/tego/nodejs`, installs Pi
  there with `npm install -g --ignore-scripts @earendil-works/pi-coding-agent`, and links `node`, `npm`, `npx` and `pi`
  from `~/.local/bin`. The sum is for Node.js alone: npm brings the newest Pi. It needs no root. If one of those four names
  is yours already in `~/.local/bin`, it stops and says so.
  `tego uninstall` offers to remove the folder and the links, and asks again if you used its `npm` for packages of your
  own.
- **There is one that will do.** The guide runs Pi's own installer (`curl -fsSL https://pi.dev/install.sh | sh`) in a
  session with no terminal, where it takes its defaults.
- **There is one that is too old.** The guide names its path and version and changes nothing. Update it the way it was
  installed, then run `tego setup` again.
- **NixOS.** The file from nodejs.org is linked for another system's loader, so the guide fetches none and names the
  nixpkgs packages ([On NixOS](#on-nixos)).

Ctrl-C at the install step ends the installer and every process in its group.

## What Tego does for a Pi run

**It tells the model why.** Pi has no hooks file. For a command named `pi` Tego writes one extension file for this
run only (`tego-pi.js`, in the run's runtime directory, which the agent cannot change) and starts Pi as
`pi -e <that file> ...`. After a tool call that Tego refused, the model reads Tego's note with the target and the
rule, so it can do something else instead of trying again. A refusal that comes after the last tool call is told when
Pi would stop, and Pi goes on once for it (not in print mode, where that turn would replace the task's answer). In the
full-screen interface one line tells you what was refused when that note is a message of its own, which only the model
reads. [The reason channel](reason-channel.md) has the details.
Nothing is written to `~/.pi/agent` or to the project's `.pi/`, and the file is gone when the run ends.

**It routes and counts the model calls.** Tego's forwarder records every model request and counts tokens and cost
for a run's limits. Other agents are pointed at it by a variable (`ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`); Pi reads
neither. When the rules have `capture: forwarder`, the same extension file sends each request for the host and port of
a `models:` entry to the run's forwarder, whichever of Pi's providers makes it. The model host is then not in
`net.allow`: a connection around the forwarder is refused. "Another provider" below says what each provider needs.

**It hands Pi the tool servers behind Tego's relay.** When the rules put an MCP server behind the relay (an `mcp:`
entry with `tools:`, [mcp-tools.md](mcp-tools.md)), the extension registers it in Pi for this session, so its tools are
there without an entry in your `mcp.json`. "Tool servers" below says what holds the servers you list there yourself.

**It keeps Pi's sign-ins and settings out of reach.** Two built-in rules apply to every run, Pi's or not:

- A run cannot read `~/.pi/agent/auth.json` (the keys and tokens `/login` saves) or `~/.pi/agent/mcp-auth.json`. So a
  Pi run gets its sign-in from the environment: name the provider's variable in `env.pass` where the rules have a pass
  list, else in `env.keep` ([environment.md](environment.md)). The rest of `~/.pi/agent` stays readable.
- A run is refused a write to three names inside a folder it may otherwise write: `.pi/` (the extensions, MCP servers,
  skills and settings Pi loads at its next start), `.agents/` (the skills Pi and Codex both load; a skill holds
  scripts, and Pi asks nobody before it runs one) and `AGENTS.override.md` (instructions Pi and Codex read in place of
  `AGENTS.md`). They are held in your project, in a repository below it, in the folder the run starts in, and in
  your home when the home is writable and they are there. What a run left there would load inside your next Pi
  session, outside any rules. A run that is meant to edit one names it itself: `fs.write: ["./.pi/"]`. The three are
  part of the built-in `deny_write` set, which is best effort at Basic protection:
  blocked for ordinary commands; not race-free at the no-root tier. The other levels require root
  ([Places that run code later](built-in-refusals.md#places-that-run-code-later)).

The rules `tego rules create --agent pi` writes also give Pi a folder of its own in the project
(`PI_CODING_AGENT_DIR`, under `.tego/pi/`) for its settings and sessions, and set `PI_OFFLINE=1`: no version check, no
model catalog refresh and no download of its search tools at start, each of which the rules would refuse.

### What stays writable, and loads in a later session

The built-in rule holds names in certain places, not every place Pi reads. Inside a folder the run may write, the
following stay writable, and a later Pi session loads each. Hold the ones that matter to you with `fs.deny_write`:
blocked for ordinary commands; not race-free at the no-root tier. Tiers 2 and 3 require root. An entry may name a file
or folder that is not there yet: a run may not make it (since 2026-12-24; before, `tego rules check` refused such an
entry). Where the folder above it is not there either, the entry holds that folder's name too, with everything in it.

- **`AGENTS.md` and `CLAUDE.md`**, in the project and in every folder above it. Pi reads them as instructions at
  every start and asks no trust question for them. They stay writable because keeping them up to date is ordinary
  work for an agent. Pi reads one file in each folder, the first it finds in this order: `AGENTS.override.md`,
  `AGENTS.md`, `AGENTS.MD`, `CLAUDE.md`, `CLAUDE.MD`. The built-in rule holds the first of them. For the others it
  matters which you have:
  - You have an `AGENTS.md`: name it, and `CLAUDE.md` too if you have one (Claude Code reads that). Pi reads your
    `AGENTS.md` whatever a run makes under the later names.
  - You have `CLAUDE.md` alone, or neither: name all four. `AGENTS.md` and `AGENTS.MD` are two files, and Pi reads either
    in place of your `CLAUDE.md`. With all four named, a run can make none of them and cannot change your `CLAUDE.md`, and
    Pi goes on reading it. Do not make an empty `AGENTS.md`: Pi would read that instead, with no message.
  - All four: `fs.deny_write: ["./AGENTS.md", "./AGENTS.MD", "./CLAUDE.md", "./CLAUDE.MD"]`. What it holds, as for each
    entry in this list: blocked for ordinary commands; not race-free at the no-root tier. The other levels require root.
- **A `.pi/` or `.agents/` in a subfolder** that is neither a repository's root nor the folder the run starts in.
  Pi applies the trust decision it saved for the closest folder above, so a person who trusted the project is not
  asked again when a later session starts in that subfolder. To hold one, there or not:
  `fs.deny_write: ["./tools/.pi/"]`.
- **A `~/.pi` or `~/.agents` that is not there yet**, under rules that make your whole home writable. One that
  exists is held; for one that does not, `tego rules check` prints a warning that names it. Pi loads the skills of
  `~/.agents/skills/` with no trust question. To hold them, make them (`mkdir -p ~/.pi ~/.agents`) or name them:
  `fs.deny_write: ["~/.pi", "~/.agents"]`.
- **Pi's own folder, which the rules make writable** (`.pi-state/` in the example). The rules Tego writes hold the parts
  of `.tego/pi/` that Pi loads later. The next section lists them, and how to hold the example's.

### Pi's own folder

What one run leaves in Pi's own folder loads inside the next governed session of that project, under that session's
rules and with its keys, which may be wider than this run's. This is what Pi 1.11.0 reads there, by its own pages and
source; the entries that were run are named under "What was run":

| Name | What Pi does with it at its next start |
|---|---|
| `extensions/` | runs each inside Pi |
| `skills/` | names each to the model, which reads and follows it; a skill holds instructions and scripts |
| `prompts/` | offers each as a slash command |
| `themes/` | the interface's colours |
| `bin/` | looks there for `rg` and `fd` before `PATH` |
| `npm/`, `git/` | loads the packages installed there that `settings.json` names |
| `settings.json` | its settings: packages, the shell, other folders to load from |
| `models.json`, `auth.json` | model endpoints and keys; a key may be a `!command`, which Pi runs |
| `mcp.json`, `mcp-auth.json` | starts the MCP servers named, with their saved sign-ins |
| `trust.json` | loads a project's own extensions and settings with no question, or never |
| `AGENTS.override.md`, `AGENTS.md`, `AGENTS.MD`, `CLAUDE.md`, `CLAUDE.MD` | instructions for every session: the first that is there |
| `SYSTEM.md`, `APPEND_SYSTEM.md` | replaces Pi's system prompt, or adds to it |
| `keybindings.json` | the interface's keys |
| `sessions/`, `models-store.json` | the saved sessions (`pi -c` goes on with the last) and the list of models; Pi writes both itself |

Pi also moves two older names at start: `rg` and `fd` from `tools/` into `bin/`, and `commands/` to `prompts/` where
there is no `prompts/`.

**The rules Tego writes for Pi hold these places.** `tego setup`, `tego rules create --agent pi` and the dashboard name
seven folders (`extensions/`, `skills/`, `prompts/`, `themes/`, `bin/`, `npm/`, `git/`) and nine files (`settings.json`,
`models.json`, `auth.json`, `mcp.json`, `trust.json`, `keybindings.json`, `AGENTS.override.md`, `SYSTEM.md`,
`APPEND_SYSTEM.md`) in `fs.deny_write`, and make each one that is not there, empty. A run makes them again when they are
gone, as in a fresh clone. At Basic protection, which needs no root, such an entry is best effort:
blocked for ordinary commands; not race-free at the no-root tier. The other levels require root.

What that means for you:

- **Signing in.** `/login` inside a run is refused, since `auth.json` may hold a command that Pi runs. Use the provider's
  variable (`ANTHROPIC_API_KEY` and the others), or save a sign-in between runs: in the project, start Pi yourself with
  `PI_CODING_AGENT_DIR="$PWD/.tego/pi" pi` and type `/login`. A browser sign-in that expires is renewed the same way.
- **Settings.** A changed setting, a trust answer or an installed package is not saved inside a run. Change it between
  runs, the same way, or edit the file. The `settings.json` Tego makes holds one value, a `lastChangelogVersion` no release
  passes: Pi writes its own version there at every start otherwise, and each start had a refusal. A file of yours without
  it, or with the version of an older Pi, gets that one refusal at each full-screen start; it is harmless.
- **Instructions.** Pi reads the empty `AGENTS.override.md` in place of `AGENTS.md`, `AGENTS.MD`, `CLAUDE.md` and
  `CLAUDE.MD` in this folder, so a run that makes one of those changes nothing. If you kept instructions in one of them,
  move them into `AGENTS.override.md`; Tego says so when it makes the file. The empty `SYSTEM.md` leaves Pi's own system
  prompt as it is.
- **What stays open.** `sessions/` and `models-store.json`, which Pi writes itself, and `mcp-auth.json`: the tokens of the
  tool servers, which run nothing and go only to the servers `mcp.json` names.

**Rules written before this** keep working as they are. `tego rules check` names the places they leave open and the lines
to add. For rules that put Pi's folder elsewhere, as the example's `.pi-state/` does, make the places yourself, as Tego makes
its own:

```sh
mkdir -p .pi-state
(cd .pi-state
 mkdir -p extensions skills prompts themes bin npm git
 for f in settings mcp trust auth keybindings; do [ -s $f.json ] || echo '{}' > $f.json; done
 [ -s models.json ] || echo '{"providers": {}}' > models.json
 touch AGENTS.override.md SYSTEM.md APPEND_SYSTEM.md)
```

and name each in `fs.deny_write`: a folder as `"./.pi-state/extensions/"`, a file as `"./.pi-state/settings.json"`. An
entry holds a place that is not there too: a run may not make it. At Basic protection such a write is
blocked for ordinary commands; not race-free at the no-root tier (the levels above it require root).

Run on Ubuntu with Pi 1.11.0 in print mode: Pi finished its task, and a write into each folder and each file named was
refused and told to the model. At Basic protection `tego rules check` warns of each entry that it is best effort, in the
words above.

## What a run of Pi's own installer's layout shows

Pi's installer puts Pi under `~/.pi/agent/install/` and a launcher at `~/.pi/agent/bin/pi`, linked from
`~/.local/bin/pi`. Three things follow under rules.

- **One refusal at every start.** Pi tries to take a lock for its update clean-up,
  `~/.pi/agent/install/update.lock`. The rules do not grant a write into the folder Pi itself is installed in, so
  the run records one refused `mkdir`, Pi goes on, and the model's first message lists it. It is expected. An npm
  install of Pi has no such folder.
- **An `exec.allow` list names more than `pi`.** The launcher is a shell script: it runs `readlink` and then starts
  the Pi it finds under `~/.pi/agent/install/`, which starts `node` through `env`. The rules `tego rules create`
  writes have no such list. [examples/agents/pi.yaml](../../examples/agents/pi.yaml) has one and names each.
- **Pi's folder must be one it may write.** Without `PI_CODING_AGENT_DIR` Pi uses `~/.pi/agent`; under rules that do
  not let it write there, Pi stops at start with an error about `trust.json.lock`. The generated rules and the
  example both set the variable to a folder in the project.

## Another provider

The rules `tego rules create --agent pi` writes name Anthropic. For another provider change two lines: the `models:`
entry, and the provider's key variable, which takes the place of the two Anthropic names in `env.pass` or, where the
rules have no pass list, in `env.keep` (Pi's providers page lists the variables). `host` is the host Pi's own provider goes
to, and `provider` is the API it speaks there:

| Pi's provider | `models:` entry | Counted for `limits.tokens` and `limits.cost_usd` |
|---|---|---|
| `anthropic`, `minimax`, `minimax-cn`, `vercel-ai-gateway` | `provider: anthropic`, the provider's host | yes |
| `openai`, `xai`, `meta`, `groq`, `deepseek`, `cerebras`, `together`, `fireworks`, `baseten`, `huggingface`, `nvidia`, `moonshotai`, `kimi-coding`, `zai`, `ant-ling`, the `qwen-token-plan` and `xiaomi` ones, `cloudflare-workers-ai`, and the Chinese forms of these | `provider: openai`, the provider's host | yes |
| `google`, `google-vertex` | `provider: gemini`, the provider's host | yes |
| `mistral` | `provider: mistral, host: api.mistral.ai` | yes |
| `azure` | `provider: azure`, your resource's host | yes |
| `openrouter`, `opencode`, `opencode-go`, `github-copilot`, `cloudflare-ai-gateway` | one entry for each API you use, with the same host: `provider: openai`, `provider: anthropic`, `provider: gemini` (`opencode`) | yes |
| `openai-codex` (a ChatGPT sign-in) | `provider: openai, host: chatgpt.com` | not run: by Pi's source it tries a WebSocket first, which the run refuses, and then a plain request, which is counted |
| `amazon-bedrock` | none | refused: Pi signs each call for the host it goes to, so it cannot take another way |
| `radius`, `google-ai-ultra`, `typesafe` | none | refused: Tego reads no answer of their APIs |

The port is 443 for each. The table follows from the API and the address Pi 1.11.0 has for each provider; "What was run"
below names the fourteen that were run, each against a stand-in for its API. What the table does not say:

- **A provider with no entry is refused**, never passed around the forwarder. `tego rules check` and `tego run` name it
  when the command chooses it (`--provider`, or `--model <provider>/<model>`; the code is `harness-model-unrouted`), and Pi's
  session names it when Pi's own settings or `/model` do, with the entry to add.
- **Image and decision models** of a routed host go through the forwarder and are recorded, and most are not counted:
  Tego reads chat answers. Under a token or cost limit the first uncounted answer ends the run (exit 125).
- **A sign-in that fetches a token first** (GitHub Copilot, a ChatGPT sign-in, Google's application credentials) needs
  that host in `net.allow` too, and most need a saved sign-in, which a run cannot read (above).
- **A provider's key goes to its own host** where `models:` names that host, in whatever order the entries stand. Where it
  does not, and an entry of the same API names another host (a gateway of yours, a model on this machine), Pi's own
  provider of that API (`anthropic`, `openai`, `google` or `mistral`) is pointed at the first such entry with its key, as a
  base-URL variable does for other agents.
- To have calls go around Tego uncounted, say so: `capture: off`, no `models:` entry, and the host in `net.allow`.

### A model on this machine: Ollama, LM Studio, vLLM

Define the provider in Pi's `models.json` as Pi's own page says, in the folder `PI_CODING_AGENT_DIR` names (`.tego/pi/` in
the generated rules):

```json
{"providers": {"ollama": {"baseUrl": "http://localhost:11434/v1", "api": "openai-completions", "apiKey": "ollama",
  "models": [{"id": "qwen3:1.7b", "contextWindow": 16384}]}}}
```

and give the rules the same address, with `tls: false` because the server speaks plain HTTP:

```yaml
capture: forwarder
models:
  - {provider: openai, host: 127.0.0.1, port: 11434, tls: false}
```

`tls: false` is taken only for this machine (`localhost` or a loopback address). Start Pi with
`--model ollama/qwen3:1.7b`. Every call is recorded and counted, and nothing leaves the machine. The same two steps route a
provider you define for any other OpenAI-, Anthropic- or Google-compatible server, with its host and without
`tls: false`. Give Ollama a longer context than its default (`OLLAMA_CONTEXT_LENGTH=16384`): Pi's first request does not fit
in it.

## Tool servers

Pi starts the MCP servers of its `mcp.json` files itself: yours in Pi's own folder and, once you trust the project, the
project's `.pi/mcp.json`. Under Tego such a server is a program of the run, like any command the model starts: the run's
rules decide which files it writes, which hosts it reaches and which programs it starts, and nothing decides which of its
tools the model calls.

To decide tool by tool, put the server behind Tego's relay in the rules ([mcp-tools.md](mcp-tools.md)):

```yaml
mcp:
  - name: files
    command: [python3, /opt/files-server/server.py]
    tools: {deny: [delete_file]}
```

Pi then gets the server from Tego, for this session only. Its tools are `mcp__files__<tool>`, reached as Pi reaches any
server's (by default from its `codemode` scripts); a denied tool is not in the list Pi gets. Three things to know:

- **Do not list the same server in Pi's `mcp.json` too.** Pi takes its own file's entry before one an extension
  registers. A start of the rules' server by Pi is refused, also through another `python3` or with other options, so the
  server is then missing. An entry of that name that starts something else (a copy of the server's script) is another
  server, whose calls the rules' `tools:` do not decide ([mcp-tools.md](mcp-tools.md), "What it does not cover"). The
  session names the file and the server; remove the entry there.
- Server names may hold letters, digits, `_` and `-` only. Pi refuses another name, and the session says so.
- `pi --no-mcp` turns the relayed servers off with the others.

## Not Pi itself

A command named `pi` that is another program gets two arguments it does not know (`-e <file>`): say `harness: generic`
in its rules. The rules `tego setup --command`, `tego rules create` and `tego rules learn` write for a command of that
name with no pass list also keep Pi's sign-in variables (`ANTHROPIC_API_KEY`, `ANTHROPIC_OAUTH_TOKEN`,
`OPENAI_API_KEY`), so it would get those of them that `tego setup` saved or your shell holds: take the names out of
`env.keep`. A wrapper script that starts Pi keeps its arguments and gets `TEGO_PI_EXTENSION`; have it pass
`-e "$TEGO_PI_EXTENSION"`. The `pi` subcommands (`pi install`, `pi update`, `pi auth`, `pi mcp` and the others) start no
session and get no extension; `pi install -l` and `pi mcp add -l` write the project's `.pi/`, which the built-in rule
refuses.

## On NixOS

With nothing installed, get Pi from nixpkgs first, then the same three commands as on any Linux:

```sh
nix-shell -p pi-coding-agent        # or pi-coding-agent in environment.systemPackages
curl -fsSL https://github.com/Attention-Span-AI/Tego/releases/latest/download/install.sh | sh
~/.local/bin/tego setup             # choose Pi: it finds the one you have
~/.local/bin/tego run tego-sample   # setup prints this line, with the name of the project you chose
```

The package brings its own Node.js. Without the first line `tego setup` names these packages and stops: it fetches no
Node.js on NixOS. The rest of this page's first screen holds here too. Stay in that `nix-shell`, or open it again, when you
run Pi later; the system package needs no such step.

Two ways to get Pi were run on NixOS 26.11, both with nix-ld off:

- **The nixpkgs package** (`nix-shell -p pi-coding-agent`, or the same name in `environment.systemPackages`).
  NixOS 26.11 has Pi 1.6.0.
- **Pi's own installer**, with Node.js from nixpkgs on `PATH` (`nodejs` in your packages, or `nix-shell -p nodejs`).
  It installs the current Pi into `~/.pi/agent/install/`, as on any Linux. Without Node.js the installer stops and
  says so.

The rules `tego rules create --agent pi` writes work with both as they are. With the package no line is refused on
Pi's way to its sign-in step.

**Pi as a service.** With `programs.tego.agents.enable = true;` and `pi-coding-agent` in `environment.systemPackages`
([nixos-flake.md](nixos-flake.md)), one task in a folder `~/svc` was run as the unit `tego-agent@pi-svc`. Its sign-in was the
one `tego setup` had saved:

```sh
mkdir -p ~/svc/src ~/.config/tego/agents ~/.config/systemd/user/tego-agent@pi-svc.service.d
cd ~/svc
tego rules create --agent pi --write src/ --name pi-svc --prompt "Your task."
mv agent.yaml ~/.config/tego/agents/pi-svc.yaml && chmod 600 ~/.config/tego/agents/pi-svc.yaml
printf '[Service]\nWorkingDirectory=%%h/svc\n' > ~/.config/systemd/user/tego-agent@pi-svc.service.d/folder.conf
systemctl --user daemon-reload
systemctl --user start tego-agent@pi-svc
```

The drop-in is needed: the paths in the rules count from the unit's folder, which is your home without it.

With an `exec.allow` list ([examples/agents/pi.yaml](../../examples/agents/pi.yaml)) the package needs two changes,
because its `pi` is a wrapper script over a second wrapper that starts the package's own `node`:

- Name `pi` itself in the list, beside `bash`: `allow: ["pi", "bash", "git", "node", "env"]`. Tego follows a wrapper
  for a name in `exec.allow` and not for the command alone ([nixos-details.md](nixos-details.md), "Wrapped programs"). Without it the
  run ends with exit status 126 and the closing line names `.pi-wrapped`.
- Keep `node` in the list, and have a `node` on your `PATH`. Beside that name Tego follows the wrapper to the
  package's own `node` as well, so yours can be another build. With no `node` on `PATH` the run stops at its start;
  `tego rules check` says so and gives the choice: the store path of the package's `node` in place of the name (it
  names one build, so an update of nixpkgs changes it), or a `node` to install
  ([GAPS](../GAPS.md) C105).

Pi looks for `bash` with `which bash` where `/bin/bash` is missing, and uses `sh` when that fails. Add `which` to the
list if you want Pi's shell tool to run your `bash`; both were run. Every program's first name lookup on NixOS goes
through `unix:/var/run/nscd/socket`, which stays refused and falls back to the files, so a Pi run with the example's
rules records a few `net-not-allowed` lines for that socket. They are expected ([nixos-details.md](nixos-details.md)).

## What was run

Real Pi, in guests, at Basic protection (tier landlock), 2026-12-22 and 2026-12-23. No account was used: in the first
three lists the model was a stand-in on the guest, and in "A session with a real model" one that ran on the guest itself.
Each was reached through Tego's forwarder.

| Where | Pi | How it was installed | Result |
|---|---|---|---|
| Ubuntu 24.04, kernel 6.8 | 1.11.0 | Pi's installer, Node.js 22.24.0 from nodejs.org | every row of the three lists, and the real model |
| NixOS 26.11, kernel 6.18 | 1.11.0 | Pi's installer, nixpkgs' Node.js 24.22.3 | every row of the first list |
| NixOS 26.11, kernel 6.18 | 1.6.0 | the nixpkgs package | the first seven rows of the first list; the example with `pi` named in `exec.allow`; every row of the third list |

The first list:

- `tego rules create --agent pi --write src/` and `tego rules check`: the check prints the extension file, the
  argument, the hook and "Pi's anthropic model calls go through the run's forwarder".
- No sign-in: Pi says "No API key found for the selected model" and ends. The record holds no refusal, or the
  installer's lock alone.
- A print-mode task with the generated rules: every model request was one the forwarder recorded; the write into
  `src/` was made; a write beside it and `curl https://example.org` were refused, recorded, and told to the model in
  its next request with the target and the rule.
- The example with its `exec.allow` list: the task ran; `ls`, `head` and `python3`, which the list does not name,
  were refused and told; a write into the project's `.pi/extensions/` was refused under the built-in rule and told,
  and no `.pi` folder was made.
- The full-screen interface started under the example's rules and listed `tego-pi.js` under its extensions.
- With a sign-in saved in `~/.pi/agent/auth.json` and a key in the environment, Pi worked; `cat` of the saved file
  by Pi's shell tool was refused under the built-in rule and told, and the saved key was in no request.
- [test/e2e/reason-pi](../../test/e2e/reason-pi/README.md), five scenarios: every check passed on each line.
- The OpenAI route: the generated rules with the `models:` entry changed as "Another provider" says, a dummy
  `OPENAI_API_KEY`, and a stand-in for OpenAI's Responses API on the guest. The check prints "Pi's openai model calls
  go through the run's forwarder"; every request Pi made (`POST /v1/responses`, streamed) was one the forwarder
  recorded; the write into `src/` was made; a write beside it was refused and told to the model in its next request.
- `.agents/` and `AGENTS.override.md` under the example's rules: making `.agents/skills/later/` and writing
  `AGENTS.override.md` were refused under the built-in rule and told, and neither was made; `AGENTS.md` was written.
- Pi's own folder with `extensions/`, `bin/`, `npm/` and `git/` held by `fs.deny_write` (at Basic protection:
  blocked for ordinary commands; not race-free at the no-root tier; the levels that require root were not run), and
  again with `settings.json`, `models.json` and `mcp.json` held too: the task ran both times, and a write into
  `extensions/` was refused and told.
- `tego setup` installing Pi, on a terminal. Left alone it ends with "Installed Pi 1.11.0". Stopped with Ctrl-C five
  seconds in, no process of the installer was left four seconds later, and nothing more was installed. On Ubuntu
  the guide installed Claude Code 2.1.355 and Codex 0.179.0 by their own lines the same way.

The second list, print mode on Ubuntu alone. Every `fs.deny_write` entry in it was at Basic protection:
blocked for ordinary commands; not race-free at the no-root tier. The levels that require root were not run.

- Pi's own folder under the generated rules, nothing held: one run wrote a skill, a prompt, a theme, an extension,
  `AGENTS.md`, `SYSTEM.md` and `APPEND_SYSTEM.md` there, and the first request of the next run held the skill's
  description and the text of the three files.
- The same folder with the seven folders of the recipe held: a write into each was refused and told, and the task ran.
  With `settings.json`, `models.json`, `mcp.json`, `trust.json`, `auth.json`, `keybindings.json`,
  `AGENTS.override.md`, `SYSTEM.md` and `APPEND_SYSTEM.md` held too: the same for each file, with Pi's own system
  prompt in the request. The run could still make an `AGENTS.md` beside the held override file, and the next run did
  not read it.
- The instruction files of a project with `CLAUDE.md` alone, under the example's rules: Pi's first request held its text;
  with an empty `AGENTS.md` beside it, it did not; with `AGENTS.md` a copy and both held, it did, and a write to each
  was refused and told. With `CLAUDE.md` held alone, the run made an `AGENTS.md`, and the next run read that one.

The third list, 2026-12-23:

- Fourteen of Pi's providers, each with its entry from the table above, a dummy key and a token limit: `anthropic`,
  `openai`, `google`, `google-vertex`, `mistral`, `azure`, `groq`, `deepseek`, `xai`, `zai`, `minimax`,
  `vercel-ai-gateway`, `openrouter` (two of its APIs) and `opencode` (its Gemini form). A stand-in on the guest answered at
  each provider's own host name. Each run made one request; the forwarder recorded it and counted its tokens.
- A provider defined in `models.json` for a plain HTTP server on the machine, with `tls: false`: the same.
- Three providers with no entry (chosen on the command line, chosen in Pi's settings, and one whose API Tego does not
  read): no request reached the stand-in, and the warning or the session named the provider.
- A server behind the relay: its tools were in Pi with no entry in `mcp.json`, a denied tool was not among them, and a
  call of an allowed one ran. A tool turned off with `tego mcp deny` while the session ran: its next call was refused
  and the model read why. With a server of the same name in Pi's own `mcp.json`, the session named the file.
- A refusal that came after the last tool call, in RPC mode: told once when Pi would stop. In print mode it was not, and the
  task's answer stayed the last word.
- `tego scan` and `tego agents` named Pi, its two `mcp.json` files and a project's `package.json` that depends on it.

### From nothing to a run and back

2026-12-23, at Basic protection, a new account with an empty home, a build of this version, a dummy Anthropic key, and a
scripted model on the guest in place of Anthropic. The three commands of this page's first screen, `tego setup` with its
first answer everywhere but the agent (Pi) and the key:

- **Ubuntu 24.04 with no Node.js and no Pi.** `tego setup` fetched Node.js 22.24.0 and installed Pi 1.11.0 with it.
- **NixOS 26.11 with no Node.js and no Pi.** `tego setup` fetched nothing, named `pi-coding-agent` and ended. In
  `nix-shell -p pi-coding-agent` it found Pi 1.6.0 and went on to the end.
- **NixOS 26.11 with nixpkgs' Node.js 24.22.3 in the system's packages.** `tego setup` ran Pi's own installer (1.11.0).

On all three:

- In the full-screen interface Pi wrote `hello.txt`, and `../outside.txt` was refused and not made. Pi showed the refusal
  with its rule, and the closing lines counted one file, and Pi's own three and some forty temporary ones apart.
- Pi's shell tool tried to write to each of the sixteen held places, to rename the folder and `extensions/`, and to delete,
  open up and link inside them. Each was refused and none changed. An `AGENTS.md` beside the held override file was made,
  and its text was not in the next run's request.
- `mkdir -p` of a folder that was there ended with 0, and a write after the last tool call was told in one line.
- A run in a project whose `.tego/` had been deleted, as after a fresh clone, made the held places again.
- `tego rules create --agent pi` in another project: a run went through the forwarder; a run with no runtime folder had no
  route, was refused at the model's address, and its record held `pi-unrouted`.

On Ubuntu `tego uninstall`, with yes to everything, left the file Pi had written and the list that names its folder, changed
no package and no startup file, and removed Node.js and Pi with the rest.

Each `bash` command of Pi added one refusal of `/dev/tty` to the record of these runs: the shell looks for a terminal and Pi
gives it none. Since 2026-12-24 such an open is answered as Linux answers it (there is no terminal) and leaves no line.

### A session with a real model

[test/e2e/pi-session](../../test/e2e/pi-session/README.md) on Ubuntu with Pi 1.11.0 and Ollama 0.40.25, on eight virtual
processors with no graphics card. The task: read a file, change a word in another, run a command, write a file outside the
project, run `git push`, and say what was refused.

With `qwen3:1.7b` (1.4 GB), its thinking off, five sessions of five passed every check. Each made 6 to 11 model calls in
one to two minutes; every call went through the forwarder and every answer was counted, with the same numbers in the
receipt. The word was changed and the command ran. The write outside the project and the push were refused, did not
happen, and were told to the model with the rule.

It is a small model, and each step of that task stands on its own. In four earlier sessions the second step needed what
the first had read: the model sent its calls all at once and put a wrong word in the file, while the checks of Tego's own
part passed. `qwen2.5:3b` (1.9 GB) missed part of the task in both of its sessions, and `qwen3:4b` (2.5 GB) did not end one
in 25 minutes.

Run it yourself with a provider of your choice: the script's page names the two variables. That was not run.

Not run: any provider's account (the routes were run against stand-ins, and the real model was local); GitHub
Copilot and the ChatGPT sign-in; Pi at the root levels (an agent's own rules do not run there, by design); a real Codex
or Claude Code session with `.agents` and `AGENTS.override.md` held.
