<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/tego-logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/tego-logo.svg">
    <img alt="Tego" src="docs/assets/tego-logo.svg" width="280">
  </picture>
</h1>

<p align="center"><strong>Rules for AI agents, and a record of what they did.</strong></p>

<p align="center">
  <a href="LICENSE"><img alt="License: AGPL-3.0-only" src="https://img.shields.io/badge/license-AGPL--3.0--only-blue"></a>
  <a href="docs/INSTALL.md"><img alt="Runs on Linux, macOS and Windows" src="https://img.shields.io/badge/runs%20on-Linux%20%7C%20macOS%20%7C%20Windows-FCC624"></a>
  <a href="docs/CHANGELOG.md"><img alt="Release: v0.2.0" src="https://img.shields.io/badge/release-v0.2.0-F26327"></a>
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> &nbsp;·&nbsp;
  <a href="#features">Features</a> &nbsp;·&nbsp;
  <a href="#how-it-works">How it works</a> &nbsp;·&nbsp;
  <a href="#known-limits">Known limits</a> &nbsp;·&nbsp;
  <a href="#documentation">Docs</a> &nbsp;·&nbsp;
  <a href="#security">Security</a>
</p>

An AI agent on your computer runs as you. It can read your keys, change every file you can change and send data anywhere,
and one mistake or one malicious web page is enough to make it do so.

Tego starts the agent under a short list of rules that you can read. The Linux kernel and Tego hold those rules from
outside the agent, so nothing the agent is told can switch them off. Every session leaves a record of what the agent did
and what it was refused.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/dashboard-overview-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/dashboard-overview-light.png">
    <img alt="The Tego dashboard's Overview page, showing one run that leaked secrets and four blocked actions" src="docs/assets/dashboard-overview-light.png" width="900">
  </picture>
  <br>
  <sub>The same task twice, with fake secrets: once only watched, once under rules (<a href="examples/supply-chain-demo/README.md">the demo</a>).</sub>
</p>

## Quickstart

### 1. Install

On **Linux** or **macOS**, in a terminal, without `sudo`:

```sh
curl -fsSL https://github.com/Attention-Span-AI/Tego/releases/latest/download/install.sh | sh
```

On **Windows**, in PowerShell:

```powershell
irm https://github.com/Attention-Span-AI/Tego/releases/latest/download/install.ps1 | iex
```

On a Mac, Tego works in a small Linux VM, and on Windows in a Linux of its own. Both are in testing
([macOS](docs/install/macos.md#what-was-tested), [Windows](docs/install/windows.md#what-was-tested-and-what-was-not)).
[docs/INSTALL.md](docs/INSTALL.md) says what each system needs, how to check the installer before it runs, and what to do
when something goes wrong.

### 2. Start your agent

Put `tego` in front of the command you already use, in your project's folder:

```sh
cd my-project
tego claude
```

On a Mac or on Windows, type `tego setup` first. Tego works in a small Linux of its own there, and your project has to be in
it: on a Mac, setup copies the folder in; on Windows, paste `\\wsl$\tego\home\tego` in File Explorer's address bar and drop the
folder there. After that, `tego claude` starts in the project you set up last.

`tego codex` and `tego pi` work the same way. The first time in a folder, one screen shows what the agent may do there:

```text
  Claude Code in ~/shop, under these rules:

    Changes files in      ~/shop
    Never reads           your saved logins and keys, and this project's .env files
    Reaches               Claude's API, the npm registry,
                          servers it starts on this computer
    Login                 saved on this computer

  Enter starts it · c changes something · Ctrl-C stops
```

Press Enter. From then on, `tego claude` starts at once. When the rules refused an address, the end of the session names
the command that allows it next time.

**No agent yet?** `tego setup` has a demonstration agent that needs no account: it makes one change that is allowed and one
that is refused. **No project yet?** It has a small test project for your own agent. Ask the agent to run the tests: one of
the packages tries to read a fake `.env` and send it away. Tego refuses both, and the tests still pass.

### 3. See what it did

```text
  ✓ Run finished: tego-sample exited normally (code 0), under Basic protection.
      Refused 2 actions · asked you 0 times · wrote 4 files · record verified
      Details: tego receipt tego-sample-6hbm
```

`tego receipt` shows the last session: what the agent did, and each refusal with its rule. `tego dashboard` shows all of
them in your browser.

## Features

| | |
|---|---|
| <img src="docs/assets/icons/shield.svg" width="20" height="20" alt=""> **Files** | The agent changes files only in the folders you name. Saved logins, keys and `.env` files stay closed to it. |
| <img src="docs/assets/icons/ban.svg" width="20" height="20" alt=""> **Network** | It reaches its model and the hosts you allow. Everything else is refused. |
| <img src="docs/assets/icons/scroll-text.svg" width="20" height="20" alt=""> **Programs** | Name the programs it may start. |
| <img src="docs/assets/icons/hand.svg" width="20" height="20" alt=""> **Ask me first** | A change to a file or a connection waits until you say yes, in the terminal or the dashboard ([how](docs/user/ask-first.md)). |
| <img src="docs/assets/icons/pause.svg" width="20" height="20" alt=""> **Stop** | Pause, resume or stop a session. Block one more file, program or host while it runs. |
| <img src="docs/assets/icons/activity.svg" width="20" height="20" alt=""> **Limits** | A session ends after a time, a number of tokens or a cost ([what is counted](docs/OPERATIONS.md#model-budgets-need-something-to-count-them)). |
| <img src="docs/assets/icons/link.svg" width="20" height="20" alt=""> **Record** | Programs, changes, connections and refusals go into one file, chained so that a later change shows. `tego receipt` checks it. |
| <img src="docs/assets/icons/layout-dashboard.svg" width="20" height="20" alt=""> **Dashboard** | Sessions, refusals and questions on one page of your own computer ([more](docs/DASHBOARD.md)). |
| <img src="docs/assets/icons/server.svg" width="20" height="20" alt=""> **MCP tools** | MCP servers give an agent extra tools. Allow, ask or deny each one ([a preview](docs/user/mcp-tools.md)). |
| <img src="docs/assets/icons/eye.svg" width="20" height="20" alt=""> **Watch only** | `tego watch` records any program and refuses nothing. `tego rules learn` then writes rules from what it did. |

Tego sends nothing home: no telemetry, no update check, no crash reports ([its own network
traffic](docs/OPERATIONS.md#tegos-own-network-traffic)). There is no AI model inside it, so the same rules give the same
answer each time.

**It works with any agent that is a Linux program:** Claude Code, Codex and Pi with one command, and with `tego run` a
Python worker, an agent built with the Claude Agent SDK, LangGraph or CrewAI, a [service that runs day and
night](docs/install/servers.md#run-tego-as-another-account-service-units), a [container](docs/user/container.md) or a [CI job](docs/user/ci-receipt.md).
[examples/agents/](examples/agents/README.md) has rules for each.

### The rules are a short file

`tego claude` writes it for you. For an agent of your own, write one by hand, such as `shop.yaml`:

```yaml
version: 0
name: shop
extends: [tego/no-secrets, tego/no-prod, tego/repo-only-writes]   # ready-made rules
command: ["python3", "agent.py"]
models:
  - {provider: anthropic, host: api.anthropic.com, port: 443}
fs:
  write: ["./"]                        # where it may change files
net:
  allow: ["api.github.com:443"]        # what it may reach besides its model
env:
  pass: ["ANTHROPIC_API_KEY"]
```

Then, in the project's folder:

```sh
tego rules import shop.yaml    # saves a copy where no agent can change it
tego rules check shop          # checks them, and lists each rule
tego run shop                  # starts the agent under them
```

### Commands you will use

| To | Type |
|---|---|
| Start an agent in this folder | `tego claude` · `tego codex` · `tego pi` |
| Set up another agent or project | `tego setup` |
| Allow one more host | `tego allow example.com` |
| Change the rules, checked before they are saved | `tego rules edit shop` |
| Take the last change back | `tego rules undo shop` |
| See your sessions | `tego session list` · `tego receipt` · `tego dashboard` |
| Stop a session | `tego session stop shop-7f3a` |
| Check this computer | `tego machine check` |
| Update, or remove Tego | `tego update` · `tego uninstall` |

`tego help` lists the common commands, `tego help -a` every one, and [docs/user/commands.md](docs/user/commands.md) explains
them.

### Remove Tego

`tego uninstall` shows what it will remove and asks. On Linux and on a Mac, your records and rules stay unless you say yes to
a second question. **On Windows everything goes**, your records and the projects in Tego's Linux too, so copy out first what
you want to keep ([details](docs/install/remove.md#uninstall)).

## How it works

```mermaid
flowchart LR
    contract["Your rules<br/>a short file"] -->|checked before the start| supervisor
    supervisor["Tego<br/>outside the agent"] -->|starts it under the rules| agent["AI agent<br/>an unmodified program"]
    agent -->|opens files, starts programs,<br/>connects| kernel["Linux kernel"]
    kernel -->|refuses what<br/>the rules rule out| agent
    kernel <-->|asks about hosts<br/>and held actions| supervisor
    supervisor -->|writes each event| ledger[("Record")]
    ledger --> dashboard["Dashboard"]
    dashboard -->|allow, deny, block, stop| supervisor

    style supervisor stroke:#F26327,stroke-width:3px
    style kernel stroke:#F26327,stroke-width:3px
```

1. Tego checks the rules file and turns it into tables for the Linux kernel.
2. It starts the agent under them. Everything the agent starts is held by the same rules.
3. What the rules do not allow fails with an ordinary error. The agent does not have to cooperate, and Tego does not need to
   know which agent it is.
4. Each event goes into the session's record, which `tego receipt`, `tego events` and the dashboard read.

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) has the full design.

**Root is not needed.** Everything above works for an ordinary user, on Linux 5.19 or newer (RHEL 9 too).
[docs/TIERS.md](docs/TIERS.md) says what the rules hold, what they do not, and what was tested on which system.

## Known limits

Read these before you rely on Tego. [docs/GAPS.md](docs/GAPS.md) is the full list, with what to do about each.

- **An allowed host is a way out.** What the agent can read it can send to every host you allow, a package registry or
  `github.com` included.
- **The agent can read what no rule closes.** The ready-made rules close [a list of known places](docs/user/presets.md#no-secrets)
  and leave out shell variables that look like keys. A key anywhere else, or under an ordinary name, stays readable.
- **An allowed program can do all it is able to.** If `python` may run, Python code may do anything the other rules allow.
- **Without a list of programs, every program may start,** under the same rules for files and hosts.
- **Some rules are held by Tego and not by the kernel,** and are best effort against a program that attacks on purpose.
  [CAPABILITIES.md](spec/backend/CAPABILITIES.md) lists which.
- **MCP tool rules are a preview.** They hold for the calls that go through Tego. Keep a tool you must forbid out of every
  server the agent can start.
- **File reads are in the record only under `record: full`,** which the rules `tego claude` writes have. It makes each open
  slower. Without it a refused read often leaves no line either; it is refused all the same.
- **The record shows changes made by the agent, not by you.** Whoever starts a session can change its files.
- **`tego watch` refuses nothing.** A program you only watch can also change its own record.

## Documentation

| | Read |
|---|---|
| **Start** | [Install](docs/INSTALL.md), [Start an agent](docs/user/setup.md), [Each step by hand](docs/QUICKSTART.md) |
| **Use** | [User guide](docs/user/README.md), [Ready-made rules](docs/user/presets.md), [Dashboard](docs/DASHBOARD.md), [Example rules](examples/agents/README.md), [Operations](docs/OPERATIONS.md) |
| **Trust** | [Known limits](docs/GAPS.md), [What each rule rests on](spec/backend/CAPABILITIES.md), [Security policy](SECURITY.md) |
| **Design** | [Architecture](docs/ARCHITECTURE.md), [Specifications](spec/README.md), [Decision records](docs/adr/README.md) |
| **Change** | [Contributing](CONTRIBUTING.md), [Repository layout](docs/REPO-LAYOUT.md), [Versioning](docs/VERSIONING.md), [Changelog](docs/CHANGELOG.md) |

[docs/README.md](docs/README.md) is the full map, with a glossary.

## Contributing

[CONTRIBUTING.md](CONTRIBUTING.md) says how to build, test and send a patch. To build Tego yourself you need Go 1.27:
`make build` in a copy of this repository ([how](docs/INSTALL.md#build-from-source)). Everyone taking part follows the [Code of
Conduct](CODE_OF_CONDUCT.md).

## Security

Report a vulnerability through the private route in [SECURITY.md](SECURITY.md), not in a public issue. That page also
lists what Tego trusts and what is out of scope.

## License

[AGPL-3.0-only](LICENSE): the GNU Affero General Public License, version 3 only. Releases up to and including v0.2.0-rc.7 were published under
Apache-2.0, and copies of them keep that licence. [Third-party notices](THIRD_PARTY_NOTICES.txt) cover the dependencies and the
dashboard's Lucide icons, which this page uses too.

Claude, Codex and other product names are trademarks of their owners; Tego is not affiliated with or endorsed by them.

Tego is made by [Attention Span](https://github.com/attention-span-ai).
