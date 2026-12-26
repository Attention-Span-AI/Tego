# Per-tool MCP rules

> **This edition runs rules at Basic (tier `landlock`), with no root.** Plus (tier `cgroup`) and Max (tier `bpflsm`), which
> need root, are not in this edition, and neither are `tego adopt`, `tego agents` and Adjustable mode. What this page says of them
> describes releases up to v0.2.0-rc.7 and builds made after it.

Tego can decide, tool by tool, which MCP tools an agent may call: allow it, hold it for a person, or deny it. The
decision is made by Tego's MCP relay, outside the agent's run, on every `tools/call`, and every decision is a line
in the run's ledger. You can change a tool's rule while the run goes on, from the dashboard or the terminal, in either
direction. Design: [ADR 0126](../adr/0126-mcp-tool-rules.md) §4.

## In the contract

Add a `tools:` key to an `mcp:` entry:

```yaml
ask:
  timeout: 2m                         # needed only for an ask: list (a person answers held calls)
mcp:
  - name: files
    command: [python3, /opt/fake-mcp/server.py]
    tools:
      allow: [read_file, list_dir]    # present: every tool not listed is denied
      deny: [delete_file]
      ask: [write_file]               # held until a person allows or denies it
  - name: web
    url: https://mcp.example.com/mcp
    tools: {deny: [delete_file]}
```

- Names are exact (`^[A-Za-z0-9_.:/-]{1,128}$`); no globs, no patterns. A name may be in one list only.
- The order a call is decided in: a live switch (below), then `deny`, then `ask`, then an `allow` list that does not
  name the tool (denied), else allowed.
- `tools: {}` puts the server behind the relay with nothing restricted: you get the live switches without writing a
  rule.
- An entry without `tools:` runs exactly as before: no relay, nothing new in the run.
- `ask:` entries need the contract's `ask:` section; without it the run has no one to ask.
- Not at `tier: observe`: the relay needs an enforcing tier to keep the agent from going around it.
- With an `exec.allow` list, admit the shim as `<absolute-tego-path> mcp relay *`. The internal server stage
  needs no additional grant: Tego grants only the exact child the admitted shim starts. A direct stage attempt
  or another tego subcommand receives no permission from that runtime grant. Explicit denies and asks still apply.
- For a `url` server, give the contract a `net:` section (`net: {allow: []}` is enough): the relay is then the
  agent's only route to the server, since its URL is no longer admitted to the run. `tego rules check` warns otherwise.

## Pointing the agent's MCP client at the relay

Each run with a relayed server gets two variables:

- `TEGO_MCP_CONFIG`: a file in Claude Code's `mcpServers` shape naming, for each relayed server, either the stdio
  shim (`tego mcp relay --server <name> -- <the declared command>`) or the relay's local URL.
- `TEGO_MCP_RELAY`: the relay's control address, which the shim uses.

For Claude Code:

```sh
tego run agent.yaml -- claude
```

When the run's command is `claude` itself, Tego adds `--mcp-config=<that file>` to it (the Claude Code harness
provision). When it is `pi`, Tego's extension registers each server of the file in Pi for the session
([pi.md](pi.md), "Tool servers"). Any other MCP client reads the file the variable names, inside the run (for example
`sh -c 'my-agent --mcp "$TEGO_MCP_CONFIG"'`); any client that can start a stdio server or reach an HTTP one can use it.

Starting the declared server directly, around the shim, is refused (`exec` refused, rule `mcp[<name>].relay`) at every
tier. Under a `net:` section that does not admit its URL, a direct connection to a relayed `url` server is refused by
the run's network rules. To a `url` server the
relay passes a decided POST and a request with no body: any other request that carries a body is refused 405 under
that same rule.

## What the agent sees

- `tools/list`: denied tools are hidden; asked ones stay listed.
- A denied call is answered with a JSON-RPC error the model can read and go on from:
  `{"code": -32001, "message": "Tego refused the MCP tool delete_file on files: the run's rules deny this tool", "data": {"tego": {"rule": "mcp[files].tools.deny[delete_file]", "reason": "mcp-tool-denied"}}}`.
- An asked call waits until a person answers on the **Approvals** page or with `tego approve` / `tego deny`; only that
  call waits, every other message keeps flowing. Denied or timed out, it is answered with the same kind of error
  (`ask-denied`, `ask-timeout`, `ask-unavailable`).

## Changing a rule live

Dashboard (`tego serve --preview` lists the **MCP tools** page): open it, pick the run, and press Allow, Ask or Deny on a tool. The relay applies it to the next
call (within half a second). A change that tightens (to Deny, or Allow to Ask) applies at once, and a Deny also stops a call held for a person even if someone approves the card afterwards; one that loosens shows
what it changes and asks you to confirm. "Back to the contract" drops the switch.

Terminal:

```sh
tego mcp tools <run>                       # every tool, the decision now and why, calls / refused / asked
tego mcp deny  <run> files read_file       # tightens: applies at once
tego mcp allow <run> files delete_file     # loosens: asks y/N (or --yes)
tego mcp ask   <run> files write_file
tego mcp reset <run> files delete_file     # the contract decides again
```

A loosening is refused from inside any Tego run (an agent cannot widen its own rules); a tightening of the agent's
own run is allowed from inside it, as `tego block` is. Each change is a `gap` line in the run's ledger
(`why: mcp-tool-changed`, with the server, tool, decision, who and when).

On a Locked run (the default, and the only mode at tier landlock; docs/user/live-modes.md) no switch makes a tool looser
than its contract: `tego mcp allow` or `ask` on a tool the contract denies, or `allow` on one it asks for, is refused
with `[locked]` and exit 1, and the dashboard says "Not done: this run is Locked: loosening applies from its next run."
A tightening is taken, and so is `tego mcp reset` back to the contract. Adjustable mode, where a
looser switch is taken live, is part of Tego for teams. Tego's own writers make this check, and so does the relay: a switch written into the run's `mcp-tools.json` some
other way (an older `tego`, another process of yours outside every run) that makes a tool looser than its contract is not
put in force on a Locked run, and the ledger has one `mcp-tool-changed` line for it with decision `reset` and who asked, "not
in force: the run is Locked". A switch that tightens is in force.

A switch lasts for the run. To keep a rule for the next run, change the contract's `mcp[].tools`.

## In the ledger

- every `tools/call` decision: an `mcp` line, `source: proxy`, with `name`, `transport` (`stdio` or `http`) and
  `tool`; `verdict: allow` (authority `rule`, or `human` after an approved ask) or `refused` with reason
  `mcp-tool-denied`, `ask-denied`, `ask-timeout` or `ask-unavailable`; the rule says what decided it
  (`mcp[files].tools.deny[delete_file]`, `mcp[files].live[read_file]`, …);
- every message the relay could not read, which may have been a call: one such line, refused, reason `mcp-tool-denied`,
  rule `mcp[files].relay`, no `tool`;
- every held call: the broker's own `ask` and `answer` lines, op `mcp_tool`, target `<server> <tool>`;
- every live change: a `gap` line `what: enforce`, `why: mcp-tool-changed`.

## What it does not cover

- Names only: no per-argument rules ("read_file only under /src").
- A start of a relayed stdio server around the relay is refused (rule `mcp[<name>].relay`) when it is one of these: the
  declared command; another file of the same program with the declared arguments (a second `python3` on `PATH`, another
  `docker`); an interpreter that runs the server's script, or that script started by itself, whatever options come
  before it and words after it, by any path or link to the same file; a package runner (`npx`, `pnpm dlx`, `yarn dlx`,
  `bunx`, `uvx`, `uv tool run`, `pipx run`, also through `npm exec`) given the declared package, a version aside. A program
  the rules also give the agent for other work (`command: [tool, mcp]` beside `exec.allow: [tool]`, or no `exec:` section) is
  the server only with the first declared argument, so `tool build` runs. The same holds for an option (`command: [tool,
  --mcp]`); where an option or a path comes first, a plain word declared after it (`[tool, --config, f.json, mcp]`) marks the
  server too. `run` and `exec` say only that the program runs what follows, so they mark the server together with what is
  named after them: beside `command: [poetry, run, my-server]`, `poetry run pytest` runs and `poetry run my-server` is
  refused. If an interpreter follows (`[poetry, run, python, server.py]`), every `poetry run python` is refused, and if an
  option with a value of its own does (`[conda, run, -n, env, my-server]`), every `conda run -n env` is. Join the value
  (`--name=env`), or name the server's own program in `command`, to keep that work. With `command: [tool]` and no
  argument, nothing tells the two apart and every use of that script is refused. A script that is more than the server is
  refused as a whole: with `command: [python3, manage.py, runmcp]`, `python3 manage.py migrate` is refused too, so give such a server a script of its own. What only names the server's files runs:
  `cat server.py`, a linter or `python3 -m black` over it, the test beside it, another package; also `docker run` or `podman
  run` of another image. A process of the relayed server itself may start it again, as a worker does, as long as its `tego
  mcp relay` process lives.
- Not recognised: a copy of the script (another file), code given as text or on standard input (`python3 -c`), a module
  (`python3 -m`), a file an interpreter loads before its script (`node -r`), a script the interpreter finds elsewhere than in
  the folder it starts in (`PATH`, `uv --directory`), a runner compile's table does not have, a name after `run` or `exec`
  that the command does not have, and another program that offers the same thing. What holds against those is
  `exec.allow` naming only the programs the agent needs, or keeping what the tool can do (a key, a socket, a host) out of
  the run.
- Where a plane decides the run's execs (tier bpflsm, and tier cgroup in a plane mode, both of which need root), a
  running relay costs the run the supervisor's fast exec handover, as command rules do, so that the gate is consulted
  and a start around the shim is refused.
- The shim dials one TCP connection, so a shim holding another TCP socket is refused as it starts its server. An MCP
  client that leaks a TCP socket into the processes it starts has its server refused, rule `mcp[<name>].relay`.
- The gate pins the shim's exact child with a pidfd before releasing it to exec. A child forked before its parent
  became the shim cannot steal that pending start (SEC06, GAPS C51).
- The tool relay's processes cannot be attached to from inside the run. In a run whose contract relays a stdio
  server, every process of the run is refused `ptrace`, `process_vm_readv` and `process_vm_writev` (`EPERM`) and, as in
  every enforcing run, `pidfd_getfd` (`EACCES`), at every tier and whatever Yama's `ptrace_scope` is; no process of the
  run may open `/proc/<pid>/mem` for writing (no rule grants a write under `/proc`); and the server's channels are
  sockets, which `/proc/<pid>/fd` cannot open again. So no process of the run writes to the server's channels around
  the relay. A
  debugger or tracer does not work in such a run: compile refuses a contract that names one in `exec.allow` beside a
  relayed stdio server, and one the contract does not name gets `EPERM` at its first attach. Debug in a run that
  relays no stdio server (ADR 0126, amendment of 2026-12-21; GAPS C50).
- A relayed stdio server starts with the run's start environment: the agent's environment as the run began
  (`env.pass`, `env.keep`, `env.deny` and `env.set` applied, the run's own variables set), sent by Tego, never the
  environment the agent's MCP client gave the shim. A variable the agent or its client sets later (`PYTHONPATH`,
  `NODE_OPTIONS`, a client config's `env` for one server) does not reach the server; a server that needs a variable
  gets it from `env.pass`, `env.keep` or `env.set`. A bare command name is found on the start environment's `PATH`.
  There is no scope per server: a variable named in one of the three reaches the agent and every relayed server alike,
  and every relayed server sees the agent's whole start environment, the agent's own credentials among them; a client that used
  to start its servers with a smaller environment no longer narrows it (ADR 0126, amendment of 2026-12-21, item 4).
- A relayed stdio server starts in the run's start folder, the one the agent starts in, whatever folder the client
  runs the shim in, so a relative word of its command (`./server.py`, `--db ./data.db`) names a file of that folder; a
  client config's `cwd` for one server does not apply. It keeps only its standard streams: a descriptor left open in
  the process that ran the shim does not reach it (items 6 and 7).
- Compile refuses a relayed stdio server whose program leads to a file in an `fs.write` or `fs.ask` entry or under
  the folder `env.set` names `TMPDIR`, or whose command names a script there: a process of the run could change it. It
  also refuses a script named through a link or a folder in such a place, one not there yet, since the run could make
  it, and one whose path leads nowhere compile can follow (a loop of links). Install the server outside them.
- The program is checked by where it leads only, so one named through a link in a write entry (a virtual
  environment's `python`) or by a bare name compiles. When the run starts, tego finds that file and holds it, and the
  server always runs that file: the shim does not look the command's first word up again, so a link repointed, a
  folder of `PATH` changed or a name removed during the run does not change which program file runs. A server named by
  a bare word starts under the path that word was found at (`/usr/bin/python3` for `python3`), so an interpreter that
  finds its modules from its own name does not search `PATH` for it; one found through a link in a write entry still
  loads the modules that lie beside that link. The record's `exec` line names the program file by its resolved path
  (`/usr/bin/python3.13`). A program that is not there
  when the run starts, or a command that no longer passes these checks then, stops the run. A program replaced during
  the run (a package upgrade) does not start again in that run: the shim exits 125 naming the file, and the next run
  takes the new one. Should another file start in the server's place anyway, nothing of it is relayed and no call of it
  is decided or recorded (rule `mcp[<name>].relay`, or the shim exits 1 with `the relay ended server <name>`).
- What the kernel still finds by name to run the program is checked by every name on its way: a `#!` line's
  interpreter, an ELF program's loader, and the program `env` looks for on `PATH` (`#!/usr/bin/env node`,
  `command: [env, python3, ...]`), refused when a folder the run writes comes before the one that holds it, or when
  compile cannot follow the `env` line (an option such as `-i`, a quoted or `$` word after `-S`) and the run can write
  somewhere. Put the folders the run writes after it on `PATH`, or name the interpreter by its path (ADR 0126,
  amendment of 2026-12-22, items 8 and 9).
- What compile takes for a script: an interpreter's first operand when no option comes before it (`python3 serve`,
  `node app/`), whatever it is; a word with a source extension such as `.py`, `.js` or `.ts`, also as the value of an
  option written with `=` (`--require=./hook.js`); or a file that starts with `#!`. The programs taken for
  interpreters are `python`, `pypy`, `node`, `nodejs`, `ruby`, `perl`, `php`, `lua`, `luajit`, `tclsh`, `wish`, `expect`,
  `guile` and the shells (`sh`, `bash`, `dash`, `ash`, `zsh`, `ksh`, `mksh`, `fish`, `csh`, `tcsh`), also with a version
  (`python3.12`, `node-20`). Not recognised: after an option (`python3 -u serve`), under
  another runner (`bun`, `deno run`, `tsx`, `uv run`, `env python3`, `java -cp`, `Rscript`) or inside a command string
  (`sh -c "node serve"`, which is one word), a script is found by a source extension or `#!` only, so there a file
  with neither, a folder or a `.zip` archive is taken for data; an option's value written without `=`
  (`-r./hook.js`) is not read. A URL (`https://host/app.js`, `--url=https://host/x.php`) names no local file and is not
  taken for a script, while a `file://` URL names its path. One exception: where a URL stands where an interpreter takes
  its script (`python3 https://host/app.py`, `python3 -u ...`), the interpreter opens it as a path from the run's start
  folder, so compile reads it that way. `-m`, `-c` or `-e` with its argument before it ends that, and so does a script
  file before it that does not come right after an option. A file right after a word that starts with `-` may be that
  option's value (`node -r ./hook.js https://...`), so the URL after it is still read as a path; this holds for a flag
  too (`python3 -u server.py https://...`). Write such a URL with `=` (`--url=https://...`). Compile cannot see what the
  server's interpreter loads besides: its module path
  (`site-packages`, a virtual environment's among them, `node_modules`, a `-m` module), the `npx` and `uvx` caches,
  and a configuration it reads from its working directory (the run's start folder) or home (`.npmrc`); nor another
  name of the same file (a hard link to the program or a script inside a write entry, a bind mount of its folder
  under one); nor a program that the server's program starts itself (`timeout 60 python3 ...`, `sh -c "node x"`). Keep
  those out of every write entry too (items 5 and 10).
- The relay remains preview functionality while the read routes stay open. A process of the run can still read the
  shim's and the server's memory (a read-only open of `/proc/<pid>/mem`, at tier landlock), their other `/proc` files,
  and a core dump of either where `kernel.core_pattern` names a file the run can read; that shows what passed through
  the relay and what the server holds, and writes nothing. A tool that must not run has to stay out of any server the run can reach.
- A stdio server's stdin and stdout are sockets, not pipes, so a run cannot reopen them through `/proc`. A server that opens `/dev/stdin` by name fails.
- `tools/list` filtering is a courtesy; what is enforced is `tools/call`. A server that offers the same capability
  under an allowed name is allowed. A `tools/list` answer is filtered whatever its id is, inside a JSON-RPC batch array and
  in an event stream, whatever encoding the client accepts (the relay asks the server for none); over HTTP an event-stream data line longer than 8 MiB is dropped, not filtered.
- The relay reads each message with Go's JSON decoder and the server reads it with its own. A client message that
  names a key twice (in the message or its `params`, compared case-insensitively as Go's decoder compares them) is
  refused as unreadable, so the two cannot read different tool names from one message. Keys deeper down
  (`params.arguments`) are passed as sent.
- A stdio server gets each client message as one line of compact JSON with the same content, not the agent's bytes, so
  a server whose reader ends lines at a lone CR reads the message that was decided. A client line or POST body that is
  not one JSON value in UTF-8, or a line past 8 MiB, is answered with a parse error, not passed, and recorded; a POST body
  past 4 MiB gets HTTP 413, and is recorded too.
- A server's line past 8 MiB is dropped, unread. The client's call is answered with an error that says the answer was too
  large and states the limit. The relay names the call from the line's first 4 KiB and its last 256 bytes, where servers
  write the id. When it cannot tell the id for certain from them, or no such call is waiting, no one is answered, the
  client's call waits for its own timeout, and the record's line ends with "no waiting call answered".
- A JSON-RPC batch is decided member by member: the allowed members go on as a batch, each refused member that has an
  id is answered with an error of its own (and is a line in the ledger), an asked member is asked. Requests that share an
  id in one batch are all refused, since no client could tell their answers apart; a batch of more than 128 messages is
  refused whole with one error. Over HTTP the refusals are in the same answer as the server's; on stdio they are a second
  array.
- Over HTTP, a held call needs the relay to name the client process in the run; a client that hides its descriptors
  (`PR_SET_DUMPABLE 0`) is named when it is the only such process in the run, and when it cannot be told from another the
  call is refused `ask-unavailable`. Event streams, a GET's too, are read by whole events and every `tools/list` answer in them is filtered.
- Tego does not add credentials to MCP calls.
- Do not put a secret in an `mcp:` entry's command arguments or URL: they are copied as written into `TEGO_MCP_CONFIG` (and
  are in the contract and the record). Pass it as an environment variable the rules name (in `env.keep`, or in `env.pass` when
  the contract has a pass list; see [environment.md](environment.md)) and have the server read it from there.
- `TEGO_MCP_CONFIG` is a file the agent's own account reads, and Tego decides nothing from it. Its place depends on who
  launches. Started as yourself, it is `tego-mcp.json` in the run's private runtime directory under `$XDG_RUNTIME_DIR/tego/`
  (mode 0444, your own). Started with `sudo "$(command -v tego)" run` (a root tier, and tier landlock under sudo), root
  makes the run its own directory, `/run/tego-agent/<run id>` (root's, mode 0711: one can walk through it to a name one
  knows, never list it or add to it), and writes the file there, mode 0400, owned by the account the agent runs as (the one
  that ran sudo). That account can read it. No other user can read it, whatever group they share, and nobody but root can
  add, rename or remove a file beside it, the agent's own account included. Tego removes the directory when the run ends
  (a launcher that was killed first leaves it to the next root run's cleanup). The agent can still change its own copy of
  the file: that changes what its own client starts, and nothing the relay decides, since the relay admits only the
  servers and commands the contract declares and never reads the file back.
- A run whose contract has an `mcp:` server and no place to put that file is refused, exit 125, with the cause and the fix.
  Launched as yourself, that is an `XDG_RUNTIME_DIR` that is not set (log in through a session that sets it, or export it as a
  folder only you can write), is not an absolute path (export an absolute one), does not exist (create it, mode 0700), or is
  not yours or is writable by group or others (use a folder only you can write). Launched as root, it is a `/run` that is not
  root's or is writable by group or others without the sticky bit, or a `/run/tego-agent` that is not a folder of root's
  (a link, a file, another user's folder). Builds before v0.2.0 started the run without the file in the unprivileged cases.
- Claude Code run directly at a root tier is not given `--mcp-config` (that provision needs the run's runtime directory, which a
  root launcher does not make): from a wrapper that reads the variable (for example `sh -c 'claude --mcp-config "$TEGO_MCP_CONFIG"'`). A server it starts around the
  relay is refused at every tier.
- Seen in an Ubuntu 24.04 guest (kernel 6.8) with a plain stdio server and a client with no library that starts the server as
  the file says: the same rules at tier landlock as the user, tier landlock under sudo and tier cgroup (sudo) each had the
  allowed tool called and recorded, the denied tool refused by the relay (-32001) and recorded and never run, the file's
  mode, owner and folder as above, another user unable to read it or to list or add to its folder, the agent's own account
  unable to add to the folder, and nothing left after the run. A launch with no `XDG_RUNTIME_DIR` was refused, exit 125, and
  a link planted at `/run/tego-agent` was refused with nothing written through it. Tier bpflsm is not in that row (the
  guest's boot has no `bpf` in its security-module list); the privileged test suite, run as root in a guest whose boot has
  it, passed the same checks at tiers landlock, cgroup and bpflsm (`TestRootMCPRelayGate`). A real LangChain or LangGraph
  agent at a root tier has not been repeated since the fix (examples/agents/README.md).

The `business_rules` key is reserved. A contract that names it is refused: business rules are not part of this build of Tego.
