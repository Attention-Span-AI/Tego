# Tego's commands

Tego's commands follow git's shape: a noun, then a verb (`tego session list`). `tego help` shows the common ones and
`tego help -a` every one. `tego help <command>`, or `tego <command> -h`, shows a command's usage and flags.

A **session** is one run of an agent under Tego. Its name is the agent's name and four characters, such as
`tego-sample-dzfa`; every command that takes a session takes its name or its run id. An **agent** is a rules file in
`~/.config/tego/agents/<name>.yaml`: the program Tego starts, the project it works in, and what it may read, change and
connect to.

## Get started

| Command | What it does |
|---|---|
| `tego claude`, `tego codex`, `tego pi` | Starts the agent in this folder, under its rules. The first time in a folder one screen shows the rules, and Enter starts it ([setup.md](setup.md)). Every word after the name goes to the agent. `tego run claude` does the same where no rules have that name. |
| `tego` | At a terminal: what you can type here. |
| `tego setup` | The same screen for a first agent, another program or a test project. It asks which agent and which project when it cannot tell. With no agent installed and signed in, the first choice is a demonstration agent that needs no account, which the guide then runs once as the first governed run. Ctrl-C leaves an installer or a sign-in and returns to the question. It starts the dashboard and prints its sign-in link on Linux. On a Mac it runs inside Tego's Linux VM, opens the dashboard in your Mac browser and leaves you in the VM project. |
| `tego dashboard` | Starts the dashboard, or finds the running one, and gives its sign-in link: printed on Linux, opened in your browser on a Mac and on Windows. `tego dashboard --stop` stops it. [More](#the-dashboards-link). |
| `tego shell` | On a Mac only: opens a shell in Tego's VM, in the project `tego setup` set up last. |
| `tego copy [<project> [<new folder>]]` | On a Mac only, typed in Terminal there: brings a project of `~/projects` in Tego's VM to the Mac, into `./<project>-from-tego` or the folder you name, which must not exist. With no project it lists them. Every `.git`, links that do not lead to something inside the project and whatever is no file, folder or link are left out. |

### The dashboard's link

The link, and a browser signed in with it, stay valid until the dashboard stops: `tego dashboard --stop` and then
`tego dashboard` give a new link, and every browser must sign in again.

On a Mac, type it in a Mac terminal. In a shell inside the VM (where `tego setup` leaves you, or `tego shell`) it is the Linux
command and only prints the link, so the guide's Ready panel says "Did not open? Type exit, then run tego dashboard on your
Mac."

A busy machine may take a while to start it: a line says so, and Ctrl-C leaves the wait. When the dashboard does not start,
the last lines of its log are printed. A dashboard that was killed (by `kill -9`, or by the kernel when memory ran out) leaves
its unit failed; `tego dashboard` clears that and starts a new one, and `tego doctor` warns about it.

The dashboard hides a credential it recognises by its shape: an authorization header, a flag or key named like a secret, a
password in a URL, a private key, the token formats of about twenty common services. A secret in any other shape shows as
written, and the record keeps every command as the agent ran it, so keep such a file out of the agent's reach with `deny_read`
(the limit is GAPS A20).

## Supervise an agent

| Command | What it does |
|---|---|
| `tego run <agent>` | Runs the agent under its rules: in the project `tego setup` linked to it, from any folder, or else in the folder you are in. Ctrl-C asks it to stop; a second one within two seconds ends it at once. [More](#a-run-its-lines-logins-and-keys). |
| `tego session list` | Lists the running sessions and the newest 20 others: name, agent, status, when it started and how many actions Tego blocked. `--all` lists every session. |
| `tego session show <session>` or `--last` | Shows what the session did and what Tego blocked. |
| `tego session stop`, `pause`, `resume <session>` | Stops, pauses or resumes a running session. |

### A run: its lines, logins and keys

**What it prints.** On a terminal, a start line and, when the run ended well, three end lines: that it finished and at which
protection level; what Tego refused, asked and wrote, and that the record checks out; where the rest is, with what that level
does not count. A run that needs more said keeps the full summary. Of the warnings about its rules, a terminal counts in one
line only the notes on how exactly this protection level enforces them. Every other one is printed in full: a refusal or a
limit that does not hold in this run, a built-in default that is switched off (`deny_read: []`), a socket that lets the agent
out of the run, rules with no `net:` section. Piped stderr and `-v` keep the detailed output, and `tego rules check` prints
every note.

**Saved logins.** From the logins `tego setup` saved in `~/.config/tego/agent.env`, a run loads only those of the agent it
starts (the contract's `harness`, or the command's name when it is `auto`): Claude Code's for a Claude Code run, Codex's for a
Codex run, Pi's for a run of `pi`, none for a run of any other program. A saved login that the contract's `env.pass` or
`env.keep` names is loaded too. The agent's own is loaded when the contract has a pass list or names it in `env.keep`, since a
run with no pass list leaves out what looks like a credential. The run's first lines name the saved logins it did not pass,
and say to name one in `env.keep` to pass it on purpose. At a terminal, a run of any other program says so only with `-v`, or
when the program ended with an error. A variable already set in the environment wins and is never named,
and a file that is not your own private file is ignored with a reason. A run's rules always refuse the agent a read of that
file.

**Ctrl-C and Ctrl-\\.** Either one asks the run to stop. On a terminal Tego prints one line: the agent has its `stop_grace` to
finish, and pressing again ends it at once. A second press of either within two seconds does that. The record says the signal
that asked: 2 for Ctrl-C, 3 for Ctrl-\\. While Tego is still preparing a run, and in `tego setup` and the dashboard, Ctrl-\\ keeps
the terminal's default: a dump of Go's goroutines and exit status 2.

### Reading what a run did

A path in a run's record is the name the program asked for, joined to the folder it asked from, whether or not a file of
that name is there. Python, for one, opens a file called `<unknown>` when it reports a syntax error in code it was handed
as text (`ast.parse` does), so a run of a Python program can show reads of `<unknown>` in its work folder. The file is
not there and nothing was read.

One refusal can show as two lines in `tego events <run> --verdict refused`: the action itself (the open, say) and a
`refused` line with its reason. Count refusals with `tego session show <run> --json`, whose `refusals.total` counts it
once. Which actions have a line at all depends on the run's [record, full or summary](contracts.md#full-or-summary-record).

## Write the rules

| Command | What it does |
|---|---|
| `tego rules create [flags]` | Creates a rules file (`agent.yaml`) in a project, from presets. See [presets.md](presets.md). |
| `tego rules edit <agent \| file>` | Opens the rules file in `$EDITOR`, checks your edit, and saves it only when it passes. It says what the next run may now do more, or less. [More](#what-an-edit-says). |
| `tego allow <host> [<agent>]` | Lets the agent of this folder, or the one you name, reach one more host from its next start on. It shows the line it adds and asks once (`--yes` answers it). `<host>:<port>` for a port other than 443, `@npm` for a registry. `tego rules undo` takes it back once a session here has run those rules. |
| `tego rules check <agent \| file>` | Checks a rules file and shows what it enforces. By agent name it checks in the project `tego setup` linked, from any folder; `tego rules edit` does the same. |
| `tego rules import <file \| https link>` | Saves a rules file, or one downloaded over https, to your saved rules, where `tego setup` offers it ("Use saved rules") and `tego run <name>` finds it. It checks the rules' form, not this machine: `tego rules check <name>` does that once your tools are installed. Rules of the same name are replaced only when you answer yes, or with `--force`; either way it first lists what the new rules allow more and less, and the old rules are kept beside the new ones as `<file>.bak`. `tego rules undo` can give them back once a session here has run that rules file; before that, copy the `.bak` file back. In a project's folder, importing the file that already is that project's rules changes nothing and says so. On a Mac a Mac file is copied into the VM for you. |
| `tego rules learn <session>` | Proposes a rules file from what a session did; `--save <name>` saves it as an agent. |
| `tego rules history <agent>`, `tego rules undo <agent>` | Lists the changes made to an agent's rules, and takes the last one back. |
| `tego contracts` | Lists your saved rules and says of each whether it still checks. `tego contracts show <agent>` shows one. |

### What an edit says

A saved edit is an entry of the change history, and the old text is kept as `<file>.bak`. `tego rules undo` can give it back
once a session here has run that rules file. A file the history cannot keep is saved, and the output says that it cannot be
undone. Nothing is asked: your edit stands. After it, `tego rules edit` prints the warnings the edit brought, and one of these
lines:

- **It allows more:** `! This edit allows more from the next run: ...`, for example a new write entry; "the rules say net:
  {mode: open} now, so every IP destination is allowed" when the edit wrote that form; or "the rules have no env.pass list now,
  so the agent gets every variable of yours that env.deny, Tego's own refusals and the credential filter do not remove" when a
  section went with the edit (a file cut short at a line `...`, which ends a YAML document, still checks). A `net:` section that
  went with the edit opens nothing: the rules then get the default section, which allows less, and the `net-default` warning
  says so.
- **It allows less:** `This edit allows less from the next run, no longer: Call the tool delete_repo of the server github`.
- **Tego cannot compare it:** `! This edit changes rules Tego does not compare (...)`. That is so for an `env.set` value,
  `net.listen`, another MCP server, models and others, for an entry that names a program not installed here, and for a refused
  write that may lie in a folder of a saved agent with no linked project. An edit of a file that did not compile before says that
  it was not compared. Both point to `tego rules check`.

From inside a run these do not change rules (`[governed]`): `tego allow`, `tego rules import`, `tego rules edit`,
`tego rules create --force` over a file that is there, `tego rules learn --save`, `tego rule` (`--dry-run` still
previews), and `tego rules undo` where the change would let the next run do more. `tego stop` and `tego gc` are for
the person: from inside a run both are refused in the same way.

## Check this machine

| Command | What it does |
|---|---|
| `tego machine check` | Checks what this machine can enforce. |
| `tego machine test` | Runs Tego's self-check. |
| `tego scan` | Lists the agents running or installed here, and changes nothing ([scan.md](scan.md)). |

## Everything else

`tego help -a` lists these by group:

- **Answer what a session asks:** `ask`, `approve`, `deny`, `alternate` ([ask-first.md](ask-first.md)).
- **Change a running session's rules:** `block`, `unblock`, `rule`, `rules <session>`.
  (`grant`, `lift` and `restore` are part of Tego for teams.)
  On a command refused because the rules list only some of that program's commands, `tego rule <session> <line>
  --allow --command` adds that one command to `exec.allow` (a group of commands such as `kubectl set`, or a command
  line the record cut, is refused), and `--allow` alone says why an entry for the program would not allow it.
  `tego rule` compares the rules before and after and prints the direction (narrows, widens or mixed). A change that is
  not narrowing lists what it allows and asks before it writes; without a terminal add `--yes`. Inside a session
  nothing is written; `--dry-run` still shows the change.
- **Read the record:** `events`, `drift`, `measure`, `status`, `gc`.
- **Record another program:** `watch`.
- **Tools for agents:** `mcp`, `dns`.
- **About Tego:** `serve`, `version`, `licenses`, `update`, `uninstall`.

## Remove Tego

| Command | What it does |
| --- | --- |
| `tego uninstall` | Lists what it will remove and asks once. Removes the units `tego setup` and `tego dashboard` made (`tego-dashboard`, the clean-up timer), the installed `tego` and `tego-control`, the line an older `tego start` added to `~/.bashrc` (if it is there), the logins it made for Codex (a login's folder that is not in its list stays, and the last screen names it), and the dashboard's own files. The sample project `tego setup` made goes too while it is untouched: Tego made the folder, its files are as Tego wrote them, nothing else is in it and no agent kept sessions or settings there. Otherwise it stays, and the last screen says why. It keeps your records (`~/.tego`) and contracts (`~/.config/tego`) unless you answer yes to a second question, and your own `tego-agent@` services unless you answer yes to a third. Both default to no. A service and its timer go together, and a service you keep keeps the two programs it runs: the last screen then says "Tego is not fully removed", lists what remains and gives the one command that finishes it (`tego uninstall --stop-agents`). It says whether linger is still on; only `--everything` turns it back off, and only when it was off at install. |
| `tego uninstall --yes` | The same without the first question, for scripts. It still keeps your records and agent services; `--delete-records` and `--stop-agents` answer the other two questions. Without `--yes`, `--delete-records` is asked about by name, and Enter means no. |
| `tego uninstall --everything` | The way back to the machine as it was before Tego (with `--yes` in a script). It also deletes your records, contracts and services: its one question names them, and Enter means no. It removes what Tego's own list (`~/.config/tego/created.json`) says it made: the sample project while it is as Tego wrote it (a file you changed is named and asked about again), its copies of your start-up files, folders it made once they are empty, a project's `.tego` folder that holds nothing of yours (the sample project's too; with such a folder go the sessions, settings and sign-in an agent left in its `.tego/claude` and `.tego/pi`), the Node.js `tego setup` fetched for an agent (`~/.local/share/tego/nodejs`, with the agent in it and its links in `~/.local/bin`; packages you installed with its `npm` are named and asked about again), the folders `tego setup` made for Codex's login, with Codex's settings and sessions under Tego, and linger turned back off only when Tego itself turned it on (linger you had on, or turned on yourself, stays on; the last screen names the command if it is on and Tego cannot tell). The list goes last. The last screen says "Nothing that Tego made remains on this machine", or what stays and why. Without the flag, `tego uninstall` asks one more question (default no) when the list names something. |
| `tego update` | Says which Tego is installed and where, shows the installer's own line for your system, asks, and runs it; the installer does the download and every check. `--check` only reports. With no terminal it prints the line and exits 2. `--version vX.Y.Z` names the version: from a release candidate it is needed (the latest release can be older than the candidate, so nothing runs without it), and a version older than the Tego you have needs a typed yes. It names the runs still going on the old build afterwards. |

A system-wide install (files owned by root, `/etc/tego`, system units) is not removed by this command: it prints the exact `sudo` lines instead. On a Mac, `tego uninstall` runs on the Mac and also asks about Tego's VM. On Windows it removes Tego's Linux and everything in it, records included. See [Remove Tego](../../README.md#remove-tego).

## Older names

The older names keep their flags and exit codes. Guidance uses the new names, including command strings in JSON next-step and `fix` fields. `tego start` is retired: `tego setup` is the guide. In a terminal it opens the guide; `--json` and `-v` keep its checklist. Terminal `tego run` output also changed as described above; piped stderr and `-v` retain its previous output. See [the changelog](../CHANGELOG.md).

| Older name | Same as |
|---|---|
| `tego init` | `tego rules create` |
| `tego compile` | `tego rules check` |
| `tego learn` | `tego rules learn` |
| `tego receipt` | `tego session show` |
| `tego stop`, `pause`, `resume` | `tego session stop`, `pause`, `resume` |
| `tego doctor` | `tego machine check` |
| `tego test` | `tego machine test` |

On a Mac, the VM shares no Mac folders by default, including your home and `/tmp/lima`. Projects and Tego records
live in the VM home. [A folder you share with the VM](../install/macos.md#folders-services-and-the-network) lets an agent read Mac files there, including secrets;
a writable mount also lets it change them when its contract permits it.
