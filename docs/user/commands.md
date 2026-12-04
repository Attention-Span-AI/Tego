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
| `tego setup` | Sets up your first agent in four steps: the agent, its login, its project and its rules. It looks at the machine first: an installed, signed-in agent is the first choice, and with none the first choice is a demonstration agent that needs no account, which the guide then runs once as the first governed run. Ctrl-C leaves an installer or a sign-in and returns to the question. Then it starts the dashboard, prints its sign-in link on Linux and shows the command that starts your first session. On a Mac it runs inside Tego's Linux VM, opens the dashboard in your Mac browser and leaves you in the VM project. |
| `tego dashboard` | On Linux it starts or reuses the dashboard and prints its sign-in link for you to open. On a Mac it runs the dashboard in Tego's VM and opens it in your Mac browser. A dashboard that was killed (by `kill -9`, or by the kernel when memory ran out) leaves its unit failed; `tego dashboard` clears that and starts a new one, and `tego doctor` warns about it. `tego dashboard --stop` stops the dashboard. |
| `tego shell` | On a Mac only: opens a shell in Tego's VM, in the project `tego setup` set up last. |

## Supervise an agent

| Command | What it does |
|---|---|
| `tego run <agent>` | Runs the agent under its rules. When `tego setup` linked the agent to a project, it runs there from any folder and says so; otherwise run it from the project folder. With terminal stderr it prints a start line and, when the run ended well, three plain end lines (that it finished and at which protection level; what Tego refused, asked and wrote, and that the record checks out; where the rest is, with what that level does not count); a run that needs more said keeps the full summary. Piped stderr and `-v` keep the detailed output. Before it compiles the rules it loads, from the logins `tego setup` saved in `~/.config/tego/agent.env`, only those of the agent the run starts (the contract's `harness`, or the command's name when it is `auto`): Claude Code's for a Claude Code run, Codex's for a Codex run, none for a run of any other program, plus any saved login the contract's own `env.pass` names; one line on the run's first lines names the saved logins it did not pass and says to name one in `env.pass`, or export it in your own shell, to pass it on purpose. A variable already set in the environment wins and is never named, and a file that is not your own private file is ignored with a reason. A run's rules always refuse the agent a read of that file. While a run is up, Ctrl-C asks it to stop: on a terminal Tego prints one line saying the agent has its `stop_grace` to finish and that pressing again ends it at once, the record says the signal that asked (2), and a second Ctrl-C or Ctrl-\ within two seconds ends the run at once. While a run is up, Ctrl-\ asks it to stop: on a terminal Tego prints one line saying the agent has its `stop_grace` to finish and that pressing again ends it at once, the record says the signal that asked (3), and a second Ctrl-\ or Ctrl-C within two seconds ends the run at once. Ctrl-\ pressed while Tego is still preparing a run, or in `tego setup` or the dashboard, keeps the terminal's default: a dump of Go's goroutines and exit status 2. |
| `tego session list` | Lists sessions: name, agent, status, when it started and how many actions Tego blocked. |
| `tego session show <session>` or `--last` | Shows what the session did and what Tego blocked. |
| `tego session stop`, `pause`, `resume <session>` | Stops, pauses or resumes a running session. |

## Write the rules

| Command | What it does |
|---|---|
| `tego rules create [flags]` | Creates a rules file (`agent.yaml`) in a project, from presets. See [presets.md](presets.md). |
| `tego rules edit <agent \| file>` | Opens the rules file in `$EDITOR`, checks your edit, and saves it only when it passes. A saved edit is a change-history entry (the old text is kept as `<file>.bak`), so `tego rules undo` can give it back; a file the history cannot keep is saved and the output says it cannot be undone. |
| `tego rules check <agent \| file>` | Checks a rules file and shows what it enforces. By agent name it checks in the project `tego setup` linked, from any folder; `tego rules edit` does the same. |
| `tego rules import <file \| https link>` | Saves a rules file, or one downloaded over https, to your saved rules, where `tego setup` offers it ("Use saved rules") and `tego run <name>` finds it. It checks the rules' form, not this machine: `tego rules check <name>` does that once your tools are installed. Rules of the same name are replaced only when you answer yes, or with `--force`. On a Mac a Mac file is copied into the VM for you. |
| `tego rules learn <session>` | Proposes a rules file from what a session did; `--save <name>` saves it as an agent. |

## Check this machine

| Command | What it does |
|---|---|
| `tego machine check` | Checks what this machine can enforce. |
| `tego machine test` | Runs Tego's self-check. |

## Everything else

`tego help -a` lists these by group:

- **Answer what a session asks:** `ask`, `approve`, `deny`, `alternate`.
- **Change a running session's rules:** `block`, `unblock`, `grant`, `lift`, `restore`, `rule`, `rules <session>`.
- **Read the record:** `events`, `drift`, `measure`, `status`, `gc`.
- **Supervise other programs:** `watch`, `adopt`, `agents`. `adopt` and `agents` need root: run them with sudo.
- **Tools for agents:** `mcp`, `route`, `dns`.
- **About Tego:** `serve`, `version`, `licenses`, `update`, `uninstall`.

## Remove Tego

| Command | What it does |
| --- | --- |
| `tego uninstall` | Lists what it will remove and asks once. Removes the units `tego setup` and `tego dashboard` made (`tego-dashboard`, the clean-up timer), the installed `tego` and `tego-control`, the line an older `tego start` added to `~/.bashrc` (if it is there), and the dashboard's own files. It keeps your records (`~/.tego`) and contracts (`~/.config/tego`) unless you answer yes to a second question, and your own `tego-agent@` services unless you answer yes to a third. Both default to no. A service and its timer go together, and a service you keep keeps the two programs it runs: the last screen then says "Tego is not fully removed", lists what remains and gives the one command that finishes it (`tego uninstall --stop-agents`). It says whether linger is still on; only `--everything` turns it back off, and only when it was off at install. |
| `tego uninstall --yes` | The same without the first question, for scripts. It still keeps your records and agent services; `--delete-records` and `--stop-agents` answer the other two questions. |
| `tego uninstall --everything` | The way back to the machine as it was before Tego (with `--yes` in a script). It also deletes your records, contracts and services, and removes what Tego's own list (`~/.config/tego/created.json`) says it made: the sample project while it is as Tego wrote it (a file you changed is named and asked about again), its copies of your start-up files, folders it made once they are empty, a project's `.tego` folder that holds nothing of yours, and linger turned back off when it was off at install. The list goes last. The last screen says "Nothing that Tego made remains on this machine", or what stays and why. Without the flag, `tego uninstall` asks one more question (default no) when the list names something. |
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
live in the VM home. [Explicit mounts](../INSTALL.md#macos) let an agent read Mac files there, including secrets;
a writable mount also lets it change them when its contract permits it.
