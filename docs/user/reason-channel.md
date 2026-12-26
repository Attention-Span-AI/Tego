# Why was my agent refused? The reason channel

When Tego refuses something an agent does, the agent's system call fails: a file or exec refusal is `EACCES` or
`EPERM`, and a refused command commonly exits with status 126. The errno alone does not say that a contract
decided, so Tego also tells the agent why, in three ways.

## 1. The ledger

Every refusal is a `refused` line in the run's ledger, with its reason code and the rule. `tego events --last`
prints the last one. The ledger is the authoritative record; the two channels below are hints for the agent.

## 2. The reason file

Inside the run, `$TEGO_REASON` names `last-refusal.json`: the latest refusal, a count of every refusal of the run,
and the newest 32, each with its seq, reason code, rule and one sentence. Any harness or script in the run can read
it. It follows the ledger: a refused call's line can be written just after the agent saw the refusal (at tier
landlock Tego answers the call, then writes the line), and the file is rewritten at most every 10 ms after that, except that the first four refusals after a quiet moment, such as the open and the unlink one refused Write draws, are
written at once. On a busy machine the two delays together can reach tens of milliseconds. A script that reads the file right after a refused call may not find that refusal yet: wait
for a `refusals` count above the one you last read, with a bound. The file never lists a refusal the ledger does
not hold. It also leaves out a refused connect to the sockets of the user and group database lookups the C library makes on its own
(the name-service daemon's socket, SSSD's user and group pipe, systemd's user database), which the agent did not ask for
and cannot act on, and its `refusals` count leaves them out too; the ledger, `tego events` and the receipt still have
every one. A refused connect to D-Bus or to systemd-resolved and a refused DNS query are still told.

**Reads Landlock refuses.** At tier landlock under `record: summary` or `off`, a read of a `deny_read` file (an
`~/.ssh` key, a `.env`) fails with `EACCES` and, by default, leaves no refusal here: the seccomp filter does not tell
tego of read opens, because doing so costs every open. `reason.reads: on` in the contract turns it on: every read open
is then told to the supervisor, and a refused one is one refusal here, `read-denied`, with `mechanism: landlock`. The
default, `reason.reads: auto`, is off because we measured it (ADR 0077): about 17 µs more per open, and the offline
Claude Code workload ran 19 % longer (more on a loaded box). `tego rules check` prints `reason-reads-off` with these
figures, and `run_start.reads_notified` says whether a run's reads were told to tego and why. A run that holds its reads
(`fs.reads`, ADR 0069) or runs under `record: full` records such a refusal whatever this key says.

## 3. The Claude Code hook

`tego hook claude-code` is a Claude Code command hook. At
session start it tells Claude the run's facts (the Linux kernel and Tego's supervisor enforce the contract from
outside the agent, the contract is fixed, what a refusal looks like, where the reason file is), then reports pending
refusals as run context. After each tool call, after a batch of parallel calls, and
when Claude would stop, it prints the refusals that belong to its session and that no hook has claimed yet, as a note beside the tool
result, in sentences such as:

```
Tego, this run's access control, refused 1 action:
Scope: whole run, including startup and background work; tool call and session attribution unavailable.
- Tego refused open "/home/user/out.txt": this run may not write to that path (no rule allows it).
```

The words in brackets say why. When a rule of the contract refused the action, they name it: `(rule fs.deny_read[~/.ssh/])`.
When no rule names a write, a delete, a rename, a new folder or a read, they say `(no rule allows it)`. A sentence that
already says "not allowed" (a program, a destination) has no brackets then. In the reason file's `rule` key, the ledger
and the JSON outputs that case is still `unmatched`. Earlier versions told the model `(rule unmatched)`: change
an agent's instructions if they quote those words.

A start that no entry lists, of a program some entry does let start, is told apart from a program no entry names. It
is refused under `exec.args[<name>]` and reads:

```
- Tego refused exec "/usr/local/bin/kubectl": this run's rules list the names and commands that may start, and this start of that program is not among them (rule exec.args[kubectl]).
```

That is the sentence for a tool the rules name with command words (`"kubectl get"`: `kubectl` may run its listed
commands, and this one is not listed). It is also the sentence, on a system whose core tools are one program file, for
a name no entry grants (`rm` beside a granted `ls`): that name may not start at all, and the refused line carries
nothing that tells the two apart, so one sentence that is true of both is told. A start of Tego's own binary other
than the run's hook command (`exec.harness-hook[...]`) reads the same.

The note covers refusals of the whole Tego run that belong to this session, including its background work. Its
place beside a tool result does not mean that tool caused every refusal. The reason file lists, for most refusals,
the process that was refused and its ancestors; a hook takes a refusal as its session's when its harness (its
nearest ancestor that is not a shell) is among them, so one session's hook does not take another session's
refusal; when sessions nest, the inner one's refusals are its own. A refusal with no ancestry (one the kernel recorder's ring or
the fanotify listener wrote, or one whose process had already exited when Tego read it), or whose ancestry names no
session that has a hook (a process left behind by a session that ended), belongs to nobody in particular and goes to
whichever hook claims it first. Any process of the run can rewrite the hook's state file, so this keeps honest sessions
apart and does not hold against a hostile process of the run.
Only the run's first SessionStart claims its pending report. Later starts preview pending refusals without
advancing a cursor or the delivery counts; these previews may repeat until a tool or Stop hook claims them. Pending
refusals are labelled as pending when the hook read the file. A startup refusal published later can still arrive
beside a tool, with the same scope note.

A claim takes two steps. The hook records the claim, prints the note, and then marks the claim printed. Printed
means the hook's output was written to the harness without error; Tego cannot see whether the harness passed it to
the model. A hook stopped before it marked the claim printed (killed, timed out, or its output write failed) leaves
the refusal for the next hook of the same session, which may then print it twice. The ledger holds every refusal.

With nothing new a tool or Stop hook adds nothing; SessionStart still states the run's facts. A refusal the reason
file did not list yet when the hook ran (see the reason file above) stays eligible for a later hook once it does,
one tool call or one turn later. When no hook runs after that (the session's last turn), it is not told, and the
ledger still holds it. A note at the end of a turn keeps Claude going once; when Claude would stop again, the hook
stays silent, and refusals that came meanwhile stay pending for the next tool call. A print-mode run (`claude -p`)
gets no note at the end of the turn: it prints its last message, and the turn a note adds would take the place of the
task's answer. It reads only the reason file
and its own state (and the few files every Go program reads at start), never your home or Tego's configuration,
so it never causes a refusal of its own. Outside a Tego run it does nothing at all.

Tego installs the hook for you when the run's command is `claude` (or the contract says `harness: claude-code`). It
writes a settings file for this run only, in the run's runtime directory, and starts Claude Code as
`claude --settings <that file> ...`, followed by your own arguments. Your `~/.claude`, `CLAUDE_CONFIG_DIR` and the
project's `.claude/` are not touched, so the hook is gone when the run ends. If you pass your own `--settings`,
Tego merges it into that file: your keys and hooks stay, and Tego's hook is added after yours. Claude Code
rejects the whole file if one of your values is invalid (Claude Code 2.1.310 prints "These settings files did not
load"), and Tego's hook goes with it: the run still says the hook was provisioned, so check that message. Give it inline
(`--settings '{"model": "..."}'`) or as an absolute path. A path the contract's `deny_read` covers is refused before
the run starts (exit 125); pass it inline or set `harness: none`. When Tego runs as root it installs no hook at all
(the run has no runtime directory, and run_start says `reason-unavailable`), so claude gets your arguments, your own
`--settings` included, as you wrote them. The record names it with a gap line and the run's receipt with a note ("the agent
was not given the reasons for its refusals"); nothing the run did went unrecorded, so the receipt's counts and coverage are
whatever the rest of the record leaves them.

The settings file always sets `"disableAllHooks": false`. It outranks your user settings and the project's
`.claude/` files, so a `true` there (or one the agent writes during the run) cannot switch the hook off. It also means
your own hooks from those files run, even if you switched them off there. Your organization's managed settings still
win: if they turn hooks off, or allow only managed hooks, the hook does not run, though the run says it is
provisioned. The agent still has `$TEGO_REASON`, and the ledger still records every refusal.

Safe mode (`claude --safe-mode` or `CLAUDE_CODE_SAFE_MODE=1`, in the environment or in your own `--settings`
`env`) loads none of these hooks, and bare mode (`claude --bare` or `CLAUDE_CODE_SIMPLE=1`, in the same places)
runs no hook at all, so Tego refuses either run (exit 125); drop the flag and the variable, or set `harness: none`.
The settings file sets `CLAUDE_CODE_SAFE_MODE` and `CLAUDE_CODE_SIMPLE` to `"0"` in its `env`, so a project's
settings cannot switch either mode on during the run.

Give `--settings` before any `--` in the command. Claude Code reads a `--` that follows an option which takes a
value (`--model --`) as that value, so Tego cannot tell whether a `--settings`, `--safe-mode` or `--bare` after a
`--` is a flag or a prompt, and refuses the run (exit 125).

If your command is a wrapper script rather than `claude` itself, Tego leaves its arguments alone and sets
`TEGO_CLAUDE_SETTINGS` to the file's path; have the wrapper pass --settings "$TEGO_CLAUDE_SETTINGS" to claude. The
Agent SDK takes the same path as its settings.

A contract with an `exec: allow` list that does not name tego gets the hook all the same: the launcher grants the
hook's exact command line for that run and no other tego command, and `run_start` says so (`harness.hook` granted,
`exec.harness-hook[<tego binary>]` under `runtime_grants`; ADR 0064). Where that grant could be turned against the
run, such as a write or `fs.ask` entry over the tego binary, the hook is left out with a `harness-hook-refused`
warning and the agent still has `$TEGO_REASON`. The hook is also left out when the contract's own rules would refuse
the tego binary.

The hook also has a `--mode stderr`, for a hook you wire by hand: it prints the same text on stderr with exit 2,
which Claude Code shows to Claude after a tool call and at the end of a turn. Tego's own settings file always uses
the default, `--mode json`.

## 4. The Pi extension

Pi (the terminal agent whose command is `pi`) has no hooks file. Tego gives it the same notes through an extension:
when the run's command is `pi` (or the contract says `harness: pi`), Tego writes one file for this run only,
`tego-pi.js` in the run's runtime directory, and starts Pi as `pi -e <that file> ...`, followed by your own
arguments. Your `~/.pi/agent`, `PI_CODING_AGENT_DIR` and the project's `.pi/` are not touched, so the extension is
gone when the run ends. The extension starts `tego hook pi`, the command of section 3 under another word, and adds
what it prints to what the model reads: to a tool's result when the refusal is known by then, otherwise as a message
before the next request, and once, before the first prompt, the run's facts with what was refused before it. When Pi
would stop, a refusal listed since the last tool call is told in a message that keeps Pi going, once for a prompt: when
Pi would stop again the extension stays silent, and what came meanwhile waits for the next tool call. A run in print
or JSON mode (`pi -p`, `--mode json`) gets no such message, as `claude -p` gets none: the turn it adds would take the
place of the task's answer. In the full-screen interface one line also tells you, the person, the first refusal of such a
message and how many it holds; the message itself is for the model. A `pi` subcommand (`pi install`, `pi auth`, `pi mcp` and the others) starts no session and
gets no extension. A wrapper script in place of `pi` keeps its arguments and gets `TEGO_PI_EXTENSION`; have it pass
-e "$TEGO_PI_EXTENSION" to pi. The grant of the hook under an `exec: allow` list is the one described above. The
[Pi page](pi.md) has the rest: Pi's model route, its sign-in and what stays protected.


Built-in refusals name `builtin.host_ipc`, `builtin.tego_surface` or `builtin.other_tty` in the existing
`rule` field. An allow entry cannot override them. Read the [built-in refusals](built-in-refusals.md)
for the fixed exceptions and the datagram and kernel-only recording limits.
