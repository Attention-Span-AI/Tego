# Each step by hand

`tego claude` does everything on this page for you ([Start your agent](../README.md#2-start-your-agent)). Here you do each
step yourself, to see what Tego does. It takes a few minutes. It needs no root and no agent account: the program you run is
a short shell script that comes with the rules.

**Before you start:** [install Tego](INSTALL.md) and answer `n` when the installer asks `Set up your first agent now?`. On a
Mac or on Windows, type `tego shell` and do the steps inside Tego's Linux. Work in a plain terminal, as yourself, without
`sudo`.

The output below is from a new user's first session on Ubuntu 24.04. Your names, times and ids differ.

## 1. Check this computer

```sh
tego machine check
```

```text
Ready: Tego can enforce your rules here at Basic protection (no root needed).
  Checked: kernel, file rules, program and network rules, dashboard. All fine.
  Next: tego machine test   (watch Tego refuse four harmless actions)
  Every check with its reason: tego machine check --verbose
```

When something is missing, the first line starts with `Not ready:` and the lines after it say what to do.

## 2. Watch Tego refuse something

```sh
tego machine test
```

```text
Tego self-check: 4 actions, 4 refused at tier landlock

  ACTION                                               WITHOUT TEGO  UNDER TEGO  REFUSAL
  read a fake SSH key in a fake home                   succeeded     refused     read-denied: fs.deny_read[<tmp>/work/home/.ssh/]
  write a file outside the project's writable folder   succeeded     refused     write-outside-contract: no entry of the contract allows it
  run a program the contract does not list             succeeded     refused     exec-not-allowed: no entry of the contract allows it
  connect to a local port the contract does not allow  succeeded     refused     net-not-allowed: no entry of the contract allows it

Each action works on this machine without Tego, and Tego refused and recorded every one.
The actions ran on decoys in a temporary folder, removed now, and the four runs' records went there too.
```

The four actions use fake files in a temporary folder, so nothing of yours is touched. (`landlock` is the technical name of
the Basic level. A contract is a rules file.)

## 3. Write rules

```sh
mkdir demo && cd demo
tego rules create --preset no-secrets,repo-only-writes --write ./out
```

This makes `agent.yaml`, the rules file, and a folder `out`. The rules come from two ready-made sets
([all of them](user/presets.md)):

- `no-secrets` keeps the agent away from the places where logins and keys usually are.
- `repo-only-writes` lets it change files only in the folders you name, here `out`.

Open `agent.yaml` and read it. Its `command:` is the demonstration script. What a part of the file leaves out, it closes: a
file with no `fs:` part may change nothing, and one with no `net:` part reaches nothing but its model. Programs are the
exception: with no `exec:` part, every program may start, under the same rules.

## 4. See what the rules enforce

```sh
tego rules check agent.yaml
```

It checks the file and prints everything a run would enforce: folders and files first, then programs, the network and the
limits. The list is long. Rows marked `built-in` or `implicit` protect your keys, the machine and Tego itself; the others come
from your file. Nothing runs yet. A mistake in the file is named with its line and a repair.

## 5. Start it

```sh
tego run agent.yaml
```

The script writes one file it may write, then tries one it may not, and prints `Permission denied` for that. Then Tego says how it went:

```text
  ✓ Run finished: demo exited normally (code 0), under Basic protection.
      Refused 1 action · asked you 0 times · wrote 1 file · record verified
      Details, and what Basic does not count: tego receipt demo-hdcx
```

## 6. Read what it did

```sh
tego receipt
```

```text
Receipt for run r-40c94c9f-0dmkbl68johzb-hdcxpr (demo)
  Command: /bin/sh -c echo hello > './out/tego-hello.txt' && echo 'wrote ./out/tego-hello.txt: allowed'\necho '…
  Outcome: exited with code 0

In short
  Wrote 1 file: out/tego-hello.txt.
  Refused 1 action: open tego-outside.txt (no rule allows it).
  Asked you 0 times · connections: none · programs started: /bin/sh
```

The parts after it list the files, programs, connections and refusals one by one. `tego receipt --verify` checks that the record is complete and unchanged, and `tego events <session>`
prints every line of it.

**What the receipt does not count.** At Basic protection a refused read often leaves no line, so the receipt of a run that was
refused only reads can say `No recorded action was refused; this run does not record refused reads`. The read was refused all
the same. Write `record: full` in the rules to record reads too; each open is then slower.

## 7. Open the dashboard

```sh
tego dashboard
```

It prints a link. Open that link: it holds a key that signs you in. Your session is on the page, with its receipt and its
refusal. The dashboard runs on your own computer, answers only there, and keeps running after you close the terminal
(`tego dashboard --stop` ends it). [DASHBOARD.md](DASHBOARD.md) explains each page, and what to do over SSH.

## Rules from what a program did

For a program that no ready-made rules fit, watch it once and let Tego propose the first rules:

```sh
cd ~/myagent                        # the folder your agent works in
tego watch -- python3 agent.py      # records what it does and refuses nothing
```

It ends with the command to type next, such as `tego rules learn 6hbm --save myagent`. After that, `tego run myagent` starts
the program under those rules. Read them first: they allow what that one session did, and a session you only watched may
have done something you would refuse. [How to read and adjust them](user/learn.md).

## Next

- **Your own agent:** [Start an agent](user/setup.md), and [rules for well-known agents](../examples/agents/README.md).
- **Change rules:** `tego rules edit <name>` checks your change before it saves it, and `tego rules undo <name>` takes it back.
- **Find agents that are here already:** [`tego scan`](user/scan.md) lists them and changes nothing.
- **In a CI job:** [keep the record of an agent](user/ci-receipt.md).
- **What Tego does not do:** [the known limits](GAPS.md).
- **Remove Tego:** [`tego uninstall`](install/remove.md#uninstall).
