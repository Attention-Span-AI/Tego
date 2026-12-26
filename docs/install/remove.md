# Update and remove Tego

[The install guide](../INSTALL.md) has the two commands. This page says what they do and what stays.

- [Update](#update)
- [Uninstall](#uninstall): [Linux](#linux), [macOS](#macos), [Windows](#windows)

## Update

```sh
tego update
```

It says which Tego is installed and where, prints the installer's own line for your system (the line the install guide gives, with the
version you are on), asks, and runs it. The installer does everything that matters: it checks the checksums and who published
the release, runs the new program once, and only then replaces the old one. `tego update` adds no check of its own and weakens
none; running the line yourself does the same thing. The one difference is that `tego update` downloads the installer script first
and runs it only when all of it arrived: a failed or empty download changes nothing and says `Not updated: the download failed`
(a non-zero status), where the line typed by hand could run half a script. Installer settings found in your environment
(`TEGO_BASE_URL`, `TEGO_API_URL`, `TEGO_VERIFY`, `TEGO_CHECKSUMS_SHA256`, `TEGO_YES`) are shown before the question and passed on, so a
mirror keeps working; other `TEGO_` variables are not passed. A `TEGO_VERSION` left exported stops `tego update` with a line telling
you to name the version (`tego update --version vX.Y.Z`) or unset it. `tego update --check` only reports and changes nothing. With
no terminal it prints the line and stops with exit status 2, since a person must type it.

- **Which version.** On a release it installs the latest release. On a release candidate (a name like `v0.2.0-rc.4`) it runs
  nothing by itself, because the latest release can be older than the candidate you have. You name the version: for example
  `tego update --version v0.2.0`. The versions are listed at
  <https://github.com/Attention-Span-AI/Tego/releases>. A version older than the Tego you have is installed only after you
  type `yes`.
- **What stays.** Your records, contracts, saved sign-ins, services and the list of what Tego made are not touched; the installer
  replaces the two programs by rename.
- **Runs that are going.** A run keeps the build that started it. After an update `tego update` names the runs still going on the
  old build; each keeps it until you restart it (`tego stop <run>`, then start it again). Nothing is interrupted.
- **If it fails.** The installer's own words say why (its exit statuses are in [Settings and exit statuses](linux.md#settings-and-exit-statuses)),
  and the old Tego is left as it was. Running the line again is safe: a second run of the same version only checks the files and
  says `Already up to date`, or repairs them.
- **Reinstall.** After `tego uninstall` that kept your records, the install line finds them and says so in one line
  (`Found the records of 3 earlier runs and your saved contracts: kept, and used again.`); the list of what Tego made is kept with them, so a
  later `tego uninstall --everything` still takes it all out. After `tego uninstall --everything` the next install is a first install.

## Uninstall

### Linux

```sh
tego uninstall
```

It shows what it will remove and asks once (`[Y/n]`). It removes:

- the user units `tego setup` and `tego dashboard` made: `tego-dashboard`, and the clean-up timer and job `tego-gc`;
- the installed `tego`, and the `tego-control` beside it when it is the one that `tego` was built with. Both are
  checked by name and by content first, and a program in a source checkout (a `go.mod` beside it) is left alone. They go
  only when no unit that starts them stays: a service you keep, or a unit of your own in `~/.config/systemd/user` that
  runs `tego`, keeps them (see below);
- the line an older `tego start` (a v0.2.0 release candidate) added to `~/.bashrc` to load your saved agent sign-ins,
  if it is there, and the installer's `PATH` line in a shell start-up file if one exists. Exactly what Tego added goes: that
  line, and the blank line it put before it when that blank line is still directly before it. Every other byte and the
  file's permission bits stay as they are, and a copy of the file as it was is kept beside it as `<file>.tego-backup`,
  named once on the last screen. The `PATH` line stays while `~/.local/bin` still holds other files, and the list says so;
- the dashboard's log, the guide's installer log, your saved sign-ins (`~/.config/tego/agent.env`, and the Codex login
  that `tego setup` keeps in `~/.local/share/tego`; they stay while a service of yours that logs in with them stays) and
  the last-project note.

It keeps, and asks about separately, each defaulting to **no**:

- **your records and contracts**: `~/.tego` (runs, chain anchor, logs, config) and `~/.config/tego` (your agents'
  contracts), and the `<file>.tego-backup` copies Tego made earlier of your start-up files, which it lists with them. The
  records are the proof of what your agents did, so deleting them is a second question of its own, and it
  refuses while a session is still running;
- **services you set up**: `tego-agent@<name>` instances, their planned restarts and the example unit files you copied
  into `~/.config/systemd/user` (`tego-agent@.service`, `tego-gc.service`, `tego-gc.timer`, and a timer of yours that
  starts one of them: a service and its timer are listed and removed together, whatever the timer's description says).
  It lists them and never stops one without your yes. With your yes it stops, disables and removes every one of them in
  the same step. Without it they stay, and so do `tego` and `tego-control`, since those services run them: a unit is never
  left to start a program that is gone. The last screen then does not say "removed": it says "Tego is not fully removed",
  lists what remains and gives the one command that finishes it, `tego uninstall --stop-agents`.

For a script, `tego uninstall --yes` answers the first question only. `--stop-agents` and `--delete-records` answer the
other two (`--delete-records` also deletes the copies of your start-up files). Without `--yes`, `--delete-records` still asks
once: the first question then names your records, and Enter alone means no. Run twice, it finds nothing more to do, and it
works when the dashboard or the units are already gone.

#### Remove everything

```sh
tego uninstall --everything
```

This is the way back to the machine as it was before Tego (add `--yes` in a script). It asks once, and because your records and
contracts go too, the question names them and Enter alone means no. It does what the two flags above do, and then removes what
Tego itself made outside its own folders. Tego keeps a list of those things, `~/.config/tego/created.json`
(mode 600), and writes each one into it when it makes it; the installer, which runs before Tego exists, leaves a small file beside
the programs, `~/.local/bin/.tego-created`, which `tego` adds to the list the first time it runs. Without the flag, `tego uninstall`
asks one more question at the end (default **no**) about the same things. It removes, and nothing else:

- the sample project `~/tego-sample`, file by file, while each file is still as Tego wrote it (it keeps a fingerprint of what it
  wrote), and with the copies Python compiled of these files when you ran the tests. A file you changed is named and asked about
  again (default: keep, and with `--yes` it is kept). A file Tego did not write is never touched, and then the folder stays;
- the copies `<file>.tego-backup` of your start-up files, while they are as Tego made them (a copy you edited is kept and named);
- what `tego setup` made for an agent in `~/.local/share/tego`: Codex's folders there, with its settings and sessions, and the
  Node.js it installed, with the agent in it and the links to it in `~/.local/bin` (it asks first when you installed packages of
  your own with that npm);
- folders Tego had to create (`~/.local/bin`, or `~/.local` when it did not exist either), once they are empty, and the empty
  `~/.config/systemd/user` and `~/.local/share/systemd/timers` that only unit files and timer stamps live in;
- the `.tego` folder Tego made in a project (`tego claude`, `tego init` or a session), when it holds only what sessions write
  there: `cache`, `tmp` and the folder of an agent, with its sessions, settings and sign-in. The list names each one and the
  agents in it; one with a contract of yours in it stays;
- linger, turned back off when it was off at install (Tego asks the system the way you could; if the system wants a password,
  the last screen gives the `sudo loginctl disable-linger` line);
- and last, the list itself, when nothing it names is left.

It never follows a link out of your home and never removes a file it cannot show it made. An install from before the list has none
of this to go by: `--everything` then removes only what it can show is Tego's (its own copy names, the empty unit folders) and
asks, default keep, about the sample project and `~/.local/bin`. The last screen says exactly what remains: `Nothing that Tego
made remains on this machine.`, or each thing that stays and why.

#### What remains after removal

After `tego uninstall --everything` nothing that Tego made remains, and the last screen says so; what it lists instead is what
stays and why (a file you changed, a folder with your files in it, a `PATH` line that another program of yours needs, linger the
system would not turn off). After the plain
`tego uninstall`, when the last screen says "Tego is removed", nothing of Tego starts or runs for you. What is still on the machine:

- your records and contracts in `~/.tego` and `~/.config/tego`, unless you said to delete them (by design: they are the
  proof of what your agents did), and with them `~/.config/tego/created.json`, the list of what Tego made, so that
  `tego uninstall --everything` still works after a reinstall;
- your saved sign-ins (`~/.config/tego/agent.env`), while a service of yours that logs in with them stays;
- `~/.local/bin`, the folder, empty of Tego. On Ubuntu, Debian and Fedora your distribution's start-up file puts an existing
  `~/.local/bin` first on the `PATH` of every new login shell, so the folder and that effect stay (a program you put there
  later is found before the system's). `tego uninstall --everything` removes it when the installer made it;
- the sample project `~/tego-sample`, if `tego setup` made it;
- in `~/.local/share/tego`, the settings and sessions of a Codex that ran under Tego (the login goes) and the Node.js that
  `tego setup` installed for an agent;
- your user's message bus (D-Bus), where Tego was the first to need it in this login (Fedora): `tego setup` and `tego dashboard`
  talk to your service manager through it, systemd starts it for you (`dbus-broker` or `dbus-daemon`, as you), and it ends when you
  log out;
- the empty folders `~/.config/systemd/user` and `~/.local/share/systemd/timers`, if you copied the example units or enabled the
  clean-up timer: they are only emptied by the plain removal;
- linger, if it is on for your account: Tego's guide asks you to turn it on for a service. The plain removal never switches it off
  and the last screen names `sudo loginctl disable-linger <you>`;
- the copies `<file>.tego-backup` of start-up files, offered for deletion with the records;
- until you log out or reboot: empty cgroups named `tego.slice` in your user manager and the folders `/run/user/<uid>/tego`.

To remove Tego by hand, without a working `tego uninstall`, in this order (units first, so no unit is left to start a program
you are about to remove; a "not loaded" line means you never made that unit, and you go on):

```sh
systemctl --user stop tego-dashboard tego-gc.timer tego-gc.service
systemctl --user list-units 'tego-*'
systemctl --user disable --now tego-gc.timer tego-agent@NAME.service   # one name per unit the list shows that you set up, timers too
rm -f ~/.config/systemd/user/tego-agent@.service ~/.config/systemd/user/tego-agent-restart@.service ~/.config/systemd/user/tego-agent-restart@.timer ~/.config/systemd/user/tego-gc.service ~/.config/systemd/user/tego-gc.timer
rm -rf ~/.config/systemd/user/tego-agent@.service.d
rm -f ~/.local/share/systemd/timers/stamp-tego-gc.timer
systemctl --user daemon-reload
rm ~/.local/bin/tego ~/.local/bin/tego-control
rm -f ~/.local/bin/.tego-created
rm -f ~/.config/tego/agent.env ~/.config/tego/last-project ~/.tego/dashboard.log ~/.tego/setup-install.log
rm -f ~/.local/share/tego/codex-chatgpt/auth.json ~/.local/share/tego/codex-api-key/auth.json
sed -i.tego-backup --follow-symlinks -e '/^$/{N;/\n.*# added by tego start$/d}' -e '/# added by tego start$/d' ~/.bashrc
rm -rf "/run/user/$(id -u)/tego/slots"; rmdir "/run/user/$(id -u)/tego" 2>/dev/null
```

If you only delete the two programs and nothing else, the example units you copied do not fail or restart for ever: they start
only while `~/.local/bin/tego` exists, so systemd skips them quietly. The first line stops the dashboard and the clean-up timer and job that `tego setup` or `tego dashboard` started. The next
two show and disable the services you set up, and the three `rm` lines and the reload remove their unit files
and the timer's stamp. Then come the programs, the small note the installer left beside them, your saved sign-ins and the guide's logs,
Codex's login (its settings and sessions stay in `~/.local/share/tego` until you delete that folder), and the line a v0.2.0 release
candidate's `tego start` added to `~/.bashrc` (it changes nothing unless you used one; the blank line before it goes with it,
the file's permission bits stay, and a copy of the file is `~/.bashrc.tego-backup`). The last line removes the folder
where your own checks keep their slots, and then Tego's folder in your runtime folder if nothing else is in it (a run
still going keeps it; logging out clears it either way). Open a new terminal afterwards. Your
records and contracts stay in `~/.tego` and `~/.config/tego` until you delete them, and the list above is what else stays.

If Tego was installed for the whole machine (files owned by root in `/usr/local/bin`, `/etc/tego`, units in
`/etc/systemd/system`, or a `tego` in a folder you cannot write), `tego uninstall` does not use `sudo` for you. It
prints the exact `sudo` lines to type, and the last screen says the system-wide install remains until you do. If you moved
your records with `ledger_root`, no removal deletes them: the list and the last screen name the folder, and you delete it
yourself.

### macOS

Run `tego uninstall` in your Mac terminal. The Mac command runs it on the Mac, before the VM is asked. It lists and asks
once, then removes the `tego` command in `~/.local/bin`, the `PATH` line the installer added (with a backup beside the
file, and only while `~/.local/bin` holds nothing else), the dashboard's tunnel, and Tego inside the VM (the Linux steps
above, answered `--yes`). The VM `tego` stays, with everything inside it: the projects in its `~/projects`, your records and
contracts. It goes only when you answer yes to a second question (default no) or pass `--delete-records`, and only when its
Lima template carries the installer's marker. If you still need your agents' work, copy it out first:
`tego copy <project>` brings a project to a new folder on your Mac ([how](macos.md#bring-the-work-back-to-the-mac)).
When a step fails, the `tego` command and the `PATH` line stay, so `tego uninstall` can be run again. When Lima does not
answer for the VM, the VM stays and is named, and with `--delete-records` nothing is removed.

If the installer brought Lima, `tego uninstall` offers to remove that copy too (default yes, and `--yes` does it), but
only when no Lima VM is left on the Mac. A Lima that came another way is never touched; the last line says which Lima
stays and, for Homebrew's, that `brew uninstall lima` removes it. What Lima wrote stays: its settings in `~/.lima`, and
the Linux image it downloaded (about 600 MB) in `~/Library/Caches/lima`, which you can delete.

What is proven: the Mac command's shell code runs against stand-ins for Lima and SSH (`scripts/install_mac_test.sh`:
the lists, the answers, `--yes`, a second run, the exact `PATH` line, a VM that is gone or not Tego's). With real Lima
2.3.1 on Linux it removed Tego and kept the VM, then removed the VM and Lima (2026-12-23). On a hosted Intel Mac it
removed the VM, the Mac command and the Lima that the installer had brought (2026-12-25).

### Windows

`tego uninstall` in PowerShell removes Tego's Linux and everything in it, your projects there and the records included
(it says where a project is [to copy it out first](windows.md#bring-the-work-back-to-windows)), Tego's folder
`%LocalAppData%\Tego`, its Start Menu shortcut and its entry in your user command path; WSL, your other Linux installations
and `.wslconfig` stay ([Repair and removal](windows.md#repair-and-removal), with what it prints and the one line for a folder an older
release left behind).
