# NixOS in detail

> **This edition runs rules at Basic (tier `landlock`), with no root.** Plus (tier `cgroup`) and Max (tier `bpflsm`), which
> need root, are not in this edition, and neither are `tego adopt`, `tego agents` and Adjustable mode. What this page says of them
> describes releases up to v0.2.0-rc.7 and builds made after it.

This page says what was run on NixOS, what each run showed, and what to write differently there, at length. For the first
hour, and for the list of what was not tried, start with [Tego on NixOS](nixos.md). Every statement about a NixOS system
is from a test or says "not tried". The tests ran on 2026-12-08 and 09, on a stock NixOS 26.11 in a virtual machine, at
all three levels unless a sentence says otherwise; later ones say their date. The three levels are Basic (no root), Plus
and Max (both need root). A contract is the file with an agent's rules.

The builds tested were made from the source and labelled v0.2.0-rc.7 or later by the build itself. The release candidate
v0.2.0-rc.7, as published, is an older build and does not run on NixOS: installed there on 2026-12-23, `tego doctor`, `tego machine
test` and `tego run` stopped with `systemd-run is missing from /usr/bin and /bin`.

## The files of v0.2.0

On 2026-12-26, release files built from this version's code ran at Basic on stock NixOS 26.11 (kernel 6.18) in a virtual
machine. They came from a local folder, so the download from GitHub was not part of it.

- **The installer:** the install line, `tego doctor`, `tego setup` with the demonstration agent, the six checks below with
  their lines in the record, an agent as a user service, and `tego uninstall`, after which the home folder was as before.
- **The flake:** `nix flake check`, the module in a system configuration, a switch that changes the package (the agent's
  service starts again), a reboot, and the module taken out again. The home-manager module, for one user.
- **An optimised store**, and **a system update** by `nixos-rebuild switch` while an agent runs: the run goes on.

One repair came after these runs: the place of the cursor on the screen once a program has ended ([#216](https://github.com/Attention-Span-AI/Tego/issues/216)).

## What was tried

A build of Tego labelled v0.2.0-rc.7 was installed on a stock NixOS 26.11 (kernel 6.18) with the installer and run at all three levels:
Basic (no root), Plus and Max (both need root). The installer's files were served from a local copy, so the download
from GitHub was not part of it. Enforcement was the same at the three levels for the checks made: a write inside the
contract allowed, a write outside it refused, a read of `~/.ssh` and of a `deny_read` file refused, a connection to an
allowed address allowed and to another refused, and a program the contract does not name refused to start.
`tego uninstall`, a reboot after it, the dashboard and `tego setup` with the demonstration agent also worked.

This version was run on the same system again in December 2026, and what follows says what those runs showed: a real Claude Code
session under a contract (Basic only: the agent's contract does not run at the root levels, by design); the optimised store
with the real sops-nix module, seven tools started by name, a secret changed by real `nixos-rebuild switch` runs while a
run slept, and the same eight refusals at Basic, Plus and Max; the wrapped tools (below); a dev shell; the Nix daemon; the
first hour of a new user; `tego uninstall`; and an update from the release candidate by running the installer again.

### Other configurations (2026-12-15)

A build made from the source (labelled v0.2.0-rc.7, not the published one) was run on a NixOS 26.11 guest changed one setting at a time. For each
row, `tego doctor` said Ready at Basic as the user and at Max as root, and a short proof ran at Basic, Plus and Max: the
six checks above with their record lines and `tego events --verify`, and a wrapped `gh` started by name, 16 of 16 results
as expected. Where the table says "Basic, Plus, Max" it means all three passed.

| Configuration | Result |
|---|---|
| The newest kernel, `boot.kernelPackages = pkgs.linuxPackages_latest;` (7.3.7; the stock one was 6.18.66) | Basic, Plus, Max |
| `security.sudo-rs.enable = true;` (sudo-rs 0.2.15) | Basic, Plus, Max. A configuration that keeps the old `security.sudo.wheelNeedsPassword = false;` and switches to sudo-rs locks every wheel user out: sudo-rs asks for a password they do not have (`security.sudo-rs.wheelNeedsPassword = false;` is its form). `sudo -E` prints "preserving the entire environment is not supported, '-E' is ignored"; `sudo --preserve-env=NIX_CFLAGS_COMPILE` carried that variable through (2026-12-23; a whole dev-shell build through sudo-rs was not run). With `environment.localBinInPath` off, `sudo` followed by plain `tego` answered `command not found`, because the account's `PATH` did not hold `~/.local/bin`; `sudo` with the full path to `tego` worked, and the six checks passed at three levels. After the `export PATH=...` line the installer prints, `sudo` found plain `tego`, since sudo-rs kept the caller's `PATH` (2026-12-23) |
| `security.apparmor.enable = true;` | Basic, Plus, Max. The kernel's list became `lsm=landlock,yama,apparmor,bpf`, so `bpf` stayed. NixOS loads no profile (`aa-status`: "No policy loaded into the kernel"), so AppArmor confined nothing: this is not a test next to a confining profile |
| `/tmp` on tmpfs (`boot.tmp.useTmpfs = true;`) and `boot.tmp.cleanOnBoot = true;` | Basic, Plus, Max, each |
| `users.mutableUsers = false;` with the user declared, and `nix.settings.allowed-users = [ "tego" ];` so the user may not use Nix at all | Basic, Plus, Max; store-path programs need no access to Nix |
| `services.resolved.enable = true;` (resolv.conf names 127.0.0.53) and, apart, `networking.nftables.enable = true;` | Basic, Plus, Max, each; a `curl` of an allowed host with no `dns:` section worked at all three levels |
| A reduced `Delegate` (no `cpu` in the user manager's cgroup) | Basic, Plus, Max. `tego doctor` printed "cpu limits are not switched on here", and its NixOS line, `systemd.services."user@".serviceConfig.Delegate = "cpu memory pids";`, typed as printed on top of the reduced configuration, a switch and a reboot, brought `cpu` back and the heads-up went. A contract with `limits.cpu` (2026-12-23): on the stock system it ran with `cpu.max` 50000 100000; without `cpu` it was refused at start (exit 125) at Basic with that same line, and at Max with the line for the root level, `systemd.slices.system.sliceConfig.CPUWeight = 100;`; each line typed as printed made the same contract run again with the limit |
| NixOS unstable (27.05pre, kernel 6.18.67) | Basic, Plus, Max. The flake also builds there (the locked nixpkgs and `--override-input nixpkgs github:NixOS/nixpkgs/nixos-unstable`, Go 1.27.4); `nix flake check` was not run on unstable |
| NixOS 26.05 (a downgrade of the 26.11 guest; kernel 6.18.68, systemd 260) | Basic, Plus, Max. It boots, and the flake builds on it (see [nixos-flake.md](nixos-flake.md)) |

Two things were found on the way that are not Tego's. `boot.kernelPackages = pkgs.linuxPackages_hardened;` no longer
evaluates on NixOS 26.11 ("has been removed due to lack of maintenance"), so no hardened kernel was tried; as stand-ins,
`user.max_user_namespaces = 0;` and `security.lockKernelModules = true;` with `security.protectKernelImage = true;` passed
the same proof (with modules locked, `tego doctor` warns that the dashboard needs `tcp_diag`, which a locked kernel cannot
load: put it in `boot.kernelModules`). A guest booted with `lockdown=confidentiality` did not boot at all, because NixOS's
modules are not signed, so lockdown was not tried with Tego.

More that was run on the same build, each on NixOS 26.11:

- **The real home-manager modules of sops-nix and agenix** (a user each, one secret each), at all three levels: every read
  of the link, of the old and of the new generation folder, of the age key and of `~/.ssh/id_ed25519` was refused before and
  after a new generation was activated during a run. The secrets land in `/run/user/<uid>/secrets.d/<n>` (sops-nix, with a
  copy of the age private key in `secrets.d/age-keys.txt`) and `/run/user/<uid>/agenix.d/<n>` (agenix): both folders are rows
  of their own, as listed under "Secrets".
- **A secret path you chose in those modules** (2026-12-23, three levels, a contract with no `deny_read`):
  `sops.secrets.<name>.path`, `sops.defaultSymlinkPath`, `age.secretsDir` and `age.secrets.<name>.path` make links into
  those folders, and every read through them was refused. **One case is read:** an agenix secret with `symlink = false` is
  an ordinary file at the path you give. Tego cannot tell it from any other file of yours; name it in `fs.deny_read`, and
  it is refused.
- **A real `nixos-rebuild switch --upgrade`** (channel 26.11.1344 to 26.11.2553) and **`nix-collect-garbage -d`** (1,801 store
  paths, 2.6 GiB) with two runs alive: the runs kept running, the old receipts still verified, a new proof at three levels
  passed, and a reboot into the new kernel left Tego Ready and the records of the runs the reboot ended verified and closed.
  The upgrade changed neither Tego nor `python3`, so no program a contract names changed under it; when `python3` did change
  by a switch, both old runs were refused it as described above, for the installer's copy of Tego as well as the module's.
  The next bullet is an upgrade that changes Tego itself.
- **An upgrade of nixpkgs that changes Tego under running agents** (2026-12-23): a flake system with the module was
  switched to `nixos-unstable` (27.05pre) with a Tego built again under a new version. The module's agent unit was
  restarted on the new program. A run started by hand before the switch went on with the program it had; the new `tego`
  read its record while it was alive, stopped it, and every record verified. Unstable had the same Go (1.27.4) and the
  same coreutils, so an upgrade that changes Go's version was not tried. When a second account's own dashboard already
  held port 8484, the module's dashboard unit ended failed and said so in the journal.
- **`tego update` and `tego uninstall` on a Tego installed through Nix** (the NixOS module, home-manager, `nix profile`,
  `nix run`): nothing in the store or in `/etc/tego` was touched in any of them, and `~/.tego` (your records) is never removed
  by them. The words they print were changed after this run, so they are not repeated here.
- **A configuration that is not a flake**, built the channel way (`nixos-rebuild switch -I nixos-config=...`): importing the
  module and the overlay of a flake pinned with `builtins.getFlake "git+file://...?rev=<commit>"` worked, and the three
  levels passed. Pin the revision: a reference without `?rev=` is fetched again and the version string changes.
- **The live installer image** (`nixos-minimal` 26.11, root a 2.2 GB tmpfs, the store an overlay): the installer ran as the
  `nixos` user and `tego doctor` said Ready at Basic and, through `sudo`, Max. The image has no `python3` and no `jq`, so the
  example contracts that name `python3` stopped at once with `exec-not-on-path`; after `nix-env -iA nixpkgs.python3 nixpkgs.jq`
  the six checks passed at three levels and `tego setup` finished. Everything, `~/.tego` included, is gone at the next boot:
  save the records first.
- **Services across a reboot**: a linger user's dashboard and agent (the module's instance, and the example unit with its
  restart timer) were running again after the reboot with nobody logged in; a user without linger had no user manager and
  nothing running until a login, and when the session ended the manager went down within seconds.
- **A graphical session** (lightdm autologin, openbox, xterm, Firefox and Chromium): the installer's `~/.profile` line was read
  by the display manager's session, so `tego` was found in an xterm started from it, and `~/.local/bin` was on `PATH` twice
  there, from two reads of the file; the line the installer now writes adds the folder only when it is missing (not run on
  NixOS yet). `tego dashboard` prints the link and opens nothing; `tego serve --addr 127.0.0.1:8499 --open` opened Chromium
  through `xdg-open`. The dashboard's pages (about 530 loads at 390, 768 and 1280 px, light and dark) had no horizontal scroll,
  no console error and no failed request.

Max needs no change to the boot settings on NixOS: a stock NixOS boots with `lsm=landlock,yama,bpf`, so `bpf` is in the
list of active security modules, and its kernel has the BPF and BTF options Max needs. A plain `security.lsm = [ ... ];`
in your configuration is merged with NixOS's own list and keeps `bpf` (measured: `lsm=landlock,yama,landlock,yama,bpf`); only
a list written with `lib.mkForce` replaces it. So where `tego doctor` says `bpf` is missing, your configuration has such a
`lib.mkForce` line: remove it, or end its list with `"bpf"`, then run `sudo nixos-rebuild switch` and reboot. Root is still needed to run
Plus or Max, as everywhere: through `sudo`. Without `environment.localBinInPath = true;` (below) `sudo` does not search
`~/.local/bin`, so type the full path to `tego` ([the install guide](https://github.com/Attention-Span-AI/Tego/blob/main/docs/INSTALL.md#running-with-sudo), "Running with sudo"). With that option `sudo` keeps your
`PATH`, `~/.local/bin` is on it, and `sudo` followed by plain `tego` and its command works (measured on NixOS 26.11).
On a system with `security.doas.enable = true;` and no sudo, `doas` takes sudo's place: Tego reads the account doas names in
`DOAS_USER` as it reads `SUDO_UID` and `SUDO_GID` under sudo, so `doas tego run ...` works at Plus and Max (a tester ran the
workaround `doas env SUDO_UID=... SUDO_GID=... tego run ...` through a 16-check proof; the built-in form is not run on a guest
yet). Under doas both values come from the passwd entry of `DOAS_USER`, never from the environment the command
was typed in, and a `SUDO_UID` there that names another account refuses the launch. Every line on this page that says
`sudo` means `doas` there. `pkexec` sets `PKEXEC_UID`, which Tego does not read: run Tego through sudo or doas.

The first test found three things, and this version changes them. Each change was run on NixOS afterwards:

- From an SSH or console login, `tego setup`, `tego run` and `tego doctor` stopped with "systemd-run is missing from
  /usr/bin and /bin", because on NixOS the program is `/run/current-system/sw/bin/systemd-run`. Tego now looks there
  too (still never along `PATH`). In the tested release, typing `systemd-run --user --scope bash` first and working
  in that shell made everything work. With this version a plain `tego doctor` and `tego run` from an SSH login work, and say
  "tego: opened a user scope for this run".
- The example service unit failed with `exec-not-on-path` (below).
- The installer's closing advice for `PATH` named one start-up file (below).

### aarch64, under emulation (2026-12-23)

The flake's `aarch64-linux` package was built on an x86_64 NixOS with qemu's user emulation, and the flake's own
enforcement check (`nix/test.nix`) then ran with an emulated `aarch64` NixOS 26.11 machine (kernel 6.18). It passed:
`tego doctor` said Ready at Basic and at Max, the allowed tries worked and the refused ones were refused at Basic, Plus
and Max, every record verified, and the dashboard unit and the agent unit ran. Plus took much longer to prepare there than
on x86_64, as emulation does. The only changes to the check were in the test harness: more processors and a longer wait
for the emulated machine to boot. The installer, `tego setup` and an ARM processor in hardware were not run.

## Install and PATH

The installer needs `curl` and `sha256sum`, and a fresh NixOS has both on its `PATH`. It puts `tego` in
`~/.local/bin`, and NixOS does not put that folder on `PATH`. On a terminal the installer offered to add one line
to a new `~/.profile`, and it did. A line in `~/.profile` is read by login shells (SSH, a console) and not by an
interactive shell of a terminal window, and a line in `~/.bashrc` is the reverse (measured with `env -i bash`).
A graphical session's display manager read `~/.profile` (lightdm, measured; other display managers were not tried).

To cover every shell, put this in the system configuration and rebuild:

```nix
environment.localBinInPath = true;
```

then `sudo nixos-rebuild switch`. The option name was read in the nixpkgs sources of NixOS 26.11, and with it `sudo` kept the
`PATH` (above).
The installer's last screen on NixOS now says this instead of naming one start-up file.

## Updating Tego

A Tego that came through Nix (the NixOS module, home-manager or `nix profile`) is updated and removed through Nix:
`tego update` says how this install is updated and does not run the installer, and `tego uninstall` does not offer to remove
store files; see [nixos-flake.md](nixos-flake.md) (the words are unit-tested; they were not run on a Nix-installed Tego). The installer's copy in `~/.local/bin` is updated as below.

`tego update` run from a release candidate does not choose the next version: name it, `tego update --version vX.Y.Z`
(from rc.7 it printed the installer's line for that tag). It fetches the installer from GitHub itself, so it cannot use a
local copy of the installer, and it needs a terminal. Running the installer again over an existing install is the
supported repair and works on NixOS: it says "Already installed: repairing", the old runs still verify (46 of 46 were
checked after it), and the dashboard is restarted on the new program. This was measured on NixOS 26.11 with the first
NixOS build of this version, from a local copy of the release.

## Write a program's name in a contract, never its store path

On NixOS the same program has three spellings, and they are the same file to Tego: the name (`python3`), the path
through the system profile (`/run/current-system/sw/bin/python3`), and the path in the store
(`/nix/store/<hash>-python3-3.14.10/bin/python3`). After `nixos-rebuild switch` changed `python3`, tried on a contract
with each spelling:

| Written in `exec.allow` | After the system changed |
|---|---|
| `python3` | still works (found again at every run) |
| `/run/current-system/sw/bin/python3` | still works |
| `/nix/store/<hash>-python3-3.14.10/bin/python3` | stops working: `python3` and the profile path are refused (`Permission denied`) |
| a store path that no longer exists (shown with a made-up hash) | `tego compile` stops with `[path-missing]` and the run exits 125 |

So write the name, or the path under `/run/current-system/sw/bin`. The receipt and `readlink -f` show store paths:
do not copy them into a contract. `tego compile` now warns (`store-path`) on a contract entry that holds
`/nix/store/<hash>-`. A run that is already going keeps the programs it started with. Measured on a real `nixos-rebuild switch` made while a
run slept, at Basic, Plus and Max alike: a program allowed by name that the switch changed (`hello`, and `python3` from a
`withPackages` environment) can no longer be started by the run that was alive, by its name or by its new store path
(`exec-not-allowed`, exit 126), and a run started after the switch starts it, with no change to the contract. The levels
do not differ. So start a long-lived agent again after a system change: `systemctl --user restart 'tego-agent@*'`. The
NixOS module marks its units to start again when the Tego package changes and, with
`programs.tego.agents.restartOnSystemChange` (on by default), when the system's packages change
([nixos-flake.md](nixos-flake.md)). Whether a switch restarts a running user unit at all is not run on NixOS yet: until a
tester has seen it, restart the agents yourself after a switch. No switch restarts a run you started by hand. The example unit
set has a restart timer (`tego-agent-restart@.timer`) for that: on NixOS 26.11 it was enabled, listed by `list-timers`,
and the service it starts restarted the agent (a new main process); waiting for its time of day was not tried.

## The adjustable mode: a fence entry is a program name

In Adjustable mode (`live.mode: adjustable`, which needs Plus or Max, see [live-modes.md](live-modes.md)) the contract's
`live.fence.exec` lists the programs a lift may later let run. On NixOS an entry may be the program's **name**, or a path
through links only root can change; it need not be the store path, which changes at every update:

```yaml
exec:
  allow: [bash]
live:
  mode: adjustable
  fence:
    exec: [jq]          # or /run/current-system/sw/bin/jq
```

Each run's start finds the store file the entry leads to, and the fence holds that file: until you lift it, the program
is refused by its name, by that file's path and through any link to it; `sudo "$(command -v tego)" lift <run> exec
<store path>` lets that file run, and nothing else. `tego rules check` prints which file the entry holds (`holds
/nix/store/...-jq-1.8.2-bin/bin/jq (reached through /run/current-system/sw/bin/jq)`). The name is looked up again at the
next run, so after a `nixos-rebuild switch` the next run holds the new build with no edit, and after a garbage collection
it still starts. A run that is alive keeps the build it started with (as for `exec.allow` names above). `tego lift` names
the value to give: if you type the name, it refuses with what the fence holds.

A program that is a wrapper (`gh`, most of what nixpkgs installs) is held with the files it starts: the fence entry holds
the wrapper and the program it runs, refused together until the lift and allowed together after it, and `tego lift` lists
them before you confirm. The same rules as for `exec.allow` apply (wrapped programs below): a shell, interpreter or core
tool such as bash a wrapper starts is granted only when the contract's own `exec.allow` names one of that kind, never
because the fence names it. With `exec.allow: [bash, node]`, a fence entry `pi` holds the package's own `node` as well, and
the lift allows it with `pi`, when `exec.allow` does not already allow that file. It does when your `node` is that very
file, as when both come from one nixpkgs: the agent can then start that `node` before any lift, while `pi` stays held.
When the wrappers of two fence entries start one interpreter, the first entry in the list holds it: with
`fence.exec: [pi, svgo]` and one `node` for both, that `node` stays refused until you lift `pi`, so `svgo` needs both
lifts. `tego rules check` lists for each entry only the files that entry holds, so it shows that `node` for `pi` alone
(Tego's own tests check what each entry holds on files laid out as nixpkgs lays them; not tried on NixOS).

An entry is refused, each with its reason and a fix, when it:
- is found first in a folder of the store, which is what a dev shell (`nix develop`, `nix-shell`) puts first on `PATH`:
  the project's files choose which build that is, and the agent can often edit them. Start the run outside the dev shell,
  or write the store path it leads to now;
- leads through a link or folder you own (`~/.nix-profile`, `nix profile install`, standalone home-manager): you, and so
  the agent, can change where it leads. Install the program the declarative way (`environment.systemPackages` or
  `users.users.<name>.packages`; root decides what a name leads to only while the agent cannot write the folder the
  configuration is built from, see "The configuration's folder" below), or write the store path it leads to now;
- is a set-id program (`/run/wrappers`: `sudo`, `ping`): a program that changes user cannot be a fence entry;
- is one of the core tools (`ls`, `rm`): on NixOS they are one program file, so an entry would hold every one of them.
  List `ls` in `exec.allow` and block it with `tego block <run> exec ls` until you need it;
- would take out an `exec.deny` entry whose tool covers more names than the entry (`python3` also refuses `python3.14`; the same refusal holds on a system with no Nix store);
- is written when the agent may run as root (a root launch with no sudo user, or `setuid: true`) or tego is not in the
  initial user namespace: "only root can change it" means nothing there.

Written whole, a store path still works and still names one build: after the next update a lift lets the old build run,
which the agent's program no longer reaches, and after a garbage collection the run cannot start. `tego rules check`
warns, and says to write the name.

**The configuration's folder.** "Root decides what a name leads to" holds while the agent cannot write the folder your
configuration is built from. An agent that can write it (a `fs.write` or `fs.ask` entry at, above or beneath `/etc/nixos`, or
the folder its `flake.nix` or `configuration.nix` links to, which is where many people keep a flake) can add an overlay that
makes `jq` another program; your next `nixos-rebuild switch` builds it, and the fence then holds that file under the name
you wrote, and a lift lets it run. The same holds for every `exec.allow` name. `tego rules check` and `tego compile` warn
(`nixos-config-writable`) when a write entry reaches `/etc/nixos` or the folder its `flake.nix` or `configuration.nix` links
to; a configuration built from another place (`nixos-rebuild --flake <path>#<host>`, `-I nixos-config=`) is not seen. Keep
that folder out of the agent's write entries, or read its changes before you rebuild. This warning is checked by unit tests
only; no guest has run it.

What stays a limit: an exec fence entry is best effort at every level (a copy of the program under another name, in a
place the agent can write and run, runs); a run that is alive across a switch keeps the old build; core tools cannot be
fenced one by one; `package:<name>` is not a fence form. The dashboard's lift confirmation lists the files a wrapper's lift lets run, as `tego lift`
does (checked in a browser test on a fixture run, not on a NixOS guest). Measured on NixOS 26.11 in December 2026, at Plus and at Max: `jq` written as a name and as `/run/current-system/sw/bin/jq`
was refused by its name and by its store path until the lift and ran after it; `gh` (a wrapper) and a makeWrapper program ran
after one lift with no other edit; a run that was alive across a `nixos-rebuild switch` kept its old build (the new `jq` was
refused even lifted, the old store path ran), the next run held the new build with no edit, and a garbage collection did not
stop the run after it; on an optimised store no run printed the multi-call note for a program with one name. The dev shell,
own-profile, core-tool, set-id and not-on-PATH refusals above were printed as written at Plus, and a per-user profile
(`/etc/profiles/per-user/<name>`) was accepted by name and by path. Not run: a program a wrapper starts by name through its own
`PATH`, a link the agent makes to the held file, a dev shell reloaded by direnv.

## One program for `ls`, `cat`, `id` and the other core tools

On NixOS the core tools are one program, GNU's `coreutils`, that runs the tool its name says. An allow of one of them
admits that one only: with `exec.allow: [bash, ls]`, `ls` runs and `rm`, `mv`, `cat` are refused (`exec.args[rm]`),
whatever name or link a start goes through, since Tego reads each start as the one program GNU runs. Every grant counts
by its own name: an agent whose first line is `#!/usr/bin/env node` may start `env`, and nothing else of that file. To
let another core tool run, add its name; `coreutils` itself, a link of your own with another name, or a folder entry
holding the file, allows all of them.
`tego rules check` names the tools that start from the file (`exec-multicall`). Where the run's start line lists
`exec.rules/argv` in `best_effort` (Basic, Plus without the decision plane, and any level whose pin cannot be proven),
this is best effort, as every command rule there: a program of the run that can trace another (python, node, perl, a
debugger) can still start any core tool, and `exec.assurance: kernel` refuses those runs. Where the start line does not
list it, the kernel holds each start to the name that was decided. The rule decides which programs start: `fs` decides
what an allowed program changes, and an allowed program can load its own code into an allowed one. A program started
through the dynamic loader named directly (`ld-linux-x86-64.so.2 --argv0 rm ./file`) is refused as unmatched when the
loader is not on the allow list. Where the loader is granted, a core tool the contract does not grant is still refused
by its name, and a program the contract grants starts (measured at Basic, Plus and Max by one tester on NixOS 26.11).
The loader opens its program by path after the decision, a stated limit of every command rule (GAPS C31). BusyBox and
toybox keep the whole-file rule: an allow of one of their names admits the whole file. The Rust core tools
(`uutils-coreutils-noprefix`, the prefixed package, and Ubuntu's own from 25.10 on) are held to the tools you grant as
GNU's file is, read by every name a start could run under: a start whose names pick no one tool (a link of another name,
another argv[0], `coreutils` itself) is refused, a name with the package's prefix (`uutils-ls`) is its tool, and a name
that picks no tool of the file admits nothing, with a warning. On that package a script whose `#!` interpreter is the
Rust file is refused unless you list `coreutils` (NixOS's `/usr/bin/env` is GNU's, so `#!/usr/bin/env` scripts are not
touched). Run on NixOS 26.11 on 2026-12-22 at Basic, Plus and Max, with GNU's file and with `uutils-coreutils-noprefix`
first on `PATH`: under `[bash, ls, cat, env]`, `ls`, `cat` and `env ls` started; `rm`, `mkdir`, `env rm`, `exec -a rm`
of `ls`, a link named `rm` or `x` and `coreutils` itself were refused (ADR 0174 D18 and D23).

Refusing one of them can, with GNU's coreutils (the NixOS default) or BusyBox: `exec.deny: [rm]` refuses `rm` by every
name the program picks it from (the name it is started under, `--coreutils-prog=rm`, a link named `rm` the agent makes)
and leaves `ls`, `ln` and `mkdir` running, at Basic, Plus and Max, on a plain and on an optimised store (measured on NixOS
26.11 in December 2026; earlier versions refused every core tool there). Tego recognises those two programs by their
content, whatever the number of names the file has, since they pick the tool they run from argv[0]'s last name or their
own option alone. The Rust core tools (`uutils-coreutils-noprefix`, or the prefixed package) are read another way, by the names a
start could run under: `exec.deny: [rm]` refuses `rm`, `coreutils rm`, a prefixed `uutils-rm`, and every start whose names
pick no tool (a link named `x` that leads to the file, `/dev/fd/3`, `exec -a foo`, a script whose own name is no tool and
whose interpreter is the file), and leaves `ls`, `ln`, `mkdir` and `cat` running (the earlier answer refused every core tool
there). That holds because every uutils version read picks the tool a start runs from a program name, the file stem of
AT_EXECFN or of argv[0], and a start whose names pick no tool is the one place a build can read argv[1], the text of a link
or the executable's name, so Tego reads it as every tool your deny and ask entries name. A worded entry
(`exec.deny: ["rm -r"]`) reads such a start as `rm` with its words and without the first, so `./x -f v` runs and `./x -r t` is
refused. `tego rules check` prints one note naming the file, how many names it has and what the entry covers. A name
is its own tool, as with GNU's core tools: `exec.deny: [ls]` does not refuse `dir` or `vdir`, `[test]` does not refuse `[`,
and a deny of one checksum name does not refuse the others, even on a build where they share code; deny each name you mean.
One build links names it holds no tool for: on Ubuntu 26.04 (rust-coreutils 0.10.0) `hashsum`, `b3sum`, `sha3sum` and the
other `sha3-` and `shake` names run `sum`, and `exec.deny: [sum]` does not refuse them there (a known limit; none of the
names of any build measured runs `rm`, `mv`, `cp`, `ln`, `chmod`, `chown`, `dd` or `shred`). The names were measured
on Ubuntu 25.10 (0.2.2), Ubuntu 26.04 (0.10.0) and NixOS 26.11 (0.13.0); another build gets the same rule, and which of
its names answer as another tool was not measured. The rule covers
starts of the packaged, root-owned file (the one compile finds in the store or in `/usr/lib/cargo/bin/coreutils`, owned by root
in a folder root owns). A copy of it, a copy made in memory, or a file the run can write is another file, a copy: it is decided
by its names only, the copy limit every command rule has. Toybox and any other program of several names Tego does not recognise (`bzip2`,
`bunzip2` and `bzcat` are one file) keep the whole-file answer in the store: `exec.deny: [rm]` refuses every start of the file,
`ls` included, and `tego rules check` prints a note naming the file and why. To keep the other tools there, do not deny part of
that file: deny the whole file or none of it, or use GNU's core tools, or allow the file whole. A deny or ask of a core
tool whose name leads to GNU's file while the Rust core tools are installed beside it (nixpkgs' prefixed package, or the
other one after GNU's on PATH) covers that file by the same rule, and `tego rules check` says so once. A tool that
`exec.allow` constrains with words is read as that one tool on the Rust core tools' file where the file is held to the
tools you grant (it kept a whole-file reading before, which read every start of the file as that tool); where a directory
entry or `coreutils` itself grants the file whole, it keeps that reading. If the folder of the
file cannot be listed, every start of it is read as every tool your entries name, and a warning says so. Off
the store such a file is decided by the same rule where it is the Rust core tools, and by name, with a warning, where it is another
program (below). (Not yet run in a guest with this build: ADR 0174 D17.) Two differences
remain with GNU's and BusyBox's files: a core tool whose first word is the denied name is refused too (`ls rm`, `cat rm`),
more refusals and never fewer; and on a BusyBox file a tool that `exec.allow` constrains with words (`"rm -i *"`)
still reads every core tool as that tool, as before (on GNU's file it holds for its own tool only).

Tego reads a start's name and arguments from the agent's memory while the start waits, more than once; a start whose
arguments differ between two of those reads is refused (`args-raced`) at every level. At Basic, and at Plus when it runs
on its fallback (no decision plane), a second thread of the agent can still change them after Tego's last read, in the
instant the kernel copies them; the start line's `best_effort` says so (`exec.rules/argv`), as on any system. At Plus
with the decision plane, and at Max, the kernel holds the start to the start name, the file and every argument a
decision read, on a kernel where `sudo "$(command -v tego)" machine check --verbose` does not say "exec pins off".

NixOS 26.11's default kernel (6.18) preempts kernel code (lazy preemption), so the pins are off there: a start is
checked by Tego's supervisor, best effort against a program that rewrites its arguments while it starts, and a contract
with `exec.assurance: kernel` refuses to run. That kernel offers voluntary preemption, which turns the pins on:

```nix
boot.kernelParams = [ "preempt=voluntary" ];
```

then reboot. Measured on NixOS 26.11 in December 2026: with that line, on the default 6.18 kernel and on the 6.12 kernel
(`boot.kernelPackages = pkgs.linuxKernel.packages.linux_6_12;`), `tego doctor` names no "exec pins off" and a contract
with `exec.assurance: kernel` runs at Plus and Max; on 6.18 without it such a contract refuses to start ("kernel exec
assurance unavailable"). On the latest kernel (`linuxPackages_latest`, 7.3.7) a tester found preemption "full (lazy)"
only, so the line is not offered there and the pins stay off.

## What changes on other systems

Three changes made for NixOS change what runs elsewhere too:

- On a system whose core tools are one BusyBox or GNU coreutils file under link names (Alpine, busybox containers, a
  single-binary coreutils image), `exec.deny: [rm]` now refuses `rm` by the name the program picks it from and leaves the
  other tools running, the shell included. Before, the result depended on the order of the contract's entries and could
  refuse every tool of the file. A busybox shell that is allowed still runs tools inside its own process, which a deny
  of one tool does not reach. Measured with NixOS's busybox 1.37 as the only provider of the core tools: allowing `sh`
  and `ls` allows every applet (they are one file), and `exec.deny: [rm]` refused `rm`, `sh -c rm` and `busybox rm` at
  all three levels; Tego itself was not run on Alpine.
- On Ubuntu 25.10 and later the Rust core tools are one file with a hard link for each tool, and
  `exec.allow: [bash, ls]` starts `ls` and refuses `mkdir`, `cat` and the file's other tools, as it did before (another
  tool's own link was never granted). What is new: Tego itself now refuses a start of `ls`'s own link whose names would
  run another tool or none (`exec -a` of another name, an empty argv[0], a link of yours under a name that is no tool);
  before, a start of a listed tool's link under another name was not decided by Tego. A listed name that is no tool (a
  link of yours called `x`) admits nothing, with a warning; and listing `coreutils` admits every tool. A script the
  contract grants that begins `#!/usr/bin/env` and whose own name ends with a core tool's (`install.sh`, `run_test.sh`,
  `models.py`, `vitest`) is refused now, since the file can take the tool to run from a script's own name: start it
  through its interpreter (`bash install.sh`), or see
  [Multi-call programs](../OPERATIONS.md#multi-call-programs-in-execallow-2026-11-11-amended-2026-12-22). Nearly every
  allow-list run there now has a command rule: a contract with `exec.assurance: kernel` is refused at the levels that
  list `exec.rules/argv` as best effort, an execute-only program is refused at Basic, and at the levels where the kernel
  holds the decision a program the run traces cannot start a core tool from that file (ADR 0174 D23; run in Ubuntu 25.10
  and 26.04 guests on 2026-12-22 at Basic, Plus and Max, plain starts only).
- On Ubuntu what runs does not change under a deny of one core tool: its Rust core tools are one file of 115 hard links
  outside the Nix store (measured on Ubuntu 25.10 on 2026-12-09, on the development machine: `/usr/bin/ls` leads through
  `../lib/cargo/bin/coreutils/ls` to one file with 115 hard links), and `exec.deny: [id]` refuses `id` and leaves `mkdir`
  running. That file is now recognised by its content and its identity and read by the names a start could run under, as
  above. Ubuntu's build checks that a start's name is the name of the link it went through; Tego does not rely on that
  check and reads a start by every name it could run under, AT_EXECFN's and argv[0]'s as on NixOS, and its link's (a
  `#!/usr/bin/env python3` script runs; one whose own name ends with a denied tool's name, `rm.py` under a deny of `rm`,
  is refused; on a version of Ubuntu's build other than 0.2.2, 0.10.0 and 0.12.0, which the file's own package note
  names, every script whose own name picks no tool is refused), and a program the dynamic loader runs is read the same
  way. A start by descriptor or through `/proc/self/fd/N` is decided by its argv[0] and its link. A deny of a tool that
  file holds with no link of its own (`kill`, `hostname`, `more`, `uptime`, `b3sum` on 25.10) covers the file too. A start of the file under a name root did not link, where `fs.protected_hardlinks` is 0, is read as every
  tool your entries name; the run's record says what it read of `fs.protected_hardlinks`
  (`core_tools_protected_hardlinks`). What is refused that ran before: under a bare deny of any tool of that file, a start of `relpath`
  (a name Ubuntu's file also holds, which is no tool) and a start through the loader with the file as its program, a
  start under a name that picks no tool (an `exec -a` of another name, an empty argv[0]), and, at Plus with the decision
  plane and at Max, a start of one of its tools that a program of the run traces (`strace -f` inside the run; a tracer
  outside the run, `strace -f tego run ...`, keeps it). `tego rules check` prints
  a note on every deny or ask entry that names one of its names, saying what the entry covers. A deny of a name that leads to
  GNU's file (`rm` on Ubuntu 25.10) also covers the Rust core tools' `rm` installed beside it, and the check says so once.
  Any other program of several names (`bzip2`'s names, `perl`'s) is decided by the command's name with a warning with the
  fix "for a deny that holds, deny every name of that file". A file read as a whole (one name outside the store, or any
  other file in the store) is decided by the strictest entry that names it: a deny of any of its names comes before any ask.
- A host whose root is an overlay and that has systemd's credentials folders, kernel interface mounts or a root folder
  like `/run/keys` (a live image, a container image run with an overlay root) now starts a run with a write entry where
  it stopped with `... cannot be examined (permission denied)`, under the same conditions as a NixOS test machine
  (below).
- A Nix store on an overlay, 9p or virtiofs mount made by root holds a loader with two names (above).

## An optimised store

With `nix.settings.auto-optimise-store = true;` or `nix.optimise.automatic = true;` (both off by default), Nix makes
identical store files one file with two names: the second name is in `/nix/store/.links`. On NixOS 26.11 in December
2026 this gave the glibc loader, `bash`, `python3` and the core tools two names, and Tego v0.2.0-rc.7 then refused
every run of a dynamic program at all three levels with exit 125 ("ELF loader is refused ... with 2 hardlinks"), while
`tego doctor` said Ready.

The reason for the refusal: Tego keeps a contract's `deny_read` folders (and the built-in ones, such as `~/.ssh` and
`~/.tego`) unreadable, and the loader a program names is granted on the file, whatever its name. A second name of the
loader could be a file inside a protected folder, and the grant would then open it.

This version holds a loader with several names when all of these hold, and refuses it as before otherwise, naming
the one that failed:

- it is in `/nix/store`, on the mount of `/nix/store` itself;
- that mount is a local disk file system: ext4, xfs, btrfs, zfs, bcachefs or f2fs (an installed NixOS shows
  `/nix/store` as a read-only bind mount of the root's ext4, which qualifies), or a store on a mount made by root that
  the mount table types `overlay`, `9p` or `virtiofs` (a NixOS test machine, a live image, a container run by root), with
  no protected folder on that file system; a plain FUSE mount, whatever its name, and network file systems do not;
- it is owned by root, with Tego started in the machine's own user namespace (not inside a container or
  `unshare -U`, where "root" may be another user);
- no one but its owner can write it, it has no set-id bit, and every user can read it (so its content is no secret);
- no protected folder of the run lies inside `/nix/store` (a folder there is readable by every user through its store
  name, and Tego cannot protect it: the run is refused and says so).

Only root can make a name inside `/nix/store`, and the Nix optimiser links store files with store files only, so a
second name of such a loader is another store file, which every user can read anyway. `fs.protected_hardlinks` is not
needed for this and is recorded. Each such file is named in the run's first record line, `run_start.link_exemptions`,
with its device and inode, link count, owner, mode, the real mount point it lies on and its file system (the hook's
item below too). Where these conditions do not hold on an optimised store, `tego doctor` is not ready and says why and
what to do; where they hold, `tego machine check --verbose` says the store is optimised and that a run holds its loaders.
`tego rules check` and `tego compile` print one warning (`store-deny-read`) for each `deny_read` row that lies in the store,
directly or through a link (as home-manager can make `~/.aws`): every user can read the store. For a folder the row
protects nothing, and on an optimised store the run is refused (exit 125, "protected folder inside /nix/store"): keep the
secret outside the store and remove the entry. For a file the row stops only that one name, and every other path to the
same content stays open: keep the secret outside the store too.

The same holds for the hook Tego installs for Claude Code: a `tego` program with several names is accepted when it
is owned by root, no one else can write it, and the agent can never be root (no `setuid: true`). An adopted agent can
gain root's ids through a setuid program, since tego cannot set no_new_privs on a process it did not start, so a
boundary adoption (`tego adopt --boundary`, which needs root) on an optimised store, where the `tego` program has two names, refuses its
write entries on the file system that holds that program, and the error says why: install a copy of tego with one
name, or keep the write entries off that file system. The check that a
command rule such as `exec.deny: [rm]` makes of a program with several names is unchanged: there several names mean
"one program for many tools", as for the core tools above, and a root-owned file that is GNU's coreutils or BusyBox by its
content
means the same with one name. A file named to serve a held read (`tego alternate`) must
still have one name; on an optimised store, copy the file and name the copy.

Run on NixOS 26.11 with the real sops-nix module, on an optimised store, at Basic, Plus and Max: the six checks (a write inside
the contract allowed, a write outside refused, `~/.ssh` and a secret refused, an allowed address allowed and another refused,
an unlisted program refused) gave the same verdicts as on a stock store; seven tools started by name, with the same eight
refusals; the loader and `bash` each had two names, and each exempted file is in the run's first record line; a `deny_read`
folder inside the store was refused with its cause; a loader outside the store was refused; and a `tego` in the store (the
hook's case) was accepted on an optimised store.

## Wrapped programs

Most programs from Nix packages are wrappers: `gh`, `pip`, `cargo`, `aws`, `nvim` and `claude` are short bash scripts
whose last line starts the real program (`exec -a "$0" ".../.gh-wrapped" "$@"`), with the bash of their own build,
not the system's; `npm`, `npx` and `yarn` are JavaScript files whose first line names a `node` of another build; a
`python3.withPackages` environment, `uv` and `docker` are small compiled programs that start the real one. With a
name alone in `exec.allow` only `git`, `node` and the plain programs (`curl`, `jq`, `rg`, `go`, `kubectl`, `vim` and the
like) started; the others needed one to three `/nix/store/<hash>` paths that the next update changes.

From this version, for an `exec.allow` entry written as a name, `tego rules check` and every run follow the wrapper the
name resolves to, at most three files deep, and allow what it starts as exact store paths. Under these conditions
only:

- every folder and link from `/` to the file belongs to root and no one else can write it. Measured on NixOS 26.11 in
  December 2026, that holds for a tool installed with `environment.systemPackages` (`/run/current-system/sw/bin`) or
  `users.users.<you>.packages` (`/etc/profiles/per-user/<you>/bin`), and in `nix-shell -p`, `nix develop` and direnv's
  `use nix` and `use flake`, whose `PATH` folders are store folders. It does not hold for your own profile
  (`nix profile install`, `nix-env`: `~/.nix-profile` and the links behind it are yours, so you, and the agent, can
  change where the name leads): such a name is not followed, and `tego rules check` says to install the tool the
  declarative way (the system or per-user packages, where root decides what a name leads to, so long as the agent cannot write the folder your configuration is built from: `/etc/nixos`, or the folder its `flake.nix` links to; `tego rules check` warns, `nixos-config-writable`, when a write entry reaches it); a dev shell works too, but its project's files choose which programs its names lead to, so keep them out of the agent's write entries. In a dev shell `~/.local/bin` and `~/.nix-profile/bin` come after the store
  folders; a name found there is not followed either.
- A general program is allowed this way only when `exec.allow` already names one of its kind, by name:
  - any shell name (`sh`, `bash`, `dash`, `zsh`, `ksh`, `mksh`, `ash`, `fish`, `tcsh`, `csh`) enables the wrappers'
    bash (and any other shell a wrapper names);
  - `python3`, `python`, `python3.14`, `pypy3` and the like enable a Python;
  - `node` or `nodejs` enables a `node`; `bun` and `deno` do not (each enables only itself);
  - likewise Perl, Ruby, PHP, Lua, Tcl (`tclsh`), Guile, awk, `env` and `coreutils`.
  A `#!` interpreter Tego does not know the kind of (`nu`, `pwsh`) is never allowed this way; `tego rules check` names
  it, to add by hand. So `exec.allow: [gh]` warns and names the line to add, and `exec.allow: [bash, gh]` runs `gh`. The wrappers' `bash` is the plain build (`bash-5.3p20`), while the name
  `bash` is `bash-interactive` on a login `PATH` and in `nix-shell` and the plain build itself in a flake dev shell;
  both are the shell kind, so `[gh, bash]` works the same in every shell (before, it stopped at the start with exit
  125 in one and at `gh`'s target with exit 126 in the other). What each grants beyond the names you wrote, each by
  its exact store path:
  - `[bash, gh]`: the build's own bash (`bash-5.3p20`, another file than your `bash`), which the agent can start
    directly with any script, and `.gh-wrapped`, the real `gh`;
  - `[bash, python3, aws]`: that bash, `.aws-wrapped` (the real `aws`, a Python script), and the Python of the awscli
    build (`python3.14`, another file than your `python3`), which the agent can start directly;
  - `[node, npm]`: the `node` npm names (the `nodejs` build, which can be another file than your `node`), startable
    directly;
  - `[bash, node, pi]` (nixpkgs' package of Pi): that bash, `.pi-wrapped`, and the `node` it starts Pi's script
    with (the package's `nodejs` build, another file than your `node` when your `node` comes from another nixpkgs),
    startable directly.
- Only the forms nixpkgs writes are read: a bash script with one `exec`, on its last line, naming a fixed store path;
  a compiled wrapper with one `makeCWrapper` line; and the program the wrapper names must carry the wrapper's own name
  (`gh` and `.gh-wrapped`), or be an interpreter of one of the kinds above, which is then allowed only beside a name of
  its kind, as a `#!` interpreter is: `.pi-wrapped` ends in `exec .../bin/node .../cli.js "$@"`, so `[bash, node, pi]`
  allows that `node`, and `[bash, pi]` does not and says to add `node`. A name you add must be on the run's `PATH`, or
  the run stops at its start. When no `node` is there, `tego rules check` says so and gives you the choice: that `node`'s
  own store path, or a `node` to install and name. (It leaves the store path out where the path would not be enough, for
  example a Python that is itself a wrapper.) With the store path in the list in place of the name there is no wrapper
  warning, since the list allows the file; the `store-path` warning stays, because the path names one build and the next
  update changes it (this and the choice are checked in Tego's own tests; not tried on NixOS). `env`, `coreutils`,
  `busybox` and `toybox` are never allowed this way, nor is a link named as an interpreter that leads to another kind of
  program (a `bash` that is `busybox`).
  If the file that carries the wrapper's own name is itself a link to another file in the store (for example `.w-wrapped` a link
  to `jq`), it is followed to the real file, which has another name, and the rule names that real file, inside the store.
  A wrapper whose `#!` line is a store link to a shell under another name, one whose last line hides its `exec` behind a
  backslash and a new line, and one that starts through `#!/usr/bin/env` are not followed, and `tego rules check` says so;
  anything else that is not followed is named by it too, with what to add by hand.
- `exec.deny` and `exec.ask` win, by any name the file has: `exec.deny: [python3]` keeps a Python out of
  `[bash, python, aws]`, and a file is not allowed when a link or a second name in its folder, or the file a denied name
  leads to on `PATH`, is the denied one. A deny of a shell name keeps a wrapper's shell out only when the shell has that
  name: `exec.deny: [sh]` keeps out a `bash` whose folder links `sh` to it (and `gh`, which needs it, does not start),
  while `exec.deny: [dash]` leaves the `bash` that `[bash, gh]` derives, and `gh` starts.
- Nothing is followed for an entry written as a path, or as a command with words (`"gh pr list"`).

In a real Claude Code session on NixOS 26.11 under a names-only list (`claude bash git ls python3 curl node npm jq`),
every tool the agent used started by name except the agent itself: nixpkgs' `claude` is such a wrapper, and the run
ended with exit status 126 and no word of why. With this version `claude` beside `bash` is followed to
`.claude-wrapped` (the agent's own `ugrep` and `bfs` are that same file started under another name, so they are
covered too), and a run whose command ends with exit status 126 after a program start was refused now says, under its
closing line, which file was refused and under which rule.

nixpkgs' `pi` (Pi's package, [pi.md](pi.md)) is two wrappers deep, and the second does not carry the
first one's target form: `pi` ends in `exec -a "$0" ".../.pi-wrapped" "$@"`, and `.pi-wrapped` ends in `exec
".../nodejs-24.22.3/bin/node" .../cli.js "$@"`. Run on NixOS 26.11 with Pi 1.6.0 under a names-only list: `pi` beside
`bash` is followed to `.pi-wrapped`, and beside `node` to the `node` it starts, also when the `node` on `PATH` is
another build (below, the tools run on 2026-12-22). Printed in the guest: the system's
`/run/current-system/sw/bin/node` is a link to `.../nodejs-24.22.3/bin/node`, the path the wrapper starts, which is
itself a link to `.../nodejs-slim-24.22.3/bin/node`; both names end at one file. Without `pi` in the list the run ended
with exit status 126 at `.pi-wrapped`.

`tego rules check` prints, for each entry it followed, the files it allowed and how each was reached: `interpreter`,
`makeWrapper target` or `makeCWrapper target`. That line starts with `note:` (a line that only informs does; every finding starts with `warning:` or `error:`); it is
information, not a finding, and changes no exit status. A program started this way is recorded under the entry you wrote: the wrapper's target
as `exec[gh]`, its `#!` interpreter (or an interpreter a wrapper starts by its `exec` line, as `.pi-wrapped`'s
`node`) as `exec[gh].interpreter`. The second can be the agent starting the build's bash
directly with a script of its own, not `gh` running: read it as a start of that interpreter. The
run's first record line lists each such file with its chain (`run_start.derived_execs`). Each run finds the files
again, so a system update needs no change to the contract; a run that is already going keeps the files it started
with.

Thirteen wrapped tools were started by name on NixOS 26.11 at Basic, Plus and Max: `gh`, `cargo`, `nvim`, `claude` and `rustc`
(each beside `bash`), `pip` and `aws` (beside `bash` and `python3`), `npm`, `npx` and `yarn` (beside `node`), the `python3`
environment, `uv` and `docker`. `gcc` is not followed: its wrapper chooses between two `exec` lines, and its last line is
`fi`. Other forms were tried too: with `sh` or `fish` named, `gh` is followed; with `deno` named in place of `node`, `npm` is not
(the warning says why); `[perl, corelist]` runs, and `[corelist]` alone warns and stops at its start; a Perl tool that starts
another program by name is refused at that program; and `yarn` beside `node` starts with no note at all.

Tools whose wrapper starts an interpreter with a script were run on NixOS 26.11 on 2026-12-22, with `nodejs_22` on `PATH`
while each package starts its own Node.js 24: `pi` 1.6.0 (two script wrappers), `svgo` 4.1.0 (a script wrapper) and
`prettier` 3.9.10 (a compiled one). Each prints its version at Basic with its name, `bash` and `node` in the list, where the
build before this change stopped at that `node`; `pi` also at Plus and Max. `[pi, node]` is enough when `pi` is the
contract's command, since a command's own `#!` shell is allowed with it; when another program starts `pi`, name `bash`
too, or the run stops before it starts and says so. Without `node`, `tego rules check` says to add it, and the run stops
at the package's `node`: `pi` and `svgo` end with exit status 126 and the closing line above, `prettier` with 255 and no
such line, since a compiled wrapper says nothing when its program cannot start (`tego receipt` lists the refusal). A copy
of `pi`'s wrapper, or a link to it, in a folder the agent may write and first on `PATH` was not followed. At Plus and
Max the start of that `node` is recorded as `exec[node]`, since an entry there matches a file by its name first.

What it does not do: a program a wrapper starts later by name, through a `PATH` the wrapper sets (`aws` runs `uname`
from another store path), is not followed; name it in `exec.allow`, and at Plus and Max a store path may still be
needed for it. A real compile starts more programs than the compiler's wrapper names: `cc1`, `collect2`, `as` and
`ld` for C, the linker for Rust, `compile`, `asm` and `link` of Go's tool folder. These are not wrappers and are not
followed: on NixOS 26.11 a C build under a name-only list needed 8 entries, a Rust build 10 and a Go build 4, each a
store path that names one build. For those, write `package:` (below).

### Real builds: `package:<name>` for a compiler's helpers

`exec.allow: [package:gcc]` allows the helper programs of the compiler a name leads to, found again at the start of every
run, so a system update needs no change to the contract. It is for compiler toolchains only: the package the name leads to
must hold `nix-support/orig-cc` naming a gcc package (one holding `libexec/gcc/` and `bin/gcc`) or
`nix-support/orig-bintools` naming GNU binutils (`bin/ld.bfd` and `bin/as`), Go's `share/go/pkg/tool`, or, behind
rustc's wrapper, `lib/rustlib`: the toolchains measured in a real build. `package:clang` (whose package holds
`clang-repl`, which runs code inside its own process), LLVM's binutils, `package:git`, `package:python3`,
`package:coreutils` and any other package are an error (`package-not-toolchain`): write the bare name, whose wrapper is
followed as above, and name clang's helpers by hand. A program that runs code inside its own process (`clang-repl`,
`lli`, `gdb`, `lldb`) or starts a debugger (rustc's `rust-gdb`, `rust-gdbgui`, `rust-lldb`) is never allowed through
`package:`, by any name it has. The name is followed through the same root-owned chain as a
wrapper (a toolchain in your own profile grants nothing, and says so), and what is allowed:

- the programs in that package's `bin/`, `libexec/` and `share/go/pkg/tool/` (never a `.so` file, never `lib/`), each as
  its exact store path, never by name;
- never a program another entry speaks for: one an `exec.deny` or `exec.ask` entry names by any of its names, a shell,
  Python or other general interpreter unless `exec.allow` names one of its kind, a tool a command pattern constrains
  (`"git status"`), or a script whose `#!` interpreter no rule allows.

`tego rules check` prints one note per entry: the file the name reached, the package and how (`nix-support/orig-cc`), how
many programs it allowed with the first names, and what it left out and why. A start through it is recorded as
`exec[package:gcc]`, and the run's first record line has one item per entry in `run_start.packages`: the package, the
count and a SHA-256 of the sorted paths. Measured on NixOS 26.11 in December 2026, granted: 20 programs for `package:gcc`
(the drivers and gcov tools, `cc1`, `cc1plus`, `collect2`, `lto1`, `lto-wrapper`, `g++-mapper-server`; its one `.so`
is never granted), 16 for `package:ld` (GNU binutils), 9 for `package:go`, and for `package:rustc` `rustdoc` and
`rust-analyzer-proc-macro-srv`. A `package:` entry whose name is not on the run's `PATH` is an error at run and at check
(`exec-not-on-path`): it can grant nothing; a contract imported or edited before the toolchain is installed gets a
warning instead, as a bare name does. Compile refuses a table the root levels or the open-file limit cannot hold, and says how many to remove.

Three builds, with no store path in the contract (`fs.write: [./work/]`, `env.set: {TMPDIR: "${TEGO_PROJECT_DIR}/work"}`),
as measured on NixOS 26.11 in December 2026:

```yaml
# C: gcc -o work/hello hello.c                     Basic, Plus, Max: exit 0
exec: {allow: [bash, gcc, as, ld, mkdir, "package:gcc", "package:ld"]}
# Rust: mkdir -p target && cargo build --offline   Basic, Plus, Max: exit 0 (rustc links through cc)
exec: {allow: [bash, cargo, rustc, cc, ld, mkdir, "package:rustc", "package:cc", "package:ld"]}
# Go: go build -o work/hello .                     Basic, Plus, Max: exit 0
exec: {allow: [go, mkdir, "package:go"]}
```

What the three contracts above need when run exactly as a plain tool runs them (Basic, 2026-12-15, `tego run --record full`,
with `fs.write` and `env.set` as in the first line): the Rust build writes `./target/` and a `Cargo.lock` beside `Cargo.toml`, so
the contract's `fs.write` must hold `./target/` as well as `./work/`, and the `Cargo.lock` must exist before the run (made
outside Tego with `cargo generate-lockfile --offline`); without it, `cargo` stopped with "failed to open: .../Cargo.lock:
Permission denied" (exit 101). The Go build was measured with `GOCACHE` set into the write folder
(`env.set: {GOCACHE: "${TEGO_PROJECT_DIR}/work/gocache"}`); it was not tried without. In every one of those runs each start
was `allow`: the NixOS wrappers of `gcc`, `cc`, `ld`, `go`, `cargo`, `gh` and `npm` started no core tool, and the only one
the builds needed, `mkdir`, was started by the user's own command (`bash -c "mkdir -p target && cargo build --offline"`).

On a machine with clang installed beside gcc, the name `cc` may lead to clang's wrapper, and `package:cc` is then refused
(`package-not-toolchain`: clang is not covered). The Rust example is not covered there yet: measured on NixOS 26.11 in
December 2026, naming gcc as cargo's linker (`CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER: gcc`, with `package:gcc`)
failed at all three levels with `collect2: posix_spawnp: Permission denied`, since the name `ld` leads to another
binutils wrapper than the one gcc's own `collect2` starts.

`tego events <run> --kind exec` then shows `gcc`, `cc1` and `collect2` as `exec[package:gcc]`, the unwrapped `ld` as
`exec[package:ld]`, and Go's `compile`, `asm` and `link` as `exec[package:go]`. The Rust build needs its `target` folder made first at Plus and Max. Cargo makes `target` by creating a folder beside it
(`target` and six random characters) and renaming that folder to `target`; at the two root levels the built-in `.env`
protection and any other name rule refuse such a rename for a folder inside the project (the folder the run starts in, or the
contract's): to the name of a dependency folder (`target`, `node_modules`, `vendor`, `.git`, `.venv`, `venv`), beneath one, or out of
the folders the rule covers ([ADR 0043](../adr/0043-name-entries-for-deny-read.md), D5; the record's line is
`rename-outside-contract`, and the closing lines of `tego run` and `tego rules learn` say which of the three it was). Without
`mkdir -p target` the build stopped with "failed to create directory .../target: Permission denied" at Plus and Max, with or
without `package:` (measured on NixOS 26.11, cargo 1.99.0, December 2026). Make the folder in the folder cargo builds from (in
a workspace that is the workspace root, not the member's folder: `cargo build` in a member made `target` in the root), and
again whenever it is missing: `cargo clean` removes it (it removed 22 files), and the next build was refused again; a fresh
clone has none. `tego compile` and `tego rules check` note a `Cargo.toml` with no `target` beside it at Plus and Max
(`cargo-target-missing`). A `CARGO_TARGET_DIR` inside the project with another name also builds, but it is no advice here: a build
tree can hold more than the 50000 entries the compile reads when it looks for `.env` files, and past that nothing refuses
reading a `.env` file it did not reach. At Basic the rename is allowed and the same build exits 0; a secret present at launch
stays unreadable under its new name where held reads serve the run (GAPS A11), and one made during the run and moved there does not.
A deny of a helper is recorded under that deny: `exec.deny: [cc1]` beside `package:gcc` stops the build with the
refused start labelled `exec.deny[cc1]` (it read `unmatched` with the build before this one).

Whoever can write or create the project's `flake.nix`, `flake.lock`, `shell.nix`, `default.nix`, `.envrc` or
`devenv.nix` chooses what your next dev shell runs, outside Tego, and where its names and `package:` entries lead: an
`.envrc` saying `use flake` runs a `flake.nix` the agent creates at your next prompt. `tego rules check` warns
(`dev-shell-writable`) for every contract whose write or ask entries cover a place where one of them is or would be, in a
folder a dev shell is made from: the working directory or a folder above it up to the repository's root that holds one of
those files, or any of those folders when the run was started inside a Nix shell (`IN_NIX_SHELL`); with or without
`package:`.

In the run's record, the start of `gh` is `exec[gh]` and the start of the wrapper's own bash with a script of the agent's is
`exec[gh].interpreter`.

### A dev shell's names from one run to the next

An agent that may write the project can change which program an allowed name starts in the next run, and nothing refuses it.
A dev shell puts bare `/nix/store/<hash>-<package>/bin` folders first on `PATH`, and the project's `flake.nix` chooses which
build each holds. A run that edits `flake.nix` (the same holds for the other files above) and a `nix develop` of yours
afterwards give the next run a `jq` that is another file, possibly a script of the agent's. The contract's `exec.allow: [jq]`
binds to whatever the `PATH` finds each time, so the next run starts it. Measured on NixOS 26.11 at Basic, Plus and Max
(Plus and Max started with sudo keeping the shell's environment): the edit is admitted, your next `nix develop` rebuilds the shell without a question, and
the next run starts the new `jq`. Your own shell has by then run whatever the project's files put in it (a `shellHook`
runs as you); Tego cannot come before that.

What Tego does about it is to say so, in two places and only when something changed. It asks nothing and refuses nothing.

**At the start of the next run.** On a machine that has a `/nix/store`, every run records, for each bare `exec.allow` name, where
it found it: the file, for a name found in a store folder named directly on its `PATH` (the start line's `exec_bound`, record
revision 43), and one of three words for any other name (`system`, `yours`, `other`; the start line's `exec_bound_elsewhere`),
never a path. The next run of the same contract file in the same working folder compares its own finding with those, and prints:

```
tego run: warning: since the last run of agent.yaml in this folder (<run id>, <date>), these names lead to other programs than they did then:
  jq: /nix/store/<hash>-jq-1.8.2-bin/bin/jq -> /nix/store/<hash>-jq/bin/jq (now a shell script)
  git: now chosen by your dev shell: /nix/store/<hash>-git-2.50/bin/git (now a compiled program); the last run here found it in the system's folders
  python3: now found at /home/<you>/.nix-profile/bin/python3, in your own folders, which an install of yours or your shell can fill; the last run here found it in your dev shell's folders
  Your dev shell chose them. The files it is built from were written since then by run <run id> (flake.nix).
  Tego compares where each name was found with the last run of this contract in this folder, not with any state you checked or chose, and takes that run's start line as it stands in your ledger folder, which it does not verify. When it cannot read that ledger within a few seconds, or the last run lies past the newest 400 runs, it says nothing, and that silence does not mean nothing changed. It does not see a file that changed inside your own folders, a change made before the last run, names past 64 in a run, or variables that tell programs where to load code from, and it speaks only after your shell has already run the project's code as you. The run starts.
```

The three kinds of line are a name whose file in a store folder changed (`jq`), a name your dev shell now supplies that the last
run found outside its folders (`git`), and a name now found in one of your own folders (`~/.nix-profile/bin`, `~/.local/bin`) that
the last run found in your dev shell's folders or in a place that was not yours (`python3`). When only the third kind is listed,
the second line says that your own folders hold what you or your shell installed there.

**In the last lines of a run that changed one of the files a dev shell is made from.** A run whose receipt lists a change to
`flake.nix`, `flake.lock`, `shell.nix`, `default.nix`, `.envrc`, `devenv.nix`, `devenv.yaml`, `devenv.lock`, `devshell.toml`, a
`sources.json` in a `nix` or `npins` folder, or a `*.nix` file under the folder that holds one of them, says so, one line for each
folder:

```
  dev shell: this run changed flake.lock, flake.nix in /home/<you>/proj. Your next `nix develop` or `nix-shell` there runs what they say, as you and outside Tego, and chooses which programs the next run's names lead to. Read them first: `git -C /home/<you>/proj diff HEAD -- flake.lock flake.nix` shows what is not committed, `git -C /home/<you>/proj log -p -- flake.lock flake.nix` a commit this run made.
  dev shell: with direnv in /home/<you>/proj, your next prompt may already have run them.
```

The commands name the folder (quoted as a file name is), so they read the right files from whatever folder you are in. It says "changed": a file the run removed or renamed counts. The same sentences stand in a "Dev shell files" block of the run's
Receipt page in the dashboard, which shows runs at Basic. When the run's contract could write those files and its record cannot say
whether it did (the run's record was off, the allowed writes were not recorded at its tier, the list of changed files was cut, the
record lost some events or cannot say whether it did, or its summary could not be built), the line says "cannot say whether this run changed them" and to read the files before you enter
the shell again; it never reads as "nothing changed". When the lists name a change and the record lost some events, a second line
says there may be more.

Measured on NixOS 26.11 on 2026-12-16 (kernel 6.18.66, Nix 2.35.6) at Basic, Plus and Max, with a dev shell holding `jq` and
twelve other programs: the first block appeared in run 2 after run 1 had edited `flake.nix` and `flake.lock` and `nix develop`
had been entered again, naming run 1 as the writer; after an edit made by hand outside any run it said "No run's record names a write
to the files it is built from since then"; with the last run's `jq` removed from the store it said that file is no longer in the store; after `nix flake update`
of an input that twelve names came from it listed eight and counted four; and it printed nothing on a second run with no
change, and nothing for a contract started outside a dev shell, before and after the flake changed.

- Neither asks nor refuses: the run starts. They are words, not a boundary.
- The block's second line says which Tego runs wrote one of `flake.nix`, `flake.lock`, `shell.nix`, `default.nix`, `.envrc` or
  `devenv.nix` in the working folder or above it since the last run here (up to the newest 60 runs; it says when it read
  fewer), or that no Tego run did: a change you made yourself, or `nix flake update`, reads "No run's record names a write to the files it is built from since then".
- When the last run's file is no longer in the store (a garbage collection), the line says so and that Tego cannot say
  whether the name changed; it does not look further along the `PATH` for a file to compare.
- After `nix flake update` many names can change at once: the block lists the first eight, then one line counts the rest;
  `tego rules check` shows the file every name leads to.
- No block is printed on a first run in a folder, on a system without a Nix store, or when no name moved. Silence says only that:
  it does not say "nothing changed". Not covered: a name the last run did not list, a file that changed inside your own folders (a
  name in `~/.nix-profile/bin` both times), a change made before the last run, the second run after a change (the last run is then
  the new baseline), a run from another folder or another contract file (each has its own last run), the last run's start line as it
  stands in your ledger folder, which this comparison does not verify, a ledger it cannot read within a few seconds or past its
  newest 400 runs (it then says nothing), a name that moved into a folder others can write (a group's or another user's) rather than one of your own, which the line for your own folders does not say, a run on a build that did not write the finding, names past 64 in a run, variables that tell programs where to load code from, the contract, and the data
  a program reads.
- The closing lines do not see a file changed through another name than the one recorded, a shell that imports files outside the
  folder and the files listed above, a run whose record is off (they say they cannot say, and only when the contract could write
  those files), a run kept by a service (its lines go to the journal, which is not read before you enter the shell), or a run at
  Plus or Max in the dashboard, which does not show root runs. At Basic the record of which file a program opened is advisory
  against a hostile program (GAPS C40).
- The baseline is the last run here, not anything you chose: Tego keeps no list of builds you chose and asks no question. A
  run that starts from a changed shell makes that shell the baseline of the next.

To make one name always mean the system's program, write its path under `/run/current-system/sw/bin/` in `exec.allow` instead of
the bare name (`/run/current-system/sw/bin/jq` for `jq`). A stand-in that your dev shell puts first on the `PATH` is then another
file, which no entry allows, and the run refuses it; the dev shell's own build of that name is not available to the run. Measured
at Basic on NixOS 26.11 on 2026-12-17: with `exec.allow: [bash, jq]` and a stand-in `jq` first on the `PATH` the stand-in ran;
with `exec.allow: [bash, /run/current-system/sw/bin/jq]` the stand-in did not run (rc 126) and the system's `jq` started by its
path. It does not stop your own shell from running what the project's files put in it.

Measured on NixOS 26.11 on 2026-12-17 (kernel 6.18.66, Nix 2.35.6) at Basic, Plus and Max, in a guest: a run outside a dev shell
and the next one inside `nix develop` printed the first block's "now chosen by your dev shell" line for `jq` and `bash`; a `jq`
copied to `~/.local/bin` and put first on the `PATH` gave the "now found at" line, and the run after it, with that `jq` in place
both times, printed nothing; a run that appended to `flake.nix`, one that renamed a file over `flake.lock`, one that checked out
`flake.nix`, one that removed `shell.nix`, a grandchild that appended to `devenv.nix`, and one that created `nix/extra.nix` and
`npins/sources.json` each printed the closing line for exactly those files; a run that staged and committed a change printed
it, and `git diff HEAD` showed a staged change that `git diff` did not, `git log -p` the committed one; a run with its record off
that wrote `flake.nix` said it cannot say; a run that read only printed nothing. The dashboard's Receipt page showed the same sentence at Basic.

Agents the NixOS module runs (`programs.tego`'s units) have a fixed `PATH`: `%h/.local/bin`, `/run/wrappers/bin`,
`%h/.nix-profile/bin`, `/etc/profiles/per-user/%u/bin` and `/run/current-system/sw/bin` (`nix/module.nix`, `agentPath`).
It holds no store folder, so those agents never meet a dev shell's names and never print the first two kinds of line above.
Two of its folders, the first and third, are yours to change, so a start of one of them is expected, from the code and not measured, to say in the journal a name that is now
found in one of them where the last start found it elsewhere (the third kind); nobody reads the journal before you enter a shell.

## In a dev shell

`nix-shell`, `nix develop` and direnv (`use nix`, `use flake`) put the tools in store folders at the front of `PATH`, and
the programs there are followed as above. Measured on NixOS 26.11 with a shell holding `gcc`, `zlib`, `pkg-config`, `gh`,
`jq`, `python3.withPackages (p: [ p.requests ])` and `nodejs`, under a contract that extends `tego/no-secrets`, Basic level.
The dev shell adds 67 variable names to a plain login's (none looks like a secret), and `tego/no-secrets` passes few of them, so
a build in the run failed (`Package zlib was not found in the pkg-config search path`, `zlib.h: No such file or directory`). The
preset `tego/nix-dev-shell` passes the 29 a build reads (`NIX_CFLAGS_COMPILE`, `NIX_LDFLAGS`, the compiler, linker and `pkg-config`
wrappers' role names for `x86_64` and `aarch64`, `PKG_CONFIG_PATH`, `PKG_CONFIG`, the tool names `CC`, `LD`, `AR` and the like, and a few more;
the list with a reason for each is in `pkg/spec/presets/v1/nix-dev-shell.yaml`), and nothing else of the shell. Use it beside
`tego/no-secrets`:

```yaml
extends: [tego/no-secrets, tego/nix-dev-shell]
fs: {write: [./out/, ./.tego/tmp/]}
env: {set: {TMPDIR: "${TEGO_PROJECT_DIR}/.tego/tmp"}}
```

- The dev shell points `TMPDIR`, `TMP`, `TEMP` and `TEMPDIR` at a new folder under `/tmp` for each session
  (`/tmp/nix-shell.jwKfXm/`), which a run may not write, and `gcc` aborts, so the preset passes none of them. A contract
  that `tego rules learn` made from a build run in the shell has the fix in it: the entry `./.tego/tmp/` in `fs.write` and the
  four variables set to it in `env.set` (below), and it runs in the same shell with no step by hand. A contract you write
  yourself needs the same two lines, as above: an `env.set` of a temporary folder written as an ABSOLUTE path (the
  `${TEGO_PROJECT_DIR}` token is one; Nix refuses a relative one: `not an absolute path`), and `./.tego/tmp/` in `fs.write`.
  The run makes that one folder, and `.tego` above it, when they are missing (every other write entry is made only as its
  last folder, and its parent must be there).

  What the run does with `./.tego/tmp/`, in the folder it starts in:

  - It makes `.tego` and then `tmp` as the user the agent runs as, with mode 0700, at Plus and Max too (the run is started by
    root there and the folders are made with that user's credentials and no capabilities, never as root and handed over). It follows no link: a
    `.tego` or `tmp` that is a symbolic link or a file, one that belongs to another user (root's `.tego` is accepted), and
    one that its group or every user can write, stop the run with a sentence that names the folder. The folder it grants
    is the one it checked, so a link put there between the check and the grant stops the run too.
  - It makes nothing in a folder that its group or every user can write (`/tmp` itself, a project folder with mode 775, as a
    umask of 002 makes): another user could make `.tego` first or swap it. For a project folder of your own the run says so
    and gives the command, `install -d -m 700 .tego .tego/tmp` (with the folder's full path), to run once as the user the
    agent runs as: both folders get mode 0700 whatever the umask is, so the next run accepts them and no other user can read
    what the agent keeps in them (`mkdir -p` under umask 002 makes them mode 775, which the next run refuses, and under 022
    mode 755, which lets every user read them). For a working directory in or beneath `/tmp`, `/var/tmp` or `/dev/shm` the
    run gives no command: it says to run from a folder of your own. A `.tego/tmp` that is already there and passes the checks
    above is used in such a folder, but in a project folder its group can write another member of the group can rename `.tego`
    after the check: the grant stays on the folder that was checked, while `TMPDIR` is a path, so the agent's programs then
    write their temporary files where that path now leads. This follows from the folder being group-writable, as for every
    write entry in one (read from the code; not run in a guest).
  - A project on a vfat, exfat or NTFS file system has no owners, and neither has an NTFS or exFAT volume mounted through FUSE
    (`ntfs-3g`, `exfat-fuse`): the folders belong to the user and carry the mode that the mount names (`uid=`, `gid=`,
    `umask=`). The checks refuse them unless the mount gives the agent's uid and a umask that leaves no write bit for group
    and others: `umask=022` passes (the folders are mode 755, and every user can read them), `umask=077` passes and keeps
    other users from reading them. The sentence names that file system, for a `.tego` or `tmp` that is there and for one
    that is missing (a missing one gives no command, as none can change a mount's mode). Other FUSE file systems may have
    owners, so the FUSE sentence is added to a refusal only and says which mounts have none.
  - A folder the run made has its own `.gitignore` of one line, `*`, so `git add -A` takes nothing from it. A folder you made
    is left as it is.
  - The folder stays between runs and grows until you empty it. Its files count toward the 50000 directory entries that
    `tego compile` reads when it looks for `.env` files (past that it warns, and nothing refuses reading a `.env` file it did not
    reach). A socket made under it must fit the 107 bytes of a unix socket's path, which `/tmp/nix-shell.XXXXXX/`
    left more room for (measured on NixOS 26.11 at all three levels: Python's `multiprocessing.Manager` makes its socket 32 bytes below `TMPDIR`; with `TMPDIR` of 70 bytes it worked, with 88 it stopped with `EOFError`).
  - `tego rules learn` makes this proposal only when a write went to a session's folder under `/tmp`, `/var/tmp` or
    `/dev/shm`, the run's working directory is inside the workspace, and neither is at or beneath one of those folders or
    inside tego's own state folders; otherwise it prints the line that says what to add. The folder named after the shell's
    session is never an entry. It sets all four variables, since the record does not say which one a program read;
    Java reads none of them (`java.io.tmpdir`), and a program with `/tmp` written into it fails as before.
- **Through sudo the shell's variables are gone.** At the two root tiers (Plus and Max) `tego run` is started with `sudo`, and
  sudo clears the environment (`env_reset`) before Tego sees it, so `tego/nix-dev-shell` has nothing to pass and the build fails
  with `Package zlib was not found`. Keep the shell's variables by giving sudo its `-E` option, placed before the checked path of
  tego (`"$(command -v tego)"`) and followed by `run agent.yaml`; the build then works at both tiers (measured on NixOS 26.11 in
  December 2026). Naming the variables in sudo's `env_keep` (`security.sudo.extraConfig` on NixOS) does the same. A plain run of a
  contract that extends the preset, started through sudo with none of the dev shell's variables set, now prints this as a warning
  (`dev-shell-sudo`) before it starts; it changes nothing that is allowed. The same holds for any contract that relies on a
  variable of your shell.
- The Python environment and Node needed no variable. `python3` by name (a `python3.withPackages` environment is a wrapper) is
  followed to the environment's own program like any wrapped tool ("Wrapped programs" above; measured on NixOS 26.11 in December 2026),
  so no store path is added by hand; `node` and `npm` started by name.
- Not passed by the preset, so a shell that needs one names it: `PYTHONPATH` (Python packages put in `buildInputs` rather than
  `python3.withPackages`), `NODE_PATH`, `RUSTFLAGS`, `NIX_RUSTFLAGS`, and a cross-compiling shell's `*_FOR_BUILD` names.

Which ways of installing a tool are followed (a wrapper such as `gh` allowed by name): the system's packages
(`environment.systemPackages`), a user's packages declared in the configuration (`users.users.<name>.packages`),
`nix-shell`, `nix develop`, and direnv with `use nix` or `use flake`. Not followed: a tool in your own profile
(`nix profile install`, `nix-env`), because you, and so the agent, can change where its name leads. Then either declare the
tool in the system or your user's packages, or start a dev shell and run from it (the name then leads to the store file
itself). `tego rules check` says this where it happens. Plain programs such as `jq` start by name in all of these ways.

`tego rules learn` in a dev shell used to write the programs it saw as store paths (11 of 11 in the test), since the shell's
`PATH` folders are store folders; a path names one build, so the learned contract stopped working after an update that
changed the compiler (a different `gcc` failed at the start). From record revision 43 the run's start line keeps the `PATH`
its names were found on, and learn writes a name (`gcc`, `gh`) where that name reaches the very file the run started, a kind
name beside a wrapped tool a shell started, whose interpreter needs one (`bash` for `gh`, with a note that it lets the agent start `bash` with any
script), a `package:` entry for a compiler's helpers, and a store path only for what no name reaches. Learn compiles its own
proposal and writes by path whatever the compile does not admit, and says so when the record holds no `PATH` (a run of an
earlier build) so that names could not be checked. Measured on NixOS 26.11 on 2026-12-10, learn writes `bash` and the command's name (`gh`), with no store path, for a wrapper started directly or through a shell, and paths for a name shadowed by a script in a folder you own; each learned file ran. A contract learned from a build in a Nix dev shell grants no write in the shell's `/tmp` folder; it gives the run `./.tego/tmp/` in its place, with `TMPDIR`, `TMP`, `TEMP` and `TEMPDIR` set to it, and the run makes the folder ("In a dev shell", above, and `docs/user/learn.md`). The
stored record holds the `PATH` (it names your other projects) and what gives the record itself gives it too (`tego events --json`, the CI
bundle's copied ledger); every summary leaves it out, the receipt, learn's proposal and the CI receipt's display copy of the start line among them. It no longer
proposes the name-service socket: a learned contract leaves `unix:/var/run/nscd/socket` out and says why in a comment, as it does for
the Nix daemon's socket (programs fall back to their own lookup when it is refused, and an entry for it lets the run ask the daemon
about any user, group or host name); add it by hand when an account or a host the run needs comes from a directory. The comment
appears when the learning session connected to the socket and the connect was allowed or only observed (a watched run, or a
contract that allowed it). A session whose contract refused the socket writes no line for it that learn could turn into an entry:
the program's own lookup answered, nothing is proposed and nothing needs saying.

The run page of the dashboard shows only a count of processes and actions (for example "4 processes · 89 actions" for the
four files of a `gh` run) and has no row per program. The per-program views are `tego receipt <run>`, whose "Programs run"
section lists each file with its number of starts (`.gh-wrapped` 2, `gh` 2, the wrapper's bash 1, the system's bash 1), and
`tego events <run> --kind exec`, which lists every start with its rule: `exec[gh]` and `exec[gh].interpreter`.

## Capturing TLS traffic

A contract with `capture: uprobe` (and `record: full`) records a program's HTTPS requests at Plus and Max. On NixOS the
system's `libssl` is in the store only; it was measured on NixOS 26.11 that capture finds the one the program has loaded:
`curl --http1.1 https://cache.nixos.org/...` recorded `ssl_request`, `ssl_response` and a `decision` line at both levels.
The default `curl` of the same system (8.23) speaks HTTP/2, which capture cannot read: the record then holds `run_start ...
capture=uprobe` and a `gap supervisor capture: h2` line and no request, and the run prints only "1 gap in the record", so
read the gap with `tego events <run>`. Set the client to HTTP/1.1 where it has such a switch (`curl --http1.1`). Capture at
Basic was not tried on NixOS.

## The Nix daemon

`nix-shell`, `nix build` and `nix run` ask the Nix daemon, a service that runs as root, through the socket
`/nix/var/nix/daemon-socket/socket`. A contract with no `net:` section refuses every connection to a socket the run
did not make itself, so a program that calls `nix-shell` inside a run is refused at that connect (tried on NixOS 26.11:
`nix-shell -p hello` is refused at all three levels). What a person sees depends on where they look. The program gets
Nix's own words, `opening a connection to remote store 'daemon' previously failed`, which do not name Tego or the
socket. Tego's views do name it, in this version: `tego events` ends the refused line with the socket's description in
brackets, "the Nix daemon (the system service that downloads, builds and installs software as root for any user who
asks): its builds and downloads run as root outside this run's rules"; the receipt's refused list says "That socket is
the Nix daemon (...)"; and the dashboard's page for the line ends its sentence with "that socket is ...". A run recorded
by an earlier build shows it too, since the record always held it, in the line's `what` field. These words were seen on NixOS in `tego events`, in the receipt and on the dashboard's run page, Refusals page,
detections page and line page. To allow the socket, write `net: {allow: ["unix:/nix/var/nix/daemon-socket/socket"]}`. Then the daemon builds and
downloads for the agent, as root and on the daemon's network, and may add files to `/nix/store`. None of that is in
the run's record: the record shows the connect and the programs that later run. Files it builds are new programs, which
an `exec.allow` list refuses until it names them. `tego compile` gives a finding, `daemon-socket-escape`, on an entry that
allows the socket, however the entry is written: the socket's own path, a link to it, a hard link of it. It says what
the entry gives: root's builds, which can run programs the contract does not name; root's network, which fetches for
the run whatever `net` allows and can carry a file's text out in an address (both seen at all three levels on NixOS
26.11 with the socket allowed); new files in the store; none of it in the record. A user in Nix's `trusted-users` is root
through this socket. `tego rules learn` leaves the socket out of a learned contract and says so, and `host_sockets: true`
(a key of its own at the top of the contract, not under `net:`, where it is a schema error) lists it among the sockets it
opens when it exists. Treat it like `docker.sock`: never allow it for an agent you do not
trust.

## Secrets

The real sops-nix module was measured (NixOS 26.11, the module enabled with an age key at `/var/lib/sops-nix/key.txt` and
three secrets): `/run/secrets` is a symlink to `/run/secrets.d/<generation>`; `/run/secrets.d` is a ramfs mounted
`mode=751`, owned `root:keys`; and a `nixos-rebuild switch` makes a new generation inside it, which stays refused because
the folder is a row of its own. Reading a secret through the link or through the generation folder was refused at all
three levels, with the link repointed to a new generation during a run, when the contract named both folders in
`deny_read` (the rows built in now are the same folders).

Tego's built-in list of places a run cannot read (`docs/spec/builtin-deny-read.md`) holds the places NixOS's secret
managers use: `~/.config/sops/age` (and `~/.config/sops-nix/secrets`), and, where they exist when the contract is compiled, `/run/secrets`,
`/run/secrets.d`, `/run/secrets-for-users`, `/run/secrets-for-users.d` (sops-nix), `/run/agenix`, `/run/agenix.d`
(agenix), `/run/keys` (NixOps) and `/var/lib/sops-nix` (the age key sops-nix uses); for the home-manager modules
`~/.config/sops-nix/secrets` and, under `/run/user/<uid>`, `secrets.d`, `agenix` and `agenix.d`. Before this version a default
contract read all of them (a planted file in each was read at all three levels; only `~/.ssh` and `~/.netrc` were
refused). The `.d` folders have rows of their own because the link (`/run/secrets`) is repointed at each activation. A refused read of
one of these rows shows in `tego events` with a note that the place is a built-in row, so it is not mistaken for a rule you
wrote. The note is on the line of the read itself (`fs ... refused:read-denied fs.deny_read[/run/secrets] ... [a built-in row ...]`);
the `refused` line that follows it does not carry it. At Plus and Max it is there by default. At Basic a refused read of a
protected file is not listed one by one at the default record level (the closing text of the run says so), so the note shows
only with `record: full` (`tego run --record full`), which is also the setting that lists every read. What the receipt and the
closing summary say there is what the record holds: the kernel refuses such a read inside the open, so no line and no count of it
exists, and they name the built-in places in force instead ("built-in protected places in force here: /run/secrets, /run/keys; a
read of one is refused by the kernel and is not listed at this record level (--record full lists every read)"). That sentence
states protection; it is never a number of refusals.
A place that does not exist when the contract is compiled has no row of its own in that run, but it is not left open:
a `/run/agenix` made as root during a run was refused in that same run, at Basic, Plus and Max, by the run's snapshot of
the places to protect (the record names the rule `deny-read-snapshot`), and the next run lists it among `builtin_rows` and
refuses it by its row. The same measurements with the real sops-nix module, a changed secret and a real `nixos-rebuild switch`
during a run: the secret, the new generation folder and the links stayed refused at all three levels.

What is not covered, and what to write:

- **`/etc/nixos` is not protected by default.** An agent is rightly asked to edit it. Where it holds a secret, deny it:
  `fs: {deny_read: ["/etc/nixos"]}`. Naming `deny_read` yourself keeps the built-in list. `deny_read: []` switches the whole
  list off, these NixOS rows included (a read of `/run/secrets` and of the age key then succeeded in the test); the
  `deny-read-disabled` warning names the credential places and the secret-manager places it gives up.
- **A secret written into the Nix configuration is in the store**, which every user can read. No row can protect it, and
  `tego rules check` and `tego compile` warn (`store-deny-read`) on a `deny_read` entry that resolves into `/nix/store`.
  Read secrets from a file outside the store at run time, as sops-nix and agenix do.
- **`~/.config/nix/nix.conf`** is not a row: it configures every Nix command. Keep `access-tokens` in a file it
  includes, and deny that file by name.
- **`/run/credentials/<unit>`**, where systemd puts a credential a unit loads with `LoadCredential=`, is not covered. It
  is still open: a service that runs as your user leaves its credentials readable to your user, and Tego's own service
  unit may pass its sign-in the same way. Deny it by name for an agent that runs beside
  such a unit.
- On any system, not only NixOS, `/run/secrets` is now refused unless the contract says otherwise. See the changelog.

## A service unit

The unit `examples/systemd/tego-agent@.service` set `PATH` to `%h/.local/bin:/usr/local/bin:/usr/bin:/bin`, where a
NixOS system has only `env` and `sh`. A contract that allowed `sleep` stopped with `exec-not-on-path`, exit 125. With
`PATH=%h/.local/bin:/run/current-system/sw/bin` the unit started the agent and stopped it cleanly. The unit now lists
`/run/wrappers/bin`, `/etc/profiles/per-user/%u/bin`, `%h/.nix-profile/bin` and `/run/current-system/sw/bin` after
`~/.local/bin`; the other three were not tried, and the unit loads with them under `systemd-analyze --user verify`.
Linger and a reboot with the unit running were not tried.

## Run an agent as a service on NixOS

An agent that runs as a service under its own account needs that account and the programs its contract names. On
other systems they are made with commands (`apt-get`, `dnf`, `useradd`); on NixOS they are written in the
configuration:

```nix
users.users.svc = { isNormalUser = true; linger = true; };
environment.systemPackages = [ pkgs.python3 ];
```

then `sudo nixos-rebuild switch`. `linger` is the same as `sudo loginctl enable-linger svc` ([nixos-flake.md](nixos-flake.md),
the home-manager table): without it the account has no user manager at boot, and with it a user unit runs with nobody
logged in (measured on NixOS 26.11: after a reboot an account with linger had its agent running again by itself, and one
without linger had no user manager and nothing running until it logged in). The account in this example has a login shell;
an account whose shell is NixOS's `nologin`, and `isNormalUser` with `linger` as written here, were not tried.

Write `python3`, not `/usr/bin/python3`, in the contract's `command` and `exec.allow`: a NixOS system has only `env` and `sh` in
`/usr/bin`, and the name is found on the run's `PATH`, as on every system. The unit is the example unit or the module's
agent instance ([nixos-flake.md](nixos-flake.md)); both ran across a reboot (measured), and the module's instance is started for every user who logs
in, so an account with no contract of that name shows a failed unit.

## Things you meet in the first hour

Each of these was found on a stock NixOS 26.11 (2026-12-08 and 09); the messages and the fixes
below are in this version, and a later run on NixOS covered each of them, except where a sentence says "not run".

**A setuid program in a contract** (`/run/wrappers/bin/sudo`, `su`, `passwd`). NixOS keeps them as `-r-s--x--x` root: you
may start them and not read them. At Basic the run stopped with `ruleset build failed: reading "/run/wrappers/bin/sudo"`
and no cause; it now says the file is a program you may start but not read, that a program that changes user cannot work
inside a contract at this level (a run never gains privileges), and to remove it from `exec.allow` and run it outside
Tego. `tego rules check` says the same of a contract that names such a file, in a warning called `setuid-unreadable`. At Plus and Max the wrapper starts and the program it then starts is refused.

**Getting an agent.** The first question of `tego setup` and the install step now say where the guide looked (the folders
of `PATH`). Two ways to get Claude Code or Codex on NixOS: the nixpkgs packages `claude-code` and `codex` (in
`environment.systemPackages`, or `nix-shell -p`; both started under the contract the guide writes), or
`programs.nix-ld.enable = true;` in your configuration before the vendor's installer. Without nix-ld the installer for
Claude Code downloads its program and then stops with NixOS's "Could not start dynamically linked executable" error;
with it the installer finished and `claude --version` ran under the contract. Pi (`pi`) needs no nix-ld. With nothing
installed, type `nix-shell -p pi-coding-agent`, then install Tego, type `tego setup` (choose Pi) and the `tego run` line it
prints: the package brings its own Node.js. With Node.js from nixpkgs on `PATH` the guide offers Pi's own installer, which
puts the current Pi in your home; without Node.js it names the two packages and fetches nothing. Both ways were run from an
empty home to the end of a task, under the contract the guide writes. [pi.md](pi.md), "On NixOS", has the commands and
what an `exec.allow` list needs.

**Builds in a contract: `TMPDIR`.** `/tmp` is refused by default, so a compiler or `nix-shell` that wants a temporary
folder stops (`gcc`: `Cannot create temporary file in /tmp/: Permission denied`; Go: `creating work dir: mkdir
/tmp/go-build...: permission denied`; `nix-shell`: `creating directory "/tmp/nix-shell-...": Permission denied`). Give the
run a temporary folder inside the project, writable by the contract, and name it by an absolute path: `env: {set: {TMPDIR:
"/home/you/project/tmp"}}` with `fs: {write: ["./tmp/"]}` (make the folder first). A relative `"./tmp"` is not accepted:
Nix stops with `not an absolute path: "./tmp"`.

**The cpu fix line.** `systemd.services."user@".serviceConfig.Delegate = "cpu memory pids";` is already the state on
stock NixOS: the packaged `user@.service` lists `pids memory cpu`, so `tego doctor` does not print it there, and where cpu
is missing although the unit lists it, the line says so and to log in again (a user manager that started before it) instead
of suggesting the same write. Where it is needed (a configuration that reset the list), it was the line that restored cpu
after a reboot, and a `CPUWeight` on the user slice alone did not, so it is the line given. For the cpu line of
the root-level doctor the NixOS form is `systemd.slices.system.sliceConfig.CPUWeight = 100;` (the option names were read in the
nixpkgs 26.11 sources; not run on a guest).

**A file delivered as a link into the store.** `environment.etc."tego/config.yaml".text = ...` makes `/etc/tego/config.yaml`
a link into `/nix/store`, and every run of every user then stopped with `[config-untrusted]`: the store is group
writable, so Tego does not trust a file reached through it, and that decision stays. The message now names the cause
and the fix: add `environment.etc."tego/config.yaml".mode = "0644";`, which makes a real root-owned file. A contract
delivered by home-manager's `xdg.configFile` is a link into the store too, and the registry refuses it
(`path escapes from parent [registry-entry]`); the message now says so. Copy the contract into
`~/.config/tego/agents/` (at activation), or give its path: `tego run /path/to/contract.yaml`.

**`tego scan`.** It cannot read `/etc/systemd/system` and `/etc/systemd/user`, which on NixOS are links into the store, so
no unit of the system or of the users is looked at. This is a limit, not a finding of nothing: the output names those
two as not read and why. A plain `tego scan` started as root or through sudo is refused on purpose (a plain scan looks at your own
processes; under sudo it cannot tell whose they are). The refusal is one sentence and exit status 2, with no result block
after it: run `tego scan` as yourself, or run it as root with `--advanced` to look at every user. It prints a full `sudo` command only when it can check the path of `tego`. When `tego` sits in your own
folder it prints none and says: type the command you just ran again, with `--advanced` after the word `scan`. That form was
run on NixOS: with the path of `tego` in your own folder typed after `sudo`, the scan ran as root over every user and ended with exit status 0.

**The dashboard.** `tego dashboard` starts it as a transient user unit, so it does not come back after a reboot: run
`tego dashboard` again after you log in (`tego setup` and `tego doctor` do not make a unit that starts at boot). A second
account on the same machine finds port 8484 taken; `tego dashboard` then starts that account's dashboard on the first
free port from 8485 to 8499, the ports a run is refused a connection to, as it is to 8484. For an agent that must run all the time, a declared user unit worked in the
test (it needs `path`, since a NixOS user unit has no `/usr/bin`, and the example unit's exit statuses):

```nix
systemd.user.services.tego-agent-svc = {
  description = "Tego agent svc";
  wantedBy = [ "default.target" ];
  path = with pkgs; [ bash coreutils ];   # the programs the contract names, by name
  serviceConfig = {
    Delegate = "yes";
    ExecStart = "%h/.local/bin/tego run --service svc";
    SuccessExitStatus = "143";
    RestartPreventExitStatus = "143 125";
  };
};
```

Linger (`sudo loginctl enable-linger <user>`) is still needed to run it with nobody logged in. A declared unit for the
dashboard itself was not tried.

**A fetch that worked, and "Refused 9 actions".** The C library asks the name-service socket (`nscd`,
`/var/run/nscd/socket`) before it resolves a name itself, and a contract with a `net:` section refuses that socket: the
program then falls back to its own resolver, and the fetch works or fails at the connect to an address, as the contract
says. In the test a successful `curl` of an allowed host still recorded six refused connects to that socket. The receipt's
short summary now says how many of the refusals were such routine system lookups ("Refused 9 actions. 6 of them were routine
system lookups ..."), and keeps the total. The socket is not allowed and its lines are not hidden. In a contract with no
`net:` section, a refused line for it reads "the name-service cache (nscd), which answers name lookups: a program refused it
falls back to its own resolver", in a contract with a `net:` section as well (measured on NixOS: the line was bare there while the
receipt counted it as a routine lookup; "Refused 4 actions. 2 of them were routine system lookups" for a successful `curl`).

**Whether to let a run use the name-service daemon.** Tego refuses the name-service daemon's socket (nscd; NixOS runs nsncd) by
default. Programs then look names up themselves, which works for the accounts in `/etc/passwd` and for DNS names. If your
account, or a host you need, comes from a directory or from the local network (LDAP, SSSD, systemd-homed, `.local` names), add
`unix:/var/run/nscd/socket` to `net.allow` (on a machine with SSSD and no nscd, `unix:/var/lib/sss/pipes/nss`). The run can then
ask that daemon about any user, group or host name, and the daemon asks every source in `/etc/nsswitch.conf` for it, including
multicast queries on your local network; the record shows the connection, not the names asked. `tego rules check` says this on
the entry, naming the sources of your `nsswitch.conf` as of that check. Write the entry as the path programs connect to, `/var/run/nscd/socket` (on some systems `/run/nscd/socket`): an entry that is a link to the socket gets the same note, but programs connect to the socket by its own name, which the link's text does not allow, so their lookups stay refused, and the note says so. Beside `net.dns.mode: off` or `broker` the entry is an
error (a contract that compiled before and now does not): the daemon resolves names for the run, which those modes remove the
run's own way of doing. A contract with no `net:` section admits no host socket (`host_sockets: true` takes effect only beside
`net: {mode: open}`, and admits every host socket, which is too wide): add a `net:` section that names it. SSSD's own sockets (`/var/lib/sss/pipes/nss`, `pam`, `ssh`, `sudo`, `autofs`) are
named host sockets, each with a sentence in a refused line.

**A sign-in that Claude Code does not see.** `tego setup` writes `~/.config/tego/agent.env` with one line per sign-in, in the
form `NAME='value'` (the name, an equals sign, the value in single quotes). A line written another way, without the quotes,
is not read: the agent then says "Not logged in" and `tego setup` says "installed, not signed in". The run's first lines and
the guide's first screen now say "Skipped line N of <file>" and the form to use, and never print the line. This was found on
NixOS and is the same on every system.

**Builds in a NixOS test machine.** Set `virtualisation.writableStore = false;` in the machine: it is the recommended
setting, measured at exit 0 with a write entry on a plain and on an optimised host, since the store is then
the host's, with no layer to guess. With the default writable store, `/nix/store` is an overlay whose lower layer is named
as the machine's first stage saw it, and Tego's check that no write entry reaches its own programs guesses a place for it
through every mount whose root is `/`; every run with an `fs.write` entry stopped with `... cannot be examined (permission
denied) ... [contradiction]`. With this version, no place is guessed through a kernel interface mount (tracefs, debugfs,
bpf, pstore, sysfs and the like: `tego rules check` names the ones it skipped), and a guessed place under a folder only
root can search (systemd's credentials folders) or under a root folder whose group the launching user is not in
(`/run/keys`, root:keys 0750, at Basic) is taken as one no run can reach, as long as no write or ask entry reaches that
folder or another mount of the same file system: `tego rules check` prints a note for each, and the run's first record
line lists them (`root_only_places`). Every other place that cannot be examined still refuses. The one you are likely to meet is a machine with a second
logged-in or lingering user (a test of a user service usually has both): its `/run/user/<uid>` is a folder Tego cannot look
into, so it cannot tell that the guessed place is not the overlay's lower layer. This version takes that folder as out of every
run's reach when it is that user's own memory file system (a tmpfs of its own, owned by that user, mode 0700, nothing mounted
beneath it, no ACL), the folders above it are root's, and no write or ask entry of the run reaches it or another mount of the
same file system: `tego rules check` prints a note naming it as another user's runtime folder and its uid, and the run's first
record line lists it with `owner_uid` (the record is shared, so that user's uid is in it). Where one of those does not hold, the
run still ends with exit 125; the refusal names which, says that the place lies in another user's runtime folder (`/run/user/<uid>`),
and gives the two cures: set `virtualisation.writableStore = false;` in the test machine, or log the other user out and turn off
its linger before the run; when your own write or ask entry reaches the folder (`fs.write: [/run/]`), narrow that entry. A run
at Plus or Max compiles as root and is not affected. A local user who can mount a file system (a FUSE mount on a folder of its own)
can make such runs end with exit 125 on this machine: that is a limit, not a way to write there. Measured on a NixOS 26.11 test machine
(December 2026) with a second user who lingered and was logged in: a run with a write entry exits 0 at Basic, Plus and Max, and
the record line lists `/run/user/<uid>` with `owner_uid` at Basic. On a host whose store is optimised, the loader inside the machine has two names; it is held on the machine's
overlay, 9p or virtiofs store as on an installed one (above). Measured on a stock test machine with nothing unmounted
(NixOS 26.11, December 2026): a run with a write entry exits 0 at Basic on a plain and on an optimised host, `root_only_places` lists
the two credentials folders and `/run/keys`, and the note names the twelve kernel mounts no guess was made through. A user
who IS in `/run/keys`'s group can search it: the guessed place then answers "no such file" and is simply absent, as any
place that is not there, so that user runs too (measured, exit 0) and needs no exception. An installed system has no
overlay store.

**`NIX_PATH` under `tego/no-secrets`.** The released preset does not pass it, and a run that evaluates `<nixpkgs>` stops
without it. Add it to the contract's own list: `env: {pass: ["NIX_PATH"]}`. Locale, curses, TLS in `curl`, Python and
git worked without the other Nix variables.

**Removal.** A fresh account has no `~/.config`; `tego setup` makes it. It is in the list of what Tego made, and
`tego uninstall --everything` takes it away when it is empty. One that existed before, or holds anything else, is never
touched.

## A home folder on a persistent volume

For a system that keeps `~/.config/tego` and `~/.tego` on a persistent folder (the "impermanence" pattern), use bind mounts
declared in the configuration (`fileSystems."/home/<you>/.tego" = { device = "/persist/home/<you>/.tego"; fsType = "none";
options = [ "bind" ]; };`, and the same for `.config/tego`; make the mount points as the user first, or they are root's).
Measured on NixOS 26.11 with the folders on the root file system, at all three levels: `tego doctor` Ready, `tego setup` with
the demonstration agent finished and its files landed in the mounted folders, the six checks passed at Basic, Plus and Max,
the dashboard answered, and after a reboot (the mounts back by fstab) the four earlier runs verified and the six checks passed
again. `tego doctor` shows one short line that the protected folder "also appears at" the persistent path: nothing needs doing.

Links instead of bind mounts were measured to work only in part in the build tested: a run at Basic and the dashboard (given
the link's real folder with `--ledger`) worked, while `tego setup` stopped and a run at Plus or Max was refused, because Tego
does not follow a link in the folders it keeps. In this version the refusal names the link as a link and gives the two ways out
(a real folder, or a bind mount); that wording is not run on NixOS yet. Use bind mounts.

**A root file system on tmpfs** (2026-12-23; `/` in memory, and `/nix`, `/boot`, `/etc/nixos`, `/var/lib` and `/home` bind
mounts from the disk, as an impermanence set-up has): the system booted twice, `~/.tego` and `~/.config/tego` (your records,
the rules `tego setup` made, the list of what Tego made) were there, the records of the runs that had ended verified (the
folder of one Max run that an earlier power cut ended was still root's and was not read with `sudo`), `tego doctor` said
Ready, the dashboard started and the six checks passed at three levels. A protected file and a record reached through their
second name under `/persist` were refused at three levels. `/etc/machine-id` is new at each boot unless you keep it, so the
first part of a run id changes; nothing else did.

## A power cut

2026-12-23: the virtual machine was killed from outside with runs alive, and booted again. Tego does not force each line of
a record to the disk while a run goes; Linux writes them within about 35 seconds. The record of a Basic run about 60 seconds
old verified as far as it had reached the disk ("not ended", a torn last line ignored) and held its first 30 seconds. The
record of a Max run under half a minute old was left empty: `events.jsonl holds no run_start`. `tego status --all` listed
the first as lost, and said the second is root's run and how to read it; `tego doctor` said Ready and a new run worked.

## Remove Tego

`tego uninstall` listed what it would remove and asked three questions. After it and a reboot, nothing of Tego was
running or failed. It left, as it said it would: `~/.tego` (your records), `~/.config/tego` and the sample project
(measured then: a sample that is still untouched now goes with `tego uninstall`). It no
longer leaves an empty `~/.local/bin` (measured with this version's build on NixOS 26.11: `tego uninstall --everything`
took it, the empty `~/.local` and the programs). The empty folder Tego makes under `/run/user/<uid>` is now listed and
removed too, when it is empty (never while a run is in it). When an always-on agent unit
(`tego-agent@<name>`) was used, systemd keeps its slice, `app-tego\x2dagent.slice`, loaded after the unit stops, until your user manager
stops (at logout). `tego uninstall` now stops that slice, and lists "Stopped the empty slice ..." among what it removed, but only
when your user manager says no unit is in it and its cgroup holds no process, checked after your services are stopped. If
something is still in it, nothing is stopped (stopping a slice stops whatever is inside it) and the last screen says
"app-tego\x2dagent.slice: left loaded, it holds ...".

Lingering (`loginctl enable-linger`) is left alone by `tego uninstall` unless Tego itself turned it on, which no part of Tego does
(its guide only prints the line for you to type). If it was already on before Tego was installed, the removal says nothing about
it and leaves it on, so your own lingering services keep running. If it was off at install and is on now, the removal cannot tell
whether you or Tego turned it on, leaves it on and says so in one sentence with the command that turns it off ("Linger is on
for your account, and Tego cannot tell whether it turned it on or you did, so it did not turn it off ...").

## Limits, in full

The short list is on [Tego on NixOS](nixos.md).

- **A run that spins on a refused program** (a script that calls a program the contract does not allow in a loop, 11,000
  refusals and 33,030 lines of record in the test). The closing summary read the whole record after the agent had ended, so its
  line came later the longer the record was: 300,000 lines (about 161 MiB) took 5.6 seconds on an idle guest and 15 to 26 on a
  loaded one, past the time it was given. In this version the read begins with the run, and at its end only the last lines and
  one raw read of the file are left (ADR 0183). Measured on NixOS 26.11 at Basic, in one guest on a busy host, the earlier
  build beside this one: with 33,030 lines the summary took 3 to 7 seconds before and 0.1 to 0.9 now; with 300,000 lines the
  earlier build gave up after its 37 seconds each time, and this one said "chain verified" after 0.8 to 8.3, with and without
  three busy loops beside it. Before the summary the record is written out to the disk, which takes what the disk takes
  (from 0.1 up to 20 seconds on that host), and that has not changed. When the file no longer holds what was read while the run went, the record is
  read whole at the end, as before, within 5 seconds and 200 milliseconds for every MiB, 60 seconds at most. If that
  runs out, the closing line says what was not done and the command that does it: `summary not available (reading the record
  (about N MiB) took longer than the N s allowed here; the record is not damaged, and tego receipt <run> builds this summary)`
  and `chain not checked (it took too long; tego events <run> --verify checks it)`. With the read at the end, runs repeated at
  Basic and at Max, also with three busy loops running and during a `nixos-rebuild`, closed normally ("chain verified")
  with the 33,030-line record, and `tego receipt` counted the refusals exactly. At Plus and Max a run under heavy processor
  load can carry one real gap, flagged in the closing line (`bpf-trampoline-miss`: recording coverage is uncertain); a gap line is how
  the record says that something may not be in it, so its counts are then a minimum.
- **An adjustable contract's `live.fence.exec`** takes a program's name or a path through root's links and holds the store file it leads to (above). Programs from your own profile (`nix profile install`, standalone home-manager), a dev shell's folders and the core tools one by one cannot be fence entries, and a run that is alive across a switch keeps the build it started with.
- **A run started through `sudo` (`sudo "$(command -v tego)" run`) cannot be shown live in the dashboard**: the dashboard
  commands refuse to run as root. Answer such a run's held requests with `sudo "$(command -v tego)" approve` (measured on
  NixOS 26.11, not NixOS-specific). The dashboard's page for such a run says what to type (sudo, the full path
  `command -v tego` prints, then `ask`, `approve` or `deny`; seen on NixOS 2026-12-23).
- **An agenix secret with `symlink = false`** at a path of your own is an ordinary file there, and a run can read it. Name it
  in `fs: {deny_read: [...]}`, and it is refused.
- **A power cut in the middle of a run** loses the lines of the record that Linux had not yet written to the disk (above,
  "A power cut").

## What earlier builds got wrong, run again on NixOS (2026-12-23)

- A plain `curl` of an allowed host under `tego watch` opens `~/.ssh/known_hosts` (nixpkgs' `curl` links libssh2): no
  sensitive read, no High detection, and `tego rules learn` allows the host. A contract that guards `~/.ssh` still refuses
  the read.
- The same `curl` looks for `~/.config/curlrc`. On an account with no `~/.config` folder, an earlier build counted that
  missing file as a secret read, with a High detection, and `tego rules learn` left the host out. Now: nothing counted.
- `tego rules edit` with no `EDITOR` or `VISUAL` opens `nano`, or `vi` when there is no `nano`. With neither installed, it
  says to install an editor or to name yours with `EDITOR`.
- `tego setup` without nix-ld offers Claude Code's own installer with "No" as the first choice, and an install that fails
  ends with the two NixOS ways. (Run with a stand-in installer: the provider's was not fetched.)
