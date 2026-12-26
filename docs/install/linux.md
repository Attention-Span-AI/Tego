# Tego on Linux: the details

The short steps are in [the install guide](../INSTALL.md#linux). This page holds the requirements, every stop and its repair, the
settings, what was tested and how to check your machine.

- [Requirements](#requirements)
- [The install](#the-install)
- [If something goes wrong](#if-something-goes-wrong)
- [What was tested, and what was not](#what-was-tested-and-what-was-not)
- [Settings and exit statuses](#settings-and-exit-statuses)
- [Check the machine](#check-the-machine)

On NixOS, read [Tego on NixOS](../user/nixos.md) too. Tested on 2026-12-26:
release files built from this version's code, installed by the installer on NixOS 26.11 (kernel 6.18) from a local folder; the
download from GitHub was not part of it. Plus and Max are not
in this edition. On NixOS, `~/.local/bin` is not on the `PATH`: the installer's last screen says how to add it.

## Requirements

| | |
|---|---|
| Operating system | Linux, amd64 or arm64. The engine runs in a Linux VM on macOS and a WSL2 distribution on Windows ([macOS](macos.md), [Windows](windows.md)); their host commands enter Linux. |
| Kernel | Tier 1 (no root) needs Landlock ABI 2 or newer, which is Linux 5.19 or later or a backport such as RHEL 9's 5.14, and cgroup v2 with a subtree delegated to your user. The oldest kernels the project tests are 6.1 and RHEL 9's 5.14. Ubuntu 22.04's stock 5.15 has Landlock ABI 1, so no tier runs on it. [TIERS.md](../TIERS.md) has the table. |
| To install a release | One of `curl`, GNU `wget` or `python3` to download, and one of `sha256sum`, `shasum`, `openssl` or `python3` to check what was downloaded. A system with none of the first group gets one command to type (see [If something goes wrong](#if-something-goes-wrong)); a system without `curl` can use the `wget` or `python3` line right under the install line. With `cosign`, or a `gh` that is logged in, on `PATH`, the installer also checks who published the release. |
| To build | `git`, `make` and Go 1.27 (CI builds with 1.27.5). You do not need clang. |

The systems it was tested on are [below](#what-was-tested-and-what-was-not) and in [TIERS.md](../TIERS.md#platforms-checked-for-v020).

## The install

Tego keeps AI agents inside rules and records what they do. On Linux it needs no root and no packages: one line and
about 60 MB to download.

```sh
curl -fsSL https://github.com/Attention-Span-AI/Tego/releases/latest/download/install.sh | sh
```

**What you will see** (a first install on Ubuntu 24.04; while it downloads, a percent line is rewritten in place and is
gone when the step ends) is in [the install guide](../INSTALL.md#linux). Enter starts `tego setup` in the same window.
When this window does not find `tego` yet, it prints the one line to run first. Type `n` to stop here instead: the
installer then names the next command.

`tego update` runs this line for you ([Update](remove.md#update)). A second run of the same version fetches only the release's list of checksums and says `Already up to date (<version>): both
programs match the release's checksums`, or, when `tego` or `tego-control` differs or is missing, `Already installed: repairing
<version>` and puts both right. An older install gives `Already installed: updating <old> to <new>`. Then it ends the same way. Put
`TEGO_VERBOSE=1` in front of `sh` (as in [Settings](#settings-and-exit-statuses)) to see every step.

If the line says `curl: not found` (or `curl: command not found`), the line itself cannot start, because this computer
has no `curl`. Use whichever of these you have; each is one line, and each ends in the same installer:

```sh
# with wget
wget -qO- https://github.com/Attention-Span-AI/Tego/releases/latest/download/install.sh | sh
# with python3
python3 -c 'import sys, urllib.request as u; sys.stdout.write(u.urlopen(sys.argv[1]).read().decode())' https://github.com/Attention-Span-AI/Tego/releases/latest/download/install.sh | sh
```

On Alpine as it comes (BusyBox's `wget`, no certificates) use the `apk` line below instead: BusyBox's `wget` cannot check
GitHub's certificate there. The installer then downloads with `curl`, GNU `wget` or `python3`, whichever it finds. If it finds none it stops and
prints the one command that installs `curl` for your system (it offers to run it for you when you are at a terminal).
Or install `curl` yourself, then run the first line again. Type the line for your system (as root, leave out `sudo`):

| System | Install `curl` |
|---|---|
| Debian, Ubuntu | `sudo apt-get update && sudo apt-get install -y curl ca-certificates` |
| Fedora | `sudo dnf install -y curl ca-certificates` |
| RHEL, AlmaLinux, Rocky, Amazon Linux (they ship `curl-minimal`) | `sudo dnf install -y curl-minimal ca-certificates` |
| openSUSE | `sudo zypper install -y curl ca-certificates` |
| Arch | `sudo pacman -Syu --noconfirm curl ca-certificates` |
| Alpine | `sudo apk add curl ca-certificates` |

If `tego` is "not found" right after the install, this terminal window does not have `~/.local/bin` on its `PATH` yet.
The installer prints the one line to type in this window (`export PATH="$HOME/.local/bin:$PATH"`); it asks before it
adds that line to your start-up file for later windows, and `tego uninstall` removes it.

## If something goes wrong

The installer repairs what it can without asking, asks before it changes the system, and otherwise says in two lines
what happened (`X ...`) and what to do (`Do this: ...`). Running it again is always safe. The first rows are the ones a
beginner meets.

| What you see | What to do |
|---|---|
| `curl: not found` before anything else | Use the `wget` or `python3` line above, or install `curl` with the table above, then run the first line again |
| `X This computer has no tool to download with` | Type the command it prints under `Do this` (as root), then run the line again |
| `X Cannot reach github.com` | Check your internet connection (and `https_proxy` behind a proxy), then run the line again |
| `The download stopped ... Trying again` | Nothing: it tries three times, for a timeout, a lost connection or a server error |
| `X GitHub had a problem (HTTP 503)` | Wait a few minutes, then run the line again |
| `X The server refused the download (HTTP 403)` | Your network or proxy may block `github.com`: allow it, or use another network. It is not retried |
| `X There is no release v... to download` | `TEGO_VERSION` is wrong: write it like `v0.2.0`, or leave it out for the latest. It is not retried. If it says this copy of the installer belongs to that release, run the newest installer it names, or name a version |
| `X A web page came back instead of the download` | A network login page or a proxy answered: sign in to the network, then run the line again |
| `X Cannot make a secure connection` | Set the clock if it is wrong (`sudo timedatectl set-ntp true`), or install `ca-certificates` (the line it prints) |
| `X Tego installs into your own home and needs no sudo` | Run the line it prints, as yourself, without `sudo` (it keeps your `TEGO_VERSION` and other settings) |
| `This window does not find tego yet` | Type the `export PATH=...` line it prints, or open a new terminal (log in again if that is not enough) |
| `A check of this computer found a problem` | Type `tego doctor`: it shows every finding and how to fix it |
| `X ... is a file, not a folder` | Move it away with the `mv` line it prints, then run the line again |
| `X ... belongs to root, not to you` | An earlier `sudo` install did it: type the `sudo chown -R <you> ...` line it prints |
| `X ... cannot be written`, or `The new Tego is not allowed to run from ...` | The folder is read-only or on a `noexec` mount: run the line with `TEGO_PREFIX=/some/folder` in front of `sh` |
| `X The latest release (...) is older than the Tego you have` | Nothing was changed. To go back, run the line with `TEGO_VERSION=<that version>` in front of `sh` |
| `X The check of who published ... failed` | Do not install this release. Run the line with `TEGO_VERBOSE=1` in front of `sh` to see why, and [report it](https://github.com/Attention-Span-AI/Tego/issues) |
| `X This is WSL 1` or `This is a 32-bit system` | Switch the distribution to WSL 2 (`wsl --set-version <distribution> 2`); Tego ships for 64-bit Intel, AMD and ARM |
| `X This computer has no tool to check downloads with` | Install `coreutils` (the line it prints) |
| `X Cannot make a temporary folder`, or `Cannot save the download` | Run the line with `TMPDIR=/folder` in front of `sh`, naming a folder you can write with about 150 MB free |
| Anything else | Run the line with `TEGO_VERBOSE=1` in front of `sh`, and send what it prints to the [issues page](https://github.com/Attention-Span-AI/Tego/issues) |

The rarer cases (a missing `HOME`, an interrupted earlier run, another `tego` first on the `PATH`, an IPv6-only network) are
in the longer table under [Settings and exit statuses](#settings-and-exit-statuses).

Do not fetch `install.sh` from a branch: the installer is the root of trust, so take it from a tagged release, as the
line above does. Piped into `sh`, it still runs before anything checks it. To run only a script you have checked, verify
it first: [Check the installer first](verify.md#check-the-installer-first).

## What was tested, and what was not

**With the release files of v0.2.0**, on 2026-12-26, on fresh virtual machines and as an ordinary user. The files were built from
the release's code and served from a local folder, because the release was not public yet:

| | Ubuntu 24.04 | Debian 13 | Fedora 44 |
|---|---|---|---|
| The install line, the guide and a first session in a terminal; a new window finds `tego` | bash, zsh, fish | bash | bash |
| The whole machine before and after, for each way to remove Tego: nothing is left that [the page on removing](remove.md) does not name | yes | yes | yes |
| `tego claude` with a stand-in for Claude Code, and nine package managers under its rules: npm, pnpm, Yarn, pip, uv, Poetry, Go, Cargo, Bundler | yes | no | yes |
| Updates from the published v0.1.3 and v0.2.0-rc.7 | yes | no | no |

One repair came after these runs: the place of the cursor on the screen once a program has ended ([#216](https://github.com/Attention-Span-AI/Tego/issues/216)).

**With the release candidates of v0.2.0**, from GitHub or a local mirror: eight base images as containers (Alpine 3, Debian 13
slim, Ubuntu 24.04, Fedora 44, AlmaLinux 9, Arch Linux, openSUSE Leap, Amazon Linux 2023), where the images without `curl`
got the one command to type first; `wget`, `python3` or BusyBox in place of `curl`; downloads cut in the middle, server
errors and no network; a changed or missing program put right by a second run; and `sudo` by mistake, which is refused.

**Not tested:** ARM, a real `cosign` or `gh` in these machines, SELinux enforcing, a wrong clock, a network with IPv6
only, ChromeOS, and an update while a `tego` runs. What each distribution can enforce is in
[TIERS.md](../TIERS.md#platforms-checked-for-v020).

## Settings and exit statuses

Settings are environment variables, given to `sh`:

```sh
curl -fsSL https://github.com/Attention-Span-AI/Tego/releases/latest/download/install.sh | TEGO_VERSION=v0.2.0 sh
```

`TEGO_VERSION` picks a tag. Without it the installer takes the newer of the latest release, which it reads from the
redirect of the releases/latest page (so GitHub's API rate limit does not matter), and its own release, the one it was
published with; when the latest cannot be learned it installs its own and says so. So the install line of a release
candidate after v0.2.0-rc.7 needs no `TEGO_VERSION`. `TEGO_PREFIX` picks the folder (default `$HOME/.local/bin`; a relative path or a
leading `~` is made absolute), `TEGO_VERIFY` the check of who published the release (`auto`, `cosign`, `gh` or `sha256`) and
`TEGO_VERBOSE=1` makes it say every step: the tools it uses, the addresses it downloads from, the licence notices and Quickstart addresses, the
raw words of a tool that failed, and the note about running Tego as another account. `TEGO_YES=1` answers yes to
adding the `PATH` line and to updating over saved rules or services that need Plus or Max, and nothing else: it never installs a package, which needs root and a yes typed at the terminal.
`TEGO_CHECKSUMS_SHA256`, when given, pins the downloaded checksums file to that SHA-256 before any entries are used.
The Mac installer supplies it from its release verification; a Linux install without it keeps the checks above.
Before an update replaces a Tego, the installer asks the new one which of your saved rules files it would refuse: rules for Plus
or Max, for Adjustable mode or with `routes:`, which this edition does not have ([TIERS.md](../TIERS.md)). It also looks for a
service that runs `tego agents` or `tego adopt`: without it, new agents run without rules. It names what it finds and asks
whether to go on; Enter means no. With nobody to ask and no `TEGO_YES=1` it stops with exit 2 and changes nothing.
The installer exits with 2 for a missing dependency or for such rules or services, 3 for an unsupported platform, 4 for an unsupported architecture, 5 when there is no such release, 6 for a failed download, 7
for a checksum mismatch, 8 for a failed install step and 9 when the signature or provenance did not verify. Run it again
to upgrade.

When the same version is already installed, a second run is a check, not a claim: it fetches only the release's list of
checksums (and checks who published it as any install does), hashes the installed `tego` and `tego-control` and compares them
with the release's entries for your architecture. Both equal: it says `Already up to date` and downloads nothing more. A
different file, a missing one, or a `tego` that does not run is put right by the normal install (`Already installed:
repairing`). When the list cannot be fetched it says the installed Tego could not be checked (exit status 6, or 5 for a
release with no list) and does not say it is up to date. A pinned `TEGO_CHECKSUMS_SHA256` always installs. When a release you did not name is older than the `tego`
already installed, the installer asks (a typed yes), or stops with the line that names `TEGO_VERSION`; a version you name
is installed without that question. `TEGO_VERSION` and the latest release must look like `v0.2.0` or `v0.2.0-rc.1`.

Every fallback is held to the same checks: a downloader must verify TLS, fail on an HTTP error and follow redirects only inside
https (busybox's `wget` does not check a certificate, so it is not used), and a hashing tool is used only after it gives
the right digest of nothing. A download that fails because the network or the server is busy (no connection, a timeout, a broken
transfer, HTTP 5xx or 429) is tried three times with growing waits, each retry in one line; a 404 or a 403 is never retried; a checksum that does not match
is fetched again twice and then refused. Nothing that cannot be verified is installed.

The installer downloads `tego` and `tego-control` for your architecture, checks each against the release's sha256 checksums,
runs the new `tego` before it replaces anything, and installs both into `~/.local/bin` by rename, so a running `tego` keeps
its old copy until it ends. It ends with one next command: `tego claude`, `tego codex` or `tego pi` when that agent is on your `PATH`,
else `tego setup` (an older release says `tego start` or `tego doctor`); when `tego doctor` finds a problem it shows its first finding and makes `tego doctor` the next command.
Before that last line, the installer can ask `Set up your first agent now?` (Enter means yes) and then run `tego setup`
itself. It asks only when you are at a terminal and see what it prints, you are not root, `TEGO_YES` and `TEGO_PREFIX` are
not set, the check found no problem, no other `tego` comes first on your `PATH`, the installed `tego` has the guide and no
agent's rules are saved yet. After a yes on Linux or macOS the exit status of the line is the guide's.
Type your answer when the question is on the screen: keys pressed before it are thrown away. The question is not asked
with `TEGO_YES=1` or where `CI` is set. A job that has a terminal but no person (`docker run -t`) needs `TEGO_YES=1`.
A line about your user service manager appears only where it can see the matter (no user manager for this login, or a
manager with no message bus on Debian or Ubuntu, where the dashboard cannot start and the line gives
`sudo apt install dbus-user-session`).

For the default folder, `~/.local/bin` not being on your `PATH` is mended with one line, and only with your yes. At a
terminal the installer asks, and `TEGO_YES=1` answers yes without a terminal. The line is
`export PATH="$HOME/.local/bin:$PATH" # added by the Tego installer` (for fish, `fish_add_path "$HOME/.local/bin" # added by the Tego installer`),
added once to the file your login shell reads (`~/.zshrc` for zsh; for bash the first of `~/.bash_profile`, `~/.bash_login`,
`~/.profile`; `~/.config/fish/conf.d/tego.fish` for fish; `~/.profile` otherwise). An existing file is copied to `<file>.tego-backup`
first, the installer says what it did, and `tego uninstall` removes exactly that line. A start-up file that already puts
`~/.local/bin` on the `PATH` (Ubuntu's `~/.profile` does once the folder exists) is left alone, and with no terminal and no `TEGO_YES=1`, or for a folder you chose
with `TEGO_PREFIX`, nothing is written and the installer prints the line to add. zsh and fish read it in every new window; bash reads `~/.profile` at login, so log
in again, or run the `export` line the installer printed in the window you have.

A home install needs no `sudo` and does not accept it: started with `sudo` for another account and no `TEGO_PREFIX`, the
installer changes nothing and prints the line to run without it, keeping `TEGO_VERSION` and the other settings you gave
(also when `sudo` took them out of the environment). A value is shown only when it is printable ASCII without a `!`
(single-quoted when a shell would treat it specially); any other setting is left out, and the message says it must be typed
again. Root writes into a folder only when you name it with
`TEGO_PREFIX` and the folder and every folder above it belong to root and cannot be written by others (for example
`sudo env TEGO_PREFIX=/usr/local/bin TEGO_VERSION=v0.2.0 sh install.sh` from a file you have checked,
[Check the installer first](verify.md#check-the-installer-first)); it then edits no start-up file and runs no doctor. [Running with sudo](servers.md#running-with-sudo)
says more.

The older, longer table of rarer cases:

| What you see | What the installer does | What to type |
|---|---|---|
| Only busybox's `wget` (Alpine) | Does not use it, as it does not check a certificate: same as "no tool to download with" | `apk add curl ca-certificates` as root |
| No `sha256sum` | Uses `shasum`, `openssl` or `python3` for the checksum; with none of them it stops with exit 2 | Install `coreutils` (or any of the three) |
| No `mktemp`, or `TMPDIR` or `/tmp` cannot be written | Makes its own folder in `TMPDIR`, `/tmp`, `/var/tmp` or your home, whichever takes a file, and removes it at the end | Nothing. If every one refuses (a read-only root), `TMPDIR=/folder you can write` |
| GitHub's API is blocked or rate-limited | Not needed: the latest release is read from the releases/latest redirect | Nothing |
| `HOME` is not set | Takes the home the account database names; with none it stops with exit 8 | `TEGO_PREFIX=/folder` |
| An earlier run was killed halfway, or `tego` is broken | Removes the temporary files of dead runs and replaces the broken file by rename; a running `tego` keeps the old copy until it ends | Nothing |
| Run as root (a root login, not `sudo`) | Installs into root's own home when that home is root's, says so in one line, edits no start-up file for you | Run it as your own account to install for yourself |
| Another `tego` comes first on the `PATH` | Names it, and names the one just installed by full path | `command -v tego`, then remove or reorder the other |
| Claude Code (or another agent) asks you to log in every time, after Tego was installed or removed | Nothing: this installer and this `tego` add no line to your start-up files. A v0.2.0 release candidate's `tego start` did, when you saved a login: a line in `~/.bashrc` that loaded the saved token into every new terminal, where your own agent used it instead of its own login | `tego setup` (it removes the old line and says so), or, without Tego, the last three lines of [Uninstall](remove.md#uninstall) (`rm -f ~/.config/tego/agent.env` and the `sed` on `~/.bashrc`). Then open a new terminal: terminals that are already open keep the variable |
| The dashboard was killed (`kill -9`, or the kernel ran out of memory) and `tego dashboard` once said it did not start | Nothing is left to type by hand: `tego dashboard` clears the failed unit of its own name and starts a new dashboard, and `tego doctor` warns about a failed dashboard unit and names that command. To stop the dashboard, `tego dashboard --stop` (it also clears a failed unit) | `tego dashboard` |
| IPv6-only network | GitHub has no IPv6 address: the connection fails as above | Use a NAT64 or a proxy |

## Check the machine

```sh
tego machine check
```

Type it as yourself: this edition's level needs no root. It answers in at most five lines: `Ready:` or
`Not ready:`, what to know first, and the next step to type (`TEGO_HINTS=off` leaves the next step out), and names its
protection level as the dashboard does (Basic). Add `--verbose` for every check with its reason, the
capability table, which is what the rest of this section shows. It says the tier it found
on its `summary:` line, after the checks and before the table; in a terminal, `--verbose` then ends on stderr with one more
line, `Ready: this shell can enforce at tier 1 (landlock), no root needed.` or `Not ready: ...`, and the next step. The last line is about the dashboard: the kernel loads the
`inet_diag` and `tcp_diag` modules when Tego first asks, and the line warns only if they cannot load
(`sudo modprobe tcp_diag`).

**Over SSH.** The shell of an SSH login often stands where Linux lets an ordinary user start no supervised program. `tego run`,
`tego watch` and `tego test` then open a user scope of their own and say so once: `tego: opened a user scope for this run`.
This ran over SSH on Ubuntu 24.04 and Debian 13. Where it fails (no `systemd-run`, a manager that refuses, or no answer in
ten seconds), nothing starts and Tego prints what to type. This opens such a scope by hand:

```sh
systemd-run --user --scope bash
tego setup
```

`tego setup` and `tego doctor` check the shell they are typed in. Tego never enables lingering. `tego run --service` keeps
its unit. [user/setup-details.md](../user/setup-details.md) has the account and lifetime details.

This is `tego machine check --verbose` on a fresh Ubuntu 24.04 cloud image, as an ordinary user, with your build's own values in
angle brackets, printed by a release that had all three levels. Some of its lines name Plus and Max, which this edition
does not have. The table is cut after five rows here; yours prints in full. `(>= 5.14.0)` on the
`kernel` line is the oldest release the check accepts at all, not this level's minimum: the `landlock` line must also show ABI 2 or
newer.

```text
tego=v0.0.0-<commit date>-<commit, 12 digits> commit=<commit, 40 digits> date=<commit date> go=go1.27.5 contract_schema=0 record_v=1
ok   kernel: 6.8.0-147-generic (>= 5.14.0); without: Landlock ABI 5 (ioctl_dev) (6.10.0, device ioctls are not restricted), Landlock ABI 6 (scopes) (6.12.0, abstract unix sockets and signals are not scoped), Landlock ABI 7 (audit) (6.15.0, Landlock refusals are not in the audit log)
ok   btf: /sys/kernel/btf/vmlinux (6103569 bytes); all 94 kernel types and fields the BPF programs read are present
ok   cgroupv2: /sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service delegated, cgroup.kill writable, controllers: cpu memory pids
ok   landlock: ABI 4
ok   seccomp: NEW_LISTENER + ADDFD(SEND) round trip on syscall 319 returned fd 7; yama ptrace_scope=1 (the supervisor is the agent's parent, which Yama exempts)
off  lsm: lockdown,capability,landlock,yama,apparmor via lsm_list_modules(2); bpf is not active: tier 3 (bpflsm) is unavailable, tiers 1 and 2 are not affected; fix: add lsm=lockdown,capability,landlock,yama,apparmor,bpf to the kernel command line (GRUB_CMDLINE_LINUX_DEFAULT in /etc/default/grub, then update-grub) and reboot
ok   swap: memory.swap.max present: a run's memory cap holds swap too

summary: tier landlock; cgroup needs root; bpflsm needs root, lsm

capability matrix for tier landlock on this machine:
deny file write outside contract                   yes  yes (EACCES)
deny delete, rename, mkdir, mknod                  yes  yes (EACCES), per process tree
deny read of secret paths                          yes  by sibling enumeration; under a writable parent, held reads (the default) refuse it; `fs.reads: direct` leaves it unenforced
deny exec                                          yes  by inode (`EXECUTE` on binaries, their loader, listed scripts)
deny network by host:port                          yes  yes, supervisor-completed connects (Landlock grants declared TCP ports only)
[... 26 more rows of this table ...]

tier: landlock

ok   dashboard: the dashboard can tell which run a connection comes from
```
