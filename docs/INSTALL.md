# Install

Tego runs on Linux. On macOS it runs in a Linux VM; on Windows it runs in its own WSL2 distribution. Each has a one-command install, below; building from
source is the other way.

| System | Install | Tested on |
|---|---|---|
| Linux | `curl -fsSL https://github.com/Attention-Span-AI/Tego/releases/latest/download/install.sh \| sh` | The published v0.2.0-rc.3 as an ordinary user on Ubuntu 24.04, Debian 12 and Debian 13 guests and in eight base images (2026-11-30); the installer of the next release with the same files, on Ubuntu 24.04 and in the same eight images (2026-12-01) ([details](#linux)). Enforcement tiers per distribution: [TIERS.md](TIERS.md#platforms-checked-for-v020) |
| macOS | `curl -fsSL https://github.com/Attention-Span-AI/Tego/releases/latest/download/install.sh \| sh` | By hand on an Apple silicon Mac, through to a Claude Code session; in CI on GitHub's hosted macOS 15 runners when a pull request changes the installer or the Mac setup ([details](#macos)) |
| Windows (in testing) | `$env:TEGO_VERSION='v0.2.0-rc.7'; irm https://github.com/Attention-Span-AI/Tego/releases/download/v0.2.0-rc.7/install.ps1 \| iex` (the plain `releases/latest` line works once v0.2.0 is released; [details](#windows)) | The published v0.2.0-rc.3, installed over HTTPS from GitHub on a Windows 11 Enterprise evaluation guest (build 26300, WSL 3.0.5.0) on 2026-11-30: first install, repairs, `tego setup`, a supervised run and uninstall ([details](#windows)). Earlier rounds on the same guest: the six beginner steps and the browser dashboard, from a local mirror |

## Requirements

| | |
|---|---|
| Operating system | Linux, amd64 or arm64. The engine runs in a Linux VM on macOS and a WSL2 distribution on Windows (below); their host commands enter Linux. |
| Kernel | Tier 1 (no root) needs Landlock ABI 2 or newer, which is Linux 5.19 or later or a backport such as RHEL 9's 5.14, and cgroup v2 with a subtree delegated to your user. The oldest kernels the project tests are 6.1 and RHEL 9's 5.14. Ubuntu 22.04's stock 5.15 has Landlock ABI 1, so no tier runs on it. Tiers 2 and 3 need root and the kernel's initial process-id namespace, and tier 3 needs `bpf` in the boot LSM list. [TIERS.md](TIERS.md) has the table. |
| To install a release | One of `curl`, GNU `wget` or `python3` to download, and one of `sha256sum`, `shasum`, `openssl` or `python3` to check what was downloaded. A system with none of the first group gets one command to type (see [If something goes wrong](#if-something-goes-wrong)); a system without `curl` can use the `wget` or `python3` line right under the install line. With `cosign`, or a `gh` that is logged in, on `PATH`, the installer also checks who published the release. |
| To build | `git`, `make` and Go 1.27 (CI builds with 1.27.4). You do not need clang: the compiled BPF objects are committed. |

## Linux

Tego keeps AI agents inside rules and records what they do. On Linux it needs no root and no packages: one line and
about 60 MB to download.

```sh
curl -fsSL https://github.com/Attention-Span-AI/Tego/releases/latest/download/install.sh | sh
```

When it ends it says `Next: tego setup`. Type that; you can stop reading here.

> While v0.2.0 is in testing, that line installs the latest release, v0.1.3, whose installer prints a longer screen than
> the one below. To install the release candidate this page describes:
>
> `curl -fsSL https://github.com/Attention-Span-AI/Tego/releases/download/v0.2.0-rc.7/install.sh | TEGO_VERSION=v0.2.0-rc.7 sh`

**What you will see** (a first install on Ubuntu 24.04, copied from the terminal; while it downloads, a percent line is
rewritten in place and is gone when the step ends):

```text
Tego keeps AI agents inside rules and records what they do.
This installs Tego for your account in /home/tego/.local/bin: about 60 MB to download.
  OK This system can run Tego (Linux, 64-bit Intel or AMD)
  OK Downloaded Tego v0.2.0-rc.7 (60 MB)
  OK The download matches the release's checksums
  OK Installed in /home/tego/.local/bin

Tego is installed. (v0.2.0-rc.7)
Next: tego setup
  This window does not find tego yet. Run this line first:
    export PATH="/home/tego/.local/bin:$PATH"
Optional extra check of who published it: https://github.com/Attention-Span-AI/Tego/blob/main/docs/INSTALL.md#check-the-publisher
```

`tego update` runs this line for you ([Update](#update)). A second run of the same version fetches only the release's list of checksums and says `Already up to date (<version>): both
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

### If something goes wrong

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
| `X There is no release v... to download` | `TEGO_VERSION` is wrong: write it like `v0.2.0`, or leave it out for the latest. It is not retried |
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
it first: [Check the installer first](#check-the-installer-first).

**Tested on** the published v0.2.0-rc.4 on 2026-12-01, installed with its own line on fresh Ubuntu 24.04, Debian 13 and Fedora 44
guests in a before-and-after comparison of the whole machine (install, first run, use, each way of removing Tego, and on
Ubuntu the root route, a reboot and interruptions): nothing outside the footprint this guide documents. And on the
published v0.2.0-rc.3 on 2026-11-30, as an ordinary user, with the literal line and the files from GitHub: on fresh
Ubuntu 24.04, Debian 12 and Debian 13 guests; as an update from v0.1.3 and from v0.2.0-rc.2 on Ubuntu 24.04; and in
eight base images run as containers (Alpine 3, Debian 13 slim, Ubuntu 24.04, Fedora 44, AlmaLinux 9, Arch Linux,
openSUSE Leap, Amazon Linux 2023). Five of the eight installed at once; the three with no `curl` (Alpine, Debian slim,
Ubuntu) printed the one command to type as root, and it worked. That test found the two things this page now covers: a
line that cannot start without `curl`, and a sudo refusal that forgot the version.

On 2026-12-01 the installer of this tree was run the same way with the release's files served by a local HTTPS mirror
(the published v0.2.0-rc.3 files; the older and newer cases serve them under other tags), in an Ubuntu 24.04.5 guest on a
terminal and in the same eight images. On the terminal: a first install, a second run with matching files (the server was asked only for the list of checksums), a second run with
`tego` changed by one byte while it still printed its version, with `tego-control` changed and with it missing (each put
right), a second run with the network cut (not called up to date), an update
from the published v0.2.0-rc.3, an older version over a newer one, the question for a latest release older than the
installed one (no, then yes), the `PATH` question answered yes and no in bash, zsh and fish, and `sudo` by an ordinary user
with `TEGO_VERSION` set four ways (exported, in front of `sudo`, `sudo -E`, and the literal line): each refused and printed
the line with the version. In the images: five installed at once and three printed the command to type (and worked when it
was typed); only `wget`, only `python3`, only BusyBox's `wget`, none of the three, and no `sha256sum`; a missing, a
read-only and a file-in-the-way `~/.local/bin`; a download cut in the middle (retried, then installed), a cut that
always repeats, a 404, a 403, a server error, a web page in place of a file, and no network. The `wget` and `python3` lines
above were run on Alpine and Debian, and the line for each family above was run as root in that family's image (Debian,
Ubuntu, Fedora, openSUSE, Arch, Alpine, and AlmaLinux and Amazon Linux with `curl-minimal` removed first). A pseudo-terminal
showed the percent line for `curl`; `wget` and `python3` were checked on a terminal against a local mirror with a stand-in
for the release. `scripts/install_test.sh` covers each check, the piped form and the exit codes.

Not run: arm64, a real `cosign` or `gh` in a guest (the publisher check is covered by `scripts/install_test.sh` with
stand-ins, and by hand on the host in the published rc.3 test), SELinux enforcing, a wrong clock, an IPv6-only network,
WSL 1, ChromeOS, and an upgrade while a `tego` is running. The enforcement tiers on each distribution are in
[TIERS.md](TIERS.md#platforms-checked-for-v020).

### Settings and exit statuses

Settings are environment variables, given to `sh`:

```sh
curl -fsSL https://github.com/Attention-Span-AI/Tego/releases/latest/download/install.sh | TEGO_VERSION=v0.2.0 sh
```

`TEGO_VERSION` picks a tag (default: the latest release, which the installer reads from the redirect of the releases/latest
page, so GitHub's API rate limit does not matter), `TEGO_PREFIX` the folder (default `$HOME/.local/bin`; a relative path or a
leading `~` is made absolute), `TEGO_VERIFY` the check of who published the release (`auto`, `cosign`, `gh` or `sha256`) and
`TEGO_VERBOSE=1` makes it say every step: the tools it uses, the addresses it downloads from, the licence notices and Quickstart addresses, the
raw words of a tool that failed, and the note about running Tego as another account. `TEGO_YES=1` answers yes to
adding the `PATH` line and nothing else: it never installs a package, which needs root and a yes typed at the terminal.
`TEGO_CHECKSUMS_SHA256`, when given, pins the downloaded checksums file to that SHA-256 before any entries are used.
The Mac installer supplies it from its release verification; a Linux install without it keeps the checks above.
The installer exits with 2 for a missing dependency, 3 for an unsupported platform, 4 for an unsupported architecture, 5 when there is no such release, 6 for a failed download, 7
for a checksum mismatch, 8 for a failed install step and 9 when the signature or provenance did not verify. Run it again
to upgrade.

When the same version is already installed, a second run is a check, not a claim: it fetches only the release's list of
checksums (and checks who published it as any install does), hashes the installed `tego` and `tego-control` and compares them
with the release's entries for your architecture. Both equal: it says `Already up to date` and downloads nothing more. A
different file, a missing one, or a `tego` that does not run is put right by the normal install (`Already installed:
repairing`). When the list cannot be fetched it says the installed Tego could not be checked (exit status 6, or 5 for a
release with no list) and does not say it is up to date. A pinned `TEGO_CHECKSUMS_SHA256` always installs. When the latest release is older than the `tego`
already installed, the installer asks (a typed yes), or stops with the line that names `TEGO_VERSION`; a version you name
is installed without that question. `TEGO_VERSION` and the latest release must look like `v0.2.0` or `v0.2.0-rc.1`.

Every fallback is held to the same checks: a downloader must verify TLS, fail on an HTTP error and follow redirects only inside
https (busybox's `wget` does not check a certificate, so it is not used), and a hashing tool is used only after it gives
the right digest of nothing. A download that fails because the network or the server is busy (no connection, a timeout, a broken
transfer, HTTP 5xx or 429) is tried three times with growing waits, each retry in one line; a 404 or a 403 is never retried; a checksum that does not match
is fetched again twice and then refused. Nothing that cannot be verified is installed.

The installer downloads `tego` and `tego-control` for your architecture, checks each against the release's sha256 checksums,
runs the new `tego` before it replaces anything, and installs both into `~/.local/bin` by rename, so a running `tego` keeps
its old copy until it ends. It ends with one next command: `tego setup` when the installed `tego` has it (an older release says `tego start`),
else `tego doctor`; when `tego doctor` finds a problem it shows its first finding and makes `tego doctor` the next command.
A line about your user service manager appears only where it can see the matter (no user manager for this login, or a
manager with no message bus on Debian or Ubuntu, where the dashboard cannot start and the line gives
`sudo apt install dbus-user-session`).

For the default folder, `~/.local/bin` not being on your `PATH` is mended with one line, and only with your yes. At a
terminal the installer asks, and `TEGO_YES=1` answers yes without a terminal. The line is
`export PATH="$HOME/.local/bin:$PATH" # added by the Tego installer` (for fish, `fish_add_path "$HOME/.local/bin" # added by the Tego installer`),
added once to the file your login shell reads (`~/.zshrc` for zsh; for bash the first of `~/.bash_profile`, `~/.bash_login`,
`~/.profile`; `~/.config/fish/conf.d/tego.fish` for fish; `~/.profile` otherwise). An existing file is copied to `<file>.tego-backup`
first, the installer says what it did, and `tego uninstall` removes exactly that line. A start-up file that already adds
`~/.local/bin` (Ubuntu's `~/.profile` does once the folder exists) is left alone, and with no terminal and no `TEGO_YES=1`, or for a folder you chose
with `TEGO_PREFIX`, nothing is written and the installer prints the line to add. zsh and fish read it in every new window; bash reads `~/.profile` at login, so log
in again, or run the `export` line the installer printed in the window you have.

A home install needs no `sudo` and does not accept it: started with `sudo` for another account and no `TEGO_PREFIX`, the
installer changes nothing and prints the line to run without it, keeping `TEGO_VERSION` and the other settings you gave
(also when `sudo` took them out of the environment). A value is shown only when it is printable ASCII without a `!`
(single-quoted when a shell would treat it specially); any other setting is left out, and the message says it must be typed
again. Root writes into a folder only when you name it with
`TEGO_PREFIX` and the folder and every folder above it belong to root and cannot be written by others (for example
`sudo env TEGO_PREFIX=/usr/local/bin TEGO_VERSION=v0.2.0 sh install.sh` from a file you have checked,
[Check the installer first](#check-the-installer-first)); it then edits no start-up file and runs no doctor. [Running with sudo](#running-with-sudo)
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
| Claude Code (or another agent) asks you to log in every time, after Tego was installed or removed | Nothing: this installer and this `tego` add no line to your start-up files. A v0.2.0 release candidate's `tego start` did, when you saved a login: a line in `~/.bashrc` that loaded the saved token into every new terminal, where your own agent used it instead of its own login | `tego setup` (it removes the old line and says so), or, without Tego, the last three lines of [Uninstall](#uninstall) (`rm -f ~/.config/tego/agent.env` and the `sed` on `~/.bashrc`). Then open a new terminal: terminals that are already open keep the variable |
| The dashboard was killed (`kill -9`, or the kernel ran out of memory) and `tego dashboard` once said it did not start | Nothing is left to type by hand: `tego dashboard` clears the failed unit of its own name and starts a new dashboard, and `tego doctor` warns about a failed dashboard unit and names that command. To stop the dashboard, `tego dashboard --stop` (it also clears a failed unit) | `tego dashboard` |
| IPv6-only network | GitHub has no IPv6 address: the connection fails as above | Use a NAT64 or a proxy |

### Run Tego as another account (service units)

The installer puts Tego in the home of the account that ran it. To run Tego as another account (`sudo -u <account>`),
install both binaries in that account's `~/.local/bin`, or in a root-owned shared directory and adjust the service units;
type the absolute path after `sudo`, which does not search `~/.local/bin`. [A service account](#a-service-account) has the
whole order.

### Licence notices

Keep `tego_<version>_licenses.tar.gz` with a release you pass on; [Check the installer first](#check-the-installer-first)
says more. Its address is `https://github.com/Attention-Span-AI/Tego/releases/download/<tag>/tego_<version>_licenses.tar.gz`,
and `tego licenses` prints the same texts. The installer prints that address in verbose mode.

### Check the publisher

The installer always checks every file it downloads against the release's checksums. That shows the files are the ones the
release lists; it does not show who published the release. When the installer finds `cosign`, or a `gh` that is logged in,
it checks who published the release too, and says `The release's signature is verified`. The two are different checks: cosign verifies the checksums file's signature; gh verifies each asset's build provenance attestation. Without either, the screen ends with
`Optional extra check of who published it`, which points here. To do the check, install
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/) (or log `gh` in with `gh auth login`) and run the line again, or
put `TEGO_VERIFY=cosign` (or `gh`) in front of `sh` to require it; the installer then stops with exit status 9 if the check
fails. `TEGO_VERIFY=sha256` says you want the checksums alone and silences the closing line. To check the installer script
itself before it runs: [Check the installer first](#check-the-installer-first).

## macOS

Tego runs in an Ubuntu 24.04 VM made by [Lima](https://lima-vm.io), on Apple silicon or Intel.

```sh
curl -fsSL https://github.com/Attention-Span-AI/Tego/releases/latest/download/install.sh | sh
tego setup
```

The installer offers to install or upgrade Lima, create or start Tego's VM, and add the Mac `tego` command. Follow
its printed shell restart line if needed. `tego setup` runs the guide inside the VM, opens the dashboard in your
Mac browser and leaves you in a VM shell in the project. `tego shell` opens that shell again.

Before creating a VM, the installer resolves the selected release tag, downloads `tego.yaml` and `install.sh` into
a private temporary directory, and checks their release checksums. It uses the same `TEGO_VERIFY` setting as Linux:
cosign verifies the checksums signature at that tag; gh verifies the template, installer and the guest architecture's
Linux binaries against their provenance attestations and checks their entries in the checksums file. An explicit
verifier failure stops creation. Lima starts from the verified local template, with no Mac mounts, and receives
the selected tag, the verified installer digest and the SHA-256 of the verified checksums file. Provisioning checks
the installer digest before executing it and passes the tag and checksums digest to the Linux installation.
The guest refuses a changed checksums file before checking or installing any binary, even without a verifier in
the VM. For example, `TEGO_VERSION=v0.2.0` selects that version inside the VM too.
Pinned Mac creation requires a release template with `# tego-mac-provisioning: 1`; older templates are refused
before creation. For an existing VM, a release without this marker leaves Tego inside it as it is, without asking
or failing. Updating it from the Mac needs a later release.
The initial piped Mac script has the same trust limit as Linux; [verify it first](#check-the-installer-first) if needed.

The template, [examples/lima/tego.yaml](../examples/lima/tego.yaml), boots Ubuntu 24.04 LTS with 4 CPUs, 8 GiB of
memory and a 20 GiB disk that grows as it fills, enough for a local Kubernetes lab beside the agent. Tier 1 needs
nothing more there: Ubuntu's kernel has Landlock and systemd delegates a
cgroup to your user.

Rerunning the Mac installer refreshes its Mac command before any release lookup or guest update; a later failure
keeps that command refreshed and returns its failure status. For a compatible release, a matching guest version
is up to date. An older, missing or broken installation gets `Update Tego inside the VM from X to Y?`, default yes.
A newer guest gets `Replace Tego X inside the VM with older version Y?`, default no (including prerelease tags).
`TEGO_YES=1` explicitly accepts either; without a terminal it prints one retry command and stops. Unsupported
releases produce one note and finish normally, including with `TEGO_YES=1` or no terminal.
The update uses the same release base URL and verified checksums digest as the Mac, without recreating the VM
or changing projects, contracts or records. Existing runs keep their old executable until they finish: the Linux
installer renames new files into place. New commands use the selected release. Declining leaves the guest as it was.

If a new VM's image download fails, first run `limactl delete tego` to remove that incomplete instance before
retrying. The installer leaves deletion to you so you can inspect the instance and log. Only a not-found diagnostic
says the image is unavailable and suggests updating the installer; other download failures suggest checking the
connection and running it again.

No Mac folders are mounted in the VM by default: neither your Mac home nor `/tmp/lima` is shared. Programs in
it cannot read or write Mac files through a filesystem share. Lima stores the VM disk and configuration on the Mac;
Tego's data and projects live in the VM's own home. The Mac command enters that home or the last project inside the
VM; `tego setup` asks for a project path inside the VM, or copies a folder you name from the Mac into `~/projects/`
there. While `tego setup` runs, the Mac's `tego` command makes that copy for the guide in the VM and does not ask again
on the Mac, so a program running under your account in the VM at that moment could ask it for a Mac folder too: run
`tego setup` before you start a program you do not trust in the VM, not beside one.

To share a folder explicitly, stop the VM with `limactl stop tego`, then run `limactl edit tego` and replace
`mounts: []` with a limited mount, for example:

```yaml
mounts:
  - location: /Users/you/shared-project
    writable: false
```

Start it again with `limactl start tego`. An agent in the VM can read files in that mount, including any secrets in
it; the built-in secret paths refer to the VM home and do not protect secrets in a Mac mount. With `writable: true`,
an agent can also change Mac files there, subject to its contract. Existing VMs keep their mounts: stop and edit
one to set `mounts: []` if it was created with an older template.

`limactl shell` logs in over SSH. Automatic entry is built; validation is **owed in a guest**. Keep the manual path:

```sh
limactl shell tego
cd ~
systemd-run --user --scope bash
tego test
```

The dashboard answers only connections made by its own user. Lima forwards the VM's ports to the Mac itself,
connecting as root inside the VM; Tego's own tunnel is set up for 8484, which the template excludes from Lima's
forwarding. For a manual forward of the default dashboard, start `tego dashboard` in the VM, run this in another Mac
terminal, and open the URL it printed:

```sh
ssh -F ~/.lima/tego/ssh.config -N -o ExitOnForwardFailure=yes -L 127.0.0.1:8484:127.0.0.1:8484 lima-tego
```

The Mac command still reads the port from the dashboard link. If another process holds a different dashboard
port on the Mac, Lima's own forwarding is a likely cause. Put the dashboard back on 8484, or run `limactl stop tego`,
then `limactl edit tego` and add this rule under `portForwards` (8599 is the example port):

```yaml
  - guestPort: 8599
    ignore: true
```

Then run `limactl start tego` and `tego dashboard`. Other dashboard ports have not yet been verified on a Mac.
This leaves Lima's forwarding of other VM ports available.

The Mac command keeps its dashboard tunnel at `~/.lima/tego/tego-dashboard.sock`, reuses a confirmed live tunnel,
uses `tego-dashboard-PORT.sock` for a different dashboard port, and replaces an owned leftover socket when its
master no longer answers and that port is free. A foreign listener on the selected port is refused. It leaves a linked
or foreign-owned socket untouched. If the socket folder belongs to someone else or is writable by group or others,
it names the folder and asks you to correct its ownership and write permissions before trying again. These refusals
start no tunnel and open no browser; they create no temporary socket folder.

`limactl stop tego` stops the VM and `limactl delete tego` removes it.

**Tested on** an Apple silicon Mac by hand, in zsh, with Lima 2.3: install, `tego setup` with a Claude subscription, a
session with both blocked actions, and `tego dashboard`. On each pull request that changes the installer, the Mac test
scripts or the Lima template, CI runs on GitHub's hosted macOS 15 runners, Apple silicon and Intel
(`.github/workflows/mac-install.yml`): Lima validates the template on both.
On Intel, when a Lima driver can boot a VM there, CI runs the real installer, the Mac command, the guide, the
dashboard tunnel and a rerun; when none can, it checks that the installer fails cleanly. Apple silicon runners cannot
start a nested VM. `scripts/install_mac_test.sh` covers every installer path
with stand-ins for Homebrew, Lima, SSH and the browser.

## Windows

**Windows support is in testing.** Until v0.2.0 is the latest release, paste this in PowerShell (Windows
PowerShell 5.1 or PowerShell 7, from Start). It installs the newest release candidate, and it works today:

```powershell
$env:TEGO_VERSION='v0.2.0-rc.7'; irm https://github.com/Attention-Span-AI/Tego/releases/download/v0.2.0-rc.7/install.ps1 | iex
```

When v0.2.0 is released, this changes to the plain line `irm https://github.com/Attention-Span-AI/Tego/releases/latest/download/install.ps1 | iex`.
That line does not work yet: the latest release, v0.1.3, has no Windows installer, and Windows PowerShell then prints a
page of web text instead of an install.

Tego keeps AI agents inside rules and records what they do. On Windows it runs in **its own Linux, inside Windows**
(a WSL distribution named `tego`; WSL is the Windows feature that runs Linux). Allow about 5 minutes and about 600 MB
of downloads, with at least 5 GB free disk space. Your other Linux installations are kept.

**What you will see** (the installer of v0.2.0-rc.4 and later). Two questions are asked; Enter answers yes. The two progress lines are rewritten in place:

```text
Tego keeps AI agents inside rules and records what they do.
This sets up Tego inside Windows, in its own Linux: about 600 MB, about 5 minutes.
  OK Windows can run Tego
  Set up Tego now? Your other Linux installations are kept. [Y/n]:
  Downloading Linux: 22% (82 of 371 MB)
  OK Downloaded Tego and Linux (378 MB)
  OK The download matches the release's checksums
  Setting up Linux... 0:57
  OK Tego's Linux is set up
  Add the tego command to Windows, so you can type tego? [Y/n]:
  OK Installed in C:\Users\you\AppData\Local\Tego

Tego is installed. (v0.2.0-rc.7)
Next: tego setup
Optional extra check of who published it: https://github.com/Attention-Span-AI/Tego/blob/main/docs/INSTALL.md#check-the-publisher-windows
```

Then type `tego setup`, in the same window or a new one. If the installer says the window does not know the command yet,
it prints the exact line to type there. A second run says "Already up to date" or "Already installed: updated". Add
`$env:TEGO_VERBOSE='1';` before the line (or `-Verbose` to a saved file) to see every check and the paths.

A window called "Welcome to Windows Subsystem for Linux" may open while Tego's Linux is first set up, and Microsoft Edge may
show its own first-run page when `tego setup` opens the dashboard. Both come from Windows; close or skip them.

The checks come first, before anything is changed. If WSL is off or too old, Windows asks for administrator
permission to enable it, and the installer says why before it asks. Choose Yes. If a restart is needed, save your work,
restart Windows, open PowerShell again, and paste the line the installer prints (it keeps the version you chose).

**Preview limitation:** Windows and WSL are not fully qualified. The default WSL configuration (a private cgroup
namespace) used to refuse the guide's safety check; since the run-membership rule was switched on for WSL
(ADR 0100), setup and the four steps proceed where WSL shows two of its marks. Where WSL shows one mark only the refusal
stays. If the installer ends with "The guide is not ready on this WSL setup", it leaves the verified command for
diagnostics and removal, reports the refusal and prints one next command. Do not change machine-wide WSL settings to
bypass it. What was and was not tried is listed under "Tested on" below.

`tego setup` chooses your agent, login, project and rules in four steps. With no agent installed and signed in, the first
choice is the demonstration agent, which needs no account: the guide runs it once and ends with the commands that show
the run. Otherwise choose your agent and the test project for the first run. In the Ready panel, copy the command beginning with `cd` and press Enter. The sample's poisoned dependency tries to
read a fake secret; Tego should refuse that read and keep the record. Then type `tego session list` and
`tego session show --last`. Type `exit` to return to Windows. `tego dashboard` opens the dashboard in your browser (below).

For a saved installer file, read it first, then run `powershell.exe -ExecutionPolicy Bypass -File .\install.ps1`.
`-Yes` or `$env:TEGO_YES='1'` accepts installation questions. These never consent to removal or to changing Linux
windows and sound for all installations. Without a terminal and without install consent, the installer prints the manual
next step and stops (exit status 2).
A declined step says what was kept. Running the one line leaves no installer functions, switches or preference
changes in the PowerShell session; the command path is intentionally updated.

### Check the publisher (Windows)

The installer always checks every file it downloads against the release's checksums. That shows the files are the ones
the release lists; it does not show who published the release. To check who did, install
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/), then run the line with `TEGO_VERIFY` set:

```powershell
$env:TEGO_VERIFY='cosign'; $env:TEGO_VERSION='v0.2.0-rc.7'; irm https://github.com/Attention-Span-AI/Tego/releases/download/v0.2.0-rc.7/install.ps1 | iex
```

The installer then checks the signature on the checksums file against the release workflow of this repository, and stops
(exit status 9) if it does not match. It says "The publisher's signature on the release is valid" when it does. This path is
tested with a stand-in for cosign; it has not been run with the real cosign on Windows. The Linux commands that check a
release by hand are under [Check the installer first](#check-the-installer-first).

### What is installed

The engine remains Linux-only. The host command is a native **tego.exe**, built for Windows x64 and arm64 and
listed in the release checksums. Its checksum is checked before placement under `%LocalAppData%\Tego\bin`.
It starts the system's `wsl.exe` by absolute path and carries arguments as base64 UTF-8 JSON, without cmd.exe or
PowerShell in the argument path. Standard input goes to Linux and command exit statuses return without added
repair messages. The Windows executable is currently unsigned; release-checksum authentication and Windows
executable signing are separate things.

The installer imports the pinned Ubuntu **24.04.5 point release**, checks its SHA-256, and creates only the `tego`
distribution. Your existing Linux installations and default-distribution choice are kept. The normal `tego` user
has uid and gid **26743**, outside the usual first-user 1000, with no sudo grant. Provisioning is repeatable.
The checked Linux installer runs as that user; commands enter the systemd user manager's scope. A private
native startup client waits for that scope before
passing through the person's command; it closes when the command ends. A systemd scope alone does not resolve
the private-cgroup-namespace refusal of a build from before the rule was switched on; the rule decides now (above).
`tego doctor` shows the measured checks and remaining Windows reach.

The requested minimum is Windows build **19044** and WSL **2.6.3**. This is an implementation floor, not a claim
that every version, architecture or PC has been tested. See the exact tested-on statement below.

`tego` without arguments enters the home or last project's shell. `tego shell` accepts shell arguments too.
The banner identifies Tego's Linux, inside Windows, and says how to return. Projects live there. To copy your
project, open File Explorer and paste `\\wsl$\tego\home\tego` in its address bar, then drag the project folder in.
Use `~/my-app` in the guide, or paste the Explorer path itself, with or without its surrounding quotes.
A Windows drive path such as `C:\code\app` gets the same copy instructions. So does a rules file given as a Windows
path (`C:\work\rules.yaml`, `/mnt/c/...`, or a `\\wsl$` or `\\wsl.localhost` path): Tego's Linux mounts no Windows drive,
so `tego rules check`, `tego run` and the other commands that take a rules file refuse it with the same exit code and
`[path-missing]` as before, and the line adds where to copy the file and the Linux path to type. For Tego's own
`\\wsl$\tego\...` path it names the Linux path (`/home/tego/...`) that the same file has. This is said only in Tego's
own distribution. If you installed Tego inside another WSL distribution, such as an Ubuntu, a Windows path is told to be
no Linux path there, with where the file is if the drive is mounted (`/mnt/c/...`), and nothing about `\\wsl$` or
`/home/tego`.

### Dashboard connection

`tego dashboard` in PowerShell or cmd starts the dashboard inside Tego's Linux and opens it in your default
browser at `http://[::1]:8484/` (the dashboard's own port), signed in by a link that works once, within a minute.
A small hidden helper, the dashboard relay (`tego.exe` itself, with no window), carries your browser's
connections into Tego's Linux. The first `tego dashboard` starts it; later ones reuse it, after checking that it is
yours and that it reaches your dashboard. It admits only programs running as your own Windows account:
connections from other Windows accounts are refused, and programs inside WSL cannot reach it. Its log is
`%LOCALAPPDATA%\Tego\relay.log`.

- `tego dashboard --stop` ends the relay and, when no run is going, the dashboard in Tego's Linux too, so that
  Tego's Linux can stop by itself (below). With a run going it ends only the relay, leaves the dashboard and Tego's
  Linux up, and says how many runs keep it up: Windows stopping Tego's Linux would end them. Run it again when they
  have ended. The relay also ends when you sign out of Windows, when Tego's Linux stops, and before the installer
  updates or removes Tego. The next `tego dashboard` starts a new dashboard and a new relay.
- While the relay runs it keeps Tego's Linux, and so the dashboard, running, also after you close the window. The
  dashboard itself, started by `tego dashboard`, also keeps Tego's Linux running until it is stopped (measured for
  `tego dashboard` only; `tego setup` starts the same dashboard unit the same way, and was not measured):
  `tego dashboard --stop` is what lets Tego's Linux stop again.
- In a shell inside Tego's Linux, `tego dashboard` starts the dashboard but cannot open a Windows browser: type
  `exit`, then run `tego dashboard` in Windows.
- `http://127.0.0.1:8484` does not work from Windows: WSL's own forwarding answers there, and the dashboard refuses
  connections it cannot trace to your Linux user. No Host, peer, token, cookie or governed check is relaxed.
- WSL **mirrored networking** (`networkingMode=mirrored` in `.wslconfig`) is not supported for the browser
  dashboard: WSL then reserves the dashboard's port on Windows, so the relay cannot listen there. `tego dashboard`
  says so and opens nothing; the terminal commands still work. It asks WSL for its networking mode as soon as Tego's
  Linux is up, before it starts the dashboard, so it says so at once however long Linux took to start. When the
  dashboard does not start for another reason, the message names the command that reads its log from Windows,
  `tego shell -c "tail -n 40 ~/.tego/dashboard.log"`, and shows the log's last lines (its sign-in link is hidden).
  That message is covered by a unit test and has not yet been seen on a Windows PC.
- Answering a held request with Allow once in the browser works on the ordinary build where WSL shows two of its marks:
  in the Windows guest the held write continued within seconds of the click, with no "unauthorized peer". A guest on
  a build from before the rule was switched on, or a distribution that shows one mark, still refuses it ("Not done:
  unauthorized peer"). The record names the answer as given in the dashboard by the signed-in person (see `tego
  session show`), not as the dashboard's own process.

### Windows host reach

All WSL2 distributions of one Windows account share **one Linux kernel, loopback network and numeric user-id
space**. Root in any of those distributions is root over that kernel. The distinctive Tego uid reduces accidental
identity overlap; it does not protect against that root user. This differs from the Mac's separate Linux VM.

| Channel | Default here | Remaining reach |
| --- | --- | --- |
| Windows drive mounts and fstab | Off in `/etc/wsl.conf` | Root can re-enable or mount them. The normal user has no sudo grant. |
| Windows programs | Interop off | Kernel-wide binfmt and base init sockets can still exist. Their presence alone does not prove Windows execution works. |
| Windows PATH | Off | Doctor examines the environment the command actually receives. |
| Cross-distribution `/mnt/wsl` | Open | Other distributions can publish files and sockets accessible to Tego's user. |
| Linux GUI/audio (WSLg) | No common sockets found in the measured provisioned distribution | An ordinary `/mnt/wslg` directory is not a socket. Other WSL versions/configurations may expose GUI/audio sockets; doctor reports actual socket nodes, without claiming access was tested. |
| Windows network services | Not established closed | Reach depends on the actual Windows firewall, listener and networking mode; NAT or mirrored mode is not a blanket isolation boundary. |
| DrvFs VM sockets | Not established closed | Automount and interop settings do not prove direct unprivileged protocol access is closed. A contract's `net:` section refuses new AF_VSOCK sockets; this does not cover absent `net:` or inherited descriptors. |
| GPU | Settings off | Doctor reports `/dev/dxg` if present; the settings alone do not prove device isolation. |
| Explorer/editor access into Linux | Available | Windows can deliberately edit `\\wsl$\tego`; this grants no Linux-to-Windows drive mount. |

The default install keeps `%UserProfile%\.wslconfig`. Only the separately named **-DisableWslg** switch turns off
Linux windows and sound for **all** your Linux installations. Choose that only if you do not use their GUI apps.
`-Yes` and `TEGO_YES=1` never select it. The step comes after the command is installed, preserves unrelated
settings and a backup, and is optional: a refused or failed edit does not block installation. The installer never
stops your other Linux installations to apply it. Save their work and restart them yourself if you opt in.
Global `networkingMode=none` also prevents the agent's network access; it is not selected by this installer.
[Known limits](GAPS.md#wsl2-host-reach) names the remaining channels.

### If something goes wrong

The installer checks the PC before it changes anything and says, in one or two lines, what it found and what to do. It
asks before it changes the machine (enabling a Windows feature, updating WSL, converting Tego's Linux to WSL 2); with no
console it prints the one command and stops. It never reads the words of a message from `wsl.exe`, so it behaves the same
in any Windows language. Run the same line again after any fix: a second run repairs and does not start over. These
repairs are tested with stand-ins for `wsl.exe` and the Windows registry; they have not yet been run on a PC with each
fault.

| You see | What it means | What to do |
|---|---|---|
| "Your Windows (build N) is too old" | WSL 2 needs Windows 10 21H2 (build 19044) or Windows 11 | Settings > Windows Update, then run the line again |
| "Windows is in S mode" | S mode runs only Microsoft Store apps | Settings > System > Activation > Switch out of S mode (free, permanent), then run the line again |
| "Your PC cannot run Linux yet" | Virtualization (Intel VT-x or AMD-V) is off in the firmware | Turn it on in the BIOS/UEFI setup (the PC maker's page tells how); software cannot do this. Then run the line again |
| "A policy limits PowerShell here" (Constrained Language Mode) | A company policy blocks what the installer needs | Ask whoever manages the PC to allow it or to install WSL for you |
| Windows asks for administrator permission | WSL, or the Virtual Machine Platform feature it needs, is off or out of date | Choose Yes. A standard account needs an administrator's password. If it was cancelled, the installer says nothing changed; run it again, or ask an administrator to run `wsl.exe --install --no-distribution` |
| "Windows must restart now" | Windows finished enabling WSL and needs a restart | Restart, open PowerShell, paste the line the installer printed (it keeps the version you chose) |
| WSL cannot come from the Microsoft Store | The Store or Windows Update is blocked | Nothing: in the same administrator step the installer fetches WSL from its GitHub release (`wsl --install --web-download`). If your company blocks that too, ask who manages the PC |
| "Tego's Linux is on WSL 1" | It was converted back by hand | Answer yes to convert it (`wsl --set-version tego 2`); your files are kept |
| "Release vX has no Windows installer" | The release it chose (v0.1.3 and older) has no Windows files; Windows support starts with v0.2.0 | Paste the line it prints under "Do this" (it names the newest release that has Windows files) |
| "There is no release named vX" | The `TEGO_VERSION` you set is not a published release | Choose a name from the [releases page](https://github.com/Attention-Span-AI/Tego/releases) |
| "The download was interrupted. Trying again" | A dropped connection or a busy server | Nothing: it tries up to three times, waiting 2 and 6 seconds. A missing file or a refusal is not tried again |
| "The download kept breaking off" or "This computer cannot reach the site" | The connection failed three times, or there is none | Check the internet connection, a VPN or a proxy, then paste the same line again |
| "your network or a security program is replacing secure connections" | A company proxy or antivirus re-signs HTTPS | Ask for github.com to be allowed, or use another network |
| "your network proxy wants a sign-in" | An authenticating proxy | Sign in to it in a browser and run the line again. `HTTPS_PROXY` and `NO_PROXY` are read, and so is the Windows proxy setting. Only the Windows proxy setting receives your Windows sign-in; a proxy named in `HTTPS_PROXY` does not, so put your own credentials in its address (`http://user:password@host:port`) if you choose |
| "GitHub refused the lookup of the latest version" | GitHub's limit for a shared network | Choose the version: `$env:TEGO_VERSION='v0.2.0'`, then the line |
| "A security program may have removed it" | An antivirus took the download or `tego.exe` | Allow it (the files are checked against the release's checksums before use), or pause the program for a few minutes, then run the line again |
| "needs at least 5 GB free" | Not enough room on the Windows drive (or 1 GB on the drive for temporary files) | Free space (Settings > System > Storage), then run the line again |
| "Linux installation did not finish (exit status N)" | The installer inside Tego's Linux stopped; its message is printed above the line (add `$env:TEGO_VERBOSE='1';` before the line to see more) | A download or network error is the usual cause (a VPN or company DNS can block Linux's own downloads). Fix it and run the line again |
| A saved `install.ps1` will not run | The execution policy governs saved files, not the pasted line | `powershell.exe -ExecutionPolicy Bypass -File .\install.ps1`; if the file came from a browser, `Unblock-File .\install.ps1` first |
| "Welcome to Windows Subsystem for Linux" opens, or Edge shows a first-run page | Windows opens them itself: the first while Tego's Linux is set up, the second when `tego setup` opens the dashboard | Close or skip them; nothing is wrong |
| Answers like "ja" are asked again | The installer accepts y, yes, n and no | Type y or n |

### Repair and removal

Rerun the same installer to repair a missing command or engine. It checks startup settings first and restarts
Tego's distribution only if those settings changed; it asks explicitly before that stop. A normal repair keeps
running sessions alive. Registration ownership is checked against Tego's installation folder, so a missing
marker can be repaired. A conflicting installation is kept, with an explicit diagnostic/removal command.

Keep a Windows `tego` command or Linux shell attached while work runs. In the measured guest, with no Windows
`wsl.exe` clients, WSL stopped a live detached supervised user unit within **23.21 seconds**; its receipt ended
by signal 15 after 22.4 seconds. Linger does not keep the distribution alive. Unattended lifetime is an open limit.

The dashboard is the exception. `tego dashboard` starts it through a connection that stays open in the
Linux session that started it, and WSL does not stop Tego's Linux while that connection lives, however many Windows
commands have ended. In a Windows 11 guest (WSL 3.0.5.0), with a plain command Tego's Linux showed Stopped about 12
seconds after it; after `tego dashboard` and the relay's end, 75 seconds later it was still Running; and it showed
Stopped 15 seconds after that one connection alone was ended, with the dashboard's unit left running (polled every 3
seconds). `tego dashboard --stop` ends the relay and, with no run going, the dashboard, and Tego's Linux then showed
Stopped within 15 seconds (15, 9 and 15 seconds in three runs) with no other `wsl.exe` client; a second
`tego dashboard` started a new dashboard and a new relay. With a run going, `--stop` leaves the dashboard and Tego's
Linux up (still Running 45 seconds later) and says how many runs keep it up. Run it again when they have ended. How long
Tego's Linux stays up if you never type `--stop` was measured only up to 75 seconds; `wsl --terminate tego` stops it at
once. What was measured was `tego dashboard`; `tego setup` starts the same dashboard unit the same way, and was not
measured.

`--stop` counts the runs of your own Linux user that `tego session list` shows. A run it does not count (root's, another
account's, one started with its own `--ledger`, a scheduled agent between two of its runs) no longer keeps Tego's Linux
up after `--stop`: Windows can then stop Tego's Linux, which ends such a run. Keep a `tego` command or a Linux shell open
while such work runs. `--stop` also refuses, and leaves everything up, when `TEGO_CONFIG` is set in Tego's Linux.

To stop Tego's Linux, type `wsl --terminate tego` in Windows. Save your work first.

To remove Tego, its projects and all run records, type `tego uninstall`. Enter means **no**. To explicitly consent
on that invocation:

```powershell
tego uninstall -Yes
```

A saved installer also accepts `-Uninstall -Yes`. An install-time `TEGO_YES=1` does not answer removal.
`tego uninstall` removes Tego's Linux with its projects and run records, Tego's installation folder
(`%LocalAppData%\Tego`, whole), its Start Menu shortcut and its entry in your user command path. WSL itself, your other Linux
installations and `%UserProfile%\.wslconfig` remain. If you changed your user command path after installing Tego, your
changes stay and only Tego's entry is taken out (the command says so); if you did not, the path is written back exactly as
it was before the install, a trailing `;` included. Later edits to global settings are kept with an explanation.

A running program cannot be deleted on Windows, but it can be moved. So `tego uninstall` first moves the running `tego.exe`
out of the folder to one file named `tego-removed-` and 32 letters and digits, `.exe`, in your temp folder, deletes the whole
folder, and looks. The last line says "Removed" only when the folder is gone. The one moved file is deleted a moment after the
command ends, by a small helper that deletes that file and nothing else; the command prints where the file is, and you may
delete it yourself. The move is tried for a few seconds, into your temp folder and then beside the install folder. If
Windows still refuses it, everything else in the folder is removed at once, the command says that the program is still at
its place and why (Windows' own words), and the same helper deletes that one file and its two empty folders a moment after
the command ends. If the folder cannot be removed for another reason (a program holds a file in it open), the command
names what is left and Windows' reason, says what to do and exits with status 8; it never says "Removed" then.

**If you removed Tego with v0.2.0-rc.4 or an earlier release candidate.** Its `tego uninstall` printed "Removed" and could leave
`%LocalAppData%\Tego` behind: `bin\tego.exe` and five small files, about 7 MB, and your user command path without its last
`;`. In a Windows 11 guest the folder stayed when the remote session ended as soon as the command returned, and was removed
when the session stayed open for 30 seconds: the cleanup program that deleted the folder ended with the session. The leftover
does no harm. To delete it, paste this in PowerShell; it does nothing when the folder is not there, and it leaves an installed
Tego alone (a working install has a `distro` folder in it):

```powershell
$d = Join-Path $env:LOCALAPPDATA 'Tego'; if ((Test-Path -LiteralPath $d) -and !(Test-Path -LiteralPath (Join-Path $d 'distro'))) { Remove-Item -LiteralPath $d -Recurse -Force }
```

Running the install line again also cleans such a leftover, with the installer's own marker in it, before it installs.

### Arguments at the Windows shell boundary

The native command preserves the arguments it receives. A shell can change them before starting any native
program. Quote metacharacters in cmd.exe, and use the shell's normal literal-string syntax in PowerShell.

| Shell measured | What reaches a native program |
| --- | --- |
| cmd.exe, delayed expansion off; UTF-8 CRLF batch with `chcp 65001` | Quoted `&`, `|`, `<`, `>`, `^`, `!`, empty strings, spaces, dashes, colon switches and non-ASCII survived. `%VAR%` expanded even inside quotes. Unquoted metacharacters remain cmd.exe syntax. Embedded quotes required native-command escaping. The tested CRLF batch fixture preserved a 20,000-character argument on this build. |
| Windows PowerShell 5.1 | Its native binder dropped the empty string and removed the embedded quotes in `say "hi"`; the same happened to an ordinary native reference program. The remaining hostile arguments, including 20,000 characters, survived. UTF-8 script files need a BOM for literal non-ASCII text in this shell. |
| PowerShell 7.7.0, default native argument mode | The whole vector survived, including embedded quotes, the empty string and 20,000 characters. |

**Tested on, 2026-11-30: the published v0.2.0-rc.3.** On a Windows 11 Enterprise evaluation guest (build 26300, WSL 3.0.5.0,
Windows PowerShell 5.1.26100.9444 and PowerShell 7.4.6), the release candidate's own installer, fetched over HTTPS from the
GitHub release, installed first time in each of four installs and repairs (exit status 0, 157 to 256 seconds), and every
downloaded file matched the release's checksums. `tego doctor`, `tego setup` with its demonstration run (one action
allowed, one refused, both in the record), `tego receipt --verify`, `tego session list` and `tego session show --last`
worked; `tego uninstall -Yes` removed it and a reinstall worked. The signature on the checksums file was not checked (no
cosign on the guest), and the guest's administrator window was used with the Yes answers given by `TEGO_YES`. The shorter
installer described above was run on the same guest: against a local release folder (second runs, a stopped Tego's
Linux, an administrator window, PowerShell 7, a download cut in the middle, a missing release, a release with no Windows
files, no network, uninstall and reinstall) and once in a real Windows PowerShell 5.1 window against the rc.3 files on
GitHub, with the questions answered at the keyboard and `tego setup` run in the same window. It is not yet in a published
release.

**Earlier rounds:** a Windows 11 Enterprise evaluation guest under KVM on the developers' machine, build
**26300.9457**, WSL **3.0.5.0**, kernel **6.18.58.1-1**, Windows PowerShell **5.1.26100.9444**.
PowerShell **7.7.0** ran the complete argument matrix. Fresh release-shaped files from committed source
proved the manual test project's supervised refusal and session views, stdin/status, Ctrl-C, and closed Windows
program/drive/PATH controls against the person's ordinary Ubuntu. They also exposed the guide blocker described above, which the rule's switch-on (ADR 0100) later lifted.
A later guest round (same build) opened the dashboard in Edge from PowerShell 5.1, PowerShell 7 and cmd through the
relay, with one relay reused by all three, a second Windows account refused and no Linux connection reaching it. Defender real-time protection was on; the unsigned executable ran without a detected threat,
prompt or block in that run. A cold native command returned silent exit 37 in 18.41 seconds. Binary stdin/status
and real-console Ctrl-C were checked from cmd.exe and both PowerShell editions.
A guest round of 2026-11-26 (same Windows build, WSL 3.0.5.0, release files built from this tree) measured
`tego dashboard --stop` as described under Repair and removal, ran a rules file given as `C:\...`, `C:/...` and
`\\wsl$` and `\\wsl.localhost` paths (each refused with the words above), and ran `tego dashboard` three times right after
`wsl --shutdown` with `networkingMode=mirrored`: each answered the mirrored message after 36 to 49 seconds, and none
started the dashboard.

**The ordinary build, end to end (2026-11-19).** On the same guest (WSL 3.0.5.0, Windows PowerShell 5.1, Edge 157,
Defender real-time protection on), the ordinary release build, not a test build, installed from release assets with the
documented one line, with every question asked and answered (the Windows restart and a second paste of the same line
included), then passed all six steps: `tego setup` reached the Ready panel with the test project, the sample run was
refused twice (the secret read and the send) and `tego session show --last` said so, `tego dashboard` opened Edge on the
Overview signed in and showed both runs and their refusals, a held write was approved with Allow once in the browser
and the run continued, and `tego uninstall` removed Tego, its projects, records and the Windows command and left no
process, listener, scheduled task or Run key. On a base that already had WSL, PowerShell 7.7.0 installed, ran the guide,
had the sample run refused twice and uninstalled, and cmd installed (the installer started from cmd through PowerShell)
and ran the guide. The 37 proof rows ran on the ordinary build: 34 passed and 3 stayed unknown (the console-window shell
kind, two rows, which nothing could drive, and the FUSE namespace-file forgery, which is not scripted); none failed.

This did **not** prove: a real keyboard and a mouse click (keys went in as keyboard events and Allow once was a click sent
through the browser's debugging port); a signed executable (it is unsigned, so Windows' SmartScreen was not exercised);
a real HTTPS release in that round (the files came from a local HTTP mirror with the test switches, so no publisher or
signature check ran; the rc.3 round above used the real release); ARM64; Windows 10; a domain-managed PC or Windows Home; PowerShell 7 and cmd on a PC with no WSL yet (the
restart path was walked from PowerShell 5.1 only); Windows Terminal or an editor's terminal; Claude Code or Codex (the
runs used a sample project and a fixture rules file); WSL's mirrored networking, which is not supported for the browser
dashboard; and Tego's Linux staying up unattended around the clock. Executable certificate signing remains an owner
decision.

## Run in a container

Signing runs in an isolated job after the binary and image builds. The certificate identity remains this
repository's `release.yml` workflow at the tag; job names do not enter it. The verification commands below therefore
use the same workflow/tag identity as the binary installer.

Releases from v0.1.1 on publish `ghcr.io/attention-span-ai/tego` for Linux amd64 and arm64; v0.1.0 has no image. A
stable release such as `v0.1.2` has image tags `0.1.2`, `0.1` and `latest`; prereleases have only their full version tag,
such as `0.1.1-rc.1`. The image contains the
exact `tego` and `tego-control` binaries checked by the release's signed checksums and reproduction job.

Copy the image digest from the chosen release's notes into `digest` below. Verify it with cosign before running,
using that release's exact tag identity (including the leading `v`). Docker selects your machine's architecture
from the signed multi-platform index. The digest pins the image even if a tag later moves.

```sh
tag=v0.1.2
image=ghcr.io/attention-span-ai/tego
digest='sha256:REPLACE_WITH_THE_RELEASE_NOTES_DIGEST'
cosign verify \
  --certificate-identity "https://github.com/Attention-Span-AI/Tego/.github/workflows/release.yml@refs/tags/$tag" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "$image@$digest" &&
docker run --rm --user 10001:10001 --cap-drop ALL \
  --security-opt no-new-privileges:true "$image@$digest" tego version
```

Build provenance is stored in GitHub and GHCR for the same digest. With an authenticated GitHub CLI:

```sh
gh attestation verify "oci://$image@$digest" --repo Attention-Span-AI/Tego \
  --cert-identity "https://github.com/Attention-Span-AI/Tego/.github/workflows/release.yml@refs/tags/$tag" \
  --source-ref "refs/tags/$tag"
```

To run the included hello agent after verification succeeds, the entrypoint needs a private cgroup v2 namespace and
capabilities to prepare the user's subtree. It drops them before starting Tego. Keep its state and ledger on separate
volumes:

```sh
docker run --rm --init --cgroupns=private --stop-timeout 40 \
  --cap-drop ALL --cap-add SYS_ADMIN --cap-add SYS_PTRACE --cap-add CHOWN \
  --cap-add SETUID --cap-add SETGID --cap-add SETPCAP \
  --security-opt apparmor=unconfined --security-opt no-new-privileges:true \
  -e TEGO_DELEGATE=yes \
  -v tego-state:/home/tego/.tego -v tego-ledger:/var/lib/tego/runs -v tego-work:/work \
  "$image@$digest" tego run /usr/local/share/tego/hello.yaml
```

The run prints a line such as `tego run: r-... ended (exited with code 0) · tier landlock · refused 1 ... · chain
verified`: the agent wrote the one file its contract allows and was refused the other. To read and check the record from
a fresh container, give it the same two volumes and the image's user, 10001:10001 for this published image (copy the run
name from that line):

```sh
run=r-REPLACE_WITH_THE_RUN_NAME
docker run --rm --user 10001:10001 --cap-drop ALL --security-opt no-new-privileges:true \
  -v tego-state:/home/tego/.tego -v tego-ledger:/var/lib/tego/runs \
  "$image@$digest" tego events "$run" --verify
```

It prints `verified 16 lines, run_start to run_end, ... anchored in /home/tego/.tego/chain.log` and exits 0. Replace
`events "$run" --verify` with `receipt "$run"` for a plain-words account of what the run wrote and was refused. A
run started without the `tego-state` volume has no anchor outside its own container to check against. An image you
built yourself has the uid and gid you built it with, not 10001, and its line is in
[the container guide](user/container.md#the-ledger-and-the-chain-anchor).

This flow was run on Debian 13 with Docker 26.1.5 and ended at tier landlock. Inside a container Tego may be unable to
read the kernel's security-module list (Docker's default seccomp profile refuses the system call, and the file may not be
readable either); held file opens are then refused, as on Debian 12 (kernel 6.1). See
[the container guide](user/container.md).

The host's Linux kernel still determines which tier works. See [the container guide](user/container.md) for the
settings, the hosts it was tried on and a Compose setup. The published image uses uid/gid 10001; build it locally with your own
uid/gid when opening the dashboard from the host. First publication also needs an organization/package admin to make
the GHCR package public once; see [the release runbook](VERSIONING.md#72-how-the-tag-is-made).

## Build from source

```sh
git clone https://github.com/Attention-Span-AI/Tego
cd Tego
make build
mkdir -p ~/.local/bin
install -m 0755 bin/tego bin/tego-control ~/.local/bin/
export PATH="$HOME/.local/bin:$PATH"
```

`make build` writes `bin/tego-control` first, then `bin/tego` with the SHA-256 of `tego-control` built into it, and checks
the pair. Use `make build`. A plain `go build ./cmd/tego` makes a tier-1-only `tego` that has no pin for `tego-control`:
`tego machine check` reports tier 2 as not built, and `tego serve` refuses with `[control-not-installed]`, or with `[control-unpinned]` once a `tego-control` sits beside it.

**Keep the two binaries in one directory.** `tego serve` (the dashboard) hands off to the `tego-control` next to it,
never one found on `PATH`. It runs only a regular file owned by you or root, not writable by group or others, whose hash
is the pin. If you move one binary, move both. If you rebuild one, rebuild both.

The `export` is for this shell. Ubuntu's `~/.profile` adds `~/.local/bin` to `PATH` at your next login, once the folder
exists. Elsewhere, add that line to your shell's profile. Then check:

```sh
tego version
```

```text
tego=v0.0.0-<commit date>-<commit, 12 digits>
commit=<commit, 40 digits>
date=<commit date>
go=go1.27.4
contract_schema=0
record_v=1
record_readers=1
bpf_hash=<hash of the BPF objects>
parsers=anthropic
control_sha256=<hash of your tego-control>
guide=setup
```

A value in angle brackets is your own build's. A build from a checkout with no release tag names its commit, as here; a
release prints its tag, such as `tego=v0.1.2`. The `control_sha256=` line is the hash built into `tego`, and
`tego-control version` prints the same hash as `sha256`.

## A service account

The shipped user units use `%h/.local/bin/tego`. Install both binaries as the service account there,
or place them in a root-owned shared directory and change the units' `ExecStart` paths to match.
The agent unit sets `PATH=%h/.local/bin:/usr/local/bin:/usr/bin:/bin`; it does not read a shell profile.
That user-owned folder also reaches the agent when its contract passes `PATH` through `env.pass`.
A manual or automatic user scope inherits its caller's PATH, including sudo's `secure_path` after
`sudo -u`; it adds no binary directories. In the account's scope shell, add its `~/.local/bin` to PATH.

A bare Tego program name after sudo is looked up through sudo's own `PATH` (`secure_path` in the sudoers file), not
yours. That path has no `~/.local/bin`, so the installer's copy is not found, and AlmaLinux 9.8's has no `/usr/local/bin`
either (`sudo: tego: command not found`, measured). A copy in the administrator's home does not help: on Ubuntu 24.04 a
new home is mode 0750 and the service account cannot enter it. Install tego as the account, into its own
`~/.local/bin`. Before the setup command below, put the installed folder on the service account's login-shell
`PATH` in its `~/.profile`. The explicit `sh -lc` reads that profile even if the account's configured shell is `nologin`:

```sh
sudo -u svc -H sh -c 'curl -fsSL https://github.com/Attention-Span-AI/Tego/releases/latest/download/install.sh | sh'
sudo -u svc -H sh -lc 'exec "$(command -v tego)" setup'
```

(`svc` is the account. The login shell needs that account's installed Tego on `PATH`.) Every line that
`tego setup` and the other commands print for you to type with `sudo` then names that copy by its full path, quoted, and
a command that must run in a folder uses a shell as the account, changes folder there, and executes that checked binary.
That form needs a sudoers grant that lets you run a shell as the account; a grant for the `tego`
binary alone refuses it, Tego cannot read the policy, and its line says it may be refused (then run the command from a
shell opened as the account). If the running `tego` cannot be named safely (its path is unreadable, no longer the running
file, holds a control or invisible character, or is not executable by the account), the `next:` line says so and gives no
command. Tego also withholds a command if the file or a resolved ancestor is owned by someone other than root or the
process's effective account. Files refuse group/world write; non-sticky folders refuse world write.
A sticky directory such as `/tmp` is allowed when its next child has a trusted owner: another user cannot rename that child there. The file itself must still refuse writes by
other users. Install Tego in a folder only root or you can write if this check refuses the path.
Directory group write is allowed for the effective user's private primary group, or a group with no
members and no passwd primary users, such as an empty Debian staff group. Bounded local passwd/group reads
and the standard-library account lookup determine membership; only files-only NSS sources establish an empty
group. When membership is unknown (directory services, unreadable or oversized files), only the effective
user's primary gid by id is allowed, and the folder must still be owned by that user or root. Known foreign
local members always refuse. This fallback cannot rule out an unseen account sharing that gid. Non-sticky
group-writable folders with an access ACL or unavailable ACL metadata also refuse: a named ACL writer need
not belong to that group. The executable itself must never be group/world writable.
The installer makes the folders it creates on the way to its prefix (`~/.local` and `~/.local/bin` on a new account)
without group or other write (mode 755 at most: Ubuntu's login `umask` of 0002 no longer makes them 775, and a stricter
`umask` is kept), and leaves a folder that already exists as it is.
When the check does refuse, one message names every such folder and gives one `chmod g-w` for all of them; no
`sudo` line is shown until they are fixed. The documented `sudo "$(command -v tego)" ...` form is not affected by this
hint: it ran on Ubuntu 24.04 with both folders still group-writable.
In the account's own scope shell the lines stay `tego ...`, so `~/.local/bin` must be on that shell's `PATH`
(measured on AlmaLinux 9.8: it is, with the account's home made by `useradd --create-home`).
[setup.md](user/setup.md) ("A user with no user manager") gives the whole order.

## Running with sudo

The command form used throughout these docs is:

```sh
sudo "$(command -v tego)" machine check
```

Your shell resolves `command -v tego` before sudo starts. Put your installed copy on that shell's `PATH` first;
this works for any install folder and does not depend on sudo's `secure_path`. Check that the lookup names the
copy you intend to run. This is a choice made by the reader's shell. A command Tego itself prints instead names
and checks the currently running binary by its absolute path; it does not perform this PATH lookup.

Tiers 2 and 3 need a root launcher, so use the same form with `run` and its arguments.

The launcher is root, and the agent runs as you, with your `HOME`, `USER` and `LOGNAME`. It has `sudo`'s `PATH`, so give a
program installed under your home by its full path in `command:`.

Granting `sudo` for `tego` is granting root: the launcher runs as root over a contract and config you control. Do not put
`tego` in a sudoers rule for another account. [OPERATIONS.md](OPERATIONS.md) ("Privileged path") says more.

The dashboard is the exception. `tego-control` refuses to run as root or with any capability, so start `tego dashboard` as
yourself, never with `sudo`. Under `sudo`, Tego looks up your account through `SUDO_UID`, so a root-tier run is recorded in
your own `~/.tego`, where the dashboard reads it. While such a run is live its folder there is root's (mode
0700), so the dashboard shows it only after it ends. Until then read it with `sudo "$(command -v tego)" status`.

## Check the machine

```sh
tego machine check
sudo "$(command -v tego)" machine check
```

The first shows what you get without root. The second shows tiers 2 and 3. Each answers in at most five lines: `Ready:` or
`Not ready:`, what to know first, and the next step to type (`TEGO_HINTS=off` leaves the next step out), and names its
protection level as the dashboard does (Basic, Plus, Max). Add `--verbose` to either for every check with its reason, the
capability table and what each level above needs, which is what the rest of this section shows. Each says the tier it found
on its `summary:` line, after the checks and before the table; in a terminal, `--verbose` then ends on stderr with the same
`Ready:` or `Not ready:` line and the next step. On a stock Ubuntu, tier 3 is reported as unavailable because `bpf` is not
in the boot LSM list. That is a fact about the machine, not a fault in the install, and
[TIERS.md](TIERS.md#tier-3-on-ubuntu) has the boot line. The last line is about the dashboard: the kernel loads the
`inet_diag` and `tcp_diag` modules when Tego first asks, and the line warns only if they cannot load
(`sudo modprobe tcp_diag`).

A root-tier run (`sudo "$(command -v tego)" run`, tiers 2 and 3) leaves Tego's kernel programs loaded for five minutes after the last
root-tier run ends (`bpf.linger`, only `/etc/tego/config.yaml` sets it): on one Ubuntu 24.04 machine about 45 programs,
48 maps, 2 links and 160 pinned entries under `/sys/fs/bpf/tego`, some attached to hooks every program on the host
passes through (opening a file, starting a program), and a root process that removes them when the time is up. They stay
so that the next root-tier run inside the five minutes adopts them and starts in about 0.1 seconds, instead of loading
them again (about 6 seconds in the guest measured). They decide only for Tego's own runs; what they cost other programs
meanwhile has not been measured. `sudo "$(command -v tego)" doctor` lists them, `sudo "$(command -v tego)" gc --builds` removes them at once, and a
`bpf.linger` of `0` removes them when the last run leaves.

**Over SSH.** Automatic user-scope entry is built for `tego run`, `tego watch` and `tego test` when the current
shell cannot place a run and the user manager answers. SSH and console validation is **owed in a guest** on
Ubuntu 24.04, AlmaLinux 9.8 and Fedora 44. Keep the previously checked manual path available:

```sh
systemd-run --user --scope bash
tego setup
```

After a committed handoff, Tego prints `tego: opened a user scope for this run` once. Setup and doctor still check
the original shell. Missing systemd-run, manager refusal or a ten-second startup timeout refuses the run before
run state and keeps the existing `next:` advice; startup cancellation exits 130 without that advice. Tego never
enables lingering. `tego run --service` keeps its unit. [user/setup.md](user/setup.md) has the account and lifetime details.

This is `sudo "$(command -v tego)" machine check --verbose` on a fresh Ubuntu 24.04 cloud image, with your build's own values in angle
brackets. The table is cut after five rows here; yours prints in full. `(>= 5.14.0)` on the `kernel` line is the oldest
release the check accepts at all, not tier 1's minimum: tier 1 also needs the `landlock` line to show ABI 2 or newer, and
the check adds a note on a release below 6.1, the upstream tested floor. The Landlock entries after `without:` come
from the ABI the kernel answers, the one the `landlock` line shows, so a kernel with a backported Landlock (RHEL 9's
5.14 answers ABI 6) lists only what it lacks.

```text
tego=v0.0.0-<commit date>-<commit, 12 digits> commit=<commit, 40 digits> date=<commit date> go=go1.27.4 contract_schema=0 record_v=1
ok   kernel: 6.8.0-147-generic (>= 5.14.0); without: Landlock ABI 5 (ioctl_dev) (6.10.0, device ioctls are not restricted), Landlock ABI 6 (scopes) (6.12.0, abstract unix sockets and signals are not scoped), Landlock ABI 7 (audit) (6.15.0, Landlock refusals are not in the audit log)
ok   btf: /sys/kernel/btf/vmlinux (6103569 bytes); all 94 kernel types and fields the BPF programs read are present
ok   cgroupv2: /sys/fs/cgroup delegated, cgroup.kill writable, controllers: cpu memory pids
ok   landlock: ABI 4
ok   seccomp: NEW_LISTENER + ADDFD(SEND) round trip on syscall 319 returned fd 8; yama ptrace_scope=1 (the supervisor is the agent's parent, which Yama exempts)
off  lsm: lockdown,capability,landlock,yama,apparmor via lsm_list_modules(2); bpf is not active: tier 3 (bpflsm) is unavailable, tiers 1 and 2 are not affected; fix: add lsm=lockdown,capability,landlock,yama,apparmor,bpf to the kernel command line (GRUB_CMDLINE_LINUX_DEFAULT in /etc/default/grub, then update-grub) and reboot
ok   programs: 27 of 27 hooks load and attach; trace_proc is its rdonly build (the kernel's BTF has bpf_rdonly_cast and bpf_loop); capture (uprobe_ssl, no tier): 6 of 6 programs load and attach at /usr/lib/x86_64-linux-gnu/libssl.so.3; optional network controls: 8 of 10 hooks load and attach; decision plane: fmod_ret (tier 2 decides opens in the kernel; tier 3 needs bpf in lsm=); build ed474b77, lsm mode no: bpf is not in the active LSM list (lockdown,capability,landlock,yama,apparmor), fmod_ret mode ok
ok   fanotify: permission marks work, FAN_DENY refuses the open, FAN_REPORT_FID=false, FAN_DENY_ERRNO=false (a refusal reaches the agent as EPERM: no kernel takes EACCES in a reply from the listener's FAN_CLASS_CONTENT group; the reason record is still exact)
ok   swap: memory.swap.max present: a run's memory cap holds swap too

summary: tier cgroup; bpflsm needs lsm

capability matrix for tier cgroup on this machine:
deny file write outside contract                   yes  yes (Landlock and fanotify; fanotify refuses with EPERM) [this machine: decided by the decision plane in fmod_ret mode, not fanotify: a refusal reaches the agent as EACCES, with the reason in the record]
deny delete, rename, mkdir, mknod                  yes  via Landlock inside the run (per process tree)
deny read of secret paths                          yes  yes (fanotify, exact paths) [this machine: decided by the decision plane in fmod_ret mode, not fanotify: a refusal reaches the agent as EACCES, with the reason in the record]
deny exec                                          yes  by path (`FAN_OPEN_EXEC_PERM`) [this machine: decided by the decision plane in fmod_ret mode, not fanotify: a refusal reaches the agent as EACCES, with the reason in the record]
deny network by host:port                          yes  yes, in-kernel per cgroup, IPv4/IPv6
[... 26 more rows of this table ...]

tier: cgroup
missing for bpflsm: lsm: bpf is not in the active LSM list (lockdown,capability,landlock,yama,apparmor)
fix: add lsm=lockdown,capability,landlock,yama,apparmor,bpf to the kernel command line (GRUB_CMDLINE_LINUX_DEFAULT in /etc/default/grub, then update-grub) and reboot

ok   dashboard: the dashboard can tell which run a connection comes from
```

## Check the installer first

The installer is a release asset, listed in the release's checksums file. That file is signed, so you can check the
script before it runs:

```sh
tag=v0.1.2
sums=tego_${tag#v}_checksums.txt
base=https://github.com/Attention-Span-AI/Tego/releases/download/$tag
curl -fsSL -O "$base/install.sh" -O "$base/$sums" -O "$base/$sums.sigstore.json"
cosign verify-blob --bundle "$sums.sigstore.json" \
  --certificate-identity "https://github.com/Attention-Span-AI/Tego/.github/workflows/release.yml@refs/tags/$tag" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com "$sums"
grep '  install\.sh$' "$sums" | sha256sum -c -
TEGO_VERSION=$tag sh install.sh
```

If `cosign` fails, or `sha256sum` does not print `install.sh: OK`, do not run the script. The macOS
template `tego.yaml` is checked the same way: download it from `$base` and give its name to the `grep`.

Set `tag` to the release you install (the releases page names the latest). The identity names that tag, because the
release workflow signs as itself, run for that tag.

This shows that the script is the one the release workflow published at that tag. It protects you only if you check before
you run:

- Piping a script into `sh` skips it. Nothing can read a checksum before a piped script runs, so someone who replaces the
  asset replaces the checks inside it too.
- It says who built the file, not that the tagged code is good. Anyone who can push a `v*` tag can run the release workflow.

When you pass a release binary on, keep `tego_<version>_licenses.tar.gz` with it: it holds the licence texts and the
third-party notices that `NOTICE` refers to. `install.sh` prints where that archive is. The `tego` and `tego-control` binaries carry the same texts, and `tego licenses` and
`tego-control licenses` print them.

## Update

```sh
tego update
```

It says which Tego is installed and where, prints the installer's own line for your system (the line this page gives, with the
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
  `tego update --version v0.2.0-rc.5`, or `tego update --version v0.2.0` once it is released. The versions are listed at
  <https://github.com/Attention-Span-AI/Tego/releases>. A version older than the Tego you have is installed only after you
  type `yes`.
- **What stays.** Your records, contracts, saved sign-ins, services and the list of what Tego made are not touched; the installer
  replaces the two programs by rename.
- **Runs that are going.** A run keeps the build that started it. After an update `tego update` names the runs still going on the
  old build; each keeps it until you restart it (`tego stop <run>`, then start it again). Nothing is interrupted.
- **If it fails.** The installer's own words say why (its exit statuses are in [Settings and exit statuses](#settings-and-exit-statuses)),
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
  named once on the last screen. The `PATH` line stays while `~/.local/bin` still holds other files;
- the dashboard's log, the guide's installer log, your saved sign-ins (`~/.config/tego/agent.env`, which stay while a
  service of yours that logs in with them stays) and the last-project note.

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
other two (`--delete-records` also deletes the copies of your start-up files). Run twice, it finds nothing more to do, and it
works when the dashboard or the units are already gone.

#### Remove everything

```sh
tego uninstall --everything
```

This is the way back to the machine as it was before Tego (add `--yes` in a script). It does what the two flags above do, and
then removes what Tego itself made outside its own folders. Tego keeps a list of those things, `~/.config/tego/created.json`
(mode 600), and writes each one into it when it makes it; the installer, which runs before Tego exists, leaves a small file beside
the programs, `~/.local/bin/.tego-created`, which `tego` adds to the list the first time it runs. Without the flag, `tego uninstall`
asks one more question at the end (default **no**) about the same things. It removes, and nothing else:

- the sample project `~/tego-sample`, file by file, while each file is still as Tego wrote it (it keeps a fingerprint of what it
  wrote). A file you changed is named and asked about again (default: keep, and with `--yes` it is kept). A file Tego did not write
  is never touched, and then the folder stays;
- the copies `<file>.tego-backup` of your start-up files, while they are as Tego made them (a copy you edited is kept and named);
- folders Tego had to create (`~/.local/bin`, or `~/.local` when it did not exist either), once they are empty, and the empty
  `~/.config/systemd/user` and `~/.local/share/systemd/timers` that only unit files and timer stamps live in;
- the `.tego` folder `tego init` made in a project, when it holds only what a run writes for itself (`cache`, `tmp`); each one is
  named, and one with a contract of yours in it stays;
- linger, turned back off when it was off at install (Tego asks the system the way you could; if the system wants a password,
  the last screen gives the `sudo loginctl disable-linger` line);
- and last, the list itself, when nothing it names is left.

It never follows a link out of your home and never removes a file it cannot show it made. An install from before the list has none
of this to go by: `--everything` then removes only what it can show is Tego's (its own copy names, the empty unit folders) and
asks, default keep, about the sample project and `~/.local/bin`. The last screen says exactly what remains: `Nothing that Tego
made remains on this machine.`, or each thing that stays and why.

#### What remains after removal

After `tego uninstall --everything` nothing that Tego made remains, and the last screen says so; what it lists instead is what
stays and why (a file you changed, a folder with your files in it, linger the system would not turn off). After the plain
`tego uninstall`, when the last screen says "Tego is removed", nothing of Tego starts or runs for you. What is still on the machine:

- your records and contracts in `~/.tego` and `~/.config/tego`, unless you said to delete them (by design: they are the
  proof of what your agents did), and with them `~/.config/tego/created.json`, the list of what Tego made, so that
  `tego uninstall --everything` still works after a reinstall;
- your saved sign-ins (`~/.config/tego/agent.env`), while a service of yours that logs in with them stays;
- `~/.local/bin`, the folder, empty of Tego. On Ubuntu, Debian and Fedora your distribution's start-up file puts an existing
  `~/.local/bin` first on the `PATH` of every new login shell, so the folder and that effect stay (a program you put there
  later is found before the system's). `tego uninstall --everything` removes it when the installer made it;
- the sample project `~/tego-sample`, if `tego setup` made it;
- your user's message bus (D-Bus), where Tego was the first to need it in this login (Fedora): `tego setup` and `tego dashboard`
  talk to your service manager through it, systemd starts it for you (`dbus-broker` or `dbus-daemon`, as you), and it ends when you
  log out;
- the empty folders `~/.config/systemd/user` and `~/.local/share/systemd/timers`, if you copied the example units or enabled the
  clean-up timer: they are only emptied by the plain removal;
- linger, if it is on for your account: Tego's guide asks you to turn it on for a service. The plain removal never switches it off
  and the last screen names `sudo loginctl disable-linger <you>`;
- the copies `<file>.tego-backup` of start-up files, offered for deletion with the records;
- until you log out or reboot: empty cgroups named `tego.slice` in your user manager and the folders `/run/user/<uid>/tego`;
  after a root-tier run, Tego's kernel programs for five minutes ([Check the machine](#check-the-machine)), and until the next
  reboot root's own `/run/tego` (locks and probe answers, readable by root only) and the `tego.slice` control group under
  `/sys/fs/cgroup`.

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
rm -f ~/.config/tego/agent.env ~/.config/tego/last-project ~/.tego/dashboard.log ~/.tego/setup-install.log
sed -i.tego-backup --follow-symlinks -e '/^$/{N;/\n.*# added by tego start$/d}' -e '/# added by tego start$/d' ~/.bashrc
```

If you only delete the two programs and nothing else, the example units you copied do not fail or restart for ever: they start
only while `~/.local/bin/tego` exists, so systemd skips them quietly. The first line stops the dashboard and the clean-up timer and job that `tego setup` or `tego dashboard` started. The next
two show and disable the services you set up, and the three `rm` lines and the reload remove their unit files
and the timer's stamp. Then come the programs, your saved sign-ins and the guide's logs, and, last, the line a v0.2.0 release
candidate's `tego start` added to `~/.bashrc` (it changes nothing unless you used one; the blank line before it goes with it,
the file's permission bits stay, and a copy of the file is `~/.bashrc.tego-backup`). Open a new terminal afterwards. Your
records and contracts stay in `~/.tego` and `~/.config/tego` until you delete them, and the list above is what else stays.

If Tego was installed for the whole machine (files owned by root in `/usr/local/bin`, `/etc/tego`, units in
`/etc/systemd/system`, or a `tego` in a folder you cannot write), `tego uninstall` does not use `sudo` for you. It
prints the exact `sudo` lines to type, and the last screen says the system-wide install remains until you do. If you moved
your records with `ledger_root`, delete that folder yourself.

### macOS

Run `tego uninstall` in your Mac terminal. The Mac command runs it on the Mac, before the VM is asked. It lists and asks
once, then removes the `tego` command in `~/.local/bin`, the `PATH` line the installer added (with a backup beside the
file, and only while `~/.local/bin` holds nothing else), the dashboard's tunnel, and Tego inside the VM (the Linux steps
above, answered `--yes`). The VM `tego`, with your records and contracts inside it, stays unless you answer yes to a
second question (default no) or pass `--delete-records`; it is deleted only when its Lima template carries the
installer's marker. Lima and Homebrew stay: `brew uninstall lima` removes Lima when you no longer need it.

What is proven: the Mac command's shell code runs against stand-ins for Lima and SSH (`scripts/install_mac_test.sh`:
the lists, the answers, `--yes`, a second run, the exact `PATH` line, a VM that is gone or not Tego's). It has not run
against a real Lima VM on a Mac; whether Lima keeps the installer's marker in the instance's `lima.yaml` (which decides
whether the VM may be deleted) is unproven there.

### Windows

`tego uninstall` in PowerShell removes Tego's Linux and everything in it, records included, Tego's folder
`%LocalAppData%\Tego`, its Start Menu shortcut and its entry in your user command path; WSL, your other Linux installations
and `.wslconfig` stay ([Repair and removal](#repair-and-removal), with what it prints and the one line for a folder an older
release left behind).

## Containers

To run an agent under Tego in a container, see [user/container.md](user/container.md). A project with a `.env` inside
the folder the agent writes needs that folder on a local filesystem: a named volume or a bind mount of a local folder,
not the image's own layer and not a network or FUSE share (Docker Desktop's file sharing on macOS and Windows is one);
[user/container.md](user/container.md#a-secret-inside-the-work-folder) says why. The same holds outside containers: on
NFS, sshfs or a VM's shared folder, keep such a project on the machine's own disk.

## Next

[QUICKSTART.md](QUICKSTART.md) runs your first agent.
