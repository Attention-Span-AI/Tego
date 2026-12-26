# Install Tego

Tego runs on Linux. On a Mac it runs in a small Linux inside your Mac. On Windows it runs in its own Linux inside Windows.
Copy one line, then answer the questions.

[Linux](#linux) · [macOS](#macos) · [Windows](#windows) · [NixOS](#nixos) · [If something goes wrong](#if-something-goes-wrong)

## Linux

**You need:** a recent Linux (kernel 5.19 or newer, for example Ubuntu 24.04), 64-bit Intel or ARM. No root.

```sh
curl -fsSL https://github.com/Attention-Span-AI/Tego/releases/latest/download/install.sh | sh
```

**What you see** (first install on Ubuntu 24.04; the version number is the one you install):

```text
Tego keeps AI agents inside rules and records what they do.
This installs Tego for your account in /home/tego/.local/bin: about 60 MB to download.
  OK This system can run Tego (Linux, 64-bit Intel or AMD)
  OK Downloaded Tego v0.2.0 (62 MB)
  OK The download matches the release's checksums
  OK Installed in /home/tego/.local/bin

Tego is installed. (v0.2.0)
Optional extra check of who published it: https://github.com/Attention-Span-AI/Tego/blob/main/docs/INSTALL.md#check-the-publisher

    Set up your first agent now? [Y/n]
```

**Next:** press Enter, and [`tego setup`](user/setup.md) shows the rules for your first agent. Or type `n`, go to your
project's folder and type `tego claude` (or `tego codex`, `tego pi`): the installer names the one you have.

**How far it is tested:** on Ubuntu, Debian and Fedora test machines, and in eight container images. Not on ARM.
[Details](install/linux.md#what-was-tested-and-what-was-not).

## macOS

**You need:** macOS 13.5 or newer and about 5 GB free. No Homebrew and no administrator password.

```sh
curl -fsSL https://github.com/Attention-Span-AI/Tego/releases/latest/download/install.sh | sh
```

**What you see** (the start, when the free program Lima is not there yet; `<...>` differs on your Mac):

```text
  Tego needs Linux. On a Mac, it runs in a small Linux VM.

  ✓ macOS <version>
  ✓ <number> GB free
  ✗ Lima isn't installed. Tego uses this free program to run its Linux VM.
    Download Lima 2.3.1 (about 50 MB, from its GitHub releases)? [Y/n]
```

**Next:** press Enter at each question. At the end it asks `Set up your first agent now?`. That copies your project in;
from then on `tego claude` starts there.

**How far it is tested:** in testing. This version ran from the install to `tego uninstall` on an Intel Mac. On Apple
silicon only the installer's own tests ran.
[Details](install/macos.md#what-was-tested).

## Windows

**You need:** Windows 10 version 21H2 or Windows 11, and 5 GB free. Paste the line in PowerShell, from Start.

```powershell
irm https://github.com/Attention-Span-AI/Tego/releases/latest/download/install.ps1 | iex
```

**What you see** (the questions, with the lines between left out):

```text
  OK Windows can run Tego
  Set up Tego now? Your other Linux installations are kept. [Y/n]:
  Add the tego command to Windows, so you can type tego? [Y/n]:
Tego is installed. (v0.2.0)
  Set up your first agent now? [Y/n]:
```

**Next:** press Enter at each question. Windows may ask for administrator permission: choose Yes. It may ask for a restart:
then paste the line the installer prints.

**How far it is tested:** Windows support is in testing. It ran on one Windows 11 test machine, not on Windows 10 or ARM.
[Details](install/windows.md#what-was-tested-and-what-was-not).

## NixOS

**You need:** v0.2.0 or newer. Use the Linux line, as an ordinary user. The installer's last screen says how
to find `tego` afterwards.

**How far it is tested:** in testing. This version's files ran on NixOS 26.11 in a
virtual machine. [Details](user/nixos.md).

## If something goes wrong

Running the line again is safe.

| What you see | What to type |
|---|---|
| `curl: not found` | Use `wget`: the line is in [the Linux details](install/linux.md#the-install). |
| `X Cannot reach github.com` | Check your internet connection, then run the line again. |
| `X Tego installs into your own home and needs no sudo, so nothing was installed.` | Run the line it prints, without `sudo`. |
| `This window does not find tego yet. Run this line first:` | Copy the line under it and press Enter. |
| `Your PC cannot run Linux yet.` (Windows) | Turn on virtualization (Intel VT-x or AMD-V) in the BIOS setup, restart, run the line again. |
| `Windows must restart now. Save your work and restart.` | Restart, open PowerShell, paste the line the installer printed. |

All stops: [Linux](install/linux.md#if-something-goes-wrong) · [macOS](install/macos.md#if-something-goes-wrong) ·
[Windows](install/windows.md#if-something-goes-wrong)

## Update

```sh
tego update
```

It shows what it will do and asks first. [More](install/remove.md#update).

## Uninstall

```sh
tego uninstall
```

It shows what it will remove and asks. On Linux and on a Mac, your records stay unless you say yes to deleting them. On
Windows, your records and the projects in Tego's Linux go too. On a Mac or Windows, type it there.
[More](install/remove.md#uninstall).

## Check the publisher

The installer always checks each download against the release's checksums. To check who published it too, see
[Check the publisher](install/verify.md#check-the-publisher).

## Check the publisher (Windows)

The same on Windows: [Check the publisher (Windows)](install/verify.md#check-the-publisher-windows).

## Check the installer first

A script piped into `sh` runs before anything checks it. To check it first, see
[Check the installer first](install/verify.md#check-the-installer-first).

## Check the machine

`tego machine check` says whether this computer can run Tego. [What it prints](install/linux.md#check-the-machine).

## Running with sudo

A normal install needs no `sudo`. Plus and Max, the two levels that need root, are not in this edition. [Running with sudo](install/servers.md#running-with-sudo).

## A service account

For an agent that runs under its own account on a server: [A service account](install/servers.md#a-service-account).

## Run in a container

Each release publishes a container image: [Run in a container](install/servers.md#run-in-a-container).

## Build from source

For people who change Tego: [Build from source](install/verify.md#build-from-source).

## More

- [install/linux.md](install/linux.md): requirements, every stop, settings, exit statuses, what was tested.
- [install/macos.md](install/macos.md): the Linux inside your Mac, shared folders, the network.
- [install/windows.md](install/windows.md): what is installed, the dashboard, repair, limits.
- [install/servers.md](install/servers.md): containers, service accounts, `sudo`.
- [install/verify.md](install/verify.md): the publisher, the installer script, building from source.
- [install/remove.md](install/remove.md): update, remove, what stays.
- [QUICKSTART.md](QUICKSTART.md): each step by hand, one command at a time.
