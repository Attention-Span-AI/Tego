# Tego on Windows: the details

The short steps are in [the install guide](../INSTALL.md#windows). **Windows support is in testing.**

- [The install](#the-install)
- [What is installed](#what-is-installed)
- [Dashboard connection](#dashboard-connection)
- [Windows host reach](#windows-host-reach)
- [If something goes wrong](#if-something-goes-wrong)
- [Repair and removal](#repair-and-removal)
- [Arguments at the Windows shell boundary](#arguments-at-the-windows-shell-boundary)
- [What was tested, and what was not](#what-was-tested-and-what-was-not)

## The install

Paste this in PowerShell (Windows PowerShell 5.1 or PowerShell 7, from Start):

```powershell
irm https://github.com/Attention-Span-AI/Tego/releases/latest/download/install.ps1 | iex
```

Tego keeps AI agents inside rules and records what they do. On Windows it runs in **its own Linux, inside Windows**
(a WSL distribution named `tego`; WSL is the Windows feature that runs Linux). It needs about 600 MB
of downloads and at least 5 GB free disk space. Your other Linux installations are kept.

**What you will see.** Three questions are asked; Enter answers yes. The two progress lines are rewritten in place:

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

Tego is installed. (v0.2.0)
Optional extra check of who published it: https://github.com/Attention-Span-AI/Tego/blob/main/docs/INSTALL.md#check-the-publisher-windows

  Set up your first agent now? [Y/n]:
```

Press Enter and `tego setup` starts in the same window. If you say no, type `tego setup` later, in this window or a new
one. If the installer says the window does not know the command yet, it prints the exact line to type there. A second run says "Already up to date" or "Already installed: updated". Add
`$env:TEGO_VERBOSE='1';` before the line (or `-Verbose` to a saved file) to see every check and the paths.

When a release you did not name is older than the Tego already installed, the installer asks first, with No as the default
(`-Yes` does not answer it). Where nobody can answer it stops and says how to name the version.

A window called "Welcome to Windows Subsystem for Linux" may open while Tego's Linux is first set up, and Microsoft Edge may
show its own first-run page when `tego setup` opens the dashboard. Both come from Windows; close or skip them.

The checks come first, before anything is changed. If WSL is off or too old, Windows asks for administrator
permission to enable it, and the installer says why before it asks. Choose Yes. If a restart is needed, save your work,
restart Windows, open PowerShell again, and paste the line the installer prints (it keeps the version you chose).

If the installer ends with "The guide is not ready on this WSL setup", Tego is installed and the installer prints one next
command. Do not change machine-wide WSL settings to get around it. [What was tested](#what-was-tested-and-what-was-not) says on
which Windows this was tried.

`tego setup` asks for your agent and its project, shows the rules on one screen, and starts the agent when you press
Enter. With no agent installed and signed in, the first choice is the demonstration agent, which needs no account: the
guide runs it once and ends with the commands that show the run. Otherwise choose your agent and the test project for the first run. The sample's poisoned dependency tries to
read a fake secret; Tego should refuse that read and keep the record. Then type `tego session list` and
`tego session show --last`. Type `exit` to return to Windows. `tego dashboard` opens the dashboard in your browser (below).

For a saved installer file, read it first, then run `powershell.exe -ExecutionPolicy Bypass -File .\install.ps1`.
`-Yes` or `$env:TEGO_YES='1'` accepts installation questions. These never consent to removal or to changing Linux
windows and sound for all installations. Without a terminal and without install consent, the installer prints the manual
next step and stops (exit status 2).
A declined step says what was kept. Running the one line leaves no installer functions, switches or preference
changes in the PowerShell session; the command path is intentionally updated.

To check who published the release, see [Check the publisher (Windows)](verify.md#check-the-publisher-windows).

## What is installed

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
the private-cgroup-namespace refusal of a build from before the rule was switched on; the rule decides now ([see below](#what-was-tested-and-what-was-not)).
`tego doctor` shows the measured checks and remaining Windows reach.

The requested minimum is Windows build **19044** and WSL **2.6.3**. This is an implementation floor, not a claim
that every version, architecture or PC has been tested. See the exact tested-on statement below.

`tego` without arguments prints a short page of what to type. `tego shell` enters the shell of the last project, or of
the home, and accepts shell arguments too. The banner identifies Tego's Linux, inside Windows, and says how to return. Projects live there. To copy your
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

If you installed Tego in a WSL Linux of your own (an Ubuntu, say), that Linux is yours: `tego update`, `tego uninstall` and
`tego dashboard` do there what they do on any Linux. One thing differs. A browser on Windows cannot open that dashboard;
only one inside that Linux can. The PowerShell line above gives a Linux of Tego's own, whose dashboard opens in your Windows
browser.

### Bring the work back to Windows

Copy the project out with one line in PowerShell, with your project's name in place of `my-app` (both times). Give a
folder that is not there yet: `robocopy` writes over files of the same name.

```powershell
robocopy "\\wsl$\tego\home\tego\my-app" "$HOME\my-app" /E /XJ /R:1 /W:1 /XD .git /XF .git *.lnk *.url desktop.ini
```

The line copies the files without opening them in File Explorer, and leaves out what Windows or git would act on:
shortcuts, `desktop.ini`, junctions and the project's `.git` folder. The `.git` folder is left out because git on Windows
runs what is written in it, and so does an editor that shows the branch, with your own account and no rules. Read what
changed before you run or open anything from the copy: what is in it can still do harm there.

With git, copy the files you want over your own checkout and look at `git diff`. Commits the agent made are not in the
copy: push them from Tego's Linux.

## Dashboard connection

`tego dashboard` in PowerShell or cmd starts the dashboard inside Tego's Linux and opens it in your default
browser at `http://[::1]:8484/` (the dashboard's own port), signed in by a link that works once, within a minute.
A small hidden helper, the dashboard relay (`tego.exe` itself, with no window), carries your browser's
connections into Tego's Linux. The first `tego dashboard` starts it; later ones reuse it, after checking that it is
yours and that it reaches your dashboard. It admits only programs running as your own Windows account:
connections from other Windows accounts are refused, and programs inside WSL cannot reach it. Its log is
`%LOCALAPPDATA%\Tego\relay.log`, which is emptied before it grows past 1 MiB.

The dashboard's ports are 8484 to 8499. If Tego's Linux asks for another port, Windows asks you first (`Open it? [y/N]`)
and listens there only on your yes; where nobody can be asked, nothing is opened. A relay started from an
administrator window can only be stopped there: run `tego dashboard --stop` in such a window.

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

## Windows host reach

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
[Known limits](../GAPS.md#wsl2-host-reach) names the remaining channels.

## If something goes wrong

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

## Repair and removal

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

## Arguments at the Windows shell boundary

The native command preserves the arguments it receives. A shell can change them before starting any native
program. Quote metacharacters in cmd.exe, and use the shell's normal literal-string syntax in PowerShell.

| Shell measured | What reaches a native program |
| --- | --- |
| cmd.exe, delayed expansion off; UTF-8 CRLF batch with `chcp 65001` | Quoted `&`, `|`, `<`, `>`, `^`, `!`, empty strings, spaces, dashes, colon switches and non-ASCII survived. `%VAR%` expanded even inside quotes. Unquoted metacharacters remain cmd.exe syntax. Embedded quotes required native-command escaping. The tested CRLF batch fixture preserved a 20,000-character argument on this build. |
| Windows PowerShell 5.1 | Its native binder dropped the empty string and removed the embedded quotes in `say "hi"`; the same happened to an ordinary native reference program. The remaining hostile arguments, including 20,000 characters, survived. UTF-8 script files need a BOM for literal non-ASCII text in this shell. |
| PowerShell 7.7.0, default native argument mode | The whole vector survived, including embedded quotes, the empty string and 20,000 characters. |

## What was tested, and what was not

**This version, on 2026-12-26,** on one Windows 11 Enterprise evaluation machine (a virtual machine, build 26300, WSL 3.0.5.0,
Windows PowerShell 5.1, Defender on), with release files built from the release's code and served from a local folder, because the
release was not public yet:

- the install line, pasted and answered with Enter at each question, to the end of the demonstration run: one write allowed,
  one refused, both in the record;
- the whole machine before the install and after `tego uninstall` and a restart: no file, `PATH` entry, Linux installation,
  shortcut, task or process of Tego was left.

**Earlier builds of v0.2.0, on the same kind of machine** (November 2026):

- the published v0.2.0-rc.3, installed four times over HTTPS from GitHub, repaired, used and removed, with every downloaded
  file checked against the release's checksums;
- `tego dashboard`, opened in Edge from PowerShell 5.1, PowerShell 7 and cmd.exe, and a held write approved there;
- a download cut in the middle, no network, a missing release, a stopped Tego's Linux, an administrator window, and Ctrl-C;
- the restart that Windows asks for on a PC without WSL, and the line typed after it (Windows PowerShell 5.1 only);
- a second Windows account, which could not open the dashboard;
- rules files named by a Windows path (`C:\...`, `\\wsl$\...`), which are refused with a sentence that says what to do.

**Not tested:** Windows 10, Windows Home, ARM and a PC that a company manages; a real Claude Code or Codex session on Windows; Windows Terminal
and the terminals of editors; WSL's mirrored networking, which the browser dashboard does not support; and Tego's Linux running
unattended around the clock. The Windows program is not signed, so Windows may warn about it (SmartScreen).
