# Tego on macOS: the details

The short steps are in [the install guide](../INSTALL.md#macos). Tego on a Mac is in testing: see
[what was tested](#what-was-tested).

## What you need and what the installer does

Tego runs in an Ubuntu 24.04 VM made by [Lima](https://lima-vm.io), on Apple silicon or Intel.

```sh
curl -fsSL https://github.com/Attention-Span-AI/Tego/releases/latest/download/install.sh | sh
```

At the end it asks `Set up your first agent now?`. Press Enter and the guide starts; type `tego setup` later if you said
no.

Nothing has to be there first: no Homebrew, no administrator password. The installer asks before each step: it offers
to download Lima, create or start Tego's VM, and add the Mac `tego` command. Follow its printed shell restart line if
needed. `tego setup` runs the guide inside the VM, opens the dashboard in your Mac browser and leaves you in a VM shell
in the project. `tego shell` opens that shell again. If the dashboard did not open, type `exit` and run `tego dashboard`
on the Mac: in the VM shell that command only prints the link.

After that, `tego claude` (or `tego codex`, `tego pi`) typed on the Mac starts the agent in the project you set up last,
whatever folder of the Mac you are in. A folder of the Mac gets into the VM [with `tego setup`](#copy-a-project-folder-from-the-mac).

The installer needs macOS 13.5 or later and about 5 GB free for the VM.

A Lima from 2.0 on that is already on the Mac is used as it is. Otherwise the installer asks to download one fixed
version (about 50 MB) from Lima's own GitHub release: it takes the file for this chip, checks it against the SHA-256
written in the installer, tries it, and keeps it in `~/.local/share/tego/lima`. A file that fails the check, or that
does not run, is not kept, and nothing on the Mac changes. An older Lima stays as it is, beside Tego's copy; the
installer never runs `brew`. To bring Lima yourself, install it first ([Lima's page](https://lima-vm.io/docs/installation/); on an Apple chip
with macOS 15 or later, `brew install lima`).

Tego's copy is not on your `PATH`: the `tego` command finds it by its place, so it never hides a `limactl` of yours.
Where this page says `limactl`, type `~/.local/share/tego/lima/bin/limactl` if Tego brought Lima. Two Limas on one Mac
keep their VMs in the same folder, `~/.lima`, so each lists the other's.

The first start downloads a 600 MB Linux image, and the installer shows how much of it is there. After a Ctrl-C the
download goes on in the background, and the same line again waits for it; if it was cut (a closed window, a Mac that went
down), the same line goes on with it. The Mac stays awake while the installer downloads. If there is already another
program at `~/.local/bin/tego`, the installer says what it is, leaves it alone and does not add the command.

Before it adds the command, the installer names what it writes: `~/.local/bin/tego` and, when that folder is not on your
`PATH`, one line in your shell's start-up file, with a backup of the file beside it. A file it cannot write, or a link
that leads out of your home, is left alone, and the installer shows the line for you to add.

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
The initial piped Mac script has the same trust limit as Linux; [verify it first](verify.md#check-the-installer-first) if needed.

The template, [examples/lima/tego.yaml](../../examples/lima/tego.yaml), boots Ubuntu 24.04 LTS with 4 CPUs, 8 GiB of
memory and a 20 GiB disk that grows as it fills, enough for a local Kubernetes lab beside the agent. Tier 1 needs
nothing more there: Ubuntu's kernel has Landlock and systemd delegates a
cgroup to your user.

The installer gives a new VM half of the Mac's memory when that is less than 8 GB, and says so: on a Mac with 8 GB,
Tego's Linux gets 4 GB. A VM that is already there keeps its size. To change it, run `limactl stop tego`, then
`limactl edit --memory=6 tego` (the number is in GiB), then `limactl start tego`.

Rerunning the Mac installer refreshes its Mac command before any release lookup or guest update; a later failure
keeps that command refreshed and returns its failure status. For a compatible release, a matching guest version
is up to date. An older, missing or broken installation gets `Update Tego inside the VM from X to Y?`, default yes.
A newer guest gets `Replace Tego X inside the VM with older version Y?`, default no (including prerelease tags); when
`TEGO_VERSION` names Y, the question leaves out "older version".
`TEGO_YES=1` explicitly accepts either; without a terminal it prints one retry command and stops. Unsupported
releases produce one note and finish normally, including with `TEGO_YES=1` or no terminal.
The update uses the same release base URL and verified checksums digest as the Mac, without recreating the VM
or changing projects, contracts or records. Existing runs keep their old executable until they finish: the Linux
installer renames new files into place. New commands use the selected release. Declining leaves the guest as it was.

## If something goes wrong

If a new VM's image download fails, first remove that incomplete instance with the line the installer prints
(`limactl delete tego`) before retrying. The installer leaves deletion to you so you can inspect the instance and log.
Only a not-found diagnostic says the image is unavailable and suggests updating the installer; other download failures
suggest checking the connection and running it again.

## Folders, services and the network

No Mac folders are mounted in the VM by default: neither your Mac home nor `/tmp/lima` is shared. Programs in
it cannot read or write Mac files through a filesystem share. Lima stores the VM disk and configuration on the Mac;
Tego's data and projects live in the VM's own home. The Mac command enters that home or the last project inside the
VM.

### Copy a project folder from the Mac

In `tego setup`, choose **A folder on my Mac**. A window opens on the Mac, and only the folder you pick in that window
is copied: the VM cannot name a folder. If you cancel, nothing is copied and the guide asks again. These are refused:
`/`, your home folder, a folder that holds your home folder, and, in your home folder, `Library` and anything that
begins with a dot. Over SSH, or when nobody is signed in at the Mac's screen, no window can open: run `tego setup` in
Terminal on the Mac itself, or clone the project in the VM (`tego shell`). The guide offers the window only with a
current Mac command; the install line above brings it.

What arrives is a copy in `~/projects/<name>` in the VM, made with `tar`:

- A link arrives as a link. Nothing it points to comes with it.
- The files belong to your user in the VM, and none is writable by the group or others.
- The folder takes its name only when the whole copy has arrived. A copy that stops halfway (Ctrl-C, too little room,
  a file that cannot be read) leaves no project there.
- Tego compares the folder's size with the free space in the VM before it copies.
- If the name is taken in the VM, the guide asks before it replaces that folder. The old one stays when the new one does
  not arrive.

Later changes on the Mac do not reach the copy, and changes to the copy do not reach the Mac until you bring them back.

### Bring the work back to the Mac

Type these in Terminal on the Mac, not in the VM's shell:

```sh
tego copy                      # the projects in the VM
tego copy app                  # copies it to ./app-from-tego
tego copy app ~/Desktop/new    # or to the folder you name
```

The folder must not exist yet, so nothing of yours is merged or replaced. An agent wrote these files, and on your Mac no
rule of Tego holds, so some things are left out, and `tego copy` says which:

- Every `.git`, in any spelling of its letters. Its settings and hooks can start programs as soon as git, or a shell
  prompt that shows the branch, looks at the folder. For the same reason a folder that git would take for a repository
  without that name arrives without its `HEAD` file.
- Every link that does not lead to something inside the copy.
- Whatever is no file, folder or link, and set-user-ID bits.

Nothing is kept when the copy fails or you stop it. A copy that the Mac could not finish at all (power, a closed lid) can
leave a `.NAME-from-tego.XXXXXX` folder beside the new one; the next `tego copy` there says so, and you can delete it.
Read what changed before you run anything from the copy: what is in
it can still do harm when you run it, or open it in a tool that runs a project's files. macOS does not warn before it
opens an app or a `.command` file from the copy, as it does for a download, so do not double-click one you did not make.

With git, copy the files you want over your own checkout and look at `git diff`. Commits the agent made are not in the
copy: push them from the VM.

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

A service that listens on the Mac's own `127.0.0.1` (a local cluster's API port, a database) is not at the VM's
`127.0.0.1`. Programs in the VM reach it through the name Lima gives the Mac there, `host.lima.internal`, so a rules
file names that host and port, for example `net.allow: ["tcp://host.lima.internal:5432"]`. For a tool that insists
on `127.0.0.1` (a kubeconfig whose server address says so), keep `tcp://127.0.0.1:<port>` in the rules and run a
one-line forwarder in the VM, outside the run, after `sudo apt-get update && sudo apt-get install -y socat`:

```sh
socat TCP-LISTEN:<port>,bind=127.0.0.1,reuseaddr,fork TCP:host.lima.internal:<port>
```

This is from Lima's documentation for its default network, and has not been tried on a Mac. Tego sets up no route of its own
from the VM to the Mac.

`limactl shell` logs in over SSH. Where a run does not start in such a shell, open a user scope by hand:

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

`limactl stop tego` stops the VM and `limactl delete tego` removes it. [Update and remove](remove.md#macos) has
`tego uninstall`.

## What was tested

**Tested**, and on what:

- Earlier versions of the installer and the VM template ran on two Macs. By hand on Apple silicon in November 2026, in
  zsh, with Lima 2.3: install, `tego setup` with a Claude subscription, a session with both blocked actions, and
  `tego dashboard`. In CI on GitHub's hosted Intel Mac (macOS 15), last on 2026-12-01: the real installer, the Mac
  command, the guide, the dashboard tunnel and a rerun.
- The current version, whose installer brings Lima itself, ran on GitHub's hosted Intel Mac (macOS 15.8) on 2026-12-25,
  from a Mac without Lima to `tego uninstall`: the installer, `tego setup` with a command of our own as the agent, the
  dashboard on the Mac, `tego shell`, a second install, a repair, and a VM that was stopped. The Linux part got 7 GB of
  that Mac's 14 GB of memory. The same way ran on 2026-12-23 with real Lima 2.3.1 on Linux.
- On Apple silicon only the installer's own tests ran for this version (`scripts/install_mac_test.sh`, on a hosted Mac).
  **Nobody has gone through it there by hand yet.** The folder window and `tego copy` were not tried on a real Mac.
- On each pull request that changes the installer, the Mac test scripts or the Lima template, CI runs on GitHub's hosted
  macOS 15 runners, Apple silicon and Intel (`.github/workflows/mac-install.yml`): both download the pinned Lima, check
  it and let it validate the template. On Intel, when a Lima driver can boot a VM there, CI runs the real installer from
  a machine without Lima, the steps above and `tego uninstall`; when none can, it checks that the installer fails
  cleanly. Apple silicon runners cannot start a nested VM.
- `scripts/install_mac_test.sh` covers every installer path with stand-ins for Lima, SSH and the browser.
