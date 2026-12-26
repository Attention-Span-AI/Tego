# Tiers

This edition of Tego enforces a contract at one tier, `landlock`, which the dashboard and the commands call Basic. It needs no
root. `tego machine check` says whether your machine can run it, and every run records the tier it had (`run_start.tier`).

Plus (`cgroup`) and Max (`bpflsm`) are not in this edition. Neither is what works only there: `tego adopt`, `tego agents`,
and Adjustable mode with `tego grant` and `tego restore`. The commands `tego block` and `tego session pause` work here.

## Rules written for Plus or Max

A rules file that asks for `tier: cgroup`, `tier: bpflsm` or `live.mode: adjustable` is refused before the agent starts, and
`tego rules check` says the same. Tego does not lower such rules to another level on its own. The machine's own setting is
the ceiling: where its config says `tier: landlock`, rules with `tier: cgroup` or `tier: bpflsm` run at Basic with a warning.
You can:

- **Run them at Basic.** Set `tier: landlock` and `live.mode: locked` (or leave both out), then run `tego rules check`: it names
  each rule that Basic holds in another way or cannot hold. The table in
  [spec/backend/CAPABILITIES.md](../spec/backend/CAPABILITIES.md) has every rule by tier.
- **Ask for Tego for teams**, which has Plus and Max now: the [notes of v0.2.0](releases/v0.2.0.md) say where to write. The
  tego you have goes on running these rules until you replace it, without repairs. The installer names such saved rules and asks
  first; afterwards you cannot go back, because the versions before v0.2.0 are outdated and no longer offered.

What changes at Basic: Tego's supervisor, not the kernel, decides hosts; a rule on a command's words is best effort; file reads
are recorded only under `record: full`. A held file read (`fs.ask_read`) works at Basic, and at no other tier.

## What Basic is

The per-tier capability table is [spec/backend/CAPABILITIES.md](../spec/backend/CAPABILITIES.md).

| | Basic, `tier: landlock` |
|---|---|
| Mechanism | Landlock and a seccomp supervisor |
| Root | No |
| Kernel | Landlock ABI 2 or newer (Linux 5.19 or later, or a backport such as RHEL 9's 5.14), with cgroup v2 and a subtree delegated to your user. The oldest kernels tested are 6.1 and RHEL 9's 5.14 |
| Works out of the box on | Any Linux 6.1 or later from a desktop login, Ubuntu 24.04 included, and RHEL 9 (CPU limits there need a one-time setup by an administrator, below). Not Ubuntu 22.04's stock 5.15, which has Landlock ABI 1. Over SSH, see [Check the machine](install/linux.md#check-the-machine) |
| Held file reads (`fs.ask_read`) | Yes |
| Record of file reads | Not recorded under `record: summary`, the default: a read that `deny_read` refuses is still refused, and leaves no line. `record: full` records reads and slows every open |
| A `deny_read` folder | Its files cannot be read, but its names, and the names in the folders beneath it, can be listed: Landlock lets every folder above it be listed, and that reaches down. The record says so: such a listing is `allow` with the note `(directory: names visible, contents refused)`, not a refusal. Where the run holds its reads (a `deny_read` inside a writable folder) or holds its opens for a read gate (`gate.completion: held` with read rules), the listing is refused too |
| On a hosted CI runner | Yes |

WSL is not fully qualified. A Windows 11 / WSL 3.0.5 guest used private cgroup and process-id namespaces. Its ordinary
setup and automatic entry were refused until the run-membership rule was switched on for WSL: the launcher,
home-folder alias, Windows-drive and GUI/audio containment rows passed in the guest, and doctor no longer withholds
readiness where WSL shows two of its marks; the ordinary build then passed the six beginner steps in that guest
([install guide](install/windows.md#what-was-tested-and-what-was-not) lists what that did not prove). See [the setup guide](user/setup-details.md#wsl-measurement-limit) for what is
still unproven.

More rule kinds need a newer kernel: TCP port rules need Landlock ABI 4 (Linux 6.7, or Red Hat's RHEL 9
backport), and further rules arrive at ABIs 6, 7, 9 and 10 ([GAPS.md](GAPS.md) B5). `tego machine check` prints your ABI.

RHEL 9 CPU limits: on AlmaLinux 9.8 (kernel 5.14.0-687.61.1.el9_8, systemd 252), systemd turns on the memory
and pids controllers by default, but not cpu, for a user's login and for root. Tier 1 runs there, and
`tego machine check` says that cpu is not enabled. A run whose contract sets `limits.cpu` or `limits.cpu_weight` is
refused at start (exit 125), before the agent starts, and the message gives the fix. When the user's cgroup is not
offered cpu (its `cgroup.controllers` does not list it), a user cannot turn cpu on alone, so the fix starts with the
administrator's steps below. A `limits.cpu` ceiling in
`/etc/tego/config.yaml` gives every `tego run` a CPU limit, so with one they are all refused. `tego machine check`
reports tier landlock for a user, and its cgroupv2 line also names that ceiling and says
every run is refused. Memory and process limits apply as usual. To allow CPU limits, an administrator runs this
once, then reboots:

```sh
sudo mkdir -p /etc/systemd/system/user@.service.d /etc/systemd/user/app.slice.d /etc/systemd/system/system.slice.d
printf '[Service]\nDelegate=cpu memory pids\n' | sudo tee /etc/systemd/system/user@.service.d/60-tego-cpu.conf
printf '[Slice]\nCPUWeight=100\n' | sudo tee /etc/systemd/user/app.slice.d/60-tego-cpu.conf
printf '[Slice]\nCPUWeight=100\n' | sudo tee /etc/systemd/system/system.slice.d/60-tego-cpu.conf
```

The first two files are for users. The first makes cpu available to each user's systemd, and the second makes it
turn cpu on, as Fedora's does by default. With the first alone, cpu stays off for users. The third is for root
runs: it keeps cpu on in the root cgroup. Writing `+cpu` there by hand does not last under systemd. See
[GAPS B15](GAPS.md).

For administrators: after the reboot, cpu is on in the root cgroup and in each user's systemd, as on a stock
Fedora 44 host. CPU time is then split by weight (100 each unless set) between system.slice and user.slice,
between users, and between the slices under each user's systemd, such as app.slice. The units inside one of those
slices are split this way only once one of them sets a CPU weight or `Delegate=yes` (`systemd.resource-control(5)`).

## Platforms checked for v0.2.0

On 2026-12-26 an ordinary user installed release files built from v0.2.0's code on Ubuntu 24.04, Debian 13, Fedora 44, NixOS
26.11 and one Windows 11 machine, and ran agents there at Basic. What ran where, and what did not:
[Linux](install/linux.md#what-was-tested-and-what-was-not), [NixOS](user/nixos-details.md),
[Windows](install/windows.md#what-was-tested-and-what-was-not), [macOS](install/macos.md#what-was-tested).

The rows below are older. They and the ones for v0.1.1 were made with builds that had all three tiers. The column for a user is what this
edition runs; the rows as root say what those builds did. Measured on 2026-11-24 in local virtual machines, with release files built from the code of that day
the way the release workflow builds them. The installer ran from a local folder with the checksum check only, since no signature
exists for a local build. The tagged build was not rerun on these systems. On each system a new user installed Tego,
ran `tego doctor` and `tego test`, and made a governed run at tier landlock: one allowed write, one refused write and
one refused program start, then checked the record and the receipt. As root, the same run was made at each root tier
the machine offers, and `tego uninstall --yes` ended the row.

| System | Kernel | Tier as a user | Highest tier as root | Checks |
|---|---|---|---|---|
| AlmaLinux 9.8 (RHEL 9) | 5.14.0-687.61.1.el9_8 | landlock | bpflsm | 69 passed, 0 failed |
| Amazon Linux 2023 | 6.1.189-236.400.amzn2023 | landlock | bpflsm | 67 passed, 1 failed (below) |
| Ubuntu 24.04 | 6.8.0-147-generic | landlock | cgroup | 58 of 58 |
| Ubuntu 26.04.1 | 7.0.0-38-generic | landlock | cgroup | 56 of 56 |
| Fedora 44 | 6.19.10-300.fc44 | landlock | bpflsm | 68 of 68 |

Ubuntu has no `bpf` in its boot LSM list, so its root tier was cgroup. The rows on
AlmaLinux 9.8, Amazon Linux 2023, Ubuntu 24.04 and Fedora 44 also ran the decision plane's load tests and its
live-block test in a second guest, on the kernel the project keeps for that system (5.14, 6.1, 6.8, and Fedora's 7.0
for the Fedora row), with and without `bpf` in the LSM list. Ubuntu 26.04 has no such kernel, so it has no plane rows.

The one failed check, on Amazon Linux 2023, was the live-block test's expectation, not the product. Below Landlock ABI
3 (kernels older than 6.2) the first-tier filter answers a path-based `truncate` with `EPERM` before the decision
plane's `EACCES`, and on a file system with no user extended attributes the plane's refusal comes before the file
system's "not supported". The file is refused in every case. The test now accepts those answers, and it passed on Amazon
Linux 2023's 6.1 kernel and on its 6.12 kernel afterwards.

Two more kinds of row ran on release files built from the code of that day. An update from the published v0.1.3 passed on
Ubuntu 24.04 and on Debian 13 (see Upgrading from v0.1.3 in the [changelog](CHANGELOG.md)). A fresh install, run through
the release's `install.sh`, passed on Ubuntu 24.04 and Debian 12: `tego doctor --require landlock`, the self-test, three
first runs (one allowed, one refused a read, one held on a nested `deny_read` file, the case of TOMOYO on Debian),
the record's checks and the uninstall. The full root test suites (`test/vm/root-suites.sh`) are not part of these
rows.

## Platforms checked for v0.1.1

Measured in local virtual machines. The first two parts below were measured on 2026-11-11 with the published v0.1.1,
apart from the root doctor on Ubuntu 26.04 (stated there). The rest
was measured on 2026-11-10. There, the user and root checks on RHEL 10 and arm64, and the first run
of the RHEL 9 root test suites, used a build from just before the overlayfs fix in the changelog's Security list.
That fix changes only the decision plane's programs. The overlayfs results and the second RHEL 9 run used the fixed
build, which is v0.1.1's code, and the Fedora 44 results used both builds.

### The published release, as a new user

On 2026-11-11, on each system below, a new user checked the published installer with cosign
([Check the installer first](install/verify.md#check-the-installer-first), `tag=v0.1.1`) and installed v0.1.1 with it. `releases/latest`
pointed to v0.1.1. Then `tego machine check --require landlock` and `tego machine test` passed, a run exited 0 at tier landlock,
refused a `deny_read` file and recorded the refused and the allowed read, and `tego events <run> --verify` and
`tego session show <run> --verify` passed. All ten checks passed on all six systems. These were user checks only: no root
tier and no root test suite ran in these guests.

| System | Kernel | systemd | Tier |
|---|---|---|---|
| AlmaLinux 9.8 | 5.14.0-687.61.1.el9_8 | 252 | landlock |
| Amazon Linux 2023 | 6.1.189-236.400.amzn2023 | 252 | landlock |
| Ubuntu 24.04.5 | 6.8.0-147-generic | 255 | landlock |
| Debian 13 | 6.12.115+deb13.1-cloud-amd64 | 257 | landlock |
| Fedora 44 | 6.19.10-300.fc44 | 259 | landlock |
| Ubuntu 26.04.1 | 7.0.0-38-generic | 259 | landlock |

On a fresh Ubuntu 24.04, the README's install line and its first run, typed as written, also passed, once
`~/.local/bin` was on `PATH` (a new login).

### Ubuntu 26.04

Ubuntu 26.04.1 LTS, kernel 7.0.0-38-generic, systemd 259.5, Landlock ABI 8, and no `bpf` in the boot LSM list. With
the published v0.1.1, a new user passed the ten checks above at tier landlock, and `tego machine check` reported Landlock
ABI 8. As root, `tego machine check` reports tier cgroup: 27 of 27 hooks load and attach, and the decision plane uses
fanotify. Doctor says a refused open would reach the agent as `EPERM`; no refusal was measured there. Tier bpflsm
needs `bpf` added to the LSM list. The root doctor ran with a local build from just before the tag (the head of
public pull request 38), not with the published binary. No run at tier cgroup or bpflsm was made, and the root test
suites were not run on Ubuntu 26.04.

### RHEL 10

On stock AlmaLinux 10.2 (kernel 6.12.0-211.74.1.el10_2, systemd 257, SELinux enforcing), no setup is needed: systemd
turns cpu on by default. A new user over SSH got tier landlock: `tego machine check --require landlock` and `tego machine test`
passed, a run refused a `deny_read` file and recorded it, `tego events <run> --verify` and `tego session show <run> --verify`
passed, and CPU, memory and process limits applied. As root, `tego machine check` reports tier bpflsm with 27 of 27 hooks,
and runs at tiers cgroup and bpflsm refused a `deny_read` file, verified their records and applied CPU, memory and
process limits. With the fixed build, root runs at both tiers refused to make a file already on an overlay mount,
under a write entry, executable with `mprotect`; the build before the fix allowed it. The binaries were copied in,
not installed by the release installer, and the root test suites were not run there.

### arm64

In an emulated arm64 guest (QEMU without KVM, Ubuntu 24.04, kernel 6.8.0-147), a new user got tier landlock and
passed the same checks as on RHEL 10, limits aside; as root, `tego machine check` reports tier cgroup with 27 of 27 hooks
(Ubuntu's boot LSM list has no `bpf`). An emulated CPU is not arm64 hardware. On hardware, CI's `build-test-arm64`
job runs on GitHub's arm64 runner: it builds Tego, runs the unit tests, root `tego machine check` and selected root tests,
the plane's load test among them. It does not run the steps above as a user, and the full root test suites run on
amd64 only.

## Directory moves and protected names

In the releases with root tiers, at `cgroup` and `bpflsm`, a directory move that loses built-in `.env` name protection is refused,
even if both ends are writable and no secret exists there ([GAPS.md](GAPS.md) C55). An ordinary
`pip install --target ./target` staged in `./tmp` under a broad writable parent hits this limit: `target` is a
dependency boundary outside the parent's name coverage. Pip can copy instead and exit 0 with recorded refusals.
This occurred in v0.1.0 too. Tier `landlock` permits those pip moves.

Pre-create staging and target and explicitly declare both in `fs.write`. **Declarations alone do not extend
name coverage.** Keep the contract outside writable paths and launch from target: for a contract in the project
parent, use `fs.write: ["../tmp/", "./"]` and `(cd target && tego run ../agent.yaml ...)`. Use absolute entries
or rebase all relative entries for that cwd, set TMPDIR to the absolute staging path, and keep matching
`exec.allow` directory rights at both ends for native modules. The contract directory covers staging, and cwd
covers target. The refusal and `tego rules learn` explain this tested remedy without automatically allowing refusals.
Alternatively use a covered destination such as `site-packages`. A further dependency boundary and separate
denies/REFER still have their existing limits. See [OPERATIONS.md](OPERATIONS.md#directory-moves-and-protected-names-c55).

Landlock has no name-mutation floor: held reads retain launch-pinned objects, but future name-only matches
outside watched launch targets can be renamed, exchanged or hard-linked out of coverage before they are pinned
([GAPS.md](GAPS.md) A11). Keep secrets outside writable folders; changing tier does not erase other stated limits.

## What the tiers do not change

The tier does not change what Tego cannot do: an allowed destination is an open channel, an allowed interpreter can do
anything in its own memory, and the record is tamper-evident against an agent held by a contract, not against you, and not
against an agent in a record-only run. Those are in [GAPS.md](GAPS.md) (A1, A2, C9).
