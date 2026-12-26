# Tego on servers: containers, service accounts and sudo

[The install guide](../INSTALL.md) is for your own computer. This page is for a server.

- [Run in a container](#run-in-a-container)
- [A service account](#a-service-account)
- [Run Tego as another account (service units)](#run-tego-as-another-account-service-units)
- [Running with sudo](#running-with-sudo)
- [Containers on your own disk](#containers-on-your-own-disk)

## Run in a container

Signing runs in an isolated job after the binary and image builds. The certificate identity remains this
repository's `release.yml` workflow at the tag; job names do not enter it. The verification commands below therefore
use the same workflow/tag identity as the binary installer.

Each release publishes `ghcr.io/attention-span-ai/tego` for Linux amd64 and arm64. A
stable release such as `v0.2.0` has image tags `0.2.0`, `0.2` and `latest`; prereleases have only their full version tag. The image contains the
exact `tego` and `tego-control` binaries checked by the release's signed checksums and reproduction job.

Copy the image digest from the chosen release's notes into `digest` below. Verify it with cosign before running,
using that release's exact tag identity (including the leading `v`). Docker selects your machine's architecture
from the signed multi-platform index. The digest pins the image even if a tag later moves.

```sh
tag=v0.2.0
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
[the container guide](../user/container.md#the-ledger-and-the-chain-anchor).

This flow was run on Debian 13 with Docker 26.1.5 and ended at tier landlock. Inside a container Tego may be unable to
read the kernel's security-module list (Docker's default seccomp profile refuses the system call, and the file may not be
readable either); held file opens are then refused, as on Debian 12 (kernel 6.1). See
[the container guide](../user/container.md).

The host's Linux kernel still determines which tier works. See [the container guide](../user/container.md) for the
settings, the hosts it was tried on and a Compose setup. The published image uses uid/gid 10001; build it locally with your own
uid/gid when opening the dashboard from the host. First publication also needs an organization/package admin to make
the GHCR package public once; see [the release runbook](../VERSIONING.md#72-how-the-tag-is-made).

## A service account

The shipped user units use `%h/.local/bin/tego`. Install both binaries as the service account there,
or place them in a root-owned shared directory and change the units' `ExecStart` paths to match.
The agent unit sets `PATH=%h/.local/bin:/run/wrappers/bin:/etc/profiles/per-user/%u/bin:%h/.nix-profile/bin:/run/current-system/sw/bin:/usr/local/bin:/usr/bin:/bin`; it does not read a shell profile.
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
[setup-details.md](../user/setup-details.md#a-user-with-no-user-manager-a-service-account) ("A user with no user manager") gives the whole order.

## Run Tego as another account (service units)

The installer puts Tego in the home of the account that ran it. To run Tego as another account (`sudo -u <account>`),
install both binaries in that account's `~/.local/bin`, or in a root-owned shared directory and adjust the service units;
type the absolute path after `sudo`, which does not search `~/.local/bin`. [A service account](#a-service-account) has the
whole order.

## Running with sudo

Start agents as yourself, without `sudo`: this edition needs no root for them, and `sudo` adds no protection. A few commands
are for an administrator: [`tego scan --advanced`](../user/scan.md), which looks at every account, and the answers of a
[separate root approval](../user/local-approvals.md). Type them like this:

```sh
sudo "$(command -v tego)" scan --advanced
```

Your shell resolves `command -v tego` before sudo starts. Put your installed copy on that shell's `PATH` first;
this works for any install folder and does not depend on sudo's `secure_path`. Check that the lookup names the
copy you intend to run. This is a choice made by the reader's shell. A command Tego itself prints instead names
and checks the currently running binary by its absolute path; it does not perform this PATH lookup.

Granting `sudo` for `tego` is granting root: the launcher runs as root over a contract and config you control. Do not put
`tego` in a sudoers rule for another account. [OPERATIONS.md](../OPERATIONS.md) ("Privileged path") says more.

The dashboard is the exception. `tego-control` refuses to run as root or with any capability, so start `tego dashboard` as
yourself, never with `sudo`. A run that was started with `sudo` is in your own `~/.tego` too, and the dashboard shows it when
it has ended.

## Containers on your own disk

To run an agent under Tego in a container, see [user/container.md](../user/container.md). A project with a `.env` inside
the folder the agent writes needs that folder on a local filesystem: a named volume or a bind mount of a local folder,
not the image's own layer and not a network or FUSE share (Docker Desktop's file sharing on macOS and Windows is one);
[user/container.md](../user/container.md#a-secret-inside-the-work-folder) says why. The same holds outside containers: on
NFS, sshfs or a VM's shared folder, keep such a project on the machine's own disk.
