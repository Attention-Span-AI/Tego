# Tego on NixOS: the flake and the modules

A NixOS user keeps programs and services in the configuration, not in `~/.local/bin`. This repository carries a Nix flake
for that: it builds both Tego programs from source, and it has a NixOS module, a home-manager module and a test machine
that proves Tego enforces its rules on NixOS.

Everything on this page, except where it says otherwise, was run on a stock NixOS 26.11 system (kernel 6.18, Nix 2.35, x86_64) in a virtual machine. Two forms
of the flake commands appear below, and they are the same flake. The commands that name the repository (`github:attention-span-ai/Tego`)
are the form for someone who does not hold a copy, and read the flake from
GitHub. If you hold a checkout of this tree, those commands cannot be run as written: use the path form beside each (`nix build
.#tego`, `nix flake check` from the checkout, `sudo nixos-rebuild switch --flake path:/path/to/your/configuration` for a
configuration that lists the checkout as `path:/path/to/checkout`). The test machine could not reach the public repository, so
everything on this page was run in the path form.

## Three ways to get Tego on NixOS

| Way | You get | Updates | Removal |
|---|---|---|---|
| The installer (`curl ... \| sh`, see the install line in the README) | the release programs in `~/.local/bin` | `tego update` | `tego uninstall` |
| `nix run` or `nix profile install` from the flake | both programs built from source, in the Nix store | you update the flake input | `nix profile remove tego` |
| The NixOS module (this page) | the programs on every user's PATH, the machine config, optional dashboard and always-on agent units | `nixos-rebuild switch` | remove the option, switch again |

All three work. The installer's programs are the signed release; the flake's are built here, by the rules the release is
built by (below). Choose the module if you want Tego to be part of the machine's configuration.

The first steps with the installer are on [Tego on NixOS](nixos.md). What was tried with it, and what to write differently in a contract on NixOS (names, not store paths), is on [NixOS in detail](nixos-details.md). This page is the flake route.

Flakes must be switched on: `nix.settings.experimental-features = [ "nix-command" "flakes" ];`.

### Try it without installing

```
nix run github:attention-span-ai/Tego -- version
nix profile install github:attention-span-ai/Tego#tego
tego version
```

These are the published form. From a checkout of this repository the same three steps are `nix run .# -- version`,
`nix profile install .#tego` and `tego version`, and `nix build .#tego` builds the programs without installing them (the result
is in `./result/bin`). Plain
`tego doctor` and `tego run` work from an SSH or console login too: Tego opens a user scope for the run itself and says "tego:
opened a user scope for this run" (measured on NixOS 26.11).

## The module

Add the flake and the module to your system flake:

```nix
{
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";
  inputs.tego.url = "github:attention-span-ai/Tego"; # the published form; from a checkout write "path:/path/to/Tego" instead
  inputs.tego.inputs.nixpkgs.follows = "nixpkgs";

  outputs = { nixpkgs, tego, ... }: {
    nixosConfigurations.myhost = nixpkgs.lib.nixosSystem {
      modules = [
        ./configuration.nix
        tego.nixosModules.default
        { programs.tego.enable = true; }
      ];
    };
  };
}
```

Then `sudo nixos-rebuild switch --flake .#myhost`. For a configuration that is not a flake, see "A configuration that is
not a flake" below.

The flake builds with nixpkgs' `go_1_27`, and with no Go older than the one `go.mod` names (1.27.5), because a release of Go
also repairs security faults. A channel can be some weeks behind: `nixos-26.11` still had 1.27.4 on 2026-12-25. With such a
nixpkgs the build first makes Go 1.27.5 from Go's own source, once, which takes some minutes longer.

### A configuration that is not a flake

**Not tried.** This recipe has been written and read, not run: a tester has not yet built it on a channel-based system.

`default.nix` at the root of this repository builds the same package without any flake feature, and offers the same overlay.
Put a copy of the repository (or `fetchTarball` of a release of it) where your `configuration.nix` can reach it, and write
in `/etc/nixos/configuration.nix`:

```nix
{ pkgs, ... }:
let
  tego = import /etc/nixos/Tego { }; # the folder that holds default.nix
in
{
  imports = [ /etc/nixos/Tego/nix/module.nix ];
  nixpkgs.overlays = [ tego.overlays.default ]; # adds pkgs.tego
  programs.tego = {
    enable = true;
    package = pkgs.tego;
  };
}
```

then `sudo nixos-rebuild switch`. `import ... { }` reads `<nixpkgs>`; pass `pkgs` to use another one. A `<nixpkgs>` without
`go_1_27` stops at once with a sentence that says so. From a git checkout only the files git tracks are built, as with the
flake, so an untracked file or the `result` link of an earlier `nix-build` changes nothing. It takes two more
arguments that a flake knows by itself: `rev` (the commit, in full) and `lastModified` (its date, `YYYYMMDDHHMMSS`, UTC); with
them `tego version` ends in `+nix.<commit>`, without them in `+nix.none`. The home-manager module is
`/etc/nixos/Tego/nix/hm-module.nix`, imported the same way in your home-manager configuration. The package needs a nixpkgs
that has `go_1_27`; where that one is older than `go.mod`'s, the newer Go is built first, as with the flake.

### Options

| Option | Default | What it does |
|---|---|---|
| `programs.tego.enable` | `false` | Puts `tego` and `tego-control` on every user's PATH. |
| `programs.tego.package` | the flake's package | The package. Both programs must come from one build: `tego` runs the `tego-control` beside it only if its SHA-256 is the one `tego` was built with. |
| `programs.tego.settings` | `{ }` | The machine config. Written to `/etc/tego/config.yaml` (with `version: 0` added) as a **copy** owned by root, mode 0644. A link into the Nix store would be refused: Tego reads a configuration file only when every folder on its path is closed to other writers, and `/nix/store` is not. |
| `programs.tego.dashboard.enable` | `false` | Installs `tego-dashboard.service` as a user unit for every user. Start it with `systemctl --user start tego-dashboard`. |
| `programs.tego.dashboard.users` | `[ ]` | The user whose dashboard starts at login and stays up. One user only (a list of two is refused when the system is built): the dashboard listens on one address and `dashboard.address` is one address for the machine. Another user starts theirs on an address of their own, or uses the home-manager module. A dashboard that cannot start because its address is taken stops with one line in the journal and is not retried. |
| `programs.tego.dashboard.address` | `127.0.0.1:8484` | Where it listens. Keep it on loopback. |
| `programs.tego.agents.enable` | `false` | Installs the always-on agent unit template `tego-agent@.service` (the name after `@` is the agent's name in the user's registry) with a PATH that holds the programs of a NixOS system. |
| `programs.tego.agents.restartOnSystemChange` | `true` | Marks the agent units to start again at a switch that changes the system's package set (`config.system.path`), not only the Tego package: a run keeps the programs it started with, so a running agent cannot start a program its contract names that the switch changed. Not run on NixOS yet: whether a switch restarts a running user unit at all is not established, so after a switch restart the agents yourself (`systemctl --user restart 'tego-agent@*'`). If it does, the cost is that such a switch stops each agent and starts a new run, even when the change had nothing to do with it. The home-manager module has no equivalent. |
| `programs.tego.agents.instances` | `[ ]` | Agent names started at every login (only for a user who has a contract of that name in `~/.config/tego/agents`; for the others the unit stays inactive), marked to start again at a switch that changes the package (not run on NixOS yet). |

Contracts are not written by the module. A contract is the user's own file (`tego setup`, or the home-manager module
below), and Tego refuses one that is a link or has several names, so the system cannot place it for them.

Units follow the system: when a switch changes the package, the dashboard and the declared agents are stopped and started
again on the new programs. A run that is alive keeps the programs it started with: after a switch that changes a program its contract allows, that run cannot start the changed program, at any level, and a run started after the switch can, with no change to the contract ([nixos-details.md](nixos-details.md), "Write a program's name in a contract"). So a long-lived agent you start by hand is started again after a switch; the units above are.

### Writing contracts on NixOS

Write program names (`python3`), not store paths (`/nix/store/...-python3-3.14/bin/python3`): a name is looked up again at
every run, a store path stops working at the next update. On NixOS the coreutils programs are one file, so an entry for
`ls` admits `cat`, `id` and the rest (`tego rules check` warns). A contract that allows the Nix daemon's socket
(`unix:/nix/var/nix/daemon-socket/socket`) lets the agent have root fetch and build for it with the daemon's network; treat
it like a Docker socket. By default the socket is refused.

## The home-manager module

For one user, with no root: `tego.homeManagerModules.default`.

```nix
{
  programs.tego = {
    enable = true;
    contracts.retriever = ''
      version: 0
      name: retriever
      command: ["bash", "-c", "while true; do echo tick >> work/ticks; sleep 1; done"]
      fs: { write: ["./work/"] }
      exec: { allow: [bash, sleep] }
      net: { allow: [], dns: { mode: "off" } }
      env: { pass: ["PATH", "HOME"] }
    '';
    dashboard.enable = true;
    agents = [ "retriever" ];
  };
}
```

| Option | What it does |
|---|---|
| `programs.tego.enable`, `.package` | The programs in the user's profile. |
| `programs.tego.contracts.<name>` | Contract text. Copied to `~/.config/tego/agents/<name>.yaml` at activation as a real file (mode 0600, one name); never a link, because Tego refuses links. A contract removed from the option is removed from the folder at the next activation, but only if this module put it there and the file is unchanged; a file you wrote or changed stays. |
| `programs.tego.dashboard.enable`, `.address` | `tego-dashboard.service` as a user unit, started at login. |
| `programs.tego.agents` | Agents that run all the time (`tego-agent@<name>.service`); need a contract of that name. Turn on linger (`sudo loginctl enable-linger <user>`, or `users.users.<name>.linger = true`) for them to start at boot. |

## What the flake builds, and how

`packages.<system>.default` (and `.tego`) is one package with both programs in one `bin`. Built as a release is
(`.goreleaser.yaml`, `scripts/control-pin.sh`, `make build`):

1. `tego-control` first: `CGO_ENABLED=0`, `-buildmode=exe`, `-trimpath`, `-s -w`, and the version, commit and date.
2. Its SHA-256 is taken from those bytes.
3. `tego` with that hash linked in. `tego` hands off to the `tego-control` beside it whose hash is
   that one and to nothing else.
4. Both files are installed as built. Strip, patchelf and the rest of Nix's fixup are off, because a changed byte would
   break the pin. The install check then runs `scripts/check-control-pin.sh` (the pin holds, both print one version) and
   `tego version`.

The module path and the Go version come from `go.mod`, not from the Nix files. Go is nixpkgs' `go_1_27`. The BPF objects are
the committed ones; nothing in the build runs clang. Unit tests are not part of the build: they expect an ordinary Linux
distribution and a systemd user manager, so the test that fits NixOS is the check below.

`tego version` prints `v0.2.0+nix.<commit>`: the tag in `nix/version` and the commit the flake was built from, so a
build of a later commit does not call itself the tagged release. `x86_64-linux` is built and tested. `aarch64-linux` was
built and passed the check below on an emulated machine only (2026-12-23).

`vendorHash` in `flake.nix` is the hash of the modules `go.sum` names. `nix/go.sum.sha256` records the `go.sum` it was computed
for, and `scripts/regen.sh --check` fails, with the commands to recompute it, when `go.sum` has changed and the record has not
(neither the machine that builds Tego's releases nor CI has Nix). To recompute it on any machine with Nix: put `lib.fakeHash`
in place of the hash in `flake.nix`, run `nix build .#tego 2>&1 | grep 'got:'`, put that hash back, then run
`sha256sum go.sum > nix/go.sum.sha256`. `nix/version` must name the release before it is tagged: `scripts/release.sh tag`
refuses while it says another version.

Tego's own `tego update` and `tego uninstall` know a program in the Nix store. `tego update` does not run the installer: it
says how this install is updated (the NixOS module and home-manager: `nix flake update tego` and a rebuild or switch; `nix
profile`: `nix profile upgrade tego`). `tego uninstall` does not offer `sudo rm` of store files or of `/etc/tego` (the module
owns it): it says to remove `programs.tego` and rebuild, or `nix profile remove tego`, and still stops the units and lists
your own records and contracts as for any install. Which of the three installed a program is found by which of their folders
links to it; a program that none links to (`nix run`) gets all three.

## The check

```
nix flake check
nix build .#checks.x86_64-linux.enforcement -L
```

`checks.x86_64-linux.enforcement` starts a NixOS test machine (a virtual machine) with the module on (`settings`,
 the dashboard, an agent instance) and a user, `alice`. It proves:

- `tego` and `tego-control` are a pair in the store, and `tego-control` has the hash `tego` was built with.
- `/etc/tego/config.yaml` is a real file owned by root, not a link; `bpf` is in the active LSM list; `tcp_diag` and
  `unix_diag` are loaded.
- `tego doctor` says Basic protection, for the user (in a user scope) and for root.
- A small contract runs at tier `landlock`, as the user. Each time by exit status and by a line of the record: a write inside the project is
  allowed; a write outside is refused; a planted file under `~/.ssh` is refused; a connect to a listed address is allowed
  and to an unlisted one refused; an unlisted program is refused; a connect to the Nix daemon's socket is refused. The
  record's chain verifies, and the files on disk show what was and was not written.
- Before that run, the same script runs outside Tego and every try works, so a refusal afterwards is Tego's.
- The dashboard unit answers with its link and refuses a request with none.
- The agent unit template runs an agent (and the instance named in the configuration keeps the system's PATH).

The check needs `/dev/kvm`. Where the machine itself is a virtual machine, KVM must be nested (on the test machine used
here, the first runs crashed the outer guest with `Host injected async #PF` until `-cpu host,-kvm-asyncpf,-kvm-asyncpf-int`
was set on the outer one). Without KVM it runs emulated and slowly. In your own NixOS test around Tego, set
`virtualisation.writableStore = false;` in the machine: it is the recommended setting (measured: runs with a write entry
exit 0, on a plain and on an optimised host). With the default writable store, the store is an overlay whose lower layer
Tego's check of its own programs cannot look at, and that check guesses places for it through every mount whose root is
`/`; this version makes no guess through a kernel interface mount and takes a guess under a folder only root (or a group
the user is not in) can search as out of every run's reach, with a note and a line in the run's record, so a stock test
machine runs with a write entry too (measured on a stock test machine with nothing unmounted: exit 0 at Basic, on a plain
and an optimised host). A machine with a second logged-in or
lingering user takes that user's `/run/user/<uid>` as out of reach when it is the user's own memory file system, mode 0700
with nothing mounted beneath it (`docs/user/nixos-details.md` says what else must hold, and what the refusal says when it does not). On a host whose store is optimised, the loader inside the machine
has two names and is held on the overlay, 9p or virtiofs store, as on an installed system (any such store a mount made by
root holds: a test machine, a live image, a container run by root). The live installer image was not tried.

## Not only test machines

The check that lets a run start in a test machine is not NixOS's: any host whose root is an overlay and that has
systemd's credentials folders (a live image, a container image run with an overlay root) gets it, under the same
conditions, and any Nix store on an overlay, 9p or virtiofs mount made by root holds a loader with two names
(see [nixos-details.md](nixos-details.md), "What changes on other systems").

## On an optimised store

`nix.settings.auto-optimise-store = true;` was run on NixOS 26.11 at Basic, Plus and Max: the same checks gave the same verdicts as
on a stock store, and a `tego` that is itself in the store, which Tego's hook for Claude Code checks, was run on an optimised
store as well. What Tego holds there, and what it still refuses, is on [nixos-details.md](nixos-details.md) ("An optimised store").

## What was not tried

- A real Claude Code, Codex or Pi under the module; only the stand-in contracts above.
- The literal `github:` form of the flake input: the repository was not reachable from the test machine, so the checks used
  `git+file://` and `path:` inputs.
- `aarch64` on an ARM processor in hardware.
- A real agent at the root levels, and Codex with a sign-in.
- A system where `/etc/tego/config.yaml` is delivered as a link: refused by design, see `settings`.
