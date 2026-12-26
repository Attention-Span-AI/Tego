# Tego on NixOS

Tego starts an AI agent, or any other program, under rules, and records what it did and what it could not do. This page
takes you from NixOS to a first run. It was tried on NixOS 26.11 in a virtual machine, not on a physical computer. What
was run, what each run showed and the longer explanations are in [NixOS in detail](nixos-details.md).

## Install

You need NixOS on a 64-bit Intel or AMD computer, your own account (not root) that may use `sudo`, and an internet
connection. The download is about 60 MB.

1. **Tell NixOS where your own programs are.** Tego goes into `~/.local/bin`, a folder NixOS does not search. Open
   `/etc/nixos/configuration.nix` as root (for example with `sudo nano`) and add this above the last `}`:

   ```nix
   environment.localBinInPath = true;
   ```

2. **Apply the change** with `sudo nixos-rebuild switch`. If your configuration is a flake, use the command you always
   use.
3. **Install Tego,** as yourself and without `sudo`:

   ```sh
   curl -fsSL https://github.com/Attention-Span-AI/Tego/releases/latest/download/install.sh | sh
   ```

   If it asks to add a line to `~/.profile`, type `n`: step 1 did that job.
4. **Let this terminal window find Tego.** After your next login, every window does.

   ```sh
   export PATH="$HOME/.local/bin:$PATH"
   ```

To keep Tego in your NixOS configuration instead, see [the flake and the modules](nixos-flake.md).

## A first run

5. **Run the setup** and choose "Demonstration agent". It needs no account. It writes one file its rules allow and tries
   one they refuse. `Permission denied` beside the word "refused" is the rule working, not an error.

   ```sh
   tego setup
   ```

6. **Read what it did.** The receipt is the record of one run: the files it wrote, the programs it started and the
   actions Tego refused.

   ```sh
   tego receipt
   ```

**Check it worked.** `tego machine test` tries four harmless actions on made-up files, first without rules and then with
them. One of its first lines says `Tego self-check: 4 actions, 4 refused at tier landlock`. Landlock is the part of Linux
that enforces the rules when you are not root. Tego calls this level Basic. It is the one
in this edition.

## Your own rules

A contract is the file with an agent's rules. In a project folder, write this as `rules.yaml`:

```yaml
version: 0
name: first
command: ["bash", "-c", "echo hello > out/hello.txt; echo no > ~/outside.txt"]
fs:
  write: ["./out/"]
exec:
  allow: [bash]
```

```sh
tego run rules.yaml
```

`out/hello.txt` is written. The write to `~/outside.txt` is refused with `Permission denied`, and `tego receipt` lists
it. A rules file cannot lie inside a folder its own rules let the agent write.

## What to write differently on NixOS

- **A program's name, never its store path.** Write `python3`, or `/run/current-system/sw/bin/python3`. A
  `/nix/store/...` path stops working when the system changes.
- **The shell beside a program from nixpkgs.** Most of them are small wrapper scripts. With `exec: {allow: [bash, gh]}`,
  Tego follows the wrapper of `gh` to the real program. With `gh` alone, `tego rules check` warns and names the line to
  add.
- **A compiler's helpers** are one entry: `package:gcc`, `package:go`.
- **A temporary folder for builds.** `/tmp` is refused by default. Make `./tmp` and add
  `fs: {write: ["./tmp/"]}` and `env: {set: {TMPDIR: "${TEGO_PROJECT_DIR}/tmp"}}`.
- **The Nix daemon is refused.** `nix-shell` and `nix build` do not work inside a run by default. If you allow its
  socket, it builds and downloads for the agent as root, outside the rules. Never do that for an agent you do not trust.
- **Keep your configuration folder out of the write list.** An agent that can write `/etc/nixos`, or your flake's folder,
  chooses what your next rebuild installs. `tego rules check` warns.
- **Secrets.** The folders of sops-nix, agenix and NixOps cannot be read in a run, with no line from you. `/etc/nixos`
  can: if it holds a secret, add `fs: {deny_read: ["/etc/nixos"]}`. A secret written into the Nix configuration is in
  the store, which every user can read, and no rule protects it.
- **After a system change, start a long-lived agent again.** A run that is alive cannot start the new build of a program.
- **A home folder on a persistent volume** needs bind mounts for `~/.tego` and `~/.config/tego`, not links.

## Getting an agent

Claude Code and Codex: the nixpkgs packages `claude-code` and `codex` (in `environment.systemPackages`, or
`nix-shell -p`), or `programs.nix-ld.enable = true;` in your configuration before the vendor's installer. Pi:
`nix-shell -p pi-coding-agent`, then `tego setup` ([pi.md](pi.md), "On NixOS").

## In a dev shell

`nix-shell`, `nix develop` and direnv work: Tego follows the tools they put on `PATH`. A build also needs some of the
shell's variables. Start the contract from `extends: [tego/no-secrets, tego/nix-dev-shell]`.

The project's files choose which programs a dev shell holds. Tego says at the start of a run when a name leads to another
program than last time, and after a run that changed one of those files. Read them before you enter the shell again.

## Update and remove

Run the installer again to repair or update. A Tego that came through Nix is updated and removed through Nix.
`tego uninstall` asks first, and keeps your records unless you say otherwise.

## Limits

- A program can still read files that no rule names. A program started without `tego run` has no rules.
- On NixOS 26.11's default kernel, a rule about a command's arguments is best effort against a program that
  rewrites them while it starts.
- `tego scan` does not look at the system's and users' units: on NixOS they are links into the store. It says so.
- A run that is refused many thousands of times has a long record, and its closing summary can say that it did not
  finish in time. `tego receipt <run>` builds it.
- An agenix secret with `symlink = false` at a path of your own is an ordinary file there, and a run can read it. Name
  it in `fs: {deny_read: [...]}`.
- A power cut in the middle of a run loses the lines of the record that Linux had not yet written to the disk, about the
  last half minute. A run younger than that can be left with an empty record.

## Not tried

- Codex with a sign-in. Pi with a real model, and Pi as a service that starts again by itself.
- A physical machine. On `aarch64`, only the flake's own check ran, on an emulated machine; the installer and
  `tego setup` did not.
- A person who has never used NixOS following this page from the start.
- AppArmor next to a profile that confines something; `lockdown=`; a hardened kernel (none builds on 26.11).
- An upgrade that changes Go's version under a running agent.
- The kernel-matrix lane for NixOS.
