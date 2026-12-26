# SPDX-License-Identifier: AGPL-3.0-only
#
# Tego for a Nix setup that is not a flake: a channel-based /etc/nixos/configuration.nix, nix-build, nix-shell. It builds the
# same package as flake.nix, from the same nix/package.nix, and offers the same overlay; it needs no flake feature.
#
#   tego = import /path/to/Tego { };
#   tego.packages.default        # the package: nix-build -A packages.default
#   tego.overlays.default        # adds pkgs.tego: nixpkgs.overlays = [ tego.overlays.default ];
#
# The modules are the files nix/module.nix and nix/hm-module.nix: import them. `rev` and `lastModified` are what a flake knows
# of its own checkout and a plain tree does not: pass them to have `tego version` name the commit; without them it ends in
# "+nix.none".
{
  pkgs ? import <nixpkgs> { },
  # The commit this tree is, in full, or "none".
  rev ? "none",
  # The commit's date as YYYYMMDDHHMMSS (a flake's lastModifiedDate), UTC.
  lastModified ? "19700101000000",
}:

let
  lib = pkgs.lib;

  # An older <nixpkgs> lacks what this file and nix/package.nix use; say so before any of it is reached.
  usable =
    pkgs ? go_1_27 && lib ? trim && lib ? fileset && lib.fileset ? gitTracked && lib.fileset ? maybeMissing;
  tooOld = throw "tego needs a nixpkgs with go_1_27, lib.trim and lib.fileset.gitTracked, and this <nixpkgs> lacks them: pin a newer one, such as nixos-26.11 (nix-build -I nixpkgs=channel:nixos-26.11)";

  # The same reading of go.mod and the same source set as flake.nix.
  goMod = lib.splitString "\n" (builtins.readFile ./go.mod);
  goModLine = prefix: lib.findFirst (l: lib.hasPrefix prefix l) null goMod;
  modulePath = lib.removePrefix "module " (lib.trim (goModLine "module "));
  goModToolchain =
    let
      t = goModLine "toolchain go";
    in
    lib.removePrefix "toolchain go" (
      lib.trim (if t != null then t else "toolchain go${lib.removePrefix "go " (goModLine "go ")}")
    );

  excluded = lib.fileset.unions (
    map lib.fileset.maybeMissing [
      ./nix
      ./default.nix
      ./flake.nix
      ./flake.lock
      ./rust
      ./web
      ./archive
      ./.github
      ./.git
      ./result
    ]
  );
  # A git checkout gives only its tracked files, as a flake does: an untracked file and the `result` link nix-build
  # leaves never enter the store, and one commit builds one package. A tree without .git (an unpacked tarball) is whole.
  tree = if builtins.pathExists ./.git then lib.fileset.gitTracked ./. else ./.;
  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.difference tree excluded;
  };

  shortRev = if rev == "none" then "none" else builtins.substring 0 7 rev;
  version = "${lib.trim (builtins.readFile ./nix/version)}+nix.${shortRev}";
  date = "${builtins.substring 0 4 lastModified}-${builtins.substring 4 2 lastModified}-${builtins.substring 6 2 lastModified}T${builtins.substring 8 2 lastModified}:${builtins.substring 10 2 lastModified}:${builtins.substring 12 2 lastModified}Z";

  # The vendor hash is written once, in flake.nix (scripts/regen.sh checks it there); this reads it from that line.
  vendorHash = builtins.head (
    builtins.match ''.*vendorHash = "(sha256-[^"]+)";.*'' (
      lib.findFirst (l: lib.hasInfix ''vendorHash = "sha256-'' l) (throw "default.nix: no vendorHash line in flake.nix") (
        lib.splitString "\n" (builtins.readFile ./flake.nix)
      )
    )
  );

  mkTego =
    pkgs:
    pkgs.callPackage ./nix/package.nix {
      inherit
        src
        modulePath
        goModToolchain
        version
        date
        vendorHash
        ;
      commit = rev;
    };
in
if !usable then
  tooOld
else
  {
    packages = rec {
      tego = mkTego pkgs;
      default = tego;
    };

    overlays.default = final: prev: { tego = mkTego final; };
  }
