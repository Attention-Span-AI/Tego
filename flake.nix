# SPDX-License-Identifier: AGPL-3.0-only
{
  description = "Tego: rules for programs and AI agents, enforced by the Linux kernel, with a verifiable record of each run";

  # nixos-unstable carries Go 1.27.5, the toolchain go.mod names and the release is built with; on 2026-12-25 nixos-26.11
  # did not yet. flake.lock pins the exact revision and `nix flake update` moves it. With a nixpkgs whose go_1_27 is older
  # than go.mod's, package.nix builds that Go first.
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      lib = nixpkgs.lib;

      # Built and run on x86_64-linux; aarch64-linux was built and checked under emulation only.
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = f: lib.genAttrs systems (system: f system nixpkgs.legacyPackages.${system});

      # go.mod is the one place the module path and the Go version are written, so the same Nix files build the public cut,
      # whose module path differs.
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

      # What the Go build sees: the module without what no Go package or test of it reads. `go mod vendor` loads every
      # package of the module, tests included, and the tests reach into test/ and embed files of docs/, so those stay;
      # the Rust twin, the website, the archive (its folders start with "_", which Go skips), the CI workflows and this
      # delivery do not, and a change to them does not rebuild the programs.
      src = lib.fileset.toSource {
        root = ./.;
        fileset = lib.fileset.difference ./. (
          lib.fileset.unions (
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
            ]
          )
        );
      };

      # `tego version` prints this. A release is stamped with its tag by goreleaser; here the tag is nix/version and the
      # commit follows, so a build of a later commit does not claim to be the tagged release. A tree that is not a git
      # checkout (a tarball, a path) has no commit: "none", the word buildinfo uses.
      shortRev = self.shortRev or self.dirtyShortRev or "none";
      version = "${lib.trim (builtins.readFile ./nix/version)}+nix.${shortRev}";
      commit = self.rev or self.dirtyRev or "none";
      ld = self.lastModifiedDate or "19700101000000";
      date = "${builtins.substring 0 4 ld}-${builtins.substring 4 2 ld}-${builtins.substring 6 2 ld}T${builtins.substring 8 2 ld}:${builtins.substring 10 2 ld}:${builtins.substring 12 2 ld}Z";

      mkTego =
        pkgs:
        pkgs.callPackage ./nix/package.nix {
          inherit
            src
            modulePath
            goModToolchain
            version
            commit
            date
            ;
          # Recompute after any change to go.mod or go.sum: put lib.fakeHash here, build once, copy the hash Nix prints.
          vendorHash = "sha256-uPNzYDAqXqHFs4FqwNeoEnVreGGEXCaXQ1XKY5KwKNk=";
        };
    in
    {
      packages = forAllSystems (
        system: pkgs: rec {
          tego = mkTego pkgs;
          default = tego;
        }
      );

      apps = forAllSystems (
        system: pkgs: rec {
          tego = {
            type = "app";
            program = "${self.packages.${system}.tego}/bin/tego";
            meta.description = "Run tego";
          };
          default = tego;
        }
      );

      overlays.default = final: prev: { tego = mkTego final; };

      nixosModules = rec {
        tego =
          { pkgs, lib, ... }:
          {
            imports = [ ./nix/module.nix ];
            programs.tego.package = lib.mkDefault self.packages.${pkgs.stdenv.hostPlatform.system}.tego;
          };
        default = tego;
      };

      homeManagerModules = rec {
        tego =
          { pkgs, lib, ... }:
          {
            imports = [ ./nix/hm-module.nix ];
            programs.tego.package = lib.mkDefault self.packages.${pkgs.stdenv.hostPlatform.system}.tego;
          };
        default = tego;
      };

      checks.x86_64-linux = {
        enforcement = import ./nix/test.nix {
          pkgs = nixpkgs.legacyPackages.x86_64-linux;
          nixosModule = self.nixosModules.default;
        };
      };

      formatter = forAllSystems (system: pkgs: pkgs.nixfmt);
    };
}
