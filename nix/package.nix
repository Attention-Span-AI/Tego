# SPDX-License-Identifier: AGPL-3.0-only
#
# The two Tego programs, built from source by the rules a release is built by (.goreleaser.yaml, scripts/control-pin.sh,
# `make build`), into one $out/bin:
#
#   1. tego-control is built first: CGO off, -buildmode=exe, -trimpath, "-s -w" and the three buildinfo values.
#   2. Its SHA-256 is taken from those exact bytes.
#   3. tego is built with that hash linked in (internal/handoff.controlSHA256). `tego` hands off to
#      the file beside it whose SHA-256 is that hash and to nothing else, so a byte changed after step 1 turns every
#      handed-off command ([control-mismatch]) into a refusal.
#   4. Both files are installed as built, and every later step that rewrites a file is off: strip, patchelf and the
#      rest of the fixup phase (dontStrip, dontPatchELF, dontFixup). The install check then proves the pin holds.
#
# The module path is read from go.mod by the caller (flake.nix), not typed here, so the same files build the public cut
# of the repository, whose module path differs.
{
  lib,
  buildGoModule,
  fetchurl,
  go_1_27,
  src,
  # The module path from go.mod, for the -X names.
  modulePath,
  # go.mod's `toolchain` (or `go`) line: no older Go builds these programs.
  goModToolchain,
  # What `tego version` prints. Not the release tag unless the caller says so (see flake.nix).
  version,
  commit,
  # RFC 3339 UTC, as goreleaser's {{ .CommitDate }}.
  date,
  vendorHash,
}:

let
  # A channel can be some weeks behind Go's patch releases, and those repair security faults. Then nixpkgs' own recipe builds
  # the Go that go.mod names from its source, once, which takes some minutes. The two lines move together with go.mod.
  goSource = {
    version = "1.27.5";
    hash = "sha256-cri6xmlmaxpycG8HA7q/iTbzFhg6/UzcR5rbKlmzR3k=";
  };
  go =
    if lib.versionAtLeast go_1_27.version goModToolchain then
      go_1_27
    else
      assert lib.assertMsg (goSource.version == goModToolchain)
        "tego needs Go ${goModToolchain} (go.mod), this nixpkgs has ${go_1_27.version}: pin a nixpkgs whose go_1_27 is new enough";
      go_1_27.overrideAttrs (_: {
        inherit (goSource) version;
        src = fetchurl {
          url = "https://go.dev/dl/go${goSource.version}.src.tar.gz";
          inherit (goSource) hash;
        };
      });
  # Both binaries take the same three values, so they print one version (internal/buildinfo).
  stamp = lib.concatStringsSep " " [
    "-X ${modulePath}/internal/buildinfo.version=${version}"
    "-X ${modulePath}/internal/buildinfo.commit=${commit}"
    "-X ${modulePath}/internal/buildinfo.date=${date}"
  ];
  buildGo = buildGoModule.override { inherit go; };
in
buildGo {
  pname = "tego";
  inherit version src vendorHash;

  # The hash covers the downloaded modules, which go.sum names, and not the vendor folder `go mod vendor` cuts from them:
  # that folder holds only the packages the tree imports, so a new import of a module already used would change the hash
  # while go.sum stays. Then vendorHash is stale exactly when go.sum changes, which nix/go.sum.sha256 and
  # `scripts/regen.sh --check` hold the tree to.
  proxyVendor = true;

  # Static, not PIE: the same release choice as .goreleaser.yaml (CGO_ENABLED=0 and -buildmode=exe on the command line).
  env.CGO_ENABLED = "0";

  # The unit suite expects an ordinary distribution's paths and a systemd user manager; the enforcement check
  # (checks.<system>.enforcement) is the test that fits this system.
  doCheck = false;

  # Nothing may rewrite the two files after they are built: the pin is the hash of tego-control's bytes.
  dontStrip = true;
  dontPatchELF = true;
  dontFixup = true;

  buildPhase = ''
    runHook preBuild
    mkdir -p build
    go build -p "$NIX_BUILD_CORES" -trimpath -buildmode=exe \
      -ldflags "-s -w ${stamp}" \
      -o build/tego-control ./cmd/tego-control
    chmod go-w build/tego-control
    pin=$(sha256sum build/tego-control | cut -d' ' -f1)
    echo "tego-control sha256 $pin"
    go build -p "$NIX_BUILD_CORES" -trimpath -buildmode=exe \
      -ldflags "-s -w ${stamp} -X ${modulePath}/internal/handoff.controlSHA256=$pin" \
      -o build/tego ./cmd/tego
    runHook postBuild
  '';

  installPhase = ''
    runHook preInstall
    install -Dm755 build/tego-control $out/bin/tego-control
    install -Dm755 build/tego $out/bin/tego
    runHook postInstall
  '';

  # The release's own check (`make build` runs it too): tego pins this tego-control, and both print the same version,
  # commit and date. It runs both programs as the build user (neither runs as root).
  doInstallCheck = true;
  installCheckPhase = ''
    runHook preInstallCheck
    bash scripts/check-control-pin.sh $out/bin/tego $out/bin/tego-control
    $out/bin/tego version
    runHook postInstallCheck
  '';

  meta = {
    description = "Rules for programs and AI agents, enforced by the Linux kernel, with a verifiable record of each run";
    homepage = "https://github.com/attention-span-ai/Tego";
    license = lib.licenses.agpl3Only;
    mainProgram = "tego";
    platforms = [
      "x86_64-linux"
      "aarch64-linux"
    ];
  };
}
