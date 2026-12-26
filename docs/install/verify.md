# Check the publisher, check the installer, or build from source

[The install guide](../INSTALL.md) has the short steps.

- [Check the publisher](#check-the-publisher)
- [Check the publisher (Windows)](#check-the-publisher-windows)
- [Check the installer first](#check-the-installer-first)
- [Licence notices](#licence-notices)
- [Build from source](#build-from-source)

## Check the publisher

The installer always checks every file it downloads against the release's checksums. That shows the files are the ones the
release lists; it does not show who published the release. When the installer finds `cosign`, or a `gh` that is logged in,
it checks who published the release too, and says `The release's signature is verified`. The two are different checks: cosign verifies the checksums file's signature; gh verifies each asset's build provenance attestation. Without either, the screen ends with
`Optional extra check of who published it`, which points here. To do the check, install
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/) (or log `gh` in with `gh auth login`) and run the line again, or
put `TEGO_VERIFY=cosign` (or `gh`) in front of `sh` to require it; the installer then stops with exit status 9 if the check
fails. `TEGO_VERIFY=sha256` says you want the checksums alone and silences the closing line. To check the installer script
itself before it runs: [Check the installer first](#check-the-installer-first).

## Check the publisher (Windows)

The installer always checks every file it downloads against the release's checksums. That shows the files are the ones
the release lists; it does not show who published the release. To check who did, install
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/), then run the line with `TEGO_VERIFY` set:

```powershell
$env:TEGO_VERIFY='cosign'; irm https://github.com/Attention-Span-AI/Tego/releases/latest/download/install.ps1 | iex
```

The installer then checks the signature on the checksums file against the release workflow of this repository, and stops
(exit status 9) if it does not match. It says "The publisher's signature on the release is valid" when it does. This path is
tested with a stand-in for cosign; it has not been run with the real cosign on Windows. The Linux commands that check a
release by hand are under [Check the installer first](#check-the-installer-first).

## Check the installer first

The installer is a release asset, listed in the release's checksums file. That file is signed, so you can check the
script before it runs:

```sh
tag=v0.2.0
sums=tego_${tag#v}_checksums.txt
base=https://github.com/Attention-Span-AI/Tego/releases/download/$tag
curl -fsSL -O "$base/install.sh" -O "$base/$sums" -O "$base/$sums.sigstore.json"
cosign verify-blob --bundle "$sums.sigstore.json" \
  --certificate-identity "https://github.com/Attention-Span-AI/Tego/.github/workflows/release.yml@refs/tags/$tag" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com "$sums"
grep '  install\.sh$' "$sums" | sha256sum -c -
TEGO_VERSION=$tag sh install.sh
```

If `cosign` fails, or `sha256sum` does not print `install.sh: OK`, do not run the script. The macOS
template `tego.yaml` is checked the same way: download it from `$base` and give its name to the `grep`.

Set `tag` to the release you install (the releases page names the latest). The identity names that tag, because the
release workflow signs as itself, run for that tag.

This shows that the script is the one the release workflow published at that tag. It protects you only if you check before
you run:

- Piping a script into `sh` skips it. Nothing can read a checksum before a piped script runs, so someone who replaces the
  asset replaces the checks inside it too.
- It says who built the file, not that the tagged code is good. Anyone who can push a `v*` tag can run the release workflow.

When you pass a release binary on, keep `tego_<version>_licenses.tar.gz` with it: it holds the licence texts and the
third-party notices that `NOTICE` refers to. `install.sh` prints where that archive is. The `tego` and `tego-control` binaries carry the same texts, and `tego licenses` and
`tego-control licenses` print them.

## Licence notices

Keep `tego_<version>_licenses.tar.gz` with a release you pass on; [Check the installer first](#check-the-installer-first)
says more. Its address is `https://github.com/Attention-Span-AI/Tego/releases/download/<tag>/tego_<version>_licenses.tar.gz`,
and `tego licenses` prints the same texts. The installer prints that address in verbose mode.

## Build from source

```sh
git clone https://github.com/Attention-Span-AI/Tego
cd Tego
make build
mkdir -p ~/.local/bin
install -m 0755 bin/tego bin/tego-control ~/.local/bin/
export PATH="$HOME/.local/bin:$PATH"
```

`make build` writes `bin/tego-control` first, then `bin/tego` with the SHA-256 of `tego-control` built into it, and checks
the pair. Use `make build`. A plain `go build ./cmd/tego` makes a `tego` that has no pin for `tego-control`:
`tego serve` refuses with `[control-not-installed]`, or with `[control-unpinned]` once a `tego-control` sits beside it.

**Keep the two binaries in one directory.** `tego serve` (the dashboard) hands off to the `tego-control` next to it,
never one found on `PATH`. It runs only a regular file owned by you or root, not writable by group or others, whose hash
is the pin. If you move one binary, move both. If you rebuild one, rebuild both.

The `export` is for this shell. Ubuntu's `~/.profile` adds `~/.local/bin` to `PATH` at your next login, once the folder
exists. Elsewhere, add that line to your shell's profile. Then check:

```sh
tego version
```

```text
tego=v0.0.0-<commit date>-<commit, 12 digits>
commit=<commit, 40 digits>
date=<commit date>
go=go1.27.5
contract_schema=0
record_v=1
record_readers=1
bpf_hash=none
parsers=anthropic
control_sha256=<hash of your tego-control>
guide=setup
```

A value in angle brackets is your own build's. A build from a checkout with no release tag names its commit, as here; a
release prints its tag, such as `tego=v0.1.2`. The `control_sha256=` line is the hash built into `tego`, and
`tego-control version` prints the same hash as `sha256`.
