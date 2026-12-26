# Versioning and releases

## 1. Binary
- Semver `0.y.z` until 1.0. The first release is `v0.1.0`. `tego` and `tego-control` are built for linux on
  amd64 and arm64 (`.goreleaser.yaml`), with no build tag: the root tiers (cgroup and bpflsm) are not in this edition. PATCH = fixes; MINOR = features or a new supported record/contract version; a MAJOR
  bump is required to drop a ledger reader or a contract reader.
- `tego version` prints `tego`, `commit`, `date`, `go`, `contract_schema`, `record_v`, `record_readers`, `bpf_hash`,
  `parsers`, `control_sha256`, `guide`, one `key=value` per line and `--json`. `guide` is the name of the guide
  command this build has (`setup`); the installers read it to name the next command. It is the first line of every bug report and of
  `tego doctor`. `control_sha256` (*added 2026-10-24*, ADR 0100 (1b)) is the SHA-256 of the `tego-control` the build
  pinned, `none` for an unpinned build. `tego-control version` prints `tego-control`, `commit`, `date`, `go` and
  `sha256`, the hash of the image it runs; a matched pair prints the same version, commit and date, and that hash
  is the pin.
- Version source, the same for both binaries (`internal/buildinfo`): goreleaser's ldflags on tags
  (`-X github.com/attention-span-ai/tego/internal/buildinfo.version=...`, `commit`, `date`); otherwise `debug.ReadBuildInfo()` (`Main.Version` from the VCS tag,
  `+dirty` when modified; `dev` when none). `go.mod` declares `go 1.27` and `toolchain go1.27.5` (ADR 0029 step 1);
  CI, the fuzzers and the release build with exactly Go 1.27.5 (`GO_VERSION` in each workflow), the same patch
  release, so no job downloads another toolchain, pinned so that two builds of one commit are byte-identical (§5).
  A packager's older Go with the default `GOTOOLCHAIN=auto` downloads go1.27.5, and fails offline; with
  `GOTOOLCHAIN=local` it refuses the module. 1.26 was never tested: under 1.26.8 the tree built and vetted, but
  `compress/flate` wrote other bytes and httpstream's `TestGoldenEncodings` (gzip, deflate) failed, and the
  goroutine leak gate (internal/testutil) has no profile to read there and now fails rather than pass.

Library callers that need the CLI's decision model use `github.com/attention-span-ai/tego/pkg/policy/evaluate`.
That experimental bridge tracks the selected Tego module version; pin it with the binary being modeled.
It also links the core for the deprecated `pkg/spec/agent` evaluation methods. Loading and compiling a
contract alone does not link the core, and external modules cannot import `internal/policy/decide`.

## 2. Run record (`spec/record/v1`)

- `v: 1` is frozen at M0 as the field list in `spec/record/v1/README.md`; the M0 fixture ledger is the contract for
  every view.
- Within v1 only optional fields may be added; readers ignore unknown fields; `tego events --json` prints stored line
  bytes verbatim (the hash chain requires it).
- Removing or re-meaning a field bumps `v` and creates `spec/record/v<N>/` with its own README and fixtures. The
  binary keeps a reader for every `v` it has ever shipped; dropping one is a MAJOR bump. There is no migration or
  rewrite command: rewriting would change every `id` and break the `chain.log` anchor.
- A narrowing of what an optional field says, where every value written under the new meaning is still true under the old,
  takes a new record revision (the next free number) and not a new `v` (2026-11-27, revision 42: `exec.decision_lost` names the
  attempt's losses where 41 named the run's; 2026-12-10, revision 43 adds optional fields only: `ask_id` on an action line, `ask.covers_create`, `run_start.resolvers`, `run_start.exec_path`, `run_start.exec_bound`, `run_start.exec_bound_elsewhere`, `run_start.core_tools_protected_hardlinks`, `run_start.root_only_places[].owner_uid`, `net.bound` and `fs.absent`). A build keeps reading the older revision with its older meaning and says so
  where it words the figure; an older build that holds a table of revisions refuses the new one as unsupported.
- CI runs every view in `internal/check` against every readable `spec/record/v<N>/fixtures/`.
- `run_start` records `tego_version`, `commit`, `contract_hash`, `bpf_hash`, `tier`, `kernel`, `parsers`; a live run
  keeps writing with the binary that started it, and a newer `status`/`drift` reads it.
- Exception, before any release (2026-10-24): when the product took its name, ADR 0060 renamed `run_start`'s
  product-version key to `tego_version` with no `v` or `record_minor` move. Nothing had shipped, the chain hashes
  no key names, and readers ignore unknown fields, so every earlier ledger still decodes and verifies (its version
  reads empty). No later rename or re-meaning of a field may use this exception.

A local approval profile is an explicit exception to the default minor stamp
(ADR 0154, 2026-11-12). `record.Minor` and personal launch/adoption remain 31.
Only a qualified run with the fixed system root-only floor writes
`MinorLocalRoles` 37. Revisions 32 to 35 remain declared fields and 36 remains
the team-principal reservation; this profile asserts none of them. The version
tests check both the contiguous default table and this named opt-in profile.
No historical line is rewritten.

## 3. Contract (`spec/agent/v0`)
- `version: 0` on the file. Unknown fields are errors from M0 (yaml.v3 `KnownFields(true)`): a misspelt `write:` must
  never pass silently.
- Releases before `v0.2.0` (v0.1.0 to v0.1.3) could change the v0 field set without notice. From `v0.2.0` fields are
  only added; a removed or re-meant field is `version: 1`, `compile` warns on the old field for one MINOR release, and
  `compile --upgrade` rewrites the file and prints the diff.

## 5. Releases
- Two Linux binaries per target (*added 2026-10-24*, ADR 0100 (1a)): `tego` and `tego-control`, raw, side by side. The
  tego build's pre hook (`scripts/control-pin.sh`) builds tego-control with the tego-control build's own flags and
  links its SHA-256 into tego (`internal/handoff.controlSHA256`); release.yml fails the draft unless each tego pins
  the tego-control it ships (`scripts/check-control-pin.sh --static`), its `reproduce` job rebuilds and compares
  both binaries, and CI's `reproducible` job runs the same check. `make build` writes the pair the same way.
- No shipped binary is a test build: release.yml fails the draft when `go version -m` shows the `tegotesthooks` tag
  in a binary goreleaser built (`scripts/check-release-tags.sh`), and CI's `reproducible` job runs the same check on
  a full snapshot. A command-line `-tags` replaces one in `GOFLAGS`, and tego-control and the Windows build pass none.
- `.goreleaser.yaml`: `CGO_ENABLED=0`, `-trimpath`, `-buildmode=exe` (static and not PIE, a
  release choice for portability), `tego` and `tego-control` for `linux` only, `amd64` and
  `arm64`, sha256 checksums, raw binaries, one SPDX SBOM per binary. `make release` stays the snapshot build (no SBOM, nothing
  signed or published); `.github/workflows/release.yml` runs on `v*` tags only.
- Every release also includes `tego_<version>_licenses.tar.gz`, covered by those checksums and the release
  attestation. It contains `LICENSE`, `NOTICE`, `LICENSES/`, and `THIRD_PARTY_NOTICES.txt`. Distribute it with
  the raw executable. CI checks that linked module versions have notices; the release workflow checks
  that the archive contains the texts and is covered by its checksums before signing and publishing.
  (Amended 2026-10-05: `scripts/check-licenses.sh` also requires every LICENSE, LICENCE, COPYING or NOTICE file on
  a linked package's directory chain, up to its module's root, in `THIRD_PARTY_NOTICES.txt`, whitespace aside, so
  a sub-package's own licence such as `klauspost/compress`'s `zstd/internal/xxhash` MIT notice is not missed; an
  empty module listing fails; `scripts/check-licenses_test.sh` holds it to both.)
  (Amended 2026-11-02, GAPS B12: `tego` and `tego-control` embed the same files, `LICENSE`, `NOTICE`,
  `THIRD_PARTY_NOTICES.txt` and `LICENSES/*.txt`, from the module root's `notices.go`, and `tego licenses` and
  `tego-control licenses` print them; `scripts/check-licenses.sh` requires the embedded set to be exactly the licence
  files it holds the archive to.)
- `release.yml` has goreleaser create the release as a draft, fails it on a reachable vulnerability in the built
  binaries (`govulncheck -mode=binary`, in the read-only `reproduce` job, on the byte-identical rebuild), signs the checksums file with cosign keylessly (the certificate names
  `release.yml` at that tag; the bundle is published as `<checksums>.sigstore.json`), attests every checksummed
  file's build provenance (`actions/attest-build-provenance`), and only then publishes. Its `reproduce` job builds
  the tag again on a fresh runner and compares with the published checksums, and CI's `reproducible` job builds
  every commit twice, at two paths with two build caches, and requires identical bytes of `tego` and `tego-control`
  for linux/amd64, the runner's target: the build embeds the
  commit's own date, `-trimpath` and `CGO_ENABLED=0` remove paths and cgo, and the pinned toolchain (§1) removes
  the compiler. Attestations need the repository public or on GitHub Enterprise Cloud.
- The release body comes from `scripts/release.sh notes "$TAG"`, passed as `--release-notes`. Keep GoReleaser's
  `changelog.disable: false`: disabling the pipe also ignores the supplied file, rather than just disabling
  commit-log generation (the cause of the first public release's empty body). A supplied file already bypasses
  generation. The release job rejects blank notes, checks the draft body against the tagged section, and uploads
  that section as a same-run artifact. Immediately before publication, the publisher requires draft status and a
  body matching that artifact; it builds the final notes from the artifact plus the image digest. It reads back the
  full body and public status even if the edit command fails, since the update may already have applied remotely.
  An edit error, body mismatch, unexpected state or failed read triggers an attempt to restore draft status and
  fails the job. A failed restore remains an API failure for the maintainer to inspect; a green job requires a
  successful edit and verified public status and notes.
- Every tag also publishes `ghcr.io/attention-span-ai/tego` for `linux/amd64` and `linux/arm64`, built with
  `examples/container/Dockerfile` from the same tagged commit after `gate`, `release` and `reproduce` succeed.
  The version tag drops the leading `v` (`v0.1.0` becomes `0.1.0`); stable releases also update `0.1` and `latest`.
  Prereleases such as `0.1.0-rc.1` update only their full version tag. The image job checks each binary hash against
  the release job's checksums and each control pin,
  then copies the release's original `tego` and `tego-control` into the image using the Dockerfile's `verified`
  stage. This avoids a second compiler invocation with potentially different VCS metadata. Local image builds
  still compile from source by default. The binary reproducibility checks above are unchanged; the complete image
  is **not claimed reproducible**, since Debian package repositories and image layer metadata can change.
  OCI labels and index annotations record source, revision, version, the licence (AGPL-3.0-only) and description. The image's index
  digest is signed keylessly by `release.yml@refs/tags/<tag>` with issuer `https://token.actions.githubusercontent.com`,
  and has build provenance in GitHub and GHCR. The digest is in the signing job summary and the release notes; use it
  to pin pulls. A dedicated `sign` job alone holds `id-token: write` and `attestations: write`. It downloads all
  checksummed release assets and the image digest, verifies every file hash and the control pins without executing
  them, then fetches and hashes the GHCR index and checks its platforms and tagged-source annotations. It signs
  the checksums and image and attests both. It runs no checkout, project code, builds or build hooks. Only `container`
  (image push) and `sign` (image signature/provenance push) hold `packages: write`; neither has `contents: write`.
  `release` can create the draft and `publish` can upload the signature bundle and publish it, but neither can request
  an OIDC token. Moving signing between jobs does not change the certificate identity: [Fulcio uses the workflow](https://docs.sigstore.dev/certificate_authority/oidc-in-fulcio/#github-1)
  file at the tag, never the job name. `install.sh`, cosign and gh still verify that exact workflow ref and issuer.
  The exported `examples/container/release_workflow_test.go` checks the graph, permissions, action pins, checkout,
  artifact verification, digest and installer identity; CI's `scripts-and-workflows` and the unit/private gates run it.
  The release job hands `sign` those assets through `scripts/stage-release-assets.py`. GoReleaser leaves several
  outside `dist/`'s top level: a raw binary is published as `tego_<version>_linux_amd64` while its bytes stay in its
  build directory, and `checksum.extra_files` are hashed where they are in the checkout. The script finds each name
  the checksums file lists in GoReleaser's `dist/artifacts.json` or among the files those globs in `.goreleaser.yaml`
  match, so a new extra file needs no second list. It refuses a missing, doubled or outside-the-checkout file, a glob
  that matches nothing or that it cannot read as GoReleaser does, and an extra file the checksums file does not list,
  and it checks every byte it copies against the checksums file. `TestReleaseAssetStaging` covers those refusals and
  this checkout's own extra files; CI's `reproducible` job runs the release job's staging step on a full snapshot.
- `install.sh` is a release asset, and is in the checksums file (`checksum.extra_files` in
  `.goreleaser.yaml`), so the signature and the attestations cover it. That helps someone who downloads, verifies and
  only then runs it (docs/INSTALL.md). It does nothing for a script piped into `sh`, which runs before anything can
  check it (docs/GAPS.md B11). The published copy is the tag's own file with one line stamped (below); `reproduce`
  compares the binaries and not it.
- A published installer belongs to its release (*added 2026-12-25*, ADR 0204). In the repository `install.sh`,
  `install.ps1` and the Lima template have an empty own release; goreleaser's before hook
  (`scripts/stamp-installers.sh`) writes the tag into the copies it publishes, checksums and signs, and nothing else
  differs (`scripts/release_test.sh`). With no `TEGO_VERSION` a published copy installs the newer of its own release
  and the latest one, and its own when the latest cannot be learned. So the install line of a release candidate is one
  line with nothing in front of `sh`:
  `curl -fsSL https://github.com/Attention-Span-AI/Tego/releases/download/<tag>/install.sh | sh`
  (on Windows, `irm https://github.com/Attention-Span-AI/Tego/releases/download/<tag>/install.ps1 | iex`). Candidates
  published before this need `TEGO_VERSION` in front, as their pages say.
- `scripts/install.sh` downloads one tag (`TEGO_VERSION=v0.y.z` to pin), checks who published it when it can
  (`TEGO_VERIFY`: cosign against the signature bundle, or `gh attestation verify` against the provenance; with
  neither on the machine it says that the checksum alone proves integrity, not authenticity), verifies the
  checksum, writes next to the target and installs by `mv` (rename is atomic and leaves live supervisors on their
  old inode; overwriting in place fails with `ETXTBSY` while a run is live). Both verifiers are held to the
  requested tag, not only to the workflow: cosign to the certificate identity `release.yml@refs/tags/<tag>`, gh to
  that identity (`--cert-identity`) and to `--source-ref refs/tags/<tag>`. Without the tag, whoever can replace
  release assets could serve an older release's genuine binary as the newer one, and in gh mode, where the
  checksums file is not itself signature-checked, the attestation's tag is the only check of the version. A
  verifier that is present and fails, or a signature bundle the server says is not there, stops the install
  (exit 9) and prints the verifier's own output; a bundle that could not be fetched is a download failure (exit
  6). Neither falls back to the checksum. *Added 2026-10-25* (ADR 0100 (1b)): when the
  checksums file lists `tego-control_<version>_<os>_<arch>`, install.sh downloads it too, holds it to its checksum
  (and in gh mode to its own attestation), refuses a pair whose tego `version` names another `control_sha256` (exit 7:
  every handed-off command would be `[control-mismatch]`), installs it mode 755 beside tego by the same
  write-beside-then-`mv`, tego-control first, and does not run it (it refuses euid 0, and an install under sudo is
  one); a release that lists none installs tego alone and says that `tego serve` and every command `tego help` marks `(tego-control)` need it, and a pinned tego
  whose release lists none is an incomplete release (exit 7). Condition (amended 2026-11-01): `install.sh` installs the
  executable only and prints where the release's `tego_<version>_licenses.tar.gz` is. The
  installed binaries carry the same files themselves and print them with `licenses` (amended 2026-11-02, above).
- Dependencies: `.github/dependabot.yml` proposes Go module and GitHub Actions updates weekly; every action is
  pinned by commit SHA, and CI runs `govulncheck` on every push.
- A release requires kill tests 1, 2 and 5 to 6 green at tier landlock, kill test 7 (docs/FEATURES.md) run by hand on one
  kernel, and the packet capture of kill test 8 (docs/OPERATIONS.md) run by hand once before beta. "No kill test regressed across two releases" means two consecutive `v0.y` tags.
- `docs/CHANGELOG.md`, one section per tag: Added / Changed / Removed / Record `v` / Contract schema / Kernel minimums.
- A release's own words (*added 2026-12-25*): the text of its page on GitHub and of its tag is `docs/releases/vX.Y.Z.md` where there is
  one, else its changelog section. A release with a long section gets such a page: what a person reads in a few minutes, with links to the
  section, ending in the same three lines. GitHub takes 125,000 bytes there; `release.sh` refuses more before it tags.
- Built-in presets (*added 2026-10-25*, ADR 0068 D3): every preset revision a tag carries is released and frozen
  from that tag on, so `pkg/spec/presets`' `released` table must list each with the sha256 of its bytes before the
  tag is cut. `make preset-freeze VERSION=vX.Y.Z` fails while one is missing and prints the line to add;
  `scripts/release.sh tag` runs it before the gate, and `release.yml` runs it again before it builds, for a tag
  pushed by hand. From then on `TestReleasedRevisionsAreFrozen` fails if a listed revision's bytes change.

## 6. Licence (ADR 0184, ADR 0012)
AGPL-3.0-only for everything.
Releases up to and including v0.2.0-rc.7 were published under Apache-2.0, and copies of them keep that licence (ADR 0184).
SPDX header on every source file, checked in CI (the old `Apache-2.0` header on a file of ours fails the check); DCO sign-off.

## 7. Release runbook
`scripts/release.sh` (scripts/README.md: plain POSIX sh, reviewed like code) automates the mechanical, safe half
of this; retraction is deliberately not automated (§7.4).

### 7.1 What must be green before tagging
- `scripts/release.sh check`, which is `make lint` (the Makefile's `lint` target lists its steps: format, the four
  vets, spdx, both golangci-lint runs, skiplists, exits, rulecheck), `make vuln`, `make test` and `make integration`
  — the local half of the gate CI runs. CI alone adds the race detector, the arm64 job, the reproducible build and `bench-gate`, so the commit being tagged must also be
  green there.
- §5's kill tests green, kill test 7 by hand on one kernel, the packet capture of kill
  test 8 by hand once before beta; "no kill test regressed across two releases" means two consecutive `v0.y` tags, so check the previous
  tag's results, not just this run's.
- `docs/CHANGELOG.md` has a `## vX.Y.Z` (or `## vX.Y.Z - date`) section for the exact version being tagged — not still folded into
  `## Unreleased` — ending in its Record `v` / Contract schema / Kernel minimums lines (§5). `release.sh tag`
  refuses to run without one. The release notes (§5: `docs/releases/vX.Y.Z.md`, else this section) become the annotated tag's message.
- For a stable tag, the public README's release badge names it. The badge is fixed text, so it does not move by
  itself; the maintainers' export tests fail once the changelog has a newer `## vX.Y.Z` section than the badge names.
- Every built-in preset revision listed in `pkg/spec/presets`' `released` with its sha256 (§5, `make preset-freeze
  VERSION=vX.Y.Z`, which `release.sh tag` runs first and prints the lines to add).
- A clean working tree, on `main`, at the commit that passed CI. `release.sh push` refuses another branch, a
  lightweight tag and a tag off main's history, and pushes the tag only once `gh` shows a successful `ci` run for its
  commit (main goes first; rerun `push` when ci is green); `release.yml`'s `gate` job refuses, for a tag pushed by hand, the
  same and a commit with no successful `ci` run.
  Both refuse first a tag not named `vX.Y.Z` or `vX.Y.Z-pre` (`pre` of letters, digits, `.` and `-`), since git lets a tag
  name hold shell syntax; the Makefile and the workflow pass the name as data whatever it holds. Both also refuse a stable
  version lower than the newest one: a release becomes the latest one when it is published, whatever its number, and the
  install line and the image's `latest` would then give everybody the older version.

- The repository the release is built in is the one `scripts/install.sh` names (`repo_owner`/`repo_name`, today
  `Attention-Span-AI/Tego`): `release.yml` runs `scripts/check-installer-repo.sh` first and stops otherwise, since the
  installer would refuse a release signed by another repository's workflow. A fork or a renamed repository sets
  those two values first; until it does, every install and every release fails closed, rather than trust a namespace
  someone else may hold.

### 7.2 How the tag is made
1. `scripts/release.sh tag vX.Y.Z` — checks the above, runs the gate, and creates an **annotated** tag (`git
   tag -a`, not lightweight: goreleaser and `git describe` both need the tag object's own date and message) on the commit
   the gate ran on; it tags nothing when the checkout changed meanwhile.
2. `scripts/release.sh push vX.Y.Z` — pushes `main`, then the tag once ci is green for it, to `origin`. The tag push is the trigger: a
   `v*` tag on `origin` is what `.github/workflows/release.yml` builds and publishes from (§5).
3. `release.yml` takes it from there: a draft release described by the tag's CHANGELOG section (`release.sh notes`),
   `reproduce` rebuilding, comparing and scanning the binaries, then `container` building and pushing the two-platform
   image. The isolated `sign` job verifies the downloaded release assets and pushed index before signing and attesting
   them. `publish` uploads the checksum signature bundle, appends the verified digest to the notes and makes the draft
   public only after all four jobs succeed. A failed workflow
   leaves the binary release a draft. A push necessarily precedes image signing: a later failure can leave an
   unsigned image or updated aliases in GHCR. Verify by digest before running it. Re-running the unchanged tag
   replaces the draft (`replace_existing_draft`) and retries the image publication; the image digest may change.
4. **Once, after the first GHCR push:** an organization/package admin opens the `tego` package's settings and changes
   visibility to public. New packages start private even when the linked source repository is public. The documented
   [Packages REST API](https://docs.github.com/en/rest/packages/packages) has no visibility-update endpoint, so this
   workflow does not try to do it with `GITHUB_TOKEN` or add a secret. See GitHub's
   [package visibility instructions](https://docs.github.com/en/packages/learn-github-packages/configuring-a-packages-access-control-and-visibility).
   Confirm an anonymous `docker pull ghcr.io/attention-span-ai/tego:<version>` works afterward.

### 7.3 What the schema version does at a release
Record `v` (`spec/record/v1`, currently `1`) and the contract's `version:` field (`spec/agent/v0`, currently
`0`) are their own axes, not the binary's semver (§1–§3); tagging `vX.Y.Z` does not itself change either. What
a release *does* is pin, in `docs/CHANGELOG.md`'s Record `v` / Contract schema lines, which schema versions that
specific binary speaks, so a reader (or `tego doctor`) can tell compatibility from the tag alone. If either
value actually moved since the last tag, §1's MINOR/MAJOR rule decides the version bump — a new reader is
MINOR, dropping one is MAJOR — the changelog entry does not decide it on its own.

### 7.4 Undoing a bad release
`scripts/release.sh undo vX.Y.Z` prints these steps; it does not run them, because retracting a release is a
judgment call each time, not a default-safe operation:
1. Delete the GitHub release and its tag (`gh release delete vX.Y.Z --cleanup-tag`, or the same by hand in the
   web UI).
2. **Never push a fixed commit under the same tag.** The Go module proxy caches a tag's content immutably the
   first time anyone fetches it; a second push under `vX.Y.Z` then serves different bytes to different callers
   forever depending on whether they hit that cache — a correctness bug, not a formality. Cut the next patch
   tag with the fix instead.
3. Mark the section in `docs/CHANGELOG.md` `### Yanked` (Keep a Changelog's own term) naming the replacement
   tag, rather than deleting it — the changelog stays an honest record of what was actually published.
4. GHCR is separate from the GitHub release: deleting the release/tag does not remove its image. Review the package
   versions and move the stable aliases to a verified replacement, or remove the affected image version by hand.
   Record the yanked digest in the changelog; signatures and provenance describe what was built, not whether it is
   still recommended.
5. If anyone may have already fetched `vX.Y.Z`, deleting the release does not reach them; the fix ships as a
   new tag with its own note pointing back at this one.
