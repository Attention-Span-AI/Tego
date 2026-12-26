<!-- SPDX-License-Identifier: AGPL-3.0-only -->

# ADR 0204: A published installer knows which release it belongs to

Status: **accepted 2026-12-25**, built (`scripts/install_test.sh`, `scripts/install_mac_test.sh`, the Pester tests of
`scripts/install.ps1`, `scripts/release_test.sh`, `examples/lima`).

## Context

With no `TEGO_VERSION` the installers asked GitHub for the latest release. GitHub never names a pre-release there, so
the install line of a release candidate installed the release before it, unless the line also set `TEGO_VERSION`. On a
Mac and on Windows the lookup was GitHub's API, which answers 60 requests an hour for one address: behind a shared
address the install stopped.

## Decision

1. In the repository the three installers have an empty own release: `own_release=''` in `scripts/install.sh`,
   `$TegoOwnRelease = ''` in `scripts/install.ps1`, the `own_release` parameter of `examples/lima/tego.yaml`. The
   release writes its tag into the published copies (`scripts/stamp-installers.sh`, goreleaser's before hook). Nothing
   else differs, and what is signed is what is published.
2. `TEGO_VERSION`, when set, is installed, as before.
3. Otherwise the installer looks up the latest release as before and installs the newer of it and its own release, by
   SemVer precedence.
4. When the lookup fails in any way, it installs its own release and says so in one line. Without an own release it
   stops as before.
5. A release the person did not name is still not installed over a newer Tego without the question of before, on
   Windows too (*added 2026-12-25*: the version in Tego's Linux counts there, and the one the installer noted when Linux
   cannot say). No is the default, `-Yes` and `TEGO_YES` do not answer it, and where nobody can answer the install
   stops. An own release that is not a release version stops the install; it never goes into an address. When the own
   release is gone from GitHub, the stop names the latest release, if known, and the newest installer: leaving
   `TEGO_VERSION` out would only pick the own release again.
6. The Mac setup, the Lima template and the Windows installer read the latest release from where the `releases/latest`
   page sends a browser, as the Linux install already did, and no longer from the API. `TEGO_API_URL` still names a
   JSON document instead. `TEGO_LATEST_URL` now works on Windows too.

## Why

A line without a version is one thing fewer to type, and it cannot install something older than the page it was copied
from. An old copy of the installer still installs today's release. The redirect needs no new tool and has no hourly
limit.

## Consequence

- The behaviour of a published installer differs from the repository's copy. A person who saved a copy and whose lookup
  fails gets that copy's release, and is told.
- The Linux lookup waits 30 seconds, not 300, when there is an own release to fall back on. `TEGO_MAX_TIME` still sets
  it.
- A release candidate's copy names its own address in the lines that say "run it again".
- Candidates published before this decision still need `TEGO_VERSION`.
- What is checked before anything is installed (checksums, publisher) is unchanged, and binds the tag chosen here.
