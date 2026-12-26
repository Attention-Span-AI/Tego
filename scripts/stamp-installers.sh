#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
#
# Writes the copies of the installers that a release publishes: scripts/install.sh, scripts/install.ps1 and
# examples/lima/tego.yaml, each with TAG as the release it belongs to, and nothing else changed. .goreleaser.yaml runs it
# before the build, and publishes, checksums and signs these copies. A published installer then installs at least its own
# release, so a release candidate's install line needs no TEGO_VERSION.
#
#   scripts/stamp-installers.sh TAG OUT
set -eu

[ "$#" = 2 ] || { echo "usage: $0 TAG OUT" >&2; exit 2; }
tag=$1
out=$2
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)

# The tag goes into the published files and into addresses: exactly v, three numbers and an optional pre-release part. The
# case refuses a newline, which grep would read as two lines.
shaped() {
	case "$1" in *[!0-9A-Za-z.-]*) return 1 ;; esac
	printf '%s\n' "$1" | LC_ALL=C grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z][0-9A-Za-z.-]*)?$'
}
shaped "$tag" || { echo "stamp-installers: $tag is not a release tag like v0.2.0 or v0.2.0-rc.1" >&2; exit 2; }

mkdir -p "$out"
# stamp SOURCE EMPTY WRITTEN: OUT gets a copy of SOURCE with its one line EMPTY written as WRITTEN.
stamp() {
	[ "$(grep -cxF -- "$2" "$root/$1" || :)" = 1 ] || { echo "stamp-installers: $1 does not have exactly one line $2" >&2; exit 1; }
	STAMP_EMPTY=$2 STAMP_WRITTEN=$3 awk '$0 == ENVIRON["STAMP_EMPTY"] { print ENVIRON["STAMP_WRITTEN"]; next } { print }' \
		"$root/$1" >"$out/${1##*/}"
}
stamp scripts/install.sh "own_release=''" "own_release='$tag'"
# shellcheck disable=SC2016 # PowerShell's variable, not the shell's
stamp scripts/install.ps1 '$TegoOwnRelease = '"''" '$TegoOwnRelease = '"'$tag'"
stamp examples/lima/tego.yaml '  own_release: ""' "  own_release: \"$tag\""
