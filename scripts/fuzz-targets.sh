#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# fuzz-targets.sh [DIR]: the nightly fuzz job's matrix, as one line of JSON, [{"pkg":"./dir","name":"FuzzX"},...].
#
# Every `func Fuzz...` in a _test.go file under DIR (default: the checkout) is a target the job runs with
# `go test -run '^$' -fuzz ^NAME$ PKG` and no -tags. A file whose //go:build line needs a tag other than the platform
# ones would give that command no test file to fuzz: the row would be red or would pass having fuzzed nothing. Such a
# target is left out of the matrix and named on stderr with its tag, so the job's log says what it did not fuzz.
set -euo pipefail
root=${1:-$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)}
cd "$root"

# file_tags FILE: the identifiers of the first //go:build line that are not platform names, one per line.
file_tags() {
	local line
	line=$(grep -m1 -E '^//go:build ' "$1" || true)
	[ -n "$line" ] || return 0
	printf '%s\n' "${line#//go:build }" | tr -c 'A-Za-z0-9_\n' ' ' | tr ' ' '\n' |
		grep -v -x -E -e '' -e 'amd64|arm64|linux' || true
}

entries=()
while IFS=: read -r file _ name; do
	pkg=${file%/*}
	pkg=${pkg#./}
	tags=$(file_tags "$file" | paste -sd' ' -)
	if [ -n "$tags" ]; then
		echo "fuzz-targets: $name ($file) left out: it is built only under -tags $tags, which the fuzz job does not pass" >&2
		continue
	fi
	entries+=("{\"pkg\":\"./$pkg\",\"name\":\"$name\"}")
done < <(grep -rn --include='*_test.go' -E '^func Fuzz[A-Za-z0-9_]*\(' . |
	sed -E 's#^([^:]*):[0-9]+:func (Fuzz[A-Za-z0-9_]*)\(.*#\1:0:\2#' | sort -u)

if [ "${#entries[@]}" -eq 0 ]; then
	echo "no fuzz targets found; the discovery pattern has drifted from the code" >&2
	exit 1
fi
(
	IFS=,
	echo "[${entries[*]}]"
)
