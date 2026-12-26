#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Tests check-release-tags.sh on stand-in binaries: an empty Go program built with and without the tegotesthooks tag,
# on the command line and through GOFLAGS, for linux and windows. The binaries are read by `go version -m`, never run.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
check=$here/check-release-tags.sh
go=${GO:-go}
dir=$(mktemp -d "${TMPDIR:-/tmp}/check-release-tags.XXXXXX")
trap 'rm -rf "$dir"' EXIT
mkdir "$dir/src"
printf 'module standin\n\ngo 1.22\n' >"$dir/src/go.mod"
printf 'package main\n\nfunc main() {}\n' >"$dir/src/main.go"
gocache=$("$go" env GOCACHE 2>/dev/null || true)
if [ -z "$gocache" ] || [ "$gocache" = off ]; then
	export GOCACHE=$dir/gocache
fi
build() { # build <name> <GOOS> <GOFLAGS> [go build flags...]
	local name=$1 goos=$2 goflags=$3
	shift 3
	(cd "$dir/src" && env GOFLAGS="$goflags" GOOS="$goos" GOARCH=amd64 GOTOOLCHAIN=local GOWORK=off CGO_ENABLED=0 \
		"$go" build -trimpath "$@" -o "$dir/$name" .)
}
build plain linux ""
build bpf linux "" -tags tegobpf
build hooks linux "" -tags tegobpf,tegotesthooks
build envhooks linux -tags=tegotesthooks
build replaced linux -tags=tegotesthooks -tags tegobpf
build alike linux "" -tags notegotesthooks,tegotesthooksx
build winhooks.exe windows -tags=tegotesthooks
build win.exe windows ""
printf '#!/bin/sh\nexit 0\n' >"$dir/script"
fails=0
want() { # want <exit> <description> <args...>
	local code=$1 what=$2
	shift 2
	local got=0
	"$check" "$@" >"$dir/out" 2>&1 || got=$?
	if [ "$got" -ne "$code" ]; then
		echo "FAIL: $what: exit $got, want $code: $(cat "$dir/out")"
		fails=$((fails + 1))
	else
		echo "ok: $what"
	fi
}
want 0 "no tags" "$dir/plain"
want 0 "-tags tegobpf" "$dir/bpf"
want 1 "-tags tegobpf,tegotesthooks" "$dir/hooks"
want 1 "tegotesthooks through GOFLAGS" "$dir/envhooks"
want 0 "a command-line -tags replaces GOFLAGS's" "$dir/replaced"
want 0 "tags that only look like it" "$dir/alike"
want 1 "a windows build with tegotesthooks through GOFLAGS" "$dir/winhooks.exe"
want 0 "a windows build" "$dir/win.exe"
want 1 "one tagged binary among clean ones" "$dir/plain" "$dir/envhooks" "$dir/bpf"
want 1 "a file that is no Go binary" "$dir/script"
want 1 "a missing file" "$dir/none"
want 2 "no arguments"
[ "$fails" -eq 0 ] || exit 1
echo "check-release-tags_test: all passed"
