#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# vet-platforms_test.sh: scripts/vet-platforms.sh in a throwaway repository with a stand-in for go: it vets and builds
# for both systems and both architectures, fails when a package gains a Windows or macOS file that no list in the
# script classes, and fails when go does.
set -euo pipefail
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/tego-vet-platforms-test.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE
fail=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1" >&2; fail=1; }

repo="$tmp/repo"
mkdir -p "$repo/scripts" "$repo/cmd/tego-windows" "$tmp/bin"
cp "$here/vet-platforms.sh" "$repo/scripts/"
printf 'package main\n' >"$repo/cmd/tego-windows/main_windows.go"
cat >"$tmp/bin/go" <<'EOF'
#!/bin/sh
echo "go $GOOS/$GOARCH $*" >>"$CALLS"
[ "${FAIL_GO:-}" != 1 ]
EOF
chmod +x "$tmp/bin/go"
git -C "$repo" init -q
git -C "$repo" add -A

run() { CALLS="$tmp/calls" GO="$tmp/bin/go" "$@" bash "$repo/scripts/vet-platforms.sh" >"$tmp/out" 2>&1; }

: >"$tmp/calls"
if run env; then ok "a tree whose Windows file is in a list passes"; else bad "clean tree failed: $(cat "$tmp/out")"; fi
for want in "windows/amd64 vet" "windows/arm64 vet" "darwin/amd64 vet" "darwin/arm64 vet" "windows/amd64 build" "windows/arm64 build"; do
	if grep -q "^go $want" "$tmp/calls"; then ok "go $want ran"; else bad "go $want did not run"; fi
done
if grep -q 'ok (' "$tmp/out"; then ok "each target prints its time"; else bad "no time printed: $(cat "$tmp/out")"; fi

mkdir -p "$repo/internal/newplat"
printf 'package newplat\n' >"$repo/internal/newplat/x_windows.go"
git -C "$repo" add -A
if run env; then
	bad "a new package with a Windows file passed unclassed"
elif grep -q 'internal/newplat has a file for windows' "$tmp/out"; then
	ok "a new package with a Windows file fails and is named"
else
	bad "failed without naming the package: $(cat "$tmp/out")"
fi
git -C "$repo" rm -q -f --cached internal/newplat/x_windows.go
printf '//go:build darwin\n\npackage newplat\n' >"$repo/internal/newplat/y.go"
git -C "$repo" add -A
if run env; then bad "a new package with a darwin build tag passed unclassed"; else ok "a package with a darwin build tag fails too"; fi

git -C "$repo" rm -q -f --cached internal/newplat/y.go
if run env FAIL_GO=1; then bad "a go that fails passed"; else ok "a failing go vet fails the script"; fi
exit "$fail"
