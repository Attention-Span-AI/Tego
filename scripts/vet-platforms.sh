#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# vet-platforms.sh: `go vet` for the systems the release builds Go for besides Linux, and for macOS.
#
# Windows: .goreleaser.yaml builds cmd/tego-windows for amd64 and arm64. Its packages are vetted, tests included, for
# both, and the program is built (internal/platform/proc is part of that build but its tests are Linux-only).
# macOS: no Go program of the release runs there (the Mac install runs the Linux binary in a Lima VM), so the check is
# that the portable part, the packages above, still compiles for darwin amd64 and arm64.
#
# Everything else imports Linux-only syscall and x/sys/unix names and does not compile for either system. That is not
# hidden: it is not vetted, and a package that gains a file for Windows or macOS and is in neither list below fails this
# script, so a new platform file cannot be added without a decision here.
#
# Each target prints its time. Environment: GO (default go).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
GO=${GO:-go}
export CGO_ENABLED=0

# vetted: packages whose tests also compile on both systems.
vetted=(./cmd/tego-windows ./internal/platform/winpeer ./internal/relaymux)
# built_only: compiled as part of cmd/tego-windows; their tests need Linux-only packages.
built_only=(internal/platform/proc)
# not_portable: packages with a darwin-tagged file that are Linux-only in everything else (stat fields, filesystem
# magic numbers). The tag only chooses how os/user reads the passwd database; no macOS program uses the package.
not_portable=(pkg/spec/config)

in_list() {
	local want=$1 item
	shift
	for item in "$@"; do [ "$item" = "$want" ] && return 0; done
	return 1
}

# Every package with a file for Windows or macOS is classed above.
status=0
for system in windows darwin; do
	while IFS= read -r dir; do
		[ -n "$dir" ] || continue
		if ! in_list "./$dir" "${vetted[@]}" && ! in_list "$dir" "${built_only[@]}" "${not_portable[@]}"; then
			echo "vet-platforms: $dir has a file for $system and is in none of the lists in scripts/vet-platforms.sh" >&2
			status=1
		fi
	done < <({
		git ls-files -- '*.go' | grep -E "_${system}(_test)?\.go$"
		git grep -l -E "^//go:build .*\b${system}\b" -- '*.go'
	} | grep -v '^archive/' | xargs -r -n1 dirname | sort -u)
done
[ "$status" -eq 0 ] || exit "$status"

run() {
	local os=$1 arch=$2 start=$SECONDS
	shift 2
	echo "vet-platforms: $os/$arch: $*"
	GOOS=$os GOARCH=$arch "$GO" "$@"
	echo "vet-platforms: $os/$arch: ok ($((SECONDS - start)) s)"
}
for arch in amd64 arm64; do
	run windows "$arch" vet "${vetted[@]}"
	run windows "$arch" build -o /dev/null ./cmd/tego-windows
	run darwin "$arch" vet "${vetted[@]}"
done
