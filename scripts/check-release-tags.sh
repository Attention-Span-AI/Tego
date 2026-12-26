#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# check-release-tags.sh BINARY...: fails when a BINARY was built with the tegotesthooks tag, which compiles in the seams
# tests steer through TEGO_TEST_* variables, or when `go version -m` cannot read its build settings. release.yml runs
# it on every binary goreleaser built, and CI's reproducible job on a full snapshot: a GOFLAGS in the build's
# environment adds its tags to a build that passes no -tags of its own (tego-control, tego-windows), while a
# command-line -tags (tego's -tags=tegobpf) replaces them. GO names the go command (default: go).
set -euo pipefail

if [ "$#" -eq 0 ]; then
	echo "usage: $0 BINARY..." >&2
	exit 2
fi
go=${GO:-go}
failed=0
fail() {
	echo "check-release-tags: $*" >&2
	failed=1
}
for bin in "$@"; do
	if [ ! -f "$bin" ]; then
		fail "$bin: no such file"
		continue
	fi
	if ! info=$("$go" version -m "$bin" 2>&1); then
		fail "$bin: go version -m cannot read its build settings: $info"
		continue
	fi
	if ! grep -q $'^\tbuild\t' <<<"$info"; then
		fail "$bin: go version -m shows no build settings"
		continue
	fi
	tags=$(sed -n $'s/^\tbuild\t-tags=//p' <<<"$info")
	case ",$tags," in
	*,tegotesthooks,*) fail "$bin was built with -tags=$tags, which holds tegotesthooks" ;;
	*) echo "check-release-tags: $bin: -tags=${tags:-(none)}" ;;
	esac
done
exit "$failed"
