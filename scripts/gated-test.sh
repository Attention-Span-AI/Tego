#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# gated-test.sh — go test -json ARGS in the user's systemd manager (scripts/in-user-manager.sh), held to a skip
# list by scripts/skipgate.sh, as CI's unit and integration steps run them. Shared by `make test`,
# `make integration` (so release.sh check runs the gate CI does) and scripts/precommit.sh. Fails on go test's
# status or the gate's.
# -count=1: go test's result cache rechecks only the files the test process itself opens, so a test whose verdict
# rests on a go list, go build or go run subprocess (the link gates, the binary-closure tests) replayed a stale
# "ok (cached)" after a tree change that fails it. It comes first, so a
# caller's own -count still wins.
# -timeout: go test's alarm is one clock for a whole package's test binary, 10 minutes unless told otherwise, and
# the integration binary of internal/runtime takes 6 minutes on a quiet host (351 to 378 s in four gates) and 9 to 10
# on a busy one (589 s, then killed at 608 s with one test 31 s into its run): the test that was running when the
# alarm struck was not the one that was slow. Every test has its own bound; the alarm here is the guard against a
# hang, and ends at TEGO_TEST_TIMEOUT (30m). A caller's own -timeout, later in ARGS, wins.
# The stream is also read by scripts/keep-test-capture.sh: a failed run leaves every failed test's whole output, the tests
# a killed binary was running, a timing table and the slowest tests under $TEGO_TEST_CAPTURE (bin/test-capture), named
# for the list (docs/testing/when-a-test-fails.md). A failed run ends with that script's line on standard error saying
# where (and the tool's own, when the stream was cut).
# Every test binary starts through tools/testshard. It runs a package test/shards.txt names as several processes side by side: go
# test runs one package's tests one after another, so internal/cli alone decided how long the pass took. And it gives the tests a
# temporary folder of this run (TMPDIR, and GOTMPDIR, where Go 1.26 makes t.TempDir's folders when it is set): what is in it
# afterwards these tests left there, and no other job. A run that passed and left something fails with its name; a failed run is
# not asked, since a binary the alarm or a crash ended could not tidy up. A tego-kept-PID-N does not count: a test binary cannot
# remove its own as it ends, and the next one does (internal/contracts, ownKeptSlotRoot). The folder's name is short because the
# path of a test's socket may have 107 bytes. It is made in TEGO_TEST_TMPDIR, which may be a folder in memory: go's build work,
# several GB, stays in the caller's TMPDIR. The tests of internal/ledger took 185 s with their files on a busy disk and 47 s with
# them in memory.
# A caller's own -exec, later in ARGS, wins, and then the tests use the caller's TMPDIR.
# Usage: scripts/gated-test.sh LIST CGO_ENABLED ARGS...
# Environment: GO (go), TEGO_TEST_TIMEOUT (30m), TEGO_TEST_TMPDIR (TMPDIR), TEGO_TEST_CAPTURE and TEGO_TESTCAP (keep-test-capture.sh's)
set -uo pipefail
[ $# -ge 3 ] || { echo "usage: scripts/gated-test.sh LIST CGO_ENABLED ARGS..." >&2; exit 2; }
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1
list=$1 cgo=$2
shift 2
tmp="$(mktemp -d "${TMPDIR:-/tmp}/tego-gated.XXXXXX")"
own="$(mktemp -d "${TEGO_TEST_TMPDIR:-${TMPDIR:-/tmp}}/gXXXX")" || exit 1
trap 'rm -rf "$tmp" "$own"' EXIT
chmod 755 "$own" # a root test's child of another uid reads its files there
CGO_ENABLED=0 "${GO:-go}" build -o "$tmp/testshard" ./tools/testshard || exit 1
start=(-exec "$tmp/testshard -tmp $own -table $PWD/test/shards.txt")
st=0
CGO_ENABLED=$cgo ./scripts/in-user-manager.sh "${GO:-go}" test -count=1 -json "${start[@]}" -timeout "${TEGO_TEST_TIMEOUT:-30m}" "$@" >"$tmp/out.json" || st=1
./scripts/skipgate.sh "$list" "$tmp/out.json" || st=1
./scripts/keep-test-capture.sh "$(basename "$list" .txt)" "$st" "$tmp/out.json"
left="$(ls -A --ignore='tego-kept-*' "$own")"
if [ "$st" = 0 ] && [ -n "$left" ]; then
	echo "gated-test: the tests passed and left this in their temporary folder (remove it in the test that makes it):" >&2
	head -20 <<<"$left" | sed 's/^/  /' >&2
	st=1
fi
exit "$st"
