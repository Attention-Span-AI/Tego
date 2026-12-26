#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# tag-twins_test.sh: scripts/tag-twins.py against a throwaway module whose packages are each one of the cases it
# must tell apart: a package the tag changes nothing in (a twin), one the tag gives a test file, one the tag gives
# a non-test file, one that imports that one, one with an external test package only, one with no tests, and the
# two that sample by the shuffle seed (from a Test function, and from a helper, which cannot be told apart).
set -euo pipefail
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/tego-twins-test.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE
export GOWORK=off GOFLAGS=-mod=mod GOTOOLCHAIN=local GOPATH="$tmp/gopath" GOCACHE="$tmp/gocache"
export GOMODCACHE="$tmp/gomod" CGO_ENABLED=0
fail=0

mod="$tmp/m"
mkdir -p "$mod"/{a,b,c,d,e,f,g,h,helper}
cat >"$mod/go.mod" <<'EOF'
module example.test/twins

go 1.21
EOF
w() { printf '%s\n' "$2" >"$mod/$1"; }
# a: the tag changes nothing.
w a/a.go 'package a

func A() int { return 1 }'
w a/a_test.go 'package a

import "testing"

func TestA(t *testing.T) { _ = A() }'
# b: the tag adds a test file.
w b/b.go 'package b

func B() int { return 1 }'
w b/b_test.go 'package b

import "testing"

func TestB(t *testing.T) { _ = B() }'
w b/b_more_test.go '//go:build integration

package b

import "testing"

func TestBMore(t *testing.T) { _ = B() }'
# c: the tag swaps a non-test file.
w c/c.go '//go:build !integration

package c

func C() int { return 1 }'
w c/c_tagged.go '//go:build integration

package c

func C() int { return 2 }'
w c/c_test.go 'package c

import "testing"

func TestC(t *testing.T) { _ = C() }'
# d: its own files are the same with and without the tag, but it imports c.
w d/d.go 'package d

import "example.test/twins/c"

func D() int { return c.C() }'
w d/d_test.go 'package d

import "testing"

func TestD(t *testing.T) { _ = D() }'
# helper: shared by e and f.
w helper/helper.go 'package helper

import "testing"

func ShuffleOffset(t testing.TB, every int) int { return every - every }'
# e: a twin whose test samples by the shuffle seed, from a Test function.
w e/e.go 'package e

func E() int { return 1 }'
w e/e_test.go 'package e

import (
	"testing"

	"example.test/twins/helper"
)

func TestSampled(t *testing.T) {
	// helper.ShuffleOffset(t, 4) in a comment is not a call
	_ = helper.ShuffleOffset(t, 4)
}

func TestPlain(t *testing.T) { _ = E() }'
# f: a twin that samples from a helper function: which tests that reaches cannot be told.
w f/f.go 'package f

func F() int { return 1 }'
w f/f_test.go 'package f

import (
	"testing"

	"example.test/twins/helper"
)

func pick(t *testing.T) int { return helper.ShuffleOffset(t, 4) }

func TestF(t *testing.T) { _ = pick(t) }'
# g: no tests at all.
w g/g.go 'package g

func G() int { return 1 }'
# h: an external test package only.
w h/h.go 'package h

func H() int { return 1 }'
w h/h_test.go 'package h_test

import (
	"testing"

	"example.test/twins/h"
)

func TestH(t *testing.T) { _ = h.H() }'

want="run example.test/twins/b
run example.test/twins/c
run example.test/twins/d
run example.test/twins/f
run example.test/twins/g
run example.test/twins/helper
twin example.test/twins/a
twin example.test/twins/e
twin example.test/twins/h
rerun example.test/twins/e	TestSampled"

got=$(cd "$mod" && python3 -I "$here/tag-twins.py" integration ./... | LC_ALL=C sort -k1,1r -k2) || {
	echo "FAIL tag-twins.py exited non-zero on the fixture" >&2
	exit 1
}
want=$(printf '%s\n' "$want" | LC_ALL=C sort -k1,1r -k2)
if [ "$got" = "$want" ]; then
	echo "ok   every case is told apart"
else
	echo "FAIL the listing differs from the one wanted" >&2
	diff <(printf '%s\n' "$want") <(printf '%s\n' "$got") >&2 || true
	fail=1
fi

# A pattern that names a package listed by import path, not by directory, gives the same verdict.
one=$(cd "$mod" && python3 -I "$here/tag-twins.py" integration example.test/twins/b example.test/twins/a | LC_ALL=C sort)
if [ "$one" = "$(printf 'run example.test/twins/b\ntwin example.test/twins/a\n' | LC_ALL=C sort)" ]; then
	echo "ok   packages named by import path"
else
	echo "FAIL import paths: $one" >&2
	fail=1
fi

# A failed go list is a failed check, never an empty list (an empty list would read as "nothing to run").
rc=0
(cd "$mod" && python3 -I "$here/tag-twins.py" integration ./nonexistent/... >"$tmp/out" 2>"$tmp/err") || rc=$?
if [ "$rc" -ne 0 ] && [ ! -s "$tmp/out" ]; then
	echo "ok   a pattern that names no package fails, with no listing"
else
	echo "FAIL no-package pattern: exit $rc, output: $(cat "$tmp/out")" >&2
	fail=1
fi
rc=0
python3 -I "$here/tag-twins.py" integration >"$tmp/out" 2>"$tmp/err" || rc=$?
if [ "$rc" -eq 2 ]; then
	echo "ok   no pattern is a usage error"
else
	echo "FAIL usage: exit $rc, want 2" >&2
	fail=1
fi
exit "$fail"
