#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# fuzz-targets_test.sh: scripts/fuzz-targets.sh on a throwaway tree holding each case it must tell apart (an untagged
# target, a platform-tagged one, a target behind a build tag), and on
# this checkout, where every target it lists must be in a test file the package has WITHOUT any -tags: the nightly
# job runs `go test -fuzz` with none, and a target outside the package's test files runs zero fuzz functions.
set -euo pipefail
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
script="$here/fuzz-targets.sh"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/tego-fuzz-targets-test.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
fail=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1" >&2; fail=1; }

# put FILE HEADER NAME: a test file in the fixture whose first line is HEADER (may be empty) and which fuzzes NAME.
fixture="$tmp/fix"
put() {
	mkdir -p "$fixture/$(dirname "$1")"
	{
		[ -z "$2" ] || printf '%s\n\n' "$2"
		printf 'package p\n\nimport "testing"\n\nfunc %s(f *testing.F) {}\n' "$3"
	} >"$fixture/$1"
}
put plain/a_test.go '' FuzzPlain
put arch/a_test.go '//go:build amd64 || arm64' FuzzArch
put both/a_test.go '//go:build linux && (amd64 || arm64)' FuzzLinuxArch
put rust/a_test.go '//go:build rustdiff' FuzzLeftOut
put rust/b_test.go '//go:build rustdiff && linux' FuzzLeftOutToo
put notfuzz/a_test.go '' TestNotFuzz

out=$(bash "$script" "$fixture" 2>"$tmp/err") || { bad "fixture without an unclassed tag exits non-zero"; cat "$tmp/err" >&2; }
for want in FuzzPlain FuzzArch FuzzLinuxArch; do
	case $out in *"\"name\":\"$want\""*) ok "$want is listed" ;; *) bad "$want is not listed: $out" ;; esac
done
for gone in FuzzLeftOut FuzzLeftOutToo TestNotFuzz; do
	case $out in *"$gone"*) bad "$gone is listed: $out" ;; *) ok "$gone is not listed" ;; esac
done
case $out in *'"pkg":"./plain"'*) ok "package path has the ./ the matrix needs" ;; *) bad "no ./plain in $out" ;; esac
for left in FuzzLeftOut FuzzLeftOutToo; do
	if grep -q "$left.*left out: it is built only under -tags rustdiff" "$tmp/err"; then ok "$left's omission is said, with its reason"; else bad "$left was left out silently"; fi
done

put unknown/a_test.go '//go:build somethingnew && !race' FuzzOtherTag
bash "$script" "$fixture" >"$tmp/out2" 2>"$tmp/err2" || bad "a target behind another tag made the script fail"
if grep -q 'FuzzOtherTag.*under -tags somethingnew race' "$tmp/err2" && ! grep -q FuzzOtherTag "$tmp/out2"; then
	ok "a target behind any other tag is left out and its tags named"
else
	bad "a target behind another tag was listed or not said: $(cat "$tmp/err2")"
fi

mkdir "$tmp/empty"
if bash "$script" "$tmp/empty" >/dev/null 2>&1; then bad "a tree with no fuzz target exits zero"; else ok "a tree with no fuzz target fails"; fi

# This checkout: every listed target's file is among its package's test files under the default tags.
cd "$here/.."
GO=${GO:-go}
if ! command -v "$GO" >/dev/null; then
	echo "fuzz-targets_test: no go on PATH: the listed targets were not checked against their packages' test files" >&2
	exit 1
fi
bash "$script" >"$tmp/real.json" 2>/dev/null || bad "the script fails on this checkout"
"$GO" list -e -f '{{.ImportPath}} {{.Dir}} {{join .TestGoFiles " "}} {{join .XTestGoFiles " "}}' ./... >"$tmp/pkgs" 2>/dev/null || true
if ! python3 -I - "$tmp/real.json" "$tmp/pkgs" "$PWD" <<'PY'; then
import json, re, sys
targets = json.load(open(sys.argv[1]))
root = sys.argv[3]
files = {}
for line in open(sys.argv[2]):
    parts = line.split()
    if len(parts) >= 2:
        files[parts[1]] = parts[2:]
missing = []
for t in targets:
    d = root + t["pkg"][1:]
    names = files.get(d, [])
    declared = [f for f in names if re.search(r"^func %s\(" % re.escape(t["name"]), open(d + "/" + f).read(), re.M)]
    if not declared:
        missing.append(t["pkg"] + " " + t["name"])
print("%d targets, %d with no declaring test file under the default tags" % (len(targets), len(missing)))
for m in missing:
    print("  no fuzz function to run: " + m)
sys.exit(1 if missing else 0)
PY
	bad "a listed target would run zero fuzz functions"
else
	ok "every listed target is declared in a test file the package builds without tags"
fi
exit "$fail"
