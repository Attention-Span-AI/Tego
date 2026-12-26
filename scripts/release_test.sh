#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
#
# Tests release.sh's `push` against a throwaway repository with a local bare "origin": it pushes an annotated
# tag on main, and refuses (pushing nothing) from another branch, for a lightweight tag, and for an
# annotated tag on a commit main does not hold.
set -eu

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/tego-release-test.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM

git init -q --bare "$tmp/origin.git"
git init -q -b main "$tmp/work"
mkdir "$tmp/work/scripts"
cp "$here/release.sh" "$tmp/work/scripts/release.sh"
cd "$tmp/work"
git config user.email t@example.invalid
git config user.name t
git config commit.gpgsign false
git config tag.gpgsign false
git remote add origin "$tmp/origin.git"
git add -A
git commit -q -m one
git commit -q --allow-empty -m two

fail=0
check() { # check NAME WANT(0|1) TAGS-ON-ORIGIN-AFTER ARGS...
	name=$1 want=$2 tags=$3
	shift 3
	rc=0
	sh scripts/release.sh "$@" >"$tmp/out" 2>&1 || rc=$?
	got=$(git -C "$tmp/origin.git" tag | tr '\n' ' ')
	if { [ "$want" = 0 ] && [ "$rc" -ne 0 ]; } || { [ "$want" = 1 ] && [ "$rc" -eq 0 ]; } || [ "$got" != "$tags" ]; then
		echo "FAIL ${name}: exit ${rc}, origin tags '${got}', want '${tags}'"
		sed 's/^/    /' "$tmp/out"
		fail=1
	else
		echo "ok   ${name}"
	fi
}

git tag v1.0.0 # lightweight
check "lightweight tag refused" 1 "" push v1.0.0
git tag -d v1.0.0 >/dev/null

git checkout -q -b feature
git commit -q --allow-empty -m feature
git tag -a v1.1.0 -m "on the feature branch"
check "annotated tag off main's history refused" 1 "" push v1.1.0
git tag -a v1.2.0 -m "x" main
check "push from a feature branch refused" 1 "" push v1.2.0
git checkout -q main
check "annotated tag off main's history refused from main" 1 "" push v1.1.0
# The tag follows main only when ci is green for its commit: main goes first, the tag waits.
check "no gh: main pushed, tag held back" 1 "" push v1.2.0
[ "$(git -C "$tmp/origin.git" rev-parse main)" = "$(git rev-parse main)" ] || { echo "FAIL: main did not reach origin"; fail=1; }
printf '#!/bin/sh\necho 0\n' >"$tmp/gh0"
printf '#!/bin/sh\necho 1\n' >"$tmp/gh1"
chmod +x "$tmp/gh0" "$tmp/gh1"
TEGO_GH="$tmp/gh0" check "ci not green: tag held back" 1 "" push v1.2.0
# gh works only from inside the checkout (it picks the repository from the cwd) and its failure is reported as such.
printf '#!/bin/sh\ngit rev-parse --git-dir >/dev/null 2>&1 || { echo "not a git repository" >&2; exit 1; }\necho 1\n' >"$tmp/ghrepo"
printf '#!/bin/sh\necho "gh auth expired" >&2\nexit 4\n' >"$tmp/ghbad"
chmod +x "$tmp/ghrepo" "$tmp/ghbad"
TEGO_GH="$tmp/ghbad" check "gh failure: tag held back" 1 "" push v1.2.0
if ! grep -q "gh auth expired" "$tmp/out" || grep -q "no successful run" "$tmp/out"; then
	echo "FAIL: gh's error was not reported"; sed 's/^/    /' "$tmp/out"; fail=1
fi
(cd "$tmp" && TEGO_GH="$tmp/ghrepo" sh "$tmp/work/scripts/release.sh" push v1.2.0 >"$tmp/out" 2>&1) || { echo "FAIL: push from another cwd"; sed 's/^/    /' "$tmp/out"; fail=1; }
[ "$(git -C "$tmp/origin.git" tag | tr '\n' ' ')" = "v1.2.0 " ] || { echo "FAIL: tag not pushed from another cwd"; fail=1; }
git -C "$tmp/origin.git" tag -d v1.2.0 >/dev/null
TEGO_GH="$tmp/gh1" check "annotated tag on main pushed once ci is green" 0 "v1.2.0 " push v1.2.0
git -C "$tmp/origin.git" tag -d v1.2.0 >/dev/null
TEGO_RELEASE_SKIP_CI_CHECK=1 check "skip variable pushes the tag" 0 "v1.2.0 " push v1.2.0
[ -z "$(git -C "$tmp/origin.git" branch --list feature)" ] || { echo "FAIL: the feature branch reached origin"; fail=1; }

# A release of an older line would become the latest one, which the install line gives to everybody: nothing is pushed for
# it. A candidate never is the latest, and 1.10 is newer than 1.2.
export TEGO_RELEASE_SKIP_CI_CHECK=1
at=$(git -C "$tmp/origin.git" for-each-ref)
git commit -q --allow-empty -m "a back-port"
git tag -a v1.1.5 -m "an older line"
check "a release older than the newest refused" 1 "v1.2.0 " push v1.1.5
grep -q "v1.1.5 is older than v1.2.0" "$tmp/out" || { echo "FAIL: the older release was refused for another reason"; sed 's/^/    /' "$tmp/out"; fail=1; }
[ "$(git -C "$tmp/origin.git" for-each-ref)" = "$at" ] || { echo "FAIL: something was pushed for a refused release"; fail=1; }
git tag -a v1.1.6-rc.1 -m "a candidate"
check "a candidate of an older line pushed" 0 "v1.1.6-rc.1 v1.2.0 " push v1.1.6-rc.1
git tag -a v1.10.0 -m "a newer line"
check "a release newer by number pushed" 0 "v1.1.6-rc.1 v1.10.0 v1.2.0 " push v1.10.0
git remote set-url origin "$tmp/nowhere.git"
git tag -a v1.11.0 -m "x"
check "a release refused while origin's tags cannot be read" 1 "v1.1.6-rc.1 v1.10.0 v1.2.0 " push v1.11.0
grep -q "tags could not be read" "$tmp/out" || { echo "FAIL: an unreadable origin was refused for another reason"; sed 's/^/    /' "$tmp/out"; fail=1; }
git remote set-url origin "$tmp/origin.git"
unset TEGO_RELEASE_SKIP_CI_CHECK

# `tag`'s changelog lookup, which refuses before the gate runs: the dated heading docs/CHANGELOG.md uses is found
# (the run then stops at the gate, which this throwaway repository has no Makefile for), and a section without
# the three required lines is refused.
git checkout -q main
mkdir -p docs
tagcheck() { # tagcheck NAME WANT-IN-OUTPUT WANT-ABSENT; the tag is $TAGV, v2.0.0 unless set
	printf '%s' "$CHANGELOG" >docs/CHANGELOG.md
	git add -A
	git commit -q -m "changelog"
	rc=0
	sh scripts/release.sh tag "${TAGV:-v2.0.0}" >"$tmp/out" 2>&1 || rc=$?
	if [ "$rc" -eq 0 ] || ! grep -q -- "$2" "$tmp/out" || { [ -n "$3" ] && grep -q -- "$3" "$tmp/out"; }; then
		echo "FAIL ${1}: exit ${rc}"
		sed 's/^/    /' "$tmp/out"
		fail=1
	else
		echo "ok   ${1}"
	fi
}
# shellcheck disable=SC2016 # Backticks are literal Markdown in the fixture.
CHANGELOG='# Changelog

## Unreleased

## v2.0.0 - 2026-01-01

Notes.

### Record `v`
1
### Contract schema
1
### Kernel minimums
6.1
'
tagcheck "dated changelog heading is found" "make" "has no '## v2.0.0' section"
# shellcheck disable=SC2016 # Backticks are literal Markdown in the fixture.
CHANGELOG='## v2.0.0 - 2026-01-01

Notes.

### Record `v`
1
'
tagcheck "section without the required lines refused" "has no 'Contract schema' line" "make"
CHANGELOG='## v2.0.0

Notes.
'
tagcheck "bare heading without the required lines refused" "has no 'Record" "make"
# A release candidate has its own section: the plain section is not its notes (v0.1.1-rc.1 and v0.2.0-rc.1 each have one).
# shellcheck disable=SC2016 # Backticks are literal Markdown in the fixture.
CHANGELOG='## v2.0.0 - 2026-01-01

Notes.

### Record `v`
1
### Contract schema
1
### Kernel minimums
6.1
'
TAGV=v2.0.0-rc.1
tagcheck "a release candidate does not take the plain section" "has no '## v2.0.0-rc.1' section" "make"
unset TAGV
# shellcheck disable=SC2016 # Backticks are literal Markdown in the fixture.
CHANGELOG='## v2.0.0 - 2026-01-01

Notes.

### Record `v`
1
### Contract schema
1
### Kernel minimums
6.1

## v2.0.0-rc.1 - 2026-01-01

Candidate.

### Record `v`
1
### Contract schema
1
### Kernel minimums
6.1
'
TAGV=v2.0.0-rc.1
tagcheck "a release candidate finds its own dated section" "make" "has no '## v2.0.0-rc.1' section"
unset TAGV

# The flake's version file (nix/version) must already say the tag: a tag cut with the file one release behind would make every
# Nix-built program of the release print the old version. The refusal comes before the gate and names the line to write.
mkdir -p nix
printf 'v1.0.0\n' >nix/version
# shellcheck disable=SC2016 # Backticks are literal Markdown in the fixture.
CHANGELOG='## v2.0.0 - 2026-01-01

Notes.

### Record `v`
1
### Contract schema
1
### Kernel minimums
6.1
'
tagcheck "a tag refused while nix/version says an older release" "nix/version says 'v1.0.0', not v2.0.0" "make"
printf 'v2.0.0\n' >nix/version
tagcheck "a tag takes the changelog once nix/version says it" "make" "nix/version says"
rm -rf nix
git add -A
git commit -q -m "no flake again"

# A tag made from a section keeps its "###" headings (the default cleanup strips "#" lines); the gate is stubbed.
printf 'lint vuln test integration preset-freeze:\n\t@:\n' >Makefile
# shellcheck disable=SC2016 # Backticks are literal Markdown in the fixture.
printf '## v2.1.0\n\n### Record `v`\n1\n### Contract schema\n1\n### Kernel minimums\n6.1\n' >docs/CHANGELOG.md
git add -A
git commit -q -m "stub gate"
if sh scripts/release.sh tag v2.1.0 >"$tmp/out" 2>&1 &&
	[ "$(git cat-file -p v2.1.0 | grep -c '^### ')" -eq 3 ]; then
	echo "ok   tag message keeps the changelog headings"
else
	echo "FAIL tag message lost the changelog headings"
	sed 's/^/    /' "$tmp/out"
	git cat-file -p v2.1.0 2>&1 | sed 's/^/    /'
	fail=1
fi

# The gate takes long. A commit or an edit made meanwhile was not in it, and is not tagged.
# shellcheck disable=SC2016 # Backticks are literal Markdown in the fixture.
printf '## v2.1.1\n\n### Record `v`\n1\n### Contract schema\n1\n### Kernel minimums\n6.1\n' >docs/CHANGELOG.md
# shellcheck disable=SC2016 # make's own variable
printf 'lint vuln test preset-freeze:\n\t@:\nintegration:\n\t@$(MEANWHILE)\n' >Makefile
git add -A
git commit -q -m "a gate in which something happens"
for meanwhile in 'git commit -q --allow-empty -m meanwhile' 'echo more >>docs/CHANGELOG.md' 'echo new >meanwhile.go'; do
	at=$(git rev-parse HEAD)
	if MEANWHILE=$meanwhile sh scripts/release.sh tag v2.1.1 >"$tmp/out" 2>&1 || ! grep -q "changed while the gate ran" "$tmp/out" ||
		git rev-parse -q --verify v2.1.1 >/dev/null; then
		echo "FAIL a tag was cut although this happened during the gate: ${meanwhile}"
		sed 's/^/    /' "$tmp/out"
		fail=1
		git tag -d v2.1.1 >/dev/null 2>&1 || :
	else
		echo "ok   no tag when this happens during the gate: ${meanwhile}"
	fi
	git reset -q --hard "$at"
	rm -f meanwhile.go
done
if MEANWHILE=: sh scripts/release.sh tag v2.1.1 >"$tmp/out" 2>&1 && [ "$(git rev-parse 'v2.1.1^{commit}')" = "$(git rev-parse HEAD)" ]; then
	echo "ok   a tag when nothing happens during the gate"
else
	echo "FAIL no tag though nothing happened during the gate"; sed 's/^/    /' "$tmp/out"; fail=1
fi
printf 'lint vuln test integration preset-freeze:\n\t@:\n' >Makefile
# shellcheck disable=SC2016 # Backticks are literal Markdown in the fixture.
printf '## v2.1.0\n\n### Record `v`\n1\n### Contract schema\n1\n### Kernel minimums\n6.1\n' >docs/CHANGELOG.md
git add -A
git commit -q -m "stub gate again"

# `undo` names the container image, which deleting the release leaves on the registry, and what else points at it.
sh scripts/release.sh undo v2.1.0 >"$tmp/out" 2>&1 || fail=1
if grep -q 'ghcr.io/attention-span-ai/tego:2\.1\.0' "$tmp/out" && grep -q 'imagetools create -t ghcr.io/attention-span-ai/tego:latest' "$tmp/out"; then
	echo "ok   undo names the image and what else points at it"
else
	echo "FAIL undo does not name the image"; sed 's/^/    /' "$tmp/out"; fail=1
fi
sh scripts/release.sh undo v2.1.0-rc.1 >"$tmp/out" 2>&1 || fail=1
if grep -q 'ghcr.io/attention-span-ai/tego:2\.1\.0-rc\.1' "$tmp/out" && ! grep -q 'imagetools' "$tmp/out"; then
	echo "ok   undo of a candidate leaves latest alone"
else
	echo "FAIL undo of a candidate"; sed 's/^/    /' "$tmp/out"; fail=1
fi

# `check` says when the example price table's prices were read over 60 days ago, and passes all the same.
mkdir -p examples
for age in 60 61; do
	printf 'version: 1\nupdated: %s\n' "$(date -u -d "-${age} days" +%F)" >examples/prices.example.yaml
	rc=0
	sh scripts/release.sh check >"$tmp/out" 2>&1 || rc=$?
	said=0
	grep -q "warning: the prices of .* were read on" "$tmp/out" && said=1
	if [ "$rc" -eq 0 ] && [ "$said" -eq $((age - 60)) ]; then
		echo "ok   prices read ${age} days ago: warned ${said}"
	else
		echo "FAIL prices read ${age} days ago: exit ${rc}, warned ${said}"
		sed 's/^/    /' "$tmp/out"
		fail=1
	fi
done
rm -rf examples

# `notes` prints the section release.yml publishes as the release notes: its body, headings kept, without the
# version's own heading; a version with no section is refused.
if sh scripts/release.sh notes v2.1.0 >"$tmp/out" 2>&1 && [ "$(grep -c '^### ' "$tmp/out")" -eq 3 ] &&
	! grep -q '^## v2.1.0' "$tmp/out"; then
	echo "ok   notes prints the version's changelog section"
else
	echo "FAIL notes did not print the version's changelog section"; sed 's/^/    /' "$tmp/out"; fail=1
fi
if sh scripts/release.sh notes v9.9.9 >"$tmp/out" 2>&1 || ! grep -q "has no '## v9.9.9' section" "$tmp/out"; then
	echo "FAIL notes for a version with no section did not refuse"; sed 's/^/    /' "$tmp/out"; fail=1
else
	echo "ok   notes refuses a version with no section"
fi

# A release with a page of its own (docs/releases/<version>.md): `notes` and the tag's message are that page without its
# title line, and the page has the three lines too. Notes longer than GitHub takes are refused before the gate, whichever
# text they come from.
mkdir -p docs/releases
# shellcheck disable=SC2016 # Backticks are literal Markdown in the fixture.
lines='### Record `v`
1
### Contract schema
1
### Kernel minimums
6.1'
long=$(awk 'BEGIN { for (i = 0; i < 2000; i++) print "- One more line of a list that nobody reads on a release page, whole." }')
notecheck() { # notecheck NAME COMMAND WANT-STATUS WANT-IN-OUTPUT WANT-ABSENT
	git add -A
	git commit -q --allow-empty -m "notes"
	rc=0
	sh scripts/release.sh "$2" v2.2.0 >"$tmp/out" 2>&1 || rc=$?
	if [ "$rc" -ne "$3" ] || ! grep -q -- "$4" "$tmp/out" || { [ -n "$5" ] && grep -q -- "$5" "$tmp/out"; }; then
		echo "FAIL ${1}: exit ${rc}"
		cut -c1-200 "$tmp/out" | sed 's/^/    /' | tail -n 5
		fail=1
	else
		echo "ok   ${1}"
	fi
}
printf '## v2.2.0\n\n%s\n%s\n' "$long" "$lines" >docs/CHANGELOG.md
notecheck "a section longer than GitHub takes is refused as notes" notes 1 "bytes long, and GitHub takes 125,000: write what a person reads into docs/releases/v2.2.0.md" "One more line"
notecheck "and before the gate as a tag" tag 1 "bytes long, and GitHub takes 125,000" "gate green"
printf '# Tego v2.2.0\n\nWhat a person reads.\n' >docs/releases/v2.2.0.md
notecheck "a page of its own is the notes, without its title" notes 0 "What a person reads" "One more line\|# Tego"
notecheck "a page without the three lines is refused as a tag" tag 1 "docs/releases/v2.2.0.md has no 'Record" "gate green"
printf '# Tego v2.2.0\n\nWhat a person reads.\n\n%s\n' "$lines" >docs/releases/v2.2.0.md
notecheck "a page with them is tagged" tag 0 "tagged v2.2.0" ""
if git cat-file -p v2.2.0 | grep -q "What a person reads" && ! git cat-file -p v2.2.0 | grep -q "One more line"; then
	echo "ok   the tag's message is the page"
else
	echo "FAIL the tag's message is not the page"
	fail=1
fi
rm -rf docs/releases

# A version with shell syntax in it stops at release.sh's shape check, which is release.yml's gate's. A shape the gate
# takes gets past it, and on to the missing tag.
# shellcheck disable=SC2016 # Literal shell syntax: the versions are never expanded.
for bad in 'v1.2.3$(touch INJ)' 'v1.2.3";touch INJ;"' 'v1.2.3+build' 'v1.2' '1.2.3' 'v1.2.3-' 'v1.2.3
v1.2.3'; do
	if sh scripts/release.sh push "$bad" >"$tmp/out" 2>&1 || ! grep -q 'version must look like' "$tmp/out"; then
		echo "FAIL shape check let '$bad' past"; sed 's/^/    /' "$tmp/out"; fail=1
	else
		echo "ok   shape check refuses '$bad'"
	fi
done
for good in v9.9.9 v9.9.9-rc.1; do
	sh scripts/release.sh push "$good" >"$tmp/out" 2>&1 || :
	if grep -q 'version must look like' "$tmp/out"; then
		echo "FAIL shape check refused '$good'"; sed 's/^/    /' "$tmp/out"; fail=1
	else
		echo "ok   shape check takes '$good'"
	fi
done

# The real Makefile's preset-freeze passes a tag name as data, by both routes: release.yml's environment and release.sh's
# command line. A stand-in go records the value the test would read, and a name built to break out of the quoting (the
# release tag gate refuses these; the Makefile must not depend on that) runs nothing.
mkdir "$tmp/mk"
cat >"$tmp/gostub" <<'STUB'
#!/bin/sh
printf '%s\n' "$TEGO_RELEASE_VERSION" >"$FREEZE_OUT"
STUB
chmod +x "$tmp/gostub"
# shellcheck disable=SC2016 # Literal shell syntax: the point of the test is that nothing expands it.
for name in 'v0.1.0$(touch${IFS}INJ1)' 'v0.1.0";touch${IFS}INJ2;"' 'v0.1.0`touch${IFS}INJ3`' 'v0.1.0'; do
	rm -f "$tmp/mk/value"
	(cd "$tmp/mk" && VERSION=$name FREEZE_OUT="$tmp/mk/value" make -s -f "$here/../Makefile" GO="$tmp/gostub" preset-freeze) >"$tmp/out" 2>&1 || {
		echo "FAIL preset-freeze failed on the environment's '$name'"; sed 's/^/    /' "$tmp/out"; fail=1
	}
	if [ "$(cat "$tmp/mk/value" 2>/dev/null)" = "$name" ]; then
		echo "ok   preset-freeze passes '$name' through unchanged"
	else
		echo "FAIL preset-freeze passed '$(cat "$tmp/mk/value" 2>/dev/null)' for '$name'"; fail=1
	fi
done
# shellcheck disable=SC2016 # Literal make and shell syntax: a command line goes through make's own expansion once.
(cd "$tmp/mk" && FREEZE_OUT="$tmp/mk/value" make -s -f "$here/../Makefile" GO="$tmp/gostub" VERSION='v0.1.0$$(touch$${IFS}INJ4)' preset-freeze) >"$tmp/out" 2>&1 || {
	echo "FAIL preset-freeze failed on a command-line VERSION"; sed 's/^/    /' "$tmp/out"; fail=1
}
if [ -n "$(find "$tmp/mk" -name 'INJ*' -print -quit)" ]; then
	echo "FAIL a tag name ran as a command in preset-freeze: $(ls "$tmp/mk")"; fail=1
else
	echo "ok   no tag name ran as a command in preset-freeze"
fi

# A published installer is the source but for one line, its own release (stamp-installers.sh, run by .goreleaser.yaml).
# one_line SOURCE COPY EMPTY WRITTEN: true when COPY differs from SOURCE in exactly that one line.
one_line() {
	printf '< %s\n> %s\n' "$3" "$4" >"$tmp/want"
	diff "$1" "$2" >"$tmp/diff" || :
	grep '^[<>]' "$tmp/diff" >"$tmp/got" || :
	cmp -s "$tmp/want" "$tmp/got"
}
# shellcheck disable=SC2016 # PowerShell's variable, not the shell's
ps_empty='$TegoOwnRelease = '"''" ps_written='$TegoOwnRelease = '"'v0.2.0-rc.8'"
stamped="$tmp/stamped"
rc=0
"$here/stamp-installers.sh" v0.2.0-rc.8 "$stamped" >"$tmp/out" 2>&1 || rc=$?
[ "$rc" = 0 ] || { echo "FAIL stamp-installers: exit $rc"; sed 's/^/    /' "$tmp/out"; fail=1; }
while read -r source copy; do
	case "$copy" in
		install.sh) empty="own_release=''" written="own_release='v0.2.0-rc.8'" ;;
		install.ps1) empty=$ps_empty written=$ps_written ;;
		*) empty='  own_release: ""' written='  own_release: "v0.2.0-rc.8"' ;;
	esac
	if one_line "$here/../$source" "$stamped/$copy" "$empty" "$written"; then
		echo "ok   the published $copy is the source but for its own release"
	else
		echo "FAIL the published $copy differs from $source in more, or less, than its own release"; fail=1
		sed 's/^/    /' "$tmp/diff" | head -20
	fi
	# The check itself sees a second difference.
	cp "$stamped/$copy" "$tmp/planted" 2>/dev/null || : >"$tmp/planted"
	echo '# a second difference' >>"$tmp/planted"
	if one_line "$here/../$source" "$tmp/planted" "$empty" "$written"; then
		echo "FAIL a second difference in the published $copy passes the check"; fail=1
	else
		echo "ok   a second difference in the published $copy fails the check"
	fi
done <<'EOF'
scripts/install.sh install.sh
scripts/install.ps1 install.ps1
examples/lima/tego.yaml tego.yaml
EOF
for bad in latest v0.2 'v0.2.0;x' 'v0.2.0+b' 'v0.2.0-' "v0.2.0
v0.2.0" ''; do
	rc=0
	"$here/stamp-installers.sh" "$bad" "$tmp/refused" >"$tmp/out" 2>&1 || rc=$?
	if [ "$rc" = 2 ] && [ ! -e "$tmp/refused" ]; then
		echo "ok   stamp-installers refuses the tag '$bad'"
	else
		echo "FAIL stamp-installers takes the tag '$bad' (exit $rc)"; fail=1
	fi
done

exit "$fail"
