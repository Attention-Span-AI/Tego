#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# precommit_test.sh — the two claims precommit.sh and ci.yml make about each other and about the platform:
#   1. precommit.sh runs every *_test.sh script CI's build-test job runs (its header says it is that job, run here);
#   2. ci.yml's concurrency group gives each push its own group (the commit's SHA), so a newer push never replaces
#      the pending run of an older one (GitHub cancels all but the newest pending run of a group);
#   3. the toolchain and tool pins repeated across the workflows, go.mod and the Makefile agree (Go, goreleaser,
#      govulncheck), so the reproducible job proves what release.yml builds;
#   4. CODEOWNERS covers the release, signing and installer files and the committed BPF objects.
#   5. every gating go test (gated-test.sh, precommit.sh and its runner, ci.yml, make race) runs with -count=1, so no
#      cached pass is replayed.
# Exit: 0 when all hold, 1 otherwise.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

fail=0
ci=.github/workflows/ci.yml

while IFS= read -r t; do
	grep -q -- "$t" scripts/precommit.sh || { echo "FAIL: $ci runs $t but scripts/precommit.sh does not"; fail=1; }
done < <(grep -o '[A-Za-z0-9_./-]*_test\.sh' "$ci" | sed 's#^\./##' | sort -u)

if [ -f tools/oss/export.py ]; then
	grep -q 'pc_add static oss .*step leaves_nothing python3 -m unittest discover -s tools/oss' scripts/precommit.sh ||
		{ echo "FAIL: private gate does not run the export tests"; fail=1; }
fi

if [ -f tools/oss/cut_test.py ]; then
	grep -q 'pc_add integration osscut .*step oss_cut_test' scripts/precommit.sh ||
		{ echo "FAIL: the full gate does not run the unrestricted public cut-tree target (scripts/oss-cut-test.sh)"; fail=1; }
	# shellcheck disable=SC2016 # the pattern is the script's own text, $GO unexpanded
	grep -q '^oss_cut_test() { GO="$GO" leaves_nothing ./scripts/oss-cut-test.sh --discard-tree --jobs "$PC_JOBS" --timeout "${TEGO_PRECOMMIT_OSSCUT_TIMEOUT:-[0-9][0-9]*}"; }' scripts/precommit.sh ||
		{ echo "FAIL: oss_cut_test is not the unrestricted target (no --base, no --package) under the gate's job budget (--jobs \"\$PC_JOBS\") and an overall alarm (--timeout)"; fail=1; }
fi

# 1b. every tracked *_test.sh is named by CI (a test no job runs guards nothing).
for t in $(./scripts/tree-files.sh | tr '\0' '\n' | grep '_test\.sh$'); do
	grep -q -- "$t" "$ci" || { echo "FAIL: $t is tracked but $ci does not run it"; fail=1; }
done

group="$(sed -n '/^concurrency:/,/^$/p' "$ci" | grep '^  group:')"
case "$group" in
*github.sha*) ;;
*) echo "FAIL: $ci's concurrency group ($group) has no per-commit group for pushes"; fail=1 ;;
esac

# 4. the gates' file lists come from tree-files.sh: git ls-files still names a tracked file that was deleted from
#    the working tree and not yet from the index, and gofmt, shellcheck and head then fail on it.
if grep -n 'git ls-files' scripts/precommit.sh scripts/check-spdx.sh; then
	echo "FAIL: precommit.sh or check-spdx.sh lists files with git ls-files; use scripts/tree-files.sh"; fail=1
fi

# 5. one Go toolchain everywhere: every workflow's GO_VERSION equals go.mod's toolchain line.
want_go="$(sed -n 's/^toolchain go//p' go.mod)"
[ -n "$want_go" ] || { echo "FAIL: go.mod has no toolchain line"; fail=1; }
for w in .github/workflows/*.yml; do
	while IFS= read -r v; do
		[ "$v" = "$want_go" ] || { echo "FAIL: $w has GO_VERSION $v, go.mod's toolchain is go$want_go"; fail=1; }
	done < <(sed -n "s/^ *GO_VERSION: *'\{0,1\}\([0-9.]*\)'\{0,1\} *\$/\1/p" "$w")
done
# The Nix package builds that Go itself where nixpkgs is behind it, from the source nix/package.nix names.
if [ -f nix/package.nix ]; then
	v="$(sed -n '/goSource = {/,/}/s/^ *version = "\(.*\)";$/\1/p' nix/package.nix)"
	[ "$v" = "$want_go" ] || { echo "FAIL: nix/package.nix's goSource is Go $v, go.mod's toolchain is go$want_go (its hash is in https://go.dev/dl/?mode=json, for the src archive)"; fail=1; }
fi

# 6. one goreleaser: release.yml's GORELEASER_VERSION is the version every goreleaser-action step installs.
flag="$(mktemp)"
trap 'rm -f "$flag"' EXIT
want_gr="$(sed -n 's/^ *GORELEASER_VERSION: *//p' .github/workflows/release.yml | head -n 1)"
[ -n "$want_gr" ] || { echo "FAIL: release.yml has no GORELEASER_VERSION"; fail=1; }
for w in .github/workflows/*.yml; do
	while IFS= read -r v; do
		[ "$v" = "$want_gr" ] || { echo "FAIL: $w has GORELEASER_VERSION $v, release.yml's is $want_gr"; fail=1; }
	done < <(sed -n 's/^ *GORELEASER_VERSION: *//p' "$w")
	grep -A3 'goreleaser/goreleaser-action' "$w" | sed -n 's/^ *version: *//p' | while IFS= read -r v; do
		# shellcheck disable=SC2016 # Match the workflow's literal expression.
		case "$v" in
		'${{ env.GORELEASER_VERSION }}') ;;
		"$want_gr") ;;
		*) echo "FAIL: $w installs goreleaser $v, release.yml's GORELEASER_VERSION is $want_gr"; echo x >>"$flag" ;;
		esac
	done
done
[ ! -s "$flag" ] || fail=1

# 7. one govulncheck across ci.yml, release.yml and the Makefile.
vulns="$(grep -ho 'govulncheck@v[0-9.]*' .github/workflows/*.yml Makefile | sort -u)"
[ "$(printf '%s\n' "$vulns" | wc -l)" -eq 1 ] && [ -n "$vulns" ] ||
	{ echo "FAIL: govulncheck is pinned to more than one version: $vulns"; fail=1; }

# 8. CODEOWNERS covers what a hostile change would target: the release pipeline, the installer, and the dependency and entry-point files.
for p in /.github/ /.goreleaser.yaml /scripts/install.sh /scripts/release.sh /go.mod /go.sum /cmd/ /Makefile; do
	grep -qE "^${p//./\\.}[[:space:]]" .github/CODEOWNERS || { echo "FAIL: .github/CODEOWNERS has no owner line for $p"; fail=1; }
done

# 9. the CODEOWNERS lines for the gates themselves: the scripts, and the lists that decide what may skip.
for p in /scripts/ /test/unit-skips.txt /test/integration-skips.txt /.golangci.yml /tools/ /test/e2e/ /.githooks/; do
	grep -qE "^${p//./\\.}[[:space:]]" .github/CODEOWNERS || { echo "FAIL: .github/CODEOWNERS has no owner line for $p"; fail=1; }
done

# 10. make lint names the files gofmt would change (a swallowed list left only "make: *** Error 1").
gd="$(mktemp -d)"
printf 'package x\nfunc  f(){}\n' >"$gd/bad.go"
if out="$(./scripts/gofmt-clean.sh "$gd/bad.go" 2>&1)"; then echo "FAIL: gofmt-clean.sh passed an unformatted file"; fail=1; fi
case "$out" in *bad.go*) ;; *) echo "FAIL: gofmt-clean.sh did not name the unformatted file: $out"; fail=1 ;; esac
rm -rf "$gd"
[[ "$(make -n lint 2>&1)" == *scripts/gofmt-clean.sh* ]] || { echo "FAIL: make lint does not use scripts/gofmt-clean.sh"; fail=1; }

# 9b. make race and make coverage run in the user manager as CI's do (cgroup placement tests skip outside it),
#     race with -shuffle=on; make lint runs precommit's static steps.
[[ "$(make -n race 2>&1)" == *"in-user-manager.sh"*"-race -shuffle=on"* ]] ||
	{ echo "FAIL: make race does not run through in-user-manager.sh with -shuffle=on"; fail=1; }
[[ "$(make -n coverage 2>&1)" == *"in-user-manager.sh"*coverage.sh* ]] ||
	{ echo "FAIL: make coverage does not run through in-user-manager.sh"; fail=1; }
for w in "vet -tags integration" lint-untagged.sh check-skiplists.sh check-exits.sh check-fd.sh tools/rulecheck tools/isocheck; do
	[[ "$(make -n lint 2>&1)" == *"$w"* ]] || { echo "FAIL: make lint does not run $w"; fail=1; }
done

# 11. make test and make integration are CI's gated steps (user manager, skip list; integration cgo-free), which
#     release.sh check runs.
[[ "$(make -n test 2>&1)" == *"gated-test.sh test/unit-skips.txt"*"-count=1"* ]] ||
	{ echo "FAIL: make test does not run the unit suite through gated-test.sh and its skip list, with -count=1"; fail=1; }
[[ "$(make -n integration 2>&1)" == *"gated-test.sh test/integration-skips.txt 0 -count=1 -tags integration"* ]] ||
	{ echo "FAIL: make integration does not run through gated-test.sh with its skip list, CGO_ENABLED=0 and -count=1"; fail=1; }

# 19. every gating go test runs fresh (-count=1): go test's cache rechecks only the files the test process opens,
#     so a link gate or binary-closure test whose verdict a go list/build subprocess decides replayed a stale pass
#     after a tree change that fails it. Builds (-c) and the fuzz runs are exempt.
# fresh_tests LINE: every go test in LINE (a command after another on the line too) runs with -count=1, or is a test
# build (go test -c). Each go test is read up to its line's next ;, & or |, so one command's flags never cover another's.
fresh_tests() {
	local rest=$1 seg
	while [[ "$rest" =~ (go|GO\"|GO|GO:-go\}\"|GO:-go\})\ test( |$) ]]; do
		rest=${rest#*"${BASH_REMATCH[0]}"}
		seg=${rest%%[;&|]*}
		[[ " $seg" == *" -count=1"* || " $seg" == " -c "* ]] || return 1
	done
}
# shellcheck disable=SC2016 # Match the script's literal text.
grep -vE '^[[:space:]]*#' scripts/gated-test.sh | grep -qF '"${GO:-go}" test -count=1 -json ' ||
	{ echo "FAIL: scripts/gated-test.sh's go test does not run with -count=1"; fail=1; }
# shellcheck disable=SC2016 # Match the script's literal text.
grep -vE '^[[:space:]]*#' scripts/gated-test.sh | grep -qF -- '-timeout "${TEGO_TEST_TIMEOUT:-30m}" "$@"' ||
	{ echo "FAIL: scripts/gated-test.sh's go test does not give the package alarm an explicit bound, before the caller's ARGS"; fail=1; }
# shellcheck disable=SC2016 # Match the script's literal text.
while IFS= read -r l; do
	fresh_tests "$l" || { echo "FAIL: scripts/precommit.sh or its runner runs go test without -count=1: $l"; fail=1; }
done < <(grep -hE '(\$GO|\$\{GO[^}]*\}|(^|[^[:alnum:]_])go)"? test( |$)' scripts/precommit.sh scripts/precommit-runner.sh | grep -vE '^[[:space:]]*#')
while IFS= read -r l; do
	fresh_tests "$l" || { echo "FAIL: $ci runs go test without -count=1: ${l#"${l%%[![:space:]]*}"}"; fail=1; }
done < <(grep -E '(^|[ /])go test( |$)' "$ci" | grep -vE '^[[:space:]]*#')
# make test and make integration run through gated-test.sh (11 holds them to it); make race calls go test itself.
while IFS= read -r l; do
	[[ "$l" == *"-count=1"* ]] || { echo "FAIL: make race runs go test without -count=1: $l"; fail=1; }
done < <(make -n race 2>&1 | grep ' test ')

# 12. ci.yml and container.yml do not rerun on the v* tag release.sh pushes after ci is green (release.yml gates on
#     that run), and they do run on a branch push: with tags-ignore and no branches key GitHub starts a push run for
#     tags only, so main would get no run.
#     ci.yml's push run is main's alone (a pull request's own run covers every other branch's commits, and a second
#     run of the same jobs on the branch's push was most of the queue); container.yml's still runs on every branch.
for w in "$ci" .github/workflows/container.yml; do
	on="$(sed -n '/^on:/,/^permissions:/p' "$w")"
	grep -qE "^    tags-ignore: *\[.v\*.\]" <<<"$on" || { echo "FAIL: $w's push trigger does not ignore v* tags"; fail=1; }
	if [ "$w" = "$ci" ]; then
		grep -qE "^    branches: *\[main\]$" <<<"$on" || { echo "FAIL: $w's push trigger is not main alone, so a branch push runs the workflow twice beside its pull request"; fail=1; }
	else
		grep -qE "^    branches: *\[.\*\*.\]" <<<"$on" || { echo "FAIL: $w's push trigger names no branches, so a branch push runs nothing"; fail=1; }
	fi
	grep -qE "^  pull_request:" <<<"$on" || { echo "FAIL: $w has no pull_request trigger: the required checks are those of the pull request's own run"; fail=1; }
done

# 22. the reproducible job's own script, against a stand-in goreleaser that behaves as the real one does with three
#     builds: it writes dist/<id>_linux_amd64_v1/<binary> and ignores --output, with exit 0 and no file (the job once
#     read --output's path, so it failed on every run and never compared a binary). The script passes when the two
#     builds match and fails when any one binary differs or is missing, each case proving one binary is compared.
#     The step ends at a blank line or at the first line indented less than its own keys (the next step, or its
#     comment): it is not the job's last step, and the next one's YAML is not shell.
repro="$(sed -n '/- name: build the release target twice and compare/,/^$\|^ \{0,7\}[^ ]/{/^ \{0,7\}[^ ]/!p}' "$ci" | sed -n '/^        run: |$/,$p' | sed '1d;/^$/d;s/^ \{10\}//')"
[ -n "$repro" ] || { echo "FAIL: $ci has no reproducible step to run"; fail=1; }
rd="$(mktemp -d)"
mkdir -p "$rd/bin" "$rd/src/scripts"
cat >"$rd/bin/goreleaser" <<'STUB'
#!/bin/sh
# The bytes depend on the directory only for the binary named by REPRO_DIFFERS; REPRO_MISSING is never written.
for b in tego tego-control; do
	[ "$b" = "${REPRO_MISSING:-}" ] && continue
	mkdir -p "dist/${b}_linux_amd64_v1"
	if [ "$b" = "${REPRO_DIFFERS:-}" ]; then pwd; else echo same; fi >"dist/${b}_linux_amd64_v1/$b"
done
echo x >>"$REPRO_RUNS"
STUB
printf '#!/bin/sh
exit 0
' >"$rd/src/scripts/check-control-pin.sh"
chmod +x "$rd/bin/goreleaser" "$rd/src/scripts/check-control-pin.sh"
# repro_run DIFFERS MISSING: the job's script in a fresh runner directory; its exit status is the result.
repro_run() (
	rm -rf "$rd/tmp" "$rd/src/dist" "$rd/runs"
	mkdir "$rd/tmp"
	cd "$rd/src" && RUNNER_TEMP="$rd/tmp" REPRO_RUNS="$rd/runs" REPRO_DIFFERS=$1 REPRO_MISSING=$2 PATH="$rd/bin:$PATH" \
		bash -c "$repro" >"$rd/out" 2>&1
)
if ! repro_run "" ""; then
	echo "FAIL: $ci's reproducible step failed on two identical builds:"; sed 's/^/    /' "$rd/out"; fail=1
elif [ "$(wc -l <"$rd/runs")" -ne 2 ]; then
	echo "FAIL: $ci's reproducible step did not build twice"; fail=1
fi
for b in tego tego-control; do
	repro_run "$b" "" && { echo "FAIL: $ci's reproducible step passed with two different $b binaries"; fail=1; }
	repro_run "" "$b" && { echo "FAIL: $ci's reproducible step passed with no $b binary"; fail=1; }
done
rm -rf "$rd"

# 23. the tag name stops at the gate's shape check, its first command, before any gh call or any later job passes it
#     on; every step runs it through env, and make through the environment (release_test.sh holds the Makefile to it).
gate="$(sed -n '/^  gate:/,/^  release:/p' .github/workflows/release.yml)"
shape="$(sed -n '/^ *set -euo pipefail$/{n;s/^ *//;p;q}' <<<"$gate")"
# shellcheck disable=SC2016 # Match the workflow's literal text.
[[ "$shape" == *'[[ "$TAG" =~ '* ]] || { echo "FAIL: release.yml's gate does not start with the tag's shape check: $shape"; fail=1; }
for t in v1.2.3 v0.1.0-rc.1; do
	TAG=$t bash -c "$shape" >/dev/null 2>&1 || { echo "FAIL: release.yml's gate refuses the tag $t"; fail=1; }
done
# shellcheck disable=SC2016 # Literal tag names.
for t in 'v0.1.0$(id)' 'v0.1.0";id;"' 'v0.1.0;id' "v0.1.0'" 'v1.2' 'latest' 'v1.2.3-' 'v1.2.3+x' $'v1.2.3\nv1.2.3'; do
	if TAG=$t bash -c "$shape" >/dev/null 2>&1; then echo "FAIL: release.yml's gate takes the tag $t"; fail=1; fi
done
if grep -nE 'make [^#]*VERSION=|VERSION=.*\$\{\{' .github/workflows/release.yml; then
	echo "FAIL: release.yml gives make a tag on its command line or pastes one, where make would expand it"; fail=1
fi
# shellcheck disable=SC2016 # Match the Makefile's literal text.
if sed -n '/^preset-freeze:/,/^[^[:space:]]/p' Makefile | grep -q '\$(VERSION)'; then
	echo "FAIL: the Makefile's preset-freeze pastes \$(VERSION) into its recipe"; fail=1
fi

# 24. the installer and the Lima template are release assets (the one-line installs fetch them from
#     releases/latest/download) and are in the checksums file, so the signature over it and the attestations of what it
#     lists cover them; release.extra_files alone uploads them and adds nothing to it.
sums="$(sed -n '/^checksum:/,/^[a-z#]/p' .goreleaser.yaml)"
assets="$(sed -n '/^release:/,/^[a-z#]/p' .goreleaser.yaml)"
for f in release-stamped/install.sh release-stamped/install.ps1 release-stamped/tego.yaml; do
	grep -qE "^ +- glob: \./$f\$" <<<"$sums" || { echo "FAIL: .goreleaser.yaml's checksum section does not list $f"; fail=1; }
	grep -qE "^ +- glob: \./$f\$" <<<"$assets" || { echo "FAIL: .goreleaser.yaml's release section does not ship $f"; fail=1; }
done
# The stamped copies exist only when the before hook wrote them, with the tag being released.
grep -qF -- '- ./scripts/stamp-installers.sh {{ .Tag }} release-stamped' <(sed -n '/^before:/,/^builds:/p' .goreleaser.yaml) ||
	{ echo "FAIL: .goreleaser.yaml's before hook does not stamp the installers with the tag"; fail=1; }

# 13. govulncheck stays in the read-only reproduction job, away from release asset writes.
if sed -n '/^  release:/,/^  reproduce:/p' .github/workflows/release.yml | grep -q 'govulncheck@'; then
	echo "FAIL: release.yml runs govulncheck in the release job, beside the release asset write token"; fail=1
fi
sed -n '/^  reproduce:/,/^  container:/p' .github/workflows/release.yml | grep -q 'govulncheck@' ||
	{ echo "FAIL: release.yml's reproduce job does not run govulncheck"; fail=1; }

# 14. every Makefile target `make help` lists (a "##" comment) is phony: a file of a target's name at the root would
#     otherwise make it "up to date" and skip its recipe (deadcode-report-test was once left out).
phony=" $(sed -n 's/^\.PHONY://p' Makefile | tr '\n' ' ') "
while IFS= read -r target; do
	case "$phony" in *" $target "*) ;; *) echo "FAIL: Makefile target $target is not in a .PHONY line"; fail=1 ;; esac
done < <(sed -n 's/^\([A-Za-z0-9_-]*\):.*##.*/\1/p' Makefile)

# 15. the unit tests only a -tags tegotesthooks build compiles run in precommit and in CI's
#     build-test over the same packages: every package with a test file behind that tag is named by both, as a whole
#     word: ./internal/runtime/enforce/landlock/ does not name ./internal/runtime/enforce/ (it once passed for it).
hook_test_packages() {
	local f
	while IFS= read -r f; do
		case "$f" in archive/*) continue ;; esac
		# A negated tag is a production-only boundary test, not a hook-only test.
		grep -qE '^//go:build.*[[:space:](&|]tegotesthooks([[:space:])&|]|$)' "$f" && dirname "$f"
	done < <(./scripts/tree-files.sh | tr '\0' '\n' | grep '_test\.go$') | sort -u
}
for pkg in $(hook_test_packages); do
	for f in scripts/precommit.sh "$ci"; do
		case "$f" in
		scripts/precommit.sh) where='the pc_add "unit tests (-tags tegotesthooks)" line' ;;
		*) where='the "unit (-tags tegotesthooks)" step of build-test' ;;
		esac
		grep -qE -- "-tags tegotesthooks.* \./${pkg//./\\.}/( |\$)" "$f" ||
			{ echo "FAIL: $f does not run ./$pkg/ with -tags tegotesthooks, which holds tests only that tag compiles: add it to $where"; fail=1; }
	done
done

# 16. no GitHub namespace but the repository's own owner is named as an owner or a homepage.
while IFS= read -r line; do
	echo "FAIL: .goreleaser.yaml names a GitHub namespace other than attention-span-ai: $line"; fail=1
done < <(grep -nE '^ *(owner: |homepage: https://github\.com/)' .goreleaser.yaml | grep -v 'attention-span-ai')

rp="$(sed -n '/^  reproduce:/,/^  container:/p' .github/workflows/release.yml)"

# 18. the checksums artifact downloads flat, where reproduce looks: upload-artifact roots several paths at their
#     common ancestor, so every path it is handed must sit directly in dist/, beside the checksums file (one in
#     $RUNNER_TEMP would root it at the runner's work directory, and reproduce would find neither file).
up="$(sed -n '/name: hand the checksums file to reproduce/,/if-no-files-found:/p' .github/workflows/release.yml |
	sed -n '/^ *path: |/,/if-no-files-found:/p' | sed '1d;$d;s/^ *//')"
[ -n "$up" ] || { echo "FAIL: release.yml hands reproduce no checksums artifact paths"; fail=1; }
while IFS= read -r p; do
	[ -n "$p" ] || continue
	# shellcheck disable=SC2016 # a literal GitHub expression in release.yml, never expanded by the shell
	case "$p" in
	'${{ steps.sums.outputs.path }}') ;;
	dist/*/* | dist/) echo "FAIL: release.yml's checksums artifact path $p is not directly in dist/"; fail=1 ;;
	dist/*) [[ "$rp" == *"\$RUNNER_TEMP/published/${p#dist/}"* ]] ||
		{ echo "FAIL: release.yml's reproduce job does not read ${p#dist/} from the downloaded artifact's top level"; fail=1; } ;;
	*) echo "FAIL: release.yml's checksums artifact path $p is outside dist/, so the artifact does not download flat"; fail=1 ;;
	esac
done <<<"$up"

# 25. Execute the release image's own scripts: stable aliases never move on a prerelease, and no changed,
# missing binary reaches Docker. The Go release workflow tests cover isolated signing and its identity;
# real keyless signing and registry operations still need a tag run on GitHub.
workflow_run() {
	awk -v name="$1" '
		$0 == "      - name: " name {found=1; next}
		found && /^      - / {exit}
		found && /^        run: \|$/ {body=1; next}
		body {sub(/^          /, ""); print}
	' .github/workflows/release.yml
}
image_meta="$(workflow_run 'image tags and OCI metadata')"
image_verify="$(workflow_run "verify the image's binaries against the release")"
image_publish="$(workflow_run 'publish the release with its image digest')"
for body in "$image_meta" "$image_verify" "$image_publish"; do
	[ -n "$body" ] || { echo "FAIL: missing release image script"; fail=1; }
done
im="$(mktemp -d)"
mkdir -p "$im/bin" "$im/container-binaries"
for tag in v0.1.0 v12.34.56 v0.1.0-rc.1; do
	TAG=$tag IMAGE=ghcr.io/attention-span-ai/tego GITHUB_OUTPUT="$im/meta" bash -c "$image_meta" >"$im/out" 2>&1 || fail=1
	tags="$(sed -n '/^tags<<TAGS$/,/^TAGS$/p' "$im/meta" | sed '1d;$d')"
	version="${tag#v}"
	want="ghcr.io/attention-span-ai/tego:$version"
	if [[ "$tag" != *-* ]]; then want+=$'\n'"ghcr.io/attention-span-ai/tego:${version%.*}"$'\n'"ghcr.io/attention-span-ai/tego:latest"; fi
	[ "$tags" = "$want" ] || { echo "FAIL: image tags for $tag: $tags"; fail=1; }
	rm -f "$im/meta"
done
image_fixture() {
	local arch bin hash
	: >"$im/container-binaries/tego_0.1.0_checksums.txt"
	for arch in amd64 arm64; do
		mkdir -p "$im/container-binaries/$arch"
		printf 'control %s\n' "$arch" >"$im/container-binaries/$arch/tego-control"
		hash="$(sha256sum "$im/container-binaries/$arch/tego-control" | cut -d' ' -f1)"
		printf 'tego pins %s\n' "$hash" >"$im/container-binaries/$arch/tego"
		for bin in tego tego-control; do
			hash="$(sha256sum "$im/container-binaries/$arch/$bin" | cut -d' ' -f1)"
			printf '%s  %s_0.1.0_linux_%s\n' "$hash" "$bin" "$arch" >>"$im/container-binaries/tego_0.1.0_checksums.txt"
		done
	done
}
image_check() (
	RUNNER_TEMP="$im" GITHUB_WORKSPACE="$PWD" TAG=v0.1.0 \
		PATH="$im/bin:$PATH" bash -c "$image_verify" >"$im/out" 2>&1
)
image_fixture
if ! image_check; then echo "FAIL: image refuses verified release binaries"; cat "$im/out"; fail=1; fi
for arch in amd64 arm64; do
	for bin in tego tego-control; do
		image_fixture
		printf corrupt >>"$im/container-binaries/$arch/$bin"
		if image_check; then echo "FAIL: image accepts changed $arch/$bin"; fail=1; fi
		image_fixture
		rm "$im/container-binaries/$arch/$bin"
		if image_check; then echo "FAIL: image accepts missing $arch/$bin"; fail=1; fi
	done
done
image_fixture
sed -i '/tego-control_0.1.0_linux_arm64/d' "$im/container-binaries/tego_0.1.0_checksums.txt"
if image_check; then echo "FAIL: image accepts a binary absent from the checksums"; fail=1; fi
image_fixture
# Correct checksums alone cannot excuse a broken handoff pin.
printf 'broken pin\n' >"$im/container-binaries/amd64/tego"
hash="$(sha256sum "$im/container-binaries/amd64/tego" | cut -d' ' -f1)"
sed -i "s/^[^ ]*  tego_0.1.0_linux_amd64$/$hash  tego_0.1.0_linux_amd64/" "$im/container-binaries/tego_0.1.0_checksums.txt"
if image_check; then echo "FAIL: image accepts a pair with no control pin"; fail=1; fi

# Publication preserves the changelog notes, appends the image's digest and refuses a missing digest.
cat >"$im/bin/gh" <<'STUB'
#!/bin/bash
set -euo pipefail
case "$1 $2" in
	'release upload') [ -s "$4" ] && [ "${IMAGE_UPLOAD_FAIL:-0}" = 0 ] ;;
	'release view')
		if [ -f "$IMAGE_NOTES.edited" ]; then cat "$IMAGE_NOTES"; else printf 'Existing changelog notes\n'; fi ;;
	'release edit')
		: >"$IMAGE_NOTES.edited"
		while [ "$#" -gt 0 ]; do
			if [ "$1" = --notes-file ]; then cp "$2" "$IMAGE_NOTES"; fi
			shift
		done ;;
	*) exit 1 ;;
esac
STUB
chmod +x "$im/bin/gh"
mkdir -p "$im/release-signatures" "$im/release-notes"
printf 'Existing changelog notes\n' >"$im/release-notes/release-notes.md"
printf 'inert bundle\n' >"$im/release-signatures/tego_0.1.0_checksums.txt.sigstore.json"
digest="sha256:$(printf '%064d' 1)"
if ! RUNNER_TEMP="$im" TAG=v0.1.0 GITHUB_REPOSITORY=Attention-Span-AI/Tego DIGEST="$digest" \
	IMAGE_NOTES="$im/notes" PATH="$im/bin:$PATH" bash -c "$image_publish" >"$im/out" 2>&1 ||
	! grep -q '^Existing changelog notes$' "$im/notes" || ! grep -qF "ghcr.io/attention-span-ai/tego@$digest" "$im/notes"; then
	echo "FAIL: release notes lose the changelog or image digest"; cat "$im/out"; fail=1
fi
if RUNNER_TEMP="$im" TAG=v0.1.0 GITHUB_REPOSITORY=Attention-Span-AI/Tego DIGEST='' \
	IMAGE_NOTES="$im/notes" PATH="$im/bin:$PATH" bash -c "$image_publish" >"$im/out" 2>&1; then
	echo "FAIL: release publishes without an image digest"; fail=1
fi
rm -f "$im/notes.edited"
if RUNNER_TEMP="$im" TAG=v0.1.0 GITHUB_REPOSITORY=Attention-Span-AI/Tego DIGEST="$digest" IMAGE_UPLOAD_FAIL=1 \
	IMAGE_NOTES="$im/notes" PATH="$im/bin:$PATH" bash -c "$image_publish" >"$im/out" 2>&1 || [ -f "$im/notes.edited" ]; then
	echo "FAIL: release publishes after a signature upload failure"; fail=1
fi
rm "$im/release-signatures/tego_0.1.0_checksums.txt.sigstore.json"
if RUNNER_TEMP="$im" TAG=v0.1.0 GITHUB_REPOSITORY=Attention-Span-AI/Tego DIGEST="$digest" \
	IMAGE_NOTES="$im/notes" PATH="$im/bin:$PATH" bash -c "$image_publish" >"$im/out" 2>&1 || [ -f "$im/notes.edited" ]; then
	echo "FAIL: release publishes without a checksum signature"; fail=1
fi
rm -rf "$im"

# 21. precommit.sh's runner (scripts/precommit-runner.sh): steps are reported in the order they were added whatever
#     finished first, with their output; a failing step fails the run; a killed step (a command killed by a signal,
#     or a job whose shell was killed, and the steps after it in that job) is a FAIL, never ok; TEGO_PRECOMMIT_JOBS=1
#     runs the steps one after another in the order added.
# runner JOBS OUT: runs a fixed set of steps with PC_JOBS=JOBS, its output in OUT, the order steps ended in OUT.order.
# shellcheck disable=SC2329 # the steps are called by name, through pc_add
runner() (
	PC_JOBS=$1 PC_TMP="$(mktemp -d)"
	order=$2.order
	trap 'rm -rf "$PC_TMP"' EXIT
	: >"$order"
	# shellcheck source=scripts/precommit-runner.sh
	. ./scripts/precommit-runner.sh
	s_slow() { sleep 0.5; echo "slow output"; echo a >>"$order"; printf 'ok  \tgithub.com/attention-span-ai/tego/%s\t%s\n' x/quick 9.9s x/slow 12.7s x/slower 340.2s; }
	s_fast() { echo b >>"$order"; }
	s_fail() { echo "the failure's own output"; echo c >>"$order"; return 3; }
	s_signal() { echo d >>"$order"; sh -c 'kill -9 $$'; }
	s_job_killed() { kill -9 "$BASHPID"; }
	s_after() { echo f >>"$order"; }
	s_report() { echo "a report line"; return 1; }
	pc_add static a "a-slow" step s_slow
	pc_add static b "b-fast" step s_fast
	pc_add static c "c-fail" step s_fail
	pc_add static d "d-signal" step s_signal
	pc_add static - "e-note" note "a note's text"
	pc_add static r "r-report" report s_report
	if [ "$PC_JOBS" -gt 1 ]; then
		pc_add static k "k-job-killed" step s_job_killed
		pc_add static k "k-never-ran" step s_fast
	fi
	pc_add tests f "f-next-phase" step s_after
	pc_run static
	pc_run tests
	pc_finish
	echo "rc=$?"
) >"$2" 2>&1
rt="$(mktemp -d)"
for jobs in 1 4; do
	out="$rt/out-$jobs"
	runner "$jobs" "$out"
	want="a-slow b-fast c-fail d-signal e-note r-report"
	[ "$jobs" = 1 ] || want="$want k-job-killed k-never-ran"
	got="$(grep -oE '^[a-z]-[a-z-]+' "$out" | tr '\n' ' ')"
	[ "$got" = "$want f-next-phase " ] || { echo "FAIL: runner with $jobs job(s) reported steps in the order '$got', want '$want f-next-phase '"; fail=1; }
	grep -qE '^a-slow +ok \([0-9]+s\)$' "$out" || { echo "FAIL: runner with $jobs job(s) did not report a-slow ok with its duration"; fail=1; }
	grep -A1 '^a-slow ' "$out" | grep -qx '    slowest packages: x/slower 340s, x/slow 12s' ||
		{ echo "FAIL: runner with $jobs job(s) did not name a-slow's slowest packages under its result"; fail=1; }
	grep -q 'slow output' "$out" && { echo "FAIL: runner with $jobs job(s) printed a passing step's output"; fail=1; }
	if ! grep -qE '^c-fail +FAIL' "$out" || ! grep -q "^    the failure's own output" "$out"; then
		echo "FAIL: runner with $jobs job(s) did not report c-fail as FAIL with its output"; fail=1
	fi
	grep -qE '^d-signal +FAIL' "$out" || { echo "FAIL: runner with $jobs job(s) did not fail a step killed by a signal"; fail=1; }
	grep -qE "^e-note +a note's text\$" "$out" || { echo "FAIL: runner with $jobs job(s) did not print the note"; fail=1; }
	grep -qE '^r-report +a report line$' "$out" || { echo "FAIL: runner with $jobs job(s) did not print the report's line"; fail=1; }
	if [ "$jobs" -gt 1 ]; then
		if ! grep -qE '^k-job-killed +FAIL' "$out" || ! grep -qE '^k-never-ran +FAIL' "$out"; then
			echo "FAIL: runner with $jobs jobs reported a killed job's steps as anything but FAIL"; fail=1
		fi
		[ "$(head -n 1 "$out.order")" != a ] || { echo "FAIL: runner with $jobs jobs did not run b-fast while a-slow ran"; fail=1; }
		grep -q 'precommit: failed: c-fail d-signal k-job-killed k-never-ran$' "$out" ||
			{ echo "FAIL: runner with $jobs jobs did not name every failed step in its verdict"; fail=1; }
	else
		[ "$(tr '\n' ' ' <"$out.order")" = "a b c d f " ] || { echo "FAIL: runner with 1 job ran the steps in the order '$(tr '\n' ' ' <"$out.order")'"; fail=1; }
		grep -q 'precommit: failed: c-fail d-signal$' "$out" || { echo "FAIL: runner with 1 job did not name every failed step in its verdict"; fail=1; }
	fi
	grep -qx 'rc=1' "$out" || { echo "FAIL: runner with $jobs job(s) passed a run with failed steps"; fail=1; }
	grep -q 'every step passed' "$out" && { echo "FAIL: runner with $jobs job(s) said every step passed"; fail=1; }
done
# A run whose steps all pass says so and exits 0.
if ! (
	PC_JOBS=3 PC_TMP="$rt/pass"
	mkdir "$PC_TMP"
	# shellcheck source=scripts/precommit-runner.sh
	. ./scripts/precommit-runner.sh
	pc_add static a "a" step true
	pc_add static b "b" step true
	pc_run static
	pc_finish
) >"$rt/pass.out" 2>&1 || ! grep -qx 'precommit: every step passed' "$rt/pass.out"; then
	echo "FAIL: runner did not pass a run whose steps passed: $(cat "$rt/pass.out")"; fail=1
fi
# A step whose phase is never run (here "tests"), and a failed step after it, fail the run: neither is left out of
# the verdict. A step with an unknown phase is refused and fails the run. A word holding a space or a * reaches the
# command as one word. PC_FIRST's job starts first; the print order stays the order added. PC_VERDICT is the pass line.
if (
	PC_JOBS=4 PC_TMP="$rt/never"
	mkdir "$PC_TMP"
	# shellcheck source=scripts/precommit-runner.sh
	. ./scripts/precommit-runner.sh
	pc_add static a "a" step true
	pc_add tests b "b-unrun" step true
	pc_add static c "c-fail-after" step false
	pc_run static
	pc_finish
) >"$rt/never.out" 2>&1; then
	echo "FAIL: runner passed a run with a step whose phase never ran: $(cat "$rt/never.out")"; fail=1
fi
grep -qE '^b-unrun +FAIL \(never ran' "$rt/never.out" || { echo "FAIL: runner did not report the never-run step: $(cat "$rt/never.out")"; fail=1; }
grep -qE '^c-fail-after +FAIL' "$rt/never.out" || { echo "FAIL: runner hid a failed step after a never-run one: $(cat "$rt/never.out")"; fail=1; }
grep -q 'every step passed' "$rt/never.out" && { echo "FAIL: runner said every step passed over a never-run step"; fail=1; }
if (
	PC_JOBS=2 PC_TMP="$rt/phase"
	mkdir "$PC_TMP"
	# shellcheck source=scripts/precommit-runner.sh
	. ./scripts/precommit-runner.sh
	pc_add statc a "a-typo" step true
	pc_add static b "b" step true
	pc_run static
	pc_finish
) >"$rt/phase.out" 2>&1; then
	echo "FAIL: runner passed a run with a step of an unknown phase: $(cat "$rt/phase.out")"; fail=1
fi
# A step that cannot run is reported as NOT RUN with its reason, the verdict names it and never says every step
# passed, and the run exits 3 (no failure, no full gate); a failed step still wins with 1.
notrun_out="$(
	PC_JOBS=2 PC_TMP="$rt/notrun"
	mkdir "$PC_TMP"
	# shellcheck source=scripts/precommit-runner.sh
	. ./scripts/precommit-runner.sh
	pc_add static a "a-ok" step true
	pc_add static - "c-chrome" notrun "no google-chrome on this machine"
	pc_add tests b "b-ok" step true
	pc_run static
	pc_run tests
	pc_finish
	echo "rc=$?"
)"
grep -qE '^c-chrome +NOT RUN: no google-chrome on this machine$' <<<"$notrun_out" || { echo "FAIL: runner did not report the step that could not run: $notrun_out"; fail=1; }
grep -q 'every step passed' <<<"$notrun_out" && { echo "FAIL: runner said every step passed over a step that did not run: $notrun_out"; fail=1; }
grep -q 'NOT RUN: c-chrome (no google-chrome on this machine)' <<<"$notrun_out" || { echo "FAIL: the verdict does not name the step that did not run: $notrun_out"; fail=1; }
grep -qx 'rc=3' <<<"$notrun_out" || { echo "FAIL: runner did not exit 3 over a step that did not run: $notrun_out"; fail=1; }
notrun_fail_out="$(
	PC_JOBS=1 PC_TMP="$rt/notrunfail"
	mkdir "$PC_TMP"
	# shellcheck source=scripts/precommit-runner.sh
	. ./scripts/precommit-runner.sh
	pc_add static - "c-chrome" notrun "no google-chrome on this machine"
	pc_add static b "b-fail" step false
	pc_run static
	pc_finish 2>&1
	echo "rc=$?"
)"
grep -qx 'rc=1' <<<"$notrun_fail_out" || { echo "FAIL: a failed step did not win over a step that did not run: $notrun_fail_out"; fail=1; }
# shellcheck disable=SC2329 # called by name, through pc_add
nargs() { echo "$# [$1] [$2]"; }
args_out="$(
	PC_JOBS=1 PC_TMP="$rt/args"
	mkdir "$PC_TMP"
	# shellcheck source=scripts/precommit-runner.sh
	. ./scripts/precommit-runner.sh
	pc_add static x "x" step nargs "a b" '*'
	pc_run static >/dev/null
	cat "$PC_TMP/0.out"
)"
[ "$args_out" = "2 [a b] [*]" ] || { echo "FAIL: runner split or globbed a step's words: '$args_out'"; fail=1; }
# A step's function reads the script's variables by their own names: the runner's, which every function it calls sees as
# well, all begin with pc_. Once with the steps one after another and once side by side, which are two paths in pc_run.
# shellcheck disable=SC2031,SC2154,SC2329 # set in the subshell below; called by name, through pc_add
own_names() { echo "${start[*]} $i $j $k $n $rc $phases $running $next $first ${queue[*]} ${keys[*]} ${started[*]}"; }
for names_jobs in 1 2; do
	names_out="$(
		PC_JOBS=$names_jobs PC_TMP="$rt/names$names_jobs"
		mkdir "$PC_TMP"
		# shellcheck source=scripts/precommit-runner.sh
		. ./scripts/precommit-runner.sh
		# shellcheck disable=SC2034 # read by own_names
		start=(-exec "a b") i=I j=J k=K n=N rc=RC phases=P running=R next=X first=F queue=(q u) keys=(k y) started=(s t)
		pc_add static x "x" step own_names
		pc_run static >/dev/null
		cat "$PC_TMP/0.out"
	)"
	[ "$names_out" = "-exec a b I J K N RC P R X F q u k y s t" ] ||
		{ echo "FAIL: with PC_JOBS=$names_jobs a step does not see the script's own variables: '$names_out'"; fail=1; }
done
first_out="$(
	# shellcheck disable=SC2030,SC2034 # this subshell's own settings, read by the sourced runner
	PC_JOBS=1 PC_TMP="$rt/first" PC_FIRST=long PC_VERDICT="custom verdict"
	mkdir "$PC_TMP"
	# shellcheck source=scripts/precommit-runner.sh
	. ./scripts/precommit-runner.sh
	pc_add static short "short" step true
	pc_add static long "long" step true
	PC_JOBS=2
	pc_run static
	pc_finish
)"
[ "$(grep -oE '^(short|long)' <<<"$first_out" | tr '\n' ' ')" = "short long " ] ||
	{ echo "FAIL: PC_FIRST changed the print order: $first_out"; fail=1; }
grep -qx 'custom verdict' <<<"$first_out" || { echo "FAIL: runner did not print PC_VERDICT as its pass line: $first_out"; fail=1; }
# pc_run with two phases runs their jobs side by side: each of these two steps waits for the file the other makes, so
# they pass only together. With one job the steps of both phases run one after another in the order added.
together_out="$(
	# shellcheck disable=SC2030,SC2034 # this subshell's own settings, read by the sourced runner
	PC_JOBS=2 PC_TMP="$rt/together" PC_FIRST=
	mkdir "$PC_TMP"
	# shellcheck source=scripts/precommit-runner.sh
	. ./scripts/precommit-runner.sh
	# shellcheck disable=SC2329 # run by the runner, by its name
	s_meet() {
		: >"$PC_TMP/$1.here"
		for _ in $(seq 1 600); do
			[ ! -e "$PC_TMP/$2.here" ] || return 0
			sleep 0.05
		done
		echo "$2 never ran beside $1"
		return 1
	}
	pc_add tests one "one" step s_meet one two
	pc_add integration two "two" step s_meet two one
	pc_run tests integration
	pc_finish
)"
grep -qx 'precommit: every step passed' <<<"$together_out" || { echo "FAIL: pc_run did not run the jobs of two phases together: $together_out"; fail=1; }
serial_out="$(
	# shellcheck disable=SC2030,SC2034 # this subshell's own settings, read by the sourced runner
	PC_JOBS=1 PC_TMP="$rt/serial" PC_FIRST=two
	mkdir "$PC_TMP"
	# shellcheck source=scripts/precommit-runner.sh
	. ./scripts/precommit-runner.sh
	# shellcheck disable=SC2329 # run by the runner, by its name
	s_note() { echo "$1" >>"$PC_TMP/ran"; }
	pc_add tests one "one" step s_note one
	pc_add integration two "two" step s_note two
	pc_add tests three "three" step s_note three
	pc_run tests integration >/dev/null
	pc_finish >/dev/null
	tr '\n' ' ' <"$PC_TMP/ran"
)"
[ "$serial_out" = "one two three " ] || { echo "FAIL: pc_run with one job ran the steps of two phases as '$serial_out', want them in the order added"; fail=1; }
# The default job count reads what the gate's cgroups have left, and the page cache charged to them is not used
# memory: the slice's cache from earlier builds left a gate serial with nothing else running. The fixture stands in
# for /proc/meminfo (64 GB free) and for this process's cgroup, in $rt.
default_jobs_with() (
	# shellcheck disable=SC2034 # read by default_jobs, which the next line defines
	PC_SYSROOT=$1
	eval "$(sed -n '/^default_jobs() {/,/^}/p' scripts/precommit.sh)"
	default_jobs 2>"${2:-/dev/null}"
)
cgleaf="$rt/sys/sys/fs/cgroup$(sed -n 's/^0:://p' /proc/self/cgroup)"
mkdir -p "$cgleaf" "$rt/sys/proc"
gib=1073741824
echo 'MemAvailable: 67108864 kB' >"$rt/sys/proc/meminfo"
echo $((10 * gib)) >"$cgleaf/memory.max"
echo $((10 * gib - gib / 2)) >"$cgleaf/memory.current"
[ "$(default_jobs_with "$rt/sys")" = 1 ] || { echo "FAIL: default_jobs took more than 1 job with half a GB left in the cgroup"; fail=1; }
# 8.5 GB left after the cache: GB/2 is 4, so the cores decide below that.
want_jobs=$(($(nproc) / 2))
[ "$want_jobs" -le 4 ] || want_jobs=4
[ "$want_jobs" -ge 1 ] || want_jobs=1
echo "inactive_file $((8 * gib))" >"$cgleaf/memory.stat"
got_jobs="$(default_jobs_with "$rt/sys")"
[ "$got_jobs" = "$want_jobs" ] || { echo "FAIL: default_jobs took $got_jobs job(s) with 8 GB of inactive page cache, want $want_jobs"; fail=1; }
# The one-minute load average limits the job count too (a gate that starts on a busy machine took half its cores on
# top of the work already there): idle cores/2, never below 1; a load that cannot be read is no limit. The gate's log
# line says what each limit allowed and which one decided.
ncpu=$(nproc)
if [ "$ncpu" -ge 4 ]; then
	echo "$((ncpu - 2)).50 0.00 0.00 1/100 1" >"$rt/sys/proc/loadavg"
	[ "$(default_jobs_with "$rt/sys" "$rt/why")" = 1 ] || { echo "FAIL: default_jobs took more than 1 job with $((ncpu - 2)).5 of $ncpu cpus busy"; fail=1; }
	grep -q 'load .* the lowest decides: load$' "$rt/why" || { echo "FAIL: default_jobs did not name the load as the limit: $(cat "$rt/why")"; fail=1; }
	echo "0.00 0.00 0.00 1/100 1" >"$rt/sys/proc/loadavg"
	[ "$(default_jobs_with "$rt/sys" "$rt/why")" = "$want_jobs" ] || { echo "FAIL: default_jobs took fewer than $want_jobs job(s) on an idle machine"; fail=1; }
	grep -q 'one-minute load 0.00 (allows ' "$rt/why" || { echo "FAIL: default_jobs's line does not show the load: $(cat "$rt/why")"; fail=1; }
	echo "$((ncpu + 8)).00 0.00 0.00 1/100 1" >"$rt/sys/proc/loadavg"
	[ "$(default_jobs_with "$rt/sys")" = 1 ] || { echo "FAIL: default_jobs took more than 1 job with the load above the cpu count"; fail=1; }
fi
echo "unreadable" >"$rt/sys/proc/loadavg"
[ "$(default_jobs_with "$rt/sys" "$rt/why")" = "$want_jobs" ] || { echo "FAIL: an unreadable load changed the job count"; fail=1; }
grep -q 'one-minute load unknown (allows no limit)' "$rt/why" || { echo "FAIL: default_jobs did not say the load was unknown: $(cat "$rt/why")"; fail=1; }
rm -f "$rt/sys/proc/loadavg"
# precommit.sh logs the choice: what each limit allowed (or that TEGO_PRECOMMIT_JOBS decided), before any step.
for logged in 'the lowest decides' "as TEGO_PRECOMMIT_JOBS says"; do
	grep -q "$logged" scripts/precommit.sh || { echo "FAIL: precommit.sh does not log what decided the job count ('$logged')"; fail=1; }
done
# An interrupt stops what a running step started, not only the job's shell (go test and golangci-lint kept running
# after Ctrl-C): pc_stop from the EXIT trap, as precommit.sh sets it.
pidf="$rt/sleep.pid"
(
	PC_JOBS=2 PC_TMP="$rt/stop"
	mkdir "$PC_TMP"
	# shellcheck source=scripts/precommit-runner.sh
	. ./scripts/precommit-runner.sh
	trap 'pc_stop' EXIT
	trap 'exit 130' INT TERM
	# shellcheck disable=SC2329 # called by name, through pc_add
	s_sleep() { sleep 300 & echo "$!" >"$pidf"; wait; }
	pc_add static s "s-sleep" step s_sleep
	pc_run static
) >/dev/null 2>&1 &
stopper=$!
for _ in $(seq 1 50); do [ -s "$pidf" ] && break; sleep 0.1; done
kill -TERM "$stopper" 2>/dev/null
wait "$stopper" 2>/dev/null
sleeper="$(cat "$pidf" 2>/dev/null)"
if [ -z "$sleeper" ]; then
	echo "FAIL: the interrupt test's step never started"; fail=1
else
	for _ in $(seq 1 30); do kill -0 "$sleeper" 2>/dev/null || break; sleep 0.1; done
	if kill -0 "$sleeper" 2>/dev/null; then
		echo "FAIL: an interrupted run left its step's child (pid $sleeper) running"; fail=1
		kill "$sleeper" 2>/dev/null
	fi
fi
rm -rf "$rt"
for j in 0 x -1; do
	TEGO_PRECOMMIT_JOBS=$j ./scripts/precommit.sh >/dev/null 2>&1
	[ $? -eq 2 ] || { echo "FAIL: precommit.sh accepted TEGO_PRECOMMIT_JOBS=$j"; fail=1; }
done

# 21b. no two steps that run golangci-lint meet in the full gate: a second golangci-lint fails while one holds its lock
#      ("parallel golangci-lint is running"). Both lint steps are the static phase's lint job; the script self-tests
#      run it too (check-fd_test.sh, check-edgelint_test.sh), as the one such job of the tests phase, which starts only
#      when the static phase has ended (phases run one pc_run after another).
for fn in lint_tagged lint_untagged; do
	grep -qE "^[[:space:]]*pc_add static lint \"[^\"]*\" step $fn( |\$)" scripts/precommit.sh ||
		{ echo "FAIL: precommit.sh's full gate does not run $fn in the lint job"; fail=1; }
done
grep -qE '^[[:space:]]*pc_add tests scripts "[^"]*" step script_tests$' scripts/precommit.sh ||
	{ echo "FAIL: precommit.sh's full gate does not run the script self-tests in a job of the tests phase"; fail=1; }
[ "$(grep -E '^pc_(run|finish)' scripts/precommit.sh | tr '\n' '|')" = 'pc_run static|pc_run tests integration|pc_finish|' ] ||
	{ echo "FAIL: precommit.sh does not run the static phase, then every test job together: $(grep -E '^pc_(run|finish)' scripts/precommit.sh | tr '\n' '|')"; fail=1; }
while IFS= read -r t; do
	[ "$t" = scripts/precommit_test.sh ] && continue
	grep -q "$t" scripts/precommit.sh || { echo "FAIL: $t names golangci but precommit.sh's script self-tests do not run it"; fail=1; }
done < <(grep -l 'golangci' scripts/*_test.sh test/e2e/*_test.sh test/e2e/overhead/*_test.sh 2>/dev/null)

# 21c. every go test step runs with -count=1: go test's cache replays a pass whose verdict came from a go build or
#      go list the test ran (the link gate, the binary-closure suites) when the test binary is unchanged.
for fn in gated_unit gated_integration hooks_test; do
	grep -qE "^$fn\(\) \{.* -count=1 " scripts/precommit.sh || { echo "FAIL: precommit.sh's $fn does not pass -count=1"; fail=1; }
done
# 21c2. the tegotesthooks step gives go test's package alarm the same explicit bound as gated-test.sh (an aggregate over
#       every test of a package, not a per-test bound; the default 10 minutes killed internal/cli's binary under load).
# shellcheck disable=SC2016 # Match the script's literal text.
grep -qE '^hooks_test\(\) \{.* -timeout "\$\{TEGO_TEST_TIMEOUT:-30m\}" ' scripts/precommit.sh ||
	{ echo "FAIL: precommit.sh's hooks_test does not give the package alarm an explicit bound"; fail=1; }
# 21c3. the browser tests (-tags chrome) run in the full gate and in CI through one script, and a missing browser is
#       reported, never a pass: the gate adds the step as `notrun` when google-chrome is absent or the step is turned
#       off, and the script itself fails (not skips, not passes) without a browser.
grep -qE '^[[:space:]]*pc_add integration chrome .* step chrome_tests$' scripts/precommit.sh ||
	{ echo "FAIL: precommit.sh's full gate does not run the browser tests"; fail=1; }
grep -qE '^[[:space:]]*pc_add integration - "chrome tests \(-tags chrome\)" notrun "no ' scripts/precommit.sh ||
	{ echo "FAIL: precommit.sh does not report the browser tests as NOT RUN when there is no browser"; fail=1; }
grep -qF './scripts/chrome-tests.sh' "$ci" || { echo "FAIL: $ci does not run scripts/chrome-tests.sh"; fail=1; }
rt_chrome="$(mktemp)"
if TEGO_CHROME=no-such-browser-for-the-test ./scripts/chrome-tests.sh >"$rt_chrome" 2>&1; then
	echo "FAIL: scripts/chrome-tests.sh passed with no browser"; fail=1
fi
grep -q 'cannot run' "$rt_chrome" || { echo "FAIL: scripts/chrome-tests.sh did not say why it could not run: $(cat "$rt_chrome")"; fail=1; }
rm -f "$rt_chrome"
# 21c4. every command that runs tests runs under tools/leftover (leaves_nothing), so a process a test forgets fails its step: each line of
#       the gate that starts go test, a test script or the python self-tests names it. A step whose command leaves a process behind is
#       reported as FAIL with that process's command line, and the process is ended; one that leaves none is ok.
# shellcheck disable=SC2016 # Match the scripts' literal text.
while IFS= read -r l; do
	[[ "$l" == *leaves_nothing* ]] || { echo "FAIL: precommit.sh runs tests outside tools/leftover: $l"; fail=1; }
done < <(cat scripts/precommit.sh scripts/precommit-private.sh 2>/dev/null | grep -vE '^[[:space:]]*#' |
	grep -E '"\$GO" test |scripts/(gated-test|chrome-tests|oss-cut-test)\.sh|"\./\$t"|python3 -m unittest')
lt="$(mktemp -d)"
if "${GO:-go}" build -o "$lt/leftover" ./tools/leftover; then
	left_out="$(
		# shellcheck disable=SC2030,SC2031,SC2034 # this subshell's own settings, read by the sourced runner and leaves_nothing
		PC_JOBS=1 PC_TMP="$lt/run" tmp=$lt
		mkdir "$PC_TMP"
		# shellcheck source=scripts/precommit-runner.sh
		. ./scripts/precommit-runner.sh
		eval "$(grep '^leaves_nothing() {' scripts/precommit.sh)"
		# shellcheck disable=SC2016 # the step's own shell expands them
		pc_add static f "forgets" step leaves_nothing -wait 100ms sh -c 'sleep 4321 & echo "$!" >"$0/pid"' "$lt"
		pc_add static c "clean" step leaves_nothing sh -c 'sleep 0.1 & wait'
		pc_run static
		pc_finish 2>&1
	)"
	grep -qE '^forgets +FAIL' <<<"$left_out" || { echo "FAIL: a step that left a process behind passed: $left_out"; fail=1; }
	grep -q "pid $(cat "$lt/pid"), .*sleep 4321" <<<"$left_out" || { echo "FAIL: the step does not name the process it left: $left_out"; fail=1; }
	grep -qE '^clean +ok' <<<"$left_out" || { echo "FAIL: a step that left nothing behind failed: $left_out"; fail=1; }
	if grep -qa 'sleep.4321' "/proc/$(cat "$lt/pid")/cmdline" 2>/dev/null; then
		echo "FAIL: the process the step left is still there"; fail=1
		kill "$(cat "$lt/pid")"
	fi
else
	echo "FAIL: tools/leftover does not build"; fail=1
fi
rm -rf "$lt"
# 21d. scoped mode runs check-licenses (a Go-only change can link a new third-party package) and prints a note when
#      the shell linter is missing; the full gate runs the tegotesthooks tests.
scoped_fn="$(sed -n '/^add_scoped() {/,/^}/p' scripts/precommit.sh)"
grep -q 'step check_licenses' <<<"$scoped_fn" || { echo "FAIL: precommit.sh's scoped mode does not run check-licenses"; fail=1; }
grep -q 'note "not installed' <<<"$scoped_fn" || { echo "FAIL: precommit.sh's scoped mode drops shellcheck without a note"; fail=1; }
grep -qE '^[[:space:]]*pc_add tests hooks "unit tests \(-tags tegotesthooks\)" step hooks_test ' scripts/precommit.sh ||
	{ echo "FAIL: precommit.sh's full gate does not run the tegotesthooks tests"; fail=1; }
# 21d2. the full gate's integration pass has the packages the tag changes, from the script that finds them, and the unit
#      pass every package, built the same way: together they leave no test out.
# shellcheck disable=SC2016 # Match the script's literal text.
if ! { grep -qE '^[[:space:]]*pc_add integration integration "integration tests [^"]*" step gated_tagged$' scripts/precommit.sh &&
	grep -qF 'plan="$(GO="$GO" CGO_ENABLED=0 python3 -I ./scripts/tag-twins.py integration ./...)" || return 1' scripts/precommit.sh &&
	grep -qE '^gated_unit\(\) \{.* test/unit-skips\.txt 0 ' scripts/precommit.sh && grep -qE '^gated_integration\(\) \{.* test/integration-skips\.txt 0 ' scripts/precommit.sh &&
	grep -qE '^[[:space:]]*pc_add tests unit "unit tests [^"]*" step gated_unit \./\.\.\.$' scripts/precommit.sh; }; then
	echo "FAIL: precommit.sh's full gate does not run every package's unit tests and the integration tests of the packages the tag changes"; fail=1
fi
# 21e. the full gate's tegotesthooks list is the set of directories holding tegotesthooks test files (scoped mode
#      derives it from go list; a hard-coded list would leave a new one out).
hooks_listed="$(grep -E '^[[:space:]]*pc_add tests hooks "unit tests \(-tags tegotesthooks\)"' scripts/precommit.sh |
	grep -oE '\./[A-Za-z0-9_/.-]+/' | sed 's#^\./##; s#/$##' | sort -u | tr '\n' ' ')"
hooks_tree="$(hook_test_packages | tr '\n' ' ')"
[ -n "$hooks_tree" ] && [ "$hooks_listed" = "$hooks_tree" ] ||
	{ echo "FAIL: precommit.sh tests -tags tegotesthooks in '$hooks_listed', but those test files are in '$hooks_tree'"; fail=1; }

# 20. make precommit-affected is the scoped mode, through TEGO_PRECOMMIT_SINCE, with BASE as its revision; make
#     precommit and the commit hook, the full gate, clear an inherited TEGO_PRECOMMIT_SINCE.
[[ "$(make -n precommit-affected BASE=abc123 2>&1)" == *'TEGO_PRECOMMIT_SINCE="abc123"'*scripts/precommit.sh* ]] ||
	{ echo "FAIL: make precommit-affected does not pass BASE to precommit.sh as TEGO_PRECOMMIT_SINCE"; fail=1; }
[[ "$(TEGO_PRECOMMIT_SINCE=main make -n precommit 2>&1)" == *'TEGO_PRECOMMIT_SINCE= '*scripts/precommit.sh* ]] ||
	{ echo "FAIL: make precommit does not clear an inherited TEGO_PRECOMMIT_SINCE"; fail=1; }
grep -qx 'unset TEGO_PRECOMMIT_SINCE' .githooks/pre-commit || { echo "FAIL: .githooks/pre-commit does not clear TEGO_PRECOMMIT_SINCE"; fail=1; }
grep -q 'PC_VERDICT="precommit: every selected step passed' scripts/precommit.sh ||
	{ echo "FAIL: precommit.sh's scoped and docs modes do not print their own verdict line"; fail=1; }

# 22. checks that were once in the tree and run nowhere (docs/testing/what-runs-where.md): each has an automatic place,
#     and removing the place fails here.
#   a. the browser matrix tests run in a scheduled workflow (chrome-tests.sh --full);
#   b. the nightly fuzz job lists its targets through fuzz-targets.sh, not a grep that passes tagged files no tag;
#   c. the Windows and macOS vets run in the full gate and in CI.
scheduled_full_chrome=
for wf in .github/workflows/*.yml; do
	if grep -q '^  schedule:' "$wf" && grep -q 'scripts/chrome-tests\.sh --full' "$wf"; then scheduled_full_chrome=$wf; fi
done
[ -n "$scheduled_full_chrome" ] ||
	{ echo "FAIL: no workflow with a schedule runs scripts/chrome-tests.sh --full (the eleven browser matrix tests)"; fail=1; }
grep -q 'scripts/fuzz-targets\.sh' .github/workflows/fuzz.yml ||
	{ echo "FAIL: fuzz.yml does not list its targets through scripts/fuzz-targets.sh"; fail=1; }
grep -q 'step vet_platforms' scripts/precommit.sh ||
	{ echo "FAIL: precommit.sh's full gate does not vet for Windows and macOS (scripts/vet-platforms.sh)"; fail=1; }
grep -q 'scripts/vet-platforms\.sh' "$ci" ||
	{ echo "FAIL: $ci does not vet for Windows and macOS (scripts/vet-platforms.sh)"; fail=1; }

# C49: both inventoried Node builds must run the live differentials in CI;
# listing a skip without provisioning their versions does not prove the row.
for node_version in 20.19.4 22.21.1; do
	grep -q "node-version: '$node_version'" "$ci" || { echo "FAIL: $ci does not install node $node_version"; fail=1; }
done
grep -qE 'uses: actions/setup-node@[a-f0-9]{40} ' "$ci" || { echo "FAIL: setup-node is absent or not SHA pinned"; fail=1; }
[ "$fail" -eq 0 ] && echo "precommit_test: ok"
exit "$fail"
