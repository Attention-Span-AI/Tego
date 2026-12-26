#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
#
# Tests install.sh against a release laid out on local disk (curl reads file:// URLs), with stand-ins for
# cosign and gh whose answers each case chooses, so the decision paths run without a network or a real
# signature: which verifier auto mode picks, that a verifier which says no stops the install instead of
# falling back to the checksum, that a missing bundle is refused and a bundle that could not be fetched is a
# download failure, that both verifiers are held to the release workflow at the requested tag (a release
# signed or attested at another tag is refused), that a verifier's own output reaches the user, and that the
# checksum is still checked after all of it. tego-control is installed beside tego when the release lists one,
# held to the same checks and to tego's pin, moved in by rename, and a release from before it installs tego alone
# with a note; a tego that cannot be moved in says whether tego-control was already replaced. Every download tells an asset that is not there (exit 5, a
# question about the tag) from a server error or a network failure (exit 6, named): the archive, the
# checksums, the bundle and the "latest" lookup each have a case. The PATH each case runs with holds only
# the tools install.sh needs and the stand-ins the case wants, so a cosign or gh installed on the machine
# running the test changes nothing.
set -eu

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
installer="${TEGO_TEST_INSTALLER:-${here}/install.sh}"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/tego-install-test.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM

fail=0
check() { # check NAME WANT_EXIT GOT_EXIT
	if [ "$2" = "$3" ]; then
		echo "ok   $1"
	else
		echo "FAIL $1: exit $3, want $2" >&2
		sed 's/^/     /' "$tmp/out" >&2
		fail=1
	fi
}
# A message the installer wraps at 90 columns is read as one line too: expect also tries the file with its line breaks joined.
flat_of() { tr '\n' ' ' <"$1" | sed 's/  */ /g' >"$tmp/flat"; }
expect() { # expect NAME PATTERN FILE
	if ! grep -q -- "$2" "$3" && ! { flat_of "$3" && grep -q -- "$2" "$tmp/flat"; }; then
		echo "FAIL $1: $3 lacks '$2'" >&2
		sed 's/^/     /' "$3" >&2
		fail=1
	fi
}

case "$(uname -m)" in
	x86_64 | amd64) arch=amd64 ;;
	aarch64 | arm64) arch=arm64 ;;
	*) echo "install_test: install.sh ships amd64 and arm64 only; nothing to test on $(uname -m)"; exit 0 ;;
esac

# The tools install.sh itself runs, linked into one directory that becomes the whole system PATH.
sysbin="$tmp/sysbin"
mkdir -p "$sysbin"
for t in sh curl sha256sum awk sed grep uname mktemp rm rmdir mkdir cp chmod mv basename dirname cat id ls tr od sleep tail cut date stty; do
	p=$(command -v "$t") || { echo "install_test: needs $t" >&2; exit 2; }
	ln -s "$p" "$sysbin/$t"
done

# One release, v0.0.1, whose binaries are scripts: tego answers `version` with the tego-control SHA-256 it pins, as a
# release build's does.
version=v0.0.1
rel="$tmp/releases/$version"
mkdir -p "$rel"
archive="tego_0.0.1_linux_${arch}"
control="tego-control_0.0.1_linux_${arch}"
sums="tego_0.0.1_checksums.txt"
# release [PIN]: writes the release's tego-control, a tego whose version names PIN (default: that tego-control's
# SHA-256) and the checksums file over both.
release() {
	printf '#!/bin/sh\necho "tego-control %s"\n' "$version" >"$rel/$control"
	pin=${1:-$(sha256sum "$rel/$control" | cut -d' ' -f1)}
	printf '#!/bin/sh\necho "tego %s"\necho "control_sha256=%s"\n' "$version" "$pin" >"$rel/$archive"
	resum
}
resum() { (cd "$rel" && sha256sum "$archive" "$control" >"$sums"); }
release
echo '{"stand-in":"bundle"}' >"$rel/$sums.sigstore.json"

# Stand-ins: each records its arguments and exits with what the case put in its environment. cosign and gh
# also play the release's signer: FAKE_SIGNED_TAG is the tag the served release was really signed and
# attested at (default: the one requested), and like the real tools they reject only what the caller asked
# them to pin. A verifier the installer does not hold to the tag therefore passes a release from another tag,
# which is the substitution the tag cases below catch.
fake="$tmp/fake"
mkdir -p "$fake/cosign" "$fake/gh" "$fake/curl"
cat >"$fake/cosign/cosign" <<'EOF'
#!/bin/sh
echo "$@" >>"$FAKE_LOG"
signed="https://github.com/Attention-Span-AI/Tego/.github/workflows/release.yml@refs/tags/${FAKE_SIGNED_TAG:-$TEGO_VERSION}"
prev=""
for a in "$@"; do
	if [ "$prev" = "--certificate-identity" ] && [ "$a" != "$signed" ]; then
		echo "fake-cosign: none of the expected identities matched what was in the certificate, got subjects [$signed]" >&2
		exit 1
	fi
	prev=$a
done
[ "${FAKE_COSIGN_EXIT:-0}" = 0 ] || echo "fake-cosign: error verifying bundle: the stand-in was told to say no" >&2
exit "${FAKE_COSIGN_EXIT:-0}"
EOF
cat >"$fake/gh/gh" <<'EOF'
#!/bin/sh
echo "$@" >>"$FAKE_LOG"
case "$1" in auth) exit "${FAKE_GH_AUTH_EXIT:-0}" ;; esac
# FAKE_GH_REFUSE: a file name whose attestation the stand-in does not find (one binary of the release unattested).
case "$*" in *"${FAKE_GH_REFUSE:-//none//}"*) echo "fake-gh: no attestations found for $FAKE_GH_REFUSE" >&2; exit 1 ;; esac
ref="refs/tags/${FAKE_SIGNED_TAG:-$TEGO_VERSION}"
workflow="Attention-Span-AI/Tego/.github/workflows/release.yml"
prev=""
for a in "$@"; do
	case "$prev" in
		--cert-identity) [ "$a" = "https://github.com/${workflow}@${ref}" ] || { echo "fake-gh: SAN does not match $a" >&2; exit 1; } ;;
		--source-ref) [ "$a" = "$ref" ] || { echo "fake-gh: source ref $ref does not match $a" >&2; exit 1; } ;;
		--signer-workflow) [ "$a" = "$workflow" ] || { echo "fake-gh: signer workflow does not match $a" >&2; exit 1; } ;;
	esac
	prev=$a
done
[ "${FAKE_GH_EXIT:-0}" = 0 ] || echo "fake-gh: verification failed: the stand-in was told to say no" >&2
exit "${FAKE_GH_EXIT:-0}"
EOF
# curl, in front of the real one, fails one download the way the case says: FAKE_CURL_ARCHIVE, _CONTROL, _SUMS,
# _BUNDLE and _API name the answer for the archive, the tego-control binary, the checksums file, the signature
# bundle and the "latest" lookup. net is a connection that never happened; a number is the server's HTTP status, which curl
# -f reports as exit 22 and, like the real one, prints only when -w asks for it. Everything else is the real
# curl.
cat >"$fake/curl/curl" <<'EOF'
#!/bin/sh
w=0
[ -z "${FAKE_CURL_LOG:-}" ] || echo "$@" >>"$FAKE_CURL_LOG"
for a in "$@"; do
	[ "$a" = -w ] && w=1
	last=$a
done
case "$last" in
	*.sigstore.json) answer=${FAKE_CURL_BUNDLE:-} ;;
	*_checksums.txt) answer=${FAKE_CURL_SUMS:-} ;;
	*/releases/latest) answer=${FAKE_CURL_API:-} ;;
	*/tego-control_*) answer=${FAKE_CURL_CONTROL:-} ;;
	*) answer=${FAKE_CURL_ARCHIVE:-} ;;
esac
case "$answer" in
	"") exec "$REAL_CURL" "$@" ;;
	net) [ "$w" = 0 ] || printf '000'; echo "curl: (7) Failed to connect" >&2; exit 7 ;;
	tls) [ "$w" = 0 ] || printf '000'; echo "curl: (60) SSL certificate problem: certificate is not yet valid" >&2; exit 60 ;;
	*) [ "$w" = 0 ] || printf '%s' "$answer"; echo "curl: (22) The requested URL returned error: $answer" >&2; exit 22 ;;
esac
EOF
chmod +x "$fake/cosign/cosign" "$fake/gh/gh" "$fake/curl/curl"

# run PATH_EXTRA [VAR=VALUE...]: install.sh with a fresh prefix and log; its exit code is returned.
run() {
	extra=$1
	shift
	rm -rf "$tmp/prefix" "$tmp/log" && : >"$tmp/log"
	set +e
	env -i HOME="$tmp" TMPDIR="$tmp" PATH="${extra:+$extra:}$sysbin" FAKE_LOG="$tmp/log" TEGO_TEST_RETRY_WAIT="0 0" \
		TEGO_VERSION="$version" TEGO_BASE_URL="file://$tmp/releases" TEGO_PREFIX="$tmp/prefix" \
		"$@" "$sysbin/sh" "$installer" >"$tmp/out" 2>&1
	code=$?
	set -e
	return "$code"
}
installed() { [ -x "$tmp/prefix/tego" ]; }
installed_any() { [ -e "$tmp/prefix/tego" ] || [ -e "$tmp/prefix/tego-control" ]; }
# run_into [VAR=VALUE...]: install.sh in sha256 mode into the prefix as the case left it.
run_into() {
	set +e
	env -i HOME="$tmp" TMPDIR="$tmp" PATH="$sysbin" FAKE_LOG="$tmp/log" TEGO_TEST_RETRY_WAIT="0 0" TEGO_VERSION="$version" \
		TEGO_BASE_URL="file://$tmp/releases" TEGO_PREFIX="$tmp/prefix" TEGO_VERIFY=sha256 \
		"$@" "$sysbin/sh" "$installer" >"$tmp/out" 2>&1
	code=$?
	set -e
	return "$code"
}

run "" TEGO_VERIFY=sha256 && code=0 || code=$?
check "sha256 mode installs on the checksum alone" 0 "$code"
installed || { echo "FAIL sha256 mode: nothing installed" >&2; fail=1; }

# A digest carried from a verified Mac release binds the guest's checksums before installation.
checksums_digest=$(sha256sum "$rel/$sums" | awk '{print $1}')
run "" TEGO_VERIFY=sha256 TEGO_CHECKSUMS_SHA256="$checksums_digest" && code=0 || code=$?
check "a matching supplied checksums digest installs without a verifier" 0 "$code"
printf '# changed after Mac verification\n' >>"$rel/$sums"
run "" TEGO_VERIFY=sha256 TEGO_CHECKSUMS_SHA256="$checksums_digest" && code=0 || code=$?
check "changed checksums are refused before installation" 7 "$code"
expect "the supplied checksums mismatch explains the refusal" "The list of checksums is not the one that was expected" "$tmp/out"
if [ -e "$tmp/prefix" ]; then echo "FAIL changed pinned checksums reached installation" >&2; fail=1; fi
release

run "" && code=0 || code=$?
check "auto mode with no verifier installs, and says the checksum is all it checked" 0 "$code"
# One closing line points to the guide's section on checking who published a release; the specialist words wait for verbose.
expect "auto mode with no verifier ends with the one optional line" "^Optional extra check of who published it: https://github.com/Attention-Span-AI/Tego/blob/main/docs/INSTALL.md#check-the-publisher$" "$tmp/out"
if grep -qi 'cosign\|gh auth\|provenance\|attestation\|service unit' "$tmp/out"; then echo "FAIL the default screen has a specialist word" >&2; sed 's/^/     /' "$tmp/out" >&2; fail=1; fi
run "" TEGO_VERBOSE=1 && code=0 || code=$?
check "verbose mode with no verifier installs" 0 "$code"
expect "verbose mode says the checksum is all it checked" "not who published it" "$tmp/out"
# The note says how to get a verifier: it named cosign and not where it comes from (FIRST-TEN-MINUTES, stumble 12).
expect "verbose mode says where cosign comes from" "https://docs.sigstore.dev/cosign/system_config/installation/" "$tmp/out"
expect "verbose mode names gh's login" "gh auth login" "$tmp/out"

run "$fake/cosign" && code=0 || code=$?
check "auto mode picks cosign and installs when the bundle verifies" 0 "$code"
expect "cosign is asked about the checksums file" "verify-blob --bundle .*${sums}.sigstore.json" "$tmp/log"
expect "cosign is asked for the release workflow at this tag" \
	"--certificate-identity https://github.com/Attention-Span-AI/Tego/.github/workflows/release.yml@refs/tags/${version}" "$tmp/log"
expect "cosign is asked for GitHub's OIDC issuer" "--certificate-oidc-issuer https://token.actions.githubusercontent.com" "$tmp/log"

run "$fake/cosign" FAKE_COSIGN_EXIT=1 && code=0 || code=$?
check "auto mode with a cosign that says no refuses, without falling back" 9 "$code"
if installed; then echo "FAIL a release cosign rejected was installed" >&2; fail=1; fi

run "$fake/cosign" TEGO_VERIFY=cosign FAKE_COSIGN_EXIT=1 && code=0 || code=$?
check "cosign mode refuses a signature that does not verify" 9 "$code"

run "" TEGO_VERIFY=cosign && code=0 || code=$?
check "cosign mode without cosign is a missing dependency" 2 "$code"

run "$fake/cosign" FAKE_COSIGN_EXIT=1 && code=0 || code=$?
if grep -q 'fake-cosign' "$tmp/out"; then echo "FAIL a cosign that says no has its raw words on the default screen" >&2; fail=1; fi
expect "a cosign that says no is told in plain words, with what to do" "Do this: run the line again with TEGO_VERBOSE=1" "$tmp/out"
run "$fake/cosign" FAKE_COSIGN_EXIT=1 TEGO_VERBOSE=1 && code=0 || code=$?
expect "a cosign that says no has its own words shown in verbose mode" "cosign: fake-cosign: error verifying bundle" "$tmp/out"

run "$fake/cosign" FAKE_SIGNED_TAG=v0.0.0 && code=0 || code=$?
check "cosign refuses a checksums file signed by the release workflow at another tag" 9 "$code"
if installed; then echo "FAIL a release signed at another tag was installed" >&2; fail=1; fi

mv "$rel/$sums.sigstore.json" "$tmp/bundle.away"
run "$fake/cosign" && code=0 || code=$?
check "a release without its signature bundle is refused when cosign is there to check it" 9 "$code"
expect "a missing bundle is named as missing" "has no signature, and every Tego release has one" "$tmp/out"
if grep -q 'TEGO_VERIFY=sha256' "$tmp/out"; then
	echo "FAIL a missing bundle suggests installing on the checksum alone, the bypass a stripped release wants" >&2
	fail=1
fi
mv "$tmp/bundle.away" "$rel/$sums.sigstore.json"

run "$fake/curl:$fake/cosign" REAL_CURL="$sysbin/curl" FAKE_CURL_BUNDLE=404 && code=0 || code=$?
check "a bundle the server answers 404 for is missing, and refused" 9 "$code"
expect "an HTTP 404 bundle is named as missing" "has no signature, and every Tego release has one" "$tmp/out"

run "$fake/curl:$fake/cosign" REAL_CURL="$sysbin/curl" FAKE_CURL_BUNDLE=net && code=0 || code=$?
check "a bundle that could not be fetched is a download failure, not a verdict on the release" 6 "$code"
if installed; then echo "FAIL a release whose bundle could not be fetched was installed" >&2; fail=1; fi

run "$fake/curl:$fake/cosign" REAL_CURL="$sysbin/curl" FAKE_CURL_BUNDLE=500 && code=0 || code=$?
check "a server error on the bundle is a download failure" 6 "$code"
expect "a server error on the bundle names the status" "HTTP 500" "$tmp/out"

run "$fake/gh" && code=0 || code=$?
check "auto mode picks a logged-in gh and installs when the attestation verifies" 0 "$code"
expect "gh is asked about the downloaded binary" "attestation verify .*${archive} --repo Attention-Span-AI/Tego" "$tmp/log"
expect "gh is asked for the release workflow at this tag" \
	"--cert-identity https://github.com/Attention-Span-AI/Tego/.github/workflows/release.yml@refs/tags/${version}" "$tmp/log"
expect "gh is asked for this tag as the source ref" "--source-ref refs/tags/${version}" "$tmp/log"

run "$fake/gh" FAKE_SIGNED_TAG=v0.0.0 && code=0 || code=$?
check "gh refuses a binary the release workflow attested at another tag" 9 "$code"
if installed; then echo "FAIL a binary attested at another tag was installed" >&2; fail=1; fi

run "$fake/gh" FAKE_GH_EXIT=1 && code=0 || code=$?
check "auto mode with a gh that says no refuses" 9 "$code"
if grep -q 'fake-gh' "$tmp/out"; then echo "FAIL a gh that says no has its raw words on the default screen" >&2; fail=1; fi
run "$fake/gh" FAKE_GH_EXIT=1 TEGO_VERBOSE=1 && code=0 || code=$?
expect "a gh that says no has its own words shown in verbose mode" "gh: fake-gh: verification failed" "$tmp/out"

run "$fake/gh" FAKE_GH_AUTH_EXIT=1 && code=0 || code=$?
check "a gh that is not logged in is not a verifier: auto falls back to the checksum" 0 "$code"

run "" TEGO_VERIFY=bogus && code=0 || code=$?
check "an unknown TEGO_VERIFY is a usage error" 2 "$code"

# The release's own assets: only an asset that is not there says the tag may be wrong.
run "$fake/curl" REAL_CURL="$sysbin/curl" FAKE_CURL_ARCHIVE=500 && code=0 || code=$?
check "a server error on the archive is a download failure, not a missing release" 6 "$code"
expect "a server error on the archive names the status" "GitHub had a problem (HTTP 500) while sending Tego" "$tmp/out"
if grep -q 'real tego release' "$tmp/out"; then
	echo "FAIL a server error on the archive was reported as a tag that does not exist" >&2
	fail=1
fi
if installed; then echo "FAIL a release whose archive could not be fetched was installed" >&2; fail=1; fi

run "$fake/curl" REAL_CURL="$sysbin/curl" FAKE_CURL_ARCHIVE=404 && code=0 || code=$?
check "an archive the server answers 404 for is a missing release" 5 "$code"
expect "an HTTP 404 archive asks whether the tag is real" "There is no release ${version} to download" "$tmp/out"

run "$fake/curl" REAL_CURL="$sysbin/curl" FAKE_CURL_SUMS=503 && code=0 || code=$?
check "a server error on the checksums file is a download failure" 6 "$code"
expect "a server error on the checksums file names the status" "GitHub had a problem (HTTP 503) while sending the list of checksums" "$tmp/out"

run "$fake/curl" REAL_CURL="$sysbin/curl" FAKE_CURL_ARCHIVE=net && code=0 || code=$?
check "an archive that could not be fetched is a download failure" 6 "$code"

run "" TEGO_VERIFY=sha256 TEGO_VERSION=v9.9.9 && code=0 || code=$?
check "a tag the mirror has no files for is a missing release" 5 "$code"

# "latest", looked up through TEGO_API_URL when TEGO_VERSION is empty.
printf '{"url":"x","tag_name":"%s","name":"x"}\n' "$version" >"$tmp/latest"
run "" TEGO_VERIFY=sha256 TEGO_VERSION= TEGO_API_URL="file://$tmp/latest" && code=0 || code=$?
check "an empty TEGO_VERSION installs the tag the latest lookup names" 0 "$code"
expect "the latest lookup's tag is the one installed" "^Tego is installed. (${version})$" "$tmp/out"
# The licence notices, the Quickstart and the service-account note are not on the default screen: they are in the guide.
if grep -qi 'licen[cs]e\|quickstart\|another account\|service unit' "$tmp/out"; then echo "FAIL the default screen has the licence, Quickstart or service-account lines" >&2; fail=1; fi
run "" TEGO_VERIFY=sha256 TEGO_VERSION= TEGO_API_URL="file://$tmp/latest" TEGO_VERBOSE=1 && code=0 || code=$?
check "an empty TEGO_VERSION installs the tag the latest lookup names, in verbose mode" 0 "$code"
expect "verbose mode says where the licence notices are" "Licence notices: .*_licenses.tar.gz" "$tmp/out"
expect "verbose mode names the Quickstart" "Quickstart: https://github.com/" "$tmp/out"
expect "verbose mode says a service account needs its own copy, because sudo does not search ~/.local/bin" "install both binaries in that account's ~/.local/bin" "$tmp/out"

run "$fake/curl" REAL_CURL="$sysbin/curl" TEGO_VERIFY=sha256 TEGO_VERSION= \
	TEGO_API_URL="https://api.github.invalid/repos/Attention-Span-AI/Tego/releases/latest" FAKE_CURL_API=403 && code=0 || code=$?
check "a rate-limited latest lookup is a download failure, not a repository without releases" 6 "$code"
expect "a rate-limited latest lookup names the status" "answered HTTP 403" "$tmp/out"

run "$fake/curl" REAL_CURL="$sysbin/curl" TEGO_VERIFY=sha256 TEGO_VERSION= \
	TEGO_API_URL="https://api.github.invalid/repos/Attention-Span-AI/Tego/releases/latest" FAKE_CURL_API=404 && code=0 || code=$?
check "a latest lookup the API answers 404 for means no release yet" 5 "$code"
expect "a 404 latest lookup says there is no release" "There is no published release to install yet" "$tmp/out"

# The repository install.sh names is the one the release is built in (release.yml runs this check first).
"$here/check-installer-repo.sh" Attention-Span-AI/Tego >/dev/null && code=0 || code=$?
check "check-installer-repo accepts the repository install.sh names" 0 "$code"
# A release built in a repository other than the one install.sh names is refused.
"$here/check-installer-repo.sh" example-org/other-repo >"$tmp/out" 2>&1 && code=0 || code=$?
check "check-installer-repo refuses a release built in another repository" 1 "$code"
expect "check-installer-repo names both" "Attention-Span-AI/Tego, but this release is built in example-org/other-repo" "$tmp/out"

# A server that accepts the connection and then sends nothing ends at TEGO_MAX_TIME as a network failure,
# for the archive and for the "latest" lookup, instead of hanging the install.
if command -v python3 >/dev/null 2>&1; then
	python3 - "$tmp/stall.port" <<'PY' &
import socket, sys, time
s = socket.socket()
s.bind(("127.0.0.1", 0))
s.listen(8)
open(sys.argv[1], "w").write(str(s.getsockname()[1]))
conns = []
while True:
    conns.append(s.accept()[0])
PY
	stall_pid=$!
	n=0
	while [ ! -s "$tmp/stall.port" ] && [ "$n" -lt 100 ]; do sleep 0.1; n=$((n + 1)); done
	port=$(cat "$tmp/stall.port")
	run "" TEGO_VERIFY=sha256 TEGO_MAX_TIME=10 TEGO_BASE_URL="http://127.0.0.1:$port" && code=0 || code=$?
	check "a stalled archive download ends as a network failure" 6 "$code"
	run "" TEGO_VERIFY=sha256 TEGO_MAX_TIME=10 TEGO_VERSION= TEGO_API_URL="http://127.0.0.1:$port/latest" && code=0 || code=$?
	check "a stalled latest lookup ends as a network failure" 6 "$code"
	kill "$stall_pid" 2>/dev/null || true
	wait "$stall_pid" 2>/dev/null || true
else
	echo "skip a stalled server: no python3"
fi

# TERM ends the install: the trap cleaned up and let the shell carry on to the next step with its temporary
# directory gone. A curl stand-in holds the archive download until the test has sent
# TERM; the installer must then exit 143 with nothing installed and no temporary directory left. INT gets
# the same trap, exit 130, but cannot be sent this way: a background job of a non-interactive shell starts
# with SIGINT ignored, and a signal ignored on entry cannot be trapped.
mkdir -p "$fake/hang"
cat >"$fake/hang/curl" <<'EOF'
#!/bin/sh
for a in "$@"; do last=$a; done
case "$last" in
	*_checksums.txt | *.sigstore.json | */releases/latest) exec "$REAL_CURL" "$@" ;;
esac
echo $$ >"$FAKE_HANG_PID"
while :; do "$FAKE_SLEEP" 1; done
EOF
chmod +x "$fake/hang/curl"
rm -rf "$tmp/prefix" "$tmp/hang.pid"
env -i HOME="$tmp" TMPDIR="$tmp" PATH="$fake/hang:$sysbin" REAL_CURL="$sysbin/curl" FAKE_HANG_PID="$tmp/hang.pid" \
	FAKE_SLEEP="$(command -v sleep)" \
	TEGO_VERSION="$version" TEGO_BASE_URL="file://$tmp/releases" TEGO_PREFIX="$tmp/prefix" TEGO_VERIFY=sha256 \
	"$sysbin/sh" "$installer" >"$tmp/out" 2>&1 &
pid=$!
i=0
while [ ! -s "$tmp/hang.pid" ] && [ "$i" -lt 100 ]; do
	sleep 0.1
	i=$((i + 1))
done
kill -TERM "$pid"
[ -s "$tmp/hang.pid" ] && kill -KILL "$(cat "$tmp/hang.pid")" 2>/dev/null
set +e
wait "$pid"
code=$?
set -e
check "TERM ends the install with 143" 143 "$code"
if installed; then echo "FAIL an install sent TERM installed tego" >&2; fail=1; fi
for d in "$tmp"/tego-install.*; do
	[ -e "$d" ] && { echo "FAIL an install sent TERM left $d behind" >&2; fail=1; }
done

# A verified download that will not run leaves the installed binary alone.
printf '#!/nonexistent/interpreter\n' >"$rel/$archive"
resum
rm -rf "$tmp/prefix" "$tmp/log" && mkdir -p "$tmp/prefix"
printf '#!/bin/sh\necho old\n' >"$tmp/prefix/tego"
chmod 755 "$tmp/prefix/tego"
set +e
env -i HOME="$tmp" TMPDIR="$tmp" PATH="$sysbin" FAKE_LOG="$tmp/log" TEGO_TEST_RETRY_WAIT="0 0" TEGO_VERSION="$version" \
	TEGO_BASE_URL="file://$tmp/releases" TEGO_PREFIX="$tmp/prefix" TEGO_VERIFY=sha256 \
	"$sysbin/sh" "$installer" >"$tmp/out" 2>&1
code=$?
set -e
check "a download that will not run is refused" 8 "$code"
grep -q old "$tmp/prefix/tego" || { echo "FAIL a download that would not run replaced the working tego" >&2; fail=1; }
for f in "$tmp"/prefix/.tego.tmp.*; do
	[ -e "$f" ] && { echo "FAIL a refused download left $f behind" >&2; fail=1; }
done
release

# A directory where the binary belongs is refused, not installed into.
rm -rf "$tmp/prefix" "$tmp/log" && mkdir -p "$tmp/prefix/tego"
set +e
env -i HOME="$tmp" TMPDIR="$tmp" PATH="$sysbin" FAKE_LOG="$tmp/log" TEGO_TEST_RETRY_WAIT="0 0" TEGO_VERSION="$version" \
	TEGO_BASE_URL="file://$tmp/releases" TEGO_PREFIX="$tmp/prefix" TEGO_VERIFY=sha256 \
	"$sysbin/sh" "$installer" >"$tmp/out" 2>&1
code=$?
set -e
check "a directory at the install path is refused" 8 "$code"
if grep -q '^installed tego' "$tmp/out"; then echo "FAIL a directory at the install path was reported installed" >&2; fail=1; fi
for f in "$tmp"/prefix/tego/.tego.tmp.* "$tmp"/prefix/.tego.tmp.*; do
	[ -e "$f" ] && { echo "FAIL a refused install left $f behind" >&2; fail=1; }
done
rm -rf "$tmp/prefix"

# The checksum is still checked after a signature verified: a binary that no longer matches is refused.
printf 'tampered\n' >>"$rel/$archive"
run "$fake/cosign" && code=0 || code=$?
check "a verified checksums file still refuses a binary that does not match it" 7 "$code"

# Every download is held to https (plus file:// for this test's mirror), redirects included, so a redirect to
# plain http cannot swap in a binary and checksums together; a plain-http mirror is refused as a download failure.
release
: >"$tmp/curl.log"
run "$fake/curl" REAL_CURL="$sysbin/curl" FAKE_CURL_LOG="$tmp/curl.log" TEGO_VERIFY=sha256 && code=0 || code=$?
check "the install still succeeds with the protocol limits" 0 "$code"
if ! grep -q -- "^-q .*--proto =file" "$tmp/curl.log" || ! grep -q -- "--proto-redir =https" "$tmp/curl.log"; then
	echo "FAIL curl was run without --proto/--proto-redir limits: $(cat "$tmp/curl.log")" >&2
	fail=1
fi
run "" TEGO_VERIFY=sha256 TEGO_BASE_URL="http://127.0.0.1:9/releases" && code=0 || code=$?
check "a plain-http base URL is refused" 6 "$code"
expect "a plain-http base URL says the download failed, with what to do" "The download failed" "$tmp/out"
expect "another download source is named, in the ordinary output" "The download comes from 127.0.0.1, as TEGO_BASE_URL says" "$tmp/out"
run "" TEGO_VERIFY=sha256 TEGO_VERSION= TEGO_API_URL="file://$tmp/latest" && code=0 || code=$?
expect "where the newest version is read from is named too" "the newest version is read from a file address" "$tmp/out"

# tego-control (ADR 0100 (1b)): installed beside tego when the release lists one, held to the checksum, to gh's
# provenance and to tego's pin, and moved in by rename.
run "" TEGO_VERIFY=sha256 TEGO_VERBOSE=1 && code=0 || code=$?
check "a release with tego-control installs both" 0 "$code"
if ! [ -x "$tmp/prefix/tego-control" ] || ! cmp -s "$tmp/prefix/tego-control" "$rel/$control"; then
	echo "FAIL tego-control was not installed beside tego" >&2
	fail=1
fi
mode=$(stat -c %a "$tmp/prefix/tego-control" 2>/dev/null || echo none)
[ "$mode" = 755 ] || { echo "FAIL tego-control installed with mode $mode, want 755 (no group or world write)" >&2; fail=1; }
expect "the install names both programs in verbose mode" "Both programs (tego and tego-control)" "$tmp/out"
for f in "$tmp"/prefix/.tego-control.tmp.* "$tmp"/prefix/.tego.tmp.*; do
	[ -e "$f" ] && { echo "FAIL an install left $f behind" >&2; fail=1; }
done

run "$fake/gh" && code=0 || code=$?
check "gh mode installs both when both are attested" 0 "$code"
expect "gh is asked about tego-control too" "attestation verify .*${control} --repo Attention-Span-AI/Tego" "$tmp/log"

run "$fake/gh" FAKE_GH_REFUSE="$control" && code=0 || code=$?
check "gh mode refuses a release whose tego-control has no attestation" 9 "$code"
if installed_any; then echo "FAIL a release with an unattested tego-control installed something" >&2; fail=1; fi

printf 'tampered\n' >>"$rel/$control"
run "" TEGO_VERIFY=sha256 TEGO_VERBOSE=1 && code=0 || code=$?
check "a tego-control that does not match its checksum is refused" 7 "$code"
expect "the mismatch says the download does not match, and names tego-control in verbose mode" "does not match the release's checksums, so it was not installed" "$tmp/out"
expect "the mismatch names tego-control" "for ${control}" "$tmp/out"
if installed_any; then echo "FAIL a release with a tampered tego-control installed something" >&2; fail=1; fi
release

release 0000000000000000000000000000000000000000000000000000000000000000
run "" TEGO_VERIFY=sha256 TEGO_VERBOSE=1 && code=0 || code=$?
check "a tego pinned to another tego-control is refused, the pair it would install refused at every handoff" 7 "$code"
expect "the pin mismatch says the two programs do not belong together" "do not belong together, so nothing was installed" "$tmp/out"
expect "the pin mismatch names both hashes in verbose mode" "built for tego-control 0000" "$tmp/out"
if installed_any; then echo "FAIL a mismatched pair was installed" >&2; fail=1; fi
release

(cd "$rel" && sha256sum "$archive" >"$sums")
run "" TEGO_VERIFY=sha256 TEGO_VERBOSE=1 && code=0 || code=$?
check "a pinned tego whose release lists no tego-control is an incomplete release" 7 "$code"
expect "an incomplete release says what is missing" "looks incomplete: it lacks a part its Tego needs" "$tmp/out"
expect "an incomplete release names the missing tego-control in verbose mode" "lists no ${control}" "$tmp/out"
if installed_any; then echo "FAIL an incomplete release installed something" >&2; fail=1; fi

release none
(cd "$rel" && sha256sum "$archive" >"$sums")
run "" TEGO_VERIFY=sha256 && code=0 || code=$?
check "a release from before tego-control installs tego alone" 0 "$code"
installed || { echo "FAIL a release without tego-control installed no tego" >&2; fail=1; }
[ -e "$tmp/prefix/tego-control" ] && { echo "FAIL a release without tego-control installed one" >&2; fail=1; }
expect "a release without tego-control says what is missing" "Note: ${version} has no tego-control" "$tmp/out"
release

run "$fake/curl" REAL_CURL="$sysbin/curl" FAKE_CURL_CONTROL=500 && code=0 || code=$?
check "a server error on tego-control is a download failure" 6 "$code"
expect "a server error on tego-control names it" "GitHub had a problem (HTTP 500) while sending the second part of Tego" "$tmp/out"
if installed_any; then echo "FAIL a release whose tego-control could not be fetched installed something" >&2; fail=1; fi

# A tego that cannot be moved into place after tego-control was is a failed install that names the pair it left:
# the old tego refuses the new tego-control ([control-mismatch]) until the install is run again. A release with no
# tego-control moved none, so its failure leaves the existing install untouched and says that, not the mismatch.
mkdir -p "$fake/mv"
cat >"$fake/mv/mv" <<'EOF'
#!/bin/sh
# mv, in front of the real one, fails a move onto tego (its last argument) as a full disk would.
for a in "$@"; do last=$a; done
case "$last" in */tego) echo "mv: cannot move to '$last': No space left on device" >&2; exit 1 ;; esac
exec "$REAL_MV" "$@"
EOF
chmod +x "$fake/mv/mv"
run "$fake/mv" REAL_MV="$sysbin/mv" TEGO_VERIFY=sha256 && code=0 || code=$?
check "a tego that cannot be moved in after tego-control is a failed install" 8 "$code"
expect "a failed tego move after tego-control says the second part is already the new one" "its second part is already the new one, so the old Tego refuses some commands" "$tmp/out"
release none
(cd "$rel" && sha256sum "$archive" >"$sums")
run "$fake/mv" REAL_MV="$sysbin/mv" TEGO_VERIFY=sha256 && code=0 || code=$?
check "a tego that cannot be moved in from a release without tego-control is a failed install" 8 "$code"
expect "a failed tego move with no tego-control leaves the install untouched" "Cannot put .*/tego in place.*" "$tmp/out"
expect "a failed tego move says the existing one is untouched" "Your existing Tego is untouched" "$tmp/out"
if grep -q "control-mismatch" "$tmp/out"; then
	echo "FAIL a failed tego move from a release without tego-control says tego-control was replaced:" >&2
	sed 's/^/     /' "$tmp/out" >&2
	fail=1
fi
[ -e "$tmp/prefix/tego-control" ] && { echo "FAIL a release without tego-control installed one" >&2; fail=1; }
release

# An existing pair is replaced by rename (a running tego-control keeps its inode), and a directory where
# tego-control belongs is refused with the old tego untouched.
rm -rf "$tmp/prefix" "$tmp/log" && mkdir -p "$tmp/prefix" && : >"$tmp/log"
printf '#!/bin/sh\necho old\n' >"$tmp/prefix/tego"
printf '#!/bin/sh\necho old-control\n' >"$tmp/prefix/tego-control"
chmod 755 "$tmp/prefix/tego" "$tmp/prefix/tego-control"
old_inode=$(stat -c %i "$tmp/prefix/tego-control")
run_into && code=0 || code=$?
check "an upgrade replaces both" 0 "$code"
if [ "$(stat -c %i "$tmp/prefix/tego-control")" = "$old_inode" ] || ! cmp -s "$tmp/prefix/tego-control" "$rel/$control"; then
	echo "FAIL tego-control was not replaced by a rename" >&2
	fail=1
fi
rm -rf "$tmp/prefix" && mkdir -p "$tmp/prefix/tego-control"
printf '#!/bin/sh\necho old\n' >"$tmp/prefix/tego"
chmod 755 "$tmp/prefix/tego"
run_into && code=0 || code=$?
check "a directory at the tego-control path is refused" 8 "$code"
grep -q old "$tmp/prefix/tego" || { echo "FAIL a refused install replaced the working tego" >&2; fail=1; }
rm -rf "$tmp/prefix"


# The one-line install, `curl -fsSL .../scripts/install.sh | sh`: the script arrives on the shell's stdin through a
# pipe. piped SCRIPT [VAR=VALUE...] feeds SCRIPT to sh (or to $pipe_sh) that way, in sha256 mode, with a fresh prefix.
piped() {
	script=$1
	shift
	rm -rf "$tmp/prefix" "$tmp/log" && : >"$tmp/log"
	set +e
	# shellcheck disable=SC2002 # the pipe is the point: it is how curl ... | sh hands the shell its script
	cat "$script" | env -i HOME="$tmp" TMPDIR="$tmp" PATH="$sysbin" FAKE_LOG="$tmp/log" TEGO_TEST_RETRY_WAIT="0 0" \
		TEGO_VERSION="$version" TEGO_BASE_URL="file://$tmp/releases" TEGO_PREFIX="$tmp/prefix" TEGO_VERIFY=sha256 \
		"$@" "${pipe_sh:-$sysbin/sh}" >"$tmp/out" 2>&1
	code=$?
	set -e
	return "$code"
}

piped "$installer" TEGO_VERSION= TEGO_API_URL="file://$tmp/latest" && code=0 || code=$?
check "piped into sh with no TEGO_VERSION, the script installs the latest release" 0 "$code"
installed || { echo "FAIL a piped install installed no tego" >&2; fail=1; }
expect "a piped install installs the tag the latest lookup names" "^Tego is installed. (${version})$" "$tmp/out"
# It ends with "Next: " and the one command, then, while the prefix is off this shell's PATH, the one line that makes it work
# in this window (the installer cannot change the PATH of the shell that started it).
expect "the install says the one next command, tego doctor" "^Next: tego doctor$" "$tmp/out"
expect "a prefix that is not on PATH says this window does not find tego yet" "^  This window does not find tego yet. Run this line first:$" "$tmp/out"
if grep -Eq '^ +sudo +tego( |$)|sudo +tego +(setup|doctor|run|status|stop|gc|adopt)' "$tmp/out"; then
	echo "FAIL the install printed a bare sudo tego line, which sudo's secure_path does not find" >&2
	fail=1
fi
expect "a prefix that is not on PATH says how to keep the line, and names the profile" "^  To keep it for new windows, add that line to ~/.profile too.$" "$tmp/out"
expect "a prefix that is not on PATH gets its export line" "^    export PATH=\"$tmp/prefix:\$PATH\"$" "$tmp/out"
if grep -q 'Next steps:\|serve --open' "$tmp/out"; then echo "FAIL the install still lists the old five next steps" >&2; fail=1; fi
if grep -q 'systemd-run' "$tmp/out"; then echo "FAIL an install outside SSH printed the SSH scope line" >&2; fail=1; fi

piped "$installer" TEGO_VERIFY=bogus && code=0 || code=$?
check "a piped install still refuses an unknown TEGO_VERIFY" 2 "$code"
expect "a piped install's refusal is the short form: what happened, then what to do" "^  X TEGO_VERIFY must be auto, cosign, gh or sha256, not 'bogus'.$" "$tmp/out"
expect "a piped install's refusal says what to do" "^  Do this: run the line again with a setting from that list" "$tmp/out"

# A command the script starts gets no part of the script as its stdin: here the release's tego reads all of its
# stdin when asked its version. Run before the shell had read the rest of the script, it would eat it, and the
# install would stop there with nothing installed. How far a shell reads ahead of a pipe is its own: dash reads
# blocks, bash reads a pipe a line at a time, so bash is the shell that would show it.
pin=$(sha256sum "$rel/$control" | cut -d' ' -f1)
printf '#!/bin/sh\ncat >/dev/null\necho "tego %s"\necho "control_sha256=%s"\n' "$version" "$pin" >"$rel/$archive"
resum
stdin_case() { # stdin_case SHELL
	pipe_sh=$1
	piped "$installer" && code=0 || code=$?
	check "a piped install whose tego reads stdin still installs ($(basename "$pipe_sh"))" 0 "$code"
	installed || { echo "FAIL a tego that reads stdin cut the piped install short under $pipe_sh" >&2; fail=1; }
	expect "a piped install whose tego reads stdin ends with its next step ($pipe_sh)" "^Next: tego doctor$" "$tmp/out"
	pipe_sh=""
}
stdin_case "$sysbin/sh"
if bash_path=$(command -v bash); then
	stdin_case "$bash_path"
else
	echo "skip a piped install under bash: no bash"
fi
release

# A download cut short is a script with no end, and the shell must run none of it: here the connection drops just
# after the line that moves tego into place, so a script run line by line would have installed both binaries.
cut=$(grep -n 'tmp_bin="" # moved' "$installer" | cut -d: -f1)
head -n "$cut" "$installer" >"$tmp/install-cut.sh"
piped "$tmp/install-cut.sh" && code=0 || code=$?
if installed_any || grep -q 'installed tego' "$tmp/out"; then
	echo "FAIL an install script cut short, piped into sh, installed something (exit $code)" >&2
	sed 's/^/     /' "$tmp/out" >&2
	fail=1
else
	echo "ok   an install script cut short, piped into sh, installs nothing (exit $code)"
fi

# Public issue 87. The folders the installer itself makes on the way to its prefix are never group- or other-writable,
# whatever the login umask (Ubuntu's is 0002, so a plain mkdir -p made ~/.local and ~/.local/bin mode 775, and tego's
# check of the path it prints a sudo line for then withheld the line). A folder that was already there is left as it is,
# and the installer says nothing about it. mode_of prints the symbolic mode ls shows, which is the same on every system.
# shellcheck disable=SC2012 # the symbolic mode ls prints reads the same on every system; find has no portable way to print it
mode_of() { ls -ld -- "$1" | cut -c1-10; }
want_mode() { # want_mode NAME FOLDER MODE
	if [ "$(mode_of "$2")" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: $2 is $(mode_of "$2"), want $3" >&2; fail=1; fi
}
fresh="$tmp/fresh home/.local/bin"
rm -rf "$tmp/fresh home"
(umask 0002; run "" TEGO_VERIFY=sha256 TEGO_PREFIX="$fresh") && code=0 || code=$?
check "an install into folders that do not exist yet, under umask 0002, installs" 0 "$code"
want_mode "under umask 0002 the folder the installer made above the prefix is 755" "$tmp/fresh home/.local" drwxr-xr-x
want_mode "under umask 0002 the prefix the installer made is 755" "$fresh" drwxr-xr-x
if grep -Eq 'chmod|permission|mode' "$tmp/out"; then echo "FAIL an install that made folders talked about their modes" >&2; sed 's/^/     /' "$tmp/out" >&2; fail=1; fi
rm -rf "$tmp/fresh home"
(umask 0077; run "" TEGO_VERIFY=sha256 TEGO_PREFIX="$fresh") && code=0 || code=$?
check "an install into folders that do not exist yet, under umask 0077, installs" 0 "$code"
want_mode "a stricter umask is kept for the folder above the prefix" "$tmp/fresh home/.local" drwx------
want_mode "a stricter umask is kept for the prefix" "$fresh" drwx------
rm -rf "$tmp/fresh home"
mkdir -p "$tmp/fresh home/.local/bin"
chmod 775 "$tmp/fresh home/.local" "$fresh"
(umask 0002; run_into TEGO_PREFIX="$fresh") && code=0 || code=$?
check "an install into folders that already exist at 775 installs" 0 "$code"
want_mode "an existing folder above the prefix keeps its mode" "$tmp/fresh home/.local" drwxrwxr-x
want_mode "an existing prefix keeps its mode" "$fresh" drwxrwxr-x
if grep -Eq 'chmod|permission|mode' "$tmp/out"; then echo "FAIL an install into existing folders talked about their modes" >&2; sed 's/^/     /' "$tmp/out" >&2; fail=1; fi
rm -rf "$tmp/fresh home"
mkdir -p "$tmp/fresh home/.local"
chmod 775 "$tmp/fresh home/.local"
(umask 0002; run_into TEGO_PREFIX="$fresh") && code=0 || code=$?
check "an install that makes only the prefix under an existing 775 folder installs" 0 "$code"
want_mode "the existing folder keeps 775 while the prefix under it is made 755" "$tmp/fresh home/.local" drwxrwxr-x
want_mode "the prefix made under an existing 775 folder is 755" "$fresh" drwxr-xr-x
rm -rf "$tmp/fresh home"

# The export line only when the prefix is not on PATH, and the scope line only over SSH.
run "$tmp/prefix" TEGO_VERIFY=sha256 SSH_CONNECTION="192.0.2.1 50000 192.0.2.2 22" && code=0 || code=$?
check "an install over SSH into a prefix on PATH installs" 0 "$code"
if grep -q 'export PATH' "$tmp/out"; then echo "FAIL a prefix already on PATH got an export line" >&2; fail=1; fi
# A tego whose commands the installer cannot read (it lists none) is told nothing about a user scope: the line is no
# longer printed for every SSH login (Public issue 88).
if grep -q 'systemd-run\|user scope' "$tmp/out"; then echo "FAIL an install over SSH of a tego with no command list printed a scope line" >&2; fail=1; fi
# Over SSH tego watch fails too: the line never says such a shell can record.
if grep -q 'can only record' "$tmp/out"; then echo "FAIL an install over SSH says the shell can only record" >&2; fail=1; fi

# A release whose tego lists setup in its help ends with tego setup; the releases above, which list none, keep
# tego doctor, so the line never names a command the installed tego lacks.
pin=$(sha256sum "$rel/$control" | cut -d' ' -f1)
# shellcheck disable=SC2016 # $1 is the fake tego's own argument, expanded when it runs.
printf '#!/bin/sh\ncase "$1" in help) printf "commands:\\n  doctor  check\\n  setup   where this machine is\\n" ;;\n*) echo "tego %s"; echo "control_sha256=%s" ;; esac\n' \
	"$version" "$pin" >"$rel/$archive"
resum
piped "$installer" && code=0 || code=$?
check "a release with tego setup installs" 0 "$code"
expect "the install of a tego with setup says tego setup is next" "^Next: tego setup$" "$tmp/out"
if grep -q "Import them first" "$tmp/out"; then echo "FAIL a tego without rules import is told to import" >&2; fail=1; fi
expect "the install of a tego with setup, while the prefix is off PATH, says how to run it here" "^    export PATH=\"$tmp/prefix:\$PATH\"$" "$tmp/out"
# With the prefix on PATH the bare name works in this shell, and the line keeps it.
run "$tmp/prefix" TEGO_VERIFY=sha256 && code=0 || code=$?
check "an install into a prefix on PATH installs" 0 "$code"
expect "with the prefix on PATH the next command is the bare name" "^Next: tego setup$" "$tmp/out"
if grep -q 'This window does not find tego' "$tmp/out"; then echo "FAIL a prefix already on PATH got the not-found note" >&2; fail=1; fi
# A prefix whose name a shell would split or expand is quoted in the command, so pasting it runs it.
# shellcheck disable=SC2016 # the dollar sign is part of the folder name
odd="$tmp/odd \$x"
run "" TEGO_VERIFY=sha256 TEGO_PREFIX="$odd" && code=0 || code=$?
check "an install into a prefix with a space and a dollar sign installs" 0 "$code"
ending=$(grep '^    export PATH=' "$tmp/out")
# shellcheck disable=SC2016 # the backslash before the dollar sign is what the line must print
want_ending=$(printf '    export PATH="%s/odd \\$x:$PATH"' "$tmp")
check "an odd prefix is quoted in the line that makes it work here" "$want_ending" "$ending"
# A tego that opens a user scope itself (its help says so, as an older build's run line did): over SSH the installer says
# nothing about a shell in the user manager when a manager runs, and no longer tells a person to open one first.
# shellcheck disable=SC2016 # The fake binary reads its own $1.
printf '#!/bin/sh\ncase "$1" in help) printf "commands:\n  run     run a command (opens a user scope when needed)\n  setup   where this machine is\n" ;;\n*) echo "tego %s"; echo "control_sha256=%s" ;; esac\n' \
    "$version" "$pin" >"$rel/$archive"
resum
mkdir -p "$tmp/xdg" "$tmp/sysroot-systemd/run/systemd/system" "$tmp/sysroot-systemd/etc"
printf 'NAME="Debian"\nID=debian\n' >"$tmp/sysroot-systemd/etc/os-release"
# The same build on a login with no user manager (no runtime folder): the one line that is true there, and still no scope advice.
run "$tmp/prefix" TEGO_VERIFY=sha256 TEGO_TEST_SYSROOT="$tmp/sysroot-systemd" XDG_RUNTIME_DIR="$tmp/xdg-absent" SSH_CONNECTION="192.0.2.1 50000 192.0.2.2 22" && code=0 || code=$?
check "automatic scope build installs over SSH with no user manager" 0 "$code"
expect "automatic scope build says when there is no user service manager" "this login has no user service manager (there is no $tmp/xdg-absent)" "$tmp/out"
if grep -q 'systemd-run\|outside your user manager' "$tmp/out"; then echo "FAIL a login with no user manager was told to open a shell in it" >&2; sed 's/^/     /' "$tmp/out" >&2; fail=1; fi
run "$tmp/prefix" TEGO_VERIFY=sha256 TEGO_TEST_SYSROOT="$tmp/sysroot-systemd" XDG_RUNTIME_DIR="$tmp/xdg" SSH_CONNECTION="192.0.2.1 50000 192.0.2.2 22" && code=0 || code=$?
check "automatic scope build installs over SSH" 0 "$code"
if grep -q 'no user service manager' "$tmp/out"; then echo "FAIL a login whose user manager runs was told it has none" >&2; sed 's/^/     /' "$tmp/out" >&2; fail=1; fi
if grep -qi "account's ~/.local/bin\|service unit" "$tmp/out"; then echo "FAIL the default screen has the service-account note" >&2; fail=1; fi
if grep -q 'systemd-run\|outside your user manager' "$tmp/out"; then echo "FAIL a tego that opens its own scope was told to open a shell first" >&2; sed 's/^/     /' "$tmp/out" >&2; fail=1; fi

# A release whose tego lists start ends with tego start, the guide, by the same name as the other next commands: the
# full path while the prefix is off PATH, the bare name when it is on PATH.
# shellcheck disable=SC2016 # $1 is the fake tego's own argument, expanded when it runs.
printf '#!/bin/sh\ncase "$1" in help) printf "commands:\\n   start            set up\\n   setup   where this machine is\\n" ;;\n*) echo "tego %s"; echo "control_sha256=%s" ;; esac\n' \
	"$version" "$pin" >"$rel/$archive"
resum
piped "$installer" && code=0 || code=$?
check "a release with tego start installs" 0 "$code"
expect "the install of a tego with start says tego start is next" "^Next: tego start$" "$tmp/out"
expect "the install of a tego with start, while the prefix is off PATH, says how to run it here" "^    export PATH=\"$tmp/prefix:\$PATH\"$" "$tmp/out"
run "$tmp/prefix" TEGO_VERIFY=sha256 && code=0 || code=$?
check "an install of a tego with start into a prefix on PATH installs" 0 "$code"
expect "with the prefix on PATH the start line is the bare name" "^Next: tego start$" "$tmp/out"

# This release's tego names its guide in tego version (guide=setup) and has no start: the next command is tego setup,
# and the closing lines about the user manager are still said (once, over SSH without a manager).
# shellcheck disable=SC2016 # $1 is the fake tego's own argument, expanded when it runs.
printf '#!/bin/sh\ncase "$1" in help) printf "commands:\\n   setup            set up\\n   run              run\\n" ;;\nversion) echo "tego %s"; echo "control_sha256=%s"; echo "guide=setup" ;;\n*) echo "tego %s"; echo "control_sha256=%s" ;; esac\n' \
	"$version" "$pin" "$version" "$pin" >"$rel/$archive"
resum
piped "$installer" && code=0 || code=$?
check "a release whose tego names its guide installs" 0 "$code"
expect "the install of a tego with guide=setup says tego setup is next" "^Next: tego setup$" "$tmp/out"
expect "a tego with rules import says to import own rules first" "^  Have your own rules? Import them first: tego rules import <file | https link>$" "$tmp/out"

# A tego that starts an agent by its name, with that agent here: the next command is that one, in the person's project. An
# agent this tego does not list is not named, and with none of them here setup stays the next command.
# shellcheck disable=SC2016 # $1 is the fake tego's own argument, expanded when it runs.
printf '#!/bin/sh\ncase "$1" in help) printf "commands:\\n   codex            start Codex\\n   setup            set up\\n" ;;\nversion) echo "tego %s"; echo "control_sha256=%s"; echo "guide=setup" ;;\n*) echo "tego %s"; echo "control_sha256=%s" ;; esac\n' \
	"$version" "$pin" "$version" "$pin" >"$rel/$archive"
resum
mkdir -p "$tmp/agents"
printf '#!/bin/sh\n' >"$tmp/agents/claude"
chmod 755 "$tmp/agents/claude"
run "$tmp/prefix:$tmp/agents" TEGO_VERIFY=sha256 && code=0 || code=$?
check "an install beside an agent this tego does not start by name installs" 0 "$code"
expect "an agent this tego does not list is not named" "^Next: tego setup$" "$tmp/out"
printf '#!/bin/sh\n' >"$tmp/agents/codex"
chmod 755 "$tmp/agents/codex"
run "$tmp/prefix:$tmp/agents" TEGO_VERIFY=sha256 && code=0 || code=$?
check "an install beside an agent installs" 0 "$code"
expect "with an agent here its own command is next" "^Next, in your project's folder: tego codex$" "$tmp/out"
expect "a person with no project is told of setup" "^  No project yet? tego setup makes a small one to try\.$" "$tmp/out"
if grep -q '^Next: ' "$tmp/out"; then echo "FAIL with an agent here there are two next commands" >&2; fail=1; fi

# Public issue 88: the closing lines about this login's user service manager. A tego that lists start enters a user
# scope by itself (tego run, watch and test do; start, setup and doctor rehearse it), so no line tells a person to open
# a shell in the manager first, over SSH or anywhere else. The installer says something in two cases it can see
# cheaply and surely, the ones tego start and tego doctor word too: this login has no user service manager (no runtime
# folder), and a manager with no message bus on a Debian or Ubuntu with apt (the dashboard cannot start). TEGO_TEST_SYSROOT
# stands in for the root of /run/systemd/system and /etc/os-release; XDG_RUNTIME_DIR names the runtime folder, as it
# does for tego.
# shellcheck disable=SC2016 # $1 is the fake tego's own argument, expanded when it runs.
printf '#!/bin/sh\ncase "$1" in help) printf "commands:\\n   start            set up\\n   run              run\\n   setup   where this machine is\\n" ;;\n*) echo "tego %s"; echo "control_sha256=%s" ;; esac\n' \
	"$version" "$pin" >"$rel/$archive"
resum
# sysroot_with NAME ID [ID_LIKE]: a root with systemd as init and an os-release of that distribution.
sysroot_with() {
	mkdir -p "$tmp/sysroot-$1/run/systemd/system" "$tmp/sysroot-$1/etc"
	printf 'NAME="%s"\nID=%s\n' "$1" "$2" >"$tmp/sysroot-$1/etc/os-release"
	[ -z "${3:-}" ] || printf 'ID_LIKE="%s"\n' "$3" >>"$tmp/sysroot-$1/etc/os-release"
}
sysroot_with debian debian
sysroot_with ubuntu ubuntu debian
sysroot_with fedora fedora
mkdir -p "$tmp/sysroot-initd/etc"
cp "$tmp/sysroot-debian/etc/os-release" "$tmp/sysroot-initd/etc/os-release"
mkdir -p "$fake/apt"
printf '#!/bin/sh\nexit 0\n' >"$fake/apt/apt-get"
chmod +x "$fake/apt/apt-get"
# A runtime folder with a bus socket (python3 binds it and leaves the file), and one without.
mkdir -p "$tmp/rt-bus" "$tmp/rt-nobus"
chmod 700 "$tmp/rt-bus" "$tmp/rt-nobus"
have_socket=0
if command -v python3 >/dev/null 2>&1 && python3 -c 'import socket,sys; socket.socket(socket.AF_UNIX).bind(sys.argv[1])' "$tmp/rt-bus/bus" 2>/dev/null; then have_socket=1; fi
ssh_env="192.0.2.1 50000 192.0.2.2 22"
bus_line="The dashboard cannot start: your user service manager has no message bus (D-Bus), and Tego's dashboard runs in it; Debian and Ubuntu cloud images leave out the package that gives it one."
quiet_about_session() { # quiet_about_session NAME: nothing about a user manager, a scope or a bus in the output
	if grep -q 'systemd-run\|user scope\|user service manager\|D-Bus\|dbus-user-session' "$tmp/out"; then
		echo "FAIL $1: the output speaks of a user manager, a scope or a bus" >&2
		sed 's/^/     /' "$tmp/out" >&2
		fail=1
	else
		echo "ok   $1"
	fi
}
if [ "$(id -u)" = 0 ]; then
	echo "skip the closing lines about the user manager and its bus: the installer says nothing to root, and this runs as root"
else
	if [ "$have_socket" = 1 ]; then
		run "$fake/apt" TEGO_VERIFY=sha256 TEGO_TEST_SYSROOT="$tmp/sysroot-debian" XDG_RUNTIME_DIR="$tmp/rt-bus" SSH_CONNECTION="$ssh_env" && code=0 || code=$?
		check "SSH with a user manager and a bus installs" 0 "$code"
		quiet_about_session "SSH with a user manager and a bus: no scope line, no bus line"
		ending=$(tail -n 2 "$tmp/out")
		expect "SSH with a user manager and a bus ends with tego start" "^Next: tego start$" "$tmp/out"
		run "$fake/apt" TEGO_VERIFY=sha256 TEGO_TEST_SYSROOT="$tmp/sysroot-debian" XDG_RUNTIME_DIR="$tmp/rt-bus" && code=0 || code=$?
		check "a desktop session installs" 0 "$code"
		quiet_about_session "a desktop session (no SSH, a manager and a bus): nothing about the manager"
		run "$fake/apt" TEGO_VERIFY=sha256 TEGO_TEST_SYSROOT="$tmp/sysroot-debian" XDG_RUNTIME_DIR="$tmp/rt-nobus" DBUS_SESSION_BUS_ADDRESS="unix:path=$tmp/rt-bus/bus,guid=x" && code=0 || code=$?
		check "a bus named by DBUS_SESSION_BUS_ADDRESS installs" 0 "$code"
		quiet_about_session "a bus socket named by DBUS_SESSION_BUS_ADDRESS counts as there"
	else
		echo "skip the cases with a bus socket: python3 cannot make one here"
	fi

	# SSH without a user manager: the one line that is true, once, before the next step.
	run "$fake/apt" TEGO_VERIFY=sha256 TEGO_TEST_SYSROOT="$tmp/sysroot-debian" XDG_RUNTIME_DIR="$tmp/rt-absent" SSH_CONNECTION="$ssh_env" && code=0 || code=$?
	check "SSH without a user manager installs" 0 "$code"
	want="this login has no user service manager (there is no $tmp/rt-absent), so Tego cannot open a user scope for a run from here; the step below says what to do."
	flat_of "$tmp/out"
	if [ "$(grep -cF -- "$want" "$tmp/flat")" != 1 ]; then echo "FAIL SSH without a user manager: the line is not printed once" >&2; sed 's/^/     /' "$tmp/out" >&2; fail=1; else echo "ok   SSH without a user manager says so once"; fi
	if grep -q 'systemd-run\|D-Bus' "$tmp/out"; then echo "FAIL SSH without a user manager: a scope shell or a bus was named" >&2; fail=1; fi
	ending=$(tail -n 2 "$tmp/out")
	expect "SSH without a user manager still ends with tego start" "^Next: tego start$" "$tmp/out"
	# systemd is not this machine's init: there is no user manager to speak of, and the installer says nothing.
	run "$fake/apt" TEGO_VERIFY=sha256 TEGO_TEST_SYSROOT="$tmp/sysroot-initd" XDG_RUNTIME_DIR="$tmp/rt-absent" SSH_CONNECTION="$ssh_env" && code=0 || code=$?
	check "a machine whose init is not systemd installs" 0 "$code"
	quiet_about_session "no systemd as init: nothing about a manager"

	# A manager with no bus, on Debian or Ubuntu with apt: tego start's own words and package line, before the next step.
	for distro in debian ubuntu; do
		run "$fake/apt" TEGO_VERIFY=sha256 TEGO_TEST_SYSROOT="$tmp/sysroot-$distro" XDG_RUNTIME_DIR="$tmp/rt-nobus" SSH_CONNECTION="$ssh_env" && code=0 || code=$?
		check "a $distro login with no bus installs" 0 "$code"
		expect "a $distro login with no bus gets tego start's sentence" "$bus_line" "$tmp/out"
		expect "a $distro login with no bus gets the package line" "^  sudo apt install dbus-user-session\$" "$tmp/out"
		expect "a $distro login with no bus is told to log in again" "^then log out and log in again\$" "$tmp/out"
		if grep -q 'systemd-run' "$tmp/out"; then echo "FAIL a $distro login with no bus was told to open a scope shell" >&2; fail=1; fi
		ending=$(tail -n 2 "$tmp/out")
		expect "a $distro login with no bus still ends with tego start" "^Next: tego start$" "$tmp/out"
	done
	run "$fake/apt" TEGO_VERIFY=sha256 TEGO_TEST_SYSROOT="$tmp/sysroot-debian" XDG_RUNTIME_DIR="$tmp/rt-nobus" && code=0 || code=$?
	expect "a desktop session with no bus gets the same lines (SSH does not matter)" "^  sudo apt install dbus-user-session\$" "$tmp/out"
	# Where the installer cannot be sure it says nothing.
	run "$fake/apt" TEGO_VERIFY=sha256 TEGO_TEST_SYSROOT="$tmp/sysroot-fedora" XDG_RUNTIME_DIR="$tmp/rt-nobus" SSH_CONNECTION="$ssh_env" && code=0 || code=$?
	quiet_about_session "no bus on another family: nothing (the guide names the package by what it does)"
	run "" TEGO_VERIFY=sha256 TEGO_TEST_SYSROOT="$tmp/sysroot-debian" XDG_RUNTIME_DIR="$tmp/rt-nobus" SSH_CONNECTION="$ssh_env" && code=0 || code=$?
	quiet_about_session "no bus on a Debian without apt: nothing"
	run "$fake/apt" TEGO_VERIFY=sha256 TEGO_TEST_SYSROOT="$tmp/sysroot-debian" XDG_RUNTIME_DIR="$tmp/rt-nobus" DBUS_SESSION_BUS_ADDRESS="unix:abstract=/tmp/dbus-x" && code=0 || code=$?
	quiet_about_session "a bus address of another kind cannot be checked by a file: nothing"
	run "$fake/apt" TEGO_VERIFY=sha256 TEGO_TEST_SYSROOT="$tmp/sysroot-debian" XDG_RUNTIME_DIR="relative/rt" SSH_CONNECTION="$ssh_env" HOME="$tmp" && code=0 || code=$?
	check "a relative XDG_RUNTIME_DIR installs" 0 "$code"
	# A tego older than start (it lists setup only) is told nothing about a manager or a bus.
	# shellcheck disable=SC2016 # $1 is the fake tego's own argument, expanded when it runs.
	printf '#!/bin/sh\ncase "$1" in help) printf "commands:\\n  doctor  check\\n  setup   where this machine is\\n" ;; *) echo "tego %s"; echo "control_sha256=%s" ;; esac\n' \
		"$version" "$pin" >"$rel/$archive"
	resum
	run "$fake/apt" TEGO_VERIFY=sha256 TEGO_TEST_SYSROOT="$tmp/sysroot-debian" XDG_RUNTIME_DIR="$tmp/rt-absent" SSH_CONNECTION="$ssh_env" && code=0 || code=$?
	quiet_about_session "a tego with no start (no manager line) and no scope line over SSH"
	run "$fake/apt" TEGO_VERIFY=sha256 TEGO_TEST_SYSROOT="$tmp/sysroot-debian" XDG_RUNTIME_DIR="$tmp/rt-nobus" SSH_CONNECTION="$ssh_env" && code=0 || code=$?
	quiet_about_session "a tego with no start has no dashboard line either"
	# This release's tego (guide=setup, no start) is still told about a login with no user manager, and ends with setup.
	# shellcheck disable=SC2016 # $1 is the fake tego's own argument, expanded when it runs.
	printf '#!/bin/sh\ncase "$1" in help) printf "commands:\\n   setup            set up\\n   run              run\\n" ;;\nversion) echo "tego %s"; echo "control_sha256=%s"; echo "guide=setup" ;;\n*) echo "tego %s"; echo "control_sha256=%s" ;; esac\n' \
		"$version" "$pin" "$version" "$pin" >"$rel/$archive"
	resum
	run "$fake/apt" TEGO_VERIFY=sha256 TEGO_TEST_SYSROOT="$tmp/sysroot-debian" XDG_RUNTIME_DIR="$tmp/rt-absent" SSH_CONNECTION="$ssh_env" && code=0 || code=$?
	check "a tego with guide=setup over SSH without a user manager installs" 0 "$code"
	flat_of "$tmp/out"
	if [ "$(grep -cF -- "this login has no user service manager" "$tmp/flat")" != 1 ]; then
		echo "FAIL a tego with guide=setup: the user manager line is not printed once" >&2; sed 's/^/     /' "$tmp/out" >&2; fail=1
	else
		echo "ok   a tego with guide=setup still says the user manager line"
	fi
	expect "a tego with guide=setup over SSH ends with tego setup" "^Next: tego setup$" "$tmp/out"
fi
release

# ---- The installer on systems that lack what it used to require, and on faults it now repairs or explains ----------------
# Each case names the system or the fault. The PATH of each run holds only the tools the case wants (mkpath), so a curl,
# wget or python3 on the machine running the suite changes nothing.
base_tools="sh awk sed grep uname mktemp rm rmdir mkdir cp chmod mv basename dirname cat id ls tr od sleep tail cut date stty"
mkpath() { # mkpath NAME [TOOL...]: a folder of the base tools plus the named ones; a tool this machine lacks is left out
	d="$tmp/path-$1"
	shift
	rm -rf "$d"
	mkdir -p "$d"
	for t in $base_tools "$@"; do
		p=$(command -v "$t") && ln -s "$p" "$d/$t"
	done
	echo "$d"
}
refute() { # refute NAME PATTERN FILE
	if grep -q -- "$2" "$3"; then
		echo "FAIL $1: $3 has '$2'" >&2
		sed 's/^/     /' "$3" >&2
		fail=1
	fi
}
runp() { # runp PATHDIR [VAR=VALUE...]: install.sh into a fresh prefix with exactly PATHDIR as PATH, the checksum alone as the check
	pdir=$1
	shift
	rm -rf "$tmp/prefix" "$tmp/log" && : >"$tmp/log"
	set +e
	env -i HOME="$tmp" TMPDIR="$tmp" PATH="$pdir" FAKE_LOG="$tmp/log" TEGO_TEST_RETRY_WAIT="0 0" TEGO_VERSION="$version" \
		TEGO_BASE_URL="file://$tmp/releases" TEGO_PREFIX="$tmp/prefix" TEGO_VERIFY=sha256 "$@" "$sysbin/sh" "$installer" >"$tmp/out" 2>&1
	code=$?
	set -e
	return "$code"
}
count_lines() { grep -c -- "$1" "$2" || :; }

# SHA-256 without sha256sum: each stand-in is used only after it hashes nothing right, and the comparison is unchanged.
for tool in shasum openssl python3; do
	command -v "$tool" >/dev/null 2>&1 || { echo "skip SHA-256 through $tool: not on this machine"; continue; }
	pd=$(mkpath "sha-$tool" curl "$tool")
	runp "$pd" && code=0 || code=$?
	check "a system with only $tool for SHA-256 installs" 0 "$code"
	installed || { echo "FAIL a system with only $tool for SHA-256 installed nothing" >&2; fail=1; }
	printf '\n# changed\n' >>"$rel/$archive"
	runp "$pd" && code=0 || code=$?
	check "a system with only $tool for SHA-256 still refuses a changed archive" 7 "$code"
	if installed_any; then echo "FAIL $tool: a changed archive was installed" >&2; fail=1; fi
	release
done
mkdir -p "$fake/badsha"
printf '#!/bin/sh\necho not-a-digest\n' >"$fake/badsha/sha256sum"
chmod +x "$fake/badsha/sha256sum"
pd=$(mkpath sha-none curl)
ln -s "$fake/badsha/sha256sum" "$pd/sha256sum"
runp "$pd" && code=0 || code=$?
check "a sha256sum that does not hash right is not trusted, and with no other tool the install stops" 2 "$code"
expect "no usable SHA-256 tool is named" "no tool to check downloads with" "$tmp/out"
if installed_any; then echo "FAIL an install went ahead with no usable SHA-256 tool" >&2; fail=1; fi

# No mktemp, an unusable TMPDIR: the installer makes its own folder, and removes it.
pd=$(mkpath no-mktemp curl sha256sum)
rm -f "$pd/mktemp"
runp "$pd" && code=0 || code=$?
check "a system with no mktemp installs" 0 "$code"
for left in "$tmp"/tego-install.*; do
	[ -e "$left" ] && { echo "FAIL a folder of the installer's was left behind: $left" >&2; fail=1; }
done
pd=$(mkpath tmpdir curl sha256sum)
runp "$pd" TMPDIR="$tmp/no-such-folder" && code=0 || code=$?
check "a TMPDIR that does not exist falls back to /tmp" 0 "$code"
mkdir -p "$tmp/ro-tmp" && chmod 555 "$tmp/ro-tmp"
if [ "$(id -u)" != 0 ]; then
	runp "$pd" TMPDIR="$tmp/ro-tmp" && code=0 || code=$?
	check "a TMPDIR that cannot be written falls back to /tmp" 0 "$code"
fi
chmod 755 "$tmp/ro-tmp"

# A disk that fills while the download is written: one line, exit 8, the way out named.
runp "$fake/curl:$pd" REAL_CURL="$sysbin/curl" FAKE_CURL_ARCHIVE=net && code=0 || code=$?
check "a connection that never happens is a download failure (retries are bounded)" 6 "$code"
expect "each retry says what it is doing" "Trying again in 0 seconds (try 2 of 3)" "$tmp/out"
expect "the third try is the last" "Trying again in 0 seconds (try 3 of 3)" "$tmp/out"
refute "no fourth try" "try 4 of" "$tmp/out"
runp "$fake/curl:$pd" REAL_CURL="$sysbin/curl" FAKE_CURL_ARCHIVE=tls && code=0 || code=$?
check "a TLS failure is a download failure" 6 "$code"
expect "a TLS failure names the clock first" "The clock is the usual cause: this computer says " "$tmp/out"
refute "a TLS failure is not retried" "Trying again" "$tmp/out"
runp "$fake/curl:$pd" REAL_CURL="$sysbin/curl" FAKE_CURL_ARCHIVE=404 && code=0 || code=$?
refute "a missing file is not retried" "Trying again" "$tmp/out"
runp "$pd" https_proxy="http://user:secret@127.0.0.1:9" TEGO_BASE_URL="https://example.invalid/r" && code=0 || code=$?
check "an HTTP proxy that refuses is a download failure" 6 "$code"
expect "the proxy is named" "through the proxy http://127.0.0.1:9" "$tmp/out"
refute "the proxy's password is not shown" "secret" "$tmp/out"

# Where the install goes: HOME, ~/.local, a folder that is not the person's, a mount that will not run programs.
mkdir -p "$fake/passwd"
cat >"$fake/passwd/getent" <<'EOF'
#!/bin/sh
# passwd NAME: the account database, as the case's FAKE_PASSWD_HOME and FAKE_PASSWD_USER say.
[ "$1" = passwd ] || exit 2
if [ "$2" = "${FAKE_PASSWD_USER:-nobody-here}" ]; then
	echo "$2:x:4242:4343::${FAKE_PASSWD_HOME}:/bin/sh"
else
	echo "$2:x:1:1::${FAKE_PASSWD_HOME}:/bin/sh"
fi
EOF
chmod +x "$fake/passwd/getent"
pd=$(mkpath home curl sha256sum)
ln -s "$fake/passwd/getent" "$pd/getent"
rm -rf "$tmp/derived"
mkdir -p "$tmp/derived"
set +e
env -i TMPDIR="$tmp" PATH="$pd" FAKE_PASSWD_HOME="$tmp/derived" TEGO_TEST_RETRY_WAIT="0 0" TEGO_VERSION="$version" \
	TEGO_BASE_URL="file://$tmp/releases" TEGO_VERIFY=sha256 "$pd/sh" "$installer" >"$tmp/out" 2>&1
code=$?
set -e
check "a login with no HOME takes its home from the account database" 0 "$code"
[ -x "$tmp/derived/.local/bin/tego" ] || { echo "FAIL a login with no HOME did not install into the home the account database names" >&2; fail=1; }
pd2=$(mkpath nohome curl sha256sum)
ln -s "$fake/passwd/getent" "$pd2/getent"
set +e
env -i TMPDIR="$tmp" PATH="$pd2" TEGO_TEST_RETRY_WAIT="0 0" TEGO_VERSION="$version" HOME= FAKE_PASSWD_HOME= \
	TEGO_BASE_URL="file://$tmp/releases" TEGO_VERIFY=sha256 TEGO_PREFIX= "$pd2/sh" "$installer" >"$tmp/out" 2>&1 </dev/null
code=$?
set -e
check "a login with no HOME and no home in the account database says where to look" 8 "$code"
expect "that message names TEGO_PREFIX" "TEGO_PREFIX=/folder" "$tmp/out"
rm -rf "${tmp:?}/home"
mkdir -p "$tmp/home"
: >"$tmp/home/.local"
runp "$pd" HOME="$tmp/home" TEGO_PREFIX= FAKE_PASSWD_HOME="$tmp/home" && code=0 || code=$?
check "a file named ~/.local is refused, not installed around" 8 "$code"
expect "a file where a folder belongs is named, with the command to move it" "is a file, not a folder, so nothing can be installed under it. Do this: move it away, then run the line again: mv " "$tmp/out"
rm -f "$tmp/home/.local"
if [ "$(id -u)" != 0 ]; then
	mkdir -p "$tmp/ro-prefix" && chmod 555 "$tmp/ro-prefix"
	runp "$pd" TEGO_PREFIX="$tmp/ro-prefix/bin" && code=0 || code=$?
	check "a folder that cannot be written is refused with the way out" 8 "$code"
	expect "an unwritable folder says so and names TEGO_PREFIX" "TEGO_PREFIX=/some/folder" "$tmp/out"
	chmod 755 "$tmp/ro-prefix"
	mkdir -p "$tmp/ro-prefix/bin" && chmod 555 "$tmp/ro-prefix/bin"
	runp "$pd" TEGO_PREFIX="$tmp/ro-prefix/bin" && code=0 || code=$?
	check "an existing folder that cannot be written is refused with the way out" 8 "$code"
	chmod 755 "$tmp/ro-prefix/bin"
fi
# A mount that will not run programs: the new tego is tried where it sits, and the refusal says why.
printf '#!/bin/sh\necho "sh: 1: tego: Permission denied" >&2\nexit 126\n' >"$rel/$archive"
resum
runp "$pd" && code=0 || code=$?
check "a folder on a noexec mount is refused" 8 "$code"
expect "a noexec mount is named, with TEGO_PREFIX" "is not allowed to run from .*Do this: choose a folder that allows programs: TEGO_PREFIX=/some/folder" "$tmp/out"
release
# A relative TEGO_PREFIX and a leading ~ are made absolute: the next command works from any folder.
mkdir -p "$tmp/cwd"
set +e
(cd "$tmp/cwd" && env -i HOME="$tmp" TMPDIR="$tmp" PATH="$pd" TEGO_TEST_RETRY_WAIT="0 0" TEGO_VERSION="$version" \
	TEGO_BASE_URL="file://$tmp/releases" TEGO_VERIFY=sha256 TEGO_PREFIX=rel/bin "$pd/sh" "$installer") >"$tmp/out" 2>&1
code=$?
set -e
check "a relative TEGO_PREFIX installs" 0 "$code"
[ -x "$tmp/cwd/rel/bin/tego" ] || { echo "FAIL a relative TEGO_PREFIX did not install under the working folder" >&2; fail=1; }
# The folder ends the line, or, when the line wraps under a long path and is read joined, is followed by a space.
expect "a relative TEGO_PREFIX is shown as an absolute path" "Installed in $tmp/cwd/rel/bin\( \|\$\)" "$tmp/out"
# Interrupted installs and old ones: a dead process's temporary file goes, a live one's stays, a broken tego is replaced.
rm -rf "$tmp/prefix" "$tmp/log" && mkdir -p "$tmp/prefix"
printf 'half' >"$tmp/prefix/.tego.tmp.999999"
printf 'live' >"$tmp/prefix/.tego-control.tmp.$$"
: >"$tmp/prefix/tego"
chmod 755 "$tmp/prefix/tego"
run_into && code=0 || code=$?
check "an install over an interrupted one and a broken tego installs" 0 "$code"
[ ! -e "$tmp/prefix/.tego.tmp.999999" ] || { echo "FAIL a dead install's temporary file was left" >&2; fail=1; }
[ -e "$tmp/prefix/.tego-control.tmp.$$" ] || { echo "FAIL a live process's temporary file was removed" >&2; fail=1; }
[ -s "$tmp/prefix/tego" ] || { echo "FAIL a broken tego was not replaced" >&2; fail=1; }
run_into && code=0 || code=$?
check "a second run is a clean repair, not an error" 0 "$code"
# Platforms the installer can name: WSL 1, 32-bit.
mkdir -p "$fake/wsl1" "$fake/i686"
# shellcheck disable=SC2016 # $1 is the fake's own argument, expanded when it runs
printf '#!/bin/sh\ncase "$1" in -r) echo 4.4.0-19041-Microsoft ;; *) exec "$REAL_UNAME" "$@" ;; esac\n' >"$fake/wsl1/uname"
# shellcheck disable=SC2016 # $1 is the fake's own argument, expanded when it runs
printf '#!/bin/sh\ncase "$1" in -m) echo i686 ;; *) exec "$REAL_UNAME" "$@" ;; esac\n' >"$fake/i686/uname"
chmod +x "$fake/wsl1/uname" "$fake/i686/uname"
pd3=$(mkpath uname curl sha256sum)
rm -f "$pd3/uname"
ln -s "$fake/wsl1/uname" "$pd3/uname"
runp "$pd3" REAL_UNAME="$(command -v uname)" && code=0 || code=$?
check "WSL 1 is refused with the way to WSL 2" 3 "$code"
expect "WSL 1 names the command" "wsl --set-version <distribution> 2" "$tmp/out"
rm -f "$pd3/uname"
ln -s "$fake/i686/uname" "$pd3/uname"
runp "$pd3" REAL_UNAME="$(command -v uname)" && code=0 || code=$?
check "a 32-bit system is refused as unsupported" 4 "$code"
expect "a 32-bit system is named as one" "This is a 32-bit system" "$tmp/out"

# A shell that is not bash in the environment, and a home with a space and a letter outside ASCII: nothing breaks.
rm -rf "$tmp/ho me é"
mkdir -p "$tmp/ho me é"
runp "$pd" HOME="$tmp/ho me é" TEGO_PREFIX= && code=0 || code=$?
check "a home with a space and a letter outside ASCII installs" 0 "$code"
[ -x "$tmp/ho me é/.local/bin/tego" ] || { echo "FAIL a home with a space and non-ASCII letters did not get the install" >&2; fail=1; }

# ---- Run as root, and under sudo: root never writes, changes the owner of or runs files in a folder another account controls ----
# Stand-ins: id says root; ls says who owns what (everything is root's, but a path with "unsafe" in it belongs to another
# account and can be written by its group); getent is the account database; chown must never be called.
mkdir -p "$fake/root-id"
cat >"$fake/root-id/id" <<'EOF'
#!/bin/sh
case "$*" in
	-u) echo 0 ;;
	-un) echo root ;;
	"-u habit") echo 4242 ;;
	"-g habit") echo 4343 ;;
	*) exec "$REAL_ID" "$@" ;;
esac
EOF
cat >"$fake/root-id/ls" <<'EOF'
#!/bin/sh
for a in "$@"; do last=$a; done
case "$last" in
	*unsafe*) echo "drwxrwxr-x 2 4242 4343 4096 Jan  1 00:00 $last" ;;
	*) echo "drwxr-xr-x 2 0 0 4096 Jan  1 00:00 $last" ;;
esac
EOF
cat >"$fake/root-id/chown" <<'EOF'
#!/bin/sh
echo "chown $*" >>"$FAKE_LOG"
EOF
chmod +x "$fake/root-id/id" "$fake/root-id/ls" "$fake/root-id/chown"
pd4=$(mkpath root curl sha256sum)
rm -f "$pd4/id" "$pd4/ls"
ln -s "$fake/root-id/id" "$pd4/id"
ln -s "$fake/root-id/ls" "$pd4/ls"
ln -s "$fake/root-id/chown" "$pd4/chown"
ln -s "$fake/passwd/getent" "$pd4/getent"
# shellcheck disable=SC2016 # $1 is the fake tego's own argument, expanded when it runs.
printf '#!/bin/sh\ncase "$1" in help) printf "commands:\\n   start     set up\\n   doctor    check\\n" ;; doctor) echo "the doctor was run" >>"$FAKE_LOG"; exit 0 ;; *) echo "tego %s"; echo "control_sha256=%s" ;; esac\n' \
	"$version" "$pin" >"$rel/$archive"
resum
rm -rf "${tmp:?}/habit-home" "${tmp:?}/rootish" "${tmp:?}/unsafe-home"
mkdir -p "$tmp/habit-home" "$tmp/rootish" "$tmp/unsafe-home"
rootrun() { runp "$pd4" REAL_ID="$(command -v id)" "$@"; }
# a real root login: root's own home, nothing chosen
rootrun HOME="$tmp/rootish" TEGO_PREFIX= && code=0 || code=$?
check "root's own login installs into root's own home" 0 "$code"
[ -x "$tmp/rootish/.local/bin/tego" ] || { echo "FAIL root with no folder chosen did not install under its own home" >&2; fail=1; }
expect "root is told it installed for root" "Note: you are root, so Tego is installed for root " "$tmp/out"
refute "root is not asked to edit a start-up file" "Add ~/.local/bin to your PATH" "$tmp/out"
rootrun HOME="$tmp/rootish" TEGO_PREFIX= TEGO_YES=1 SHELL=/bin/bash && code=0 || code=$?
[ ! -e "$tmp/rootish/.profile" ] || { echo "FAIL root edited a start-up file" >&2; fail=1; }
expect "root's own install runs doctor" "the doctor was run" "$tmp/log"
refute "root never changes an owner" "^chown" "$tmp/log"
rootrun HOME="$tmp/unsafe-home" TEGO_PREFIX= && code=0 || code=$?
check "root with a home that belongs to another account stops" 2 "$code"
expect "that stop says whose home it is and what to do" "belongs to another account, so nothing is written there" "$tmp/out"
[ ! -e "$tmp/unsafe-home/.local" ] || { echo "FAIL root wrote into a home that belongs to another account" >&2; fail=1; }
# sudo sh for another account, no folder chosen: nothing is done, and the line to run again is the answer, from a file and piped
for form in file piped; do
	if [ "$form" = file ]; then
		rootrun HOME="$tmp/habit-home" TEGO_PREFIX= SUDO_USER=habit FAKE_PASSWD_USER=habit FAKE_PASSWD_HOME="$tmp/habit-home" && code=0 || code=$?
	else
		piped "$installer" PATH="$pd4" REAL_ID="$(command -v id)" HOME="$tmp/habit-home" TEGO_PREFIX= SUDO_USER=habit FAKE_PASSWD_USER=habit FAKE_PASSWD_HOME="$tmp/habit-home" && code=0 || code=$?
	fi
	check "sudo sh for another account, $form: nothing installed, exit 2" 2 "$code"
	expect "sudo sh, $form: the reason" "Tego installs into your own home and needs no sudo, so nothing was installed" "$tmp/out"
	expect "sudo sh, $form: the line to run again, for the version asked" "^    curl -fsSL https://github.com/Attention-Span-AI/Tego/releases/latest/download/install.sh | TEGO_VERSION=$version .*sh\$" "$tmp/out"
	[ ! -e "$tmp/habit-home/.local" ] || { echo "FAIL sudo sh ($form) wrote into the home of the account that typed it" >&2; fail=1; }
	[ ! -s "$tmp/log" ] || { echo "FAIL sudo sh ($form) ran something as root" >&2; sed 's/^/     /' "$tmp/log" >&2; fail=1; }
done
rootrun HOME="$tmp/habit-home" TEGO_PREFIX= SUDO_USER=habit TEGO_VERSION= && code=0 || code=$?
expect "sudo sh with no version asked gives the plain line" "^    curl -fsSL https://github.com/Attention-Span-AI/Tego/releases/latest/download/install.sh | TEGO_BASE_URL=file://.*sh\$" "$tmp/out"
# releases/latest never names a release candidate, so a candidate's copy gives its own address in that line.
sed "s|^own_release=''\$|own_release='v0.2.0-rc.8'|" "$installer" >"$tmp/install-candidate.sh"
piped "$tmp/install-candidate.sh" PATH="$pd4" REAL_ID="$(command -v id)" HOME="$tmp/habit-home" TEGO_PREFIX= TEGO_VERSION= SUDO_USER=habit FAKE_PASSWD_USER=habit FAKE_PASSWD_HOME="$tmp/habit-home" && code=0 || code=$?
check "sudo sh with a candidate's installer: nothing installed, exit 2" 2 "$code"
expect "sudo sh with a candidate's installer: the line to run again is the candidate's own" "^    curl -fsSL https://github.com/Attention-Span-AI/Tego/releases/download/v0.2.0-rc.8/install.sh | TEGO_BASE_URL=file://.*sh\$" "$tmp/out"
rootrun HOME="$tmp/habit-home" TEGO_PREFIX= SUDO_USER=habit 'TEGO_VERSION=v1;touch /x' && code=0 || code=$?
refute "a hostile version is never put in the line to run" "touch" "$tmp/out"
# A value is shown only when it is printable ASCII without "!" (single-quoted when a shell would treat it specially); any other is left
# out, and the sentence says so once.
esc=$(printf '\033')
sudo_value() { # sudo_value NAME VALUE: the refusal's screen for TEGO_MAX_TIME=VALUE
	rootrun HOME="$tmp/habit-home" TEGO_PREFIX= SUDO_USER=habit TEGO_VERSION="$version" TEGO_MAX_TIME="$1" && code=0 || code=$?
}
sudo_value 'a!b'
check "sudo: a setting with ! is refused as before" 2 "$code"
refute "sudo: a value with ! is not in the line" "TEGO_MAX_TIME=" "$tmp/out"
expect "sudo: a value with ! is said to need typing again" "A setting (TEGO_MAX_TIME) could not be shown in the line below and must be typed again" "$tmp/out"
expect "sudo: the other settings are still shown" "TEGO_VERSION=$version" "$tmp/out"
sudo_value "a${esc}[31mb"
refute "sudo: an escape character is never printed" "$esc" "$tmp/out"
refute "sudo: a value with an escape character is not in the line" "TEGO_MAX_TIME=" "$tmp/out"
expect "sudo: a value with an escape character is said to need typing again" "A setting (TEGO_MAX_TIME) could not be shown" "$tmp/out"
sudo_value "it's"
expect "sudo: a single quote is shown in single quotes" "TEGO_MAX_TIME='it'\\\\''s' " "$tmp/out"
refute "sudo: a shown value needs no 'typed again' sentence" "could not be shown" "$tmp/out"
sudo_value 'a b'
expect "sudo: a space is shown in single quotes" "TEGO_MAX_TIME='a b' " "$tmp/out"
sudo_value '300'
expect "sudo: a plain value stays bare" "TEGO_MAX_TIME=300 " "$tmp/out"
# a folder chosen with TEGO_PREFIX: root may use one only root can write, with nothing else done
rootrun HOME="$tmp/habit-home" SUDO_USER=habit TEGO_PREFIX="$tmp/rootsafe/bin" && code=0 || code=$?
check "root with a folder only root can write installs there, even under sudo" 0 "$code"
[ -x "$tmp/rootsafe/bin/tego" ] || { echo "FAIL root did not install into a root-owned folder" >&2; fail=1; }
refute "root with a chosen folder runs no doctor" "the doctor was run" "$tmp/log"
refute "root with a chosen folder changes no owner" "^chown" "$tmp/log"
rm -rf "${tmp:?}/rootsafe"
mkdir -p "$tmp/unsafe"
rootrun HOME="$tmp/habit-home" TEGO_PREFIX="$tmp/unsafe/bin" && code=0 || code=$?
check "root with a folder other accounts can write stops" 2 "$code"
expect "that stop says why and what to choose" "can be written by another account.*TEGO_PREFIX=/usr/local/bin" "$tmp/out"
[ ! -e "$tmp/unsafe/bin" ] || { echo "FAIL root made a folder inside one other accounts can write" >&2; fail=1; }
mkdir -p "$tmp/sysroot-nixos-root/etc"
printf 'NAME=NixOS\nID=nixos\n' >"$tmp/sysroot-nixos-root/etc/os-release"
rootrun HOME="$tmp/habit-home" TEGO_PREFIX="$tmp/unsafe/bin" TEGO_TEST_SYSROOT="$tmp/sysroot-nixos-root" && code=0 || code=$?
check "NixOS: root with a folder other accounts can write stops" 2 "$code"
refute "NixOS is not pointed at /usr/local/bin" "usr/local" "$tmp/out"
rootrun HOME="$tmp/unsafe-home" TEGO_PREFIX= TEGO_TEST_SYSROOT="$tmp/sysroot-nixos-root" && code=0 || code=$?
check "NixOS: root with a home of another account stops" 2 "$code"
refute "NixOS is not pointed at /usr/local/bin for another home" "usr/local" "$tmp/out"
rootrun HOME="$tmp/unsafe-home" TEGO_PREFIX= && code=0 || code=$?
expect "another system is still pointed at /usr/local/bin" "TEGO_PREFIX=/usr/local/bin" "$tmp/out"
release

# ---- A real HTTPS server on this machine: the fallback downloaders, redirects, the latest lookup, flaky and broken bodies --
# The same server answers every downloader. It needs python3 and openssl; without them these cases are skipped.
have_tls=0
if command -v python3 >/dev/null 2>&1 && command -v openssl >/dev/null 2>&1; then
	cat >"$tmp/srv.py" <<'EOF'
import http.server, os, ssl, sys, threading

root, crt, key, portfile = sys.argv[1:5]
seen = {}
lock = threading.Lock()


class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def reply(self, code, body=b"", headers=()):
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        me = "https://localhost:%d" % self.server.server_address[1]
        if path == "/latest":
            return self.reply(302, headers=[("Location", me + "/tag/v0.0.1")])
        if path == "/latest-other":
            return self.reply(302, headers=[("Location", "https://evil.example/Attention-Span-AI/Tego/releases/tag/v0.0.1")])
        if path == "/latest-shell":
            return self.reply(302, headers=[("Location", me + "/tag/v0.0.1;touch")])
        if path == "/latest-hyphen":
            return self.reply(302, headers=[("Location", me + "/tag/-v0.0.1")])
        if path == "/latest-old":
            return self.reply(302, headers=[("Location", me + "/tag/v0.0.1")])
        if path == "/latest-503":
            return self.reply(503)
        if path == "/latest-404":
            return self.reply(404)
        if path == "/latest-page":
            return self.reply(200, b"<html>sign in to the network</html>", [("Content-Type", "text/html")])
        if path == "/latest-junk":
            return self.reply(302, headers=[("Location", me + "/somewhere/else")])
        if path.startswith("/redir/"):
            return self.reply(302, headers=[("Location", me + "/" + path[len("/redir/"):])])
        if path.startswith("/redir-http/"):
            return self.reply(302, headers=[("Location", "http://localhost:%d/" % plain_port + path[len("/redir-http/"):])])
        if path.startswith("/redir-rel/"):
            return self.reply(302, headers=[("Location", path[len("/redir-rel"):])])
        if path.startswith("/m/"):
            mode, _, rest = path[3:].partition("/")
            kind = mode.split(".")[0]
            name = rest.rsplit("/", 1)[-1]
            real = os.path.join(root, "releases", rest)
            with lock:
                seen[(mode, name)] = seen.get((mode, name), 0) + 1
                first = seen[(mode, name)] == 1
            sums = name.endswith("_checksums.txt")
            arch = name.startswith("tego_") and not sums
            if kind == "html-sums" and sums or kind == "html-archive" and arch:
                return self.reply(200, b"<!doctype html><html>log in</html>", [("Content-Type", "text/html")])
            if kind == "flaky503" and arch and first:
                return self.reply(503)
            if kind == "e500" and arch:
                return self.reply(500)
            if kind == "cut" and arch and first:
                data = open(real, "rb").read()
                self.send_response(200)
                self.send_header("Content-Length", str(len(data) + 50))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(data)
                return
            if os.path.isfile(real):
                return self.reply(200, open(real, "rb").read())
            return self.reply(404)
        real = os.path.join(root, path.lstrip("/"))
        if os.path.isfile(real):
            return self.reply(200, open(real, "rb").read())
        return self.reply(404)

    do_HEAD = do_GET


class Plain(http.server.BaseHTTPRequestHandler):
    # a plain-http server that serves the same files and records every request: nothing may ever reach it
    def log_message(self, *a):
        pass

    def do_GET(self):
        with open(os.path.join(root, "plain-hits"), "a") as f:
            f.write(self.path + "\n")
        real = os.path.join(root, self.path.lstrip("/"))
        body = open(real, "rb").read() if os.path.isfile(real) else b""
        self.send_response(200 if body else 404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


plain = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Plain)
plain_port = plain.server_address[1]
threading.Thread(target=plain.serve_forever, daemon=True).start()
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(crt, key)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
with open(portfile, "w") as f:
    f.write(str(srv.server_address[1]))
srv.serve_forever()
EOF
	if openssl req -x509 -newkey rsa:2048 -nodes -keyout "$tmp/key.pem" -out "$tmp/crt.pem" -days 2 -subj /CN=localhost \
		-addext "subjectAltName=DNS:localhost,IP:127.0.0.1" >/dev/null 2>&1; then
		rm -f "$tmp/port"
		python3 -I "$tmp/srv.py" "$tmp" "$tmp/crt.pem" "$tmp/key.pem" "$tmp/port" >/dev/null 2>&1 &
		srv_pid=$!
		trap 'kill "$srv_pid" 2>/dev/null || :; rm -rf "$tmp"' EXIT INT TERM
		w=0
		while [ ! -s "$tmp/port" ] && [ "$w" -lt 50 ]; do
			sleep 0.2
			w=$((w + 1))
		done
		[ -s "$tmp/port" ] && have_tls=1
	fi
fi
if [ "$have_tls" != 1 ]; then
	echo "skip the cases against a local HTTPS server: python3 and openssl are needed"
else
	port=$(cat "$tmp/port")
	https="https://localhost:$port"
	printf 'ca_certificate = %s\n' "$tmp/crt.pem" >"$tmp/wgetrc"
	for tool in curl wget python3; do
		command -v "$tool" >/dev/null 2>&1 || { echo "skip the cases through $tool: not on this machine"; continue; }
		pt=$(mkpath "dl-$tool" "$tool" sha256sum)
		tls_run() { # tls_run PATH-OF-THE-BASE [VAR=VALUE...]: the install through this downloader against the local server

			t_base=$1
			shift
			runp "$pt" SSL_CERT_FILE="$tmp/crt.pem" WGETRC="$tmp/wgetrc" TEGO_BASE_URL="$https/$t_base" "$@"
		}
		tls_run releases && code=0 || code=$?
		check "$tool alone installs from an HTTPS server" 0 "$code"
		installed || { echo "FAIL $tool alone installed nothing" >&2; fail=1; }
		tls_run redir/releases && code=0 || code=$?
		check "$tool follows a redirect inside https" 0 "$code"
		tls_run redir-http/releases && code=0 || code=$?
		check "$tool refuses a redirect out of https" 6 "$code"
		if installed_any; then echo "FAIL $tool installed through a redirect out of https" >&2; fail=1; fi
		tls_run releases TEGO_VERSION=v9.9.9 && code=0 || code=$?
		check "$tool: a tag the server has no files for is a missing release" 5 "$code"
		tls_run "m/e500.$tool" && code=0 || code=$?
		check "$tool: an HTTP error is a download failure, retried, never installed" 6 "$code"
		expect "$tool: the status is named" "HTTP 500" "$tmp/out"
		expect "$tool: the retries are said" "Trying again in 0 seconds (try 3 of 3)" "$tmp/out"
		if installed_any; then echo "FAIL $tool installed after an HTTP error" >&2; fail=1; fi
		tls_run "m/flaky503.$tool" && code=0 || code=$?
		check "$tool: a server error that passes is retried and the install succeeds" 0 "$code"
		if [ "$(count_lines 'Trying again' "$tmp/out")" != 1 ]; then echo "FAIL $tool: a flaky download did not say its retry once" >&2; sed 's/^/     /' "$tmp/out" >&2; fail=1; fi
		[ "$tool" != curl ] || refute "curl: a retry is one line of the installer's own, not curl's too" "^curl: (" "$tmp/out"
		tls_run "m/cut.$tool" && code=0 || code=$?
		check "$tool: a body cut short is fetched again and the install succeeds" 0 "$code"
		tls_run "m/html-sums.$tool" && code=0 || code=$?
		check "$tool: a web page in place of the checksums file is named, not mistaken for a release" 6 "$code"
		expect "$tool: the page is named" "A web page came back instead of the list of checksums" "$tmp/out"
		tls_run "m/html-archive.$tool" && code=0 || code=$?
		check "$tool: a web page in place of the archive is named" 6 "$code"
		expect "$tool: the page in place of the archive is named" "A web page came back instead of the download" "$tmp/out"
		if installed_any; then echo "FAIL $tool installed a web page" >&2; fail=1; fi
		# the latest release, from the redirect, with no API
		tls_run releases TEGO_VERSION= TEGO_LATEST_URL="$https/latest" && code=0 || code=$?
		check "$tool: the latest release is read from the redirect" 0 "$code"
		expect "$tool: the tag the redirect names is the one installed" "^Tego is installed. (${version})\$" "$tmp/out"
		tls_run releases TEGO_VERSION= TEGO_LATEST_URL="$https/latest-404" && code=0 || code=$?
		check "$tool: no release yet is said as such" 5 "$code"
		tls_run releases TEGO_VERSION= TEGO_LATEST_URL="$https/latest-503" && code=0 || code=$?
		check "$tool: a server error on the lookup is a download failure" 6 "$code"
		tls_run releases TEGO_VERSION= TEGO_LATEST_URL="$https/latest-page" && code=0 || code=$?
		check "$tool: a web page for the lookup is said to be one" 6 "$code"
		expect "$tool: a web page for the lookup names a login page" "A web page answered instead of GitHub" "$tmp/out"
		tls_run releases TEGO_VERSION= TEGO_LATEST_URL="$https/latest-junk" && code=0 || code=$?
		check "$tool: a redirect that names no release is refused" 5 "$code"
		# an untrusted certificate is never accepted
		printf '# no CA file named\n' >"$tmp/none-wgetrc"
		runp "$pt" TEGO_BASE_URL="$https/releases" SSL_CERT_FILE="$tmp/none.pem" WGETRC="$tmp/none-wgetrc" && code=0 || code=$?
		check "$tool: a server whose certificate it does not trust is refused" 6 "$code"
		if installed_any; then echo "FAIL $tool installed from a server it does not trust" >&2; fail=1; fi
	done
fi
# busybox's wget does not check a server's certificate: it is not used, and without another downloader the install stops.
if command -v busybox >/dev/null 2>&1 && busybox wget --help >/dev/null 2>&1; then
	pb=$(mkpath busybox-wget sha256sum)
	ln -s "$(command -v busybox)" "$pb/wget"
	runp "$pb" && code=0 || code=$?
	check "a system with only busybox wget is not trusted to check a certificate: the install stops" 2 "$code"
	expect "busybox wget alone says what to install" "no tool to download with (curl, wget or python3)" "$tmp/out"
else
	echo "skip busybox wget: no busybox here"
fi

# No downloader at all: the one command is printed; a package manager runs only after a yes typed at a terminal.
mkdir -p "$fake/pm" "$fake/late"
cat >"$fake/pm/apt-get" <<'EOF'
#!/bin/sh
echo "apt-get $*" >>"$FAKE_LOG"
case "$*" in *"install -y curl"*) cp "$REAL_CURL" "$FAKE_LATE/curl" ;; esac
exit 0
EOF
cat >"$fake/pm/sudo" <<'EOF'
#!/bin/sh
echo "sudo $*" >>"$FAKE_LOG"
exec "$@"
EOF
chmod +x "$fake/pm/apt-get" "$fake/pm/sudo"
pn=$(mkpath no-downloader sha256sum)
ln -s "$fake/pm/apt-get" "$pn/apt-get"
ln -s "$fake/pm/sudo" "$pn/sudo"
runp "$pn:$fake/late" REAL_CURL="$sysbin/curl" FAKE_LATE="$fake/late" && code=0 || code=$?
check "with no downloader and no terminal the install stops with the one command" 2 "$code"
expect "the command to type, with sudo, is printed" "sudo sh -c 'apt-get update && apt-get install -y curl ca-certificates'" "$tmp/out"
if [ -s "$tmp/log" ]; then echo "FAIL a package manager or sudo ran with no terminal to answer" >&2; sed 's/^/     /' "$tmp/log" >&2; fail=1; fi
runp "$pn:$fake/late" REAL_CURL="$sysbin/curl" FAKE_LATE="$fake/late" TEGO_YES=1 && code=0 || code=$?
check "TEGO_YES does not stand in for a yes to a package install" 2 "$code"
if [ -s "$tmp/log" ]; then echo "FAIL TEGO_YES ran a package manager" >&2; fail=1; fi
rm -f "$pn/sudo"
runp "$pn" && code=0 || code=$?
expect "with no sudo the line says it is for root" "as root, install curl, then run the line again: apt-get update && apt-get install -y curl ca-certificates" "$tmp/out"
ln -s "$fake/pm/sudo" "$pn/sudo"
# NixOS has no package manager the script knows: it names a shell that has curl
mkdir -p "$tmp/sysroot-nixos-dl/etc"
printf 'NAME=NixOS\nID=nixos\n' >"$tmp/sysroot-nixos-dl/etc/os-release"
pnn=$(mkpath no-downloader-nixos sha256sum)
runp "$pnn" TEGO_TEST_SYSROOT="$tmp/sysroot-nixos-dl" && code=0 || code=$?
check "NixOS with no downloader stops" 2 "$code"
expect "NixOS is told the shell that has curl" "nix-shell -p curl" "$tmp/out"
refute "NixOS is not told to install curl with a package manager" "Install curl" "$tmp/out"
runp "$pnn" && code=0 || code=$?
refute "another system gets no nix-shell advice" "nix-shell" "$tmp/out"

# The terminal cases: python3 gives install.sh a real /dev/tty while its stdin is the pipe the script arrives on.
tty_install() { # tty_install ANSWER PATHDIR [VAR=VALUE...]: the script piped into sh, /dev/tty a terminal that answers ANSWER once asked
	t_answer=$1
	t_path=$2
	shift 2
	rm -rf "$tmp/log" && : >"$tmp/log"
	[ -n "${keep_prefix:-}" ] || rm -rf "$tmp/prefix"
	code=0
	python3 -I - "$t_answer" "$t_path" "$installer" "$tmp" "$version" "$sysbin" "$@" <<'PYTTY' >"$tmp/out" 2>&1 || code=$?
import os, pty, select, signal, sys, time
answer, pdir, script, tmp, version, sysbin = sys.argv[1:7]
pid, fd = pty.fork()
if pid == 0:
    for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGQUIT):
        signal.signal(signum, signal.SIG_DFL)
    env = dict(HOME=tmp + "/home", TMPDIR=tmp, PATH=pdir, FAKE_LOG=tmp + "/log", TEGO_TEST_RETRY_WAIT="0 0",
               TEGO_VERSION=version, TEGO_BASE_URL="file://" + tmp + "/releases", TEGO_VERIFY="sha256")
    env.update(x.split("=", 1) for x in sys.argv[7:])
    os.execve("/bin/sh", ["sh", "-c", 'cat "$1" | "$2"', "sh", script, sysbin + "/sh"], env)
output = b""
sent = False
end = time.monotonic() + 20
while time.monotonic() < end:
    if select.select([fd], [], [], 0.1)[0]:
        try:
            data = os.read(fd, 65536)
        except OSError:
            break
        if not data:
            break
        output += data
        if not sent and (b"[Y/n]" in output or b"[y/N]" in output):
            os.write(fd, answer.encode() + b"\n")
            sent = True
else:
    os.kill(pid, 9)
    print("FAIL terminal test timed out")
_, status = os.waitpid(pid, 0)
os.close(fd)
sys.stdout.buffer.write(output.replace(b"\r", b""))
sys.exit(os.waitstatus_to_exitcode(status))
PYTTY
}
if command -v python3 >/dev/null 2>&1; then
	pk="$pn"
	rm -f "$fake/late/curl"
	tty_install y "$pk:$fake/late" REAL_CURL="$sysbin/curl" FAKE_LATE="$fake/late" TEGO_PREFIX="$tmp/prefix"
	check "a yes typed at the terminal installs curl through sudo and the install goes on" 0 "$code"
	expect "the question shows the command" "It would run: sudo sh -c 'apt-get update && apt-get install -y curl ca-certificates' *Install curl now? \[y/N\]" "$tmp/out"
	expect "sudo was the way in" "^sudo sh -c " "$tmp/log"
	refute "the elevated shell is given no path of the work folder: the person's shell opens the log" "^sudo .*packages\.log" "$tmp/log"
	expect "apt-get installed curl" "^apt-get install -y curl ca-certificates" "$tmp/log"
	installed || { echo "FAIL the install did not finish after the packages" >&2; fail=1; }
	rm -f "$fake/late/curl"
	tty_install "" "$pk:$fake/late" REAL_CURL="$sysbin/curl" FAKE_LATE="$fake/late" TEGO_PREFIX="$tmp/prefix"
	check "Enter is not a yes to a package install" 2 "$code"
	if [ -s "$tmp/log" ]; then echo "FAIL Enter ran a package manager" >&2; fail=1; fi
	rm -f "$fake/late/curl"
	# As root there is no sudo in the way.
	pr=$(mkpath root-pm sha256sum)
	rm -f "$pr/id"
	rm -f "$pr/ls"
	ln -s "$fake/root-id/id" "$pr/id"
	ln -s "$fake/root-id/ls" "$pr/ls"
	ln -s "$fake/pm/apt-get" "$pr/apt-get"
	rm -f "$fake/late/curl"
	tty_install y "$pr:$fake/late" REAL_CURL="$sysbin/curl" FAKE_LATE="$fake/late" TEGO_PREFIX="$tmp/rootsafe2/bin" REAL_ID="$(command -v id)"
	check "as root a yes installs curl without sudo" 0 "$code"
	refute "as root sudo is not used" "^sudo" "$tmp/log"
	expect "as root apt-get ran" "^apt-get install -y curl ca-certificates" "$tmp/log"
else
	echo "skip the terminal cases: no python3 to give the installer a terminal"
fi

# ---- ~/.local/bin on the PATH: one marked line in the login shell's start-up file, after a yes, with a backup ----------
# These lines are the ones `tego uninstall` removes (internal/cli/uninstall_scan.go): the suite holds the two together.
# shellcheck disable=SC2016 # the lines are literal text, as they are written to the file
path_line='case ":$PATH:" in *":$HOME/.local/bin:"*) ;; *) export PATH="$HOME/.local/bin:$PATH" ;; esac # added by the Tego installer'
# shellcheck disable=SC2016 # literal text
fish_line='fish_add_path "$HOME/.local/bin" # added by the Tego installer'
go_src="$here/../internal/cli/uninstall_scan.go"
if [ -f "$go_src" ]; then
	grep -qF "installerGuardedPathLine = \`$path_line\`" "$go_src" || { echo "FAIL the PATH line is not the one tego uninstall removes" >&2; fail=1; }
	grep -qE "installerFishLine += \`" "$go_src" || { echo "FAIL the fish line is not the one tego uninstall removes" >&2; fail=1; }
	grep -qF "\`$fish_line\`" "$go_src" || { echo "FAIL the fish line is not the one tego uninstall removes" >&2; fail=1; }
fi
pp=$(mkpath pathline curl sha256sum)
fresh_home() {
	rm -rf "${tmp:?}/home"
	mkdir -p "$tmp/home"
}
if command -v python3 >/dev/null 2>&1; then
	fresh_home
	tty_install "" "$pp" SHELL=/bin/bash
	check "an install with the prefix off PATH, asked at a terminal, installs" 0 "$code"
	expect "the question names the file and the backup" "Add ~/.local/bin to your PATH? This adds one line to ~/.profile (a backup is kept)." "$tmp/out"
	expect "a new file is said to be made" "Added ~/.local/bin to your PATH from your next login (new file ~/.profile, one line)" "$tmp/out"
	expect "the new file holds the line" "^$(printf '%s' "$path_line" | sed 's/[][\\.*^$/]/\\&/g')\$" "$tmp/home/.profile"
	# This window still lacks the folder, so the line that makes it work here is printed even once the file has the line.
	expect "this window is told the one line that makes tego work here" "^    export PATH=\"$tmp/home/.local/bin:\\\$PATH\"\$" "$tmp/out"
	refute "once the line is added, no \"keep it\" line is printed" "To keep it for new windows" "$tmp/out"
	# A second run adds nothing.
	tty_install "" "$pp" SHELL=/bin/bash TEGO_VERBOSE=1
	check "a second install with the line there installs" 0 "$code"
	expect "a second run says the line is there" "Your ~/.profile already has the line the installer adds" "$tmp/out"
	if [ "$(count_lines 'added by the Tego installer' "$tmp/home/.profile")" != 1 ]; then echo "FAIL the PATH line was added twice" >&2; fail=1; fi
	# An existing file with no newline at its end: kept as it was, with a backup beside it; the line starts on a line of its own.
	fresh_home
	printf '# my profile\nalias ll="ls -l"' >"$tmp/home/.profile"
	tty_install y "$pp" SHELL=/bin/bash TEGO_VERBOSE=1
	check "an install into an existing profile installs" 0 "$code"
	[ "$(cat "$tmp/home/.profile.tego-backup")" = "$(printf '# my profile\nalias ll="ls -l"')" ] || { echo "FAIL the backup is not the original file" >&2; fail=1; }
	expect "an existing file is said to be backed up" "A backup of ~/.profile is at $tmp/home/.profile.tego-backup. The line is removed again by tego uninstall" "$tmp/out"
	expect "the line is on a line of its own" "^alias ll=\"ls -l\"\$" "$tmp/home/.profile"
	# bash reads .bash_profile before .profile
	fresh_home
	: >"$tmp/home/.bash_profile"
	: >"$tmp/home/.profile"
	tty_install y "$pp" SHELL=/bin/bash
	[ "$(count_lines 'added by the Tego installer' "$tmp/home/.bash_profile")" = 1 ] || { echo "FAIL bash's .bash_profile did not get the line" >&2; fail=1; }
	[ "$(count_lines 'added by the Tego installer' "$tmp/home/.profile")" = 0 ] || { echo "FAIL .profile got the line though .bash_profile comes first" >&2; fail=1; }
	# zsh, fish and a plain sh
	fresh_home
	tty_install y "$pp" SHELL=/usr/bin/zsh
	[ "$(count_lines 'added by the Tego installer' "$tmp/home/.zshrc")" = 1 ] || { echo "FAIL zsh's .zshrc did not get the line" >&2; fail=1; }
	fresh_home
	tty_install y "$pp" SHELL=/usr/bin/fish
	expect "fish gets its own file and its own line" "^$(printf '%s' "$fish_line" | sed 's/[][\\.*^$/]/\\&/g')\$" "$tmp/home/.config/fish/conf.d/tego.fish"
	expect "fish is told to open a new terminal" "Added ~/.local/bin to your PATH in every new window" "$tmp/out"
	fresh_home
	tty_install y "$pp" SHELL=/bin/ash
	[ "$(count_lines 'added by the Tego installer' "$tmp/home/.profile")" = 1 ] || { echo "FAIL a plain sh's .profile did not get the line" >&2; fail=1; }
	# a shell the environment does not name: the account database's shell decides
	fresh_home
	pq=$(mkpath pathline-getent curl sha256sum)
	ln -s "$fake/passwd/getent" "$pq/getent"
	tty_install y "$pq" FAKE_PASSWD_HOME="$tmp/home" FAKE_PASSWD_USER="$(id -un)"
	[ "$(count_lines 'added by the Tego installer' "$tmp/home/.profile")" = 1 ] || { echo "FAIL a login with no SHELL did not get a .profile line" >&2; fail=1; }
	# no
	fresh_home
	tty_install n "$pp" SHELL=/bin/bash
	check "a no installs and changes no file" 0 "$code"
	[ ! -e "$tmp/home/.profile" ] || { echo "FAIL a no still wrote a start-up file" >&2; fail=1; }
	expect "a no prints the line to type" "^    export PATH=\"$tmp/home/.local/bin:\\\$PATH\"\$" "$tmp/out"
	expect "a no says how to keep the line" "To keep it for new windows, add that line to ~/.bashrc too" "$tmp/out"
	# NixOS (ID=nixos in os-release): one start-up file covers no kind of shell there, so the closing says the system option
	# instead of "add that line to ~/.bashrc too"; the line for this window and the Next command are the same as anywhere.
	for nix_id in 'nixos' '"nixos"'; do
		mkdir -p "$tmp/sysroot-nixos/etc"
		printf 'NAME=NixOS\nID=%s\nID_LIKE=""\n' "$nix_id" >"$tmp/sysroot-nixos/etc/os-release"
		for nix_answer in n y; do
			fresh_home
			tty_install "$nix_answer" "$pp" SHELL=/bin/bash TEGO_TEST_SYSROOT="$tmp/sysroot-nixos"
			check "an install on NixOS (ID=$nix_id, answer $nix_answer) installs" 0 "$code"
			expect "NixOS is told the system option, once" "On NixOS, to keep it for every new shell: set environment.localBinInPath = true; in your system configuration, then run sudo nixos-rebuild switch." "$tmp/out"
			[ "$(grep -c 'localBinInPath' "$tmp/out")" = 1 ] || { echo "FAIL the NixOS line is not printed exactly once" >&2; fail=1; }
			refute "NixOS is not told one start-up file covers every shell" "add that line to" "$tmp/out"
			expect "NixOS still gets the line for this window" "^    export PATH=\"$tmp/home/.local/bin:\\\$PATH\"\$" "$tmp/out"
			expect "NixOS gets the one next command" "^Next: tego " "$tmp/out"
			refute "the next step does not tell NixOS to open a user scope by hand" "systemd-run" "$tmp/out"
		done
	done
	# the line for this window comes before "Next:", so what a person types first works
	fresh_home
	tty_install n "$pp" SHELL=/bin/bash
	win_n=$(grep -n 'This window does not find tego yet' "$tmp/out" | head -1 | cut -d: -f1)
	next_n=$(grep -n '^Next: ' "$tmp/out" | head -1 | cut -d: -f1)
	if [ -z "$win_n" ] || [ -z "$next_n" ] || [ "$win_n" -ge "$next_n" ]; then echo "FAIL 'This window does not find tego yet' ($win_n) is not before 'Next:' ($next_n)" >&2; fail=1; else echo "ok   the PATH words come before the Next line"; fi
	# the line written to a start-up file adds the folder once, however often the file is read
	fresh_home
	tty_install y "$pp" SHELL=/bin/bash
	twice=$(HOME="$tmp/home" PATH="/usr/bin:/bin" /bin/sh -c '. "$HOME/.profile"; . "$HOME/.profile"; echo "$PATH"')
	[ "$twice" = "$tmp/home/.local/bin:/usr/bin:/bin" ] || { echo "FAIL the profile line listed the folder twice or not at all: $twice" >&2; fail=1; }
	# fish keeps its own line, which still works, and is told the system option as well, once (round five: bash and zsh
	# were told it and fish was not)
	fresh_home
	tty_install n "$pp" SHELL=/usr/bin/fish TEGO_TEST_SYSROOT="$tmp/sysroot-nixos"
	expect "fish on NixOS gets its own line" "^    fish_add_path \"$tmp/home/.local/bin\"\$" "$tmp/out"
	expect "fish on NixOS is told the system option" "On NixOS, to keep it for every new shell, whichever shell it is: set environment.localBinInPath = true; in your system configuration, then run sudo nixos-rebuild switch." "$tmp/out"
	[ "$(grep -c 'localBinInPath' "$tmp/out")" = 1 ] || { echo "FAIL fish: the NixOS line is not printed exactly once" >&2; fail=1; }
	# and not on another system
	mkdir -p "$tmp/sysroot-debian-fish/etc"
	printf 'NAME=X\nID=debian\n' >"$tmp/sysroot-debian-fish/etc/os-release"
	fresh_home
	tty_install n "$pp" SHELL=/usr/bin/fish TEGO_TEST_SYSROOT="$tmp/sysroot-debian-fish"
	refute "fish on another system is not told the NixOS option" "localBinInPath" "$tmp/out"
	# every other system is unchanged: no word of it, and its own keep-the-line text (the cases above this one run on the
	# machine's own os-release; these name two systems and a near miss of the ID)
	for other in debian notnixos nixos-like; do
		mkdir -p "$tmp/sysroot-$other/etc"
		printf 'NAME=X\nID=%s\n' "$other" >"$tmp/sysroot-$other/etc/os-release"
		fresh_home
		tty_install n "$pp" SHELL=/bin/bash TEGO_TEST_SYSROOT="$tmp/sysroot-$other"
		refute "ID=$other is not told the NixOS option" "localBinInPath" "$tmp/out"
		expect "ID=$other keeps its own keep-the-line text" "To keep it for new windows, add that line to ~/.bashrc too" "$tmp/out"
	done
	# a profile that already adds ~/.local/bin (Ubuntu's does, once the folder exists)
	fresh_home
	# shellcheck disable=SC2016 # literal profile text
	printf 'if [ -d "$HOME/.local/bin" ] ; then\n    PATH="$HOME/.local/bin:$PATH"\nfi\n' >"$tmp/home/.profile"
	tty_install "" "$pp" SHELL=/bin/bash TEGO_VERBOSE=1
	check "an install with a profile that adds ~/.local/bin installs" 0 "$code"
	expect "a profile that already adds it is said so, and nothing is asked" "Your ~/.profile already adds ~/.local/bin to the PATH" "$tmp/out"
	refute "nothing is asked when the profile already adds it" "Add ~/.local/bin to your PATH" "$tmp/out"
	[ ! -e "$tmp/home/.profile.tego-backup" ] || { echo "FAIL a profile that already adds the folder was backed up and changed" >&2; fail=1; }
	# a .bash_profile hides a .profile from bash, unless it reads it itself
	for reads in '' '[ ! -f ~/.profile ] || . ~/.profile'; do
		fresh_home
		# shellcheck disable=SC2016 # literal profile text
		printf 'PATH="$HOME/.local/bin:$PATH"\n' >"$tmp/home/.profile"
		printf '# not ~/.profile\n%s\n' "$reads" >"$tmp/home/.bash_profile"
		tty_install y "$pp" SHELL=/bin/bash TEGO_VERBOSE=1
		if [ -z "$reads" ]; then
			expect "a .profile that bash does not read does not count" "added by the Tego installer" "$tmp/home/.bash_profile"
		else
			expect "a .profile that .bash_profile reads counts" "Your ~/.profile already adds ~/.local/bin to the PATH" "$tmp/out"
			refute "nothing is added when bash reads the folder's line" "added by the Tego installer" "$tmp/home/.bash_profile"
		fi
	done
	# a line that only names the folder, an alias for one, does not put it on the PATH
	fresh_home
	# shellcheck disable=SC2016 # literal profile text
	printf 'alias t="$HOME/.local/bin/tego"\n' >"$tmp/home/.profile"
	tty_install y "$pp" SHELL=/bin/bash
	expect "an alias does not count as the folder on the PATH" "added by the Tego installer" "$tmp/home/.profile"
	# a folder of the person's choosing and a folder already on the PATH get no line and no question
	fresh_home
	tty_install "" "$pp" SHELL=/bin/bash TEGO_PREFIX="$tmp/chosen"
	refute "a chosen folder is not asked about" "Add ~/.local/bin to your PATH" "$tmp/out"
	[ ! -e "$tmp/home/.profile" ] || { echo "FAIL a chosen folder changed a start-up file" >&2; fail=1; }
	fresh_home
	tty_install "" "$pp:$tmp/home/.local/bin" SHELL=/bin/bash
	refute "a folder already on the PATH is not asked about" "Add ~/.local/bin to your PATH" "$tmp/out"
	[ ! -e "$tmp/home/.profile" ] || { echo "FAIL a folder already on the PATH changed a start-up file" >&2; fail=1; }
else
	echo "skip the PATH-line cases that need a terminal: no python3"
fi
# no terminal: nothing is asked and nothing is written, the line is printed as before; TEGO_YES=1 is the opt-in
fresh_home
runp "$pp" HOME="$tmp/home" TEGO_PREFIX= SHELL=/bin/bash </dev/null && code=0 || code=$?
check "an install with no terminal installs" 0 "$code"
[ ! -e "$tmp/home/.profile" ] || { echo "FAIL an install with no terminal wrote a start-up file" >&2; fail=1; }
expect "with no terminal the line is printed" "^    export PATH=\"$tmp/home/.local/bin:\\\$PATH\"\$" "$tmp/out"
runp "$pp" HOME="$tmp/home" TEGO_PREFIX= SHELL=/bin/bash TEGO_YES=1 </dev/null && code=0 || code=$?
check "TEGO_YES=1 adds the line with no terminal" 0 "$code"
expect "TEGO_YES=1 leaves the line in the profile" "added by the Tego installer" "$tmp/home/.profile"
# the home with a space and a letter outside ASCII gets the same line, and uninstall's line matches it
rm -rf "$tmp/ho me é"
mkdir -p "$tmp/ho me é"
runp "$pp" HOME="$tmp/ho me é" TEGO_PREFIX= SHELL=/bin/bash TEGO_YES=1 </dev/null && code=0 || code=$?
check "a home with a space and a letter outside ASCII takes the line" 0 "$code"
expect "that profile holds the line" "added by the Tego installer" "$tmp/ho me é/.profile"

# ---- the note the installer leaves for tego (what this install made that is not Tego's own) and the records line ----------
# internal/cli/created.go adopts the note; the lines here are the ones it reads (tab separated: folder, backup, linger).
tab=$(printf '\t')
me=$(id -un)
note_home() { rm -rf "${tmp:?}/home" "${tmp:?}/sysroot-note"; mkdir -p "$tmp/home" "$tmp/sysroot-note/run/systemd/system" "$tmp/sysroot-note/var/lib/systemd/linger"; }
note_run() { runp "$pp" HOME="$tmp/home" TEGO_PREFIX= SHELL=/bin/bash TEGO_YES=1 TEGO_TEST_SYSROOT="$tmp/sysroot-note" </dev/null && code=0 || code=$?; }
note="$tmp/home/.local/bin/.tego-created"
note_home
note_run
check "an install into a home with no ~/.local installs" 0 "$code"
expect "the note names the folder under ~/.local that did not exist" "^folder${tab}$tmp/home/.local\$" "$note"
expect "the note names ~/.local/bin" "^folder${tab}$tmp/home/.local/bin\$" "$note"
expect "the note says linger was off" "^linger${tab}off${tab}$me\$" "$note"
before_note=$(cat "$note")
# a second run of the same version makes nothing and leaves the note as it was
runp_keep() { rm -rf "$tmp/log" && : >"$tmp/log"; env -i HOME="$tmp/home" TMPDIR="$tmp" PATH="$pp" FAKE_LOG="$tmp/log" TEGO_TEST_RETRY_WAIT="0 0" TEGO_VERSION="$version" TEGO_BASE_URL="file://$tmp/releases" TEGO_VERIFY=sha256 SHELL=/bin/bash TEGO_YES=1 TEGO_TEST_SYSROOT="$tmp/sysroot-note" "$sysbin/sh" "$installer" >"$tmp/out" 2>&1 </dev/null && code=0 || code=$?; }
runp_keep
check "a second run of the same version succeeds" 0 "$code"
[ "$(cat "$note")" = "$before_note" ] || { echo "FAIL a second run changed the note" >&2; fail=1; }
# a folder that was there is not the installer's: only ~/.local/bin is named, and linger found on is said as it is
note_home
mkdir -p "$tmp/home/.local"
: >"$tmp/sysroot-note/var/lib/systemd/linger/$me"
note_run
refute "a folder that was already there is not named" "^folder${tab}$tmp/home/.local\$" "$note"
expect "the folder .local/bin is named" "^folder${tab}$tmp/home/.local/bin\$" "$note"
expect "linger found on is said so" "^linger${tab}on${tab}$me\$" "$note"
# no systemd: no linger line; a start-up file the installer backed up: a backup line with its SHA-256
note_home
rm -rf "$tmp/sysroot-note/run"
printf '# mine\n' >"$tmp/home/.profile"
note_run
refute "no systemd, no linger reading" "^linger" "$note"
note_home
printf '# mine\n' >"$tmp/home/.profile"
note_run
expect "the copy of the start-up file the installer made is named with its SHA-256" "^backup${tab}$tmp/home/.profile.tego-backup${tab}$(sha256sum "$tmp/home/.profile.tego-backup" | cut -d' ' -f1)\$" "$note"
# a folder chosen with TEGO_PREFIX is the person's: no note
note_home
runp "$pp" HOME="$tmp/home" TEGO_PREFIX="$tmp/home/chosen/bin" SHELL=/bin/bash TEGO_YES=1 TEGO_TEST_SYSROOT="$tmp/sysroot-note" </dev/null && code=0 || code=$?
check "an install into a chosen folder installs" 0 "$code"
[ ! -e "$tmp/home/chosen/bin/.tego-created" ] || { echo "FAIL a chosen folder got a note" >&2; fail=1; }
# a symbolic link planted at the note's name is never written through
note_home
mkdir -p "$tmp/home/.local/bin"
printf 'victim\n' >"$tmp/victim"
ln -s "$tmp/victim" "$tmp/home/.local/bin/.tego-created"
note_run
check "an install over a link planted at the note's name installs" 0 "$code"
[ "$(cat "$tmp/victim")" = victim ] || { echo "FAIL the note was appended through a symbolic link" >&2; fail=1; }
[ -L "$tmp/home/.local/bin/.tego-created" ] || { echo "FAIL the planted link was replaced" >&2; fail=1; }
rm -f "$tmp/victim"
# the records of an earlier Tego: said once, in one line, for a first install of the programs only
note_home
mkdir -p "$tmp/home/.tego/runs/r-0a0a-1-aa" "$tmp/home/.tego/runs/r-0a0a-2-bb" "$tmp/home/.config/tego/agents"
: >"$tmp/home/.config/tego/agents/mine.yaml"
note_run
expect "a reinstall over kept records says so in one line" "^  OK Found the records of 2 earlier runs and your saved contracts: kept, and used again.\$" "$tmp/out"
runp_keep
refute "a second run does not say it again" "Found the record" "$tmp/out"
note_home
note_run
refute "a first install says nothing about records" "Found " "$tmp/out"

# ---- rules the new tego would refuse --------------------------------------------------------------------------------------
# A new tego that names saved rules or services it has no part for is not put in place of the one that runs them unless
# somebody says so: with nobody to ask it stops and changes nothing, and TEGO_YES=1 goes on with them named. Nothing is
# asked where no tego is replaced, and a note alone is shown and asks nothing.
cp "$rel/$archive" "$tmp/archive.kept"
# shellcheck disable=SC2016 # $1 is the fake tego's own argument, expanded when it runs.
printf '#!/bin/sh\ncase "$1" in refused-rules) [ -e "$HOME/note-only" ] || { echo "refused=service guard.service: it stops"; echo "refused=mine (tier: cgroup)"; }; echo "note=Root gets Basic."; exit 125 ;; *) echo "tego %s"; echo "control_sha256=%s" ;; esac\n' \
	"$version" "$pin" >"$rel/$archive"
resum
lo_dir="$tmp/leftout/bin"
mkdir -p "$lo_dir"
printf '#!/bin/sh\necho "tego=v0.0.1"\n' >"$lo_dir/tego"
chmod 755 "$lo_dir/tego"
lo_before=$(cat "$lo_dir/tego")
runp "$pp" HOME="$tmp/home" TEGO_PREFIX="$lo_dir" SHELL=/bin/bash </dev/null && code=0 || code=$?
check "an update that would stop saved rules, with nobody to ask, stops" 2 "$code"
expect "it names the rules and what they ask for" "^    mine (tier: cgroup)\$" "$tmp/out"
expect "a service that stops is in the same list" "^    service guard.service: it stops\$" "$tmp/out"
expect "a note is shown beside it" "^  Root gets Basic\.\$" "$tmp/out"
expect "it says how to go on" "TEGO_YES=1 in front of sh" "$tmp/out"
[ "$(cat "$lo_dir/tego")" = "$lo_before" ] || { echo "FAIL the tego that runs those rules was replaced" >&2; fail=1; }
runp "$pp" HOME="$tmp/home" TEGO_PREFIX="$lo_dir" SHELL=/bin/bash TEGO_YES=1 </dev/null && code=0 || code=$?
check "the same update with TEGO_YES=1 installs" 0 "$code"
expect "and still names the rules" "^    mine (tier: cgroup)\$" "$tmp/out"
runp "$pp" HOME="$tmp/home" TEGO_PREFIX="$tmp/leftout/new" SHELL=/bin/bash </dev/null && code=0 || code=$?
check "a first install asks nothing about rules" 0 "$code"
refute "a first install names no rules" "mine (tier: cgroup)" "$tmp/out"
refute "a first install shows no note" "Root gets Basic" "$tmp/out"
: >"$tmp/home/note-only"
printf '%s\n' "$lo_before" >"$lo_dir/tego"
runp "$pp" HOME="$tmp/home" TEGO_PREFIX="$lo_dir" SHELL=/bin/bash </dev/null && code=0 || code=$?
check "an update with a note and nothing refused asks nothing" 0 "$code"
expect "and shows the note" "^  Root gets Basic\.\$" "$tmp/out"
refute "and names no rules" "saved rules or services" "$tmp/out"
rm -f "$tmp/home/note-only"
cp "$tmp/archive.kept" "$rel/$archive"
resum

# ---- what tego doctor finds ----------------------------------------------------------------------------------------------
# A tego that lists doctor is asked once; a clean doctor adds nothing, a failing one gives its first finding and becomes the next command.
# shellcheck disable=SC2016 # $1 is the fake tego's own argument, expanded when it runs.
printf '#!/bin/sh\ncase "$1" in help) printf "commands:\\n   start     set up\\n   doctor    check\\n" ;; doctor) echo "ok kernel: fine"; echo "FAIL cgroupv2: no delegated subtree; fix: do the thing"; echo "summary: tier none"; exit 1 ;; *) echo "tego %s"; echo "control_sha256=%s" ;; esac\n' \
	"$version" "$pin" >"$rel/$archive"
resum
run "" TEGO_VERIFY=sha256 && code=0 || code=$?
check "an install whose doctor finds a problem installs" 0 "$code"
expect "the first finding of doctor is shown" "^    cgroupv2: no delegated subtree; fix: do the thing\$" "$tmp/out"
expect "doctor's problem is said in plain words" "^  A check of this computer found a problem:\$" "$tmp/out"
ending=$(tail -n 2 "$tmp/out")
expect "a failing doctor is the one next command" "^Next: tego doctor$" "$tmp/out"
# shellcheck disable=SC2016 # $1 is the fake tego's own argument, expanded when it runs.
printf '#!/bin/sh\ncase "$1" in help) printf "commands:\\n   start     set up\\n   doctor    check\\n" ;; doctor) echo "ok kernel: fine"; echo "summary: tier landlock"; exit 0 ;; *) echo "tego %s"; echo "control_sha256=%s" ;; esac\n' \
	"$version" "$pin" >"$rel/$archive"
resum
run "" TEGO_VERIFY=sha256 && code=0 || code=$?
refute "a clean doctor adds nothing" "A check of this computer found" "$tmp/out"
ending=$(tail -n 2 "$tmp/out")
expect "a clean doctor leaves tego start as the next command" "^Next: tego start$" "$tmp/out"
# Another tego first on the PATH is named, and the next command uses this one's path.
mkdir -p "$fake/other"
printf '#!/bin/sh\necho other\n' >"$fake/other/tego"
chmod +x "$fake/other/tego"
run "$fake/other:$tmp/prefix" TEGO_VERIFY=sha256 && code=0 || code=$?
expect "another tego first on the PATH is named" "Note: another tego comes first on your PATH ($fake/other/tego)" "$tmp/out"
release

# ---- the last question: set up a first agent now -----------------------------------------------------------------------
# A tego with the guide. Its doctor exits FAKE_DOCTOR; its setup says what it was given: its stdin, the process that
# started it, a descriptor of the installer's, what is left of the installer in the temp folder.
cat >"$rel/$archive" <<EOF
#!/bin/sh
case "\$1" in
	version) printf 'tego $version\ncontrol_sha256=$pin\n'; [ "\${FAKE_NO_GUIDE:-}" = 1 ] || echo guide=setup ;;
	help) printf 'commands:\n   setup            set up\n   run              run\n   doctor           check\n' ;;
	doctor) [ "\${FAKE_DOCTOR:-0}" = 0 ] || echo "FAIL kernel: too old"; exit "\${FAKE_DOCTOR:-0}" ;;
	setup)
		if [ -t 0 ]; then echo "GUIDE stdin: a terminal"; else echo "GUIDE stdin: not a terminal"; fi
		echo "GUIDE parent: \$(tr '\0' ' ' </proc/\$PPID/cmdline)"
		[ ! -e /proc/\$\$/fd/3 ] || echo "GUIDE has descriptor 3"
		echo "GUIDE leftovers: \$(ls "\$TMPDIR" | grep -c '^tego-install')"
		if [ "\${FAKE_SETUP_WAITS:-}" = 1 ]; then echo "GUIDE waits"; sleep 10; fi
		exit "\${FAKE_SETUP_RC:-0}" ;;
esac
EOF
resum
ask_line='    Set up your first agent now? \[Y/n\]'
# ask_install ANSWER PATHDIR [VAR=VALUE...]: the script piped into sh at a terminal, into ~/.local/bin of a fresh home. A PATH
# question is answered no, the question about a first agent ANSWER ("int": Ctrl-C there; "int-in-guide": Enter, then Ctrl-C
# once the guide waits). piped_out=1 sends what the script prints through a pipe.
ask_install() {
	a_answer=$1
	a_path=$2
	shift 2
	rm -rf "${tmp:?}/home" && mkdir -p "$tmp/home"
	[ -z "${saved_rules:-}" ] || { mkdir -p "$tmp/home/.config/tego/agents" && : >"$tmp/home/.config/tego/agents/$saved_rules"; }
	code=0
	python3 -I - "$a_answer" "$a_path" "$installer" "$tmp" "$version" "$sysbin" "${piped_out:-}" "$@" <<'PYASK' >"$tmp/out" 2>&1 || code=$?
import os, pty, select, signal, sys, time
answer, pdir, script, tmp, version, sysbin, piped_out = sys.argv[1:8]
pid, fd = pty.fork()
if pid == 0:
    for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGQUIT):
        signal.signal(signum, signal.SIG_DFL)
    env = dict(HOME=tmp + "/home", TMPDIR=tmp, PATH=pdir, FAKE_LOG=tmp + "/log", TEGO_TEST_RETRY_WAIT="0 0",
               TEGO_VERSION=version, TEGO_BASE_URL="file://" + tmp + "/releases", TEGO_VERIFY="sha256",
               SHELL="/bin/bash", TEGO_TEST_SYSROOT=tmp + "/sysroot-ask")
    env.update(x.split("=", 1) for x in sys.argv[8:])
    # The outer shell stands for the person's: it outlives a Ctrl-C and ends with the line's status.
    line = 'trap : INT; cat "$1" | "$2" | cat' if piped_out else 'trap : INT; cat "$1" | "$2"'
    if answer == "ahead":
        # The terminal's modes as the person's shell finds them, before the line and after it.
        line = '/bin/stty -a >"$HOME/modes-before"; ' + line + '; /bin/stty -a >"$HOME/modes-after"'
    os.execve("/bin/sh", ["sh", "-c", line, "person", script, sysbin + "/sh"], env)
# "ahead": Enter is pressed twice while the install runs and once more with the first answer, then each question is
# answered no once it is on the screen. None of the early keys answers anything.
if answer == "ahead":
    os.write(fd, b"\n\n")
    answer = "n"
    path_keys = b"n\n\n"
else:
    path_keys = b"n\n"
output = b""
answered = set()
def once(name, needle, keys):
    if name not in answered and needle in output:
        os.write(fd, keys)
        answered.add(name)
def asleep():
    """Whether every process of this terminal sleeps. A shell notes a Ctrl-C that comes between its question and its read, and acts
    on it only after the read, which then waits for keys nobody types: so the key is pressed once the shell is in its read."""
    for name in filter(str.isdigit, os.listdir("/proc")):
        try:
            with open("/proc/%s/stat" % name) as f:
                state, _, _, session = f.read().rpartition(")")[2].split()[:4]
        except OSError:
            continue  # it has ended
        if session == str(pid) and state not in "SZ":
            return False
    return True
end = time.monotonic() + 20
while time.monotonic() < end:
    if select.select([fd], [], [], 0.1)[0]:
        try:
            data = os.read(fd, 65536)
        except OSError:
            break
        if not data:
            break
        output += data
        once("path", b"Add it? [Y/n]", path_keys)
        if answer != "int":
            once("setup", b"Set up your first agent now? [Y/n]", b"\n" if answer == "int-in-guide" else answer.encode() + b"\n")
        if answer == "int-in-guide":
            once("guide", b"GUIDE waits\r\n", b"\x03")
    if answer == "int" and b"Set up your first agent now? [Y/n]" in output and asleep():
        once("setup", b"Set up your first agent now? [Y/n]", b"\x03")
else:
    os.kill(pid, 9)
    print("FAIL terminal test timed out")
_, status = os.waitpid(pid, 0)
os.close(fd)
sys.stdout.buffer.write(output.replace(b"\r", b""))
sys.exit(os.waitstatus_to_exitcode(status))
PYASK
}
if command -v python3 >/dev/null 2>&1; then
	mkdir -p "$tmp/sysroot-ask"
	pa=$(mkpath ask curl sha256sum)
	ask_install "" "$pa"
	check "Enter at the question runs setup, and the line ends as setup did" 0 "$code"
	expect "the question is asked, Enter for yes" "^$ask_line" "$tmp/out"
	expect "the guide reads the terminal, not the script" "^GUIDE stdin: a terminal$" "$tmp/out"
	expect "no shell of the installer is left between the person and the guide" "^GUIDE parent: sh -c trap : INT; " "$tmp/out"
	refute "the guide gets no descriptor of the installer's" "GUIDE has descriptor 3" "$tmp/out"
	expect "nothing of the installer is left in the temp folder" "^GUIDE leftovers: 0$" "$tmp/out"
	expect "the install is said to be done before the question" "^Tego is installed. (${version})$" "$tmp/out"
	refute "after a yes no closing line names a command to type" "^Next: " "$tmp/out"
	refute "after a yes no line is told for this window: setup says it" "This window does not find tego yet" "$tmp/out"
	ask_install y "$pa" FAKE_SETUP_RC=7
	check "after a yes the exit status is setup's" 7 "$code"
	ask_install "" "$pa" TEGO_VERIFY=auto
	extra_n=$(grep -n '^Optional extra check of who published it' "$tmp/out" | head -1 | cut -d: -f1)
	ask_n=$(grep -n "^$ask_line" "$tmp/out" | head -1 | cut -d: -f1)
	if [ -n "$extra_n" ] && [ -n "$ask_n" ] && [ "$extra_n" -lt "$ask_n" ]; then echo "ok   the extra check is named before the question"; else echo "FAIL the extra check ($extra_n) is not named before the question ($ask_n)" >&2; fail=1; fi
	ask_install n "$pa"
	check "a no ends the install well" 0 "$code"
	refute "a no runs nothing" "^GUIDE " "$tmp/out"
	expect "a no still says the line for this window" "^    export PATH=\"$tmp/home/.local/bin:\\\$PATH\"$" "$tmp/out"
	expect "a no still says what comes next" "^Next: tego setup$" "$tmp/out"
	expect "a no still says to import own rules first" "^  Have your own rules? Import them first: tego rules import <file | https link>$" "$tmp/out"
	ask_install int "$pa"
	check "Ctrl-C at the question ends the line with 130" 130 "$code"
	refute "Ctrl-C at the question runs nothing" "^GUIDE " "$tmp/out"
	expect "Ctrl-C at the question still says what comes next" "^Next: tego setup$" "$tmp/out"
	[ -z "$(find "$tmp" -mindepth 1 -maxdepth 1 -name 'tego-install*')" ] || { echo "FAIL Ctrl-C at the question left the installer's temp folder" >&2; fail=1; }
	ask_install ahead "$pa"
	check "keys typed before a question: the install ends well" 0 "$code"
	refute "an Enter typed during the install does not start setup" "^GUIDE " "$tmp/out"
	expect "an Enter typed during the install adds no PATH line" "^    export PATH=\"$tmp/home/.local/bin:\\\$PATH\"$" "$tmp/out"
	refute "the start-up file is as it was" "added by the Tego installer" "$tmp/home/.bashrc"
	if [ -s "$tmp/home/modes-before" ] && cmp -s "$tmp/home/modes-before" "$tmp/home/modes-after"; then
		echo "ok   the terminal's modes are the same before and after"
	else
		echo "FAIL the terminal's modes changed, or were not read" >&2
		fail=1
	fi
	ask_install int-in-guide "$pa" FAKE_SETUP_WAITS=1
	check "Ctrl-C in the guide reaches the guide" 130 "$code"
	expect "the guide was running when Ctrl-C was typed" "^GUIDE waits$" "$tmp/out"
	refute "no closing line of the installer follows a guide ended with Ctrl-C" "^Next: " "$tmp/out"
	# Each thing that leaves the question out: today's closing lines, and nothing runs.
	no_question() { # no_question WHY: the run just made asked nothing and ran nothing
		check "not asked, $1: the install ends well" 0 "$code"
		refute "not asked, $1" "Set up your first agent" "$tmp/out"
		refute "not asked, $1: nothing runs" "^GUIDE " "$tmp/out"
		expect "not asked, $1: the next command is named" "^Next: " "$tmp/out"
	}
	ask_install "" "$pa" TEGO_YES=1
	no_question "TEGO_YES"
	ask_install "" "$pa" CI=true
	no_question "a CI job's terminal"
	ask_install "" "$pa" CI=
	check "CI set and empty still asks" 0 "$code"
	expect "with CI empty the question is asked" "^$ask_line" "$tmp/out"
	ask_install "" "$pa" TEGO_PREFIX="$tmp/chosen-ask"
	no_question "a chosen folder"
	ask_install "" "$pa" TEGO_PREFIX="$tmp/home/.local/bin"
	no_question "the default folder named, as tego update names its own"
	ask_install "" "$pa" FAKE_DOCTOR=1
	no_question "the check found a problem"
	ask_install "" "$fake/other:$pa"
	no_question "another tego first on the PATH"
	ask_install "" "$pa" FAKE_NO_GUIDE=1
	no_question "a tego with no guide"
	saved_rules=codex.yaml
	ask_install "" "$pa"
	no_question "rules saved already"
	saved_rules=codex.project
	ask_install "" "$pa"
	check "a folder of agents with no rules in it still asks" 0 "$code"
	expect "with no saved rules the question is asked" "^$ask_line" "$tmp/out"
	saved_rules=""
	piped_out=1
	ask_install "" "$pa"
	no_question "what the installer prints goes to a pipe"
	piped_out=""
	paroot=$(mkpath ask-root curl sha256sum)
	rm -f "$paroot/id" "$paroot/ls"
	ln -s "$fake/root-id/id" "$paroot/id"
	ln -s "$fake/root-id/ls" "$paroot/ls"
	ask_install "" "$paroot" REAL_ID="$(command -v id)"
	no_question "root"
	# nobody at a terminal: a session of its own has no /dev/tty
	rm -rf "${tmp:?}/home" && mkdir -p "$tmp/home"
	code=0
	python3 -I -c 'import subprocess, sys; sys.exit(subprocess.run(sys.argv[1:], start_new_session=True, stdin=subprocess.DEVNULL).returncode)' \
		env -i HOME="$tmp/home" TMPDIR="$tmp" PATH="$pa" TEGO_VERSION="$version" TEGO_BASE_URL="file://$tmp/releases" TEGO_VERIFY=sha256 \
		TEGO_TEST_SYSROOT="$tmp/sysroot-ask" "$sysbin/sh" "$installer" >"$tmp/out" 2>&1 || code=$?
	no_question "nobody at a terminal"
else
	echo "skip the cases of the last question: no python3"
fi
release

# Clean runs stay short: the lines a normal install prints.
run "" TEGO_VERIFY=sha256 && code=0 || code=$?
echo "info clean install prints $(wc -l <"$tmp/out") lines"

# ---- Hardening of the ordinary install: no guessable temp name, a rename that cannot be steered, honest advice -------------
# A fake cp and mv in front of the real ones log where the installer writes and how it renames.
mkdir -p "$fake/spy"
cat >"$fake/spy/cp" <<'EOF'
#!/bin/sh
for a in "$@"; do last=$a; done
echo "cp $last mode=$(ls -ld "$(dirname "$last")" | cut -c1-10)" >>"$FAKE_LOG"
exec "$REAL_CP" "$@"
EOF
cat >"$fake/spy/mv" <<'EOF'
#!/bin/sh
echo "mv $*" >>"$FAKE_LOG"
exec "$REAL_MV" "$@"
EOF
chmod +x "$fake/spy/cp" "$fake/spy/mv"
pd5=$(mkpath spy curl sha256sum)
rm -f "$pd5/cp" "$pd5/mv"
ln -s "$fake/spy/cp" "$pd5/cp"
ln -s "$fake/spy/mv" "$pd5/mv"
ln -s "$(command -v ls)" "$pd5/ls" 2>/dev/null || :
runp "$pd5" REAL_CP="$(command -v cp)" REAL_MV="$(command -v mv)" && code=0 || code=$?
check "an install with spies on cp and mv installs" 0 "$code"
if grep -q '^cp .*/\.tego\.tmp\.' "$tmp/log" || ! grep -q '^cp .*/\.tego-stage\.[0-9]*\.[A-Za-z0-9]*/tego mode=drwx------$' "$tmp/log"; then
	echo "FAIL the programs were not copied into a stage folder of mode 700 with an unguessable name" >&2
	sed 's/^/     /' "$tmp/log" >&2
	fail=1
fi
if mv -T --help >/dev/null 2>&1 || mv --version 2>/dev/null | grep -q GNU; then
	grep -q '^mv -fT .*/tego$' "$tmp/log" || { echo "FAIL the final rename did not use mv -T where mv has it" >&2; sed 's/^/     /' "$tmp/log" >&2; fail=1; }
fi
for left in "$tmp"/prefix/.tego-stage.*; do
	[ -e "$left" ] && { echo "FAIL the stage folder was left in the prefix: $left" >&2; fail=1; }
done
# planted links: a link at the old temp names, and a link at a name the sweep must not remove or follow
rm -rf "$tmp/prefix" && mkdir -p "$tmp/prefix"
printf 'victim\n' >"$tmp/victim"
ln -s "$tmp/victim" "$tmp/prefix/.tego.tmp.999999"
mkdir -p "$tmp/prefix/.tego-stage.999999.AAAAAA"
printf 'old\n' >"$tmp/prefix/.tego-stage.999999.AAAAAA/tego"
printf 'keep\n' >"$tmp/prefix/.tego-stage.999999.AAAAAA/other"
ln -s "$tmp/victim" "$tmp/prefix/tego-control"
run_into && code=0 || code=$?
check "an install over planted links installs" 0 "$code"
[ "$(cat "$tmp/victim")" = victim ] || { echo "FAIL a planted link was written through" >&2; fail=1; }
[ -L "$tmp/prefix/.tego.tmp.999999" ] || { echo "FAIL the sweep removed a link, which it cannot show it made" >&2; fail=1; }
[ ! -e "$tmp/prefix/.tego-stage.999999.AAAAAA/tego" ] || { echo "FAIL the sweep left a dead stage folder's tego" >&2; fail=1; }
[ -f "$tmp/prefix/.tego-stage.999999.AAAAAA/other" ] || { echo "FAIL the sweep removed a file it did not make" >&2; fail=1; }
[ ! -L "$tmp/prefix/tego-control" ] || { echo "FAIL tego-control is still a link: the rename followed it" >&2; fail=1; }
# a link to a folder at the name of a program is refused, and nothing goes into the folder
rm -rf "$tmp/prefix" "$tmp/victimdir" && mkdir -p "$tmp/prefix" "$tmp/victimdir"
ln -s "$tmp/victimdir" "$tmp/prefix/tego"
run_into && code=0 || code=$?
check "a link to a folder where tego belongs is refused" 8 "$code"
[ -z "$(ls -A "$tmp/victimdir")" ] || { echo "FAIL a program was moved into the folder a link pointed at" >&2; fail=1; }

# advice that changes an owner is given only for a folder inside the person's own home
if [ "$(id -u)" != 0 ]; then
	mkdir -p "$fake/ls-owner"
	cat >"$fake/ls-owner/ls" <<'EOF'
#!/bin/sh
for a in "$@"; do last=$a; done
case "$last" in
	*rootowned*) echo "drwxr-xr-x 2 root root 4096 Jan  1 00:00 $last" ;;
	*) exec "$REAL_LS" "$@" ;;
esac
EOF
	chmod +x "$fake/ls-owner/ls"
	pd6=$(mkpath advice curl sha256sum)
	rm -f "$pd6/ls"
	ln -s "$fake/ls-owner/ls" "$pd6/ls"
	rm -rf "${tmp:?}/home" "${tmp:?}/sysish"
	mkdir -p "$tmp/home/.local-rootowned/bin" "$tmp/sysish-rootowned/bin"
	chmod 555 "$tmp/home/.local-rootowned/bin" "$tmp/sysish-rootowned/bin"
	runp "$pd6" REAL_LS="$(command -v ls)" HOME="$tmp/home" TEGO_PREFIX="$tmp/sysish-rootowned/bin" && code=0 || code=$?
	check "a folder that is the system's is refused" 8 "$code"
	refute "no chown advice for a folder outside the home" "chown" "$tmp/out"
	expect "a folder outside the home is told to go home or choose one's own" "leave TEGO_PREFIX out to install into your own home, or choose a folder you own" "$tmp/out"
	runp "$pd6" REAL_LS="$(command -v ls)" HOME="$tmp/home" TEGO_PREFIX="$tmp/home/.local-rootowned/bin" && code=0 || code=$?
	expect "a root-owned folder inside the home is told how to take it back" "take it back, then run the line again: sudo chown -R $(id -un) $tmp/home/.local-rootowned/bin" "$tmp/out"
	chmod 755 "$tmp/home/.local-rootowned/bin" "$tmp/sysish-rootowned/bin"
	# a link out of the home does not count as inside it
	rm -rf "${tmp:?}/home" && mkdir -p "$tmp/home" "$tmp/outside-rootowned/bin"
	chmod 555 "$tmp/outside-rootowned/bin"
	ln -s "$tmp/outside-rootowned" "$tmp/home/linked"
	runp "$pd6" REAL_LS="$(command -v ls)" HOME="$tmp/home" TEGO_PREFIX="$tmp/home/linked/bin" && code=0 || code=$?
	refute "a link out of the home gets no chown advice" "chown" "$tmp/out"
	chmod 755 "$tmp/outside-rootowned/bin"
fi

# ---- The start-up file edit: never as root; a link out of the home is refused; a link inside is kept; the backup is private ----
if command -v python3 >/dev/null 2>&1; then
	pp2=$(mkpath pathline2 curl sha256sum readlink)
	fresh_home
	mkdir -p "$tmp/outside"
	printf 'secret\n' >"$tmp/outside/target"
	ln -s "$tmp/outside/target" "$tmp/home/.profile"
	tty_install y "$pp2" SHELL=/bin/bash
	check "an install with a start-up file that links out of the home installs" 0 "$code"
	[ "$(cat "$tmp/outside/target")" = secret ] || { echo "FAIL a start-up file that links out of the home was written through" >&2; fail=1; }
	# shellcheck disable=SC2016 # the pattern's \$PATH is literal
	expect "the line to add is printed instead" '^    export PATH="'"$tmp"'/home/.local/bin:\$PATH"$' "$tmp/out"
	fresh_home
	mkdir -p "$tmp/home/dotfiles"
	printf '# my profile\n' >"$tmp/home/dotfiles/profile"
	chmod 640 "$tmp/home/dotfiles/profile"
	ln -s dotfiles/profile "$tmp/home/.profile"
	tty_install y "$pp2" SHELL=/bin/bash
	check "an install with a start-up file that is a link inside the home installs" 0 "$code"
	[ -L "$tmp/home/.profile" ] || { echo "FAIL the link to the dotfile manager's file was replaced" >&2; fail=1; }
	expect "the line went into the target of the link" "added by the Tego installer" "$tmp/home/dotfiles/profile"
	[ "$(stat -c %a "$tmp/home/dotfiles/profile")" = 640 ] || { echo "FAIL the target's mode was changed" >&2; fail=1; }
	[ "$(stat -c %a "$tmp/home/.profile.tego-backup")" = 600 ] || { echo "FAIL the backup is not private (mode 600)" >&2; fail=1; }
	fresh_home
	printf '# mine\n' >"$tmp/home/.profile"
	chmod 644 "$tmp/home/.profile"
	tty_install y "$pp2" SHELL=/bin/bash
	[ "$(stat -c %a "$tmp/home/.profile.tego-backup")" = 600 ] || { echo "FAIL the backup of an ordinary file is not private (mode 600)" >&2; fail=1; }
	# as root (stand-ins) a start-up file is never edited, even when asked for
	fresh_home
	ppr=$(mkpath pathline-root curl sha256sum readlink)
	rm -f "$ppr/id" "$ppr/ls"
	ln -s "$fake/root-id/id" "$ppr/id"
	ln -s "$fake/root-id/ls" "$ppr/ls"
	tty_install y "$ppr" SHELL=/bin/bash REAL_ID="$(command -v id)"
	[ ! -e "$tmp/home/.profile" ] || { echo "FAIL root edited a start-up file" >&2; fail=1; }
fi

# ---- The downloaders and a hostile environment: a redirect to http and a tool's own configuration -------------------------
if [ "$have_tls" = 1 ]; then
	printf 'insecure\n' >"$tmp/.curlrc"
	printf 'check_certificate = off\n' >"$tmp/.wgetrc"
	printf 'check_certificate = off\n' >"$tmp/wgetrc-off"
	for tool in curl wget python3; do
		command -v "$tool" >/dev/null 2>&1 || continue
		pt=$(mkpath "hostile-$tool" "$tool" sha256sum)
		: >"$tmp/plain-hits"
		runp "$pt" SSL_CERT_FILE="$tmp/crt.pem" WGETRC="$tmp/wgetrc" TEGO_BASE_URL="$https/redir-http/releases" && code=0 || code=$?
		check "$tool: a redirect to plain http is refused" 6 "$code"
		if installed_any; then echo "FAIL $tool installed through a redirect to plain http" >&2; fail=1; fi
		[ ! -s "$tmp/plain-hits" ] || { echo "FAIL $tool connected to the plain-http address a redirect named: $(cat "$tmp/plain-hits")" >&2; fail=1; }
		# a configuration file that switches certificate checks off is not read: a server it does not trust is still refused
		runp "$pt" HOME="$tmp" WGETRC="$tmp/wgetrc-off" CURL_HOME="$tmp" PYTHONHTTPSVERIFY=0 TEGO_BASE_URL="$https/releases" && code=0 || code=$?
		check "$tool: a configuration that turns certificate checks off is ignored" 6 "$code"
		if installed_any; then echo "FAIL $tool installed from a server it does not trust, with checks configured off" >&2; fail=1; fi
	done
	# a redirect to a path on the same host (relative) is followed by every downloader
	for tool in curl wget python3; do
		command -v "$tool" >/dev/null 2>&1 || continue
		pt=$(mkpath "hostile-$tool" "$tool" sha256sum)
		runp "$pt" SSL_CERT_FILE="$tmp/crt.pem" WGETRC="$tmp/wgetrc" TEGO_BASE_URL="$https/redir-rel/releases" && code=0 || code=$?
		check "$tool: a redirect to a path on the same https host is followed" 0 "$code"
	done
	rm -f "$tmp/.curlrc" "$tmp/.wgetrc"
fi

# ---- Versions: one strict pattern for what is typed and what is answered; "latest" older than what is installed is asked about ----
: >"$tmp/curl.log"
for bad in 'v1.2.3;touch' '-v1.2.3' 'v1.2' 'v1.2.3+build' 'v1.2.3 rc' 'v../../x' 'v1.2.3-' ; do
	run "$fake/curl" REAL_CURL="$sysbin/curl" FAKE_CURL_LOG="$tmp/curl.log" TEGO_VERIFY=sha256 "TEGO_VERSION=$bad" && code=0 || code=$?
	check "TEGO_VERSION '$bad' is refused before anything is fetched" 2 "$code"
done
run "$fake/curl" REAL_CURL="$sysbin/curl" FAKE_CURL_LOG="$tmp/curl.log" TEGO_VERIFY=sha256 "TEGO_VERSION=v1.2.3
v0.0.1" && code=0 || code=$?
check "a TEGO_VERSION with a second line is refused" 2 "$code"
[ ! -s "$tmp/curl.log" ] || { echo "FAIL something was fetched for a version that is not one: $(cat "$tmp/curl.log")" >&2; fail=1; }
for good in v9.9.9 9.9.9 v1.2.3-rc.1 v1.2.3-0.beta-2; do
	run "" TEGO_VERIFY=sha256 "TEGO_VERSION=$good" && code=0 || code=$?
	check "TEGO_VERSION '$good' passes the pattern (and is then a release the mirror does not have)" 5 "$code"
done
printf '{"tag_name":"v0.0.1;touch x"}\n' >"$tmp/latest-bad"
run "" TEGO_VERIFY=sha256 TEGO_VERSION= TEGO_API_URL="file://$tmp/latest-bad" && code=0 || code=$?
check "a tag_name from the API that is not a version is refused" 5 "$code"
if [ "$have_tls" = 1 ]; then
	for tool in curl wget python3; do
		command -v "$tool" >/dev/null 2>&1 || continue
		pt=$(mkpath "latest-$tool" "$tool" sha256sum)
		for hostile in latest-other latest-shell latest-hyphen; do
			runp "$pt" SSL_CERT_FILE="$tmp/crt.pem" WGETRC="$tmp/wgetrc" TEGO_BASE_URL="$https/releases" TEGO_VERSION= TEGO_LATEST_URL="$https/$hostile" && code=0 || code=$?
			check "$tool: a Location that is not exactly the releases page's tag address ($hostile) is refused" 5 "$code"
			if installed_any; then echo "FAIL $tool installed after $hostile" >&2; fail=1; fi
		done
	done
fi
# the latest older than the tego installed: ask (typed yes), or stop with the line that names TEGO_VERSION; a named version is not questioned
printf '{"tag_name":"%s"}\n' "$version" >"$tmp/latest"
# shellcheck disable=SC2016 # $1 is the fake tego's own argument, expanded when it runs.
installed_newer() { rm -rf "$tmp/prefix" && mkdir -p "$tmp/prefix" && printf '#!/bin/sh\necho "tego=v0.2.0"\necho "control_sha256=none"\n' >"$tmp/prefix/tego" && chmod 755 "$tmp/prefix/tego"; }
installed_newer
run_into TEGO_VERSION= TEGO_API_URL="file://$tmp/latest" && code=0 || code=$?
check "latest older than the installed tego: with no terminal it stops" 2 "$code"
expect "that stop names the version and TEGO_VERSION" "is older than the Tego you have (v0.2.0), so nothing was changed.*TEGO_VERSION=$version" "$tmp/out"
grep -q 'tego=v0.2.0' "$tmp/prefix/tego" || { echo "FAIL the installed tego was replaced after the stop" >&2; fail=1; }
installed_newer
run_into TEGO_VERSION="$version" && code=0 || code=$?
check "a version the person names is installed over a newer one without a question" 0 "$code"
if command -v python3 >/dev/null 2>&1; then
	installed_newer
	keep_prefix=1 tty_install n "$pp2" TEGO_PREFIX="$tmp/prefix" TEGO_VERSION= TEGO_API_URL="file://$tmp/latest"
	check "latest older than the installed tego: a no stops" 2 "$code"
	grep -q 'tego=v0.2.0' "$tmp/prefix/tego" || { echo "FAIL a no still replaced the installed tego" >&2; fail=1; }
	installed_newer
	keep_prefix=1 tty_install y "$pp2" TEGO_PREFIX="$tmp/prefix" TEGO_VERSION= TEGO_API_URL="file://$tmp/latest"
	check "latest older than the installed tego: a typed yes installs it" 0 "$code"
	expect "the question names both versions" "The latest release ($version) is older than the Tego you have (v0.2.0)" "$tmp/out"
fi

# ---- a published copy knows its own release ----------------------------------------------------------------------------
# The release writes its tag into the installer it publishes. With no TEGO_VERSION that copy installs the newer of its own
# release and the latest one, and its own when the latest cannot be learned.
# more_release VERSION: a second release beside v0.0.1, with the same programs under its own names.
more_release() {
	mr="$tmp/releases/$1"
	mkdir -p "$mr"
	cp "$rel/$control" "$mr/tego-control_${1#v}_linux_${arch}"
	cp "$rel/$archive" "$mr/tego_${1#v}_linux_${arch}"
	(cd "$mr" && sha256sum "tego_${1#v}_linux_${arch}" "tego-control_${1#v}_linux_${arch}" >"tego_${1#v}_checksums.txt")
}
more_release v0.0.2
more_release v0.0.2-rc.1
published="$installer"
# own_copy TAG: the installer as the release TAG publishes it; the cases after it run that copy.
own_copy() {
	sed "s|^own_release=''\$|own_release='$1'|" "$published" >"$tmp/install-own.sh"
	grep -qxF "own_release='$1'" "$tmp/install-own.sh" || { echo "FAIL the installer has no own_release='' line to write a release into" >&2; fail=1; }
	installer="$tmp/install-own.sh"
}
latest_is() { printf '{"tag_name":"%s"}\n' "$1" >"$tmp/latest"; }
# picked NAME WANT: the last run installed the release WANT.
picked() { expect "$1" "^Tego is installed. ($2)\$" "$tmp/out"; }
named_none="GitHub did not name the latest version. Installing"
# own, latest, the release that is installed, what the case is
for c in "v0.0.2 v0.0.1 v0.0.2 newer-than-latest" "v0.0.1 v0.0.2 v0.0.2 older-than-latest" "v0.0.1 v0.0.1 v0.0.1 equal-to-latest" \
	"v0.0.2-rc.1 v0.0.1 v0.0.2-rc.1 a-candidate-ahead-of-latest" "v0.0.2-rc.1 v0.0.2 v0.0.2 a-candidate-of-the-latest"; do
	# shellcheck disable=SC2086 # four words
	set -- $c
	own_copy "$1"
	latest_is "$2"
	run "" TEGO_VERIFY=sha256 TEGO_VERSION= TEGO_API_URL="file://$tmp/latest" && code=0 || code=$?
	check "own release $4 (own $1, latest $2): installs" 0 "$code"
	picked "own release $4: the newer of the two is installed" "$3"
	refute "own release $4: a lookup that answered is not called a failure" "$named_none" "$tmp/out"
done

api=https://api.github.invalid/repos/Attention-Span-AI/Tego/releases/latest
for answer in 403 404 500 net; do
	own_copy v0.0.2
	run "$fake/curl" REAL_CURL="$sysbin/curl" TEGO_VERIFY=sha256 TEGO_VERSION= TEGO_API_URL="$api" FAKE_CURL_API="$answer" && code=0 || code=$?
	check "a latest lookup that answers $answer: the installer's own release is installed" 0 "$code"
	picked "lookup $answer: the own release" v0.0.2
	expect "lookup $answer: says so in one line" "^  $named_none v0.0.2, the release this installer belongs to.\$" "$tmp/out"
	refute "lookup $answer: no refusal is printed beside it" "^  X " "$tmp/out"
done
# An answer that names no release is no answer either.
for body in '<html>log in</html>' '{"tag_name":"v0.0.1;x"}'; do
	own_copy v0.0.2
	printf '%s\n' "$body" >"$tmp/latest"
	run "" TEGO_VERIFY=sha256 TEGO_VERSION= TEGO_API_URL="file://$tmp/latest" && code=0 || code=$?
	check "an answer that names no release: the installer's own release is installed" 0 "$code"
	picked "an answer that names no release: the own release" v0.0.2
	expect "an answer that names no release: says so" "$named_none v0.0.2" "$tmp/out"
done
# The default lookup, by redirect: it is waited for half a minute when there is a release to fall back on.
own_copy v0.0.2
run "$fake/curl" REAL_CURL="$sysbin/curl" TEGO_VERIFY=sha256 TEGO_VERSION= TEGO_LATEST_URL="$api" FAKE_CURL_API=net \
	FAKE_CURL_LOG="$tmp/curl.log" && code=0 || code=$?
check "a redirect lookup nobody answers: the installer's own release is installed" 0 "$code"
picked "redirect lookup unanswered: the own release" v0.0.2
expect "redirect lookup unanswered: it was still tried three times" "Trying again in 0 seconds (try 3 of 3)" "$tmp/out"
expect "with a release to fall back on, the lookup has a time limit of 30 seconds" "--max-time 30 .*$api" "$tmp/curl.log"
expect "the downloads keep the usual limit" "--max-time 300 .*v0.0.2/tego_0.0.2_checksums.txt" "$tmp/curl.log"

# An own release that is not a release version is a stop before anything is asked of the network.
for bad_own in 'v0.0.2;x' latest 'v0.0.2/../x' 'v0.0'; do
	own_copy "$bad_own"
	latest_is v0.0.1
	: >"$tmp/curl.log"
	run "$fake/curl" REAL_CURL="$sysbin/curl" TEGO_VERIFY=sha256 TEGO_VERSION= TEGO_API_URL="file://$tmp/latest" FAKE_CURL_LOG="$tmp/curl.log" && code=0 || code=$?
	check "an own release $bad_own is a stop" 5 "$code"
	expect "own release $bad_own: says the copy is wrong" "This copy of the installer names a release that is not a release version" "$tmp/out"
	if [ -s "$tmp/curl.log" ] || installed_any; then echo "FAIL own release $bad_own: something was fetched or installed" >&2; fail=1; fi
done
own_copy 'v0.0.2;x'
run "" TEGO_VERIFY=sha256 && code=0 || code=$?
check "TEGO_VERSION beside an own release that is not one: TEGO_VERSION is installed" 0 "$code"
picked "TEGO_VERSION wins over a broken own release" "$version"
own_copy v0.0.2
: >"$tmp/curl.log"
run "$fake/curl" REAL_CURL="$sysbin/curl" TEGO_VERIFY=sha256 TEGO_API_URL="$api" FAKE_CURL_LOG="$tmp/curl.log" && code=0 || code=$?
check "TEGO_VERSION beside a newer own release: TEGO_VERSION is installed" 0 "$code"
picked "TEGO_VERSION wins over the own release" "$version"
refute "TEGO_VERSION beside an own release: no lookup" "releases/latest" "$tmp/curl.log"

# The own release is never put over a newer Tego without the usual question.
own_copy v0.0.2
installed_newer
run_into TEGO_VERSION= TEGO_API_URL="$api" PATH="$fake/curl:$sysbin" REAL_CURL="$sysbin/curl" FAKE_CURL_API=403 && code=0 || code=$?
check "the own release older than the installed tego, with no terminal: it stops" 2 "$code"
expect "that stop names the installer's release" "This installer's release (v0.0.2) is older than the Tego you have (v0.2.0), so nothing was changed" "$tmp/out"
grep -q 'tego=v0.2.0' "$tmp/prefix/tego" || { echo "FAIL the installed tego was replaced after the stop" >&2; fail=1; }

# The installer's own release is gone: leaving TEGO_VERSION out would only pick it again, so the advice names a way out.
# own_gone NAMED: the last run stopped on the missing release v0.0.3 and said to name NAMED.
own_gone() {
	check "the installer's own release is gone ($1): it stops" 5 "$code"
	expect "own release gone ($1): says whose release it is" "There is no release v0.0.3 to download. This copy of the installer belongs to it." "$tmp/out"
	expect "own release gone ($1): says which version to name" "TEGO_VERSION=$1 in front of sh" "$tmp/out"
	expect "own release gone ($1): names the newest installer" "^    curl -fsSL https://github.com/Attention-Span-AI/Tego/releases/latest/download/install.sh | sh\$" "$tmp/out"
	refute "own release gone ($1): does not say to leave TEGO_VERSION out" "leave TEGO_VERSION out" "$tmp/out"
}
own_copy v0.0.3
latest_is v0.0.1
run "" TEGO_VERIFY=sha256 TEGO_VERSION= TEGO_API_URL="file://$tmp/latest" && code=0 || code=$?
own_gone v0.0.1
run "$fake/curl" REAL_CURL="$sysbin/curl" TEGO_VERIFY=sha256 TEGO_VERSION= TEGO_API_URL="$api" FAKE_CURL_API=403 && code=0 || code=$?
own_gone vX.Y.Z
installer="$published"
latest_is "$version"

# ---- The shape of the screen: the one a person sees (the Windows installer's style) --------------------------------------------------
# The release's tego now says its version the way a real one does (tego=<version>), so a second run can tell what is installed.
# shellcheck disable=SC2016 # $1 is the fake tego's own argument, expanded when it runs.
fake_tego() { # fake_tego VERSION: the release's tego is that version
	pin=$(sha256sum "$rel/$control" | cut -d' ' -f1)
	printf '#!/bin/sh\ncase "$1" in help) printf "commands:\\n   start     set up\\n" ;; *) echo "tego=%s"; echo "control_sha256=%s" ;; esac\n' "$1" "$pin" >"$rel/$archive"
	resum
}
fake_tego "$version"
line_at() { grep -n -- "$1" "$tmp/out" | head -n 1 | cut -d: -f1; } # the number of the first line holding PATTERN, or nothing
in_order() { # in_order NAME PATTERN...: each pattern's line comes after the one before
	io_name=$1
	shift
	io_last=0
	for io_pat in "$@"; do
		io_at=$(line_at "$io_pat")
		if [ -z "$io_at" ] || [ "$io_at" -le "$io_last" ]; then
			echo "FAIL $io_name: '$io_pat' is missing or out of order" >&2
			sed 's/^/     /' "$tmp/out" >&2
			fail=1
			return 0
		fi
		io_last=$io_at
	done
}
run "" TEGO_VERIFY=auto && code=0 || code=$?
check "a first install on a machine with no verifier installs" 0 "$code"
in_order "a first install's screen is in the order of the style" "^Tego keeps AI agents inside rules and records what they do.$" \
	"^This installs Tego for your account in" "^  OK This system can run Tego (Linux, 64-bit " "^  OK Downloaded Tego $version (" \
	"^  OK The download matches the release's checksums$" "^  OK Installed in $tmp/prefix$" "^Tego is installed. ($version)$" \
	"^Next: tego start$" "^Optional extra check of who published it: https://github.com/Attention-Span-AI/Tego/blob/main/docs/INSTALL.md#check-the-publisher$"
if [ "$(awk 'length($0) > 90 && $0 !~ /^    / && $0 !~ /^Optional extra check/' "$tmp/out" | wc -l)" != 0 ]; then
	echo "FAIL a first install's screen has a line over 90 columns that is not a command or the address line" >&2
	fail=1
fi
if grep -q 'Downloading Tego' "$tmp/out"; then echo "FAIL a download with no terminal printed a progress line" >&2; fail=1; fi
# A verifier that checked: its step line, and no closing line.
run "$fake/cosign" && code=0 || code=$?
check "a first install with cosign installs" 0 "$code"
expect "the signature step line" "^  OK The release's signature is verified$" "$tmp/out"
refute "no closing line when the publisher was verified" "Optional extra check" "$tmp/out"
# TEGO_VERIFY=sha256 is the person's own choice: no closing line either.
run "" TEGO_VERIFY=sha256 && code=0 || code=$?
refute "no closing line when the checksum alone was asked for" "Optional extra check" "$tmp/out"
refute "the default screen has no licence or Quickstart address" "licen[cs]e\|Quickstart\|docs.sigstore" "$tmp/out"

# A second run says what is true: "up to date" is a checked statement. A same-version run fetches only the list of checksums, hashes
# both installed programs, and downloads nothing more when they are the release's; anything else is put right.
run "" TEGO_VERIFY=sha256 && code=0 || code=$?
rm -f "$tmp/curl.log"
run_into PATH="$fake/curl:$sysbin" REAL_CURL="$sysbin/curl" FAKE_CURL_LOG="$tmp/curl.log" && code=0 || code=$?
check "a second run into the same folder" 0 "$code"
expect "a second run says it is up to date, and what was checked" "^  OK Already up to date ($version): both programs match the release's checksums$" "$tmp/out"
expect "a second run ends the same way" "^Tego is installed. ($version)$" "$tmp/out"
refute "a second run does not download Tego again" "Downloaded Tego" "$tmp/out"
expect "a second run asks for the list of checksums" "_checksums.txt" "$tmp/curl.log"
refute "a second run with matching files asks for no archive and no tego-control" "linux_${arch}" "$tmp/curl.log"
# A tego that is changed but still prints the right version is put right, not called up to date.
printf '\n# changed\n' >>"$tmp/prefix/tego"
rm -f "$tmp/curl.log"
run_into PATH="$fake/curl:$sysbin" REAL_CURL="$sysbin/curl" FAKE_CURL_LOG="$tmp/curl.log" && code=0 || code=$?
check "a second run with a changed tego installs" 0 "$code"
expect "a second run with a changed tego repairs" "^  Already installed: repairing $version$" "$tmp/out"
refute "a changed tego is not called up to date" "Already up to date" "$tmp/out"
expect "the repair asks for the archive" "tego_0.0.1_linux_${arch}" "$tmp/curl.log"
cmp -s "$tmp/prefix/tego" "$rel/$archive" || { echo "FAIL the repair did not put tego back" >&2; fail=1; }
"$tmp/prefix/tego" version >/dev/null 2>&1 || { echo "FAIL the repaired tego does not run" >&2; fail=1; }
# A tego-control that is not the release's is repaired too, and so is one that is missing.
printf 'other\n' >>"$tmp/prefix/tego-control"
run_into && code=0 || code=$?
check "a second run with a changed tego-control installs" 0 "$code"
expect "a second run with a changed tego-control repairs" "^  Already installed: repairing $version$" "$tmp/out"
cmp -s "$tmp/prefix/tego-control" "$rel/$control" || { echo "FAIL the repair did not put tego-control back" >&2; fail=1; }
rm -f "$tmp/prefix/tego-control"
run_into && code=0 || code=$?
check "a second run with no tego-control installs" 0 "$code"
expect "a second run with no tego-control repairs" "^  Already installed: repairing $version$" "$tmp/out"
[ -x "$tmp/prefix/tego-control" ] || { echo "FAIL the repair did not put tego-control back after it was missing" >&2; fail=1; }
# No network, or no list of checksums, on a same-version run: "up to date" is not claimed.
run_into PATH="$fake/curl:$sysbin" REAL_CURL="$sysbin/curl" FAKE_CURL_SUMS=net && code=0 || code=$?
check "a same-version run with no network is a download failure" 6 "$code"
expect "a same-version run with no network says it could not be checked" "is installed, but it could not be checked against the release" "$tmp/out"
refute "a same-version run with no network does not say up to date" "Already up to date" "$tmp/out"
expect "a same-version run with no network says what to do" "^  Do this: check your internet connection" "$tmp/out"
run_into PATH="$fake/curl:$sysbin" REAL_CURL="$sysbin/curl" FAKE_CURL_SUMS=404 && code=0 || code=$?
check "a same-version run with no list of checksums is a missing release" 5 "$code"
refute "a same-version run with no list of checksums does not say up to date" "Already up to date" "$tmp/out"
# A pinned checksums digest always installs.
run_into TEGO_CHECKSUMS_SHA256="$(sha256sum "$rel/$sums" | awk '{print $1}')" && code=0 || code=$?
check "a same-version run with a pinned digest installs" 0 "$code"
expect "a same-version run with a pinned digest installs, not up to date" "^  Already installed: repairing $version$" "$tmp/out"
# An older install is updated, a newer one replaced only when the version is named.
printf '#!/bin/sh\necho "tego=v0.0.0"\necho "control_sha256=none"\n' >"$tmp/prefix/tego"
run_into && code=0 || code=$?
check "an update over an older install" 0 "$code"
expect "an update says what it does" "^  Already installed: updating v0.0.0 to $version$" "$tmp/out"
installed_newer
run_into TEGO_VERSION="$version" && code=0 || code=$?
check "a named older version over a newer install" 0 "$code"
expect "a named older version says what it does" "^  Already installed: replacing v0.2.0 with the older $version$" "$tmp/out"
# A download that fails the way a retry cures is retried; a 403 is not.
run "$fake/curl" REAL_CURL="$sysbin/curl" FAKE_CURL_ARCHIVE=403 && code=0 || code=$?
check "a 403 on the archive is a download failure" 6 "$code"
refute "a 403 is not retried" "Trying again" "$tmp/out"
expect "a 403 says what to do" "^  Do this: check that your network allows" "$tmp/out"
run "$fake/curl" REAL_CURL="$sysbin/curl" FAKE_CURL_ARCHIVE=404 && code=0 || code=$?
refute "a 404 is not retried" "Trying again" "$tmp/out"
if [ "$(awk 'length($0) > 90 && $0 !~ /^    /' "$tmp/out" | wc -l)" != 0 ]; then echo "FAIL a failure's screen has a line over 90 columns that is not a command" >&2; sed 's/^/     /' "$tmp/out" >&2; fail=1; fi
run "$fake/curl" REAL_CURL="$sysbin/curl" FAKE_CURL_ARCHIVE=404 TEGO_VERBOSE=1 && code=0 || code=$?
expect "verbose mode shows curl's own words for a failure" "^  Detail: curl: (22)" "$tmp/out"
run "$fake/curl" REAL_CURL="$sysbin/curl" FAKE_CURL_ARCHIVE=404 && code=0 || code=$?
refute "the default screen shows no raw curl words" "curl: (" "$tmp/out"

# The progress line is a terminal's: a terminal that answers install and ends with the same closing.
if command -v python3 >/dev/null 2>&1; then
	fresh_home
	tty_install "" "$pp" SHELL=/bin/bash TERM=xterm
	check "an install on a terminal that can redraw a line installs" 0 "$code"
	expect "that install ends with the closing" "^Tego is installed. ($version)$" "$tmp/out"
fi

# sudo by an ordinary user: nothing is done, and the line to run again keeps every setting the person gave, also those a sudo
# took out of the environment (read from the sudo process that started this one).
cp "$(command -v sh)" "$tmp/sudo"
set +e
env -i HOME="$tmp/habit-home" TMPDIR="$tmp" PATH="$pd4" REAL_ID="$(command -v id)" TEGO_PREFIX= SUDO_USER=habit FAKE_PASSWD_USER=habit \
	FAKE_PASSWD_HOME="$tmp/habit-home" TEGO_VERSION=v0.0.1-rc.2 TEGO_VERIFY=cosign TEGO_VERBOSE=1 \
	"$tmp/sudo" -c "$(command -v env) -u TEGO_VERSION -u TEGO_VERIFY -u TEGO_VERBOSE $sysbin/sh $installer" >"$tmp/out" 2>&1
code=$?
set -e
check "sudo with settings only in sudo's own environment: nothing installed, exit 2" 2 "$code"
expect "the line to run again keeps the version asked for" "^    curl -fsSL https://github.com/Attention-Span-AI/Tego/releases/latest/download/install.sh | TEGO_VERSION=v0.0.1-rc.2 TEGO_VERIFY=cosign TEGO_VERBOSE=1 sh\$" "$tmp/out"
in_order "the sudo refusal is the short form" "^  X Tego installs into your own home and needs no sudo" "^  Do this: run the line again as yourself, without sudo:"
rm -f "$tmp/sudo"
release

[ "$have_tls" != 1 ] || kill "$srv_pid" 2>/dev/null || :
exit "$fail"
