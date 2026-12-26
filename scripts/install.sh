#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
#
# Installs the tego binary for this host, and beside it tego-control, the binary tego hands `tego serve` and
# its other control commands to (ADR 0100 (1b): tego looks for it in its own directory only and runs it only when
# its SHA-256 is the one this tego was built with). Downloads the release archive goreleaser built for this OS/arch, the release's
# tego-control for the same target when its checksums file lists one, and the checksums file; checks who
# published the checksums when it can (below), verifies each binary against the published sha256 and tego's pin
# against tego-control's before anything is replaced, and moves the verified binaries into place with `mv` — not
# `cp` over the old file — because VERSIONING.md §5 is explicit that overwriting a live binary in place fails with
# ETXTBSY while a run holds it open, and a rename does not: a supervisor that opened the old inode keeps running it
# to completion. tego-control is moved first, so a failure between the two moves leaves the old tego working.
#
# A sha256 file fetched from the same place as the binary proves the download is intact, not who made it:
# whoever can replace the binary there can replace its checksum too. So the checksums file is also checked
# for authenticity, when a verifier is available: release.yml signs it with cosign, keyless, as the release
# workflow of this repository at this tag (the bundle is published beside it as <checksums>.sigstore.json),
# and attests each binary's build provenance, which `gh attestation verify` checks. A binary for a root-run
# enforcement tool is worth that step.
#
# Both verifiers are held to the requested tag, not merely to the release workflow: cosign to the certificate
# identity release.yml@refs/tags/<tag>, gh to that same identity and to the source ref refs/tags/<tag>.
# Whoever can replace release assets could otherwise serve an older release's genuine, signed binary under a
# newer tag, and the user would get an older build, perhaps one with a fixed vulnerability, believing it is
# the version they asked for. In gh mode the checksums file itself is not signature-checked, so that binding on
# the binary's own attestation is the whole of the tag check.
#
# The one-line install docs/INSTALL.md gives pipes this script into sh from the latest release, where it is an asset
# (.goreleaser.yaml), with no configuration: it installs that release into ~/.local/bin and ends with the next steps.
# Nothing checks a piped script before it runs (docs/GAPS.md B11); the binaries it downloads are checked as above, and
# docs/INSTALL.md shows how to check the script first.
#
# It works with what a minimal system has: the first of curl, GNU wget and python3 downloads (each checks the server's
# certificate, fails on an HTTP error and follows redirects only inside https, whatever its own configuration files
# say), sha256sum, shasum, openssl or python3
# hashes (the comparison is the same whichever), and a download that fails the way a retry cures is tried three times.
# What it cannot fix it says in one line with the command to type; it changes the system (a package, a line in a
# start-up file) only after a yes. docs/INSTALL.md, "If something goes wrong", lists each case.
#
# Configuration is env vars, not flags, to match the one already documented in VERSIONING.md §5:
#   TEGO_VERSION    tag to install, e.g. v0.1.0 (default: the newer of the latest published release and the release this
#                    copy of the installer belongs to; its own release too when the latest cannot be learned)
#   TEGO_PREFIX     install directory (default: $HOME/.local/bin — no root needed)
#   TEGO_BASE_URL   release download base (default: the real GitHub releases URL; override to install from
#                    a mirror, or to point this script at a local goreleaser snapshot's dist/ output for testing)
#   TEGO_MAX_TIME   seconds one download may take before it is given up as a network failure (default: 300)
#   TEGO_API_URL    a JSON document with a tag_name, used instead of the redirect to resolve "latest" when TEGO_VERSION is unset
#                    (by default "latest" is read from the redirect of TEGO_LATEST_URL, default the repository's
#                    releases/latest page, so no API call and no API rate limit)
#   TEGO_YES        on macOS, 1 answers yes to the questions about Lima and the VM (download Lima, create or start it);
#                    on Linux, 1 answers yes to adding ~/.local/bin to the PATH (one marked line in the login shell's
#                    start-up file) and to nothing else: a package is installed only after a yes typed at the terminal. On
#                    both, 1 also means that "Set up your first agent now?" is not asked, and CI set and not empty does too
#   TEGO_CHECKSUMS_SHA256  expected SHA-256 of the checksums file (optional, carried from Mac verification)
#   TEGO_VERIFY     how the release's authenticity is checked (default: auto):
#                      auto    cosign when it is on PATH, else gh when it is on PATH and logged in, else the
#                              checksum alone, saying so; a verifier that is present and fails stops the install
#                      cosign  require cosign to verify the checksums file's signature bundle
#                      gh      require gh to verify the binary's build provenance attestation
#                      sha256  the checksum alone: integrity against the download's own origin, nothing more
set -eu

repo_owner="Attention-Span-AI"
repo_name="Tego"
tego_note_name=".tego-created"

# The release this copy of the installer belongs to; empty in the repository. The release writes its tag into the copy it
# publishes (scripts/stamp-installers.sh, which replaces exactly this line), so a release candidate's own install line
# installs that candidate although releases/latest never names one.
own_release=''

# The Lima a Mac without one is offered, from Lima's own releases (github.com/lima-vm/lima). The two sums are copied from
# https://github.com/lima-vm/lima/releases/download/v<lima_version>/SHA256SUMS. To pin a later Lima, change these three
# lines and nothing else: scripts/install_mac_test.sh checks that the version is written nowhere else in this file, and
# the hosted Mac test downloads both files. A Mac that has a Lima Tego can use keeps the one it has.
lima_version=2.3.1
lima_sha256_arm64=79d2b6c357cfd1c4a93ead440d7f545c5b5e159d1c2090c4a2b418cfa4198bc1
lima_sha256_x86_64=56a2c9f6a78267d333ebd48da3e254898dc5dce81eb16757e8908404de909baf

# make_folder makes the folder $1 and any parent it lacks the way mkdir -p does, but a folder this makes is never group-
# or other-writable, whatever the login umask: Ubuntu's is 0002, so a plain mkdir -p made ~/.local and ~/.local/bin mode
# 775, and tego then withheld the sudo line it prints for the root tiers until both were chmod'ed (the check that
# decides it, internal/selfbin, stays as strict as it is). The umask used is the caller's with group and other write
# added, so a stricter one (0077) is kept. A folder that already exists is left exactly as it is, and nothing is said.
# POSIX sh: the arithmetic reads the umask's leading 0 as octal, and printf is a builtin.
make_folder() {
	(
		umask "$(printf '%04o' $(($(umask) | 022)))" || exit 1
		mkdir -p "$1"
	)
}

# session_notes prints the closing lines about this login's user service manager, for a person who just installed a tego
# that opens its own user scope (so no line tells them to open a shell in the manager first, over SSH or anywhere: tego
# run, watch and test enter the scope themselves, and start, setup and doctor say what they find). It says something
# in two cases it can see cheaply and surely, with tego's own words (internal/cli/userbus.go; a Go test holds the two
# together): this login has no user service manager, and a manager with no message bus (D-Bus) on a Debian or Ubuntu
# with apt, where the dashboard cannot start. $1 is 1 when the installed tego has the dashboard check (guide=setup, or
# an older release that lists start).
# Anything it cannot tell it leaves unsaid: systemd not the init, root, a bus address of another kind than a socket
# path, another distribution family, no apt-get. The same facts as tego reads them: XDG_RUNTIME_DIR when it is an
# absolute path, else /run/user/<uid>, is the manager's folder; its bus is <folder>/bus or the unix path
# DBUS_SESSION_BUS_ADDRESS names. TEGO_TEST_SYSROOT is the root of /run/systemd/system and /etc/os-release for the tests.
session_notes() {
	[ -d "${TEGO_TEST_SYSROOT:-}/run/systemd/system" ] || return 0
	uid=$(id -u 2>/dev/null) || return 0
	{ [ -n "$uid" ] && [ "$uid" != 0 ]; } || return 0
	case "${XDG_RUNTIME_DIR:-}" in
		/*) rundir=$XDG_RUNTIME_DIR ;;
		*) rundir="/run/user/${uid}" ;;
	esac
	if [ ! -d "$rundir" ]; then
		echo ""
		echo "this login has no user service manager (there is no ${rundir}), so Tego cannot open a user scope for a run from here; the step below says what to do."
		return 0
	fi
	[ "$1" = 1 ] || return 0
	bus="${rundir}/bus"
	case "${DBUS_SESSION_BUS_ADDRESS:-}" in
		"") ;;
		unix:path=*)
			bus=${DBUS_SESSION_BUS_ADDRESS#unix:path=}
			bus=${bus%%,*}
			;;
		*) return 0 ;;
	esac
	[ ! -S "$bus" ] || return 0
	command -v apt-get >/dev/null 2>&1 || return 0
	sed -n -e 's/^ID=//p' -e 's/^ID_LIKE=//p' "${TEGO_TEST_SYSROOT:-}/etc/os-release" 2>/dev/null | sed "s/[\"']//g" |
		grep -Eq '(^|[[:space:]])(debian|ubuntu)([[:space:]]|$)' || return 0
	echo ""
	echo "The dashboard cannot start: your user service manager has no message bus (D-Bus), and Tego's dashboard runs in it; Debian and Ubuntu cloud images leave out the package that gives it one."
	echo "  sudo apt install dbus-user-session"
	echo "then log out and log in again"
}

# is_nixos is true on NixOS: the ID of /etc/os-release (under TEGO_TEST_SYSROOT in the tests) is nixos. Only the words
# of the closing screen change there; nothing is done differently.
is_nixos() {
	sed -n -e 's/^ID=//p' "${TEGO_TEST_SYSROOT:-}/etc/os-release" 2>/dev/null | sed "s/[\"']//g" | grep -qx 'nixos'
}

# mac_setup runs instead of the Linux install on macOS. Tego needs a Linux kernel, so on a Mac it lives in a Lima
# VM: this checks the Mac, offers to download Lima when there is none it can use, to create or start the VM (whose own
# provisioning runs this script inside it), and to add a `tego` command to the Mac that runs tego in the VM. Each step
# asks first, on the terminal; with no terminal and no TEGO_YES=1 it prints the remaining commands and stops. Lima's own
# output goes to a log file, shown only when a step fails.
#
# A Lima this brings lives in ~/.local/share/tego/lima, a folder of Tego's own, and is not linked into ~/.local/bin: that
# folder comes first on the PATH, so a link there would replace a limactl the person has, or installs later, in every new
# terminal. The tego command finds it by its place instead, and uses it before any other: the Lima that made the VM is
# the one that runs it. Both keep their machines in ~/.lima.
mac_setup() {
	vm=tego
	mac_root=${TEGO_TEST_SYSROOT:-} # empty on a Mac; the tests put stand-ins under it
	tego_folder="$HOME/.local/share/tego"
	install_line="curl -fsSL ${installer_url} | sh"
	log="${workdir}/install.log"
	: >"$log"

	# Colour and animation only on a terminal, and never with NO_COLOR or TERM=dumb (clig.dev).
	# The terminal's settings, put back before the handoff and at the end: a step can leave the terminal raw (no
	# carriage return on a newline), and everything printed after it then steps down the screen like a staircase.
	restore_term() { [ -z "$term_state" ] || stty "$term_state" </dev/tty 2>/dev/null || :; }
	term_state=$({ stty -g </dev/tty; } 2>/dev/null || true)
	tty=0
	if [ -t 1 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-dumb}" != dumb ]; then
		tty=1
		green=$(printf '\033[32m') red=$(printf '\033[31m') dim=$(printf '\033[2m') bold=$(printf '\033[1m') off=$(printf '\033[0m')
	else
		green='' red='' dim='' bold='' off=''
	fi
	ok() { printf '  %s✓%s %s\n' "$green" "$off" "$1"; }
	bad() { printf '  %s✗%s %s\n' "$red" "$off" "$1"; }
	todo() { printf '  %s○%s %s\n' "$dim" "$off" "$1"; }
	note() { printf '    %s%s%s\n' "$dim" "$1" "$off"; }
	# done_ TEXT [LINES]: a step's status line and its question (LINES in all, 2 unless given) become one ✓ line. On a
	# terminal the cursor goes back up over them; elsewhere the ✓ line is added below.
	done_() {
		[ "$tty" = 1 ] && printf '\033[%dA\r\033[J' "${2:-2}"
		ok "$1"
	}

	ask() { # ask QUESTION [yes|no]: 0 yes, 1 no, 2 nobody to ask
		ask_default=${2:-yes}
		ask_choices='[Y/n]'
		[ "$ask_default" != no ] || ask_choices='[y/N]'
		if [ "${TEGO_YES:-}" = 1 ]; then
			printf '    %s %s yes\n' "$1" "$ask_choices"
			return 0
		fi
		(: </dev/tty) 2>/dev/null || return 2
		drop_typed
		printf '    %s %s ' "$1" "$ask_choices" >/dev/tty
		read -r answer </dev/tty || return 1
		case "$answer" in "") [ "$ask_default" = yes ] ;; [Yy]*) return 0 ;; *) return 1 ;; esac
	}
	# SemVer precedence: core numbers, then prerelease identifiers (numeric before text).
	# Compare numeric strings by length to avoid integer limits; build metadata has no precedence.
	compare_versions() {
		LC_ALL=C awk -v left="$1" -v right="$2" '
function number(a, b) {
    sub(/^0+/, "", a); sub(/^0+/, "", b)
    if (length(a) != length(b)) return length(a) > length(b) ? 1 : -1
    return ("x" a) == ("x" b) ? 0 : (("x" a) > ("x" b) ? 1 : -1)
}
function compare(a, b, ac, bc, ap, bp, an, bn, i, c, ai, bi) {
    sub(/^v/, "", a); sub(/^v/, "", b)
    sub(/\+.*/, "", a); sub(/\+.*/, "", b)
    if (a !~ /^[0-9]+[.][0-9]+[.][0-9]+(-[0-9A-Za-z.-]+)?$/ ||
        b !~ /^[0-9]+[.][0-9]+[.][0-9]+(-[0-9A-Za-z.-]+)?$/) exit 1
    i=index(a, "-"); if (i) { ap=substr(a, i+1); a=substr(a, 1, i-1) }
    i=index(b, "-"); if (i) { bp=substr(b, i+1); b=substr(b, 1, i-1) }
    split(a, ac, /[.]/); split(b, bc, /[.]/)
    for (i=1; i<=3; i++) { c=number(ac[i], bc[i]); if (c) return c }
    if (ap == "" || bp == "") return ap == bp ? 0 : (ap == "" ? 1 : -1)
    an=split(ap, ac, /[.]/); bn=split(bp, bc, /[.]/)
    for (i=1; i<=an && i<=bn; i++) {
        if (ac[i] == "" || bc[i] == "") exit 1
        ai=ac[i] ~ /^[0-9]+$/; bi=bc[i] ~ /^[0-9]+$/
        if (ai && bi) c=number(ac[i], bc[i])
        else if (ai != bi) c=ai ? -1 : 1
        else c=("x" ac[i]) == ("x" bc[i]) ? 0 : (("x" ac[i]) > ("x" bc[i]) ? 1 : -1)
        if (c) return c
    }
    return an == bn ? 0 : (an > bn ? 1 : -1)
}
BEGIN { print compare(left, right) }'
	}
	stop() { # stop CODE LINE...: what is left to type, then exit
		code=$1
		shift
		echo ""
		[ "$#" -eq 0 ] || echo "  To finish, run:"
		for line in "$@"; do printf '      %s%s%s\n' "$bold" "$line" "$off"; done
		echo ""
		echo "  Then run this installer again: ${install_line}"
		exit "$code"
	}
	# arriving FILE MB [WORDS]: from now on the fish also says how much of FILE is there, of about MB megabytes, and how
	# long the rest takes; once FILE, seen before, is gone (it got its final name) it says WORDS. arriving with no FILE
	# ends that. The fish runs in a process of its own, so it reads this from a file.
	arriving() {
		printf '%s\n%s\n%s\n' "${1:-}" "${2:-0}" "${3:-}" >"${workdir}/arriving.new" &&
			mv -f "${workdir}/arriving.new" "${workdir}/arriving"
	}
	# arrival_words sets words to what arriving's file says now; the fish calls it, with its timer in t.
	arrival_words() {
		words=''
		{ read -r ar_file && read -r ar_total && read -r ar_after; } 2>/dev/null <"${workdir}/arriving" || return 0
		[ -n "$ar_file" ] || return 0
		ar_have=$(file_size "$ar_file")
		if [ -z "$ar_have" ]; then
			[ -z "$ar_first" ] || words=$ar_after
			return 0
		fi
		ar_have=$((ar_have / 1048576))
		[ "$ar_have" -le "$ar_total" ] || ar_have=$ar_total
		[ -n "$ar_first" ] || ar_first=$ar_have ar_since=$t
		words="${ar_have} of ${ar_total} MB"
		# What was there at the first look (a download taken up again) says nothing about the speed.
		ar_got=$((ar_have - ar_first)) ar_time=$((t - ar_since))
		if [ "$ar_got" -ge 5 ] && [ "$ar_time" -ge 5 ]; then
			words="${words}, $(((ar_total - ar_have) * ar_time / ar_got / 60 + 1)) min left"
		fi
	}
	# fish_start: on a terminal a fish swims with a timer until fish_stop, so no wait looks frozen. A second
	# fish_start keeps the running fish and its timer. The fish ends with this shell if nothing stops it. The line fits
	# 80 columns: a longer one would wrap, and leave its first half behind at every step.
	fish_start() {
		[ "$tty" = 1 ] && [ -z "${fish_pid:-}" ] || return 0
		(
			start=$(date +%s) pos=0 dir=1 width=26 frame=0 words='' ar_first=''
			while kill -0 $$ 2>/dev/null; do
				if [ "$dir" = 1 ]; then fish='><(((º>'; else fish='<º)))><'; fi
				t=$(($(date +%s) - start))
				[ $((frame % 10)) != 0 ] || arrival_words
				frame=$((frame + 1))
				printf '\r       %*s%s%*s %s%d:%02d %s%s\033[K' "$pos" '' "$fish" $((width - pos)) '' "$dim" $((t / 60)) $((t % 60)) "$words" "$off"
				pos=$((pos + dir))
				if [ "$pos" -ge "$width" ] || [ "$pos" -le 0 ]; then dir=$((0 - dir)); fi
				sleep 0.15
			done
		) &
		fish_pid=$!
	}
	# keep_awake PID: a Mac left alone falls asleep in the middle of a download; not while PID runs.
	keep_awake() {
		awake_pid=""
		if command -v caffeinate >/dev/null 2>&1; then
			caffeinate -i -w "$1" >/dev/null 2>&1 &
			awake_pid=$!
		fi
	}
	# quietly CMD...: runs CMD with its output in the log, with the fish. On failure it shows the log's last lines
	# and where the whole log is. With apart=1, CMD gets a process group of its own (what set -m gives a job), which a
	# Ctrl-C and a closed window do not reach: limactl listens for both, even when it was started with them ignored.
	apart=0
	quietly() {
		[ "$apart" = 0 ] || set -m 2>/dev/null
		"$@" >>"$log" 2>&1 </dev/null &
		pid=$!
		[ "$apart" = 0 ] || set +m 2>/dev/null
		keep_awake "$pid"
		fish_start
		if wait "$pid"; then fish_stop; return 0; fi
		fish_stop
		echo ""
		# The log holds what the VM's programs printed too, so it is shown without control characters.
		tail -n 5 "$log" | LC_ALL=C tr -d '\000-\011\013-\037\177' | sed 's/^/      /'
		note "The full log is in $log"
		return 1
	}

	echo ""
	echo "  Tego needs Linux. On a Mac, it runs in a small Linux VM."
	echo ""
	macos=$(sw_vers -productVersion 2>/dev/null || echo 0)
	major=${macos%%.*}
	minor=${macos#*.}
	minor=${minor%%.*}
	[ "$minor" = "$macos" ] && minor=0
	if [ "$major" -gt 13 ] 2>/dev/null || { [ "$major" -eq 13 ] && [ "$minor" -ge 5 ]; } 2>/dev/null; then
		ok "macOS ${macos}"
	else
		bad "macOS ${macos}. Tego's VM needs macOS 13.5 or later."
		exit 3
	fi
	free_gb=$(($(df -k "$HOME" | awk 'NR==2 {print $4}') / 1048576))
	if [ "$free_gb" -ge 5 ]; then
		ok "${free_gb} GB free"
	else
		bad "${free_gb} GB free. The VM needs about 5 GB. Free some space and run this again."
		exit 8
	fi

	# find_lima sets limactl to the Lima this Mac's Tego uses, or returns 1: Tego's own copy, then the one on the PATH, then
	# the places people install it in (a PATH may lack them). The tego command below has the same function, line for line
	# (install_mac_test.sh compares the two), so both always mean the same Lima.
	lima_places="${mac_root}/opt/homebrew/bin ${mac_root}/usr/local/bin"
	# find_lima begins
	find_lima() {
		limactl=""
		for fl_dir in "$HOME/.local/share/tego/lima/bin" "" "$HOME/.local/bin" $lima_places; do
			if [ -n "$fl_dir" ]; then fl=$fl_dir/limactl; else fl=$(command -v limactl 2>/dev/null) || continue; fi
			if [ -f "$fl" ] && [ -x "$fl" ]; then
				limactl=$fl
				# lima_word is what a person types for it: its name when their terminal finds this one, else its place.
				lima_word=$fl
				case "$fl" in *[!A-Za-z0-9_./-]*) lima_word="\"$fl\"" ;; esac
				[ "$(command -v limactl 2>/dev/null)" != "$fl" ] || lima_word=limactl
				return 0
			fi
		done
		return 1
	}
	# find_lima ends
	lima_release() { "$1" --version 2>/dev/null | awk '{print $NF}'; }

	# lima_yourself: the ways to Lima that need nothing of this installer.
	lima_yourself() {
		note "To bring Lima yourself (2.0 or later): https://lima-vm.io/docs/installation/"
		if command -v brew >/dev/null 2>&1; then
			if [ "$arch" = arm64 ] && [ "$major" -ge 15 ]; then
				note "Homebrew is on this Mac: brew ${1} lima"
			else
				note "Homebrew has Lima ready-made only for Apple chips on macOS 15 or later."
			fi
		fi
		note "The installer again: $install_line"
	}
	# lima_failed CODE VERB LINE...: Lima could not be brought: what happened, the ways out, and nothing left behind.
	lima_failed() {
		lf_code=$1 lf_verb=$2
		shift 2
		fish_stop
		[ -z "$stage" ] || rm -rf "$stage"
		stage=""
		echo ""
		bad "$1"
		shift
		for line in "$@"; do note "$line"; done
		lima_yourself "$lf_verb"
		exit "$lf_code"
	}
	# bring_lima VERB: downloads the pinned Lima, checks it, tries it, and only then puts it in Tego's folder.
	bring_lima() {
		if { [ -e "$tego_folder/lima" ] || [ -L "$tego_folder/lima" ]; } && [ ! -f "$tego_folder/lima/$tego_note_name" ]; then
			lima_failed 8 "$1" "There is something in $tego_folder/lima that this installer did not put there. It was not touched." \
				"Move it away yourself, then run this installer again."
		fi
		case "$arch" in
			arm64) lima_chip=arm64 lima_sha256=$lima_sha256_arm64 ;;
			*) lima_chip=x86_64 lima_sha256=$lima_sha256_x86_64 ;;
		esac
		lima_file="lima-${lima_version}-Darwin-${lima_chip}.tar.gz"
		lima_url="https://github.com/lima-vm/lima/releases/download/v${lima_version}/${lima_file}"
		stage="${workdir}/lima"
		mkdir "$stage"
		keep_awake $$
		lima_awake=$awake_pid
		arriving "$stage/$lima_file" 50
		fish_start
		# On a slow connection 50 MB take longer than the small files max_time is meant for.
		got=$(max_time=${TEGO_MAX_TIME:-1800} && fetch "$lima_url" "$stage/$lima_file" "Lima")
		case "$got" in
			0:*) ;;
			23:*) lima_failed 8 "$1" "Lima could not be saved in ${workdir}: is the disk full?" ;;
			*) lima_failed 6 "$1" "Lima could not be downloaded from $(host_name "$lima_url")$(via): $(fail_words "$got")." "Nothing was changed. Check the connection and try again." ;;
		esac
		[ "$(sha256_of "$stage/$lima_file")" = "$lima_sha256" ] ||
			lima_failed 7 "$1" "The downloaded Lima is not the file Lima published (its SHA-256 is wrong), so it was not used." \
				"Nothing was changed. A network login page or a proxy is the usual cause."
		mkdir "$stage/lima"
		tar -xzf "$stage/$lima_file" -C "$stage/lima" >>"$log" 2>&1 ||
			lima_failed 8 "$1" "Lima could not be unpacked in ${workdir}: is the disk full?"
		[ "$(lima_release "$stage/lima/bin/limactl")" = "$lima_version" ] ||
			lima_failed 2 "$1" "Lima ${lima_version} does not run on this Mac (macOS ${macos}), so it was not kept."
		echo "Lima ${lima_version}, downloaded by Tego's installer. tego uninstall offers to remove this folder." >"$stage/lima/$tego_note_name"
		if ! make_folder "$tego_folder" || ! rm -rf "$tego_folder/lima" || ! mv "$stage/lima" "$tego_folder/lima"; then
			lima_failed 8 "$1" "Lima could not be put in $tego_folder: is the disk full, or the folder not yours?"
		fi
		rm -rf "$stage"
		stage=""
		arriving
		fish_stop
		end_awake
	}

	# A Terminal set to run in Intel mode (Rosetta) calls an Apple chip x86_64.
	[ "$(sysctl -n sysctl.proc_translated 2>/dev/null)" != 1 ] || arch=arm64
	lima=""
	if find_lima; then lima=$(lima_release "$limactl"); fi
	if [ -z "$lima" ] || [ "${lima%%.*}" -lt 2 ] 2>/dev/null; then
		verb=install lines=2
		if [ -z "$lima" ]; then
			bad "Lima isn't installed. Tego uses this free program to run its Linux VM."
		else
			bad "Lima ${lima} is too old. Tego needs 2.0 or later."
			note "It stays as it is, and so does your limactl command. Tego would keep a copy of its own beside it."
			verb=upgrade lines=3
		fi
		ask "Download Lima ${lima_version} (about 50 MB, from its GitHub releases)?" && rc=0 || rc=$?
		case $rc in
			0) bring_lima "$verb" ;;
			2)
				note "Nobody can be asked here. TEGO_YES=1 answers yes for you, and then nothing is asked."
				install_line="curl -fsSL ${installer_url} | TEGO_YES=1 sh"
				stop 2
				;;
			*)
				note "Tego needs Lima on a Mac. Nothing was changed."
				lima_yourself "$verb"
				exit 2
				;;
		esac
		find_lima
		done_ "Lima ${lima_version} (Tego's own copy, in ~/.local/share/tego/lima)" "$lines"
	else
		ok "Lima ${lima}"
	fi

	verify_guest_install() {
		grep -qxF '# tego-mac-provisioning: 1' "$archive_path" ||
			die "v0.2.0 is the first release to support a pinned Mac install; unset TEGO_VERSION to install the latest" 7
		# The VM executes install.sh: verify that asset too, then give the guest its digest.
		download "${base_url}/${tag}/install.sh" "${workdir}/install.sh" "the installer"
		[ "$verify" != gh ] || attested "${workdir}/install.sh" install.sh
		installer_sha256=$(awk '$2=="install.sh" {print $1}' "$checksums_path")
		[ -n "$installer_sha256" ] && [ "$installer_sha256" = "$(sha256_of "${workdir}/install.sh")" ] ||
			die "checksum mismatch or missing entry for install.sh; not installing Tego" 7
		# Cosign authenticated the whole checksums file. gh attests assets instead:
		# authenticate the guest binaries and their entries before carrying this file's digest.
		if [ "$verify" = gh ]; then
			for guest_asset in "tego_${version_no_v}_linux_${arch}" "tego-control_${version_no_v}_linux_${arch}"; do
				guest_path="${workdir}/${guest_asset}"
				download "${base_url}/${tag}/${guest_asset}" "$guest_path" "the guest Linux binary"
				attested "$guest_path" "$guest_asset"
				guest_expected=$(awk -v f="$guest_asset" '$2==f {print $1}' "$checksums_path")
				[ -n "$guest_expected" ] && [ "$guest_expected" = "$(sha256_of "$guest_path")" ] ||
					die "checksum mismatch or missing entry for ${guest_asset}; not installing Tego" 7
			done
		fi
		checksums_sha256=$(sha256_of "$checksums_path")
	}

	vm_state() { "$limactl" list --format '{{.Status}}' "$vm" 2>/dev/null || :; }
	# image_arriving YAML: the fish says how much of the VM's Linux image, which YAML names, is there. While it arrives Lima
	# keeps it as data.part in a folder of its cache named by the SHA-256 of the address. A Lima that keeps it elsewhere (2.2
	# and older) leaves the fish with its timer alone.
	image_arriving() {
		sed -n "s/^.*location: \"\(.*-${arch}\.img\)\".*/\1/p" "$1" 2>/dev/null | head -n 1 | tr -d '\n' >"${workdir}/image-address"
		[ -s "${workdir}/image-address" ] || return 0
		arriving "$HOME/Library/Caches/lima/download/by-url-sha256/$(sha256_of "${workdir}/image-address")/data.part" 600 "starting Linux"
	}
	# image_missing: the VM's folder is there without a disk or an image: setting it up was stopped before the image was.
	image_missing() {
		vm_folder=$("$limactl" list --format '{{.Dir}}' "$vm" 2>/dev/null) || return 1
		[ -f "$vm_folder/lima.yaml" ] || return 1
		for im_file in disk image diffdisk basedisk; do
			[ ! -e "$vm_folder/$im_file" ] || return 1
		done
	}
	# being_started: Lima is starting the VM for somebody else. start_vm runs Lima apart, so after a Ctrl-C the installer
	# is gone and the download goes on; a second start beside it would fail.
	being_started() { pgrep -u "$(id -u)" -f "^(/.*/)?limactl start (.* )?(--name=)?${vm}( |\$)" >/dev/null 2>&1; }
	# new_vm_memory: vm_gb is the GiB a new VM gets, the smaller of 8 and half of this Mac's memory, and it is said. It is
	# empty when the Mac does not say how much it has, and then the template's value holds. A VM that is there keeps its size.
	new_vm_memory() {
		vm_gb=""
		mem_bytes=$(sysctl -n hw.memsize 2>/dev/null) || return 0
		case "$mem_bytes" in "" | *[!0-9]*) return 0 ;; esac
		mac_gb=$((mem_bytes / 1073741824))
		[ "$mac_gb" -ge 2 ] || return 0
		vm_gb=$((mac_gb / 2))
		[ "$vm_gb" -le 8 ] || vm_gb=8
		note "Tego's Linux gets ${vm_gb} GB of this Mac's ${mac_gb} GB of memory."
	}
	# start_vm ARG...: limactl start ARG..., with what to do when its image cannot be had, or when Ctrl-C ends the installer.
	start_vm() {
		trap 'cleanup; echo "  Tego'\''s VM is still being set up in the background. Run this installer again: it waits for it." >&2; exit 130' INT
		apart=1
		quietly "$limactl" start --tty=false "$@" || {
			if grep -q 'failed to download .*cloud-images[.]ubuntu[.]com/' "$log"; then
				# Lima keeps a newly created instance even when its image download fails.
				# Leave deletion explicit so the person can inspect it and its diagnostic log.
				note "First remove the incomplete VM: ${lima_word} delete ${vm}"
				if grep -q 'failed to download .*cloud-images[.]ubuntu[.]com/.*unexpected HTTP status Not Found' "$log"; then
					note "The pinned VM image is no longer available. Update the installer and try again:"
					note "$install_line"
				else
					note "The VM image download failed. Check the connection and run this installer again."
				fi
			fi
			exit 8
		}
		apart=0
		trap 'cleanup; exit 130' INT
	}
	if being_started; then
		todo "Tego's VM is still being set up or started by an earlier command. Waiting for it."
		image_arriving "${LIMA_HOME:-$HOME/.lima}/$vm/lima.yaml"
		fish_start
		while being_started; do sleep 1; done
		fish_stop
	fi
	state=$(vm_state)
	case "$state" in
		Running) ok "Tego's VM is running" ;;
		"")
			todo "Tego's VM isn't set up yet: about 5 minutes and a 600 MB download, the first time."
			ask "Set it up now?" && rc=0 || rc=$?
			[ "$rc" = 0 ] || stop 0
			new_vm_memory
			# One fish and one timer from here until the VM is ready: checking the release is silent too.
			fish_start
			prepare_release
			verify_guest_install
			image_arriving "$archive_path"
			start_vm --name="$vm" --mount-none ${vm_gb:+"--memory=$vm_gb"} --param="tego_version=$tag" \
				--param="installer_sha256=$installer_sha256" --param="checksums_sha256=$checksums_sha256" \
				--param="release_base=$base_url" "$archive_path"
			done_ "Tego's VM is ready"
			;;
		*)
			# Stopped, or Broken after a Mac that went down with the VM running: limactl start clears what that left.
			if image_missing; then
				todo "Tego's VM is not finished: the rest of its 600 MB download is missing."
				ask "Go on with it?" && rc=0 || rc=$?
				[ "$rc" = 0 ] || stop 0
				image_arriving "$vm_folder/lima.yaml"
				start_vm "$vm"
				done_ "Tego's VM is ready"
			else
				todo "Tego's VM is stopped"
				ask "Start it?" && rc=0 || rc=$?
				[ "$rc" = 0 ] || stop 0 "${lima_word} start ${vm}"
				# limactl stops waiting after 10 minutes, also for a VM that is up by then: its state decides.
				quietly "$limactl" start "$vm" || [ "$(vm_state)" = Running ] || exit 8
				done_ "Tego's VM is running"
			fi
			;;
	esac

	# The tego command on the Mac: it runs tego in the VM, from the VM's home folder, in the user's cgroup, which
	# a limactl shell login is outside of. It lives in ~/.local/bin, a folder of the user's own, not one another tool
	# manages; a shell that started before the PATH line below was added does not find it until it starts again.
	bin="$HOME/.local/bin"
	shim="$bin/tego"
	reopen=0
	# A tego command this installer wrote before is rewritten without asking, so an update reaches it. Anything else of that
	# name (a program that only speaks of Tego's installer, a folder, a link, even one to nowhere) is somebody's, and is
	# never written over or through. Ours says so in its own second line, as every installer has written it.
	had=0 foreign=0
	if [ -f "$shim" ] && [ ! -L "$shim" ] &&
		sed -n 2p "$shim" 2>/dev/null | grep -q "^# tego on a Mac, written by Tego's installer"; then
		had=1
	elif [ -e "$shim" ] || [ -L "$shim" ]; then
		foreign=1
	fi
	# The start-up line that puts ~/.local/bin on the PATH of later shells, for a shell that does not find it there.
	# pl_add: it is needed and this installer writes it. pl_hand: it is needed and the person adds it.
	pl_add=0 pl_hand=0 path_has_bin=0
	case ":${PATH}:" in *":$bin:"*) path_has_bin=1 ;; esac
	if [ "$path_has_bin" = 0 ]; then
		path_line_place mac
		if ! path_line_there; then
			if path_line_writable; then pl_add=1; else pl_hand=1; fi
		fi
	fi
	{
		if [ "$foreign" = 1 ]; then
			rc=1
		elif [ "$had" = 1 ]; then
			rc=0
		else
			todo "The tego command isn't in your terminal yet"
			# What a yes changes is named before it is changed.
			if [ "$pl_add" = 0 ]; then
				note "Writes ~/.local/bin/tego."
			elif [ -e "$pl_file" ]; then
				note "Writes ~/.local/bin/tego and one line in ${pl_show} (a backup is kept)."
			else
				note "Writes ~/.local/bin/tego and one line in ${pl_show} (a new file)."
			fi
			ask "Add it?" && rc=0 || rc=$?
		fi
		if [ "$rc" = 0 ]; then
			make_folder "$bin"
			# The command is written whole beside the old one and then takes its name: a tego that is running goes on in the
			# old text, and a write that fails leaves the old command as it is.
			shim_new=$(mktemp "$bin/.tego.XXXXXX" 2>/dev/null) || shim_new=""
			shim_written=0
			if [ -n "$shim_new" ] &&
				cat >"$shim_new" <<EOF
#!/bin/sh
# tego on a Mac, written by Tego's installer: runs tego inside Tego's Linux VM (the Lima instance "${vm}").
# "tego shell" opens a shell in the VM, in the project tego setup set up last. "tego copy" brings a project of the VM to
# this Mac. "tego uninstall" removes Tego from the Mac.
vm=${vm}
install_line='${install_line}'
lima_places='${lima_places}'
# The Mac's own stat, by its place: a GNU stat first on the PATH (Homebrew's coreutils) takes other options.
mac_stat='${mac_root}/usr/bin/stat'
mac_osascript='${mac_root}/usr/bin/osascript'
EOF
			then
				if cat >>"$shim_new" <<'EOF'
# find_lima sets limactl to the Lima that runs Tego's VM, or returns 1: Tego's own copy, then the one on the PATH, then the
# places people install it in. Tego's installer has the same function.
# find_lima begins
find_lima() {
	limactl=""
	for fl_dir in "$HOME/.local/share/tego/lima/bin" "" "$HOME/.local/bin" $lima_places; do
		if [ -n "$fl_dir" ]; then fl=$fl_dir/limactl; else fl=$(command -v limactl 2>/dev/null) || continue; fi
		if [ -f "$fl" ] && [ -x "$fl" ]; then
			limactl=$fl
			# lima_word is what a person types for it: its name when their terminal finds this one, else its place.
			lima_word=$fl
			case "$fl" in *[!A-Za-z0-9_./-]*) lima_word="\"$fl\"" ;; esac
			[ "$(command -v limactl 2>/dev/null)" != "$fl" ] || lima_word=limactl
			return 0
		fi
	done
	return 1
}
# find_lima ends
# drop_typed: throws away what waits on the terminal, so that a key typed before a question is on the screen does not
# answer it. Tego's installer has the same function.
# drop_typed begins
drop_typed() {
	command -v stty >/dev/null 2>&1 || return 0
	(
		trap '' INT QUIT TERM TSTP
		stty -icanon min 0 time 0 </dev/tty || exit 0
		cat </dev/tty >/dev/null
		stty icanon min 1 time 0 </dev/tty
	) 2>/dev/null || :
}
# drop_typed ends
# What comes from the VM is shown without control characters (C0, DEL, and C1 as UTF-8 writes them).
vm_shown() {
	LC_ALL=C tr -d '\000-\011\013-\037\177' | LC_ALL=C sed "s/$(printf '\302')[$(printf '\200')-$(printf '\237')]//g"
}
lima_home=${LIMA_HOME:-$HOME/.lima}
# slow_watch before a question to Lima or the VM, slow_done after its answer: about five seconds without one, and a line
# says that Tego waits. No time limit and no second try. The watcher says nothing once this command is gone (a Ctrl-C).
slow_watch() {
	(
		stop=0
		trap 'stop=1' TERM
		sleep 5 >/dev/null 2>&1 &
		nap=$!
		[ "$stop" = 1 ] || wait "$nap" 2>/dev/null || :
		[ "$stop" = 1 ] || ! kill -0 "$$" 2>/dev/null || echo "tego: still waiting for Tego's VM. Ctrl-C leaves it." >&2
		kill "$nap" 2>/dev/null || :
	) </dev/null >/dev/null &
	slow_pid=$!
}
slow_done() {
	kill "$slow_pid" 2>/dev/null
	wait "$slow_pid" 2>/dev/null || :
}
# tego uninstall runs here on the Mac, before the VM is asked: the Mac's side (this command, the PATH line the installer
# added, the dashboard's tunnel) goes after one question; Tego inside the VM is removed with it, and the VM itself, which
# holds your records and contracts, only after a second question whose answer is no unless you say yes.
if [ "${1:-}" = uninstall ]; then
	shift
	assume_yes=0 stop_agents=0 delete_records=0
	for arg in "$@"; do
		case "$arg" in
			--yes|-yes) assume_yes=1 ;;
			--stop-agents|-stop-agents) stop_agents=1 ;;
			--delete-records|-delete-records) delete_records=1 ;;
			*) echo "usage: tego uninstall [--yes] [--stop-agents] [--delete-records]" >&2; exit 2 ;;
		esac
	done
	bin="$HOME/.local/bin"
	path_line='export PATH="$HOME/.local/bin:$PATH" # added by the Tego installer'
	fish_line='fish_add_path "$HOME/.local/bin" # added by the Tego installer'
	fish_file="${XDG_CONFIG_HOME:-$HOME/.config}/fish/conf.d/tego.fish"
	# lost_vm: the VM's files are on this Mac and no Lima is, so nothing here can start or delete it. silent_vm: the files
	# are here and Lima gives no answer for them, so what the VM is cannot be said and it stays.
	vm_state="" vm_dir="" lost_vm=0 silent_vm=0
	if find_lima; then
		slow_watch
		vm_state=$("$limactl" list --format '{{.Status}}' "$vm" 2>/dev/null) || vm_state=""
		slow_done
		[ -n "$vm_state" ] || [ ! -d "$lima_home/$vm" ] || silent_vm=1
	elif [ -d "$lima_home/$vm" ]; then
		lost_vm=1
	fi
	# The Lima that Tego's installer brought, by the note it left in that folder. No other Lima is ever removed.
	own_lima="$HOME/.local/share/tego/lima"
	[ -f "$own_lima/.tego-created" ] && [ ! -L "$own_lima" ] || own_lima=""
	[ -z "$vm_state" ] || vm_dir=$("$limactl" list --format '{{.Dir}}' "$vm" 2>/dev/null) || vm_dir=""
	# The VM is Tego's only when the instance's own template says so: this installer creates it from the release's Lima
	# template, which carries the marker. Without it the VM is named, never deleted.
	vm_is_tego=0
	[ -z "$vm_dir" ] || ! grep -qxF '# tego-mac-provisioning: 1' "$vm_dir/lima.yaml" 2>/dev/null || vm_is_tego=1
	uninstall_ask() { # QUESTION CHOICES: 0 yes, 1 no or nobody to ask
		(: </dev/tty) 2>/dev/null || return 1
		drop_typed
		printf '  ? %s %s ' "$1" "$2" >/dev/tty
		read -r answer </dev/tty || return 1
		case "$answer" in
			"") [ "$2" = '[Y/n]' ] ;;
			[Yy]*) return 0 ;;
			*) return 1 ;;
		esac
	}
	# FILE LINE KIND: removes that one exact line and the blank line the installer put before it, after a backup beside the
	# file; a fish file of Tego's own that holds nothing else afterwards goes too.
	remove_line() {
		rl_file=$1 rl_line=$2
		[ -f "$rl_file" ] && grep -qFx -- "$rl_line" "$rl_file" 2>/dev/null || return 0
		rl_backup="$rl_file.tego-backup" rl_n=0
		while [ -e "$rl_backup" ]; do rl_n=$((rl_n + 1)); rl_backup="$rl_file.tego-backup-$rl_n"; done
		cp -p "$rl_file" "$rl_backup" || { echo "tego: could not write a backup of $rl_file; it is unchanged" >&2; return 1; }
		rl_tmp=$(mktemp "${TMPDIR:-/tmp}/tego-rc.XXXXXX") || return 1
		# What the installer added is the line and the blank line before it: both go, the blank only while it is still
		# directly before the line. Every other byte stays, and the file is written in place, so its mode stays.
		awk -v l="$rl_line" '
			held { if ($0 == l) { held = 0; next } print ""; held = 0 }
			$0 == "" { held = 1; next }
			$0 == l { next }
			{ print }
			END { if (held) print "" }' "$rl_file" >"$rl_tmp" || {
			# a partial result must never replace the file (a full disk): stop here, the file is as it was
			rm -f "$rl_tmp"
			echo "tego: could not rewrite $rl_file; it is unchanged (a copy of it is in $rl_backup)" >&2
			return 1
		}
		if [ "${3:-}" = fish ] && [ -z "$(tr -d ' \t\r\n' <"$rl_tmp")" ]; then
			rm -f "$rl_file"
		elif ! cat "$rl_tmp" >"$rl_file"; then
			cat "$rl_backup" >"$rl_file" 2>/dev/null || :
			rm -f "$rl_tmp"
			echo "tego: could not rewrite $rl_file; its first copy is $rl_backup" >&2
			return 1
		fi
		rm -f "$rl_tmp"
	}
	others=0
	for entry in "$bin"/* "$bin"/.[!.]*; do
		{ [ -e "$entry" ] || [ -L "$entry" ]; } || continue
		# A name that begins with .tego is this command's own, left by a write that was cut short.
		case "${entry##*/}" in tego | .tego*) ;; *) others=$((others + 1)) ;; esac
	done
	has_line=""
	for f in "$HOME/.zshrc" "$HOME/.bash_profile" "$HOME/.bash_login" "$HOME/.profile"; do
		if [ -f "$f" ] && grep -qFx -- "$path_line" "$f" 2>/dev/null; then has_line="$has_line $f"; fi
	done
	if [ -f "$fish_file" ] && grep -qFx -- "$fish_line" "$fish_file" 2>/dev/null; then has_line="$has_line $fish_file"; fi
	echo ""
	echo "  Remove Tego from this Mac"
	echo ""
	echo "  Tego will remove"
	echo "    - the tego command ($bin/tego)"
	[ -z "$has_line" ] || [ "$others" -gt 0 ] || echo "    - the PATH line the installer added (only that line; a backup is kept beside the file):$has_line"
	[ -z "$vm_state" ] || echo "    - Tego inside its VM: the dashboard and its units, the program and the lines it added (your projects, records and contracts stay)"
	[ -z "$vm_state" ] || echo "    - the dashboard's tunnel to the VM"
	if [ -n "$vm_state" ]; then
		echo ""
		if [ "$vm_is_tego" = 1 ]; then
			echo "  Your projects (~/projects), records and contracts live in the VM \"$vm\" and stay unless you say so:"
			echo "    - delete the VM \"$vm\" and everything in it, including your projects, records and contracts (cannot be undone; frees about 5 GB)"
		else
			echo "  The Lima instance \"$vm\" is not marked as made by Tego's installer, so it is left alone. To delete it yourself: $lima_word delete -f $vm"
		fi
	fi
	if [ "$lost_vm" = 1 ]; then
		echo ""
		echo "  Lima, which runs the VM \"$vm\", is not on this Mac any more, so the VM stays as it is, in $lima_home/$vm."
	fi
	if [ "$silent_vm" = 1 ]; then
		echo ""
		echo "  Lima did not answer for the VM \"$vm\", so the VM stays as it is, in $lima_home/$vm."
	fi
	if [ -n "$own_lima" ]; then
		echo ""
		echo "  Tego's own copy of Lima ($own_lima) can go too when no Lima machine is left on this Mac."
	fi
	if [ -n "$has_line" ] && [ "$others" -gt 0 ]; then
		echo ""
		echo "  Left the PATH line: $bin still holds $others other file(s) that may need it."
	fi
	echo ""
	if [ "$assume_yes" != 1 ]; then
		if ! (: </dev/tty) 2>/dev/null; then
			echo "tego uninstall asks before it removes anything, so it runs in a terminal; for a script: tego uninstall --yes (the VM, with your projects, records and contracts, stays unless you add --delete-records)" >&2
			exit 2
		fi
		uninstall_ask 'Remove what is listed under "Tego will remove"?' '[Y/n]' || { echo "  Nothing was changed."; exit 0; }
	fi
	with_vm=0
	if [ "$vm_is_tego" = 1 ]; then
		# Before the question about deleting the VM, which is where the work is. Nothing has been removed yet.
		if [ "$delete_records" != 1 ] && [ "$assume_yes" != 1 ]; then
			if [ "$vm_state" != Running ]; then # it cannot be asked
				echo "  If the VM holds work you want, tego copy brings a project to this Mac first (Ctrl-C now, and nothing is removed)."
			else
				slow_watch
				holds=0
				"$limactl" shell --workdir / "$vm" sh -c 'for f in "$HOME/projects"/*; do [ ! -d "$f" ] || exit 0; done; exit 1' >/dev/null 2>&1 && holds=1
				slow_done
				[ "$holds" = 0 ] || echo "  tego copy <name> brings a project to this Mac first (Ctrl-C now, and nothing is removed)."
			fi
		fi
		if [ "$delete_records" = 1 ]; then
			with_vm=1
		elif [ "$assume_yes" != 1 ] && uninstall_ask "Also delete the VM? The projects in it, with your agents' work, go too, and so do your records and contracts. This cannot be undone." '[y/N]'; then
			with_vm=1
		else
			echo "  Kept: the VM \"$vm\", with your projects, records and contracts. Add --delete-records to delete it."
		fi
	fi
	failed=0
	if [ "$lost_vm" = 1 ] && [ "$delete_records" = 1 ]; then
		echo "  ✗ Nothing was removed: deleting the VM needs Lima, which is not on this Mac any more. Bring it back with the installer, then run tego uninstall --delete-records again:" >&2
		echo "    $install_line" >&2
		exit 125
	fi
	if [ "$silent_vm" = 1 ] && [ "$delete_records" = 1 ]; then
		echo "  ✗ Nothing was removed: Lima did not answer for the VM, so it cannot be deleted. Look at it, then run tego uninstall --delete-records again:" >&2
		echo "    $lima_word list" >&2
		exit 125
	fi
	# Tego inside the VM first (its own question is answered here), while the VM still runs: not needed when the VM is deleted.
	if [ -n "$vm_state" ] && [ "$with_vm" != 1 ]; then
		if [ "$vm_state" != Running ]; then
			echo "  Starting Tego's VM to remove Tego inside it..."
			# As for the commands below, its state decides: limactl stops waiting also for a VM that is up by then.
			"$limactl" start "$vm" >/dev/null 2>&1 ||
				[ "$("$limactl" list --format '{{.Status}}' "$vm" 2>/dev/null)" = Running ] || vm_state=unreachable
		fi
		if [ "$vm_state" != unreachable ]; then
			guest_flags="--yes"
			[ "$stop_agents" != 1 ] || guest_flags="--yes --stop-agents"
			# shellcheck disable=SC2086 # the two flags are fixed words above
			if "$limactl" shell --workdir / "$vm" sh -c 'cd "$HOME" && if test -x "$HOME/.local/bin/tego"; then export PATH="$HOME/.local/bin:$PATH" && exec systemd-run --user --scope --quiet "$(command -v tego)" uninstall "$@"; fi' tego $guest_flags; then
				echo "  ✓ Removed Tego inside the VM"
			else
				echo "  ✗ Tego inside the VM was not removed completely; run: $lima_word shell $vm, then tego uninstall" >&2
				failed=1
			fi
		else
			echo "  ✗ The VM did not start, so Tego inside it was not removed: $lima_word start $vm" >&2
			failed=1
		fi
	fi
	# The dashboard's tunnel: the SSH master this command started, ended by its own control socket.
	if [ -n "$vm_dir" ]; then
		for sock in "$vm_dir"/tego-dashboard.sock "$vm_dir"/tego-dashboard-*.sock; do
			[ -S "$sock" ] || [ -f "$sock" ] || continue
			# Called closed only when it is: the end was taken, or nothing answers on the socket any more.
			if ssh -F "$vm_dir/ssh.config" -S "$sock" -O exit "lima-$vm" >/dev/null 2>&1 ||
				! ssh -F "$vm_dir/ssh.config" -S "$sock" -O check "lima-$vm" >/dev/null 2>&1; then
				echo "  ✓ Closed the dashboard's tunnel"
			else
				echo "  The dashboard's tunnel is still open; it ends when the VM stops or this Mac restarts."
			fi
		done
	fi
	if [ "$with_vm" = 1 ]; then
		"$limactl" stop "$vm" >/dev/null 2>&1 || :
		if "$limactl" delete -f "$vm" >/dev/null 2>&1; then
			echo "  ✓ Deleted the VM \"$vm\", with your projects, records and contracts"
		else
			echo "  ✗ The VM was not deleted; run: $lima_word delete -f $vm" >&2
			failed=1
		fi
	fi
	# Tego's own Lima goes last of all, since it is what the steps above run, and only when no machine is left for it:
	# not Tego's VM, nor one the person made. lima_line is what is true about Lima on this Mac afterwards.
	lima_line=""
	if [ -n "$own_lima" ]; then
		# A Lima that gave no answer for the VM is no proof that no machine is left.
		if [ "$silent_vm" = 1 ]; then
			lima_line="Tego's own copy of Lima stays in $own_lima."
		elif ! machines=$("$limactl" list -q 2>/dev/null) || [ -n "$machines" ]; then
			lima_line="Tego's own copy of Lima stays in $own_lima. Machines it still has: $(echo ${machines:-unknown})."
		elif [ "$assume_yes" = 1 ] || uninstall_ask "Also remove Tego's own copy of Lima (about 120 MB)? No Lima machine is left on this Mac." '[Y/n]'; then
			if rm -rf "$own_lima"; then
				rmdir "${own_lima%/*}" 2>/dev/null
				echo "  ✓ Removed Tego's own copy of Lima ($own_lima)"
				lima_line="What Lima wrote stays: its settings in $lima_home and, in ~/Library/Caches/lima, the Linux image it downloaded (about 600 MB)."
			else
				echo "  ✗ Tego's own copy of Lima was not removed: $own_lima" >&2
				failed=1
			fi
		else
			lima_line="Tego's own copy of Lima stays in $own_lima."
		fi
	elif [ -n "$limactl" ]; then
		case "$(readlink "$limactl" 2>/dev/null)" in
			*Cellar/lima/*) lima_line="Lima stays: it is Homebrew's (brew uninstall lima removes it)." ;;
			*) lima_line="Lima stays: Tego's installer did not bring it ($limactl)." ;;
		esac
	fi
	# The PATH line and this command go only when nothing above failed: the command is what the next try runs.
	if [ "$failed" = 0 ] && [ "$others" -eq 0 ]; then
		for f in "$HOME/.zshrc" "$HOME/.bash_profile" "$HOME/.bash_login" "$HOME/.profile"; do
			case "$has_line" in *" $f"*) remove_line "$f" "$path_line" && echo "  ✓ Removed the PATH line from $f (backup: $f.tego-backup)" || failed=1 ;; esac
		done
		case "$has_line" in *" $fish_file"*) remove_line "$fish_file" "$fish_line" fish && echo "  ✓ Removed the PATH line from $fish_file" || failed=1 ;; esac
	fi
	# This command goes last: the shell has read it, and a removed file stays readable to a running shell.
	# Only the file the installer wrote, by its second line: a link or a program of your own in its place stays.
	if [ "$failed" = 0 ] && [ -f "$bin/tego" ] && [ ! -L "$bin/tego" ] &&
		sed -n 2p "$bin/tego" 2>/dev/null | grep -q "^# tego on a Mac, written by Tego's installer"; then
		rm -f "$bin/tego" && echo "  ✓ Removed the tego command ($bin/tego)" || failed=1
	fi
	echo ""
	if [ "$failed" != 0 ]; then
		echo "  ✗ Some steps did not finish; what is left is listed above. The tego command stays: run tego uninstall again, or remove what is left yourself." >&2
		exit 125
	fi
	if [ "$with_vm" = 1 ]; then
		echo "  ✓ Tego is removed, with the VM and your records."
	elif [ -n "$vm_state" ]; then
		echo "  ✓ Tego is removed. The VM \"$vm\" and your records stay; run the installer again to use Tego, or $lima_word delete -f $vm to free the space."
	elif [ "$silent_vm" = 1 ]; then
		echo "  ✓ Tego is removed from this Mac. Lima did not answer for the VM \"$vm\", so it stays, with your records, in $lima_home/$vm. To look at it: $lima_word list"
	elif [ "$lost_vm" = 1 ]; then
		echo "  ✓ Tego is removed from this Mac. The VM and your records stay in $lima_home/$vm; the installer brings Lima back and uses them again."
	else
		echo "  ✓ Tego is removed."
	fi
	[ -z "$lima_line" ] || echo "    $lima_line"
	exit 0
fi
if [ "${1:-}" = shell ] && [ $# -ne 1 ]; then
	echo "usage: tego shell (no arguments)" >&2
	exit 2
fi
# tego copy's arguments are checked before the VM is started for them. A project is one name in ~/projects there.
if [ "${1:-}" = copy ]; then
	cb_usage='usage: tego copy [<project> [<new folder>]]'
	case "$#:${2:-}" in
		2:-h | 2:--help)
			echo "$cb_usage"
			exit 0
			;;
	esac
	[ $# -le 3 ] && { [ $# -ne 3 ] || [ -n "$3" ]; } || { echo "$cb_usage" >&2; exit 2; }
	if [ $# -ge 2 ]; then
		case "$2" in
			"" | . | .. | */* | *[[:cntrl:]]* | .*.copying-* | .*.replaced-*)
				echo "tego: a project is one name in ~/projects of Tego's VM, as tego copy lists them" >&2
				echo "$cb_usage" >&2
				exit 2
				;;
		esac
	fi
fi
if ! find_lima; then
	echo "tego: Lima, the free program that runs Tego's VM, is not on this Mac any more." >&2
	[ ! -d "$lima_home/$vm" ] || echo "The VM is still there, with everything in it ($lima_home/$vm)." >&2
	echo "The installer brings Lima back and changes nothing in the VM unless you say so:" >&2
	echo "  $install_line" >&2
	exit 125
fi
slow_watch
vm_now=$("$limactl" list --format '{{.Status}}' "$vm" 2>/dev/null)
slow_done
case "$vm_now" in
	Running) ;;
	"")
		if [ -d "$lima_home/$vm" ]; then
			echo "tego: Lima could not say how Tego's VM is. What it knows about it: $lima_word list $vm" >&2
			exit 125
		fi
		echo "tego: Tego's VM is missing. Set it up again with:" >&2
		echo "  $install_line" >&2
		exit 125
		;;
	*) # Stopped, or Broken after a Mac that went down with the VM running
		echo "Starting Tego's VM... A busy Mac takes longer." >&2
		# limactl stops waiting after 10 minutes, also for a VM that is up by then: its state decides, not that clock.
		if ! said=$("$limactl" start "$vm" 2>&1 >/dev/null) &&
			[ "$("$limactl" list --format '{{.Status}}' "$vm" 2>/dev/null)" != Running ]; then
			echo "tego: the VM didn't start. Lima said:" >&2
			printf '%s\n' "$said" | tail -n 5 | vm_shown | sed 's/^/  /' >&2
			echo "Try: $lima_word start $vm" >&2
			exit 125
		fi
		;;
esac
if [ "${1:-}" = shell ]; then
	echo "In Tego's Linux VM. Type exit to go back to your Mac." >&2
	exec "$limactl" shell --workdir / "$vm" sh -c 'cd "$HOME"; d=$(cat "$HOME/.config/tego/last-project" 2>/dev/null); [ -d "$d" ] && cd "$d"; exec systemd-run --user --scope --quiet env TEGO_ON_MAC=1 TEGO_MAC_SHELL=1 bash -l'
fi
# tego copy brings a project of the VM back to this Mac. An agent wrote those files, and here no rule of Tego holds, so
# nothing in the copy may land outside its new folder, replace a file of yours, or run by itself when you only look at it.
# What the VM was told to do is checked again here. The project's name reaches the VM as an argument, and nothing the VM
# says becomes part of a script, a path or a command on this Mac.
if [ "${1:-}" = copy ]; then
	cb_list() {
		slow_watch
		cb_raw=$("$limactl" shell --workdir / "$vm" sh -c 'cd "$HOME/projects" 2>/dev/null || exit 0
			for f in * .[!.]* ..?*; do
				[ -d "$f" ] && [ ! -L "$f" ] || continue
				case "$f" in *[[:cntrl:]]* | .*.copying-* | .*.replaced-*) continue ;; esac
				printf "%s\n" "$f"
			done') || {
			echo "tego: could not list the projects in Tego's VM" >&2
			exit 125
		}
		slow_done
		cb_names=$(printf '%s\n' "$cb_raw" | vm_shown)
		if [ -z "$cb_names" ]; then
			echo "There is no project in ~/projects in Tego's VM."
			return 0
		fi
		echo "Projects in Tego's VM:"
		printf '%s\n' "$cb_names" | sed 's/^/  /'
		echo "Copy one to this Mac: tego copy <project>"
	}
	if [ $# -eq 1 ]; then
		cb_list
		exit 0
	fi
	name=$2
	to=${3:-$name-from-tego}
	while [ "$to" != / ] && [ "${to%/}" != "$to" ]; do to=${to%/}; done
	case "$to" in /*) ;; *) to=./$to ;; esac
	if [ -e "$to" ] || [ -L "$to" ]; then
		echo "tego: ${to#./} is there already. Give another folder: tego copy $name <new folder>" >&2
		exit 1
	fi
	cb_base=${to##*/}
	cb_parent=${to%/*}
	if ! cb_parent=$(cd "${cb_parent:-/}" 2>/dev/null && pwd -P); then
		echo "tego: there is no folder ${to%/*} on this Mac" >&2
		exit 1
	fi
	to=${cb_parent%/}/$cb_base
	# A copy that was cut short (power, a closed lid) left its private folder there. It may hold files that were never
	# checked, and it is the person's to delete: said here, never removed by this command.
	# A folder of the person's own choosing has its own name in that one's.
	cb_own="${cb_parent%/}/.$cb_base"
	case "$cb_base" in *-from-tego) cb_own="" ;; esac
	for left in "${cb_parent%/}"/.*-from-tego.?????? ${cb_own:+"$cb_own".??????}; do
		[ -d "$left" ] && [ ! -L "$left" ] && [ -f "$left/case" ] || continue
		printf '%s is left from a copy that was cut short; you can delete it.\n' "$left" | vm_shown >&2
	done
	# Measured before anything is copied: the size, how many entries there are, and names that differ only in case.
	cb_status=0
	slow_watch
	cb_said=$("$limactl" shell --workdir / "$vm" sh -c 'p="$HOME/projects/$1"
		[ ! -L "$p" ] || exit 8
		[ -d "$p" ] && cd "$p" || exit 9
		# Both sizes, the larger one: tar sends the holes of a sparse file as zeros.
		kb() { { du -sk "$@" --exclude=".[gG][iI][tT]" . 2>/dev/null || du -sk "$@" . 2>/dev/null; } | { read -r n x; printf "%s\n" "${n:-0}"; }; }
		used=$(kb) long=$(kb --apparent-size)
		[ "$long" -le "$used" ] || used=$long
		printf "%s\n" "$used"
		find . -name ".[gG][iI][tT]" -prune -o \( -type f -o -type d -o -type l \) -print0 | LC_ALL=C tr -dc "\000" | wc -c | tr -d " "
		find . -name ".[gG][iI][tT]" -prune -o -print | LC_ALL=C tr A-Z a-z | LC_ALL=C sort | uniq -d | head -n 3' sh "$name" 2>/dev/null) || cb_status=$?
	slow_done
	case "$cb_status" in
		0) ;;
		8)
			echo "tego: $name is a link in Tego's VM, not a folder, so nothing was copied" >&2
			exit 1
			;;
		9)
			echo "tego: there is no project $name in Tego's VM." >&2
			cb_list >&2
			exit 1
			;;
		*)
			echo "tego: could not read $name in Tego's VM" >&2
			exit 125
			;;
	esac
	cb_need=$(printf '%s\n' "$cb_said" | sed -n 1p)
	cb_count=$(printf '%s\n' "$cb_said" | sed -n 2p)
	cb_same=$(printf '%s\n' "$cb_said" | sed -n '3,5p' | vm_shown)
	case "$cb_need" in "" | *[!0-9]* | 0?* | ????????????????*) cb_need=0 ;; esac
	case "$cb_count" in "" | *[!0-9]* | 0?* | ????????????????*) cb_count=0 ;; esac
	cb_size() { # KB
		if [ "$1" -lt 1048576 ]; then
			echo "$((($1 + 1023) / 1024)) MB"
		else
			echo "$(($1 / 1048576)).$(($1 * 10 / 1048576 % 10)) GB"
		fi
	}
	cb_free=$(df -Pk "$cb_parent" 2>/dev/null | awk 'NR == 2 { for (i = 3; i <= NF; i++) if ($i ~ /%$/) { print $(i - 1); exit } print $4 }')
	case "$cb_free" in
		"" | *[!0-9]*) ;;
		*)
			if [ "$cb_need" -ge "$cb_free" ]; then
				echo "tego: $name is $(cb_size "$cb_need") and this Mac has $(cb_size "$cb_free") free there, so nothing was copied" >&2
				exit 1
			fi
			;;
	esac
	cb_tmp="" cb_send_job="" cb_receive_job=""
	cb_clean() {
		[ -z "$cb_tmp" ] || { chmod -R u+rwX "$cb_tmp" 2>/dev/null; rm -rf "$cb_tmp"; }
	}
	cb_fail() {
		cb_clean
		echo "tego: $1" >&2
		exit 1
	}
	cb_stop() {
		trap '' INT TERM HUP
		for cb_job in $cb_send_job $cb_receive_job; do kill "$cb_job" 2>/dev/null; done
		kill "$!" 2>/dev/null # one started as the signal came
		for cb_job in $cb_send_job $cb_receive_job; do wait "$cb_job" 2>/dev/null; done
		cb_clean
		echo "tego: stopped; nothing was copied" >&2
		exit 130
	}
	trap cb_stop INT TERM HUP
	# A private folder beside the destination: the copy is made and checked there, and only then takes its name.
	cb_tmp=$(mktemp -d "$cb_parent/.$cb_base.XXXXXX") || cb_fail "could not make a folder in $cb_parent"
	root=$cb_tmp/copy
	# A disk that takes either case would make one file of two names. The variable is for Tego's tests.
	: >"$cb_tmp/case" || cb_fail "could not write in $cb_tmp"
	if [ -n "$cb_same" ] && { [ -e "$cb_tmp/CASE" ] || [ -n "${TEGO_TEST_ONE_CASE:-}" ]; }; then
		cb_clean
		echo "tego: $name has names that differ only in case, which are one file on this Mac's disk, so nothing was copied:" >&2
		printf '%s\n' "$cb_same" | sed 's|^\./||; s|^|  |' >&2
		exit 1
	fi
	mkdir "$root" && mkfifo "$cb_tmp/pipe" || cb_fail "could not prepare the copy in $cb_tmp"
	echo "Copying $name ($(cb_size "$cb_need")) from Tego's VM..."
	cb_flag="" cb_names=""
	! tar --no-mac-metadata -cf /dev/null -T /dev/null >/dev/null 2>&1 || cb_flag=--no-mac-metadata
	# A Mac's tar takes a file named ._x for another file's metadata, and leaves it out, unless it is told not to.
	! tar --options '!mac-ext' -tf /dev/null >/dev/null 2>&1 || cb_names='!mac-ext'
	# .git is left out, in every case and at every depth: its config and hooks start programs as soon as git, or a shell
	# prompt, looks at the folder. Status 64 is GNU tar's 1, a file that changed while it was read.
	"$limactl" shell --workdir / "$vm" sh -c 'p="$HOME/projects/$1"
		[ -d "$p" ] && [ ! -L "$p" ] && cd "$p" || exit 9
		s=0
		tar --exclude=".[gG][iI][tT]" -cf - . || s=$?
		[ "$s" != 1 ] || exit 64
		exit "$s"' sh "$name" >"$cb_tmp/pipe" 2>"$cb_tmp/vm-said" &
	cb_send_job=$!
	# Never -P: tar keeps every entry inside the folder. -k: nothing is written over.
	COPYFILE_DISABLE=1 tar ${cb_flag:+"$cb_flag"} ${cb_names:+--options "$cb_names"} -C "$root" --no-same-owner --no-same-permissions -k -xf - \
		<"$cb_tmp/pipe" >/dev/null 2>"$cb_tmp/mac-said" &
	cb_receive_job=$!
	cb_sent=0 cb_got=0
	wait "$cb_send_job" || cb_sent=$?
	wait "$cb_receive_job" || cb_got=$?
	cb_send_job="" cb_receive_job=""
	if [ "$cb_got" != 0 ] || { [ "$cb_sent" != 0 ] && [ "$cb_sent" != 64 ]; }; then
		# When the Mac's end fails first, the VM's end dies of the closed pipe, and limactl shell answers 255 for that
		# as for much else. So the Mac's words come first, and the VM's are added unless they only say that.
		cb_why="" cb_vm=""
		[ "$cb_got" = 0 ] || cb_why=$(head -n 1 "$cb_tmp/mac-said" | vm_shown)
		case "$cb_sent" in
			0 | 64 | 141) ;;
			*)
				if [ -z "$cb_why" ] || ! grep -qi 'broken pipe' "$cb_tmp/vm-said"; then
					cb_vm=$(head -n 1 "$cb_tmp/vm-said" | vm_shown)
				fi
				;;
		esac
		cb_why=${cb_why#tar: }
		[ -z "$cb_vm" ] || cb_why="${cb_why:+$cb_why; in the VM: }${cb_vm#tar: }"
		cb_fail "could not copy $name, so nothing was kept${cb_why:+: $cb_why}"
	fi
	chmod -R u+rwX,ug-s "$root" || cb_fail "could not set the modes of the copy, so nothing was kept"
	# The VM was told to leave .git out. What arrived is asked by name, and each folder by what the disk takes for .git.
	if [ -n "$(find "$root" -name '.[gG][iI][tT]' -print | head -n 1)" ] ||
		! find "$root" -type d -exec sh -c 'for d; do [ ! -e "$d/.git" ] && [ ! -L "$d/.git" ] || exit 1; done' sh {} +; then
		cb_fail "the VM sent a .git folder, which it was told to leave out, so nothing was kept"
	fi
	cb_arrived=$(cd "$root" && find . \( -type f -o -type d -o -type l \) -print0 | LC_ALL=C tr -dc '\000' | wc -c)
	if [ "$cb_sent" = 0 ] && [ "$((cb_arrived))" -lt "$cb_count" ]; then
		cb_fail "fewer files arrived than $name holds in the VM: two of its names are one file on this disk, or something removed files meanwhile. Nothing was kept"
	fi
	# Neither a file, a folder nor a link: not kept.
	cb_odd=$(find "$root" ! -type f ! -type d ! -type l -print0 | LC_ALL=C tr -dc '\000' | wc -c)
	find "$root" ! -type f ! -type d ! -type l -exec rm -f {} + || cb_fail "could not clean the copy, so nothing was kept"
	# A file with a second name may have it outside the copy: each gets its own bytes.
	find "$root" -type f -links +1 -exec sh -c 'for f; do cp -p "$f" "$0" && rm -f "$f" && mv "$0" "$f" || exit 1; done' \
		"$cb_tmp/one" {} + || cb_fail "could not clean the copy, so nothing was kept"
	# A link stays only when every step of its way is inside the copy and ends at something there: walked folder by
	# folder, never above the copy, so that no step relies on a name outside it.
	cb_gone=$(find "$root" -type l -exec sh -c 'top=$1
		shift
		for link; do
			(
				rest=${link#"$top"/}
				cd -P "$top" || exit 1
				depth=0
				while :; do
					case "$rest" in */*) ;; *) break ;; esac
					cd -P "./${rest%%/*}" || exit 1
					rest=${rest#*/} depth=$((depth + 1))
				done
				rest=$(readlink "./$rest" && echo .) || exit 1
				rest=${rest%??} hops=0
				case "$rest" in "" | /*) exit 1 ;; esac
				while [ -n "$rest" ]; do
					part=${rest%%/*}
					case "$rest" in */*) rest=${rest#*/}; rest=${rest:-.} ;; *) rest="" ;; esac
					case "$part" in
						"" | .) ;;
						..)
							[ "$depth" -gt 0 ] && cd -P .. || exit 1
							depth=$((depth - 1))
							;;
						*)
							if [ -L "./$part" ]; then
								hops=$((hops + 1))
								[ "$hops" -le 40 ] || exit 1
								next=$(readlink "./$part" && echo .) || exit 1
								next=${next%??}
								case "$next" in "" | /*) exit 1 ;; esac
								rest=$next${rest:+/$rest}
							elif [ -d "./$part" ]; then
								cd -P "./$part" || exit 1
								depth=$((depth + 1))
							else
								[ -e "./$part" ] && [ -z "$rest" ] || exit 1
							fi
							;;
					esac
				done
			) >/dev/null 2>&1 || { rm -f "$link" && printf x; }
		done' sh "$root" {} +) || cb_fail "could not check the links of the copy, so nothing was kept"
	# git also takes a folder that holds HEAD, objects and refs (or HEAD and commondir) for a repository, whatever its
	# name, and runs what its config says. Without HEAD it is none.
	cb_bare=$(find "$root" -type d -exec sh -c 'for d; do
			{ [ -e "$d/HEAD" ] || [ -L "$d/HEAD" ]; } || continue
			{ [ -e "$d/commondir" ] || { [ -e "$d/objects" ] && [ -e "$d/refs" ]; }; } || continue
			rm -f "$d/HEAD" || exit 1
			printf x
		done' sh {} +) || cb_fail "could not clean the copy, so nothing was kept"
	[ ! -e "$to" ] && [ ! -L "$to" ] || cb_fail "$to appeared meanwhile, so nothing was copied"
	mv "$root" "$to" || cb_fail "could not put the copy at $to"
	cb_clean
	trap - INT TERM HUP
	echo "  ✓ Copied $name to $to"
	echo "    Without its .git folder, so your own checkout stays the one git trusts. Read what changed before you run anything from it."
	case "${#cb_gone}" in
		0) ;;
		1) echo "    1 link was left out: it does not lead to something inside the project." ;;
		*) echo "    ${#cb_gone} links were left out: they do not lead to something inside the project." ;;
	esac
	[ "$((cb_odd))" = 0 ] || echo "    Left out, being no file, folder or link: $((cb_odd))."
	[ -z "$cb_bare" ] || echo "    git would take ${#cb_bare} folder(s) in it for a repository of their own: their HEAD file was left out."
	[ "$cb_sent" = 0 ] || echo "    Something in the VM was writing to the project meanwhile: check the copy."
	exit 0
fi
# The dedicated SSH control socket belongs to this VM. Reuse requires its master's PID to own the
# only listener on the dashboard port, bound to loopback. A process merely named ssh is not proof of our tunnel.
control_dir_private() {
	[ "$("$mac_stat" -f '%u' "${control%/*}" 2>/dev/null)" = "$caller_uid" ] || return 1
	dir_mode=$("$mac_stat" -f '%Lp' "${control%/*}" 2>/dev/null) || return 1
	case "$dir_mode" in ''|*[!0-7]*) return 1 ;; esac
	[ $((0$dir_mode & 0022)) -eq 0 ]
}
control_private() {
	[ ! -L "$control" ] || return 1
	control_dir_private && [ "$("$mac_stat" -f '%u' "$control" 2>/dev/null)" = "$caller_uid" ]
}
tunnel_ready() {
	control_private || return 1
	master=$(ssh -F "$ssh_config" -S "$control" -O check "lima-$vm" 2>&1) || return 1
	master_pid=$(printf '%s\n' "$master" | sed -n 's/^Master running (pid=\([0-9][0-9]*\))\r\{0,1\}$/\1/p')
	[ -n "$master_pid" ] || return 1
	listeners=$(lsof -nP -iTCP:$port -sTCP:LISTEN -Fp 2>/dev/null | sed -n 's/^p//p')
	[ "$listeners" = "$master_pid" ] || return 1
	process_uid=$(ps -o uid= -p "$master_pid" 2>/dev/null | awk '{$1=$1; print}')
	[ "$process_uid" = "$caller_uid" ] || return 1
	bound=$(lsof -nP -a -p "$master_pid" -iTCP:$port -sTCP:LISTEN -Fn 2>/dev/null | sed -n 's/^n//p')
	[ "$bound" = 127.0.0.1:$port ]
}
open_dashboard() {
	# The link comes from the VM, so its form is checked here: this Mac's own address, a port, and the token.
	link=${1#http://127.0.0.1:}
	port=${link%%/*}
	case "$1" in "http://127.0.0.1:$port/"*) ;; *) port="" ;; esac
	case "$link" in *[!A-Za-z0-9/?=_-]*) port="" ;; esac
	if ! { [ "$port" -ge 1 ] && [ "$port" -le 65535 ]; } 2>/dev/null; then
		echo "tego: the dashboard's link in Tego's Linux VM is not one this Mac opens. Run tego dashboard to try again." >&2
		return 1
	fi
	caller_uid=$(id -u)
	vm_dir=$("$limactl" list --format '{{.Dir}}' "$vm") || {
		echo "tego: the dashboard tunnel is not up. Could not find this VM's SSH configuration." >&2
		return 1
	}
	ssh_config="$vm_dir/ssh.config"
	control="$vm_dir/tego-dashboard.sock"
	[ "$port" = 8484 ] || control="$vm_dir/tego-dashboard-$port.sock"
	if ! control_dir_private; then
		echo "tego: the dashboard tunnel is not up. Unsafe socket folder $vm_dir; it must belong to you and other users must not be allowed to write to it. Fix its ownership and write permissions, then run tego dashboard." >&2
		return 1
	fi
	if { [ -e "$control" ] || [ -L "$control" ]; } && ! control_private; then
		echo "tego: the dashboard tunnel is not up. Socket $control is linked or not owned by you; move it away yourself, then try again." >&2
		return 1
	fi
	if ! tunnel_ready; then
		# Never open the URL when some other listener holds the port, or forwarding fails.
		listeners=$(lsof -nP -iTCP:$port -sTCP:LISTEN -Fp 2>/dev/null)
		# Only an owned, non-answering socket in our private folder is a leftover.
		# Keep the stable path so the next invocation can find and reuse the new master.
		if [ -z "$listeners" ] && [ -e "$control" ] &&
			! ssh -F "$ssh_config" -S "$control" -O check "lima-$vm" >/dev/null 2>&1; then
			rm -f "$control" 2>/dev/null
		fi
		if [ -n "$listeners" ] || [ -e "$control" ] || ! ssh -F "$ssh_config" -S "$control" -M -f -N \
			-o ExitOnForwardFailure=yes -o ClearAllForwardings=no \
			-L 127.0.0.1:$port:127.0.0.1:$port "lima-$vm" >/dev/null 2>&1 || ! tunnel_ready; then
			if [ "$port" != 8484 ] && [ -n "$listeners" ]; then
				echo "tego: port $port is in use. Lima forwards the VM's ports to the Mac itself; Tego's own tunnel is set up for 8484." >&2
				echo "Put the dashboard back on 8484, or run $lima_word stop $vm, then $lima_word edit $vm and add under portForwards:" >&2
				printf '  - guestPort: %s\n    ignore: true\n' "$port" >&2
				echo "Then run $lima_word start $vm and tego dashboard. Other dashboard ports have not yet been verified on a Mac." >&2
			else
			echo "tego: the dashboard tunnel is not up. Port $port must be free or held by this VM's dashboard tunnel; try again." >&2
			fi
			return 1
		fi
	fi
	open "$1" 2>/dev/null || { echo "tego: could not open the dashboard in your browser." >&2; return 1; }
}
# tego setup runs the guide in the VM, which starts the dashboard there; then the dashboard opens in the
# Mac's browser, and the person is left in the VM, in the project, where the commands the guide printed work. When the
# guide fails or is stopped, the person is back on the Mac with its error, never in a shell with no next step.
# tego setup's "A folder on my Mac". The guide in the VM cannot read the Mac, and the Mac takes no path from it: the
# guide writes "choose", or "replace" after the answer "exists", into ~/.config/tego/mac-copy/request there, and this
# helper, waiting beside the guide, shows the Mac's own folder window and copies the folder the person picks in it. It
# answers in response and writes signs of life into progress while it works (internal/cli/setup_guide_maccopy.go). The
# request is compared with those two words; no byte of it, and nothing else the VM says, becomes part of a script, a path
# or a word of a command on this Mac. The VM side of its wait ends when the guide is done (stop), when this command's
# connection is gone, or after two hours.
# umask 077: a folder this makes first, such as ~/.config/tego on a new VM whose umask is 0002, must not be group
# writable, or tego refuses the agents registry under it (config-untrusted).
mac_copy_vm() {
	mc_script=$1
	shift
	"$limactl" shell --workdir / "$vm" sh -c "umask 077; $mc_script" sh "$@"
}
# mc_vm SCRIPT ARG...: mac_copy_vm as a job, so that the helper can be ended while it waits for it.
mc_vm() {
	mc_script=$1
	shift
	"$limactl" shell --workdir / "$vm" sh -c "umask 077; $mc_script" sh "$@" &
	mc_call=$!
	wait "$mc_call"
}
# For this run only (status 9 otherwise): a newer tego setup, or a guide that stopped listening, ends an older helper.
mc_mine='d="$HOME/.config/tego/mac-copy"; [ "$(cat "$d/session" 2>/dev/null)" = "$1" ] && [ ! -e "$d/stop" ] || exit 9;'
mc_answer() { mc_vm "$mc_mine"' printf "%s\n" "$2" >"$d/response.tmp" && mv "$d/response.tmp" "$d/response"' "$session" "$1"; }
# mc_sign PHASE NAME: one sign of life for the guide, with how many KB of the copy are in the VM. It fails once this run
# is over.
mc_sizing='kb=0; [ -z "$3" ] || kb=$(du -sk "$HOME/projects/$3" 2>/dev/null | cut -f1)
	printf "%s %s %s %s\n" "$2" "${kb:-0}" "$4" "$5" >"$d/progress.tmp" && mv "$d/progress.tmp" "$d/progress"'
mc_sign() {
	kill -0 $$ 2>/dev/null || return 1
	mc_n=$((mc_n + 1))
	mc_vm "$mc_mine$mc_sizing" "$session" "$mc_n" "$mc_partial" "$1" "$2"
	[ $? != 9 ]
}
mc_running() {
	for mc_one in "$@"; do
		! kill -0 "$mc_one" 2>/dev/null || return 0
	done
	return 1
}
# mc_wait PHASE NAME PID...: signs of life while those jobs run: the first after a second, then every two.
mc_wait() {
	mc_phase=$1 mc_of=$2 mc_i=0
	shift 2
	while mc_running "$@"; do
		[ $((mc_i % 10)) != 4 ] || mc_sign "$mc_phase" "$mc_of" || mc_quit
		mc_i=$((mc_i + 1))
		sleep 0.2
	done
}
# mc_join PHASE NAME: waits for the job just started, with signs of life, and returns its status.
mc_join() {
	mc_job=$!
	mc_wait "$1" "$2" "$mc_job"
	mc_status=0
	wait "$mc_job" || mc_status=$?
	mc_job=""
	return "$mc_status"
}
# mc_step PHASE NAME SCRIPT ARG...: one step in the VM, with signs of life while it runs.
mc_step() {
	mc_stage=$1 mc_about=$2 mc_script=$3
	shift 3
	"$limactl" shell --workdir / "$vm" sh -c "umask 077; $mc_script" sh "$@" &
	mc_join "$mc_stage" "$mc_about"
}
# mc_window: the Mac's folder window, and the folder picked in it in mc_src. When there is none it answers and fails: a
# Cancel is AppleScript's error -128, and any other failure (no screen, such as -1713) is a Mac that cannot show a window.
mc_window() {
	if [ -n "${SSH_CONNECTION:-}${SSH_TTY:-}" ]; then
		mc_answer nowindow
		return 1
	fi
	"$mac_osascript" -e 'tell me to activate' \
		-e "POSIX path of (choose folder with prompt \"Choose your project's folder. Tego copies it into its Linux VM; the agent works on the copy.\")" \
		>"$mc_tmp/picked" 2>"$mc_tmp/said" &
	if ! mc_join window -; then
		if grep -qF -- '(-128)' "$mc_tmp/said"; then mc_answer cancel; else mc_answer nowindow; fi
		return 1
	fi
	mc_src=$(cat "$mc_tmp/picked")
	case "$mc_src" in
		/*) ;;
		*)
			mc_answer nowindow
			return 1
			;;
	esac
}
# mc_resolve DIR: DIR with every link in it followed, in mc_src. The dot keeps a newline at the end of a name.
mc_resolve() {
	mc_src=$(cd "$1" 2>/dev/null && pwd -P && echo .) || return 1
	mc_src=${mc_src%??}
}
# mc_refusal DIR: why DIR may not be copied into the VM, or nothing. Folders are compared by identity (-ef), not by their
# spelling: a Mac's disk takes either case, and /System/Volumes/Data/Users is /Users.
mc_refusal() {
	if ! mc_home=$(cd "$HOME" 2>/dev/null && pwd -P && echo .); then
		echo "your home folder could not be read, so nothing was copied"
		return 0
	fi
	mc_home=${mc_home%??}
	# The home folder, a folder that holds it (up to /), or another way to one of them.
	mc_up=$mc_home
	while :; do
		if [ "$1" -ef "$mc_up" ] || [ "${1%/}$mc_up" -ef "$mc_up" ]; then
			echo "pick a project folder, not your whole home folder"
			return 0
		fi
		[ "$mc_up" != / ] || break
		mc_up=${mc_up%/*}
		mc_up=${mc_up:-/}
	done
	# In the home folder: not Library, and nothing under a name that begins with a dot (~/.ssh, ~/.config/x).
	mc_at=$1
	while [ "$mc_at" != / ]; do
		mc_up=${mc_at%/*}
		mc_up=${mc_up:-/}
		if [ "$mc_up" -ef "$mc_home" ]; then
			case "${mc_at##*/}" in
				.* | [Ll][Ii][Bb][Rr][Aa][Rr][Yy])
					echo "That folder holds private settings, not a project."
					return 0
					;;
			esac
		fi
		mc_at=$mc_up
	done
	# The name becomes one line of an answer and a folder of ~/projects in the VM.
	case "${1##*/}" in
		*[[:cntrl:]]*) echo "that folder's name has a line break or another control character. Rename it, then choose it again" ;;
		.*.copying-* | .*.replaced-*) echo "that folder's name is one Tego uses for its own copies. Rename it, then choose it again" ;;
	esac
}
# The copy's steps in the VM. Two names in ~/projects are Tego's: .NAME.copying-SESSION, where a copy lands until it is
# whole, and .NAME.replaced-SESSION, the old folder while the new one takes its place. What a stopped copy left is removed
# at the next one, and an old folder whose place is empty goes back.
mc_ready='mkdir -p "$HOME/projects" && cd "$HOME/projects" || exit 1
	ours() { case "$1" in .* | *. | *.*.* | *[!0-9.]*) return 1 ;; *.*) return 0 ;; *) return 1 ;; esac; }
	drop() { [ -L "$1" ] || chmod -R u+rwX "$1" 2>/dev/null; rm -rf "$1"; }
	for f in ./.*.replaced-*; do
		{ [ -e "$f" ] || [ -L "$f" ]; } && ours "${f##*.replaced-}" || continue
		n=${f#./.}; n=${n%.replaced-*}
		if [ -e "./$n" ] || [ -L "./$n" ]; then drop "$f"; else mv "$f" "./$n"; fi
	done
	for f in ./.*.copying-*; do
		{ [ -e "$f" ] || [ -L "$f" ]; } && ours "${f##*.copying-}" || continue
		drop "$f"
	done
	[ "$3" = replace ] || { [ ! -e "./$2" ] && [ ! -L "./$2" ]; } || exit 4'
mc_room='cd "$HOME/projects" || exit 1
	free=$(df -Pk . | { read -r x; read -r x x x f x; printf %s "$f"; })
	case "$free" in "" | *[!0-9]*) ;; *)
		if [ "$3" -ge "$free" ]; then
			printf "full %s %s\n" "$3" "$free" >"$d/response.tmp" && mv "$d/response.tmp" "$d/response"
			exit 5
		fi ;;
	esac
	mkdir "./$2"'
# The files are the VM user's, and none is writable for the group or others.
mc_receive='umask 022; cd "$HOME/projects/$1" && exec tar --no-same-owner --no-same-permissions -xf -'
mc_place='cd "$HOME/projects" && [ -d "./$3" ] && [ ! -L "./$3" ] || exit 1
	if [ -e "./$2" ] || [ -L "./$2" ]; then
		[ "$4" = replace ] || exit 4
		old="./.$2.replaced-$1"
		mv "./$2" "$old" || exit 1
		mv "./$3" "./$2" || { mv "$old" "./$2"; exit 1; }
		[ -L "$old" ] || chmod -R u+rwX "$old" 2>/dev/null
		rm -rf "$old" || :
	else
		mv "./$3" "./$2"
	fi'
mc_dropping='case "$1" in .?*.copying-?*) ;; *) exit 1 ;; esac
	cd "$HOME/projects" || exit 0
	[ -L "./$1" ] || chmod -R u+rwX "./$1" 2>/dev/null
	rm -rf "./$1"'
# mc_drop removes what the copy at hand has put in the VM.
mc_drop() {
	[ -z "$mc_partial" ] || mc_step placing "$mc_name" "$mc_dropping" "$mc_partial" || :
	mc_partial=""
}
# A copy never lands on an existing folder unasked: it would overwrite the agent's work there and keep what the Mac
# deleted. The guide asks, and asks again with "replace".
mc_exists() {
	mc_drop
	mc_picked=$mc_src
	mc_answer "exists projects/$mc_name"
}
# mc_failed WHY: nothing of this copy stays. An empty WHY is the VM not taking it.
mc_failed() {
	mc_drop
	mc_why=$1
	[ -n "$mc_why" ] || mc_why="could not copy $mc_name into Tego's VM. Check the VM has space, then try again"
	mc_answer "error $mc_why"
}
# mc_copy: mc_src into ~/projects/ in the VM, by tar on both ends, so that a link arrives as a link and nothing it points
# to comes with it. It is moved to its name only when both tars ended with 0. mc_mode "replace" may replace the folder
# already there.
mc_copy() {
	mc_name=${mc_src##*/}
	mc_new=".$mc_name.copying-$session"
	mc_status=0
	mc_step checking "$mc_name" "$mc_mine$mc_ready" "$session" "$mc_name" "$mc_mode" || mc_status=$?
	case "$mc_status" in
		0) ;;
		4) mc_exists; return 0 ;;
		*) mc_failed ""; return 0 ;;
	esac
	du -sk "$mc_src" >"$mc_tmp/du" 2>/dev/null &
	mc_join checking "$mc_name" || : # a folder that cannot be listed: tar says which
	read -r mc_need mc_rest <"$mc_tmp/du" || mc_need=""
	case "$mc_need" in "" | *[!0-9]*) mc_need=0 ;; esac
	mc_partial=$mc_new
	mc_status=0
	mc_step checking "$mc_name" "$mc_mine$mc_room" "$session" "$mc_new" "$mc_need" || mc_status=$?
	case "$mc_status" in
		0) ;;
		5) mc_partial=""; return 0 ;;
		*) mc_failed ""; return 0 ;;
	esac
	if ! mkfifo "$mc_tmp/pipe"; then
		mc_failed "could not make a pipe for the copy on this Mac"
		return 0
	fi
	# No Mac metadata files. Only bsdtar has the flag, and not every one.
	mc_flag=""
	! tar --no-mac-metadata -cf /dev/null -T /dev/null >/dev/null 2>&1 || mc_flag=--no-mac-metadata
	COPYFILE_DISABLE=1 tar ${mc_flag:+"$mc_flag"} -C "$mc_src" -cf - . >"$mc_tmp/pipe" 2>"$mc_tmp/said" &
	mc_job=$!
	"$limactl" shell --workdir / "$vm" sh -c "$mc_receive" sh "$mc_new" <"$mc_tmp/pipe" >/dev/null 2>&1 &
	mc_job2=$!
	mc_wait copying "$mc_name" "$mc_job" "$mc_job2"
	mc_read=0 mc_written=0
	wait "$mc_job" || mc_read=$?
	wait "$mc_job2" || mc_written=$?
	mc_job="" mc_job2=""
	rm -f "$mc_tmp/pipe"
	if [ "$mc_read" != 0 ] || [ "$mc_written" != 0 ]; then
		# What tar on the Mac said of a file it could not read; a pipe that the VM closed is not that.
		mc_line=$(grep -v -i -e 'broken pipe' -e 'write error' -e 'cannot write' -e 'not recoverable' "$mc_tmp/said" |
			head -n 1 | LC_ALL=C tr -d '\000-\037\177')
		if [ "$mc_read" != 0 ] && [ -n "$mc_line" ]; then
			mc_failed "could not read everything in $mc_name, so nothing was copied: ${mc_line#tar: }"
		else
			mc_failed ""
		fi
		return 0
	fi
	mc_status=0
	mc_step placing "$mc_name" "$mc_mine$mc_place" "$session" "$mc_name" "$mc_new" "$mc_mode" || mc_status=$?
	case "$mc_status" in
		0)
			mc_partial=""
			mc_answer "ok projects/$mc_name"
			;;
		4) mc_exists ;;
		*) mc_failed "" ;;
	esac
}
# mc_serve REQUEST: one request of the guide.
mc_serve() {
	mc_mode=$1
	case "$1" in
		choose)
			mc_picked=""
			mc_window || return 0
			if ! mc_resolve "$mc_src"; then
				mc_answer "error that isn't a folder on this Mac"
				return 0
			fi
			;;
		replace)
			# Only the folder picked for the answer "exists", and only while it still is that folder.
			mc_again=$mc_picked
			mc_picked=""
			if [ -z "$mc_again" ] || ! mc_resolve "$mc_again" || [ "$mc_src" != "$mc_again" ]; then
				mc_answer "error choose the folder again"
				return 0
			fi
			;;
		*)
			# A guide of an older Tego sends a path. Nothing is copied for it.
			mc_picked=""
			mc_answer "error Tego in the VM is older than this Mac's tego command, so nothing was copied: press Ctrl-C, run tego update, then tego setup"
			return 0
			;;
	esac
	mc_why=$(mc_refusal "$mc_src")
	if [ -n "$mc_why" ]; then
		mc_answer "error $mc_why"
		return 0
	fi
	mc_copy
}
# mc_quit ends the helper with whatever it runs: the folder window, the copy, its wait in the VM.
mc_quit() {
	trap '' TERM HUP
	for mc_one in $mc_job $mc_job2 $mc_call; do kill "$mc_one" 2>/dev/null; done
	kill "$!" 2>/dev/null # one started as the signal came
	# Gone before what they wrote is removed.
	for mc_one in $mc_job $mc_job2; do wait "$mc_one" 2>/dev/null; done
	[ -z "$mc_partial" ] || mac_copy_vm "$mc_dropping" "$mc_partial" </dev/null >/dev/null 2>&1
	[ -z "$mc_tmp" ] || rm -rf "$mc_tmp"
	exit 0
}
mac_copy_helper() {
	mc_tmp="" mc_call="" mc_job="" mc_job2="" mc_partial="" mc_picked="" mc_n=0
	trap mc_quit TERM HUP
	mc_tmp=$(mktemp -d "${TMPDIR:-/tmp}/tego-copy.XXXXXX") || return 0
	while :; do
		# Only this run's helper answers: one left over from an earlier run sees another session and ends.
		mc_vm 'd="$HOME/.config/tego/mac-copy"; i=0
			while [ ! -s "$d/request" ]; do
				[ ! -e "$d/stop" ] || exit 0
				[ "$(cat "$d/session" 2>/dev/null)" = "$1" ] || exit 0
				kill -0 "$PPID" 2>/dev/null || exit 0
				i=$((i + 1)); [ "$i" -lt 24000 ] || exit 0
				sleep 0.3
			done
			[ "$(cat "$d/session" 2>/dev/null)" = "$1" ] || exit 0
			head -c 64 "$d/request"; rm -f "$d/request"' "$session" >"$mc_tmp/request" || break
		mc_request=$(head -c 64 "$mc_tmp/request")
		[ -n "$mc_request" ] || break
		mc_serve "$mc_request"
	done
	mc_quit
}
# Every command below that runs Tego in the VM starts its script there with this text: $1 is the install line, said when
# the program is not there, and what follows are Tego's own words.
guest_tego='cd "$HOME" || exit 125; test -x "$HOME/.local/bin/tego" || { echo "tego: Tego is missing in its VM. Install it again with: $1" >&2; exit 125; }; shift; export PATH="$HOME/.local/bin:$PATH"'
# tego rules import <a file on the Mac>: the VM cannot read the Mac, so the file is copied into a fresh private folder in
# the VM first, keeping its name (rules with no name: line are named after their file), imported from there with the
# terminal attached (so the Overwrite question can be asked), and the folder is removed. A link, or a path that is no
# file on the Mac (one in the VM), goes on to the VM as it is.
if [ "${1:-}" = rules ] && [ "${2:-}" = import ]; then
	src="" force="" n=0 files=0 odd=""
	for a in "$@"; do
		n=$((n + 1))
		[ "$n" -gt 2 ] || continue
		case "$a" in --force | -force) force=--force ;; -*) odd=1 ;; *) src=$a files=$((files + 1)) ;; esac
	done
	# Anything but one file and --force goes on as typed, so the VM's tego says what is wrong with it.
	if [ -n "$odd" ] || [ "$files" -ne 1 ]; then src=""; fi
	case "$src" in "~/"*) mac_src="$HOME/${src#\~/}" ;; *) mac_src=$src ;; esac
	if [ -n "$src" ] && [ -f "$mac_src" ]; then
		slow_watch
		tmpdir=$(mac_copy_vm 'mktemp -d') || exit 125
		slow_done
		# The copy in the VM goes however this command ends, a Ctrl-C included.
		trap '"$limactl" shell --workdir / "$vm" sh -c '\''rm -rf "$1"'\'' sh "$tmpdir" </dev/null 2>/dev/null' EXIT
		trap 'exit 130' INT TERM HUP
		status=0
		# Over standard input: limactl copy reads a path with a colon in it as machine:path.
		if "$limactl" shell --workdir / "$vm" sh -c 'cat >"$1"' sh "$tmpdir/${mac_src##*/}" <"$mac_src" >/dev/null 2>&1; then
			"$limactl" shell --workdir / "$vm" sh -c "$guest_tego"'; exec systemd-run --user --scope --quiet env TEGO_ON_MAC=1 "$(command -v tego)" rules import "$@"' tego "$install_line" $force "$tmpdir/${mac_src##*/}" || status=$?
		else
			echo "tego: could not copy $src into Tego's VM. Check that you can read the file and the VM has space, then try again" >&2
			status=1
		fi
		exit "$status"
	fi
	# A link, or a path in the VM: imported there as typed; TEGO_ON_MAC lets it say the rules went into the VM.
	exec "$limactl" shell --workdir / "$vm" sh -c "$guest_tego"'; exec systemd-run --user --scope --quiet env TEGO_ON_MAC=1 "$(command -v tego)" "$@"' tego "$install_line" "$@"
fi
if [ "${1:-}" = setup ] && [ $# -eq 1 ]; then
	sub=setup
	helper="" copy_env="" session="$$.$(date +%s)"
	ready=0
	slow_watch
	mac_copy_vm 'd="$HOME/.config/tego/mac-copy"; mkdir -p "$d" && chmod 700 "$d" && rm -f "$d/stop" "$d/request" "$d/response" "$d/progress" && echo "$1" >"$d/session"' "$session" 2>/dev/null && ready=1
	slow_done
	if [ "$ready" = 1 ]; then
		# Nothing of the helper reaches the terminal, which is the guide's: with a terminal as its output, limactl shell
		# would ask ssh for one too.
		mac_copy_helper >/dev/null 2>&1 &
		helper=$! copy_env="TEGO_MAC_COPY=2 "
	fi
	status=0
	"$limactl" shell --workdir / "$vm" sh -c "$guest_tego"'; exec systemd-run --user --scope --quiet env TEGO_ON_MAC=1 '"$copy_env"'"$(command -v tego)" '"$sub" tego "$install_line" || status=$?
	if [ -n "$helper" ]; then
		# The guide has ended, perhaps with the folder window open or in the middle of a copy (a Ctrl-C reaches the guide,
		# not this command): end the helper, which closes the window and ends the copy, then end its wait in the VM.
		kill "$helper" 2>/dev/null
		wait "$helper" 2>/dev/null
		mac_copy_vm 'touch "$HOME/.config/tego/mac-copy/stop"' 2>/dev/null
	fi
	[ "$status" = 0 ] || exit "$status"
	url=$("$limactl" shell --workdir / "$vm" sh -c 'grep -o "http://127[.]0[.]0[.]1:[0-9][0-9]*/[^ ]*" "$HOME/.tego/dashboard.log" 2>/dev/null | head -n 1')
	# The VM's shell opens next: tego dashboard typed there only prints a link, so both lines send the person back to the Mac.
	if [ -z "$url" ]; then
		echo "tego: the dashboard is not running. Type exit, then run tego dashboard on your Mac to start it." >&2
	elif ! open_dashboard "$url"; then
		# The address is the VM's word: shown only with the letters an address of ours has.
		at=" at $url"
		case "$url" in http://127.0.0.1:*) ;; *) at="" ;; esac
		case "$url" in *[!A-Za-z0-9_./?=\&%#:-]*) at="" ;; esac
		echo "tego: could not open the dashboard$at. Type exit, then run tego dashboard on your Mac to try again." >&2
	fi
	exec "$limactl" shell --workdir / "$vm" sh -c 'cd "$HOME"; d=$(cat "$HOME/.config/tego/last-project" 2>/dev/null); [ -d "$d" ] && cd "$d"; exec systemd-run --user --scope --quiet env TEGO_ON_MAC=1 TEGO_MAC_SHELL=1 bash -l'
fi
# tego dashboard (and tego serve --open): the one dashboard runs in the VM and opens in the Mac's browser.
if { [ "${1:-}" = dashboard ] && [ $# -eq 1 ]; } || { [ "${1:-}" = serve ] && [ "${2:-}" = --open ] && [ $# -eq 2 ]; }; then
	# the VM's tego dashboard says whether one is running and asks before starting a new one; the Mac opens its link
	"$limactl" shell --workdir / "$vm" sh -c "$guest_tego"'; exec systemd-run --user --scope --quiet env TEGO_ON_MAC=1 "$(command -v tego)" dashboard' tego "$install_line" || exit $?
	url=$("$limactl" shell --workdir / "$vm" sh -c 'grep -o "http://127[.]0[.]0[.]1:[0-9][0-9]*/[^ ]*" "$HOME/.tego/dashboard.log" 2>/dev/null | head -n 1')
	if [ -z "$url" ]; then
		echo "tego: could not read the dashboard's link in Tego's Linux VM. Run tego dashboard to try again. For details, run tego shell, then cat ~/.tego/dashboard.log" >&2
		exit 1
	fi
	open_dashboard "$url" || exit 1
	echo "  ✓ Opened it in your browser"
	exit 0
fi
# tego alone, claude, codex, pi and allow mean the project the person is in. The VM has no folder of the Mac, so there it
# is the project set up last, as in tego shell.
here="" marked=""
case "${1:-}" in
"" | claude | codex | pi | allow)
	here='; d=$(cat "$HOME/.config/tego/last-project" 2>/dev/null); [ -d "$d" ] && cd "$d"' marked="env TEGO_ON_MAC=1 " ;;
esac
exec "$limactl" shell --workdir / "$vm" sh -c "$guest_tego$here; exec systemd-run --user --scope --quiet $marked"'"$(command -v tego)" "$@"' tego "$install_line" "$@"
EOF
				then
					if chmod 0755 "$shim_new" && mv -f "$shim_new" "$shim"; then shim_written=1; fi
				fi
			fi
			if [ "$shim_written" = 0 ]; then
				[ -z "$shim_new" ] || rm -f "$shim_new"
				bad "The tego command could not be written in ~/.local/bin."
				[ "$had" = 0 ] || note "The command you had is unchanged."
				note "Make room there, or check that the folder is yours, then run this installer again."
			else
				if [ "$had" = 1 ]; then ok "tego command is up to date"; else done_ "tego command added" 3; fi
				# The command was there and only the line is missing: a question of its own.
				if [ "$pl_add" = 1 ] && [ "$had" = 1 ]; then
					# shellcheck disable=SC2088 # named for a person to read, not expanded
					todo "~/.local/bin isn't on your PATH yet"
					if [ -e "$pl_file" ]; then
						note "Writes one line in ${pl_show} (a backup is kept)."
					else
						note "Writes one line in ${pl_show} (a new file)."
					fi
					ask "Add it?" && rc=0 || rc=$?
					[ "$rc" = 0 ] || { pl_add=0 pl_hand=1; }
				fi
				if [ "$pl_add" = 1 ]; then
					if path_line_write; then ok "$pl_said"; else pl_hand=1; fi
				fi
				if [ "$pl_hand" = 1 ]; then
					todo "Add this line to ${pl_show} yourself:"
					printf '      %s\n' "$pl_line"
				elif [ "$path_has_bin" = 0 ]; then
					reopen=1
				fi
			fi
		elif [ "$foreign" = 1 ]; then
			# No second name for it: every page, message and removal step says tego.
			shim_is="another program"
			[ ! -d "$shim" ] || shim_is="a folder"
			[ ! -L "$shim" ] || shim_is="a link to $(readlink "$shim")"
			bad "The tego command was not added: ~/.local/bin/tego is ${shim_is}, not Tego's."
			note "It was not touched. Move it away yourself, then run this installer again."
			note "Until then, to open the VM, run: ${lima_word} shell ${vm}"
		else
			note "Skipped adding the Mac command. To open the VM, run: ${lima_word} shell ${vm}"
		fi
	}

	if [ -n "$state" ]; then
		prepare_release
		guest_version=''
		# shellcheck disable=SC2016 # expanded by the guest shell
		if guest_output=$("$limactl" shell --workdir / "$vm" sh -c 'exec "$HOME/.local/bin/tego" version' 2>/dev/null); then
			guest_version=$(printf '%s\n' "$guest_output" | sed -n 's/^tego=//p')
		fi
		# The VM's word goes into a question on this Mac's terminal: only a version goes on.
		valid_version "$guest_version" || guest_version=''
		guest_order=$(compare_versions "$guest_version" "$tag") || guest_order=-1
		if [ "$guest_order" = 0 ]; then
			ok "Tego ${tag} inside the VM is up to date"
		elif ! grep -qxF '# tego-mac-provisioning: 1' "$archive_path"; then
			selection=''
			[ -z "${TEGO_VERSION:-}" ] || selection=" Selected with TEGO_VERSION=${TEGO_VERSION}."
			note "Tego inside the VM was left as it is; updating it from the Mac needs a later release.${selection}"
		else
			[ -n "$guest_version" ] || guest_version='missing or not working'
			if [ "$guest_order" = 1 ]; then
				# A person who named the version knows which one it is: a test build such as v0.2.0-demo.2 sorts before
				# v0.2.0-rc.7 and is newer. The answer stays no unless they say yes.
				older='older version '
				[ -z "${TEGO_VERSION:-}" ] || older=''
				ask "Replace Tego ${guest_version} inside the VM with ${older}${tag}?" no && rc=0 || rc=$?
			else
				ask "Update Tego inside the VM from ${guest_version} to ${tag}?" && rc=0 || rc=$?
			fi
			case $rc in
				0)
					verify_guest_install
					# Fixed code; release values are positional arguments, never shell source.
					# shellcheck disable=SC2016 # fixed guest code, expanded only inside the VM
					quietly "$limactl" shell --workdir / "$vm" sh -c '
set -eu
work=$(mktemp -d)
trap '\''rm -rf "$work"'\'' EXIT
curl -fsSL "$2/$1/install.sh" -o "$work/install.sh"
printf '\''%s  %s\n'\'' "$3" "$work/install.sh" | sha256sum -c -
TEGO_YES="$5" TEGO_VERSION="$1" TEGO_BASE_URL="$2" TEGO_CHECKSUMS_SHA256="$4" sh "$work/install.sh"
' sh "$tag" "$base_url" "$installer_sha256" "$checksums_sha256" "${TEGO_YES:-}" || exit 8
					ok "Tego ${tag} inside the VM is ready"
					note "Existing runs keep running with the old program until they finish; new commands use ${tag}."
					;;
				2)
					install_line="curl -fsSL ${base_url}/${tag}/install.sh | TEGO_YES=1 TEGO_VERSION=${tag} sh"
					stop 2 ;;
				*) note "Skipped the VM update. Tego inside the VM was not changed." ;;
			esac
		fi
	fi

	# The installer ends here, with the one step that comes next: tego setup walks through the rest.
	restore_term
	echo ""
	if [ "$foreign" = 1 ]; then
		echo "  Tego's VM is ready, and the tego command is not on this Mac yet: see above."
		echo ""
		exit 8
	fi
	guest_guide=0
	# shellcheck disable=SC2016 # expanded by the guest shell
	"$limactl" shell --workdir / "$vm" sh -c 'exec "$HOME/.local/bin/tego" version' 2>/dev/null </dev/null | grep -qx 'guide=setup' && guest_guide=1
	mac_next_steps() {
		printf '  %sNext steps%s\n' "$bold" "$off"
		if [ "$reopen" = 1 ]; then
			# this script cannot change the PATH of the shell that started it; a new shell reads the PATH line
			# a login shell, the kind a new terminal window starts: it reads the file the PATH line went into
			printf '    Open a new Terminal window, then type %stego setup%s (or run exec %s -l here first).\n' "$bold" "$off" "$(basename "${SHELL:-sh}")"
		elif [ "$pl_hand" = 1 ] && [ -x "$shim" ]; then
			printf '    Run   %s~/.local/bin/tego setup%s\n' "$bold" "$off"
		else
			printf '    Run   %stego setup%s\n' "$bold" "$off"
		fi
		# Rules of your own go in before setup, which offers them; only a tego that has the command names it.
		if [ "$guest_guide" = 1 ]; then
			echo "    It copies your project from the Mac into the VM, and starts your agent there."
			printf '    %sHave your own rules? Import them first: tego rules import <file | https link>%s\n' "$dim" "$off"
		fi
		echo ""
	}
	# The last question, as on Linux (ask_setup in main): the guide runs inside the VM, started by the Mac's tego command.
	mac_tego=$(command -v tego 2>/dev/null || :)
	# shellcheck disable=SC2016 # expanded by the guest shell
	if [ "$guest_guide" = 1 ] && may_ask_setup && [ -x "$shim" ] && { [ -z "$mac_tego" ] || [ "$mac_tego" -ef "$shim" ]; } &&
		! "$limactl" shell --workdir / "$vm" sh -c 'ls "$HOME"/.config/tego/agents/*.yaml' >/dev/null 2>&1 </dev/null; then
		[ "$reopen" != 1 ] || note "This window does not find the tego command yet. New Terminal windows do."
		# The install is finished here: a Ctrl-C leaves no log behind for a diagnosis, as a failed step would.
		trap 'echo ""; mac_next_steps; true; cleanup; exit 130' INT
		if ask "Set up your first agent now?"; then
			hand_to_setup "$shim"
		fi
	fi
	mac_next_steps
	exit 0
}

# may_ask_setup: whether the closing may offer to run tego setup. Only a person at a terminal that shows this output, who
# installed for their own account into the default folder, is asked; TEGO_YES answers no question of this kind. CI says
# that nobody sits at the terminal a job is given. TEGO_PREFIX also keeps tego update's run of this script from asking.
may_ask_setup() {
	[ "${TEGO_YES:-}" != 1 ] && [ -z "${CI:-}" ] && [ -z "${TEGO_PREFIX:-}" ] && [ "${id_num:-}" != 0 ] && [ -t 1 ] &&
		(: </dev/tty) 2>/dev/null
}

# hand_to_setup PROGRAM: ends the installer and becomes PROGRAM setup, reading the terminal: the script's own stdin is the
# pipe it arrived on. exec leaves no shell of the installer between the person and the guide, so Ctrl-C reaches the guide
# and its exit status is the line's. main's cleanup runs first, since exec runs no trap.
hand_to_setup() {
	cleanup
	trap - EXIT INT TERM
	exec 3>&-
	exec "$1" setup </dev/tty
}

# shell_word prints $1 as one shell word a person can paste: as it is when it holds only characters no shell treats
# specially, else in double quotes with the four characters that stay special there escaped.
shell_word() {
	case "$1" in
		*[!A-Za-z0-9_./:@%+=,~-]* | "")
			printf '"%s"\n' "$(printf '%s' "$1" | sed 's/[\\"$`]/\\&/g')"
			;;
		*) printf '%s\n' "$1" ;;
	esac
}

# drop_typed: throws away what waits on the terminal, so that a key typed before a question is on the screen (an Enter
# during a download) does not answer it. The modes are put back by name, since not every stty reads its own `stty -g`
# back, and no signal ends the step between the two. Without stty the keys stay, and the question reads them. The tego
# command on a Mac has the same function, line for line (install_mac_test.sh compares the two).
# drop_typed begins
drop_typed() {
	command -v stty >/dev/null 2>&1 || return 0
	(
		trap '' INT QUIT TERM TSTP
		stty -icanon min 0 time 0 </dev/tty || exit 0
		cat </dev/tty >/dev/null
		stty icanon min 1 time 0 </dev/tty
	) 2>/dev/null || :
}
# drop_typed ends

# tty_ask QUESTION [yes|no]: asks on the terminal and nowhere else: piped into sh, stdin is the script. The answer is 0 for
# yes, 1 for no and 2 when nobody can be asked (no terminal), so a caller can print what to type instead of guessing.
tty_ask() {
	ta_default=${2:-yes}
	ta_choices='[Y/n]'
	[ "$ta_default" != no ] || ta_choices='[y/N]'
	(: </dev/tty) 2>/dev/null || return 2
	drop_typed
	printf '%s %s ' "$1" "$ta_choices" >/dev/tty
	read -r ta_answer </dev/tty || return 1
	case "$ta_answer" in "") [ "$ta_default" = yes ] ;; [Yy]*) return 0 ;; *) return 1 ;; esac
}

# passwd_field NAME N: field N of that account's line in the account database (6 is the home folder, 7 the shell).
passwd_field() {
	{ getent passwd "$1" 2>/dev/null || cat /etc/passwd 2>/dev/null || :; } | awk -F: -v u="$1" -v n="$2" '$1 == u { print $n; exit }'
}

# valid_version V: V is a release version: an optional v, three numbers joined by dots and an optional pre-release part of
# letters, digits, dots and hyphens that does not start with a hyphen. Nothing else (no build part, no space, no newline, no
# character a shell or a URL treats specially): it goes into URLs and file names.
valid_version() {
	case "$1" in "" | *[!0-9A-Za-z.-]*) return 1 ;; esac
	printf '%s\n' "$1" | LC_ALL=C grep -Eq '^v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z][0-9A-Za-z.-]*)?$'
}

# semver_older A B: 0 when version A has lower SemVer precedence than B (core numbers, then pre-release identifiers, numeric
# before text; a release is above its pre-releases). Both are checked by valid_version before. mac_setup keeps its own copy.
semver_older() {
	LC_ALL=C awk -v left="$1" -v right="$2" '
function number(a, b) {
    sub(/^0+/, "", a); sub(/^0+/, "", b)
    if (length(a) != length(b)) return length(a) > length(b) ? 1 : -1
    return ("x" a) == ("x" b) ? 0 : (("x" a) > ("x" b) ? 1 : -1)
}
function compare(a, b, ac, bc, ap, bp, an, bn, i, c, ai, bi) {
    sub(/^v/, "", a); sub(/^v/, "", b)
    i=index(a, "-"); if (i) { ap=substr(a, i+1); a=substr(a, 1, i-1) }
    i=index(b, "-"); if (i) { bp=substr(b, i+1); b=substr(b, 1, i-1) }
    split(a, ac, /[.]/); split(b, bc, /[.]/)
    for (i=1; i<=3; i++) { c=number(ac[i], bc[i]); if (c) return c }
    if (ap == "" || bp == "") return ap == bp ? 0 : (ap == "" ? 1 : -1)
    an=split(ap, ac, /[.]/); bn=split(bp, bc, /[.]/)
    for (i=1; i<=an && i<=bn; i++) {
        ai=ac[i] ~ /^[0-9]+$/; bi=bc[i] ~ /^[0-9]+$/
        if (ai && bi) c=number(ac[i], bc[i])
        else if (ai != bi) c=ai ? -1 : 1
        else c=("x" ac[i]) == ("x" bc[i]) ? 0 : (("x" ac[i]) > ("x" bc[i]) ? 1 : -1)
        if (c) return c
    }
    return an == bn ? 0 : (an > bn ? 1 : -1)
}
BEGIN { exit !(compare(left, right) < 0) }'
}

# root_safe_dir DIR: DIR, resolved, and every folder above it is owned by root and cannot be written by group or others, so
# nobody else can swap what root writes or runs there. A folder that does not exist yet is judged by the nearest one that does.
root_safe_dir() {
	rs_d=$1
	while [ ! -d "$rs_d" ] && [ "$rs_d" != / ] && [ "$rs_d" != . ]; do
		rs_d=$(dirname "$rs_d")
	done
	rs_d=$(cd -P "$rs_d" 2>/dev/null && pwd -P) || return 1
	while :; do
		# shellcheck disable=SC2012 # one folder's mode and owner; ls prints them
		rs_info=$(ls -ldn "$rs_d" 2>/dev/null | awk '{print $1, $3}') || return 1
		case "$rs_info" in
			?????w????\ 0 | ????????w?\ 0) return 1 ;;
			??????????\ 0) ;;
			*) return 1 ;;
		esac
		[ "$rs_d" != / ] || return 0
		rs_d=$(dirname "$rs_d")
	done
}

# path_line_setup puts $HOME/.local/bin on the PATH of the person's later shells with one marked line in the start-up
# file their login shell reads, and says so on screen. mac_setup uses the parts below it, with the Mac's line; the lines are
# the exact ones `tego uninstall` removes (internal/cli/uninstall_scan.go), in files that command looks in. It returns 0 when the
# matter is settled and said (the line added, the line already there, or a start-up file that already adds ~/.local/bin),
# and 1 when nothing was changed and the caller prints the line for the person to add: nobody to ask (no terminal and no
# TEGO_YES=1), a no, or a file it will not change. It never runs as root: a home is edited by its owner. A start-up file
# that is a link is followed only when its target is a plain file inside this same home (a dotfile manager's link): the
# target is then edited through a temp file beside it that is renamed over it, the link is kept, and the owner and mode are
# kept; a link that leaves the home, a dangling link or anything that is not a plain writable file is refused. An existing
# file is copied (mode 600) to FILE.tego-backup (or -1, -2, ...) first; the line is added once.
path_line_setup() {
	[ "${id_num:-}" != 0 ] || return 1
	path_line_place || return 1
	if path_line_there; then
		if [ -z "$pl_there" ]; then
			detail "Your ${pl_show} already has the line the installer adds: tego is found ${pl_when}."
		else
			detail "Your ~/${pl_there} already adds ~/.local/bin to the PATH: tego is found ${pl_when}."
		fi
		return 0
	fi
	path_line_target || return 1
	if [ "${TEGO_YES:-}" != 1 ]; then
		# the explanation is wrapped at 90 columns; the question itself is short, so it fits whatever the file is called
		if (: </dev/tty) 2>/dev/null; then
			wrap "  " "  " "Add ~/.local/bin to your PATH? This adds one line to ${pl_show} (a backup is kept)." >&3
		fi
		tty_ask "  Add it?" yes && pl_rc=0 || pl_rc=$?
		[ "$pl_rc" = 0 ] || return 1
	fi
	path_line_write || return 1
	ok "$pl_said"
}

# path_line_place [mac]: for the person's shell, the start-up file (pl_file, and pl_show to name it), the line (pl_line),
# the start-up files that may add the folder already (pl_seen) and from when the line counts (pl_when). "mac" keeps the
# line the Mac's tego uninstall looks for, and fish's folder where XDG_CONFIG_HOME puts it.
path_line_place() {
	pl_shell=$(basename "${SHELL:-}")
	[ -n "${SHELL:-}" ] || pl_shell=$(basename "$(passwd_field "${id_name:-}" 7)")
	# shellcheck disable=SC2016 # the line is written as is, for the shell to expand when it starts
	# added only when the folder is not on the PATH yet: a graphical login reads the file more than once
	pl_line='case ":$PATH:" in *":$HOME/.local/bin:"*) ;; *) export PATH="$HOME/.local/bin:$PATH" ;; esac # added by the Tego installer'
	pl_when="from your next login"
	case "$pl_shell" in
		zsh)
			pl_file="$HOME/.zshrc"
			pl_seen=".zshrc .zprofile .zshenv"
			pl_when="in every new window"
			;;
		fish)
			# shellcheck disable=SC2016 # the line is written as is, for fish to expand when it starts
			pl_line='fish_add_path "$HOME/.local/bin" # added by the Tego installer'
			[ "${1:-}" = mac ] || case "${XDG_CONFIG_HOME:-$HOME/.config}" in "$HOME/.config") ;; *) return 1 ;; esac
			pl_file="${XDG_CONFIG_HOME:-$HOME/.config}/fish/conf.d/tego.fish"
			pl_seen=".config/fish/config.fish .config/fish/conf.d/tego.fish"
			pl_when="in every new window"
			;;
		bash)
			# the first of these a login bash reads; a new .bash_profile would hide an existing .profile
			pl_file="$HOME/.profile"
			for pl_f in .bash_profile .bash_login .profile; do
				if [ -f "$HOME/$pl_f" ]; then
					pl_file="$HOME/$pl_f"
					break
				fi
			done
			# Another file counts when bash reads it: a new window .bashrc (on a Mac it starts a login bash, which does not),
			# and any of them when the login file names it. A .bash_profile hides a .profile that it does not read.
			pl_seen=${pl_file##*/}
			[ "${1:-}" = mac ] || pl_seen="$pl_seen .bashrc"
			for pl_f in .bash_login .profile .bashrc; do
				! grep -qs "^[^#]*[.]${pl_f#.}" "$pl_file" || pl_seen="$pl_seen $pl_f"
			done
			;;
		*)
			pl_file="$HOME/.profile"
			pl_seen=".profile"
			;;
	esac
	# shellcheck disable=SC2016 # the Mac's line, which its tego uninstall looks for, written as is
	[ "${1:-}" != mac ] || [ "$pl_shell" = fish ] || pl_line='export PATH="$HOME/.local/bin:$PATH" # added by the Tego installer'
	# shellcheck disable=SC2088 # the file is named for a person to read, not expanded
	case "$pl_file" in "$HOME"/*) pl_show="~/${pl_file#"$HOME"/}" ;; *) pl_show=$pl_file ;; esac
}

# path_line_there: the folder is on the PATH of later shells already. pl_there names the file that puts it there, or is
# empty for the installer's own line. Only a line that sets the path counts, not an alias that names a program in it.
path_line_there() {
	pl_there=""
	! grep -qxF -- "$pl_line" "$pl_file" 2>/dev/null || return 0
	for pl_f in $pl_seen; do
		if grep -Eqs '^[^#]*(PATH[^#]*\.local/bin|\.local/bin[^#]*PATH|fish_add_path[^#]*\.local/bin)' "$HOME/$pl_f"; then
			pl_there=$pl_f
			return 0
		fi
	done
	return 1
}

# path_line_target sets pl_target, the file that is written. A link out of the home, or one that cannot be resolved, is
# never followed.
path_line_target() {
	pl_target=$pl_file
	if [ -L "$pl_file" ]; then
		command -v readlink >/dev/null 2>&1 || return 1
		pl_target=$(readlink -f "$pl_file" 2>/dev/null) || return 1
		pl_home=$(cd -P "$HOME" 2>/dev/null && pwd -P) || return 1
		case "$pl_target" in "$pl_home"/*) ;; *) return 1 ;; esac
	fi
}

# path_line_writable: asked before the question names the file. Root changes no start-up file.
path_line_writable() {
	[ "${id_num:-}" != 0 ] && path_line_target || return 1
	{ [ ! -e "$pl_file" ] && [ ! -L "$pl_file" ]; } || { [ -f "$pl_target" ] && [ -w "$pl_target" ]; }
}

# path_line_write adds the line, after a backup of a file that is there, and sets pl_said; 1 when nothing was written.
path_line_write() {
	path_line_target || return 1
	if [ -e "$pl_file" ] || [ -L "$pl_file" ]; then
		{ [ -f "$pl_target" ] && [ -w "$pl_target" ]; } || return 1
		pl_backup="${pl_file}.tego-backup"
		pl_n=0
		while [ -e "$pl_backup" ] || [ -L "$pl_backup" ]; do
			pl_n=$((pl_n + 1))
			pl_backup="${pl_file}.tego-backup-${pl_n}"
		done
		# noclobber: a name another process took in the meantime is not written through
		(umask 077 && set -C && cat "$pl_target" >"$pl_backup") 2>/dev/null || return 1
		if [ -L "$pl_file" ]; then
			pl_tmp=$(mktemp "${pl_target}.tego-new.XXXXXX" 2>/dev/null) || return 1
			if ! { cp -p "$pl_target" "$pl_tmp" && printf '\n%s\n' "$pl_line" >>"$pl_tmp" && mv -f "$pl_tmp" "$pl_target"; } 2>/dev/null; then
				rm -f "$pl_tmp"
				return 1
			fi
		else
			printf '\n%s\n' "$pl_line" >>"$pl_file" || return 1
		fi
		pl_said="Added ~/.local/bin to your PATH ${pl_when} (one line in ${pl_show})"
		detail "A backup of ${pl_show} is at ${pl_backup}. The line is removed again by tego uninstall."
	else
		(umask 022 && mkdir -p "$(dirname "$pl_file")" && set -C && printf '%s\n' "$pl_line" >"$pl_file") 2>/dev/null || return 1
		pl_said="Added ~/.local/bin to your PATH ${pl_when} (new file ${pl_show}, one line)"
		detail "The line is removed again by tego uninstall."
	fi
}

# tego_note leaves a small file beside the programs, ${prefix}/.tego-created, for tego to adopt into its own list of what it
# made on this machine (internal/cli/created.go): the folders this install made (made_folders, one path per line), the copy
# it made of a start-up file (pl_backup_made, with its SHA-256), and whether linger was off for this account when Tego was
# installed (only a reading, never a change). The installer cannot write tego's own state: tego does not exist yet. Tab-separated
# lines, appended (an earlier note tego has not adopted yet stays whole); tego reads only paths below the home and drops the
# rest, and removes the note once it is adopted. A failure to write it changes nothing else.
tego_note() {
	tn_file="${prefix}/${tego_note_name}"
	# Never append through a symbolic link at the note's name, or to anything that is not a plain file: a link planted there by a
	# writer of this folder would carry the lines into whatever it points to.
	if [ -L "$tn_file" ] || { [ -e "$tn_file" ] && [ ! -f "$tn_file" ]; }; then return 0; fi
	tn_sysroot=${TEGO_TEST_SYSROOT:-}
	tn_tab=$(printf '\t')
	# tn_add KIND VALUE...: one line, unless the note already has exactly it (a repair run says nothing twice)
	tn_add() {
		tn_line=$(printf '%s' "$1"; shift; for tn_v in "$@"; do printf '%s%s' "$tn_tab" "$tn_v"; done)
		[ ! -L "$tn_file" ] || return 0
		grep -qxF -- "$tn_line" "$tn_file" 2>/dev/null || printf '%s\n' "$tn_line" >>"$tn_file"
	}
	printf '%s' "$made_folders" | while IFS= read -r tn_dir; do
		[ -z "$tn_dir" ] || tn_add folder "$tn_dir"
	done 2>/dev/null || :
	if [ -n "$pl_backup_made" ]; then
		case "$pl_backup_made" in *"$tn_tab"* | *"
"*) ;; *)
			tn_sum=$(sha256_of "$pl_backup_made" 2>/dev/null || :)
			[ -z "$tn_sum" ] || tn_add backup "$pl_backup_made" "$tn_sum" 2>/dev/null || :
			;;
		esac
	fi
	# linger: logind keeps a file named for the account in /var/lib/systemd/linger while it is on
	if [ -d "${tn_sysroot}/run/systemd/system" ] && [ -n "${id_name:-}" ]; then
		case "$id_name" in */* | *" "*) ;; *)
			if [ -e "${tn_sysroot}/var/lib/systemd/linger/${id_name}" ]; then
				tn_add linger on "$id_name" 2>/dev/null || :
			else
				tn_add linger off "$id_name" 2>/dev/null || :
			fi
			;;
		esac
	fi
	[ ! -e "$tn_file" ] || [ -s "$tn_file" ] || rm -f "$tn_file" 2>/dev/null || :
}

# records_note says, in one line, that the records of an earlier Tego are there and kept: the person removed Tego and kept
# them (tego uninstall asks), or reinstalls over them. Said only for a first install of the programs, never for an update.
records_note() {
	[ "${have_file:-0}" = 0 ] || return 0
	rn_runs=0
	for rn_d in "$HOME/.tego/runs"/r-*; do
		[ -d "$rn_d" ] && rn_runs=$((rn_runs + 1))
	done
	rn_what=""
	if [ "${rn_runs:-0}" -gt 0 ] 2>/dev/null; then
		if [ "$rn_runs" = 1 ]; then rn_what="the record of 1 earlier run"; else rn_what="the records of ${rn_runs} earlier runs"; fi
	fi
	if [ -d "$HOME/.config/tego/agents" ] && [ -n "$(ls "$HOME/.config/tego/agents" 2>/dev/null)" ]; then
		if [ -n "$rn_what" ]; then rn_what="${rn_what} and your saved contracts"; else rn_what="your saved contracts"; fi
	fi
	[ -z "$rn_what" ] || ok "Found ${rn_what}: kept, and used again."
}

# Everything below runs from main, called on the script's last line. Piped into sh (`curl -fsSL .../install.sh | sh`,
# the one-line install), the shell has then read the whole script before it runs any of it: a download cut short
# defines main partly or not at all and installs nothing, and no command the script starts can read the rest of the
# script from stdin, which is the pipe. The script reads nothing from stdin itself; mac_setup's questions read the
# terminal (/dev/tty).
main() {
	prog=$(basename "$0")
	# Piped into sh, $0 is the shell's own name; the messages then name the script instead.
	case "$prog" in
		sh | dash | bash | ash | ksh | zsh | busybox) prog=install.sh ;;
	esac
	# A transfer that stalls after the connection is made ends at this many seconds (curl exit 28, which the
	# callers report as the network failure it is, exit 6) instead of hanging the install.
	max_time="${TEGO_MAX_TIME:-300}"

	version="${TEGO_VERSION:-}"
	base_url="${TEGO_BASE_URL:-https://github.com/${repo_owner}/${repo_name}/releases/download}"
	# "latest" is answered by the releases/latest page's redirect to the newest tag, which needs no API call and so no API
	# rate limit; TEGO_API_URL, when given, names a JSON document with a tag_name instead (a mirror, or a test).
	api_url="${TEGO_API_URL:-}"
	latest_url="${TEGO_LATEST_URL:-https://github.com/${repo_owner}/${repo_name}/releases/latest}"
	# The address of the installer itself, for the lines that say "run it again". releases/latest never names a release
	# candidate, so a candidate's copy names its own.
	installer_url="https://github.com/${repo_owner}/${repo_name}/releases/latest/download/install.sh"
	case "$own_release" in
		v*-*) ! valid_version "$own_release" || installer_url="https://github.com/${repo_owner}/${repo_name}/releases/download/${own_release}/install.sh" ;;
	esac
	# The waits between the tries of a download that failed in a way a retry may cure (three tries in all); the tests shorten them.
	retry_waits="${TEGO_TEST_RETRY_WAIT:-2 5}"

	# die prints one line to stderr and exits with a code a caller can branch on: 2 missing dependency, 3
	# unsupported platform, 4 unsupported architecture, 5 no such release, 6 download failed, 7 checksum
	# mismatch, 8 local install step failed, 9 the release's signature or provenance did not verify.
	# The Mac setup keeps this form; on Linux every stop goes through bail (below), which says it in the Windows
	# installer's words.
	# fish_stop: ends mac_setup's fish, if one swims, and clears its line. Defined here so die can call it everywhere.
	fish_stop() {
		[ -n "${fish_pid:-}" ] || return 0
		kill "$fish_pid" 2>/dev/null || :
		wait "$fish_pid" 2>/dev/null || :
		fish_pid=""
		printf '\r\033[K'
	}
	# warn LINE: a line on stderr. While mac_setup's fish swims, one write clears the fish's line first, so the line is
	# never drawn after a fish, and the fish goes on below it.
	warn() {
		if [ -n "${fish_pid:-}" ]; then printf '\r\033[K%s\n' "$1" >&2; else printf '%s\n' "$1" >&2; fi
	}
	die() {
		fish_stop
		echo "${prog}: $1" >&2
		exit "$2"
	}

	# ---- what a person sees ----------------------------------------------------------------------------------
	# The words follow one style, the Windows installer's: plain, present tense, one idea per line, at most 90 columns,
	# no specialist words. Steps and progress go to stdout, through descriptor 3 so that a function whose answer a
	# command substitution captures can still show a line; what went wrong goes to stderr. TEGO_VERBOSE=1 adds what the
	# short flow leaves out (the tools used, the addresses, the raw words of a tool that failed).
	exec 3>&1
	verbose=0
	[ "${TEGO_VERBOSE:-}" != 1 ] || verbose=1
	live_ok=0
	if [ -t 1 ] && [ "${TERM:-dumb}" != dumb ]; then live_ok=1; fi
	live_flag=""
	# live_clear removes the progress line from a terminal (a pipe or a file never gets one).
	live_clear() {
		{ [ -n "$live_flag" ] && [ -e "$live_flag" ]; } || return 0
		rm -f "$live_flag"
		printf '\r\033[K' >&3
	}
	# live TEXT: a line rewritten in place, on a terminal only. Not while mac_setup's fish swims on that line.
	live() {
		[ "$live_ok" = 1 ] && [ -n "$live_flag" ] && [ -z "${fish_pid:-}" ] || return 0
		: >"$live_flag"
		printf '\r%s\033[K' "$1" >&3
	}
	say() {
		live_clear
		printf '%s\n' "$1" >&3
	}
	ok() {
		live_clear
		wrap "  OK " "     " "$1" >&3
	}
	# detail TEXT: a line the short flow leaves out (wrapped at 90 columns like the rest).
	detail() {
		[ "$verbose" = 1 ] || return 0
		live_clear
		wrap "  " "    " "$1" >&3
	}
	# wrap FIRST REST TEXT: TEXT in lines of at most 90 columns, the first after FIRST, the others after REST.
	wrap() {
		WRAP_TEXT=$3 awk -v first="$1" -v rest="$2" 'BEGIN {
			n = split(ENVIRON["WRAP_TEXT"], word, " ")
			line = first; fresh = 1
			for (i = 1; i <= n; i++) {
				if (!fresh && length(line) + 1 + length(word[i]) > 90) { print line; line = rest; fresh = 1 }
				line = line (fresh ? "" : " ") word[i]; fresh = 0
			}
			print line
		}'
	}
	# bail CODE WHAT DO [COMMAND [OLD]]: "X what happened." then "Do this: the one action" (and the command to type, whole,
	# on a line of its own), then the exit status. OLD is the line the Mac setup has always printed for the same stop: the
	# Mac keeps it, byte for byte, since the Mac setup shares this script's helpers.
	bail() {
		st_code=$1
		st_what=$2
		st_do=${3:-}
		st_cmd=${4:-}
		if [ "$os" = darwin ]; then
			die "${5:-$st_what $st_do $st_cmd}" "$st_code"
		fi
		live_clear
		# "Do this: run ...": a sentence that starts with a capital word begins with a small letter here (not TEGO_VERSION)
		case "$st_do" in
			[A-Z][a-z]*) st_do="$(printf '%s' "$st_do" | cut -c1 | tr '[:upper:]' '[:lower:]')$(printf '%s' "$st_do" | cut -c2-)" ;;
		esac
		{
			wrap "  X " "    " "$st_what"
			[ -z "$st_do" ] || wrap "  Do this: " "    " "$st_do"
			[ -z "$st_cmd" ] || printf '    %s\n' "$st_cmd"
		} >&2
		exit "$st_code"
	}

	case "${1:-}" in
		-h | --help)
			echo "usage: TEGO_VERSION=v0.1.0 ${prog}    (installs the given tag; unset for latest)"
			echo "       TEGO_PREFIX=DIR ${prog}        (default: \$HOME/.local/bin)"
			echo "       TEGO_VERBOSE=1 ${prog}         (says what each step does)"
			exit 0
			;;
	esac

	# ---- platform ------------------------------------------------------------------------------------------
	# Tego enforces from Landlock, cgroups and eBPF: kernel facilities a Darwin or NT kernel does not have.
	# On macOS, mac_setup sets up the Lima VM instead; elsewhere the answer is a Linux VM or WSL2.
	os_raw=$(uname -s)
	case "$os_raw" in
		Linux)
			os=linux
			say "Tego keeps AI agents inside rules and records what they do."
			;;
		Darwin) os=darwin ;;
		*)
			os=other
			bail 3 "This is ${os_raw}, not Linux, and Tego ships for Linux only." "On Windows, use the Windows line in the guide:" \
				"https://github.com/${repo_owner}/${repo_name}/blob/main/docs/INSTALL.md#windows" \
				"unsupported operating system '${os_raw}': tego ships Linux binaries only. On Windows, install inside WSL2 (a real Linux kernel) and run this script there."
			;;
	esac

	arch_raw=$(uname -m)
	case "$arch_raw" in
		x86_64 | amd64)
			arch=amd64
			arch_words="64-bit Intel or AMD"
			;;
		aarch64 | arm64)
			arch=arm64
			arch_words="64-bit ARM"
			;;
		i[3-6]86 | armv[3-7]* | arm | armhf)
			bail 4 "This is a 32-bit system (${arch_raw}), and Tego needs a 64-bit one." "Use a 64-bit Intel, AMD or ARM system." "" \
				"unsupported architecture '${arch_raw}': tego ships amd64 and arm64 only, and this is a 32-bit system"
			;;
		*) bail 4 "This computer's processor (${arch_raw}) is not supported." "Use a 64-bit Intel, AMD or ARM system." "" \
			"unsupported architecture '${arch_raw}': tego ships amd64 and arm64 only" ;;
	esac

	# WSL 1 has no Linux kernel (it translates calls for the NT kernel), so there is no Landlock, cgroup or eBPF for Tego to
	# use; WSL 2's kernel release says microsoft-standard-WSL2, WSL 1's ends in -Microsoft.
	if [ "$os" = linux ]; then
		case "$(uname -r)" in
			*-Microsoft)
				bail 3 "This is WSL 1, which has no Linux kernel for Tego to use." "Switch this Linux to WSL 2 (in PowerShell), then run the line again:" \
					"wsl --set-version <distribution> 2"
				;;
		esac
	fi

	# ---- who and where -------------------------------------------------------------------------------------
	# home_of NAME: the home folder the account database gives that account, or nothing.
	home_of() { passwd_field "$1" 6; }
	id_name=$(id -un 2>/dev/null || :)
	id_num=$(id -u 2>/dev/null || :)
	# A login with no HOME (a minimal container, a service) still has a home in the account database.
	if [ -z "${HOME:-}" ]; then
		HOME=$(home_of "$id_name")
		export HOME
	fi
	# The folder: a relative path or a leading ~ (which a quoted TEGO_PREFIX leaves unexpanded) is made absolute, so the
	# command printed at the end works from any folder.
	default_prefix=0
	prefix="${TEGO_PREFIX:-}"
	# shellcheck disable=SC2088 # a quoted ~ that was never expanded is what the "~/"* pattern matches
	case "$prefix" in
		"")
			default_prefix=1
			[ -n "${HOME:-}" ] || bail 8 "Cannot tell where to install: HOME is not set, and this account has no home folder." \
					"Run the line again with TEGO_PREFIX=/folder in front of sh, naming a folder you can write." "" \
					"HOME is not set and the account database has no home for '${id_name}'; set TEGO_PREFIX=/folder to say where to install"
			prefix="${HOME}/.local/bin"
			;;
		"~") prefix="${HOME:-}" ;;
		"~/"*) prefix="${HOME:-}/${prefix#\~/}" ;;
		/*) ;;
		*) prefix="${PWD}/${prefix}" ;;
	esac
	[ "$prefix" = / ] || prefix=${prefix%/}

	# given_settings prints the TEGO_ settings the person gave, each as NAME=value and a space, to go in front of sh in a line
	# the person types again. sudo hands the command a clean environment, so the environment of the sudo that started this
	# run is read as well (root can read it): TEGO_VERSION=v0.2.0 sudo sh is then not forgotten. A value is shown only
	# when it is safe to show (a version in its strict shape, no line break), and quoted.
	# A value is shown only when every character is printable ASCII and it holds no "!" (a shell still expands that inside
	# quotes at a prompt, and a control character would reach the terminal raw); it is single-quoted unless it is made of
	# characters no shell treats specially. Any other value is left out: given_settings skipped says which settings.
	given_settings() {
		gs_mode=${1:-line}
		gs_out=""
		gs_skipped=""
		gs_nl='
'
		gs_env=""
		gs_pid=$$
		gs_n=0
		while [ "$gs_n" -lt 4 ]; do
			gs_pid=$(sed -n 's/^PPid:[[:space:]]*//p' "/proc/${gs_pid}/status" 2>/dev/null) || break
			{ [ -n "$gs_pid" ] && [ "$gs_pid" -gt 1 ]; } 2>/dev/null || break
			gs_n=$((gs_n + 1))
			if [ "$(cat "/proc/${gs_pid}/comm" 2>/dev/null)" = sudo ]; then
				gs_env=$(tr '\0' '\n' <"/proc/${gs_pid}/environ" 2>/dev/null) || gs_env=""
				break
			fi
		done
		for gs_name in TEGO_VERSION TEGO_PREFIX TEGO_BASE_URL TEGO_LATEST_URL TEGO_API_URL TEGO_MAX_TIME TEGO_VERIFY TEGO_YES TEGO_CHECKSUMS_SHA256 TEGO_VERBOSE; do
			eval "gs_val=\${${gs_name}:-}"
			[ -n "$gs_val" ] || gs_val=$(printf '%s\n' "$gs_env" | sed -n "s/^${gs_name}=//p" | sed -n 1p)
			[ -n "$gs_val" ] || continue
			gs_show=1
			case "$gs_name" in TEGO_VERSION) valid_version "$gs_val" || gs_show=0 ;; esac
			case "$gs_val" in *"!"* | *"$gs_nl"*) gs_show=0 ;; esac
			[ "$(printf '%s' "$gs_val" | LC_ALL=C tr -d ' -~')" = "" ] || gs_show=0
			if [ "$gs_show" = 0 ]; then
				gs_skipped="${gs_skipped}${gs_skipped:+, }${gs_name}"
				continue
			fi
			case "$gs_val" in
				*[!A-Za-z0-9_./:@%+=,~-]*) gs_val="'$(printf '%s' "$gs_val" | sed "s/'/'\\\\''/g")'" ;;
			esac
			gs_out="${gs_out}${gs_name}=${gs_val} "
		done
		if [ "$gs_mode" = skipped ]; then printf '%s' "$gs_skipped"; else printf '%s' "$gs_out"; fi
	}

	# ---- root ---------------------------------------------------------------------------------------------
	# A home is written by its owner. Root, which can write anywhere, must never write, change the owner of, or run files in a
	# folder another account controls. So:
	#  - started with sudo for another account and no folder chosen: nothing is done; Tego installs into the person's own
	#    home and needs no sudo, and the line to run again without it is the whole answer (exit 2: a person must act);
	#  - root's own login with no folder chosen: installs into root's home, which must be root's own;
	#  - a folder chosen with TEGO_PREFIX: only when it and every folder above it belong to root and nobody else can write
	#    them (/usr/local/bin is one), and then no start-up file is edited and no doctor is run.
	if [ "$os" = linux ] && [ "$id_num" = 0 ]; then
		if [ "$default_prefix" = 1 ]; then
			if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
				# The line to run without sudo keeps the settings the person gave. sudo hands the command a clean environment, so
				# they are read from the environment of the sudo that started this one as well (root can read it; the values are
				# checked and quoted before they are shown).
				run_again="curl -fsSL ${installer_url} | $(given_settings)sh"
				gs_left=$(given_settings skipped)
				gs_note=""
				[ -z "$gs_left" ] || gs_note=" A setting (${gs_left}) could not be shown in the line below and must be typed again."
				bail 2 "Tego installs into your own home and needs no sudo, so nothing was installed.${gs_note}" "Run the line again as yourself, without sudo:" "$run_again"
			fi
			# shellcheck disable=SC2012 # one folder's owner; ls prints it
			home_owner=$(ls -ldn "$HOME" 2>/dev/null | awk '{print $3}')
			if [ "$home_owner" != 0 ]; then
				# NixOS has no /usr/local, so it is not named there
				if is_nixos; then
					bail 2 "You are root, but ${HOME} belongs to another account, so nothing is written there." \
						"Run the line as that account, without sudo."
				fi
				bail 2 "You are root, but ${HOME} belongs to another account, so nothing is written there." \
					"Run the line as that account, without sudo, or run it with TEGO_PREFIX=/usr/local/bin in front of sh."
			fi
		elif ! root_safe_dir "$prefix"; then
			if is_nixos; then
				bail 2 "You are root, but ${prefix} (or a folder above it) can be written by another account." \
					"Choose a folder only root can write, or run the line as yourself without sudo."
			fi
			bail 2 "You are root, but ${prefix} (or a folder above it) can be written by another account." \
				"Choose a folder only root can write, such as TEGO_PREFIX=/usr/local/bin, or run the line as yourself without sudo."
		fi
	fi

	# ---- a place to work -------------------------------------------------------------------------------------
	# The downloads go to a folder of their own: TMPDIR, else /tmp, /var/tmp or the home folder, the first that takes a
	# file. mktemp is not part of POSIX and a minimal system can lack it, so mkdir (which fails when the name is taken)
	# makes the folder then. Nothing is run from this folder, so a noexec mount there does not matter.
	workdir=""
	for work_base in "${TMPDIR:-}" /tmp /var/tmp "${HOME:-}"; do
		{ [ -n "$work_base" ] && [ -d "$work_base" ]; } || continue
		work_base=${work_base%/}
		work_try=0
		while [ -z "$workdir" ] && [ "$work_try" -lt 5 ]; do
			work_try=$((work_try + 1))
			work_dir=$(mktemp -d "${work_base}/tego-install.XXXXXX" 2>/dev/null) ||
				work_dir=$(umask 077 && mkdir "${work_base}/tego-install.$$.${work_try}" 2>/dev/null && echo "${work_base}/tego-install.$$.${work_try}") ||
				work_dir=""
			[ -n "$work_dir" ] || continue
			if : >"${work_dir}/.write-test" 2>/dev/null; then
				rm -f "${work_dir}/.write-test"
				workdir=$work_dir
			else
				rmdir "$work_dir" 2>/dev/null || :
				work_try=5
			fi
		done
		[ -z "$workdir" ] || break
	done
	[ -n "$workdir" ] || bail 8 "Cannot make a temporary folder: TMPDIR, /tmp, /var/tmp and your home all refused one." \
		"Run the line again with TMPDIR=/folder in front of sh, naming a folder you can write." "" \
		"could not make a temporary folder (TMPDIR, /tmp, /var/tmp and your home all refused one); set TMPDIR to a folder you can write"
	live_flag="${workdir}/.live"
	tmp_bin=""
	tmp_control=""
	stage=""
	term_state=""
	lima_awake=""
	cleanup() {
		cleanup_status=$?
		fish_stop
		end_background
		end_awake
		live_clear
		[ -z "${term_state:-}" ] || restore_term
		# Keep a failed Mac step's private diagnostic log at the path shown to the person.
		if [ "$cleanup_status" -eq 0 ] || [ ! -s "$workdir/install.log" ]; then
			rm -rf "$workdir"
		fi
		[ -n "$tmp_bin" ] && rm -f "$tmp_bin"
		[ -n "$tmp_control" ] && rm -f "$tmp_control"
		[ -z "${stage:-}" ] || rm -rf "$stage"
		return 0
	}
	# A download running in the background (the progress line) is ended with the install: its pid is in a file because the
	# download is started where a command substitution holds it.
	end_background() {
		[ -s "${workdir}/bg.pid" ] || return 0
		bg_pid=$(cat "${workdir}/bg.pid" 2>/dev/null) || return 0
		case "$bg_pid" in "" | *[!0-9]*) return 0 ;; esac
		kill "$bg_pid" 2>/dev/null || :
	}
	# end_awake: ends what keeps a Mac awake for this shell while Lima arrives. The shell's own end cannot be waited for:
	# the last step hands the same process to the guide or to the VM's shell (exec), which may stay open for days.
	end_awake() {
		[ -z "${lima_awake:-}" ] || kill "$lima_awake" 2>/dev/null || :
		lima_awake=""
	}
	# INT and TERM end the install as well as clean up: a trap that only cleaned up let the shell carry on with the
	# next step after the temporary directory was gone. 130 and 143 are the shell's own codes
	# for a command ended by those signals.
	trap cleanup EXIT
	trap 'cleanup; exit 130' INT
	trap 'cleanup; exit 143' TERM

	# What this run does, in one line: for whom, where, how much it downloads.
	if [ "$os" = linux ]; then
		if [ "$id_num" = 0 ] && [ "$default_prefix" != 1 ]; then
			for_whom="for every account on this computer"
		elif [ "$id_num" = 0 ]; then
			for_whom="for the root account"
		else
			for_whom="for your account"
		fi
		wrap "" "" "This installs Tego ${for_whom} in ${prefix}: about 60 MB to download." >&3
	fi

	# ---- required tools -----------------------------------------------------------------------------------
	# A downloader and a SHA-256 tool are not part of POSIX and some minimal images lack one or the other. Each has
	# stand-ins, and none of them weakens a check: every one verifies TLS, fails on an HTTP error status, follows
	# redirects only within https, and a SHA-256 tool is used only after it has hashed nothing and given the digest of
	# nothing. Everything else below (uname, awk, sed, mv, chmod) is base POSIX utilities present on any target this
	# script's own `os` check will accept.

	# pkg_install_cmd PACKAGES: the command an administrator types to install them with the package manager this system
	# has, or nothing when none of the usual ones is here.
	pkg_install_cmd() {
		if command -v apt-get >/dev/null 2>&1; then
			echo "apt-get update && apt-get install -y $1"
		elif command -v dnf >/dev/null 2>&1; then
			echo "dnf install -y $1"
		elif command -v microdnf >/dev/null 2>&1; then
			echo "microdnf install -y $1"
		elif command -v yum >/dev/null 2>&1; then
			echo "yum install -y $1"
		elif command -v zypper >/dev/null 2>&1; then
			echo "zypper --non-interactive install $1"
		elif command -v apk >/dev/null 2>&1; then
			echo "apk add $1"
		elif command -v pacman >/dev/null 2>&1; then
			echo "pacman -S --noconfirm $1"
		fi
	}
	# package_line PACKAGES: what to type, in one line, to get them: as root with the command, else with sudo in front.
	package_line() {
		pl_cmd=$(pkg_install_cmd "$1")
		[ -n "$pl_cmd" ] || return 1
		if [ "$id_num" = 0 ]; then
			echo "$pl_cmd"
		elif command -v sudo >/dev/null 2>&1; then
			echo "sudo sh -c '$pl_cmd'"
		else
			echo "(as root) $pl_cmd"
		fi
	}
	# offer_packages PACKAGES WHY NAME: installs them after a yes typed at the terminal and returns 0, or returns 1 and installs
	# nothing. Only a typed yes counts (never TEGO_YES, never a default: this changes the system, as root), and with no
	# terminal nobody is asked, so the caller prints the one command instead. The package manager's output goes to a log,
	# shown in verbose mode. WHY is a sentence for the question; NAME is what the person is asked to install.
	offer_packages() {
		op_line=$(package_line "$1") || return 1
		case "$op_line" in "(as root)"*) return 1 ;; esac
		(: </dev/tty) 2>/dev/null || return 1
		wrap "  " "  " "${2}. Tego can install ${3:-$1} for you. It would run:" >&3
		say "    ${op_line}"
		tty_ask "  Install ${3:-$1} now?" no && op_rc=0 || op_rc=$?
		[ "$op_rc" = 0 ] || return 1
		op_log="${workdir}/packages.log"
		# This shell opens the log, as the person: the elevated side is given no path. sudo's own words stay on the terminal.
		op_script="($(pkg_install_cmd "$1")) 2>&1"
		if [ "$id_num" = 0 ]; then
			sh -c "$op_script" </dev/null >"$op_log" && op_rc=0 || op_rc=$?
		else
			# shellcheck disable=SC2024 # that this shell opens the log is the point
			sudo sh -c "$op_script" </dev/null >"$op_log" && op_rc=0 || op_rc=$?
		fi
		if [ "$op_rc" != 0 ]; then
			say "  Installing ${3:-$1} did not work (exit ${op_rc})."
			[ "$verbose" != 1 ] || tail -n 3 "$op_log" | sed 's/^/    /' >&3
			return 1
		fi
		ok "Installed ${3:-$1}"
	}
	# have_ca_bundle: the system has a set of CA certificates for TLS to check a server against.
	have_ca_bundle() {
		[ -z "${SSL_CERT_FILE:-}${SSL_CERT_DIR:-}" ] || return 0
		for ca_file in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/cert.pem /etc/ssl/ca-bundle.pem \
			/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem /etc/ssl/certs/ca-bundle.crt; do
			[ -s "$ca_file" ] && return 0
		done
		return 1
	}

	# pick_downloader sets dl_tool to the first usable of curl, GNU wget and python3. A wget that is not GNU's (busybox's)
	# does not check a server's certificate, so it is not used; a GNU wget with no --https-only could follow a redirect
	# out of https, so that one is not used either.
	pick_downloader() {
		dl_tool=""
		for pd_tool in curl wget python3; do
			command -v "$pd_tool" >/dev/null 2>&1 || continue
			case "$pd_tool" in
				wget)
					wget --version 2>/dev/null | grep -q 'GNU Wget' || continue
					wget --help 2>&1 | grep -q -e '--https-only' || continue
					# no tool configuration can be left out of the check without this (a wgetrc may turn certificate checks off)
					wget --help 2>&1 | grep -q -e '--no-config' || continue
					;;
				python3) python3 -I -c 'import ssl, urllib.request' >/dev/null 2>&1 || continue ;;
			esac
			dl_tool=$pd_tool
			return 0
		done
		return 1
	}
	pick_downloader || :
	if [ -z "$dl_tool" ]; then
		offer_packages "curl ca-certificates" "This computer has no tool to download with" curl && pick_downloader || :
	fi
	if [ -z "$dl_tool" ]; then
		if pl=$(package_line "curl ca-certificates"); then
			case "$pl" in
				"(as root) "*)
					bail 2 "This computer has no tool to download with (curl, wget or python3)." "As root, install curl, then run the line again:" "${pl#"(as root) "}" \
						"none of curl, GNU wget or python3 is installed, so there is nothing to download Tego with. Install curl, then run this again: ${pl}"
					;;
			esac
			bail 2 "This computer has no tool to download with (curl, wget or python3)." "Install curl, then run the line again:" "$pl" \
				"none of curl, GNU wget or python3 is installed, so there is nothing to download Tego with. Install curl, then run this again: ${pl}"
		fi
		if is_nixos; then
			bail 2 "This computer has no tool to download with (curl, wget or python3)." "Open a shell that has curl, then run the line again in it:" "nix-shell -p curl" \
				"none of curl, GNU wget or python3 is installed, so there is nothing to download Tego with; open a shell that has curl (nix-shell -p curl) and re-run"
		fi
		bail 2 "This computer has no tool to download with (curl, wget or python3)." "Install curl (with its CA certificates), then run the line again." "" \
			"none of curl, GNU wget or python3 is installed, so there is nothing to download Tego with; install curl (with its CA certificates) and re-run"
	fi

	# sha256_run TOOL FILE prints FILE's SHA-256 as 64 hex digits and nothing else.
	sha256_run() {
		case "$1" in
			sha256sum) sha256sum "$2" | awk '{print $1}' ;;
			shasum) shasum -a 256 "$2" | awk '{print $1}' ;;
			openssl) openssl dgst -sha256 "$2" | awk '{print $NF}' ;;
			python3) python3 -I -c 'import hashlib, sys
h = hashlib.sha256()
with open(sys.argv[1], "rb") as f:
    for b in iter(lambda: f.read(1 << 20), b""):
        h.update(b)
print(h.hexdigest())' "$2" ;;
		esac
	}
	# The tool used is the first that gives the SHA-256 of nothing right: a shasum with no perl, an openssl that prints
	# another format or a python3 with no hashlib is passed over, never trusted.
	sha_tool=""
	for st in sha256sum shasum openssl python3; do
		command -v "$st" >/dev/null 2>&1 || continue
		if [ "$(sha256_run "$st" /dev/null 2>/dev/null)" = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 ]; then
			sha_tool=$st
			break
		fi
	done
	if [ -z "$sha_tool" ]; then
		if pl=$(package_line coreutils); then
			case "$pl" in
				"(as root) "*)
					bail 2 "This computer has no tool to check downloads with." "As root, install coreutils, then run the line again:" "${pl#"(as root) "}" \
						"no SHA-256 tool found (need sha256sum, shasum, openssl or python3); install one (coreutils has sha256sum) and re-run"
					;;
			esac
			bail 2 "This computer has no tool to check downloads with." "Install coreutils, then run the line again:" "$pl" \
				"no SHA-256 tool found (need sha256sum, shasum, openssl or python3); install one (coreutils has sha256sum) and re-run"
		fi
		bail 2 "This computer has no tool to check downloads with." "Install coreutils (it has sha256sum), then run the line again." "" \
			"no SHA-256 tool found (need sha256sum, shasum, openssl or python3); install one (coreutils has sha256sum) and re-run"
	fi
	if [ "$os" = linux ]; then
		ok "This system can run Tego (Linux, ${arch_words})"
		detail "Downloads with ${dl_tool}, checks them with ${sha_tool}."
	fi
	sha256_of() { sha256_run "$sha_tool" "$1"; }

	# ---- fetching ------------------------------------------------------------------------------------------
	# fetch_once URL DEST: one try, printing "<exit>:<HTTP status>" in curl's terms whichever tool made it. curl -f reports
	# every HTTP error as exit 22, so the status is read with -w, and the callers below judge the pair: a 404 or 410 (or
	# a missing file under a file:// mirror, exit 37) says the thing is not there, while any other status and any
	# failure to connect say nothing about the tag, and telling the user their tag is wrong on a 403, a 500 or a 503
	# sends them looking in the wrong place. 7 and 28 are a connection that did not happen or took too long, 23 a
	# download that could not be written, 35 to 91 the TLS ones, 1 anything else.
	# file_size FILE: its size in bytes (ls and awk are already needed, so no further tool).
	file_size() {
		# shellcheck disable=SC2012 # one file's size; ls prints it
		ls -ln "$1" 2>/dev/null | awk '{print $5; exit}'
	}
	# watch_download PID TOOL ERRFILE DEST: while the download PID runs, a line on the terminal says how far it is: curl's own
	# percent (read from the bar it draws into ERRFILE), the percent of the length a GNU wget printed, or, where the length
	# is not known (python3), the megabytes so far. The line is dl_live's words.
	watch_download() {
		while kill -0 "$1" 2>/dev/null; do
			wd_text=""
			case "$2" in
				curl)
					wd_pct=$(tail -c 300 "$3" 2>/dev/null | tr '\r' '\n' | sed -n 's/.*[ #]\([0-9][0-9]*\)\.[0-9]%.*/\1/p' | tail -n 1)
					[ -z "$wd_pct" ] || wd_text="${wd_pct}%"
					;;
				wget)
					wd_total=$(sed -n 's/^ *[Cc]ontent-[Ll]ength: *\([0-9][0-9]*\).*/\1/p' "$3" 2>/dev/null | tail -n 1)
					wd_have=$(file_size "$4")
					if [ -n "$wd_total" ] && [ "$wd_total" -gt 0 ] 2>/dev/null && [ -n "$wd_have" ]; then
						wd_text="$((wd_have * 100 / wd_total))%"
					fi
					;;
				*)
					wd_have=$(file_size "$4")
					[ -z "$wd_have" ] || wd_text="$((wd_have / 1048576)) MB so far"
					;;
			esac
			live "  ${dl_live}${wd_text:+: ${wd_text}}"
			sleep 0.2 2>/dev/null || sleep 1
		done
		live_clear
	}
	fetch_curl() {
		set +e
		# --proto keeps a base URL, and --proto-redir a redirect, inside https (a file:// base is the tests' local mirror, and
		# a redirect can never reach it). -q is first so that no ~/.curlrc (which can say "insecure") is read.
		case "$1" in file://*) protocols='=file' ;; *) protocols='=https' ;; esac
		if [ "${TEGO_HOST_KIND:-}" = windows ] && [ "${TEGO_TEST_HTTP:-}" = 1 ] && [ -n "${TEGO_CHECKSUMS_SHA256:-}" ]; then
			protocols='=https,http'
		fi
		# curl's own error line (its first line only) is kept for the last try (fetch shows it in verbose mode): a retry says what
		# it is doing in one line of its own. With a progress line (a terminal, a download that is shown) curl draws its bar
		# into the error file, which watch_download turns into a percent line, and the answer comes through a file.
		if [ "${dl_live:-}" != "" ] && [ "$live_ok" = 1 ]; then
			curl -q -fL -# --proto "$protocols" --proto-redir '=https' --connect-timeout 10 --max-time "$max_time" -o "$2" -w '%{http_code}' "$1" \
				>"${workdir}/curl.status" 2>"${workdir}/curl.err" &
			echo "$!" >"${workdir}/bg.pid"
			watch_download "$!" curl "${workdir}/curl.err" "$2"
			wait "$(cat "${workdir}/bg.pid")"
			fetched_rc=$?
			fetched_status=$(cat "${workdir}/curl.status" 2>/dev/null)
			: >"${workdir}/bg.pid"
			tr '\r' '\n' <"${workdir}/curl.err" | grep '^curl:' | tail -n 1 >"${workdir}/curl.err.1" || :
			mv -f "${workdir}/curl.err.1" "${workdir}/curl.err"
		else
			fetched_status=$(curl -q -fsSL --proto "$protocols" --proto-redir '=https' --connect-timeout 10 --max-time "$max_time" -o "$2" -w '%{http_code}' "$1" 2>"${workdir}/curl.err")
			fetched_rc=$?
		fi
		set -e
		echo "${fetched_rc}:${fetched_status}"
	}
	# wget_run URL DEST: one request, never following a redirect (GNU wget's --https-only does not stop a redirect to http), no
	# wgetrc read (it can say check_certificate = off). Sets wh_rc, wh_status and wh_loc (the Location header, if any).
	# SSL_CERT_FILE, which OpenSSL builds of wget read themselves, is passed as the CA file so that every build reads it.
	wget_run() {
		wr_dest=$2
		set -- --no-config -q -S --https-only --max-redirect=0 --tries=1 --timeout=10 -O "$2" "$1"
		[ -z "${SSL_CERT_FILE:-}" ] || set -- --ca-certificate="$SSL_CERT_FILE" "$@"
		if [ "${dl_live:-}" != "" ] && [ "$live_ok" = 1 ] && [ "$wr_dest" != /dev/null ]; then
			if command -v timeout >/dev/null 2>&1; then
				timeout "$max_time" wget "$@" 2>"${workdir}/wget.err" &
			else
				wget "$@" 2>"${workdir}/wget.err" &
			fi
			echo "$!" >"${workdir}/bg.pid"
			watch_download "$!" wget "${workdir}/wget.err" "$wr_dest"
			wait "$(cat "${workdir}/bg.pid")"
			wh_rc=$?
			: >"${workdir}/bg.pid"
		elif command -v timeout >/dev/null 2>&1; then
			timeout "$max_time" wget "$@" 2>"${workdir}/wget.err"
			wh_rc=$?
		else
			wget "$@" 2>"${workdir}/wget.err"
			wh_rc=$?
		fi
		wh_status=$(sed -n 's/^ *HTTP\/[0-9.]* \([0-9][0-9][0-9]\).*/\1/p' "${workdir}/wget.err" | tail -n 1)
		wh_loc=$(sed -n 's/^ *[Ll]ocation: *\([^ ]*\).*/\1/p' "${workdir}/wget.err" | tail -n 1 | tr -d '\r')
	}
	# wget_next URL LOCATION: the https address a redirect names (an absolute https one, or a path on the same host), or
	# nothing: a redirect to http, or to anything else, is refused.
	wget_next() {
		case "$2" in
			https://*) echo "$2" ;;
			/[!/]*) echo "$(host_of "$1")$2" ;;
		esac
	}
	fetch_wget() {
		set +e
		fw_url=$1
		fw_hops=0
		while :; do
			case "$fw_url" in https://*) ;; *) echo "1:000"; return 0 ;; esac
			wget_run "$fw_url" "$2"
			case "$wh_rc:$wh_status" in
				0:30[1237] | 0:308 | 8:30[1237] | 8:308)
					fw_hops=$((fw_hops + 1))
					fw_next=$(wget_next "$fw_url" "$wh_loc")
					if [ -z "$fw_next" ] || [ "$fw_hops" -gt 5 ]; then echo "1:000"; return 0; fi
					fw_url=$fw_next
					continue
					;;
			esac
			break
		done
		case "$wh_rc" in
			0) echo "0:${wh_status:-200}" ;;
			8) echo "22:${wh_status:-000}" ;;
			4) echo "7:000" ;;
			5) echo "60:000" ;;
			3) echo "23:000" ;;
			124) echo "28:000" ;;
			*) echo "1:000" ;;
		esac
	}
	fetch_python() {
		set +e
		if [ "${dl_live:-}" != "" ] && [ "$live_ok" = 1 ]; then
			python_run "$1" "$2" >"${workdir}/py.out" &
			echo "$!" >"${workdir}/bg.pid"
			watch_download "$!" python "${workdir}/py.out" "$2"
			wait "$(cat "${workdir}/bg.pid")"
			: >"${workdir}/bg.pid"
			python_got=$(cat "${workdir}/py.out" 2>/dev/null)
		else
			python_got=$(python_run "$1" "$2")
		fi
		set -e
		echo "${python_got:-1:000}"
	}
	python_run() {
		python3 -I -c '
import signal, socket, ssl, sys, urllib.error, urllib.request

url, dest, limit = sys.argv[1], sys.argv[2], int(sys.argv[3])


def done(rc, status="000"):
    print("%d:%s" % (rc, status))
    sys.exit(0)


class SameScheme(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.lower().startswith("https://"):
            done(1)  # a redirect out of https is refused, as curl --proto-redir =https refuses it
        return super().redirect_request(req, fp, code, msg, headers, newurl)


if not url.startswith(("https://", "file://")):
    done(1)
signal.signal(signal.SIGALRM, lambda *a: done(28))
signal.alarm(limit)
try:
    with urllib.request.build_opener(SameScheme).open(url, timeout=10) as r:
        status = getattr(r, "status", None) or 200
        try:
            f = open(dest, "wb")
        except OSError:
            done(23)
        with f:
            while True:
                b = r.read(1 << 20)
                if not b:
                    break
                try:
                    f.write(b)
                except OSError:
                    done(23)
    done(0, status)
except urllib.error.HTTPError as e:
    done(22, e.code)
except urllib.error.URLError as e:
    why = e.reason
    if isinstance(why, FileNotFoundError):
        done(37)
    if isinstance(why, ssl.SSLError):
        done(60)
    if isinstance(why, (socket.timeout, TimeoutError)):
        done(28)
    done(7)
except (socket.timeout, TimeoutError):
    done(28)
except ssl.SSLError:
    done(60)
except OSError:
    done(56)
except Exception:
    done(18)
' "$1" "$2" "$max_time" 2>/dev/null
	}
	fetch_once() {
		case "$dl_tool" in
			curl) fetch_curl "$1" "$2" ;;
			wget) fetch_wget "$1" "$2" ;;
			python3) fetch_python "$1" "$2" ;;
		esac
	}
	# fail_words ANSWER: the plain words for an answer a retry may cure.
	fail_words() {
		case "$1" in
			7:*) echo "could not connect" ;;
			6:*) echo "could not resolve the host name" ;;
			28:*) echo "timed out" ;;
			22:429) echo "the server said to slow down (HTTP 429)" ;;
			22:*) echo "the server answered HTTP ${1#*:}" ;;
			*) echo "the transfer broke off" ;;
		esac
	}
	# fail_plain ANSWER: the same, in the words the Linux flow shows.
	fail_plain() {
		case "$1" in
			7:*) echo "could not connect" ;;
			6:*) echo "could not find the server" ;;
			28:*) echo "it took too long" ;;
			22:429) echo "too many requests (HTTP 429)" ;;
			22:*) echo "server error (HTTP ${1#*:})" ;;
			*) echo "the connection broke off" ;;
		esac
	}
	# fetch URL DEST [WHAT]: fetch_once, tried up to three times with a longer wait between tries (retry_waits), and only
	# when a retry may cure it: no connection, a timeout, a broken transfer, a server error or HTTP 429. A 404, a TLS
	# refusal or a full disk is the same the next time and is returned at once. Each retry says so in one line.
	fetch() {
		fe_url=$1
		fe_dest=$2
		fe_what=${3:-$(basename "$1")}
		fe_left=$retry_waits
		fe_try=1
		# shellcheck disable=SC2086 # the waits are a list of words
		set -- $retry_waits
		fe_total=$(($# + 1))
		while :; do
			fe_got=$(fetch_once "$fe_url" "$fe_dest")
			case "$fe_got" in
				6:* | 7:* | 18:* | 28:* | 52:* | 55:* | 56:* | 22:429 | 22:5[0-9][0-9]) ;;
				*) break ;;
			esac
			[ -n "$fe_left" ] || break
			fe_wait=${fe_left%% *}
			case "$fe_left" in *" "*) fe_left=${fe_left#* } ;; *) fe_left="" ;; esac
			fe_try=$((fe_try + 1))
			if [ "$os" = linux ]; then
				wrap "  " "    " "The download stopped: $(fail_plain "$fe_got"). Trying again in ${fe_wait} seconds (try ${fe_try} of ${fe_total})." >&3
				detail "(it was ${fe_what}, ${fe_url})"
			else
				warn "${prog}: ${fe_what}: $(fail_words "$fe_got"); trying again in ${fe_wait}s (try ${fe_try} of ${fe_total})"
			fi
			sleep "$fe_wait"
		done
		# curl's own error line is shown once, for the last try: always on the Mac, in verbose mode on Linux
		case "$fe_got" in
			0:*) ;;
			*)
				if [ "$os" != linux ]; then
					[ ! -s "${workdir}/curl.err" ] || sed -n 1p "${workdir}/curl.err" >&2
				elif [ "$verbose" = 1 ] && [ -s "${workdir}/curl.err" ]; then
					sed -n 1p "${workdir}/curl.err" | sed 's/^/  Detail: /' >&2
				fi
				;;
		esac
		echo "$fe_got"
	}
	# redirect_of URL: where the page redirects to, which is how GitHub's releases/latest names the newest tag. Prints
	# "<exit>:<HTTP status>" and then the Location (empty when there is none).
	redirect_of() {
		set +e
		case "$dl_tool" in
			curl)
				ro_out=$(curl -q -sS --proto '=https' --proto-redir '=https' --connect-timeout 10 --max-time "$max_time" -o /dev/null -w '%{http_code} %{redirect_url}' "$1")
				ro_rc=$?
				[ "$ro_rc" != 22 ] || ro_rc=0
				echo "${ro_rc}:${ro_out%% *}"
				case "$ro_out" in *" "*) echo "${ro_out#* }" ;; *) echo "" ;; esac
				;;
			wget)
				case "$1" in https://*) ;; *) echo "1:000"; echo ""; set -e; return 0 ;; esac
				wget_run "$1" /dev/null
				case "$wh_rc" in
					0 | 8) echo "0:${wh_status:-000}" ;;
					4) echo "7:000" ;;
					5) echo "60:000" ;;
					*) echo "1:000" ;;
				esac
				echo "$wh_loc"
				;;
			python3)
				python3 -I -c '
import socket, ssl, sys, urllib.error, urllib.request


class Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):
        return None


try:
    r = urllib.request.build_opener(Stay).open(sys.argv[1], timeout=10)
    print("0:%s\n" % (getattr(r, "status", None) or 200))
except urllib.error.HTTPError as e:
    print("0:%d\n%s" % (e.code, e.headers.get("Location", "")))
except urllib.error.URLError as e:
    print("%d:000\n" % (60 if isinstance(e.reason, ssl.SSLError) else 7))
except Exception:
    print("1:000\n")
' "$1" 2>/dev/null || { echo "1:000"; echo ""; }
				;;
		esac
		set -e
	}
	# looks_html FILE: the file begins with "<", as a web page does: a login page of a network, or a proxy's error page.
	looks_html() {
		[ "$(od -An -tx1 -N1 "$1" 2>/dev/null | tr -d ' \n')" = 3c ]
	}
	# host_of is a URL's scheme and host, which is all a network failure's message needs.
	host_of() {
		echo "$1" | sed -E 's#(https?://[^/]+).*#\1#'
	}
	# via names the HTTP proxy the environment hands the downloader, without any credentials in it, for a message about a
	# connection that did not happen.
	# host_name is the name of a URL's host: what a person reads as "github.com".
	host_name() {
		case "$1" in
			http://* | https://*) hn=$(echo "$1" | sed -E 's#^[a-z]+://([^/:]*).*#\1#') ;;
			*) hn="" ;;
		esac
		echo "${hn:-the server}"
	}
	via() {
		via_proxy=${https_proxy:-${HTTPS_PROXY:-}}
		[ -z "$via_proxy" ] || printf ' (through the proxy %s)' "$(printf '%s' "$via_proxy" | sed 's#//[^/@]*@#//#')"
	}

	# no_latest takes bail's words for a latest release that could not be learned. It stops with them, unless this
	# installer has a release of its own to fall back on: then nothing is said here and the caller goes on.
	no_latest() { [ -n "$own_release" ] || bail "$@"; }

	# latest_release sets version to the latest published release, or returns 1 (see no_latest).
	latest_release() {
		if [ -n "$api_url" ]; then
			meta="${workdir}/latest.json"
			# GitHub answers /releases/latest with 404 while a repository has no release, and with 403 or 429 when
			# its unauthenticated rate limit is spent, which is common on a shared CI address.
			got=$(fetch "$api_url" "$meta" "the latest release")
			case "$got" in
				0:*) ;;
				22:404 | 22:410 | 37:*)
					no_latest 5 "There is no published release to install yet." "Run the line again once one exists, or name a version: TEGO_VERSION=vX.Y.Z in front of sh." "" \
						"${repo_owner}/${repo_name} has no published release yet (${api_url} names none); set TEGO_VERSION=vX.Y.Z once one exists"
					return 1
					;;
				22:*)
					no_latest 6 "The list of releases answered HTTP ${got#*:} (403 and 429 mean too many requests)." "Try again later, or name a version: TEGO_VERSION=vX.Y.Z in front of sh." "" \
						"${api_url} answered HTTP ${got#*:} when asked for the latest release (403 and 429 are GitHub's rate limit); try again later, or set TEGO_VERSION=vX.Y.Z to skip the lookup"
					return 1
					;;
				*)
					no_latest 6 "Cannot reach $(host_name "$api_url")$(via) to find the latest release." "Check your internet connection, then run the line again." "" \
						"could not reach $(host_of "$api_url")$(via) to find the latest release (exit ${got%%:*}); check the network, or set TEGO_VERSION=vX.Y.Z to skip the lookup"
					return 1
					;;
			esac
			# No jq dependency: one field, pulled with the tools already required above.
			version=$(grep -m1 '"tag_name"' "$meta" | sed -E 's/.*"tag_name":[[:space:]]*"([^"]+)".*/\1/')
			if [ -z "$version" ]; then
				no_latest 5 "There is no published release to install yet." "Run the line again once one exists, or name a version: TEGO_VERSION=vX.Y.Z in front of sh." "" \
					"${repo_owner}/${repo_name} has no published release yet (GitHub API returned no tag_name); set TEGO_VERSION=vX.Y.Z once one exists"
				return 1
			fi
			valid_version "$version" && return 0
			no_latest 5 "The list of releases named a latest release that is not a release version." "Name the version yourself: TEGO_VERSION=vX.Y.Z in front of sh." "" \
				"${api_url} named a latest release that is not a release version; set TEGO_VERSION=vX.Y.Z to skip the lookup"
			return 1
		fi
		# The releases/latest page answers with a redirect to the newest tag's page: no API, no rate limit.
		lookup_try=1
		lookup_total=$(($(echo "$retry_waits" | awk '{print NF}') + 1))
		lookup_left=$retry_waits
		while :; do
			lookup=$(redirect_of "$latest_url")
			got=$(echo "$lookup" | sed -n 1p)
			case "$got" in 7:* | 28:* | 6:* | 0:5[0-9][0-9] | 0:429) ;; *) break ;; esac
			[ -n "$lookup_left" ] || break
			lookup_wait=${lookup_left%% *}
			case "$lookup_left" in *" "*) lookup_left=${lookup_left#* } ;; *) lookup_left="" ;; esac
			lookup_try=$((lookup_try + 1))
			case "$got" in 0:*) lookup_why="22:${got#*:}" ;; *) lookup_why=$got ;; esac
			if [ "$os" = linux ]; then
				wrap "  " "    " "The lookup stopped: $(fail_plain "$lookup_why"). Trying again in ${lookup_wait} seconds (try ${lookup_try} of ${lookup_total})." >&3
			else
				warn "${prog}: the latest release: $(fail_words "$lookup_why"); trying again in ${lookup_wait}s (try ${lookup_try} of ${lookup_total})"
			fi
			sleep "$lookup_wait"
		done
		location=$(echo "$lookup" | sed -n 2p)
		case "$got" in
			0:301 | 0:302 | 0:303 | 0:307 | 0:308) ;;
			0:404 | 0:410 | 37:*)
				no_latest 5 "There is no published release to install yet." "Run the line again once one exists, or name a version: TEGO_VERSION=vX.Y.Z in front of sh." "" \
					"${repo_owner}/${repo_name} has no published release yet (${latest_url} names none); set TEGO_VERSION=vX.Y.Z once one exists"
				return 1
				;;
			0:2[0-9][0-9])
				no_latest 6 "A web page answered instead of GitHub: a network login page or a proxy is in the way." "Sign in to the network (or fix the proxy), then run the line again." "" \
					"${latest_url} answered with a page, not the redirect to the newest release: a login page of a network or proxy is the usual cause. Sign in to the network, or set TEGO_VERSION=vX.Y.Z to skip the lookup"
				return 1
				;;
			0:[1-9][0-9][0-9])
				no_latest 6 "GitHub answered HTTP ${got#*:} when asked for the latest release." "Try again later, or name a version: TEGO_VERSION=vX.Y.Z in front of sh." "" \
					"${latest_url} answered HTTP ${got#*:} when asked for the latest release; try again later, or set TEGO_VERSION=vX.Y.Z to skip the lookup"
				return 1
				;;
			*)
				no_latest 6 "Cannot reach $(host_name "$latest_url")$(via) to find the latest release." "Check your internet connection, then run the line again." "" \
					"could not reach $(host_of "$latest_url")$(via) to find the latest release (exit ${got%%:*}); check the network, or set TEGO_VERSION=vX.Y.Z to skip the lookup"
				return 1
				;;
		esac
		# Only the redirect GitHub's own releases page gives is a release: exactly <releases page>/tag/<version>, with the
		# same host, owner and repository this installer was published for, and a version of the one strict shape.
		tag_prefix="${latest_url%/latest}/tag/"
		case "$location" in
			"${tag_prefix}"*) version=${location#"$tag_prefix"} ;;
			*) version="" ;;
		esac
		valid_version "$version" && return 0
		no_latest 5 "GitHub's answer did not name a release of ${repo_owner}/${repo_name}." "Name the version yourself: TEGO_VERSION=vX.Y.Z in front of sh." "" \
			"${latest_url} redirected to ${location:-nothing}, which is not a release of ${repo_owner}/${repo_name}; set TEGO_VERSION=vX.Y.Z to skip the lookup"
		return 1
	}

	# newest_release sets version to the newer, by SemVer precedence, of the latest published release and the release this
	# installer belongs to: a candidate's install line installs the candidate, and a copy saved long ago installs today's
	# release. Its own release is the answer too when the latest cannot be learned. tag_is names which one it took.
	newest_release() {
		if [ -n "$own_release" ] && ! valid_version "$own_release"; then
			bail 5 "This copy of the installer names a release that is not a release version." "Download the installer again, or name a version: TEGO_VERSION=vX.Y.Z in front of sh." "" \
				"this installer's own release is not a release version; download the installer again, or set TEGO_VERSION=vX.Y.Z"
		fi
		# With a release to fall back on, an answer that does not come is waited for half a minute, not five.
		lookup_max=$max_time
		[ -z "$own_release" ] || max_time=${TEGO_MAX_TIME:-30}
		latest_release || version=""
		max_time=$lookup_max
		[ -n "$own_release" ] || return 0
		if [ -z "$version" ]; then
			own_line="  GitHub did not name the latest version. Installing ${own_release}, the release this installer belongs to."
			# While mac_setup's fish swims, one write clears its line first.
			if [ -n "${fish_pid:-}" ]; then printf '\r\033[K%s\n' "$own_line"; else say "$own_line"; fi
		elif ! semver_older "$version" "$own_release"; then
			return 0
		fi
		latest_seen=$version
		version=$own_release
		tag_is="This installer's release"
	}

	# Shared release selection and verification for Linux binaries and the Mac VM template.
	prepare_release() {
		version_from_latest=0
		tag_is="The latest release"
		# The latest release's name, when this installer's own is taken although it is newer.
		latest_seen=""
		# Another source than the usual one is said in the ordinary output: it comes from the environment, where a line
		# somebody else wrote may have put it.
		if [ -n "${TEGO_BASE_URL:-}${TEGO_LATEST_URL:-}${TEGO_API_URL:-}" ]; then
			case "$base_url" in http://* | https://*) from=$(host_name "$base_url") ;; *) from="a file address" ;; esac
			from_line="The download comes from ${from}"
			[ -z "${TEGO_BASE_URL:-}" ] || from_line="${from_line}, as TEGO_BASE_URL says"
			asked=${api_url:-${TEGO_LATEST_URL:-}}
			if [ -z "$version" ] && [ -n "$asked" ]; then
				case "$asked" in http://* | https://*) asked=$(host_name "$asked") ;; *) asked="a file address" ;; esac
				from_line="${from_line}; the newest version is read from ${asked}"
			fi
			wrap "  " "  " "${from_line}." >&3
		fi
		# One strict pattern for every version that goes into a URL or a file name, whether the person typed it or an answer
		# from the network named it.
		if [ -n "$version" ] && ! valid_version "$version"; then
			bail 2 "TEGO_VERSION is not a release version." "Write it like v0.2.0, or v0.2.0-rc.1 for a pre-release." "" \
				"TEGO_VERSION is not a release version: write it like v0.2.0, or v0.2.0-rc.1 for a pre-release"
		fi
		if [ -z "$version" ]; then
			version_from_latest=1
			newest_release
		fi
		case "$version" in
			v*) tag="$version" ;;
			*) tag="v${version}" ;;
		esac
		version_no_v="${tag#v}"

		# What is installed here already (Linux). The installed tego says its own version; a copy that does not run says
		# nothing, and is simply replaced. A release the person did not name, older than the tego already here, is not
		# installed over it without a typed yes: whoever answers for the releases page could otherwise walk a person back to
		# an older genuine release. A version the person names is theirs.
		already=0
		same_check=0
		if [ "$os" = linux ]; then
			have_ver=""
			have_file=0
			if [ -f "${prefix}/tego" ] && [ ! -L "${prefix}/tego" ] && [ -x "${prefix}/tego" ]; then
				have_file=1
				have_out=$("${prefix}/tego" version </dev/null 2>/dev/null) || have_out=""
				have_ver=$(printf '%s\n' "$have_out" | sed -n 's/^tego=//p' | sed -n 1p)
			fi
			if [ "$version_from_latest" = 1 ] && valid_version "$have_ver" && semver_older "$tag" "$have_ver"; then
				if (: </dev/tty) 2>/dev/null; then
					wrap "  " "  " "${tag_is} (${tag}) is older than the Tego you have (${have_ver})." >&3
				fi
				tty_ask "  Install ${tag} over it?" no && older_rc=0 || older_rc=$?
				[ "$older_rc" = 0 ] || bail 2 "${tag_is} (${tag}) is older than the Tego you have (${have_ver}), so nothing was changed." \
					"To install ${tag} anyway, run the line again with TEGO_VERSION=${tag} in front of sh."
			fi
			if valid_version "$have_ver"; then
				if [ "${have_ver#v}" = "$version_no_v" ]; then
					# The same version: what the installed tego says about itself proves nothing, so "up to date" is a checked
					# statement. Only the release's list of checksums is fetched (and its signature checked as for any install);
					# when both installed programs match its entries for this architecture nothing else is downloaded, and
					# any difference puts both programs right with the normal install. A pinned checksums digest (the Windows
					# setup's) always installs.
					if [ -n "${TEGO_CHECKSUMS_SHA256:-}" ]; then
						say "  Already installed: repairing ${tag}"
					else
						same_check=1
					fi
				elif semver_older "$have_ver" "$tag"; then
					say "  Already installed: updating ${have_ver} to ${tag}"
				else
					say "  Already installed: replacing ${have_ver} with the older ${tag}"
				fi
			elif [ "$have_file" = 1 ]; then
				say "  Found a tego here that does not run: replacing it"
			fi
		fi

		# Matches the archives.name_template in .goreleaser.yaml exactly (one per binary of its tego archive): change one,
		# change the other.
		archive="tego_${version_no_v}_${os}_${arch}"
		[ "$os" != darwin ] || archive=tego.yaml
		control="tego-control_${version_no_v}_${os}_${arch}"
		checksums="tego_${version_no_v}_checksums.txt"
		archive_path="${workdir}/${archive}"
		control_path="${workdir}/${control}"
		checksums_path="${workdir}/${checksums}"

		# The words for each file in a message: the Mac setup's own, and the Linux flow's.
		if [ "$os" = linux ]; then
			lbl_archive="Tego"
			lbl_sums="the list of checksums"
			lbl_control="the second part of Tego"
		else
			lbl_archive="the ${os}/${arch} archive"
			lbl_sums="the checksums file"
			lbl_control="the ${os}/${arch} tego-control"
		fi

		# download fetches one release asset. Only an asset that is not there (fetch says which answers mean that)
		# is a question about the tag, exit 5; the server's own trouble, named by its status, and a network failure
		# are exit 6, which a retry may cure.
		download() {
			url="$1"
			dest="$2"
			label="$3"
			ca_offered=0
			while :; do
				got=$(fetch "$url" "$dest" "$label")
				case "$got" in
					0:*) return 0 ;;
					22:404 | 22:410 | 37:*)
						# The installer's own release, taken because no newer one was named: leaving TEGO_VERSION out would
						# only pick it again.
						if [ "$tag_is" = "This installer's release" ]; then
							newest_installer="curl -fsSL https://github.com/${repo_owner}/${repo_name}/releases/latest/download/install.sh | sh"
							bail 5 "There is no release ${tag} to download. This copy of the installer belongs to it." \
								"Name a version: TEGO_VERSION=${latest_seen:-vX.Y.Z} in front of sh. Or run the newest installer:" "$newest_installer" \
								"no release found at ${url}, the release this installer belongs to; set TEGO_VERSION=${latest_seen:-vX.Y.Z}, or run ${newest_installer}"
						fi
						bail 5 "There is no release ${tag} to download." "Check the version in TEGO_VERSION, or leave TEGO_VERSION out to install the latest." "" \
							"no release found at ${url} — is '${tag}' a real tego release? Check TEGO_VERSION, or unset it to install the latest"
						;;
					22:429 | 22:5[0-9][0-9])
						bail 6 "GitHub had a problem (HTTP ${got#*:}) while sending ${label}." "Wait a few minutes, then run the line again." "" \
							"the server answered HTTP ${got#*:} for ${label} at ${url}; try again later"
						;;
					22:*)
						bail 6 "The server refused the download (HTTP ${got#*:})." "Check that your network allows $(host_name "$url"), then run the line again." "" \
							"the server answered HTTP ${got#*:} for ${label} at ${url}; try again later"
						;;
					6:* | 7:* | 18:* | 28:* | 52:* | 55:* | 56:*)
						bail 6 "Cannot reach $(host_name "$url")$(via)." "Check your internet connection, then run the line again." "" \
							"could not reach $(host_of "$url")$(via) to download ${label}; check the network and try again"
						;;
					23:*)
						bail 8 "Cannot save the download in ${workdir}: the disk may be full or read-only." "Run the line again with TMPDIR=/folder in front of sh, naming a folder with about 150 MB free." "" \
							"could not save ${label} in ${workdir} (is the disk full, or the folder read-only?); set TMPDIR to a folder with about 150 MB free and run this again"
						;;
					35:* | 51:* | 58:* | 59:* | 60:* | 77:* | 80:* | 82:* | 83:* | 90:* | 91:*)
						# A missing CA bundle is the one cause this can mend, and only after a yes at the terminal.
						if [ "$ca_offered" = 0 ] && ! have_ca_bundle; then
							ca_offered=1
							if offer_packages ca-certificates "This computer has no CA certificates, so a secure connection cannot be checked" "the CA certificates"; then
								continue
							fi
						fi
						if have_ca_bundle; then
							bail 6 "Cannot make a secure connection to $(host_name "$url"). The clock is the usual cause: this computer says $(date -u '+%Y-%m-%d %H:%M') UTC." \
								"If that is wrong, set the clock, then run the line again:" "sudo timedatectl set-ntp true" \
								"could not make a secure connection to $(host_of "$url") for ${label} (TLS error ${got%%:*}). A wrong clock is the usual cause: this machine says $(date -u '+%Y-%m-%d %H:%M') UTC; if that is wrong, set the clock (sudo timedatectl set-ntp true) and run this again"
						fi
						pl=$(package_line ca-certificates) || pl="install your system's ca-certificates package"
						bail 6 "Cannot make a secure connection to $(host_name "$url"): this computer has no CA certificates." "Install them, then run the line again:" "$pl" \
							"could not make a secure connection to $(host_of "$url") for ${label} (TLS error ${got%%:*}): this system has no CA certificates. Install them, then run this again: ${pl}"
						;;
					*)
						bail 6 "The download failed (code ${got%%:*})." "Run the line again. If it keeps failing, run it with TEGO_VERBOSE=1 in front of sh." "" \
							"download of ${label} failed (exit ${got%%:*}): ${url}"
						;;
				esac
			done
		}

		# The progress line (a terminal only) names the release and which of the two programs is on its way.
		if [ "$same_check" = 1 ]; then
			# Only the list of checksums: when it cannot be had, "up to date" is not claimed.
			got=$(fetch "${base_url}/${tag}/${checksums}" "$checksums_path" "$lbl_sums")
			case "$got" in
				0:*) ;;
				22:404 | 22:410 | 37:*)
					bail 5 "Tego ${tag} is installed, but the release has no list of checksums to check it against." \
						"Check that ${tag} is a release (TEGO_VERSION), then run the line again."
					;;
				*)
					bail 6 "Tego ${tag} is installed, but it could not be checked against the release ($(fail_plain "$got"))." \
						"Check your internet connection, then run the line again."
					;;
			esac
		else
			[ "$os" != linux ] || dl_live="Downloading Tego ${tag} (1 of 2)"
			download "${base_url}/${tag}/${archive}" "$archive_path" "$lbl_archive"
			dl_live=""
			detail "Downloaded ${base_url}/${tag}/${archive}"
			download "${base_url}/${tag}/${checksums}" "$checksums_path" "$lbl_sums"
		fi
		# A network that answers every address with its own page (a login page, a proxy's refusal) is not a release:
		# say that, not that the release is incomplete.
		if ! grep -Eq '^[0-9a-f]{64}[ *]' "$checksums_path" 2>/dev/null; then
			if looks_html "$checksums_path"; then
				bail 6 "A web page came back instead of the list of checksums: a network login page or a proxy is in the way." \
					"Sign in to the network (or fix the proxy), then run the line again." "" \
					"the answer for the checksums file at ${base_url}/${tag}/${checksums} is a web page, not a checksums file: a login page of a network, or a proxy, is in the way. Sign in to the network (or fix the proxy) and run this again"
			fi
			bail 7 "The release ${tag} looks incomplete: its list of checksums is empty." "Try another version, or report it at https://github.com/${repo_owner}/${repo_name}/issues" "" \
				"${checksums} holds no checksums; the release for ${tag} looks incomplete"
		fi

		# A Mac-verified checksums digest binds guest binaries even without a guest verifier.
		# Check before interpreting any entries, including the optional control binary.
		if [ -n "${TEGO_CHECKSUMS_SHA256:-}" ] && [ "$TEGO_CHECKSUMS_SHA256" != "$(sha256_of "$checksums_path")" ]; then
			bail 7 "The list of checksums is not the one that was expected, so nothing was installed." "Run the line again; if it repeats, report it at https://github.com/${repo_owner}/${repo_name}/issues" "" \
				"checksum mismatch for the pinned checksums file; not installing it"
		fi

		# ---- who published it ------------------------------------------------------------------------------------
		# The checksums file is authenticated before anything below trusts it. A verifier that is present and says
		# no is a finding, never a reason to fall back to the checksum: a bundle stripped from a tampered release
		# must not be the thing that lets it install. Only its absence falls back, and only in auto mode.
		verify="${TEGO_VERIFY:-auto}"
		case "$verify" in
			auto)
				if command -v cosign >/dev/null 2>&1; then
					verify=cosign
				elif command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; then
					verify=gh
				else
					verify=none
				fi
				;;
			cosign | gh | sha256) ;;
			*) bail 2 "TEGO_VERIFY must be auto, cosign, gh or sha256, not '${verify}'." "Run the line again with a setting from that list, or without TEGO_VERIFY." "" \
				"TEGO_VERIFY must be auto, cosign, gh or sha256, got '${verify}'" ;;
		esac

		# The identity release.yml signs as: that workflow of this repository, run for this very tag.
		signer="https://github.com/${repo_owner}/${repo_name}/.github/workflows/release.yml@refs/tags/${tag}"
		# attested FILE NAME: in gh mode, the binary FILE (the asset NAME) must carry a build provenance attestation by the
		# release workflow at this tag. --cert-identity is the identity cosign mode checks, the workflow at this tag, and
		# --source-ref the ref the build ran from: with only the workflow's path, any tag's attested binary would pass as
		# this one.
		attested() {
			if ! gh attestation verify "$1" --repo "${repo_owner}/${repo_name}" \
				--cert-identity "$signer" --source-ref "refs/tags/${tag}" >"$verifier_out" 2>&1; then
				show_verifier gh
				bail 9 "The check of who published ${tag} failed, so nothing was installed." \
					"Run the line again with TEGO_VERBOSE=1 in front of sh to see why. If it names another publisher, do not install this release." "" \
					"gh could not verify a build provenance attestation for $2 by ${signer} from refs/tags/${tag} (its output is above). An attestation for another tag, or none, means this is not the ${tag} tego's release workflow published; a gh without network or not logged in fails here too. Not installing it."
			fi
		}
		publisher_checked=0
		verifier_out="${workdir}/verifier.out"
		# show_verifier prints what the verifier itself said, indented under its name: exit 9 below says only that
		# verification failed, and the verifier's own words are what tell a forged release from an outdated tool or
		# an unreachable trust root.
		show_verifier() {
			{ [ "$os" != linux ] || [ "$verbose" = 1 ]; } || return 0
			fish_stop # several lines follow, and the install stops after them
			sed "s/^/  $1: /" "$verifier_out" >&2
		}
		case "$verify" in
			cosign)
				command -v cosign >/dev/null 2>&1 || bail 2 "TEGO_VERIFY=cosign needs the program cosign, which is not installed." \
					"Install cosign (https://docs.sigstore.dev/cosign/system_config/installation/), or run the line without TEGO_VERIFY." "" \
					"TEGO_VERIFY=cosign but cosign is not on PATH; install it or choose another TEGO_VERIFY"
				detail "Who published it is checked with cosign."
				live "  Checking who published ${tag}..."
				bundle_path="${checksums_path}.sigstore.json"
				bundle_url="${base_url}/${tag}/${checksums}.sigstore.json"
				# A bundle the server says is not there is told apart from one that could not be fetched: the first is
				# what a stripped release looks like and stops the install as unverifiable (9), the second is the
				# server's or the network's failure (6) that a retry may cure. Neither falls back to the checksum.
				got=$(fetch "$bundle_url" "$bundle_path")
				case "$got" in
					0:*) ;;
					22:404 | 22:410 | 37:*)
						bail 9 "The release ${tag} has no signature, and every Tego release has one, so nothing was installed." \
							"Do not use this release. Report it at https://github.com/${repo_owner}/${repo_name}/issues" "" \
							"${tag} has no signature bundle (${checksums}.sigstore.json) where its release is; every release tego's release workflow publishes carries one, and a release stripped of it cannot be told from one altered after signing. Not installing it."
						;;
					22:*)
						bail 6 "The server answered HTTP ${got#*:} for the signature." "Wait a few minutes, then run the line again." "" \
							"the server answered HTTP ${got#*:} for the signature bundle ${bundle_url}; try again later"
						;;
					*)
						bail 6 "Cannot download the signature of ${tag}." "Check your internet connection, then run the line again." "" \
							"could not download the signature bundle ${bundle_url} (exit ${got%%:*}); check the network and try again"
						;;
				esac
				if ! cosign verify-blob --bundle "$bundle_path" --certificate-identity "$signer" \
					--certificate-oidc-issuer https://token.actions.githubusercontent.com "$checksums_path" >"$verifier_out" 2>&1; then
					show_verifier cosign
					bail 9 "The check of who published ${tag} failed, so nothing was installed." \
						"Run the line again with TEGO_VERBOSE=1 in front of sh to see why. If it names another publisher, do not install this release." "" \
						"cosign could not verify ${checksums} as signed by ${signer} (its output is above). A signature by another identity, or a file changed after signing, means this is not what tego's release workflow published; a cosign too old to read the bundle, or no network to fetch Sigstore's trust root, fails here too. Not installing it."
				fi
				publisher_checked=1
				;;
			gh)
				command -v gh >/dev/null 2>&1 || bail 2 "TEGO_VERIFY=gh needs the program gh, which is not installed." \
					"Install gh (https://cli.github.com) and log in, or run the line without TEGO_VERIFY." "" \
					"TEGO_VERIFY=gh but gh is not on PATH; install it or choose another TEGO_VERIFY"
				detail "Who published it is checked with gh."
				live "  Checking who published ${tag}..."
				[ "$same_check" = 1 ] || attested "$archive_path" "$archive"
				publisher_checked=1
				;;
			none)
				if [ "$os" = linux ]; then
					detail "Only the checksums are checked: they show the download is intact, not who published it."
					detail "To check who did, install cosign (https://docs.sigstore.dev/cosign/system_config/installation/) or log gh in (gh auth login), then run this again."
				else
					warn "${prog}: note: neither cosign nor a logged-in gh is on PATH, so only the checksum is checked. It proves the download is intact, not who published it: install cosign (how: https://docs.sigstore.dev/cosign/system_config/installation/) or log gh in (gh auth login) and run this again, or set TEGO_VERIFY=sha256 to silence this."
				fi
				;;
		esac
		live_clear

		# ---- a same-version run: are both installed programs the release's? ---------------------------------------
		# Both are hashed and compared with the release's entries for this architecture (the list of checksums was
		# authenticated above). Equal: nothing more is downloaded. Anything else (a different file, a missing one) is put
		# right by the normal install below.
		if [ "$same_check" = 1 ]; then
			sc_tego=$(awk -v f="$archive" '$2==f {print $1}' "$checksums_path")
			sc_control=$(awk -v f="$control" '$2==f {print $1}' "$checksums_path")
			if [ -z "$sc_tego" ]; then
				bail 7 "The release ${tag} looks incomplete: its list of checksums has no entry for Tego." "Try another version, or report it at https://github.com/${repo_owner}/${repo_name}/issues"
			fi
			sc_match=0
			if [ "$(sha256_of "${prefix}/tego")" = "$sc_tego" ]; then
				if [ -z "$sc_control" ]; then
					sc_match=1
				elif [ -f "${prefix}/tego-control" ] && [ ! -L "${prefix}/tego-control" ] && [ "$(sha256_of "${prefix}/tego-control")" = "$sc_control" ]; then
					sc_match=1
				fi
			fi
			if [ "$sc_match" = 1 ]; then
				# In gh mode the attestation belongs to the bytes, which are the release's: it is checked on the installed files.
				if [ "$verify" = gh ]; then
					live "  Checking who published ${tag}..."
					attested "${prefix}/tego" "$archive"
					[ -z "$sc_control" ] || attested "${prefix}/tego-control" "$control"
					live_clear
				fi
				if [ -n "$sc_control" ]; then
					ok "Already up to date (${tag}): both programs match the release's checksums"
				else
					ok "Already up to date (${tag}): tego matches the release's checksums"
				fi
				[ "$publisher_checked" != 1 ] || ok "The release's signature is verified"
				already=1
				return 0
			fi
			say "  Already installed: repairing ${tag}"
			[ "$os" != linux ] || dl_live="Downloading Tego ${tag} (1 of 2)"
			download "${base_url}/${tag}/${archive}" "$archive_path" "$lbl_archive"
			dl_live=""
			detail "Downloaded ${base_url}/${tag}/${archive}"
			[ "$verify" != gh ] || attested "$archive_path" "$archive"
		fi

		# ---- verify before unpacking ------------------------------------------------------------------------------
		# The whole reason a release ships checksums is so this step happens; an installer that skips it is worse
		# than none, because it looks safe.
		expected=$(awk -v f="$archive" '$2==f {print $1}' "$checksums_path")
		if [ -z "$expected" ]; then
			bail 7 "The release ${tag} looks incomplete: its list of checksums has no entry for Tego." "Try another version, or report it at https://github.com/${repo_owner}/${repo_name}/issues" "" \
				"${checksums} has no entry for ${archive}; the release for ${tag} looks incomplete"
		fi
		# verify_download FILE URL NAME EXPECTED: the file's SHA-256 is EXPECTED, or it is fetched again (twice at most, a
		# cut-short download is the usual cause) and then refused. A web page in its place is said to be one.
		verify_download() {
			vd_try=1
			while :; do
				verified_sha=$(sha256_of "$1")
				[ "$verified_sha" != "$4" ] || return 0
				if looks_html "$1"; then
					bail 6 "A web page came back instead of the download: a network login page or a proxy is in the way." \
						"Sign in to the network (or fix the proxy), then run the line again." "" \
						"the answer for ${3} at ${2} is a web page, not the file: a login page of a network, or a proxy, is in the way. Sign in to the network (or fix the proxy) and run this again"
				fi
				if [ "$vd_try" -ge 3 ]; then
					detail "Expected ${4}, got ${verified_sha} for ${3}."
					bail 7 "The download does not match the release's checksums, so it was not installed." \
						"Run the line again. If it repeats, report it at https://github.com/${repo_owner}/${repo_name}/issues" "" \
						"checksum mismatch for ${3}: expected ${4}, got ${verified_sha}. The download is corrupt or was tampered with — not installing it. Try again, and report it if it repeats."
				fi
				vd_try=$((vd_try + 1))
				if [ "$os" = linux ]; then
					say "  The download is damaged. Downloading it again (try ${vd_try} of 3)."
				else
					warn "${prog}: ${3}: the download does not match its checksum; downloading it again (try ${vd_try} of 3)"
				fi
				[ -z "$retry_waits" ] || sleep "${retry_waits%% *}"
				download "$2" "$1" "$3"
			done
		}
		verify_download "$archive_path" "${base_url}/${tag}/${archive}" "$archive" "$expected"
		dl_bytes=$(file_size "$archive_path")

		# tego-control, when the release has one: the checksums file, authenticated above, says whether it does (a release
		# from before tego-control lists none). It is held to the same checks as tego: its provenance in gh mode, and its
		# checksum.
		control_expected=$(awk -v f="$control" '$2==f {print $1}' "$checksums_path")
		if [ -n "$control_expected" ]; then
			[ "$os" != linux ] || dl_live="Downloading Tego ${tag} (2 of 2)"
			download "${base_url}/${tag}/${control}" "$control_path" "$lbl_control"
			dl_live=""
			[ "$verify" = gh ] && attested "$control_path" "$control"
			verify_download "$control_path" "${base_url}/${tag}/${control}" "$control" "$control_expected"
			control_actual=$verified_sha
			dl_bytes=$((dl_bytes + $(file_size "$control_path")))
		fi
		if [ "$os" = linux ]; then
			dl_size="$(((dl_bytes + 524288) / 1048576)) MB"
			ok "Downloaded Tego ${tag} (${dl_size})"
			ok "The download matches the release's checksums"
			[ "$publisher_checked" != 1 ] || ok "The release's signature is verified"
		fi
	}
	if [ "$os" = darwin ]; then
		mac_setup
	fi
	prepare_release

	# ---- install --------------------------------------------------------------------------------------------
	# explain_folder DIR: why that folder cannot be made or written. It sets ef_what (a sentence), ef_do (what to do) and ef_cmd
	# (a command to type, or nothing).
	explain_folder() {
		ef_dir=$1
		ef_cmd=""
		while [ ! -e "$ef_dir" ] && [ ! -L "$ef_dir" ] && [ "$ef_dir" != / ]; do
			ef_dir=$(dirname "$ef_dir")
		done
		if [ -e "$ef_dir" ] && [ ! -d "$ef_dir" ]; then
			ef_what="${ef_dir} is a file, not a folder, so nothing can be installed under it."
			ef_do="Move it away, then run the line again:"
			ef_cmd="mv $(shell_word "$ef_dir") $(shell_word "${ef_dir}.old")"
			return 0
		fi
		# shellcheck disable=SC2012 # one folder's owner; ls prints it
		ef_owner=$(ls -ld "$ef_dir" 2>/dev/null | awk '{print $3}')
		if [ -n "$ef_owner" ] && [ -n "$id_name" ] && [ "$ef_owner" != "$id_name" ]; then
			# Taking a folder over is advised only for one inside this person's own home, resolved (a link out of it does not
			# count): there an earlier install with sudo is the usual cause. Anywhere else the folder is the system's, and
			# changing its owner could break the system.
			ef_phys=$(cd -P "$ef_dir" 2>/dev/null && pwd -P) || ef_phys=""
			ef_home=$(cd -P "${HOME:-/nonexistent}" 2>/dev/null && pwd -P) || ef_home=""
			case "$ef_phys" in
				"$ef_home"/*)
					[ -z "$ef_home" ] || {
						ef_what="${ef_dir} belongs to ${ef_owner}, not to you (an earlier install with sudo is the usual cause)."
						ef_do="Take it back, then run the line again:"
						ef_cmd="sudo chown -R ${id_name} $(shell_word "$ef_dir")"
						return 0
					}
					;;
			esac
			ef_what="${ef_dir} belongs to ${ef_owner}, not to you."
			ef_do="Leave TEGO_PREFIX out to install into your own home, or choose a folder you own."
			return 0
		fi
		ef_what="${ef_dir} cannot be written (a read-only file system, or no permission)."
		ef_do="Choose a folder you can write: run the line again with TEGO_PREFIX=/some/folder in front of sh."
	}
	# Nothing is changed when the same version is already installed, whole (prepare_release says so).
	if [ "$already" != 1 ]; then
		# The folders this install has to make, for the note tego adopts (see "tego_note" below): only for the default folder
		# of an ordinary account, and only the ones below the home that do not exist yet.
		made_folders=""
		if [ "$default_prefix" = 1 ] && [ "${id_num:-}" != 0 ] && [ -n "${HOME:-}" ]; then
			mf_dir=$prefix
			while :; do
				case "$mf_dir" in "$HOME"/*) ;; *) break ;; esac
				{ [ -e "$mf_dir" ] || [ -L "$mf_dir" ]; } && break
				case "$mf_dir" in *"	"* | *"
"*) break ;; esac
				made_folders="${made_folders}${mf_dir}
"
				mf_dir=$(dirname "$mf_dir")
			done
		fi
		make_folder "$prefix" 2>/dev/null || { explain_folder "$prefix"; bail 8 "$ef_what" "$ef_do" "$ef_cmd"; }
		# What a killed install leaves is swept, but only what this installer can show it made: its stage folder of an earlier
		# run (a folder of this name, not a link, ours, whose pid is gone: only files named tego and tego-control in it, and
		# the folder) and the temp files an older installer named after its pid (a plain file, not a link, ours, pid gone).
		for stale in "${prefix}"/.tego-stage.*; do
			[ -d "$stale" ] && [ ! -L "$stale" ] || continue
			stale_pid=${stale##*/.tego-stage.}
			stale_pid=${stale_pid%%.*}
			case "$stale_pid" in "" | *[!0-9]*) continue ;; esac
			kill -0 "$stale_pid" 2>/dev/null && continue
			# shellcheck disable=SC2012 # one folder's owner; ls prints it
			[ "$(ls -ldn "$stale" 2>/dev/null | awk '{print $3}')" = "$id_num" ] || continue
			for stale_file in "$stale/tego" "$stale/tego-control"; do
				{ [ -f "$stale_file" ] && [ ! -L "$stale_file" ]; } && rm -f "$stale_file"
			done
			rmdir "$stale" 2>/dev/null || :
		done
		for stale in "${prefix}"/.tego.tmp.* "${prefix}"/.tego-control.tmp.*; do
			{ [ -f "$stale" ] && [ ! -L "$stale" ]; } || continue
			stale_pid=${stale##*.}
			case "$stale_pid" in "" | *[!0-9]*) continue ;; esac
			# shellcheck disable=SC2012 # one file's owner; ls prints it
			[ "$(ls -ldn "$stale" 2>/dev/null | awk '{print $3}')" = "$id_num" ] || continue
			kill -0 "$stale_pid" 2>/dev/null || rm -f "$stale"
		done
		# archives.formats is [binary] in .goreleaser.yaml: the verified download already is the executable, nothing to extract.
		# It lands in a stage folder of its own inside the prefix (mktemp -d makes it mode 700 and fails rather than reuse a name,
		# so no name that was planted can be written through; the same file system, so the final rename is atomic) and nothing
		# else is run from or written under a name anyone could have guessed.
		stage=$(mktemp -d "${prefix}/.tego-stage.$$.XXXXXX" 2>/dev/null) ||
			stage=$(umask 077 && mkdir "${prefix}/.tego-stage.$$.0" 2>/dev/null && echo "${prefix}/.tego-stage.$$.0") ||
			{ explain_folder "$prefix"; bail 8 "$ef_what" "$ef_do" "$ef_cmd"; }
		tmp_bin="${stage}/tego"
		copy_in() { # copy_in FROM TO: a copy that says why it failed
			if ! cp "$1" "$2" 2>"${workdir}/cp.err"; then
				if grep -qi 'no space' "${workdir}/cp.err"; then
					bail 8 "The disk holding ${prefix} is full." "Free about 150 MB there, or run the line again with TEGO_PREFIX=/some/folder in front of sh."
				fi
				explain_folder "$prefix"
				bail 8 "$ef_what" "$ef_do" "$ef_cmd"
			fi
		}
		copy_in "$archive_path" "$tmp_bin"
		chmod 755 "$tmp_bin" || bail 8 "Cannot make the new Tego runnable in ${prefix}. Your existing Tego is untouched." "Choose another folder: TEGO_PREFIX=/some/folder in front of sh."
		# Run the new binary where it sits (same directory, same mount options as its final place) before it replaces
		# anything: one that will not run must not cost the user the install that works. Its version names the
		# tego-control SHA-256 it was built with (control_sha256, or none).
		if ! version_out=$("$tmp_bin" version 2>"${workdir}/version.err"); then
			if grep -qi 'permission denied' "${workdir}/version.err"; then
				bail 8 "The new Tego is not allowed to run from ${prefix} (the folder does not allow programs, or a security policy blocks it). Your existing Tego is untouched." \
					"Choose a folder that allows programs: TEGO_PREFIX=/some/folder in front of sh."
			fi
			detail "$(sed -n 1,3p "${workdir}/version.err")"
			bail 8 "The new Tego does not run on this computer. Your existing Tego is untouched." "Report it at https://github.com/${repo_owner}/${repo_name}/issues"
		fi
		pin=$(echo "$version_out" | sed -n 's/^control_sha256=//p')
		# tego runs only the tego-control its pin names: a pair that does not match is refused at every handed-off command
		# ([control-mismatch]), so it is not installed. tego-control itself is not run here: it refuses euid 0, and an
		# install under sudo is one.
		if [ -n "$control_expected" ]; then
			if [ "$pin" != "$control_actual" ]; then
				detail "tego was built for tego-control ${pin:-(no pin)}, but ${control} is ${control_actual}."
			bail 7 "The release's two programs do not belong together, so nothing was installed." "Run the line again. If it repeats, report it at https://github.com/${repo_owner}/${repo_name}/issues"
			fi
			tmp_control="${stage}/tego-control"
			copy_in "$control_path" "$tmp_control"
			# 755: tego's handoff refuses a tego-control its group or others can write, or that the user may not execute.
			chmod 755 "$tmp_control" || bail 8 "Cannot make the new Tego runnable in ${prefix}. Your existing Tego is untouched." "Choose another folder: TEGO_PREFIX=/some/folder in front of sh."
		elif [ -n "$pin" ] && [ "$pin" != none ]; then
			detail "tego was built for tego-control ${pin}, but ${checksums} lists no ${control}."
		bail 7 "The release ${tag} looks incomplete: it lacks a part its Tego needs." "Try another version, or report it at https://github.com/${repo_owner}/${repo_name}/issues"
		fi
		# Rules the new Tego would refuse for a part it does not have (Plus and Max are not in every edition), and services that
		# start a command it does not have: said, and asked, while the Tego that runs them is still the one here. The new tego
		# names them (internal/cli/refused_rules.go); one without that command, or with nothing to name, gives no such line. A
		# note= line is only shown. With nobody to ask, only TEGO_YES=1 goes on.
		if [ "${have_file:-0}" = 1 ]; then
			new_says=$("$tmp_bin" refused-rules </dev/null 2>/dev/null) || :
			printf '%s\n' "$new_says" | sed -n 's/^note=//p' | while IFS= read -r says; do wrap "  " "  " "$says" >&3; done
			left_out=$(printf '%s\n' "$new_says" | sed -n 's/^refused=//p')
			if [ -n "$left_out" ]; then
				wrap "  " "  " "These saved rules or services ask for something ${tag} does not have. After this update, agents under such rules will not start:" >&3
				printf '%s\n' "$left_out" | while IFS= read -r says; do wrap "    " "      " "$says" >&3; done
				if [ "${TEGO_YES:-}" != 1 ]; then
					tty_ask "  Install ${tag} anyway?" no && left_rc=0 || left_rc=$?
					[ "$left_rc" = 0 ] || bail 2 "${tag} does not have what some of your saved rules or services ask for, so nothing was changed." \
						"Your Tego (${have_ver:-the one here}) still runs them. To update anyway, run the line again with TEGO_YES=1 in front of sh."
				fi
			fi
		fi
		# mv into a directory (or a link to one) named tego would move the binary inside it and report success with nothing
		# installed, and over a link it would follow the link. With GNU mv -T the target is always the name itself, in one atomic
		# step. Where mv has no -T (busybox, BSD) the target is checked just before the rename: the check and the rename are
		# then two steps, and a person who can write this folder could still swap the name between them, which is why the folder
		# is the installer's own account's and, as root, only a folder that no other account can write.
		for name in tego tego-control; do
			if [ -d "${prefix}/${name}" ]; then
				bail 8 "${prefix}/${name} is a folder, not a program, so nothing was installed." "Move it away, then run the line again:" "mv $(shell_word "${prefix}/${name}") $(shell_word "${prefix}/${name}.old")"
			fi
		done
		: >"${stage}/.mv-probe-a"
		if mv -T "${stage}/.mv-probe-a" "${stage}/.mv-probe-b" 2>/dev/null; then mv_t=1; else mv_t=0; fi
		rename_in() { # rename_in FROM NAME: FROM becomes ${prefix}/NAME
			if [ "$mv_t" = 1 ]; then
				mv -fT "$1" "${prefix}/$2"
			else
				# a link to a file is replaced by the rename, never followed; a folder, or a link to one, is refused
				[ ! -d "${prefix}/$2" ] || return 1
				mv -f "$1" "${prefix}/$2"
			fi
		}
		control_moved=""
		if [ -n "$tmp_control" ]; then
			rename_in "$tmp_control" tego-control || bail 8 "Cannot put ${prefix}/tego-control in place. Your existing Tego is untouched." "Run the line again, or choose another folder: TEGO_PREFIX=/some/folder in front of sh."
			tmp_control=""
			control_moved=1
		fi
		# The failure names what this install already replaced: tego-control, when it moved one, else nothing.
		if ! rename_in "$tmp_bin" tego; then
			[ -n "$control_moved" ] ||
				bail 8 "Cannot put ${prefix}/tego in place. Your existing Tego is untouched." "Run the line again, or choose another folder: TEGO_PREFIX=/some/folder in front of sh."
			bail 8 "Cannot put ${prefix}/tego in place, and its second part is already the new one, so the old Tego refuses some commands." "Run the line again to finish the update."
		fi
		tmp_bin="" # moved: nothing left for cleanup to remove under that name
		rm -rf "$stage"
		stage=""
		ok "Installed in ${prefix}"
		detail "Both programs (tego and tego-control) are there now."
	fi

	installed="${prefix}/tego"

	if [ "$already" != 1 ] && [ -z "$control_moved" ]; then
		wrap "  " "    " "Note: ${tag} has no tego-control, which serve and the other commands tego hands to it need: they say [control-not-installed]" >&3
	fi
	if [ "$id_num" = 0 ] && [ "$default_prefix" = 1 ]; then
		wrap "  " "    " "Note: you are root, so Tego is installed for root (${prefix}). To install it for your own account, run the line as that account." >&3
	fi

	# PATH. The installer cannot change the PATH of the shell that started it, so when this shell does not find tego where it
	# is, the closing says the one line that makes it work here, and the person is asked (default yes) whether the
	# default folder should go on the PATH of later logins with one marked line.
	path_here=1
	path_rc=1
	case ":${PATH}:" in
		*":${prefix}:"*) ;;
		*)
			path_here=0
			# Only the default folder, which the line `tego uninstall` knows how to remove names, gets a line of its own.
			if [ "$default_prefix" = 1 ] && [ -n "${HOME:-}" ] && [ "$id_num" != 0 ]; then
				path_line_setup && path_rc=0 || path_rc=$?
			fi
			;;
	esac
	pl_backup_made=""
	if [ "$path_rc" = 0 ] && [ -n "${pl_backup:-}" ] && [ -f "$pl_backup" ]; then pl_backup_made=$pl_backup; fi
	if [ "$already" != 1 ] && [ "$os" = linux ] && [ "$default_prefix" = 1 ] && [ "${id_num:-}" != 0 ] && [ -n "${HOME:-}" ]; then
		tego_note
		records_note
	fi
	tego_cmd=tego
	# Another tego earlier on the PATH than this one is the surprise "tego version" shows later: say so, and name this one by
	# its path.
	other_tego=$(command -v tego 2>/dev/null || :)
	other_first=0
	if [ -n "$other_tego" ] && [ "$other_tego" != "$installed" ] && ! [ "$other_tego" -ef "$installed" ] 2>/dev/null; then
		other_first=1
		tego_cmd=$(shell_word "$installed")
	fi
	# A tego that lists start (or, in an older build's words, a run that opens a user scope) enters a user scope by itself
	# when its shell is outside the user manager's cgroup, so the installer no longer says to open one (it said
	# `systemd-run --user --scope bash` to everyone over SSH, which is untrue of this version: Public issue 88). What it
	# can see it says (session_notes); the rest is left to tego setup and tego doctor, which explain. An older tego is told nothing.
	installed_help=$("$installed" help -a </dev/null 2>/dev/null || :)
	# tego version names the guide (guide=setup) since tego start was retired; an older release lists start instead.
	has_guide=0
	"$installed" version </dev/null 2>/dev/null | grep -qx 'guide=setup' && has_guide=1
	has_start=0
	printf '%s\n' "$installed_help" | grep -Eq '^ {2,3}start ' && has_start=1
	# What tego doctor finds, once, when it finds a problem (it exits non-zero): its first finding, in its own words, and doctor
	# as the next command, since tego setup would only run into the same thing. A clean doctor is not mentioned. The fixes
	# it names change the system (root, a service manager's settings, a kernel's boot line) or need a login again: they are
	# printed for the person, not applied here, and doctor's own logic is not repeated.
	# Not as root in a folder chosen with TEGO_PREFIX: the install is then a system one, and doctor would write its state to
	# root's home for no one's use.
	doctor_failed=0
	doctor_first=""
	if { [ "$id_num" != 0 ] || [ "$default_prefix" = 1 ]; } && printf '%s\n' "$installed_help" | grep -Eq '^ {2,3}doctor '; then
		doctor_out="${workdir}/doctor.out"
		live "  Checking this computer..."
		if command -v timeout >/dev/null 2>&1; then
			timeout 120 "$installed" doctor </dev/null >"$doctor_out" 2>&1 && doctor_rc=0 || doctor_rc=$?
		else
			"$installed" doctor </dev/null >"$doctor_out" 2>&1 && doctor_rc=0 || doctor_rc=$?
		fi
		live_clear
		if [ "$doctor_rc" != 0 ]; then
			doctor_failed=1
			doctor_first=$(grep -m1 -E '^(FAIL|fail)' "$doctor_out" || :)
			[ -n "$doctor_first" ] || doctor_first=$(grep -m1 . "$doctor_out" || :)
			doctor_first=$(printf '%s' "$doctor_first" | sed -E 's/^(FAIL|fail)[: ]*//')
			if [ "${#doctor_first}" -gt 240 ]; then
				doctor_first="$(printf '%s' "$doctor_first" | cut -c1-240)..."
			fi
		fi
	fi

	say ""
	say "Tego is installed. (${tag})"
	if [ "$other_first" = 1 ]; then
		wrap "  " "    " "Note: another tego comes first on your PATH (${other_tego}), so type the full path to use this one." >&3
	fi
	if [ "$doctor_failed" = 1 ]; then
		say "  A check of this computer found a problem:"
		wrap "    " "    " "${doctor_first:-no details}" >&3
		detail "(the check, tego doctor, exited ${doctor_rc})"
	fi
	has_check=0
	[ "$has_guide" = 0 ] && [ "$has_start" = 0 ] || has_check=1
	if [ "$has_check" = 1 ] || printf '%s\n' "$installed_help" | grep -Eq '^ {2,3}run .*opens a user scope'; then
		# its lines are tego's own words (a Go test holds them), written long: wrapped here, a line to type kept whole
		session_notes "$has_check" | while IFS= read -r note_line; do
			case "$note_line" in
				"" | "  "*) printf '%s\n' "$note_line" ;;
				*) wrap "" "" "$note_line" ;;
			esac
		done >&3
	fi
	# tego setup walks a new user through the rest (an older release named its guide tego start, and one older still had
	# neither, then tego doctor); a release made before them lacks both, and this script installs any tag, so the installed tego's own
	# command list decides: the line never names a command that tego lacks. Its stdin is not the script's (see the
	# version check above).
	if [ "$doctor_failed" = 1 ]; then
		next_words="doctor"
	elif [ "$has_guide" = 1 ]; then
		next_words="setup"
	elif [ "$has_start" = 1 ]; then
		next_words="start"
	elif printf '%s\n' "$installed_help" | grep -Eq '^ {2,3}setup '; then
		next_words="setup"
	else
		next_words="doctor"
	fi
	# closing_next is what to type now; closing_more is what is good to know beside it.
	closing_next() {
		if [ "$path_here" = 0 ] && [ "$other_first" = 0 ]; then
			# the folder as it goes between double quotes: the four characters that stay special there are escaped
			prefix_quoted=$(printf '%s' "$prefix" | sed 's/[\\"$`]/\\&/g')
			case "${SHELL:-}" in
				*/fish)
					say "  This window does not find tego yet. Run this line first (fish keeps it):"
					say "    fish_add_path \"${prefix_quoted}\""
					if is_nixos; then
						# fish keeps that line, but the system option is the one line for every shell and every user
						wrap "  " "    " "On NixOS, to keep it for every new shell, whichever shell it is: set environment.localBinInPath = true; in your system configuration, then run sudo nixos-rebuild switch." >&3
					fi
					;;
				*)
					say "  This window does not find tego yet. Run this line first:"
					say "    export PATH=\"${prefix_quoted}:\$PATH\""
					if is_nixos; then
						# NixOS reads no ~/.bashrc in a login shell and no ~/.profile in a terminal window, so no one start-up
						# file covers every shell: the system option does, for every user and every kind of shell.
						wrap "  " "    " "On NixOS, to keep it for every new shell: set environment.localBinInPath = true; in your system configuration, then run sudo nixos-rebuild switch." >&3
					elif [ "$path_rc" != 0 ]; then
						# shellcheck disable=SC2088 # the profile is named for a person to read, not expanded
						case "${SHELL:-}" in
							*/zsh) profile="~/.zshrc" ;;
							*/bash) profile="~/.bashrc" ;;
							*) profile="~/.profile" ;;
						esac
						say "  To keep it for new windows, add that line to ${profile} too."
					fi
					;;
			esac
		fi
		if [ "$next_words" = setup ]; then
			# an agent that is here and that this tego starts by its name needs no setup first
			for agent in claude codex pi; do
				command -v "$agent" >/dev/null 2>&1 || continue
				printf '%s\n' "$installed_help" | grep -Eq "^ {2,3}${agent} " || continue
				say "Next, in your project's folder: ${tego_cmd} ${agent}"
				say "  No project yet? ${tego_cmd} setup makes a small one to try."
				return 0
			done
		fi
		say "Next: ${tego_cmd} ${next_words}"
		if [ "$next_words" = setup ] && [ "$has_guide" = 1 ]; then
			say "  Have your own rules? Import them first: ${tego_cmd} rules import <file | https link>"
		fi
	}
	closing_more() {
		if [ "$verify" = none ]; then
			say "Optional extra check of who published it: https://github.com/${repo_owner}/${repo_name}/blob/main/docs/INSTALL.md#check-the-publisher"
		fi
		# What the short flow leaves out (the guide has all of it).
		detail "Licence notices: ${base_url}/${tag}/tego_${version_no_v}_licenses.tar.gz"
		detail "Quickstart: https://github.com/${repo_owner}/${repo_name}/blob/main/docs/QUICKSTART.md"
		# sudo replaces PATH with its own secure_path, which has no ~/.local/bin (and on AlmaLinux no /usr/local/bin):
		# a bare Tego program name after sudo does not find this copy, and a copy in this home is closed to an account that
		# cannot enter it.
		# shellcheck disable=SC2088 # the folder is named for a person to read, not expanded
		detail "To run tego as another account (sudo -u <account>), install both binaries in that account's ~/.local/bin, or in a root-owned shared directory and adjust the service units. Type its absolute path after sudo, which does not search ~/.local/bin (docs/INSTALL.md, \"A service account\")."
	}
	# ask_setup: the last question, a first agent set up now. Only where nothing stands in the way: the computer passed the
	# check, typing tego would find this copy, it has the guide, and no rules are saved yet. What must be known is said first.
	if [ "$has_guide" = 1 ] && [ "$doctor_failed" = 0 ] && [ "$other_first" = 0 ] && may_ask_setup && ! has_saved_rules; then
		closing_more
		say ""
		trap 'echo ""; closing_next; exit 130' INT
		if tty_ask "    Set up your first agent now?"; then
			hand_to_setup "$installed"
		fi
		closing_next
	else
		closing_next
		closing_more
	fi
}

# has_saved_rules: whether this account has rules of an agent saved.
has_saved_rules() {
	for saved in "$HOME/.config/tego/agents"/*.yaml; do
		[ ! -e "$saved" ] || return 0
	done
	return 1
}

main "$@"
