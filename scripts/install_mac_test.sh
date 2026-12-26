#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
#
# Tests install.sh's macOS path (mac_setup) with stand-ins for uname, sw_vers, df, curl and limactl, so it runs on
# any machine: each case checks what the script prints, which commands it runs, and its exit code. Nothing real is
# installed or started. TEGO_INSTALLER_TEST_SH names the shell that runs the installer and the command it writes (default
# /bin/sh); a Mac's is bash 3.2 under the name sh.
set -eu

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
real_script=${TEGO_INSTALLER_TEST_SCRIPT:-"$here/install.sh"}
tmp=$(mktemp -d "${TMPDIR:-/tmp}/install-mac-test.XXXXXX")
tmp=$(cd "$tmp" && pwd) # a Mac's TMPDIR ends with a slash
trap 'rm -rf "$tmp"' EXIT INT TERM
# Under the name sh, as a Mac runs it: bash then keeps to its POSIX mode.
mkdir "$tmp/shell"
sh="$tmp/shell/sh"
ln -s "${TEGO_INSTALLER_TEST_SH:-/bin/sh}" "$sh"
fails=0
fail() {
	echo "FAIL $1"
	fails=$((fails + 1))
}

# Fixture hashes use the platform's checksum tool. Do not put an adapter on the
# installer's Mac PATH: that must exercise its native shasum branch on macOS.
suite_sha256() {
	if command -v sha256sum >/dev/null 2>&1; then sha256sum "$@"; else shasum -a 256 "$@"; fi
}
# The suite executes Linux guest shell bodies locally. Only those bodies need
# Linux's sha256sum spelling; shasum has the same -c format and failure status.
guest_tools="$tmp/guest-tools"
mkdir -p "$guest_tools"
if ! PATH=/usr/bin:/bin command -v sha256sum >/dev/null 2>&1; then
	printf '#!/bin/sh\nexec /usr/bin/shasum -a 256 "$@"\n' >"$guest_tools/sha256sum"
	chmod +x "$guest_tools/sha256sum"
fi

# Lima's release file, as the installer downloads it: a stand-in with the same shape. Its limactl names itself in the log
# and hands the call to the case's own stand-in. The installer under test differs from the real one in the two sums only.
pin=$(sed -n 's/^lima_version=//p' "$real_script")
echo "$pin" >"$tmp/lima-pin"
lima_fixture="$tmp/lima-fixture"
mkdir -p "$lima_fixture/bin" "$lima_fixture/share/lima"
cat >"$lima_fixture/bin/limactl" <<'EOF'
#!/bin/sh
if [ "$1" = --version ]; then
	[ "${FAKE_OWN_BROKEN:-}" != 1 ] || exit 1
	echo "limactl version ${FAKE_OWN_LIMA:-$(cat "${FAKE_LOG%/*}/lima-pin")}"
	exit
fi
echo "own lima: $*" >>"$FAKE_LOG"
exec "${FAKE_LOG%/*}/current-lima/limactl" "$@"
EOF
chmod +x "$lima_fixture/bin/limactl"
(cd "$lima_fixture" && tar -czf "$tmp/lima-fixture.tar.gz" ./bin ./share)
lima_fixture_sha256=$(suite_sha256 "$tmp/lima-fixture.tar.gz" | awk '{print $1}')
script="$tmp/install-under-test.sh"
sed "s/^\(lima_sha256_[a-z0-9_]*\)=.*/\1=$lima_fixture_sha256/" "$real_script" >"$script"
own_lima="$tmp/.local/share/tego/lima"

# What the installer and the Mac command call by its place on a Mac, or look for there, is under this folder in the tests.
sys="$tmp/sys"
mkdir -p "$sys/usr/bin" "$sys/usr/local/bin" "$sys/opt/homebrew/bin"

# stubs FAKEBIN: writes the stand-ins. limactl goes in its own folder, which a case puts on PATH when Lima is
# "installed".
# shellcheck disable=SC2016 # the stand-ins are written as is, for their own shell to expand
stubs() {
	b=$1
	mkdir -p "$b" "$b.lima"
	rm -f "$tmp/current-lima" "$tmp/starting" "$b/sh"
	ln -s "$b.lima" "$tmp/current-lima"
	ln -s "$sh" "$b/sh"
	printf '#!/bin/sh\n[ "$1" = -s ] && echo Darwin || echo "${FAKE_CHIP:-arm64}"\n' >"$b/uname"
	# hw.memsize is FAKE_MEMSIZE, and unreadable without it.
	cat >"$b/sysctl" <<'EOF'
#!/bin/sh
case "$*" in
	"-n sysctl.proc_translated") echo "${FAKE_ROSETTA:-0}" ;;
	"-n hw.memsize") [ -n "${FAKE_MEMSIZE:-}" ] && echo "$FAKE_MEMSIZE" ;;
esac
EOF
	# As the real one, -i -w PID runs while PID does; an end by signal is noted.
	cat >"$b/caffeinate" <<'EOF'
#!/bin/sh
echo "caffeinate $*" >>"$FAKE_LOG"
trap 'echo "caffeinate for $3: ended early" >>"$FAKE_LOG"; exit 0' TERM
while kill -0 "$3" 2>/dev/null; do sleep 0.1; done
EOF
	# Another command is starting the VM for the first FAKE_STARTING times somebody asks.
	cat >"$b/pgrep" <<'EOF'
#!/bin/sh
n=$(($(cat "${FAKE_LOG%/*}/starting" 2>/dev/null || echo 0) + 1))
echo "$n" >"${FAKE_LOG%/*}/starting"
[ "$n" -le "${FAKE_STARTING:-0}" ]
EOF
	# GNU coreutils' stat, first on the PATH of a Mac that has them: it knows no -f FORMAT.
	printf '#!/bin/sh\necho "stat: cannot read file system information" >&2\nexit 1\n' >"$b/stat"
	chmod +x "$b/sysctl" "$b/caffeinate" "$b/pgrep" "$b/stat"
	printf '#!/bin/sh\necho "${FAKE_MACOS:-15.1}"\n' >"$b/sw_vers"
	# awk fails after a few bytes when FAKE_AWK_FAIL=1 (a full disk), and is the machine's own awk otherwise
	printf '#!/bin/sh\n[ "${FAKE_AWK_FAIL:-}" != 1 ] || { echo partial; exit 1; }\nexec %s "$@"\n' "$(command -v awk)" >"$b/awk"
	chmod +x "$b/awk"
	printf '#!/bin/sh\necho "Filesystem 1K-blocks Used Available"\necho "/dev/x 1 1 ${FAKE_FREE_KB:-20971520}"\n' >"$b/df"
	cat >"$b/stty" <<'EOF'
#!/bin/sh
echo "stty $*" >>"$FAKE_LOG"
# The modes a question asks for by name are set for real: the installer reads until nothing waits.
case "$1" in -icanon | icanon) exec /bin/stty "$@" ;; esac
if [ "$1" = -g ]; then
	echo saved-terminal-settings
	[ "${FAKE_SAVE_SIGNAL:-}" != TERM ] || kill -TERM "$PPID"
else
	[ "${FAKE_RESTORE_FAIL:-}" != 1 ]
fi
EOF
	chmod +x "$b/stty"
	cat >"$b/brew" <<EOF
#!/bin/sh
echo "brew \$*" >>"\$FAKE_LOG"
cp "$b.lima/limactl" "$b/limactl"
EOF
	cat >"$b.lima/limactl" <<'EOF'
#!/bin/sh
case "$1" in
	--version) echo "limactl version ${FAKE_LIMA:-2.3.0}" ;;
	list)
		case "$*" in *'{{.Dir}}'*) [ "${FAKE_VM_DIR_FAIL:-}" != 1 ] || exit 1; echo "$HOME/.lima/tego" ;;
			'list -q') [ -z "${FAKE_MACHINES:-}" ] || echo "$FAKE_MACHINES" ;;
			*)
				[ "${FAKE_LIST_SLOW:-0}" = 0 ] || /bin/sleep "$FAKE_LIST_SLOW"
				# A VM somebody else is still starting is Stopped until that is done.
				if [ "$(cat "${FAKE_LOG%/*}/starting" 2>/dev/null || echo 0)" -lt "${FAKE_STARTING:-0}" ]; then echo Stopped; exit; fi
				# FAKE_VM_AFTER is the state once a start was tried, whatever that start answered.
				[ -z "${FAKE_VM_AFTER:-}" ] || ! grep -q '^limactl start' "$FAKE_LOG" || FAKE_VM=$FAKE_VM_AFTER
				[ -n "${FAKE_VM:-}" ] && echo "$FAKE_VM" || exit 1 ;;
		esac ;;
	shell)
		echo "limactl $*" >>"$FAKE_LOG"
		# What runs Tego in the VM runs as it is, in the stand-in VM home, and finds no program there or a stand-in.
		if [ "${FAKE_NO_GUEST_TEGO:-}" = 1 ] || [ "${FAKE_GUEST_TEGO:-}" = 1 ]; then
			case "$*" in *'.local/bin/tego'*)
				shift
				while [ "$1" != sh ]; do shift; done
				HOME=$FAKE_VM_HOME exec "$@" ;;
			esac
		fi
		case "$*" in
			*'uninstall "$@"'*) [ "${FAKE_UNINSTALL_FAIL:-}" != 1 ] ;;
			# The installer asks whether rules are saved in the VM: none unless FAKE_SAVED_RULES=1.
			*'.config/tego/agents'*) [ "${FAKE_SAVED_RULES:-}" = 1 ] ;;
			*' version') [ "${FAKE_GUEST_VERSION:-v0.1.3}" != broken ] || exit 126; printf 'tego=%s\n' "${FAKE_GUEST_VERSION:-v0.1.3}"; [ -z "${FAKE_GUEST_GUIDE:-}" ] || echo guide=setup; [ "${FAKE_GUEST_FAIL:-}" != 1 ] ;;
			*'TEGO_CHECKSUMS_SHA256="$4" sh'* )
				[ "${FAKE_UPDATE_FAIL:-}" != 1 ] || exit 42
				# Execute the update's fixed shell body locally, with downloads still stubbed.
				shift
				while [ "$1" != sh ]; do shift; done
				# limactl does not export the Mac installer environment into the guest.
				(unset TEGO_BASE_URL; PATH="$PATH:$FAKE_GUEST_TOOLS" FAKE_CORRUPT_INSTALLER=${FAKE_CORRUPT_GUEST_INSTALLER:-0} "$@") ;;
			*'mac-copy'*|*'$HOME/projects'*)
				# The copy helper's side in the VM runs here, in a stand-in VM home; exec, so that ending this limactl ends it.
				shift
				while [ "$1" != sh ]; do shift; done
				HOME="${FAKE_VM_HOME:-$HOME/vm}" exec "$@" ;;
			*'mktemp -d'*|*'rm -rf "$1"'*)
				# The import's private folder in the VM, made and removed here.
				shift
				while [ "$1" != sh ]; do shift; done
				HOME="${FAKE_VM_HOME:-$HOME/vm}" "$@" ;;
			*' rules import "$@"'*)
				# The VM's tego rules import: the file it is given (the last argument) must be there, with its own name.
				for last do :; done
				if [ -f "$last" ]; then echo "imported in the VM: ${last##*/}" >>"$FAKE_LOG"; echo "$last" >"$FAKE_LOG.imported"; fi
				[ "${FAKE_IMPORT_SLOW:-}" != 1 ] || { echo "$last" >"$FAKE_LOG.importing"; /bin/sleep 3; } ;;
			*'cat >"$1"'*)
				# A file sent to the VM over standard input, written here.
				shift
				while [ "$1" != sh ]; do shift; done
				HOME="${FAKE_VM_HOME:-$HOME/vm}" "$@" ;;
			*'TEGO_MAC_COPY=2'*')" setup'*)
				# The guide, speaking as setup_guide_maccopy.go does: FAKE_MAC_COPY is its request, FAKE_MAC_COPY_THEN one
				# more after the answer. FAKE_GUIDE_LEAVES=window|copy ends it without an answer once that is under way.
				[ ! -t 0 ] || echo "guide stdin: a terminal" >>"$FAKE_LOG"
				d="${FAKE_VM_HOME:-$HOME/vm}/.config/tego/mac-copy"
				for request in "${FAKE_MAC_COPY:-}" "${FAKE_MAC_COPY_THEN:-}"; do
					[ -n "$request" ] || continue
					rm -f "$d/response" "$d/progress"
					printf '%s\n' "$request" >"$d/request.tmp" && mv "$d/request.tmp" "$d/request"
					i=0
					while [ ! -f "$d/response" ] && [ "$i" -lt 300 ]; do # 30 s: a CI runner can be slow
						case "${FAKE_GUIDE_LEAVES:-}" in
							window) [ ! -s "$FAKE_LOG.window" ] || ! grep -q ' window ' "$d/progress" 2>/dev/null || exit 0 ;;
							copy) [ ! -s "$FAKE_LOG.copying" ] || ! grep -q ' copying ' "$d/progress" 2>/dev/null || { cat "$d/progress" >>"$FAKE_LOG"; exit 0; } ;;
						esac
						sleep 0.1; i=$((i + 1))
					done
					echo "guide got: $(cat "$d/response" 2>/dev/null)" >>"$FAKE_LOG"
				done
				exit "${FAKE_GUIDE_STATUS:-0}" ;;
			*'TEGO_ON_MAC=1'*')" setup'*) exit "${FAKE_GUIDE_STATUS:-0}" ;;
			*'grep -o'*) [ "${FAKE_NO_URL:-}" != 1 ] || exit 1; mkdir -p "$HOME/.tego"
				[ -z "${FAKE_LINK:-}" ] || { printf '%b\n' "$FAKE_LINK"; exit 0; } # a VM that answers what it likes
				printf '%s\n' "${FAKE_URL:-http://127.0.0.1:8484/?t=test}" >"$HOME/.tego/dashboard.log"
				shift
				while [ "$1" != sh ]; do shift; done
				"$@" ;; esac ;;
	start)
		echo "limactl $*" >>"$FAKE_LOG"
		# Lima's own words, which the installer keeps in its log.
		echo 'INFO[0000] Starting the instance'
		for arg do
			case "$arg" in
				*.yaml)
					[ -f "$arg" ] || { echo 'template must be local' >&2; exit 1; }
					[ "$(ls -ld "${arg%/*}" | cut -c1-10)" = drwx------ ] || exit 1
					cmp "$arg" "$FAKE_BIN/tego.yaml" || exit 1
					echo 'verified local template in private directory' >>"$FAKE_LOG"
					;;
			esac
		done
		if [ -n "${FAKE_LIMA_SIGNAL:-}" ]; then kill -"$FAKE_LIMA_SIGNAL" "$PPID"; exit 1; fi
		if [ "${FAKE_LONG_START:-}" = 1 ]; then
			# The real limactl listens for these signals itself, also when it was started with them ignored.
			exec python3 -c '
import signal, sys, time
def say(words):
    with open(sys.argv[1], "a") as log:
        log.write(words + "\n")
def ended(number, frame):
    say("long start ended by signal %d" % number)
    sys.exit(1)
for number in (signal.SIGINT, signal.SIGHUP, signal.SIGTERM):
    signal.signal(number, ended)
say("long start under way")
time.sleep(4)
say("long start came to its end")
' "$FAKE_LOG"
		fi
		if [ -n "${FAKE_IMAGE_PART:-}" ]; then
			# The image arrives: 100 MB are there from an earlier try, then 300, then it gets its final name.
			mkdir -p "${FAKE_IMAGE_PART%/*}"
			printf x | dd of="$FAKE_IMAGE_PART" bs=1 seek=104857600 2>/dev/null
			sleep 4
			printf x | dd of="$FAKE_IMAGE_PART" bs=1 seek=314572800 conv=notrunc 2>/dev/null
			sleep 5
			mv "$FAKE_IMAGE_PART" "${FAKE_IMAGE_PART%.part}"
			sleep 3
		fi
		[ "${FAKE_START_FAIL:-}" != 1 ] || { printf '%s\n' "Lima start failure details${FAKE_START_SAYS:-}" >&2; exit 1; }
		case "${FAKE_IMAGE_FAIL:-}" in
			1) echo 'failed to download "https://cloud-images.ubuntu.com/releases/noble/pinned.img": unexpected HTTP status Not Found' >&2; exit 1 ;;
			network|digest) echo "failed to download \"https://cloud-images.ubuntu.com/releases/noble/pinned.img\": $FAKE_IMAGE_FAIL failure" >&2; exit 1 ;;
		esac ;;
	delete)
		echo "limactl $*" >>"$FAKE_LOG"
		[ "${FAKE_DELETE_FAIL:-}" != 1 ] || exit 1 ;;
	copy)
		echo "limactl $*" >>"$FAKE_LOG"
		[ "${FAKE_COPY_FAIL:-}" != 1 ] || exit 1
		# As limactl does, a source with a colon is read as machine:path.
		[ "$2" = -r ] || case "$2" in *:*) echo "instance does not exist" >&2; exit 1 ;; esac
		if [ "$2" = -r ]; then cp -R "$3" "${FAKE_VM_HOME:-$HOME/vm}/projects/"; else cp "$2" "${3#tego:}"; fi ;;
	*) echo "limactl $*" >>"$FAKE_LOG" ;;
esac
EOF
	# All downloads stay in this case's release fixture; no network is used.
	cp "$here/../examples/lima/tego.yaml" "$b/tego.yaml"
	printf '#!/bin/sh\necho "guest installed $TEGO_VERSION checksums=${TEGO_CHECKSUMS_SHA256:-missing} base=${TEGO_BASE_URL:-missing}" >>"$FAKE_LOG"\necho "guest yes=${TEGO_YES:-none}" >>"$FAKE_LOG"\n' >"$b/install.sh"
	printf 'guest binary fixture\n' >"$b/tego_0.1.3_linux_arm64"
	printf 'guest control fixture\n' >"$b/tego-control_0.1.3_linux_arm64"
	(cd "$b" && suite_sha256 -- tego.yaml install.sh *linux_arm64) >"$b/checksums"
	cat >"$b/curl" <<'EOF'
#!/bin/sh
out='' url=''
while [ "$#" -gt 0 ]; do
	case "$1" in
		-o) out=$2; shift 2 ;;
		--proto|--proto-redir|--connect-timeout|--max-time|-w) shift 2 ;;
		-*) shift ;;
		*) url=$1; shift ;;
	esac
done
echo "curl $url" >>"$FAKE_LOG"
[ "${FAKE_DOWNLOAD_FAIL:-}" != 1 ] || exit 7
b=${0%/*}
case "$url" in
	https://github.com/lima-vm/lima/releases/download/v*/lima-*-Darwin-*.tar.gz)
		[ "${FAKE_LIMA_DOWN:-}" != 1 ] || exit 7
		cp "${FAKE_LOG%/*}/lima-fixture.tar.gz" "$out"
		[ "${FAKE_LIMA_CORRUPT:-}" != 1 ] || echo corrupt >>"$out" ;;
	# The releases/latest page: -w makes the real curl print the status and where the page redirects to.
	https://github.com/Attention-Span-AI/Tego/releases/latest)
		[ -z "${FAKE_LOOKUP_STATUS:-}" ] || { printf '%s ' "$FAKE_LOOKUP_STATUS"; exit 0; }
		printf '302 https://github.com/Attention-Span-AI/Tego/releases/tag/%s' "${FAKE_LATEST:-v0.1.3}"
		exit 0 ;;
	*/tego.yaml) cp "$b/tego.yaml" "$out"; [ "${FAKE_CORRUPT:-}" != 1 ] || echo corrupt >>"$out" ;;
	*/tego_0.1.3_linux_arm64|*/tego-control_0.1.3_linux_arm64) cp "$b/${url##*/}" "$out" ;;
	*/install.sh) cp "$b/install.sh" "$out"; [ "${FAKE_CORRUPT_INSTALLER:-}" != 1 ] || echo corrupt >>"$out" ;;
	*_checksums.txt) cp "$b/checksums" "$out" ;;
	*.sigstore.json) echo bundle >"$out" ;;
	*) echo "unexpected URL: $url" >&2; exit 1 ;;
esac
printf 200
EOF
	cat >"$b/cosign" <<'EOF'
#!/bin/sh
echo "cosign $*" >>"$FAKE_LOG"
[ "${FAKE_VERIFY_FAIL:-}" != 1 ]
EOF
	cat >"$b/gh" <<'EOF'
#!/bin/sh
echo "gh $*" >>"$FAKE_LOG"
[ "${FAKE_VERIFY_FAIL:-}" != 1 ] || exit 1
case "$*" in *"${FAKE_GH_REFUSE:-//none//}"*) exit 1 ;; esac
EOF
	chmod +x "$b/curl" "$b/cosign" "$b/gh"
	chmod +x "$b/uname" "$b/sw_vers" "$b/df" "$b/brew" "$b.lima/limactl"
}

# check NAME WANT_CODE WANT_TEXT... : runs install.sh with the environment already exported by the caller
# (via env in the case) and checks the exit code and that output plus the command log contain each text.
check() {
	name=$1 want=$2
	shift 2
	if [ "$code" != "$want" ]; then
		echo "FAIL $name: exit $code, want $want"
		sed 's/^/    /' "$tmp/out"
		fails=$((fails + 1))
		return
	fi
	for t in "$@"; do
		if ! grep -qF -- "$t" "$tmp/out" "$tmp/log" 2>/dev/null; then
			echo "FAIL $name: no \"$t\""
			sed 's/^/    out: /' "$tmp/out"
			sed 's/^/    log: /' "$tmp/log" 2>/dev/null || true
			fails=$((fails + 1))
			return
		fi
	done
	echo "ok   $name"
}
absent() { # absent NAME TEXT: the text must not be in the output or the log
	if grep -qF -- "$2" "$tmp/out" "$tmp/log" 2>/dev/null; then
		echo "FAIL $1: unexpected \"$2\""
		fails=$((fails + 1))
	fi
}

absent_log() { # absent_log NAME TEXT: the text must not be in the log of the commands run
	if grep -qF -- "$2" "$tmp/log" 2>/dev/null; then
		echo "FAIL $1: unexpected \"$2\" in the log"
		fails=$((fails + 1))
	fi
}

finish_once() {
	if [ "$(grep -c 'curl -fsSL .*install.sh |' "$tmp/out")" != 1 ]; then
		echo "FAIL M4 $1: installer command repeated or missing"; fails=$((fails + 1))
	else
		echo "ok   M4 $1: installer command once"
	fi
}

# run CASE [VAR=value...]: a fresh set of stubs per case. LIMA=1 puts limactl on PATH, LIMA=homebrew only in Homebrew's
# folder; BREW=0 removes brew; OWN=1 keeps the Lima an earlier case's installer brought.
run() {
	c=$1
	shift
	bin="$tmp/$c/bin"
	stubs "$bin"
	: >"$tmp/log"
	path="$bin:/usr/bin:/bin"
	rm -f "$sys/opt/homebrew/bin/limactl"
	case " $* " in *" OWN=1 "*) ;; *) rm -rf "$tmp/.local/share/tego" ;; esac
	for kv in "$@"; do
		case "$kv" in
			LIMA=1) cp "$bin.lima/limactl" "$bin/limactl" ;;
			LIMA=homebrew) cp "$bin.lima/limactl" "$sys/opt/homebrew/bin/limactl" ;;
			BREW=0) rm -f "$bin/brew" ;;
			OLD_TEMPLATE=1)
				# v0.1.3 provisioning ignores all parameters and fetches mutable latest.
				printf 'provision:\n  - mode: user\n    script: |\n      curl -fsSL https://github.com/Attention-Span-AI/Tego/releases/latest/download/install.sh | sh\n' >"$bin/tego.yaml"
				(cd "$bin" && suite_sha256 tego.yaml install.sh) >"$bin/checksums"
				;;
		esac
	done
	code=0
	env -i HOME="$tmp" TMPDIR="$tmp" SHELL=/bin/zsh PATH="$path" TEGO_TEST_SYSROOT="$sys" TEGO_TEST_RETRY_WAIT="0 0" \
		FAKE_LOG="$tmp/log" FAKE_BIN="$bin" FAKE_GUEST_TOOLS="$guest_tools" "$@" "$sh" "$script" >"$tmp/out" 2>&1 </dev/null || code=$?
}

# Give /dev/tty a real terminal while stdin remains the piped install script.
# Python is test infrastructure only; the Mac installer itself has no new dependency.
tty_run() {
	code=0
	python3 - "$sh" "$script" "$tmp" "$bin" "$@" <<'PYTTY' >"$tmp/out" 2>&1 || code=$?
import os, pty, select, signal, sys, time
shell = sys.argv.pop(1)
script, tmp, bin, answer = sys.argv[1:5]
pid, fd = pty.fork()
if pid == 0:
    # The installer's INT and TERM traps only work if the signals are not ignored on entry (POSIX: a signal ignored when a
    # shell starts stays ignored, and no trap changes that). A suite started as a background job (or by a runner that
    # ignores SIGINT) passes that on through python to this terminal session, and the INT case then ended in the failure
    # branch (exit 2) instead of the trap (130): the session gets the default dispositions, whatever started the suite.
    for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGQUIT):
        signal.signal(signum, signal.SIG_DFL)
    env = dict(HOME=tmp, TMPDIR=tmp, SHELL='/bin/zsh', PATH=bin+':/usr/bin:/bin',
               TEGO_TEST_SYSROOT=tmp+'/sys', TEGO_TEST_RETRY_WAIT='0 0', FAKE_BIN=bin,
               FAKE_LOG=tmp+'/log', FAKE_GUEST_TOOLS=tmp+'/guest-tools', FAKE_VM='Running', FAKE_GUEST_VERSION='v0.1.2')
    env.update(x.split('=', 1) for x in sys.argv[5:])
    # The trap: a person's shell lives on after a Ctrl-C in its job, and reports how the job ended.
    os.execve(shell, ['sh', '-c', 'trap : INT; cat "$1" | "$2"', 'sh', script, shell], env)
output = b''
# "ahead": Enter is pressed while the installer runs, then the question is answered no once it is on the screen.
if answer == 'ahead':
    os.write(fd, b'\n\n')
    answer = 'n'
# "first|second": one answer for each question in turn.
answers = answer.split('|')
# A long start gets a Ctrl-C from the keyboard, which reaches every process in the terminal's group.
press = 'FAKE_LONG_START=1' in sys.argv
status = None
end = time.monotonic() + 60
while time.monotonic() < end:
    if press and 'long start under way' in open(tmp + '/log').read():
        os.write(fd, b'\x03')
        press = False
    if select.select([fd], [], [], 0.1)[0]:
        try:
            data = os.read(fd, 65536)
        except OSError:
            break
        if not data:
            break
        output += data
        if answers and output.count(b'? [Y/n]') + output.count(b'? [y/N]') > len(answer.split('|')) - len(answers):
            os.write(fd, answers.pop(0).encode() + b'\n')
    else:
        ended, said = os.waitpid(pid, os.WNOHANG)  # os.waitid is not in a Mac's Python
        if ended:
            status = said
            break  # the installer ended; what it left running may still hold the terminal
else:
    os.kill(pid, 9)
    print('FAIL terminal test timed out')
if status is None:
    _, status = os.waitpid(pid, 0)
os.close(fd)
sys.stdout.buffer.write(output)
sys.exit(os.waitstatus_to_exitcode(status))
PYTTY
}

latest="https://github.com/Attention-Span-AI/Tego/releases/download/v0.1.3/tego.yaml"

# Public issue 87: the folders the installer makes for the tego command are never group-writable, even under the login
# umask 0002 (the VM's install makes its own the same way: scripts/install_test.sh).
login_umask=$(umask)
umask 0002
run fresh TEGO_YES=1
umask "$login_umask"
check "fresh Mac: brings Lima, sets up the VM, adds tego" 0 "Lima isn't installed. Tego uses this free program to run its Linux VM." \
	"Download Lima $pin (about 50 MB, from its GitHub releases)? [Y/n] yes" \
	"curl https://github.com/lima-vm/lima/releases/download/v$pin/lima-$pin-Darwin-arm64.tar.gz" "own lima: start" \
	"limactl start --tty=false --name=tego --mount-none --param=tego_version=v0.1.3" "--param=checksums_sha256=$(suite_sha256 "$tmp/fresh/bin/checksums" | awk '{print $1}')" "verified local template in private directory" "✓ Lima $pin (Tego's own copy, in ~/.local/share/tego/lima)" "✓ Tego's VM is ready" "✓ tego command added" \
	"Next steps" "Open a new Terminal window, then type tego setup"
absent "fresh Mac: Homebrew is not touched" "brew "
absent "fresh Mac: no other download source is spoken of" "The download comes from"
{ [ -x "$own_lima/bin/limactl" ] && [ -d "$own_lima/share/lima" ] && [ -f "$own_lima/.tego-created" ]; } || fail "fresh Mac: Lima is not whole in $own_lima"
{ [ ! -e "$tmp/.local/bin/limactl" ] && [ ! -L "$tmp/.local/bin/limactl" ]; } || fail "fresh Mac: a limactl was put in ~/.local/bin, where it would hide another one"
grep -q 'caffeinate -i -w [0-9]' "$tmp/log" || fail "fresh Mac: nothing keeps the Mac awake during the downloads"
# The installer may become the VM's shell or the guide in this same process: what waits for it is ended when Lima is there.
i=0
while [ "$i" -lt 20 ] && ! grep -q 'ended early' "$tmp/log"; do sleep 0.1; i=$((i + 1)); done
grep -q 'ended early' "$tmp/log" || fail "fresh Mac: what keeps the Mac awake while Lima arrives outlives that step"
[ -x "$tmp/.local/bin/tego" ] || { echo "FAIL fresh Mac: no tego command in ~/.local/bin"; fails=$((fails + 1)); }
grep -q 'added by the Tego installer' "$tmp/.zshrc" 2>/dev/null || { echo "FAIL fresh Mac: PATH line not added to ~/.zshrc"; fails=$((fails + 1)); }
absent "fresh Mac: hides Lima's own output" "INFO["
# shellcheck disable=SC2012 # the symbolic mode ls prints reads the same on every system; find has no portable way to print it
folder_modes=$(ls -ld "$tmp/.local" "$tmp/.local/bin" | cut -c1-10 | tr '\n' ' ')
[ "$folder_modes" = "drwxr-xr-x drwxr-xr-x " ] ||
	{ echo "FAIL fresh Mac under umask 0002: the folders made for the tego command are not 755: $folder_modes"; fails=$((fails + 1)); }

# bash: the PATH line goes in the profile a login bash already reads, never a new .bash_profile that would hide it
mkdir -p "$tmp/bashhome" && echo '# mine' >"$tmp/bashhome/.profile"
c=bashprofile; b2="$tmp/$c/bin"; stubs "$b2"; cp "$b2.lima/limactl" "$b2/limactl"; : >"$tmp/log"; code=0
env -i HOME="$tmp/bashhome" TMPDIR="$tmp" SHELL=/bin/bash PATH="$b2:/usr/bin:/bin" TEGO_TEST_SYSROOT="$sys" FAKE_LOG="$tmp/log" FAKE_BIN="$b2" FAKE_VM=Running TEGO_YES=1 \
	"$sh" "$script" >"$tmp/out" 2>&1 </dev/null || code=$?
check "bash with only a .profile: the line goes there" 0 "Open a new Terminal window, then type tego setup" "exec bash -l"
grep -q 'added by the Tego installer' "$tmp/bashhome/.profile" || { echo "FAIL bash: PATH line not in .profile"; fails=$((fails + 1)); }
[ ! -e "$tmp/bashhome/.bash_profile" ] || { echo "FAIL bash: a .bash_profile now hides .profile"; fails=$((fails + 1)); }

# bash on a Mac reads no .bashrc and, where a .bash_profile is, no .profile: a line there counts when .bash_profile reads it.
for reads in '' '. ~/.bashrc'; do
	rm -rf "$tmp/bashhome" && mkdir -p "$tmp/bashhome"
	# shellcheck disable=SC2016 # literal start-up lines
	printf 'export PATH="$HOME/.local/bin:$PATH"\n' | tee "$tmp/bashhome/.bashrc" >"$tmp/bashhome/.profile"
	printf '# mine\n%s\n' "$reads" >"$tmp/bashhome/.bash_profile"
	: >"$tmp/log"
	code=0
	env -i HOME="$tmp/bashhome" TMPDIR="$tmp" SHELL=/bin/bash PATH="$b2:/usr/bin:/bin" TEGO_TEST_SYSROOT="$sys" FAKE_LOG="$tmp/log" FAKE_BIN="$b2" FAKE_VM=Running TEGO_YES=1 \
		"$sh" "$script" >"$tmp/out" 2>&1 </dev/null || code=$?
	check "bash with a .bash_profile that reads '$reads'" 0 "exec bash -l"
	lines=$(grep -c 'added by the Tego installer' "$tmp/bashhome/.bash_profile" || :)
	[ "$lines" = "$([ -n "$reads" ] && echo 0 || echo 1)" ] || fail "bash: $lines PATH lines in a .bash_profile that reads '$reads'"
done

run fish LIMA=1 FAKE_VM=Running TEGO_YES=1 SHELL=/usr/bin/fish XDG_CONFIG_HOME="$tmp/fish-config"
check "fish receives its own PATH configuration" 0 "exec fish -l"
fishfile="$tmp/fish-config/fish/conf.d/tego.fish"
# shellcheck disable=SC2016 # this is the literal fish configuration
if ! grep -qF 'fish_add_path "$HOME/.local/bin"' "$fishfile" 2>/dev/null; then
	echo 'FAIL fish: no fish PATH configuration'; fails=$((fails + 1))
fi
run fishagain LIMA=1 FAKE_VM=Running TEGO_YES=1 SHELL=/usr/bin/fish XDG_CONFIG_HOME="$tmp/fish-config"
check "fish configuration is idempotent" 0
[ "$(grep -c 'added by the Tego installer' "$fishfile" 2>/dev/null || true)" = 1 ] || {
	echo 'FAIL fish: PATH configuration missing or duplicated'; fails=$((fails + 1));
}

# Dotfile managers commonly link fish itself or conf.d to the caller's own tree.
# Keep writing the PATH line through those links, once across repeated installs.
for linked in fish conf.d; do
	config="$tmp/linked-$linked-config"
	target="$tmp/linked-$linked-target"
	mkdir -p "$config" "$target"
	case "$linked" in
		fish) mkdir -p "$target/conf.d"; ln -s "$target" "$config/fish"; fishfile="$target/conf.d/tego.fish" ;;
		conf.d) mkdir -p "$config/fish"; ln -s "$target" "$config/fish/conf.d"; fishfile="$target/tego.fish" ;;
	esac
	for pass in first second; do
		run "linked-$linked-$pass" LIMA=1 FAKE_VM=Running TEGO_YES=1 SHELL=/usr/bin/fish XDG_CONFIG_HOME="$config"
		check "linked fish $linked receives PATH ($pass install)" 0 "exec fish -l"
	done
	# shellcheck disable=SC2016 # this is literal fish code, expanded by fish on startup
	if ! grep -qF 'fish_add_path "$HOME/.local/bin"' "$fishfile" || [ "$(grep -c 'added by the Tego installer' "$fishfile")" != 1 ]; then
		echo "FAIL linked fish $linked: PATH line absent or duplicated"; fails=$((fails + 1))
	fi
done

run again LIMA=1 FAKE_VM=Running TEGO_YES=1
check "second run: nothing to redo" 0 "✓ Lima 2.3.0" "✓ Tego's VM is running" "✓ tego command is up to date" "tego setup"
absent "a VM tego without rules import is not told to import" "Import them first"
run again LIMA=1 FAKE_VM=Running TEGO_YES=1 FAKE_GUEST_GUIDE=1
check "a VM tego with rules import is told to import first" 0 "It copies your project from the Mac into the VM" "Have your own rules? Import them first:" "rules import <file | https link>"
[ "$(grep -c 'added by the Tego installer' "$tmp/.zshrc")" = 1 ] || { echo "FAIL second run: PATH line added twice"; fails=$((fails + 1)); }
absent "second run: nothing to redo" "limactl start"
absent "second run: nothing to redo" "brew "

run old LIMA=1 FAKE_LIMA=1.0.1 TEGO_YES=1
check "old Lima: stays, and Tego brings a copy of its own" 0 "✗ Lima 1.0.1 is too old" "It stays as it is" "✓ Lima $pin (Tego's own copy" "own lima: start --tty=false --name=tego"
absent "old Lima: somebody's Homebrew is not touched" "brew "
grep -q 'echo "limactl version' "$bin/limactl" || fail "old Lima: the person's limactl was changed"
run old2 OWN=1 LIMA=1 FAKE_LIMA=1.0.1 FAKE_VM=Running TEGO_YES=1
check "old Lima beside Tego's copy: the next run uses the copy" 0 "✓ Lima $pin"
absent "old Lima beside Tego's copy: nothing is downloaded again" "lima-$pin-Darwin"

# The Lima download: checked, tried, and gone without a trace when it is not good. Nothing here may start a VM.
lima_refused() { # lima_refused CASE CODE TEXT [VAR=value...]
	lr_name=$1 lr_code=$2 lr_text=$3
	shift 3
	run "$lr_name" TEGO_YES=1 "$@"
	check "Lima $lr_name: said, with the ways out" "$lr_code" "$lr_text" "https://lima-vm.io/docs/installation/" "brew install lima" "The installer again: curl"
	absent_log "Lima $lr_name: no machine is made" "limactl start"
	absent_log "Lima $lr_name: brew is named, never run" "brew "
	[ ! -e "$tmp/.local/share/tego" ] || fail "Lima $lr_name: something was left in ~/.local/share/tego"
	[ -z "$(find "$tmp" -maxdepth 3 -name 'lima-*-Darwin-*' -print)" ] || fail "Lima $lr_name: the download was left behind"
}
lima_refused corrupt 7 "is not the file Lima published (its SHA-256 is wrong), so it was not used" FAKE_LIMA_CORRUPT=1
lima_refused network 6 "Lima could not be downloaded from github.com" FAKE_LIMA_DOWN=1
lima_refused broken 2 "does not run on this Mac" FAKE_OWN_BROKEN=1
lima_refused other-version 2 "does not run on this Mac" FAKE_OWN_LIMA=2.3.0
mkdir -p "$own_lima" && echo mine >"$own_lima/mine"
run lima-folder-taken OWN=1 TEGO_YES=1
check "a folder where Tego's Lima goes, not made by Tego, is not touched" 8 "that this installer did not put there. It was not touched."
[ "$(cat "$own_lima/mine")" = mine ] || fail "a folder where Tego's Lima goes: its file was changed"

# The chip decides the file: Intel, and an Apple chip whose Terminal runs in Intel mode.
run intel TEGO_YES=1 FAKE_CHIP=x86_64 FAKE_VM=Running
check "Intel Mac: Lima's Intel file" 0 "lima-$pin-Darwin-x86_64.tar.gz"
run rosetta TEGO_YES=1 FAKE_CHIP=x86_64 FAKE_ROSETTA=1 FAKE_VM=Running
check "Apple chip under Rosetta: Lima's Apple file" 0 "lima-$pin-Darwin-arm64.tar.gz"

# Homebrew's Lima off the PATH (a terminal opened before Homebrew's line, an ssh login) is still a Lima.
run offpath LIMA=homebrew FAKE_VM=Running TEGO_YES=1
check "Lima only in Homebrew's folder is found" 0 "✓ Lima 2.3.0" "✓ Tego's VM is running"
absent "Lima only in Homebrew's folder: nothing is downloaded" "lima-$pin-Darwin"

# One version of Lima is pinned, in one place, with a sum for each chip that is a sum.
[ "$(grep -c '^lima_version=[0-9.]*$' "$real_script")" = 1 ] || fail "Lima pin: not one lima_version line"
{ [ -n "$pin" ] && [ "$(grep -cF "$pin" "$real_script")" = 1 ]; } || fail "Lima pin: the version is written in more than one place"
[ "$(grep -cE '^lima_sha256_(arm64|x86_64)=[0-9a-f]{64}$' "$real_script")" = 2 ] || fail "Lima pin: not a SHA-256 for each chip"
# The installer and the command it writes look for Lima with the same lines (only the indent differs).
sed -n '/# find_lima begins/,/# find_lima ends/p' "$real_script" | sed 's/^	*//' >"$tmp/find-lima"
awk '/find_lima begins/ {n++} {print >(FILENAME "." n)}' "$tmp/find-lima"
{ [ -s "$tmp/find-lima.2" ] && cmp -s "$tmp/find-lima.1" "$tmp/find-lima.2"; } || fail "find_lima: the installer's and the tego command's are not the same"
# So too for drop_typed, which the command's own questions need.
sed -n '/# drop_typed begins/,/# drop_typed ends/p' "$real_script" | sed 's/^	*//' >"$tmp/drop-typed"
awk '/drop_typed begins/ {n++} n {print >(FILENAME "." n)}' "$tmp/drop-typed"
{ [ -s "$tmp/drop-typed.2" ] && cmp -s "$tmp/drop-typed.1" "$tmp/drop-typed.2"; } || fail "drop_typed: the installer's and the tego command's are not the same"

run stopped LIMA=1 FAKE_VM=Stopped TEGO_YES=1
check "VM stopped: starts it" 0 "○ Tego's VM is stopped" "limactl start tego" "✓ Tego's VM is running"
run brokenvm LIMA=1 FAKE_VM=Broken TEGO_YES=1
check "VM left broken by a Mac that went down: starts it" 0 "limactl start tego" "✓ Tego's VM is running"
run slowstart LIMA=1 FAKE_VM=Stopped FAKE_START_FAIL=1 FAKE_VM_AFTER=Running TEGO_YES=1
check "Lima stops waiting for a VM that is up: goes on" 0 "limactl start tego" "✓ Tego's VM is running"
run nostart LIMA=1 FAKE_VM=Stopped FAKE_START_FAIL=1 TEGO_YES=1
check "VM that does not start: says what Lima said" 8 "Lima start failure details" "The full log is in"

# A new VM gets the smaller of 8 GB and half of the Mac's memory; a VM that is there keeps its size.
for case in 8:4 16:8 24:8; do
	mac=${case%:*} gets=${case#*:}
	run "memory-$mac" TEGO_YES=1 "FAKE_MEMSIZE=$((mac * 1073741824))"
	check "a Mac with $mac GB gives its new VM $gets GB" 0 "Tego's Linux gets $gets GB of this Mac's $mac GB of memory." \
		"limactl start --tty=false --name=tego --mount-none --memory=$gets --param=tego_version=v0.1.3"
done
for said in "" lots; do
	run "memory-unread-$said" TEGO_YES=1 "FAKE_MEMSIZE=$said"
	check "a Mac that does not say its memory ($said): the template's holds" 0 "limactl start --tty=false --name=tego --mount-none --param=tego_version=v0.1.3"
	absent "no memory is asked for" "--memory"
	absent "no memory is named" "GB of memory."
done
run memory-there LIMA=1 FAKE_VM=Stopped TEGO_YES=1 FAKE_MEMSIZE=8589934592
check "a VM that is there keeps its size" 0 "limactl start tego"
absent "a VM that is there is given no memory" "--memory"

# The first start goes on in the background after a Ctrl-C: a second run waits for it instead of starting beside it.
run firststart LIMA=1 FAKE_VM=Running FAKE_STARTING=3 TEGO_YES=1
check "a first start still going: the second run waits and says so" 0 "still being set up or started by an earlier command. Waiting for it." "✓ Tego's VM is running"
absent "a first start still going: no second start beside it" "limactl start"
# Lima's folder for the VM without a disk or an image: the first start ended before its download did.
mkdir -p "$tmp/.lima/tego"
printf '# tego-mac-provisioning: 1\n' >"$tmp/.lima/tego/lima.yaml"
run unfinished LIMA=1 FAKE_VM=Stopped TEGO_YES=1
check "a VM whose download was cut: goes on with it" 0 "Tego's VM is not finished: the rest of its 600 MB download is missing." "Go on with it? [Y/n] yes" "limactl start --tty=false tego" "✓ Tego's VM is ready"
rm -rf "$tmp/.lima"

# ~/.local/bin/tego that is not this installer's: another program, one that speaks of Tego's installer, a link (to one, to the
# installer's own command, or to nowhere), a folder. Said by what
# it is, left as it is, never written over or through; the VM is still brought up to date.
mv "$tmp/.local/bin/tego" "$tmp/tego-command"
for kind in program mention link ourlink dangling folder; do
	theirs="$tmp/.local/bin/tego"
	case "$kind" in
		program) printf '#!/bin/sh\necho theirs\n' >"$theirs"; chmod +x "$theirs"; what="is another program" ;;
		mention) printf "#!/bin/sh\n# mine, not the one from\n# Tego's installer\necho theirs\n" >"$theirs"; chmod +x "$theirs"; what="is another program" ;;
		ourlink) cp "$tmp/tego-command" "$tmp/their-tool"; ln -s "$tmp/their-tool" "$theirs"; what="is a link to $tmp/their-tool" ;;
		link) printf 'theirs\n' >"$tmp/their-tool"; ln -s "$tmp/their-tool" "$theirs"; what="is a link to $tmp/their-tool" ;;
		dangling) ln -s "$tmp/their-gone" "$theirs"; what="is a link to $tmp/their-gone" ;;
		folder) mkdir "$theirs"; what="is a folder" ;;
	esac
	run "foreign-$kind" LIMA=1 FAKE_VM=Running TEGO_YES=1 FAKE_GUEST_VERSION=v0.1.2
	check "somebody's tego ($kind) is not written over" 8 "$what" "It was not touched." "limactl shell tego" "guest installed v0.1.3"
	absent "somebody's tego ($kind): no next step that needs the command" "Next steps"
	case "$kind" in
		program) [ "$(cat "$theirs")" = "$(printf '#!/bin/sh\necho theirs')" ] || fail "somebody's tego (program) was changed" ;;
		mention) [ "$(tail -n 1 "$theirs")" = 'echo theirs' ] || fail "somebody's tego (mention) was changed" ;;
		ourlink) { [ -L "$theirs" ] && cmp -s "$tmp/tego-command" "$tmp/their-tool"; } || fail "somebody's tego (ourlink) was changed or written through" ;;
		link) { [ -L "$theirs" ] && [ "$(cat "$tmp/their-tool")" = theirs ]; } || fail "somebody's tego (link) was changed or written through" ;;
		dangling) { [ -L "$theirs" ] && [ ! -e "$tmp/their-gone" ]; } || fail "somebody's tego (dangling) was written through" ;;
		folder) [ -z "$(find "$theirs" -mindepth 1 -print)" ] || fail "somebody's tego (folder) was written into" ;;
	esac
	if [ "$kind" = folder ]; then rmdir "$theirs"; else rm -f "$theirs"; fi
done
mv "$tmp/tego-command" "$tmp/.local/bin/tego"

run pinned LIMA=1 TEGO_YES=1 TEGO_VERSION=v0.1.3
check "TEGO_VERSION picks that release's template" 0 \
	"curl $latest" "--param=tego_version=v0.1.3" "verified local template in private directory"

page="https://github.com/Attention-Span-AI/Tego/releases/latest"
run unnamed LIMA=1 TEGO_YES=1
check "the Mac reads the latest release from the releases page" 0 "curl $page" "--param=tego_version=v0.1.3"
absent_log "the Mac asks GitHub's API nothing by default" "api.github.com"

# A published copy knows its own release: with no TEGO_VERSION the newer of it and the latest is installed, and its own
# when the latest cannot be learned. The stand-in release folder holds v0.1.3.
published="$script"
own_copy() {
	sed "s|^own_release=''\$|own_release='$1'|" "$published" >"$tmp/install-own.sh"
	grep -qxF "own_release='$1'" "$tmp/install-own.sh" || fail "the installer has no own_release='' line to write a release into"
	script="$tmp/install-own.sh"
}
named_none="GitHub did not name the latest version. Installing v0.1.3, the release this installer belongs to."
for c in "v0.1.3 v0.1.2 newer-than-latest" "v0.1.2 v0.1.3 older-than-latest" "v0.1.3 v0.1.3 equal-to-latest" \
	"v0.1.3-rc.1 v0.1.3 a-candidate-of-the-latest" "v0.1.3 v0.1.3-rc.2 a-release-over-a-latest-candidate"; do
	# shellcheck disable=SC2086 # three words
	set -- $c
	own_copy "$1"
	run "own-$3" LIMA=1 TEGO_YES=1 "FAKE_LATEST=$2"
	check "own release $3 (own $1, latest $2)" 0 "curl $latest" "--param=tego_version=v0.1.3"
	absent "own release $3: a lookup that answered is not called a failure" "did not name the latest"
done
own_copy v0.1.3
run own-refused LIMA=1 TEGO_YES=1 FAKE_LOOKUP_STATUS=403
check "a refused lookup: the installer's own release is installed, and says so" 0 "$named_none" "--param=tego_version=v0.1.3"
run own-none-yet LIMA=1 TEGO_YES=1 FAKE_LOOKUP_STATUS=404
check "no release listed yet: the installer's own release is installed" 0 "$named_none" "--param=tego_version=v0.1.3"
script="$published"
run refused LIMA=1 TEGO_YES=1 FAKE_LOOKUP_STATUS=403
check "a refused lookup with no own release stops as before" 6 "answered HTTP 403 when asked for the latest release"
absent "a refused lookup with no own release starts no VM" "limactl start"
own_copy 'v0.1.3;x'
run own-broken LIMA=1 TEGO_YES=1
check "an own release that is not one is a stop" 5 "this installer's own release is not a release version"
absent_log "an own release that is not one: nothing is fetched" "releases/"
own_copy v9.9.9
run own-and-named LIMA=1 TEGO_YES=1 TEGO_VERSION=v0.1.3
check "TEGO_VERSION beside an own release wins" 0 "curl $latest" "--param=tego_version=v0.1.3"
absent_log "TEGO_VERSION beside an own release: no lookup" "releases/latest"
own_copy v0.1.3-rc.1
run own-candidate-images LIMA=1 TEGO_YES=1 FAKE_IMAGE_FAIL=1
check "a candidate's installer names its own address to run again" 8 "releases/download/v0.1.3-rc.1/install.sh | sh"
script="$published"

run freshmirror LIMA=1 TEGO_YES=1 TEGO_BASE_URL=https://mirror.example/tego/releases/download
check "fresh mirror is carried into provisioning" 0 "--param=release_base=https://mirror.example/tego/releases/download"

run imagesgone LIMA=1 TEGO_YES=1 FAKE_IMAGE_FAIL=1
check "M3 missing image gives deletion before retry" 8 "First remove the incomplete VM: limactl delete tego" "The pinned VM image is no longer available" "Update the installer" "releases/latest/download/install.sh | sh"
absent "M3 installer leaves deletion to person" "limactl delete --force"
for failure in network digest; do
	run "image-$failure" LIMA=1 TEGO_YES=1 "FAKE_IMAGE_FAIL=$failure"
	check "M3 $failure gets connection advice" 8 "First remove the incomplete VM: limactl delete tego" "The VM image download failed. Check the connection and run this installer again."
	absent "M3 $failure does not claim missing image" "image is no longer available"
	absent "M3 $failure does not claim old installer" "Update the installer"
done

run incompatible LIMA=1 TEGO_YES=1 TEGO_VERSION=v0.1.3 OLD_TEMPLATE=1
check "old verified template is refused before Lima starts" 7 "v0.2.0 is the first release to support a pinned Mac install" "unset TEGO_VERSION to install the latest"
absent "old template never starts Lima" "limactl start"

run nobrew BREW=0 TEGO_YES=1
check "no Homebrew: none is needed" 0 "✓ Lima $pin" "✓ Tego's VM is ready"
absent "no Homebrew: none is asked for" "brew"

run startfail LIMA=1 TEGO_YES=1 FAKE_START_FAIL=1
check "failed VM start keeps its diagnostic log" 8 "Lima start failure details" "The full log is in"
logpath=$(sed -n 's/^.*The full log is in //p' "$tmp/out" | tail -n 1)
[ -f "$logpath" ] || { echo 'FAIL diagnostic log disappeared'; fails=$((fails + 1)); }

run oldmac FAKE_MACOS=12.6
check "macOS too old" 3 "✗ macOS 12.6. Tego's VM needs macOS 13.5 or later."
run macos135 LIMA=1 FAKE_VM=Running FAKE_MACOS=13.5
check "macOS 13.5 is enough" 0 "✓ macOS 13.5"

run disk FAKE_FREE_KB=2097152
check "too little disk" 8 "✗ 2 GB free. The VM needs about 5 GB."

run nocolor LIMA=1 FAKE_VM=Running TEGO_YES=1
absent "no colour when not a terminal" "$(printf '\033[')"

# With no terminal and no TEGO_YES the script asks nobody: it prints what is left and changes nothing. A run from
# an interactive terminal can open /dev/tty, so this case only runs where it cannot (CI).
if (: </dev/tty) 2>/dev/null; then
	echo "skip no terminal: /dev/tty is open here"
else
	run notty
	finish_once "bring Lima"
	check "no terminal: says what is left, downloads nothing" 2 "Nobody can be asked here. TEGO_YES=1 answers yes for you" \
		"Then run this installer again: curl" "releases/latest/download/install.sh | TEGO_YES=1 sh"
	if [ -s "$tmp/log" ]; then
		echo "FAIL no terminal: ran commands it should only print:"
		sed 's/^/    /' "$tmp/log"
		fails=$((fails + 1))
	fi
fi

if ! (: </dev/tty) 2>/dev/null; then
	run nocreate LIMA=1
	check "M4 no consent to create" 0 "Then run this installer again:"
	finish_once "create VM"
fi

run normalized LIMA=1 TEGO_YES=1 TEGO_VERSION=0.1.3 TEGO_VERIFY=gh
check "normalized tag binds template provenance and guest version" 0 "curl $latest" \
	"--source-ref refs/tags/v0.1.3" "--param=tego_version=v0.1.3"
check "gh authenticates guest Linux binaries before digest handoff" 0 "linux_arm64 --repo Attention-Span-AI/Tego" "tego-control_0.1.3_linux_arm64"
run guestattestation LIMA=1 TEGO_YES=1 TEGO_VERIFY=gh FAKE_GH_REFUSE=tego_0.1.3_linux_arm64
check "failed guest binary attestation refuses VM creation" 9 "gh could not verify"
absent "unattested guest binary never starts Lima" "limactl start"
run corrupt LIMA=1 TEGO_YES=1 FAKE_CORRUPT=1 TEGO_VERIFY=sha256
check "corrupt template refuses before VM creation" 7 "checksum mismatch for tego.yaml"
absent "corrupt template never starts" "limactl start"
run signature LIMA=1 TEGO_YES=1 FAKE_VERIFY_FAIL=1 TEGO_VERIFY=cosign
check "explicit cosign failure refuses before VM creation" 9 "cosign could not verify"
absent "bad signature never starts" "limactl start"
run attestation LIMA=1 TEGO_YES=1 FAKE_VERIFY_FAIL=1 TEGO_VERIFY=gh
check "explicit gh failure refuses before VM creation" 9 "gh could not verify"
absent "bad attestation never starts" "limactl start"
run pinnedexisting LIMA=1 FAKE_VM=Running TEGO_YES=1 TEGO_VERSION=v0.1.3
check "existing VM already at selected release" 0 "Tego v0.1.3 inside the VM is up to date"
absent "matching guest is not reinstalled" "guest installed"
for old in v0.1.2 broken; do
	run "update-$old" LIMA=1 FAKE_VM=Running TEGO_YES=1 TEGO_VERSION=0.1.3 FAKE_GUEST_VERSION="$old"
	from=$old; [ "$old" != broken ] || from='missing or not working'
	check "existing guest $old is updated in place" 0 "Update Tego inside the VM from $from to v0.1.3? [Y/n] yes" \
		"guest installed v0.1.3 checksums=$(suite_sha256 "$bin/checksums" | awk '{print $1}')" "Existing runs keep running" "guest yes=1"
	absent "update does not recreate or stop VM" "limactl start"
	absent "update does not stop VM" "limactl stop"
done
for reply in n ''; do
	: >"$tmp/log"
	tty_run "$reply"
	if [ "$reply" = n ]; then
		check "terminal no declines only the guest update" 0 "Skipped the VM update"
		absent "declined update never installs" "guest installed"
	else
		check "terminal Enter accepts the guest update by default" 0 "guest installed v0.1.3" "guest yes=none"
	fi
done

# Semantic version precedence, including releases and numeric prerelease identifiers.
for pair in 'v0.3.0-rc.1 v0.2.0' 'v0.1.3 v0.1.3-rc.1' 'v0.1.3-rc.10 v0.1.3-rc.2' 'v0.1.3-beta v0.1.3-alpha' 'v0.10.0 v0.2.0'; do
	guest=${pair% *}; selected=${pair#* }
	: >"$tmp/log"
	tty_run '' "FAKE_GUEST_VERSION=$guest" "TEGO_VERSION=$selected"
	check "M8 newer $guest defaults to no for $selected" 0 "Replace Tego $guest inside the VM with $selected? [y/N]" "Skipped the VM update"
	absent "M8 a version the person named is not called older" "older version"
	absent "M8 default no keeps newer guest" "guest installed"
done
for pair in 'v0.1.3-rc.1 v0.1.3' 'v0.1.3-rc.2 v0.1.3-rc.10' 'v0.1.3-1 v0.1.3-alpha' 'v0.1.2 v0.1.3'; do
	guest=${pair% *}; selected=${pair#* }
	: >"$tmp/log"
	tty_run '' "FAKE_GUEST_VERSION=$guest" "TEGO_VERSION=$selected"
	check "M8 older $guest still defaults to update $selected" 0 "Update Tego inside the VM from $guest to $selected? [Y/n]" "guest installed $selected"
done
: >"$tmp/log"
tty_run '' FAKE_GUEST_VERSION=v0.1.3-rc.2 TEGO_VERSION=v0.1.3-rc.2
check "M8 equal prerelease is up to date" 0 "inside the VM is up to date"
absent "M8 equal prerelease never asks" "Update Tego inside"
run explicitolder LIMA=1 FAKE_VM=Running TEGO_YES=1 FAKE_GUEST_VERSION=v0.2.0 TEGO_VERSION=v0.1.3
check "M8 explicit yes replaces newer version" 0 "inside the VM with v0.1.3? [y/N] yes" "guest installed v0.1.3"
: >"$tmp/log"
tty_run '' FAKE_GUEST_VERSION=v0.2.0
check "M8 the latest release behind the VM's version is called older" 0 "Replace Tego v0.2.0 inside the VM with older version v0.1.3? [y/N]" "Skipped the VM update"

# A new VM on a terminal: the wait is said honestly, one fish swims through the silent release check and the VM's
# creation, and it is gone once the VM is ready.
run ttyfresh LIMA=1
tty_run '' FAKE_VM= TEGO_YES=1 TERM=xterm-256color
check "terminal new VM: says 5 minutes and the download, with the fish" 0 \
	"Tego's VM isn't set up yet: about 5 minutes and a 600 MB download, the first time." "><(((º>" "Tego's VM is ready"
# The screen in the order it was drawn: each \r starts a new frame.
LC_ALL=C tr '\r' '\n' <"$tmp/out" | grep -v '^$' >"$tmp/frames"
if ! grep -A1 'Set it up now' "$tmp/frames" | tail -n 1 | grep -qF 'º'; then
	echo "FAIL terminal new VM: the fish is not the first thing after Set it up now?"; fails=$((fails + 1))
elif sed -n '/º/,/VM is ready/p' "$tmp/frames" | grep -qF 'Checking who published'; then
	echo "FAIL terminal new VM: a progress line draws over the fish"; fails=$((fails + 1))
elif sed -n '/VM is ready/,$p' "$tmp/frames" | grep -qF 'º'; then
	echo "FAIL terminal new VM: the fish swims on after the VM is ready"; fails=$((fails + 1))
else
	echo "ok   terminal new VM: the fish swims from Set it up now? until the VM is ready, alone"
fi

# The same wait while the VM's image arrives where Lima keeps it: how much of it is there, how long the rest takes, and
# that Linux starts once it is. Every line drawn over itself fits 80 columns.
image=$(sed -n 's/^.*location: "\(.*-arm64[.]img\)".*/\1/p' "$bin/tego.yaml" | head -n 1)
if [ -z "$image" ]; then fail "image progress: no arm64 image in the template"; fi
part="$tmp/Library/Caches/lima/download/by-url-sha256/$(printf %s "$image" | suite_sha256 | awk '{print $1}')/data.part"
: >"$tmp/log"
tty_run '' FAKE_VM= TEGO_YES=1 TERM=xterm-256color "FAKE_IMAGE_PART=$part"
check "terminal new VM: the image's download is counted" 0 "100 of 600 MB" "300 of 600 MB, 1 min left" "starting Linux" "Tego's VM is ready"
esc=$(printf '\033')
LC_ALL=C tr '\r' '\n' <"$tmp/out" | grep 'º' | sed "s/${esc}\\[[0-9;]*[A-Za-z]//g; s/º/o/g" | awk 'length > 79 {bad = 1; print} END {exit !bad}' &&
	fail "terminal new VM: a progress line is longer than the terminal is wide"
rm -rf "$tmp/Library"

run mirrorupdate LIMA=1 FAKE_VM=Running TEGO_YES=1 FAKE_GUEST_VERSION=v0.1.2 TEGO_BASE_URL=https://mirror.example/tego/releases/download
check "M9 guest receives Mac release base and verified checksums" 0 \
	"curl https://mirror.example/tego/releases/download/v0.1.3/install.sh" \
	"guest installed v0.1.3 checksums=$(suite_sha256 "$bin/checksums" | awk '{print $1}') base=https://mirror.example/tego/releases/download"

run updatebadversion LIMA=1 FAKE_VM=Running TEGO_YES=1 FAKE_GUEST_FAIL=1
check "failing version command is repaired even if it prints a version" 0 "from missing or not working to v0.1.3?" "guest installed"
run updateguestcorrupt LIMA=1 FAKE_VM=Running TEGO_YES=1 FAKE_GUEST_VERSION=v0.1.2 FAKE_CORRUPT_GUEST_INSTALLER=1
check "changed installer is refused again inside guest" 8 "FAILED"
absent "changed installer never executes inside guest" "guest installed"
run updateoldtemplate LIMA=1 FAKE_VM=Running TEGO_YES=1 FAKE_GUEST_VERSION=v0.1.2 OLD_TEMPLATE=1
check "M1 unsupported release leaves guest unchanged normally" 0 "Tego inside the VM was left as it is; updating it from the Mac needs a later release."
absent "M1 unsupported release never asks" "Update Tego inside"
absent "M1 unset version is not mentioned" "TEGO_VERSION"
absent "incompatible update never enters guest" "sha256sum -c -"
for mode in yes notty pinned; do
	case "$mode" in
		yes) run unsupportedyes LIMA=1 FAKE_VM=Running FAKE_GUEST_VERSION=broken OLD_TEMPLATE=1 TEGO_YES=1 ;;
		notty) run unsupportednotty LIMA=1 FAKE_VM=Running FAKE_GUEST_VERSION=v0.1.2 OLD_TEMPLATE=1 ;;
		pinned) run unsupportedpinned LIMA=1 FAKE_VM=Running FAKE_GUEST_VERSION=v0.1.2 OLD_TEMPLATE=1 TEGO_VERSION=v0.1.3 TEGO_YES=1 ;;
	esac
	check "M1 unsupported $mode finishes normally" 0 "Tego inside the VM was left as it is; updating it from the Mac needs a later release." "Next steps"
	absent "M1 unsupported $mode never asks" "Update Tego inside"
	absent "M1 unsupported $mode never downloads installer" "/v0.1.3/install.sh"
	if [ "$mode" = pinned ]; then
		check "M1 explicit version identified" 0 "Selected with TEGO_VERSION=v0.1.3."
	fi
done

run updatecorrupt LIMA=1 FAKE_VM=Running TEGO_YES=1 FAKE_GUEST_VERSION=v0.1.2 FAKE_CORRUPT_INSTALLER=1
check "changed update installer is refused on Mac" 7 "checksum mismatch or missing entry for install.sh"
absent "changed update installer never enters guest" "sha256sum -c -"
run updateattestation LIMA=1 FAKE_VM=Running TEGO_YES=1 FAKE_GUEST_VERSION=v0.1.2 TEGO_VERIFY=gh FAKE_GH_REFUSE=tego_0.1.3_linux_arm64
check "guest update requires binary provenance in gh mode" 9 "gh could not verify"
absent "unattested update never enters guest" "sha256sum -c -"
run updatefail LIMA=1 FAKE_VM=Running TEGO_YES=1 FAKE_GUEST_VERSION=v0.1.2 FAKE_UPDATE_FAIL=1
check "failed guest update stops installer" 8 "The full log is in"
if ! (: </dev/tty) 2>/dev/null; then
	run updatenotty LIMA=1 FAKE_VM=Running FAKE_GUEST_VERSION=v0.1.2
	finish_once "guest update"
	absent "M4 empty finish list has no header" "To finish, run:"
	check "no terminal prints update retry and stops" 2 "TEGO_YES=1 TEGO_VERSION=v0.1.3 sh"
	absent "no terminal never installs guest update" "sha256sum -c -"
fi

# A failed or declined guest update must still leave the refreshed Mac command.
stale_command() {
	printf "#!/bin/sh\n# tego on a Mac, written by Tego's installer: an older one\n# stale-mac-command\n" >"$tmp/.local/bin/tego"
	chmod +x "$tmp/.local/bin/tego"
}
refreshed_command() {
	if grep -qF stale-mac-command "$tmp/.local/bin/tego"; then
		echo "FAIL $1: stale Mac command survived"; fails=$((fails + 1))
	else
		echo "ok   $1: Mac command refreshed"
	fi
}
for problem in lookup verification update notty; do
	stale_command
	case "$problem" in
		lookup) run refreshlookup LIMA=1 FAKE_VM=Running TEGO_YES=1 FAKE_DOWNLOAD_FAIL=1; want=6 ;;
		verification) run refreshverify LIMA=1 FAKE_VM=Running TEGO_YES=1 TEGO_VERIFY=cosign FAKE_VERIFY_FAIL=1; want=9 ;;
		update) run refreshupdate LIMA=1 FAKE_VM=Running TEGO_YES=1 FAKE_GUEST_VERSION=v0.1.2 FAKE_UPDATE_FAIL=1; want=8 ;;
		notty)
			if (: </dev/tty) 2>/dev/null; then continue; fi
			run refreshnotty LIMA=1 FAKE_VM=Running FAKE_GUEST_VERSION=v0.1.2; want=2 ;;
	esac
	check "M0 $problem retains update status" "$want" "tego command is up to date"
	refreshed_command "M0 $problem"
done
stale_command
: >"$tmp/log"
tty_run n
check "M0 decline keeps refreshed command" 0 "Skipped the VM update"
refreshed_command "M0 decline"

# Execute only the extracted provisioning shell against the same download stand-ins.
# The fixture installer records its selected version; it never runs a Tego binary.
awk '/^    script: \|/ && !seen {seen=1; inside=1; next} /^probes:/ {inside=0} inside {sub(/^      /, ""); print}' \
	"$here/../examples/lima/tego.yaml" >"$tmp/provision.sh"
bin="$tmp/normalized/bin"
checksums_digest=$(suite_sha256 "$bin/checksums" | awk '{print $1}')
digest=$(suite_sha256 "$bin/install.sh" | awk '{print $1}')
: >"$tmp/log"; code=0
env -i PATH="$bin:/usr/bin:/bin:$guest_tools" HOME="$tmp/guest" TMPDIR="$tmp" FAKE_LOG="$tmp/log" \
	PARAM_release_base=https://mirror.example/tego/releases/download PARAM_checksums_sha256="$checksums_digest" PARAM_tego_version=v0.1.3 PARAM_installer_sha256="$digest" bash "$tmp/provision.sh" >"$tmp/out" 2>&1 || code=$?
check "guest provisioning installs selected release" 0 "guest installed v0.1.3 checksums=$checksums_digest base=https://mirror.example/tego/releases/download" "curl https://mirror.example/tego/releases/download/v0.1.3/install.sh"
absent "pinned guest never fetches latest" "releases/latest"
: >"$tmp/log"; code=0
env -i PATH="$bin:/usr/bin:/bin:$guest_tools" HOME="$tmp/guest" TMPDIR="$tmp" FAKE_LOG="$tmp/log" FAKE_CORRUPT_INSTALLER=1 \
	PARAM_release_base=https://mirror.example/tego/releases/download PARAM_checksums_sha256="$checksums_digest" PARAM_tego_version=v0.1.3 PARAM_installer_sha256="$digest" bash "$tmp/provision.sh" >"$tmp/out" 2>&1 || code=$?
check "guest refuses changed installer" 1 "FAILED"
absent "changed guest installer never executes" "guest installed"

# Run only the generated shell command, with every external VM, SSH and browser call replaced.
cat >"$bin/lsof" <<'EOF'
#!/bin/sh
echo "lsof $*" >>"$FAKE_LOG"
case "$*" in *"-iTCP:${FAKE_PORT:-8484}"*) ;; *) exit 1 ;; esac
[ "${FAKE_LISTENER:-}" != none ] || [ -f "$FAKE_LOG.tunnel" ] || exit 1
case "$*" in
	*-Fc*) echo cssh ;;
	*-Fp*) echo "p${FAKE_PID:-4321}" ;;
	*-Fn*) echo "n${FAKE_BIND:-127.0.0.1:${FAKE_PORT:-8484}}" ;;
esac
EOF
# Emulate macOS stat, at its own place, including lookup failures (the stat on the PATH stays GNU's, which cannot do
# this). Overrides apply to the original VM socket only; other fixture paths have the caller's metadata.
cat >"$sys/usr/bin/stat" <<'EOF'
#!/bin/sh
[ "$1" = -f ] || exit 1
format=$2
path=$3
[ "${FAKE_DIR_STAT_FAIL:-}" != 1 ] || [ "$path" != "$HOME/.lima/tego" ] || exit 1
if [ -x /usr/bin/sw_vers ]; then
	case "$path:$format" in
		"$HOME/.lima/tego:%u") [ -n "${FAKE_DIR_UID:-}" ] || exec /usr/bin/stat "$@" ;;
		"$HOME/.lima/tego:%Lp") [ -n "${FAKE_DIR_MODE:-}${FAKE_DIR_STAT_FAIL:-}" ] || exec /usr/bin/stat "$@" ;;
		"$HOME/.lima/tego/tego-dashboard.sock:"*) [ -n "${FAKE_SOCKET_UID:-}" ] || exec /usr/bin/stat "$@" ;;
		*) exec /usr/bin/stat "$@" ;;
	esac
fi
case "$path" in
	"$HOME/.lima/tego")
		[ "${FAKE_DIR_STAT_FAIL:-}" != 1 ] || exit 1
		case "$format" in %u) echo "${FAKE_DIR_UID:-$(id -u)}" ;; %Lp) echo "${FAKE_DIR_MODE:-700}" ;; esac ;;
	"$HOME/.lima/tego/tego-dashboard.sock") echo "${FAKE_SOCKET_UID:-$(id -u)}" ;;
	*) case "$format" in %u) id -u ;; %Lp) echo 700 ;; esac ;;
esac
EOF
cat >"$bin/ps" <<'EOF'
#!/bin/sh
[ ! -f "$FAKE_LOG.tunnel" ] || { id -u; exit; }
[ "${FAKE_PS_FAIL:-}" != 1 ] || exit 1
printf '  %s\n' "${FAKE_PROCESS_UID:-$(id -u)}"
EOF
cat >"$bin/ssh" <<'EOF'
#!/bin/sh
echo "ssh $*" >>"$FAKE_LOG"
case "$*" in
	*'ClearAllForwardings=yes'*) exit 255 ;;
	*'-O check'*)
		{ [ "${FAKE_STALE:-}" != 1 ] && [ "${FAKE_LISTENER:-}" != none ]; } || [ -f "$FAKE_LOG.tunnel" ] || exit 255
		echo 'Master running (pid=4321)' >&2; exit 0 ;;
esac
[ "${FAKE_SSH_FAIL:-}" != 1 ] || exit 255
case "$*" in *'-O exit'*) exit 0 ;; esac
# Record the socket path so the next invocation can find this same master.
while [ "$#" -gt 0 ]; do
	if [ "$1" = -S ]; then
		[ ! -e "$2" ] || exit 255
		printf 'new master\n' >"$2"
		printf '%s\n' "$2" >"$FAKE_LOG.tunnel"
		break
	fi
	shift
done
EOF
cat >"$bin/open" <<'EOF'
#!/bin/sh
echo "open $*" >>"$FAKE_LOG"
[ "${FAKE_OPEN_FAIL:-}" != 1 ]
EOF
chmod +x "$bin/lsof" "$bin/ssh" "$bin/open" "$sys/usr/bin/stat" "$bin/ps"
shim_call() {
	shim_command=dashboard
	for kv in "$@"; do
		case "$kv" in SHIM_COMMAND=*) shim_command=${kv#*=} ;; esac
	done
	code=0
	env -i HOME="$tmp" TMPDIR="$tmp/shim-tmp" PATH="$bin:/usr/bin:/bin" FAKE_VM=Running FAKE_LOG="$tmp/log" "$@" \
		sh "$tmp/.local/bin/tego" "$shim_command" >"$tmp/out" 2>&1 || code=$?
	if [ -n "$(find "$tmp/shim-tmp" -mindepth 1 -print)" ]; then
		echo 'FAIL tunnel left files in TMPDIR'; fails=$((fails + 1))
	fi
}
shim_run() {
	: >"$tmp/log"; rm -f "$tmp/log.tunnel"
	mkdir -p "$tmp/.lima/tego" "$tmp/shim-tmp"
	chmod 700 "$tmp/.lima/tego"
	rm -f "$tmp/.lima/tego/tego-dashboard.sock"
	# Socket contents stand in for the old and replacement masters.
	printf 'old master\n' >"$tmp/.lima/tego/tego-dashboard.sock"
	shim_call "$@"
}
shim_run FAKE_LISTENER=none FAKE_SSH_FAIL=1
check "failed SSH forwarding refuses browser" 1 "dashboard tunnel is not up"
absent "failed SSH forwarding never opens browser" "open http"
shim_run SHIM_COMMAND=setup FAKE_LISTENER=none FAKE_SSH_FAIL=1
check "start enters project shell after tunnel failure" 0 "could not open the dashboard at http://127.0.0.1:8484/?t=test. Type exit, then run tego dashboard on your Mac to try again." "last-project"
[ "$(wc -l <"$tmp/out")" -eq 2 ] || { echo 'FAIL start tunnel failure: expected the reason and what to do, a line each'; fails=$((fails + 1)); }
check "start says why the dashboard could not be opened" 0 "dashboard tunnel is not up"
shim_run SHIM_COMMAND=setup FAKE_OPEN_FAIL=1
check "setup enters project shell after browser failure" 0 "Type exit, then run tego dashboard on your Mac to try again" "last-project"
# The VM's tego decides its wording from this variable, so the shell setup opens carries it.
check "setup's project shell is marked as the Mac's" 0 "quiet env TEGO_ON_MAC=1 TEGO_MAC_SHELL=1 bash -l"
shim_run SHIM_COMMAND=setup FAKE_NO_URL=1
check "M5 start without link says dashboard is not running" 0 "tego: the dashboard is not running. Type exit, then run tego dashboard on your Mac to start it." "last-project"
if grep -qF 'http://' "$tmp/out"; then
	echo 'FAIL M5 missing link names an address'; fails=$((fails + 1))
fi
shim_run SHIM_COMMAND=setup FAKE_NO_URL=1
check "M5 setup without link says dashboard is not running" 0 "tego: the dashboard is not running. Type exit, then run tego dashboard on your Mac to start it." "last-project"
if grep -qF 'http://' "$tmp/out"; then
	echo 'FAIL M5 setup names an address'; fails=$((fails + 1))
fi
shim_run SHIM_COMMAND=setup FAKE_GUIDE_STATUS=37
check "failed guide keeps its exit status" 37
absent "failed guide opens no project shell" "last-project"
# tego setup's "A folder on my Mac": the guide asks for the Mac's folder window, the person picks a folder in it
# (FAKE_PICK, in a stand-in osascript), and the helper copies that one into the VM's ~/projects/.
cat >"$sys/usr/bin/osascript" <<'EOF'
#!/bin/sh
echo "osascript $*" >>"$FAKE_LOG"
case "${FAKE_WINDOW:-picked}" in
	picked) printf '%s/\n' "${FAKE_PICK%/}" ;;
	cancel) echo '0:90: execution error: User canceled. (-128)' >&2; exit 1 ;;
	none) echo '0:90: execution error: No user interaction allowed. (-1713)' >&2; exit 1 ;;
	odd) echo 'osascript: something else went wrong' >&2; exit 2 ;;
	open) echo $$ >"$FAKE_LOG.window"; exec sleep 60 ;;
esac
EOF
chmod +x "$sys/usr/bin/osascript"
vmhome="$tmp/vmhome"
mkdir -p "$tmp/mac/my app/src" && echo x >"$tmp/mac/my app/src/a.txt"
mac_run() { # mac_run [VAR=value...]: tego setup, whose guide asks for the folder window
	shim_run SHIM_COMMAND=setup FAKE_MAC_COPY=choose "FAKE_VM_HOME=$vmhome" "FAKE_PICK=$tmp/mac/my app" "$@"
}
copy_step="tar --no-same-owner" # the VM's end of a copy, as the log of commands shows it
not_copied() { # not_copied NAME
	absent_log "$1: nothing is copied" "$copy_step"
	[ ! -e "$vmhome/projects" ] || fail "$1: something reached the VM"
}
only_in_projects() { # only_in_projects NAME WANT...: what ~/projects of the VM holds, hidden names too
	op_name=$1
	shift
	op_got=$(find "$vmhome/projects" -mindepth 1 -maxdepth 1 -exec basename {} \; | LC_ALL=C sort | tr '\n' ' ')
	[ "$op_got" = "$*${*:+ }" ] || fail "$op_name: ~/projects holds \"$op_got\", want \"$*\""
}
old_umask=$(umask); umask 0002
mac_run
umask "$old_umask"
check "the folder picked in the Mac's window is copied" 0 "TEGO_MAC_COPY=2" "guide got: ok projects/my app" "last-project" \
	"choose folder with prompt" "Choose your project's folder. Tego copies it into its Linux VM; the agent works on the copy."
[ -f "$vmhome/projects/my app/src/a.txt" ] || fail "the Mac folder is not in the VM"
# A new VM's umask is 0002: the folders the helper makes first must still be private, or tego run refuses the registry.
for d in "$vmhome/.config" "$vmhome/.config/tego" "$vmhome/.config/tego/mac-copy"; do
	# -perm 0700 matches that mode exactly: a group- or other-writable folder is not found
	[ -n "$(find "$d" -maxdepth 0 -type d -perm 0700)" ] || fail "the copy helper made $d without mode 700"
done
mac_run
check "a second copy never lands on the first unasked" 0 "guide got: exists projects/my app"
absent_log "the second copy is not made" "$copy_step"
echo stale >"$vmhome/projects/my app/only-in-vm.txt"
mac_run FAKE_MAC_COPY_THEN=replace
check "two requests: the folder is there, then replaced" 0 "guide got: exists projects/my app" "guide got: ok projects/my app"
if [ -e "$vmhome/projects/my app/only-in-vm.txt" ] || [ ! -f "$vmhome/projects/my app/src/a.txt" ]; then
	fail "replace left the old VM folder in place"
fi
rm -rf "$vmhome/projects"

# The window is the only way a folder is named: a Cancel, no window, and whatever else the request holds copy nothing.
mac_run FAKE_WINDOW=cancel
check "a Cancel in the window is said" 0 "guide got: cancel"
not_copied "a Cancel"
for window in none odd; do
	mac_run "FAKE_WINDOW=$window"
	check "a window that cannot be shown ($window) is said" 0 "guide got: nowindow"
	not_copied "no window ($window)"
done
for session in "SSH_CONNECTION=10.0.0.1 1 10.0.0.2 22" SSH_TTY=/dev/ttys001; do
	mac_run "$session"
	check "over SSH no window is shown (${session%%=*})" 0 "guide got: nowindow"
	absent_log "over SSH osascript is not run" "osascript"
	not_copied "over SSH"
done
for request in "$tmp/mac/my app" "~" "choose
$tmp/mac" "replace
$tmp/mac"; do
	mac_run "FAKE_MAC_COPY=$request"
	check "a path in the request is never used" 0 "guide got: error Tego in the VM is older than this Mac's tego command" "run tego update"
	absent_log "a path in the request opens no window" "osascript"
	not_copied "a path in the request"
done
mac_run FAKE_MAC_COPY=replace
check "replace with no folder picked is refused" 0 "guide got: error choose the folder again"
not_copied "replace with no folder picked"

# What may not be copied, checked on the Mac by identity: / and the home folder, whatever holds the home, private
# settings in it, and names that cannot be one folder in the VM.
refused() { # refused NAME FOLDER WHY
	mac_run "FAKE_PICK=$2"
	check "refused: $1" 0 "guide got: error $3"
	not_copied "refused: $1"
}
whole="pick a project folder, not your whole home folder"
private="That folder holds private settings, not a project."
mkdir -p "$tmp/Library/Application Support" "$tmp/library" "$tmp/.ssh" "$tmp/.config/tool" "$tmp/mac/.hidden/app"
ln -s "$tmp/.ssh" "$tmp/mac/to-ssh"
ln -s "${tmp%/*}" "$tmp/mac/to-above"
refused "the whole disk" / "$whole"
refused "the home folder" "$tmp" "$whole"
refused "the folder that holds the home folder" "${tmp%/*}" "$whole"
refused "a link to the folder that holds the home" "$tmp/mac/to-above" "$whole"
refused "Library" "$tmp/Library" "$private"
refused "a folder in Library" "$tmp/Library/Application Support" "$private"
refused "library in another case" "$tmp/library" "$private"
refused "a dot folder" "$tmp/.ssh" "$private"
refused "a folder under a dot folder" "$tmp/.config/tool" "$private"
refused "a link to a dot folder" "$tmp/mac/to-ssh" "$private"
mkdir -p "$tmp/mac/two
lines" "$tmp/mac/.app.copying-12.34"
refused "a name with a line break" "$tmp/mac/two
lines" "that folder's name has a line break"
refused "a name of Tego's own" "$tmp/mac/.app.copying-12.34" "that folder's name is one Tego uses"
mac_run "FAKE_PICK=$tmp/mac/.hidden/app"
check "a dot folder deeper than the first is a project like any other" 0 "guide got: ok projects/app"
mac_run FAKE_PICK=/nonexistent
check "a folder that is gone is said" 0 "guide got: error that isn't a folder on this Mac"

# A helper left from an earlier run, still polling under its own session, never takes the next run's request.
mc="$vmhome/.config/tego/mac-copy"
echo old-session >"$mc/session"
(while [ ! -s "$mc/request" ]; do [ "$(cat "$mc/session" 2>/dev/null)" = old-session ] || exit 0; sleep 0.05; done
	# As the helper does: the session and the request may both have come in one sleep.
	[ "$(cat "$mc/session" 2>/dev/null)" != old-session ] || rm -f "$mc/request") &
stale=$!
mac_run FAKE_WINDOW=cancel
wait "$stale" 2>/dev/null
check "an earlier run's helper leaves the next request alone" 0 "guide got: cancel"

# The guide ends with the window open: the window is closed and nothing waits for it.
rm -rf "$vmhome/projects"
rm -f "$tmp/log.window"
began=$(date +%s)
mac_run FAKE_WINDOW=open FAKE_GUIDE_LEAVES=window
check "the guide ends while the window is open" 0 "choose folder with prompt" "last-project"
[ $(($(date +%s) - began)) -lt 30 ] || fail "the guide ends while the window is open: tego setup waited for the window"
if [ ! -s "$tmp/log.window" ] || kill -0 "$(cat "$tmp/log.window")" 2>/dev/null; then
	fail "the guide ends while the window is open: the window was left open"
fi
not_copied "the guide ended"


# The copy is tar on both ends, the real ones: links arrive as links, and nothing they point to arrives.
cat >"$bin/tar" <<'EOF'
#!/bin/sh
# A tar that has bsdtar's flag (FAKE_TAR=bsd), and a Mac end that stops halfway (cut) or does not end (hang).
if [ "${FAKE_TAR:-}" = bsd ] && [ "$1" = --no-mac-metadata ]; then
	[ "$2 $3" != "-cf /dev/null" ] || exit 0
	echo "the Mac's tar got --no-mac-metadata" >>"$FAKE_LOG"
	shift
fi
case "$*" in
	*"-cf -"*)
		echo "the Mac's tar: COPYFILE_DISABLE=${COPYFILE_DISABLE:-unset}" >>"$FAKE_LOG"
		case "${FAKE_TAR:-}" in
			cut) /usr/bin/tar "$@" 2>/dev/null | head -c 3000; exit 1 ;;
			hang) printf x; echo $$ >"$FAKE_LOG.copying"; exec sleep 60 ;;
		esac
		;;
esac
exec /usr/bin/tar "$@"
EOF
cat >"$bin/mv" <<'EOF'
#!/bin/sh
case "$1" in *"${FAKE_MV_FAIL:-//none//}"*) exit 1 ;; esac
exec /bin/mv "$@"
EOF
chmod +x "$bin/tar" "$bin/mv"
tree="$tmp/mac/tree"
mkdir -p "$tree/src" "$tree/empty" "$tree/open" "$tree/readonly" "$tmp/beyond"
echo OUTSIDE-SECRET >"$tmp/beyond/key"
head -c 100000 /dev/zero >"$tree/src/big"
echo in >"$tree/src/a.txt"
ln -s ../../beyond/key "$tree/out-link"
ln -s "$tmp/beyond" "$tree/out-folder"
ln -s src/a.txt "$tree/in-link"
echo space >"$tree/with space"
echo newline >"$tree/two
lines"
echo dash >"$tree/-rf"
printf '#!/bin/sh\necho hi\n' >"$tree/run.sh"
chmod 755 "$tree/run.sh"
echo group >"$tree/shared"
chmod 666 "$tree/shared"
chmod 777 "$tree/open"
echo held >"$tree/readonly/file"
chmod 555 "$tree/readonly"
rm -rf "$vmhome/projects"
mac_run "FAKE_PICK=$tree"
check "a folder with links and unusual names is copied" 0 "guide got: ok projects/tree" "the Mac's tar: COPYFILE_DISABLE=1"
absent_log "a tar without --no-mac-metadata is not given it" "got --no-mac-metadata"
only_in_projects "a copy that ended" tree
got="$vmhome/projects/tree"
for link in out-link out-folder in-link; do
	{ [ -L "$got/$link" ] && [ "$(readlink "$got/$link")" = "$(readlink "$tree/$link")" ]; } || fail "the link $link did not arrive as that link"
done
[ -z "$(find "$vmhome/projects" -type f -exec grep -l OUTSIDE-SECRET {} +)" ] || fail "a file a link points to reached the VM"
for file in "with space" "two
lines" -rf src/a.txt src/big run.sh shared readonly/file; do
	cmp -s "$tree/$file" "$got/$file" || fail "did not arrive whole: $file"
done
[ -d "$got/empty" ] || fail "the empty folder is missing"
[ -x "$got/run.sh" ] || fail "the program is no longer executable"
[ -z "$(find "$vmhome/projects" ! -type l \( -perm -020 -o -perm -002 \))" ] || fail "something in the VM is writable for the group or others"
mac_run "FAKE_PICK=$tree" FAKE_MAC_COPY_THEN=replace
check "a folder with a read-only folder in it can be replaced" 0 "guide got: exists projects/tree" "guide got: ok projects/tree"
only_in_projects "after a replace" tree
mac_run "FAKE_PICK=$tree" FAKE_TAR=bsd FAKE_MAC_COPY_THEN=replace
check "bsdtar leaves the Mac's metadata out" 0 "the Mac's tar got --no-mac-metadata" "guide got: ok projects/tree"
mkdir -p "$tmp/mac/-dash"
echo x >"$tmp/mac/-dash/x"
mac_run "FAKE_PICK=$tmp/mac/-dash"
check "a folder whose name begins with a dash" 0 "guide got: ok projects/-dash"
[ -f "$vmhome/projects/-dash/x" ] || fail "the folder -dash did not arrive"

# A replace that fails leaves the old folder, and a link in the way in the VM is never followed.
echo mine >"$got/only-in-vm.txt"
mac_run "FAKE_PICK=$tree" FAKE_MAC_COPY_THEN=replace FAKE_MV_FAIL=.tree.copying-
check "a replace that fails is said" 0 "guide got: error could not copy tree into Tego's VM"
[ -f "$got/only-in-vm.txt" ] || fail "a replace that failed: the old folder is not back"
only_in_projects "a replace that failed" -dash tree
chmod -R u+w "$vmhome/projects"
rm -rf "$vmhome/projects"
mkdir -p "$vmhome/projects" "$vmhome/elsewhere"
echo keep >"$vmhome/elsewhere/keep"
ln -s "$vmhome/elsewhere" "$vmhome/projects/tree"
mac_run "FAKE_PICK=$tree" FAKE_MAC_COPY_THEN=replace
check "a link at the project's place in the VM is replaced, not followed" 0 "guide got: exists projects/tree" "guide got: ok projects/tree"
{ [ ! -L "$got" ] && [ -f "$got/src/a.txt" ] && [ "$(find "$vmhome/elsewhere" -mindepth 1 | wc -l)" -eq 1 ]; } ||
	fail "a link at the project's place: something was written or removed through it"

# What fails halfway leaves nothing that looks like the project.
chmod -R u+w "$vmhome/projects"
rm -rf "$vmhome/projects"
mac_run "FAKE_PICK=$tree" FAKE_TAR=cut
check "a copy cut off in the middle is said" 0 "guide got: error could not copy tree into Tego's VM"
only_in_projects "a copy cut off"
mac_run "FAKE_PICK=$tree"
check "the next setup is not offered what was cut off" 0 "guide got: ok projects/tree"
chmod -R u+w "$vmhome/projects"
rm -rf "$vmhome/projects"
# Left by a helper that could not clean up: a partial copy, an old folder whose place is empty and one already replaced.
mkdir -p "$vmhome/projects/.tree.copying-11.22/part" "$vmhome/projects/.tree.copying-mine" \
	"$vmhome/projects/.lost.replaced-33.44" "$vmhome/projects/.tree.replaced-55.66" "$vmhome/projects/tree"
mac_run "FAKE_PICK=$tree" FAKE_MAC_COPY_THEN=replace
check "what a stopped copy left is cleared" 0 "guide got: ok projects/tree"
only_in_projects "what a stopped copy left" .tree.copying-mine lost tree
if [ "$(id -u)" != 0 ]; then
	chmod -R u+w "$vmhome/projects"
	rm -rf "$vmhome/projects"
	echo unreadable >"$tree/secret.txt"
	chmod 000 "$tree/secret.txt"
	mac_run "FAKE_PICK=$tree"
	check "a file that cannot be read fails the copy whole and is named" 0 \
		"guide got: error could not read everything in tree, so nothing was copied: " "secret.txt"
	only_in_projects "a file that cannot be read"
	chmod 644 "$tree/secret.txt"
fi
rm -rf "$vmhome/projects"
mac_run "FAKE_PICK=$tree" FAKE_FREE_KB=4
check "too little room in the VM is said with both numbers" 0 "guide got: full "
grep -qE '^guide got: full [1-9][0-9]+ 4$' "$tmp/log" || fail "too little room: the answer does not name both numbers"
absent_log "too little room: nothing is copied" "$copy_step"
only_in_projects "too little room"

# The guide ends in the middle of a copy: both ends stop, and nothing is left that looks like the project.
rm -f "$tmp/log.copying"
began=$(date +%s)
mac_run "FAKE_PICK=$tree" FAKE_TAR=hang FAKE_GUIDE_LEAVES=copy
check "the guide ends during the copy" 0 "last-project"
grep -qE '^[0-9]+ [0-9]+ copying tree$' "$tmp/log" || fail "no sign of life with the size while the copy runs"
[ $(($(date +%s) - began)) -lt 30 ] || fail "the guide ends during the copy: tego setup waited for the copy"
if [ ! -s "$tmp/log.copying" ] || kill -0 "$(cat "$tmp/log.copying")" 2>/dev/null; then
	fail "the guide ends during the copy: the Mac's tar still runs"
fi
only_in_projects "the guide ends during the copy"
chmod -R u+w "$tree" "$vmhome"
rm -f "$bin/tar" "$bin/mv"

# tego copy: the way back. An agent wrote the project, and the copy lands where no rule of Tego holds: nothing of it may
# land outside its new folder, replace a file of the person's or run by itself.
cat >"$bin/tar" <<'EOF'
#!/bin/sh
# The VM's end of tego copy ("... -cf - ."), honest or not (FAKE_VM_TAR); the Mac's end is the real tar, one whose disk
# fills (FAKE_MAC_TAR=full), or one with a Mac's options (bsd).
case "${FAKE_MAC_TAR:-} $*" in
	"bsd --options !mac-ext -tf /dev/null") exit 0 ;;
	"bsd "*"--options !mac-ext "*)
		echo "the Mac's tar got !mac-ext" >>"$FAKE_LOG"
		/usr/bin/tar --options '!mac-ext' -tf /dev/null >/dev/null 2>&1 || shift 2
		;;
esac
case "$*" in
	*"-xf -"*)
		if [ "${FAKE_MAC_TAR:-}" = full ]; then
			head -c 1000 >/dev/null
			echo "tar: big: Write error: No space left on device" >&2
			exit 1
		fi
		;;
	*"-cf - ."*)
		export COPYFILE_DISABLE=1 # the VM's tar is Linux's: on a Mac this one sends nothing of its own
		case "${FAKE_VM_TAR:-}" in
			# limactl shell answers 255 for a far end killed by the closed pipe, and nothing is said.
			closed) /usr/bin/tar "$@" 2>/dev/null; exit 255 ;;
			pipe) /usr/bin/tar "$@" 2>/dev/null; echo "tar: -: Cannot write: Broken pipe" >&2; exit 2 ;;
			cut) /usr/bin/tar "$@" 2>/dev/null; echo "client_loop: send disconnect" >&2; exit 255 ;;
			none) exit 2 ;; # nothing is sent
			1) /usr/bin/tar "$@"; exit 1 ;;
			2) /usr/bin/tar "$@"; exit 2 ;;
			hang)
				# As a VM's process does, this one ends when what it writes to is gone.
				echo $$ >"$FAKE_LOG.copying"
				i=0
				while [ "$i" -lt 600 ] && printf x; do sleep 0.1; i=$((i + 1)); done
				exit 2
				;;
			all) shift; exec /usr/bin/tar "$@" ;; # .git is not left out
			fewer) exec /usr/bin/tar -cf - ./src ;;
			twice) exec /usr/bin/tar "$@" -C "$FAKE_STREAM/two" ./big ;; # the project, and one of its files again
			through) exec /usr/bin/tar -C "$FAKE_STREAM/one" -cf - out -C "$FAKE_STREAM/two" out/pwn ;;
			above) cd "$FAKE_STREAM/x/y" && exec /usr/bin/tar -P -cf - ../../above ;;
		esac
		;;
esac
exec /usr/bin/tar "$@"
EOF
chmod +x "$bin/tar"
macwork="$tmp/mac/work"
mkdir -p "$macwork" "$vmhome/projects"
back_env="" back_vm=Running
back() { # back ARG...: tego copy ARG..., typed in $macwork
	: >"$tmp/log"
	rm -f "$tmp/log.copying"
	code=0
	# shellcheck disable=SC2086 # fixed words of this test
	(cd "$macwork" && exec env -i HOME="$tmp" TMPDIR="$tmp/shim-tmp" PATH="$bin:/usr/bin:/bin" FAKE_VM="$back_vm" FAKE_LOG="$tmp/log" \
		"FAKE_VM_HOME=$vmhome" $back_env sh "$tmp/.local/bin/tego" copy "$@") >"$tmp/out" 2>&1 || code=$?
}
nothing_here() { # nothing_here NAME: the working folder holds nothing, a private folder included
	[ -z "$(find "$macwork" -mindepth 1 -maxdepth 1 -print)" ] || {
		fail "$1: left in the Mac's folder: $(find "$macwork" -mindepth 1 -maxdepth 1 -print | tr '\n' ' ')"
		chmod -R u+w "$macwork"
		find "$macwork" -mindepth 1 -maxdepth 1 -exec rm -rf {} +
	}
}
clear_work() {
	chmod -R u+w "$macwork"
	find "$macwork" -mindepth 1 -maxdepth 1 -exec rm -rf {} +
}
rm -rf "$vmhome/projects"
mkdir -p "$vmhome/projects"
back
check "tego copy with no project in the VM" 0 "There is no project in ~/projects in Tego's VM."

p="$vmhome/projects/app"
mkdir -p "$p/src" "$p/empty" "$p/.git/hooks" "$p/lib" "$p/caps/.GIT" "$p/a/b/.git/objects" "$vmhome/projects/.app.copying-1.2" "$vmhome/projects/my app"
echo config >"$p/.git/config"
echo hook >"$p/.git/hooks/pre-commit"
echo "gitdir: /elsewhere" >"$p/lib/.git"
echo config >"$p/caps/.GIT/config"
echo kept >"$p/lib/code"
echo in >"$p/src/a.txt"
head -c 100000 /dev/zero >"$p/big"
echo space >"$p/with space"
echo newline >"$p/two
lines"
echo dash >"$p/-rf"
echo dot >"$p/._x"
printf '#!/bin/sh\necho hi\n' >"$p/run.sh"
chmod 755 "$p/run.sh"
echo setuid >"$p/su"
chmod 4755 "$p/su"
ln "$p/src/a.txt" "$p/hard"
mkfifo "$p/pipe"
# Links that stay: every step inside the copy.
ln -s src/a.txt "$p/in-link"
ln -s src "$p/in-folder"
ln -s in-link "$p/chain"
ln -s .. "$p/src/up-to-top"
# Links that go: out, to nothing, in a circle, or by a way that leaves the copy on a step.
ln -s "$tmp/beyond/key" "$p/absolute"
ln -s ../../x "$p/climbs"
ln -s src "$p/hop"
ln -s hop/../.. "$p/through"
ln -s src/up-to-top/../app "$p/by-a-link" # reads as inside src, climbs above the copy
ln -s ../copy/src/a.txt "$p/out-and-back" # out by the private folder's own name, and in again
ln -s absolute "$p/to-absolute"
ln -s nothing "$p/to-nothing"
ln -s loop2 "$p/loop1"
ln -s loop1 "$p/loop2"
back
check "tego copy lists the projects, not Tego's own names" 0 "Projects in Tego's VM:" "  app" "  my app" "tego copy <project>"
absent "tego copy does not list a partial copy" "copying-1.2"
back app
got="$macwork/app-from-tego"
check "a project comes back" 0 "Copying app (1 MB) from Tego's VM" "✓ Copied app to " "Without its .git folder" \
	"9 links were left out: they do not lead to something inside the project." "Left out, being no file, folder or link: 1."
[ -z "$(find "$got" -name '.[gG][iI][tT]' -print)" ] || fail "tego copy: a .git arrived: $(find "$got" -name '.[gG][iI][tT]' | tr '\n' ' ')"
for file in lib/code src/a.txt big "with space" "two
lines" -rf ._x run.sh su hard; do
	cmp -s "$p/$file" "$got/$file" || fail "tego copy: did not arrive whole: $file"
done
[ -d "$got/empty" ] || fail "tego copy: the empty folder is missing"
[ -x "$got/run.sh" ] || fail "tego copy: the program is no longer executable"
[ ! -u "$got/su" ] || fail "tego copy: a set-user-id bit arrived"
[ -z "$(find "$got" -type f -links +1 -print)" ] || fail "tego copy: two names of one file arrived as one file"
[ ! -e "$got/pipe" ] || fail "tego copy: a pipe arrived"
kept=$(cd "$got" && find . -type l | LC_ALL=C sort | tr '\n' ' ')
[ "$kept" = "./chain ./hop ./in-folder ./in-link ./src/up-to-top " ] || fail "tego copy: the links kept are: $kept"
[ "$(cd "$macwork" && find . -mindepth 1 -maxdepth 1)" = ./app-from-tego ] || fail "tego copy: more than the copy is left beside it"
[ "$(umask)" != 0022 ] || [ -n "$(find "$got" -prune -perm 755)" ] || fail "tego copy: the copy's folder is not as the umask gives"
clear_work
back_env=FAKE_MAC_TAR=bsd
back app
check "a Mac's tar is told that ._x is a file like any other" 0 "the Mac's tar got !mac-ext" "✓ Copied app to "
cmp -s "$p/._x" "$got/._x" || fail "tego copy: did not arrive from a Mac's tar: ._x"
back_env=""
# Never onto something that is there.
echo mine >"$got/mine"
back app
check "a second copy does not land on the first" 1 "app-from-tego is there already. Give another folder: tego copy app <new folder>"
[ -f "$got/mine" ] || fail "tego copy: the folder that was there is changed"
absent_log "an existing destination: nothing is read in the VM" "du -sk"
clear_work
echo mine >"$macwork/file"
ln -s nothing "$macwork/broken"
for to in file broken broken/ . ..; do
	back app "$to"
	check "tego copy never lands on $to" 1 "is there already"
done
[ "$(cat "$macwork/file")" = mine ] && [ -L "$macwork/broken" ] || fail "tego copy changed what was there"
back app "$macwork/no/such"
check "a destination whose parent is missing" 1 "there is no folder"
clear_work
back app "-new folder/"
check "tego copy to a folder of the person's choice" 0 "✓ Copied app to "
[ -f "$macwork/-new folder/big" ] || fail "tego copy: the chosen folder does not hold the project"
clear_work
back "my app" "$macwork/second"
check "a project whose name has a space" 0 "✓ Copied my app to "
clear_work

# Wrong use, and names that are words of a shell.
for bad in a/b .. . .app.copying-1.2 "two
names"; do
	back "$bad"
	check "tego copy refuses the name $bad" 2 "a project is one name"
	absent_log "a refused name does not reach the VM" "limactl shell"
done
back app x y
check "tego copy with too many words" 2 "usage: tego copy"
back app ""
check "tego copy with an empty folder" 2 "usage: tego copy"
back --help
check "tego copy --help" 0 "usage: tego copy"
for name in ';touch pwned' "\$(touch pwned)" nosuch; do
	back "$name"
	check "tego copy of a project that is not there: $name" 1 "there is no project $name in Tego's VM." "  my app"
	nothing_here "$name"
done
[ -z "$(find "$vmhome" "$tmp/mac" -name pwned -print)" ] || fail "tego copy ran a name as a command"
ln -s app "$vmhome/projects/linked"
back linked
check "a project that is a link" 1 "linked is a link in Tego's VM, not a folder"
nothing_here "a link for a project"
rm -f "$vmhome/projects/linked"
back_env="FAKE_FREE_KB=4"
back app
check "too little room on the Mac" 1 "this Mac has 1 MB free there, so nothing was copied"
nothing_here "too little room"

# A file that is mostly a hole takes no blocks in the VM and all of its length on the Mac. Were it not refused, the
# stand-in sends nothing: no run of this test writes those gigabytes.
truncate -s 5G "$p/sparse"
cat >"$bin/du" <<'EOF'
#!/bin/sh
# The VM's du: a Mac's says -A for --apparent-size.
[ "$2" != --apparent-size ] || /usr/bin/du --apparent-size /dev/null >/dev/null 2>&1 || { shift 2; set -- -skA "$@"; }
exec /usr/bin/du "$@"
EOF
chmod +x "$bin/du"
back_env="FAKE_FREE_KB=1048576 FAKE_VM_TAR=none"
back app
check "a sparse file counts with its whole length" 1 "app is 5.0 GB and this Mac has 1.0 GB free there, so nothing was copied"
absent_log "a sparse file too large for the Mac: nothing is copied" "-cf - ."
nothing_here "a sparse file too large for the Mac"
rm -f "$p/sparse" "$bin/du"

# The Mac's end fails first: what it said is shown, with the VM's words only when they are not about the closed pipe.
back_env="FAKE_MAC_TAR=full FAKE_VM_TAR=closed"
back app
check "a full disk on the Mac is said" 1 "could not copy app, so nothing was kept: big: Write error: No space left on device"
nothing_here "a full disk"
back_env="FAKE_MAC_TAR=full FAKE_VM_TAR=pipe"
back app
check "a full disk on the Mac, the VM's tar says broken pipe" 1 "No space left on device"
absent "a broken pipe is not passed on" "Broken pipe"
back_env="FAKE_MAC_TAR=full FAKE_VM_TAR=cut"
back app
check "both ends fail and both are said" 1 "big: Write error: No space left on device; in the VM: client_loop: send disconnect"
nothing_here "both ends failed"
back_env="FAKE_VM_TAR=cut"
back app
check "only the VM's end fails" 1 "so nothing was kept: client_loop: send disconnect"
nothing_here "a cut connection"

# One link that goes is said as one.
ln -s nothing "$vmhome/projects/my app/gone"
back_env=""
back "my app"
check "one link left out" 0 "1 link was left out: it does not lead to something inside the project."
clear_work
rm -f "$vmhome/projects/my app/gone"

# The VM's tar says 1 (a file changed), 2 (it failed), or does not do what it was told.
back_env="FAKE_VM_TAR=1"
back app
check "a file that changed while it was read: the copy is kept, and said" 0 "✓ Copied app to " "Something in the VM was writing"
[ -f "$got/big" ] || fail "tego copy: nothing was kept though only a file changed"
clear_work
back_env="FAKE_VM_TAR=2"
back app
check "a tar that fails in the VM keeps nothing" 1 "could not copy app, so nothing was kept"
nothing_here "a failed tar"
back_env="FAKE_VM_TAR=all"
back app
check "a .git that was not to be sent" 1 "the VM sent a .git folder"
nothing_here "a .git that was sent"
back_env="FAKE_VM_TAR=fewer"
back app
check "fewer files than the project holds" 1 "fewer files arrived than app holds"
nothing_here "fewer files"
mkdir -p "$tmp/stream/one" "$tmp/stream/two/out" "$tmp/elsewhere-on-the-mac" "$tmp/stream/x/y"
echo two >"$tmp/stream/two/big"
ln -s "$tmp/elsewhere-on-the-mac" "$tmp/stream/one/out"
echo pwn >"$tmp/stream/two/out/pwn"
echo above >"$tmp/stream/above"
back_env="FAKE_VM_TAR=twice FAKE_STREAM=$tmp/stream"
back app
[ ! -e "$got/big" ] || cmp -s "$p/big" "$got/big" || fail "tego copy: a second entry of one name was written over the first"
clear_work
back_env="FAKE_VM_TAR=through FAKE_STREAM=$tmp/stream"
back app
[ -z "$(find "$tmp/elsewhere-on-the-mac" -mindepth 1 -print)" ] || fail "tego copy wrote through a link, outside the copy"
clear_work
back_env="FAKE_VM_TAR=above FAKE_STREAM=$tmp/stream" # an entry named ../../above
back app
[ ! -e "$macwork/above" ] && [ ! -e "$tmp/mac/above" ] || fail "tego copy wrote above the copy"
clear_work

# Stopped in the middle (Ctrl-C is the same trap; a job of this script cannot be sent it).
rm -f "$tmp/log.copying"
(cd "$macwork" && exec env -i HOME="$tmp" TMPDIR="$tmp/shim-tmp" PATH="$bin:/usr/bin:/bin" FAKE_VM=Running FAKE_LOG="$tmp/log" \
	"FAKE_VM_HOME=$vmhome" FAKE_VM_TAR=hang sh "$tmp/.local/bin/tego" copy app) >"$tmp/out" 2>&1 &
back_job=$!
waited=0
while [ ! -s "$tmp/log.copying" ] && [ "$waited" -lt 300 ]; do sleep 0.1; waited=$((waited + 1)); done
kill -TERM "$back_job" 2>/dev/null
code=0
wait "$back_job" || code=$?
check "tego copy stopped in the middle" 130 "stopped; nothing was copied"
waited=0
while kill -0 "$(cat "$tmp/log.copying")" 2>/dev/null && [ "$waited" -lt 50 ]; do sleep 0.1; waited=$((waited + 1)); done
if [ ! -s "$tmp/log.copying" ] || kill -0 "$(cat "$tmp/log.copying")" 2>/dev/null; then
	fail "tego copy stopped: the VM's tar still writes"
fi
nothing_here "stopped in the middle"
back_env="" back_vm=Stopped
back app
check "tego copy starts a stopped VM" 0 "Starting Tego's VM" "✓ Copied app to "
clear_work
back_vm=Running

# Names that differ only in case are one file on a Mac's usual disk. The variable stands for such a disk.
: >"$tmp/case-probe"
if [ ! -e "$tmp/CASE-PROBE" ]; then
	echo big >"$p/README"
	echo small >"$p/readme"
	back app
	check "a disk that tells the cases apart takes both names" 0 "✓ Copied app to "
	clear_work
	back_env="TEGO_TEST_ONE_CASE=1"
	back app
	check "a disk that takes either case refuses such names" 1 "names that differ only in case" "  readme"
	nothing_here "two cases of one name"
	back_env=""
	rm -f "$p/README" "$p/readme"
fi

# A folder git would take for a repository, whatever its name: without HEAD it is none.
mkdir -p "$p/bare/objects" "$p/bare/refs" "$p/wt" "$p/plain"
echo "ref: refs/heads/main" >"$p/bare/HEAD"
echo "[core]" >"$p/bare/config"
echo "ref: refs/heads/main" >"$p/wt/HEAD"
echo ../bare >"$p/wt/commondir"
echo words >"$p/plain/HEAD"
back app
check "a folder git would take for a repository" 0 "git would take 2 folder(s) in it for a repository" "✓ Copied app to "
{ [ ! -e "$got/bare/HEAD" ] && [ ! -e "$got/wt/HEAD" ] && [ -f "$got/bare/config" ] && [ -f "$got/plain/HEAD" ]; } ||
	fail "tego copy: the wrong HEAD files were left out"
clear_work
# A copy that was cut short stays where it was made, and the next copy into that folder says so.
mkdir "$macwork/.app-from-tego.Ab12Cd"
: >"$macwork/.app-from-tego.Ab12Cd/case" # as the copy's private folder has it
back app
check "a copy that was cut short is said" 0 ".app-from-tego.Ab12Cd is left from a copy that was cut short; you can delete it." "✓ Copied app to "
[ -d "$macwork/.app-from-tego.Ab12Cd" ] || fail "tego copy removed a folder it did not make in this run"
clear_work
chmod -R u+w "$vmhome"
rm -rf "$vmhome/projects"
rm -f "$bin/tar"
# tego rules import <a Mac file>: the file is copied, under its own name, into a fresh private folder in the VM and
# imported from there, then the folder goes; a VM file of the same name in the home is never touched. A link goes to
# the VM as it is.
mkdir -p "$tmp/mac" "$vmhome"
printf 'version: 0\n' >"$tmp/mac/sre-agent.yaml"
echo keep >"$vmhome/sre-agent.yaml"
: >"$tmp/log"
code=0
env -i HOME="$tmp" TMPDIR="$tmp/shim-tmp" PATH="$bin:/usr/bin:/bin" FAKE_VM=Running FAKE_LOG="$tmp/log" "FAKE_VM_HOME=$vmhome" sh "$tmp/.local/bin/tego" rules import "$tmp/mac/sre-agent.yaml" >"$tmp/out" 2>&1 || code=$?
check "a Mac file is imported in the VM under its own name" 0 "imported in the VM: sre-agent.yaml"
imported=$(cat "$tmp/log.imported" 2>/dev/null)
if [ -z "$imported" ] || [ -e "$imported" ]; then
	echo "FAIL the import's folder in the VM was not removed: $imported"; fails=$((fails + 1))
fi
[ "$(cat "$vmhome/sre-agent.yaml")" = keep ] || { echo 'FAIL the import touched a file of the same name in the VM home'; fails=$((fails + 1)); }
: >"$tmp/log"
env -i HOME="$tmp" TMPDIR="$tmp/shim-tmp" PATH="$bin:/usr/bin:/bin" FAKE_VM=Running FAKE_LOG="$tmp/log" "FAKE_VM_HOME=$vmhome" sh "$tmp/.local/bin/tego" rules import https://example.com/sre-agent.yaml >"$tmp/out" 2>&1 || code=$?
check "a link goes to the VM as it is" 0 "rules import https://example.com/sre-agent.yaml"
# shellcheck disable=SC2016 # compared as written
absent_log "a link is not copied" 'cat >"$1"'
: >"$tmp/log"
code=0
env -i HOME="$tmp" TMPDIR="$tmp/shim-tmp" PATH="$bin:/usr/bin:/bin" FAKE_VM=Running FAKE_LOG="$tmp/log" "FAKE_VM_HOME=$vmhome" sh "$tmp/.local/bin/tego" rules import "$tmp/mac/sre-agent.yaml" "$tmp/mac/sre-agent.yaml" >"$tmp/out" 2>&1 || code=$?
# shellcheck disable=SC2016 # compared as written
absent_log "two files go to the VM as typed, uncopied" 'cat >"$1"'

# A Mac path with a colon, which limactl copy would read as machine:path: the file arrives under its own name.
mkdir -p "$tmp/mac/a:b"
printf 'version: 0\n' >"$tmp/mac/a:b/sre-agent.yaml"
: >"$tmp/log"
rm -f "$tmp/log.imported"
mac_words="rules import" import_env=""
# mac_import FILE: the generated command imports FILE against the stand-ins (no tego program runs). It takes the place of
# the process that calls it, so it is called in a subshell or as a job.
mac_import() {
	# shellcheck disable=SC2086 # fixed words of this test
	exec env -i HOME="$tmp" TMPDIR="$tmp/shim-tmp" PATH="$bin:/usr/bin:/bin" FAKE_VM=Running FAKE_LOG="$tmp/log" "FAKE_VM_HOME=$vmhome" $import_env \
		sh "$tmp/.local/bin/tego" $mac_words "$1" >"$tmp/out" 2>&1 </dev/null
}
code=0
(mac_import "$tmp/mac/a:b/sre-agent.yaml") || code=$?
check "a Mac path with a colon is imported" 0 "imported in the VM: sre-agent.yaml"

# Stopped in the middle of an import, the copy of the file in the VM goes too.
: >"$tmp/log"
rm -f "$tmp/log.importing"
import_env=FAKE_IMPORT_SLOW=1
mac_import "$tmp/mac/sre-agent.yaml" &
import_job=$!
import_env=""
waited=0
while [ ! -s "$tmp/log.importing" ] && [ "$waited" -lt 300 ]; do sleep 0.1; waited=$((waited + 1)); done
kill -TERM "$import_job" 2>/dev/null
code=0
wait "$import_job" || code=$?
importing=$(cat "$tmp/log.importing" 2>/dev/null)
if [ "$code" != 0 ] && [ -n "$importing" ] && [ ! -e "${importing%/*}" ]; then
	echo "ok   an import that is stopped leaves no copy in the VM"
else
	fail "an import that is stopped: exit $code, the copy in the VM: ${importing:-none seen}"
	# Not left for the cases below, which expect an empty folder.
	case "$importing" in "$tmp/shim-tmp/"*) rm -rf "${importing%/*}" ;; esac
fi

# A VM that takes long to answer is said once; a quick one is not spoken of, and nothing stays behind.
# shellcheck disable=SC2016 # the stand-in's own text
printf '#!/bin/sh\necho $$ >>"$FAKE_LOG.sleeps"\nexec /bin/sleep "$@"\n' >"$bin/sleep"
chmod +x "$bin/sleep"
for slow in 0 7; do
	: >"$tmp/log"
	: >"$tmp/log.sleeps"
	code=0
	env -i HOME="$tmp" TMPDIR="$tmp/shim-tmp" PATH="$bin:/usr/bin:/bin" FAKE_VM=Running FAKE_LOG="$tmp/log" "FAKE_VM_HOME=$vmhome" FAKE_LIST_SLOW=$slow \
		sh "$tmp/.local/bin/tego" ps >"$tmp/out" 2>&1 </dev/null || code=$?
	said=$(grep -c "still waiting for Tego's VM" "$tmp/out" || :)
	if [ "$code" = 0 ] && [ "$said" = "$((slow > 0 ? 1 : 0))" ]; then
		echo "ok   a VM that answers after ${slow}s: the wait is said $said times"
	else
		fail "a VM that answers after ${slow}s: exit $code, the wait said $said times: $(head -c 400 "$tmp/out")"
	fi
	/bin/sleep 2
	while read -r left; do
		! kill -0 "$left" 2>/dev/null || fail "a VM that answers after ${slow}s: a sleep stays behind"
	done <"$tmp/log.sleeps"
done
rm -f "$bin/sleep"

# A VM without Tego's program: every command says so in one line and ends with 125.
mkdir -p "$tmp/no-tego-vm"
for words in "rules import $tmp/mac/sre-agent.yaml" "rules import https://example.com/sre-agent.yaml" setup dashboard ps; do
	: >"$tmp/log"
	code=0
	# shellcheck disable=SC2086 # fixed words of this test
	env -i HOME="$tmp" TMPDIR="$tmp/shim-tmp" PATH="$bin:/usr/bin:/bin" FAKE_VM=Running FAKE_LOG="$tmp/log" "FAKE_VM_HOME=$tmp/no-tego-vm" \
		FAKE_NO_GUEST_TEGO=1 sh "$tmp/.local/bin/tego" $words </dev/null >"$tmp/out" 2>&1 || code=$?
	if [ "$code" = 125 ] && [ "$(grep -c 'tego: Tego is missing in its VM\. Install it again with: curl -fsSL .*| sh$' "$tmp/out")" = 1 ]; then
		echo "ok   Tego missing in the VM: tego ${words%% /*}"
	else
		fail "Tego missing in the VM: tego $words: exit $code: $(head -c 400 "$tmp/out")"
	fi
done
shim_run SHIM_COMMAND=setup FAKE_LISTENER=none FAKE_SSH_FAIL=1
absent "start never opens browser on tunnel failure" "open http"
shim_run FAKE_VM_DIR_FAIL=1 FAKE_LISTENER=none
check "missing VM SSH metadata fails clearly" 1 "dashboard tunnel is not up"
absent "missing VM metadata never opens browser" "open http"
shim_run FAKE_LISTENER=ssh FAKE_PID=9999
check "unrelated SSH listener is refused" 1 "dashboard tunnel is not up"
absent "unrelated listener never opens browser" "open http"
shim_run FAKE_LISTENER=none
check "new tunnel binds loopback and confirms forwarding" 0 "-o ExitOnForwardFailure=yes" \
	"-L 127.0.0.1:8484:127.0.0.1:8484" "tego-dashboard.sock" "open http"
: >"$tmp/log"; rm -f "$tmp/log.tunnel" "$tmp/.lima/tego/tego-dashboard.sock"
shim_call FAKE_LISTENER=none
check "missing socket starts a confirmed tunnel at the usual path" 0 "-L 127.0.0.1:8484:127.0.0.1:8484" "open http"
shim_run FAKE_LISTENER=ssh
check "own VM tunnel can be reused" 0 "-O check lima-tego" "open http"
absent "own VM tunnel is reused without a second forward" "-L "
# A non-answering owned master is replaced at the stable name, then reused.
shim_run FAKE_LISTENER=none FAKE_STALE=1
check "leftover socket is replaced and confirmed" 0 "-L 127.0.0.1:8484:127.0.0.1:8484" "open http"
control="$tmp/.lima/tego/tego-dashboard.sock"
if [ ! -f "$tmp/log.tunnel" ] || [ "$(cat "$tmp/log.tunnel")" != "$control" ] || [ "$(cat "$control")" != 'new master' ]; then
	echo 'FAIL leftover socket: replacement did not use the stable path'; fails=$((fails + 1))
fi
: >"$tmp/log"
shim_call FAKE_LISTENER=ssh FAKE_STALE=1
check "next invocation reuses the replacement master" 0 "-O check lima-tego" "open http"
absent "replacement master needs no second forward" "-L "
other_uid=$(($(id -u) + 1))
for listener in none ssh; do
	for unsafe in "FAKE_DIR_UID=$other_uid" FAKE_DIR_MODE=770 FAKE_DIR_MODE=707 FAKE_DIR_STAT_FAIL=1; do
		shim_run "FAKE_LISTENER=$listener" "$unsafe"
		check "unsafe socket folder ($unsafe, $listener) is refused" 1 "$tmp/.lima/tego" "it must belong to you" "Fix its ownership and write permissions"
		absent "unsafe folder never starts a master" "-M -f -N"
		absent "unsafe folder never opens browser" "open http"
		[ "$(wc -l <"$tmp/out")" -eq 1 ] || { echo 'FAIL unsafe folder: expected one line'; fails=$((fails + 1)); }
	done
	shim_run "FAKE_LISTENER=$listener" "FAKE_SOCKET_UID=$other_uid"
	check "foreign socket ($listener) is refused" 1 "$control" "move it away yourself"
	absent "foreign socket never starts a master" "-M -f -N"
	absent "foreign socket never opens browser" "open http"
	[ "$(cat "$control")" = 'old master' ] || { echo 'FAIL foreign socket changed'; fails=$((fails + 1)); }
	[ "$(wc -l <"$tmp/out")" -eq 1 ] || { echo 'FAIL foreign socket: expected one line'; fails=$((fails + 1)); }
	printf 'keep\n' >"$tmp/socket-target"
	rm -f "$control"
	ln -s "$tmp/socket-target" "$control"
	: >"$tmp/log"; rm -f "$tmp/log.tunnel"
	shim_call "FAKE_LISTENER=$listener"
	check "linked socket ($listener) is refused" 1 "$control" "move it away yourself"
	absent "linked socket never starts a master" "-M -f -N"
	absent "linked socket never opens browser" "open http"
	if [ ! -L "$control" ] || [ "$(cat "$tmp/socket-target")" != keep ]; then
		echo 'FAIL linked socket or target changed'; fails=$((fails + 1))
	fi
	[ "$(wc -l <"$tmp/out")" -eq 1 ] || { echo 'FAIL linked socket: expected one line'; fails=$((fails + 1)); }
done
for unsafe in "FAKE_PROCESS_UID=$other_uid" FAKE_PS_FAIL=1; do
	shim_run FAKE_LISTENER=ssh "$unsafe"
	check "unsafe process metadata ($unsafe) refuses occupied port" 1 "dashboard tunnel is not up"
	absent "unsafe process never starts a master" "-M -f -N"
	absent "unsafe process never opens browser" "open http"
	shim_run FAKE_LISTENER=none FAKE_STALE=1 "$unsafe"
	check "stale master with unavailable process metadata ($unsafe) is replaced" 0 "-L 127.0.0.1:8484:127.0.0.1:8484" "open http"
done
shim_run FAKE_LISTENER=ssh FAKE_BIND='*:8484'
check "wildcard listener is not accepted" 1 "dashboard tunnel is not up"
absent "wildcard listener never opens browser" "open http"

shim_run FAKE_URL='http://127.0.0.1:8599/?t=other' FAKE_PORT=8599 FAKE_LISTENER=none
check "engine link selects dashboard forward and listener port" 0 "-L 127.0.0.1:8599:127.0.0.1:8599" \
    "-iTCP:8599" "tego-dashboard-8599.sock" "open http://127.0.0.1:8599/?t=other"
shim_run FAKE_URL='http://127.0.0.1:8599/?t=other' FAKE_PORT=8599 FAKE_LISTENER=ssh FAKE_PID=9999
check "M2 foreign listener explains Lima forwarding on nondefault port" 1 "Lima forwards the VM's ports to the Mac itself" "Tego's own tunnel is set up for 8484" "Put the dashboard back on 8484" "limactl edit tego" "- guestPort: 8599" "ignore: true"
absent "foreign selected-port listener never opens browser" "open http"
# What the Mac opens is the dashboard's own link, whatever the VM answers.
for link in 'file:///Applications/Calculator.app' '-a Calculator' 'http://127.0.0.1:8484@example.com/?t=x' 'http://127.0.0.1:0/?t=x' \
	'http://127.0.0.1:8484/?t=x\nfile:///etc/hosts' 'http://127.0.0.1:8484/?t=x&u=http://example.com' 'http://example.com:8484/?t=x'; do
	shim_run FAKE_LINK="$link"
	check "a link that is not the dashboard's ($link) is refused" 1 "is not one this Mac opens"
	absent_log "a link that is not the dashboard's ($link) is never opened" "open "
done

: >"$tmp/log"; code=0
# These literal arguments must be rejected without being executed or entering the VM shell.
env -i HOME="$tmp" PATH="$bin:/usr/bin:/bin" FAKE_VM=Running FAKE_LOG="$tmp/log" \
    sh "$tmp/.local/bin/tego" shell 'printf "unexpected"' '; touch should-not-exist' >"$tmp/out" 2>&1 || code=$?
check "shell rejects trailing arguments with usage" 2 "usage: tego shell (no arguments)"
absent "shell arguments never reach VM" "limactl shell"
for state in Stopped missing; do
	: >"$tmp/log"; code=0
	env -i HOME="$tmp" PATH="$bin:/usr/bin:/bin" FAKE_VM="$state" FAKE_LOG="$tmp/log" \
		sh "$tmp/.local/bin/tego" shell extra >"$tmp/out" 2>&1 || code=$?
	check "M6 shell usage before $state VM work" 2 "usage: tego shell (no arguments)"
	absent "M6 invalid shell never starts $state VM" "limactl start"
	absent "M6 invalid shell never enters $state VM" "limactl shell"
	[ "$(wc -l <"$tmp/out")" -eq 1 ] || { echo "FAIL M6 $state: expected only usage"; fails=$((fails + 1)); }
done
shim_run SHIM_COMMAND=shell
check "shell without arguments still enters project" 0 "last-project" "Type exit to go back to your Mac"
check "tego shell opens a shell marked as the Mac's" 0 "quiet env TEGO_ON_MAC=1 TEGO_MAC_SHELL=1 bash -l"

# tego claude and the others that mean the project the person is in start in the one set up last, in the VM; the rest
# start in its home. The VM's tego says where it stands, whether it knows of the Mac, and its words.
guest="$tmp/guest" project="$tmp/guest/projects/my app"
mkdir -p "$project" "$guest/.local/bin" "$guest/.config/tego" "$tmp/guest-bin"
cat >"$guest/.local/bin/tego" <<'EOF'
#!/bin/sh
printf 'in %s, mac=%s:' "$PWD" "${TEGO_ON_MAC:-}"
[ $# -eq 0 ] || printf ' <%s>' "$@"
echo
EOF
cat >"$tmp/guest-bin/systemd-run" <<'EOF'
#!/bin/sh
while [ "${1#--}" != "$1" ]; do shift; done
exec "$@"
EOF
chmod +x "$guest/.local/bin/tego" "$tmp/guest-bin/systemd-run"
guest_run() { # guest_run WORD...: tego WORD... typed on the Mac
	: >"$tmp/log"; code=0
	env -i HOME="$tmp" PATH="$tmp/guest-bin:$bin:/usr/bin:/bin" FAKE_VM=Running FAKE_LOG="$tmp/log" FAKE_GUEST_TEGO=1 FAKE_VM_HOME="$guest" \
		sh "$tmp/.local/bin/tego" "$@" >"$tmp/out" 2>&1 || code=$?
}
printf '%s\n' "$project" >"$guest/.config/tego/last-project"
for agent in claude codex pi; do
	# shellcheck disable=SC2016 # the words arrive as they are typed
	guest_run "$agent" -p 'two  words; $(touch x)'
	check "tego $agent starts in the last project" 0 "in $project, mac=1: <$agent> <-p> <two  words; \$(touch x)>"
done
guest_run allow api.example.com
check "an address is allowed in the last project" 0 "in $project, mac=1: <allow> <api.example.com>"
guest_run
check "tego alone stands in the last project" 0 "in $project, mac=1:"
guest_run run shop
check "a run by its name starts in the home of the VM" 0 "in $guest, mac=: <run> <shop>"
printf '%s\n' "$guest/projects/gone" >"$guest/.config/tego/last-project"
guest_run claude
check "a last project that is gone leaves the home" 0 "in $guest, mac=1: <claude>"

# No Lima anywhere is one sentence, no VM is another: the first says what is still there and brings Lima back.
mv "$bin/limactl" "$bin/limactl-away"
shim_run
check "the command without Lima says it is Lima that is gone" 125 "Lima, the free program that runs Tego's VM, is not on this Mac any more." \
	"The VM is still there, with everything in it ($tmp/.lima/tego)" "releases/latest/download/install.sh | sh"
absent "the command without Lima does not call the VM missing" "VM is missing"
cp "$bin/limactl-away" "$sys/opt/homebrew/bin/limactl"
shim_run
check "the command finds a Lima the PATH lacks" 0 "Opened it in your browser"
rm -f "$sys/opt/homebrew/bin/limactl"
mv "$bin/limactl-away" "$bin/limactl"
shim_run FAKE_VM=
check "Lima that cannot say how the VM is: the VM is not called missing" 125 "Lima could not say how Tego's VM is. What it knows about it: limactl list tego"
rm -rf "$tmp/.lima"
: >"$tmp/log"
shim_call FAKE_VM=
check "the command without the VM says it is the VM that is gone" 125 "Tego's VM is missing. Set it up again with:" "releases/latest/download/install.sh | sh"
absent "the command without the VM does not blame Lima" "not on this Mac any more"

shim_run FAKE_NO_URL=1
check "missing dashboard link gives a retry and log command" 1 "could not read the dashboard's link in Tego's Linux VM. Run tego dashboard to try again." "cat ~/.tego/dashboard.log"

# A command typed while the VM is stopped starts it. limactl's own 10 minutes are no answer: the VM's state is.
shim_run FAKE_VM=Stopped
check "a stopped VM is started" 0 "Starting Tego's VM... A busy Mac takes longer." "Opened it in your browser"
shim_run FAKE_VM=Stopped FAKE_START_FAIL=1 FAKE_VM_AFTER=Running
check "Lima stops waiting for a VM that is up: the command goes on" 0 "Opened it in your browser"
absent "a VM that is up is not called one that didn't start" "didn't start"
shim_run FAKE_VM=Stopped FAKE_START_FAIL=1
check "a VM that does not start: what Lima said, and the command to try" 125 "tego: the VM didn't start. Lima said:" "Lima start failure details" "Try: limactl start tego"
# What the VM says may be in Lima's words, and in the dashboard's link: neither reaches the terminal as it is.
esc=$(printf '\033')
shim_run FAKE_VM=Stopped FAKE_START_FAIL=1 FAKE_START_SAYS=" ${esc}]0;title"
check "what Lima said is shown" 125 "Lima start failure details"
! grep -q "$esc" "$tmp/out" || fail "a control character in what Lima said reached the terminal"
shim_run SHIM_COMMAND=setup FAKE_LINK="http://127.0.0.1:8484/\\033]0;title"
! grep -q "$esc" "$tmp/out" || fail "a control character in the dashboard's link reached the terminal"

# The command's file is written whole beside the old one and then takes its name: a tego that is running goes on in the
# old text, and a write that fails leaves the old command.
s4="$tmp/s4"
kept_bin=$bin # the stand-ins of the command's tests, which the uninstall tests below go on with
mkdir -p "$s4/home/.local/bin" "$s4/bin"
{ sed -n '1,2p' "$tmp/.local/bin/tego"; echo "# the command of an earlier install"; sed -n '3,$p' "$tmp/.local/bin/tego"; } >"$s4/earlier"
cp "$s4/earlier" "$s4/home/.local/bin/tego"
chmod 755 "$s4/home/.local/bin/tego"
exec 3<"$s4/home/.local/bin/tego"
run s4 LIMA=1 FAKE_VM=Running TEGO_YES=1 HOME="$s4/home"
check "an update writes the command again" 0 "tego command is up to date"
cmp -s - "$s4/earlier" <&3 || fail "a tego that was running while the command was written reads other text now"
exec 3<&-
! grep -q 'an earlier install' "$s4/home/.local/bin/tego" || fail "the command was not written anew"
[ -x "$s4/home/.local/bin/tego" ] || fail "the command written anew is not executable"
[ -z "$(find "$s4/home/.local/bin" -name '.tego.*')" ] || fail "writing the command left a file beside it"
cp "$s4/earlier" "$s4/home/.local/bin/tego"
mkdir -p "$tmp/s4cut/bin"
cat >"$tmp/s4cut/bin/cat" <<'EOF'
#!/bin/sh
# The command's second part is cut off half way, as on a full disk.
if [ $# = 0 ] && [ "${FAKE_SHIM_CUT:-}" = 1 ]; then
	all=$(/bin/cat)
	case "$all" in *'# find_lima begins'*) printf '%s' "$all" | head -c 600; exit 1 ;; esac
	printf '%s\n' "$all"
	exit 0
fi
exec /bin/cat "$@"
EOF
chmod +x "$tmp/s4cut/bin/cat"
run s4cut LIMA=1 FAKE_VM=Running TEGO_YES=1 HOME="$s4/home" FAKE_SHIM_CUT=1
check "a command that cannot be written is said" 0 "The tego command could not be written" "Next steps"
cmp -s "$s4/home/.local/bin/tego" "$s4/earlier" || fail "a write that failed half way changed the command that was there"
[ -z "$(find "$s4/home/.local/bin" -name '.tego.*')" ] || fail "a write that failed left a file beside the command"

# The start-up file is named before it is changed, and only changed after a yes.
s6="$tmp/s6"
mkdir -p "$s6/home"
printf '# mine\n' >"$s6/home/.zshrc"
run s6 LIMA=1 FAKE_VM=Running TEGO_YES=1 HOME="$s6/other"
: >"$tmp/log"
tty_run y HOME="$s6/home" FAKE_GUEST_VERSION=v0.1.3
check "the first install names the start-up file in its question" 0 "Writes ~/.local/bin/tego and one line in ~/.zshrc (a backup is kept)." "Add it?"
# shellcheck disable=SC2016 # compared as written
grep -qxF 'export PATH="$HOME/.local/bin:$PATH" # added by the Tego installer' "$s6/home/.zshrc" || fail "the first install did not add the line"
printf '# mine\n' | cmp -s - "$s6/home/.zshrc.tego-backup" || fail "the first install kept no backup of .zshrc"
printf '# mine\n' >"$s6/home/.zshrc"
: >"$tmp/log"
tty_run n HOME="$s6/home" FAKE_GUEST_VERSION=v0.1.3
# shellcheck disable=SC2016 # compared as written
check "a command that was there asks for the line by itself" 0 "Writes one line in ~/.zshrc (a backup is kept)." 'export PATH="$HOME/.local/bin:$PATH"'
printf '# mine\n' | cmp -s - "$s6/home/.zshrc" || fail "a no to the start-up line changed .zshrc"
printf '# outside\n' >"$s6/outside"
ln -sf "$s6/outside" "$s6/home/.zshrc"
run s6link LIMA=1 FAKE_VM=Running TEGO_YES=1 HOME="$s6/home"
check "a start-up file that is a link out of the home is left" 0 "Add this line to ~/.zshrc yourself:" "Next steps"
printf '# outside\n' | cmp -s - "$s6/outside" || fail "a link out of the home was written through"
rm -f "$s6/home/.zshrc"
printf '# mine\n' >"$s6/home/.zshrc"
chmod 400 "$s6/home/.zshrc"
run s6ro LIMA=1 FAKE_VM=Running TEGO_YES=1 HOME="$s6/home"
check "a start-up file that cannot be written does not end the installer" 0 "Add this line to ~/.zshrc yourself:" "Next steps"
chmod 600 "$s6/home/.zshrc"

# What the VM says is not shown as it is.
esc=$(printf '\033')
run m5 LIMA=1 FAKE_VM=Running TEGO_YES=1 FAKE_GUEST_VERSION="v0.1.2${esc}[2J"
check "a version that is none is not shown" 0 "missing or not working"
! grep -q "$esc" "$tmp/out" || fail "a version from the VM reached the terminal with its control characters"
bin=$kept_bin

# The command is a program of its own: every function of the installer that it calls must be in its own text.
grep -v '^[[:space:]]*#' "$tmp/.local/bin/tego" >"$tmp/command-code"
awk '/<<.?EOF.?$/ { inside = 1; next } inside && /^EOF$/ { inside = 0; next } !inside' "$real_script" |
	sed -n 's/^[[:space:]]*\([A-Za-z_][A-Za-z0-9_]*\)()[[:space:]]*{.*/\1/p' | sort -u >"$tmp/installer-functions"
# A command word: at a line's start, after what begins a command, or after a word that does.
word_before='(^|[;&|({!]|[[:space:]](then|else|do)|(^|[[:space:]])(if|elif|while|until))[[:space:]]*'
word_after='([[:space:];&|)}<>]|$)'
called="" missing=""
while read -r name; do
	grep -qE "$word_before$name$word_after" "$tmp/command-code" || continue
	called="$called $name"
	grep -qE "(^|[[:space:];{(])$name\\(\\)" "$tmp/command-code" || missing="$missing $name"
done <"$tmp/installer-functions"
case " $called " in *" find_lima "*) ;; *) fail "the command's functions: the search finds no call, not even find_lima's" ;; esac
[ -z "$missing" ] || fail "the tego command calls functions it does not have:$missing"
# No removal may say that a command is missing: every run of one is looked at.
all_found() {
	! grep -q 'not found' "$tmp/out" || fail "the removal says that something is not found:$(grep 'not found' "$tmp/out" | head -n 1)"
}

# tego uninstall, run by the generated Mac command: what it removes on the Mac, what it asks, what it leaves.
# Each case has a home of its own holding a copy of the generated command, and the same stand-ins for Lima and SSH.
un_home() { # un_home NAME: a fresh home with the command, a zsh start-up file and, unless NOLIMA, a Lima folder
	uh="$tmp/un-$1"
	rm -rf "$uh"
	mkdir -p "$uh/.local/bin" "$uh/.lima/tego" "$uh/tmp"
	cp "$tmp/.local/bin/tego" "$uh/.local/bin/tego"
	# shellcheck disable=SC2016 # the lines are written as is, for the shell that reads the start-up file to expand
	printf '# mine\nalias ll="ls -l"\n\nexport PATH="$HOME/.local/bin:$PATH" # added by the Tego installer\nexport PATH="$HOME/.local/bin:$PATH"\n' >"$uh/.zshrc"
	printf '# tego-mac-provisioning: 1\nmounts: []\n' >"$uh/.lima/tego/lima.yaml"
	printf 'master\n' >"$uh/.lima/tego/tego-dashboard.sock"
	: >"$tmp/log"
}
# un_exec HOME COMMAND_FILE [VM_STATE]: runs the Mac command's uninstall with no terminal to ask on; un_args and un_vars are
# its arguments and its FAKE_* settings, and the optional third word (empty: no VM at all) is the fake VM's state, Running
# when left out. Nothing is set in front of a call to this function: the system sh of a Mac keeps such a setting after the
# function returns, and an empty VM state would then follow every later case.
un_exec() {
	ue_home=$1 ue_cmd=$2 ue_vm=${3-Running}
	code=0
	# shellcheck disable=SC2086 # the arguments are fixed words of this test
	python3 -c 'import os,sys; os.setsid(); os.execvp(sys.argv[1], sys.argv[1:])' \
		env -i HOME="$ue_home" TMPDIR="$ue_home/tmp" PATH="$bin:/usr/bin:/bin" FAKE_VM="$ue_vm" FAKE_LOG="$tmp/log" $un_vars \
		sh "$ue_cmd" uninstall $un_args </dev/null >"$tmp/out" 2>&1 || code=$?
	all_found
}
un_run() { # un_run NAME ARGS... [VAR=value...]
	un_name=$1
	shift
	un_args=''
	un_vars=''
	for kv in "$@"; do
		case "$kv" in FAKE_*|XDG_*) un_vars="$un_vars $kv" ;; *) un_args="$un_args $kv" ;; esac
	done
	un_exec "$tmp/un-$un_name" "$tmp/un-$un_name/.local/bin/tego"
}
un_home keep
un_run keep --yes
check "uninstall --yes keeps the VM and removes Tego inside it" 0 "Removed Tego inside the VM" "Removed the tego command" "The VM \"tego\" and your records stay"
grep -q 'limactl shell --workdir / tego sh -c .*uninstall .* tego --yes' "$tmp/log" || { echo "FAIL uninstall --yes: the VM was not asked to uninstall with --yes"; fails=$((fails + 1)); }
absent_log "uninstall --yes never deletes the VM" "limactl delete"
[ ! -e "$tmp/un-keep/.local/bin/tego" ] || { echo "FAIL uninstall --yes: the command is still there"; fails=$((fails + 1)); }
# shellcheck disable=SC2016 # compared as written
printf '# mine\nalias ll="ls -l"\nexport PATH="$HOME/.local/bin:$PATH"\n' | cmp -s - "$tmp/un-keep/.zshrc" || { echo "FAIL uninstall --yes: .zshrc is not the original minus the installer line and the blank line before it"; fails=$((fails + 1)); }
cmp -s "$tmp/un-keep/.zshrc.tego-backup" - <<'ORIG' || { echo "FAIL uninstall --yes: the backup is not the original .zshrc"; fails=$((fails + 1)); }
# mine
alias ll="ls -l"

export PATH="$HOME/.local/bin:$PATH" # added by the Tego installer
export PATH="$HOME/.local/bin:$PATH"
ORIG
grep -q 'ssh .*-O exit lima-tego' "$tmp/log" || { echo "FAIL uninstall --yes: the dashboard's tunnel was not closed"; fails=$((fails + 1)); }

# The tunnel is called closed only when it is.
un_home tunnelstays
un_run tunnelstays --yes FAKE_SSH_FAIL=1
check "a tunnel that would not close is said to be open" 0 "The dashboard's tunnel is still open"
absent "a tunnel that would not close is not called closed" "Closed the dashboard's tunnel"
un_home tunnelgone
un_run tunnelgone --yes FAKE_SSH_FAIL=1 FAKE_STALE=1
check "a tunnel nothing answers for is closed" 0 "Closed the dashboard's tunnel"

# The command's place taken by a link (to a copy of the command itself, which is what runs): the link and its target stay.
un_home linked
mv "$tmp/un-linked/.local/bin/tego" "$tmp/un-linked/my-tego"
ln -s "$tmp/un-linked/my-tego" "$tmp/un-linked/.local/bin/tego"
un_run linked --yes
check "uninstall leaves a link in the command's place" 0 "The VM \"tego\" and your records stay"
absent "uninstall leaves a link in the command's place: and does not say it is gone" "Removed the tego command"
{ [ -L "$tmp/un-linked/.local/bin/tego" ] && [ -f "$tmp/un-linked/my-tego" ]; } || fail "uninstall removed a link, or what it leads to"

un_home gone
un_run gone --yes --delete-records
check "uninstall --delete-records deletes the marked VM" 0 "limactl delete -f tego" "Deleted the VM \"tego\", with your projects, records and contracts"
absent_log "uninstall deleting the VM does not run Tego inside it" "uninstall"

un_home foreign
printf 'mounts: []\n' >"$tmp/un-foreign/.lima/tego/lima.yaml"
un_run foreign --yes --delete-records
check "uninstall leaves a VM that is not marked as Tego's" 0 "is not marked as made by Tego's installer" "limactl delete -f tego"
absent_log "uninstall never deletes an unmarked VM" "limactl delete"


# Lima at the end of an uninstall: only the copy Tego brought is ever removed, only when no machine is left for it, and
# the last line says what is true for this Mac.
un_own() { # un_own NAME: un_home, with the Lima the installer brings
	un_home "$1"
	mkdir -p "$uh/.local/share/tego/lima"
	cp -R "$lima_fixture/." "$uh/.local/share/tego/lima"
	echo note >"$uh/.local/share/tego/lima/.tego-created"
}
un_own ownlima
un_run ownlima --yes --delete-records
check "uninstall takes Tego's own Lima away with the last machine" 0 "own lima: delete -f tego" "Removed Tego's own copy of Lima" "What Lima wrote stays: its settings in $tmp/un-ownlima/.lima" "about 600 MB"
[ ! -e "$tmp/un-ownlima/.local/share/tego" ] || fail "uninstall: Tego's own Lima is still there"
absent "uninstall: no Homebrew command for a Lima that is not Homebrew's" "brew"
un_own ownmachines
un_run ownmachines --yes --delete-records FAKE_MACHINES=work
check "uninstall keeps Tego's own Lima for another machine" 0 "Tego's own copy of Lima stays in $tmp/un-ownmachines/.local/share/tego/lima. Machines it still has: work."
[ -x "$tmp/un-ownmachines/.local/share/tego/lima/bin/limactl" ] || fail "uninstall removed the Lima another machine runs on"
un_own ownkeepvm
un_run ownkeepvm --yes FAKE_MACHINES=tego
check "uninstall that keeps the VM keeps its Lima, and says the command by its place" 0 "Machines it still has: tego." "or $tmp/un-ownkeepvm/.local/share/tego/lima/bin/limactl delete -f tego to free the space"
[ -x "$tmp/un-ownkeepvm/.local/share/tego/lima/bin/limactl" ] || fail "uninstall removed the Lima of a VM it kept"
un_own notours
rm -f "$uh/.local/share/tego/lima/.tego-created"
un_run notours --yes --delete-records
check "uninstall leaves a Lima without Tego's note, wherever it is" 0 "Lima stays: Tego's installer did not bring it"
[ -x "$tmp/un-notours/.local/share/tego/lima/bin/limactl" ] || fail "uninstall removed a Lima that has no note of Tego's"
# An empty list from a Lima that does not answer for the VM is no proof that no machine is left.
un_own ownsilent
un_run ownsilent --yes FAKE_VM=
check "uninstall keeps Tego's own Lima when it does not answer for the VM" 0 "Tego's own copy of Lima stays in $tmp/un-ownsilent/.local/share/tego/lima"
[ -x "$tmp/un-ownsilent/.local/share/tego/lima/bin/limactl" ] || fail "uninstall removed the Lima of a VM it could not ask about"
# Homebrew's Lima, by the link Homebrew makes; then another one.
mkdir -p "$tmp/Cellar/lima/2.3.0/bin"
mv "$bin/limactl" "$tmp/Cellar/lima/2.3.0/bin/limactl"
ln -s "$tmp/Cellar/lima/2.3.0/bin/limactl" "$bin/limactl"
un_home homebrew
un_run homebrew --yes --delete-records
check "uninstall says how Homebrew's Lima goes" 0 "Lima stays: it is Homebrew's (brew uninstall lima removes it)."
rm -f "$bin/limactl"
mv "$tmp/Cellar/lima/2.3.0/bin/limactl" "$bin/limactl"
un_home otherlima
un_run otherlima --yes --delete-records
check "uninstall names a Lima that came another way" 0 "Lima stays: Tego's installer did not bring it ($bin/limactl)."
absent "uninstall names no Homebrew command for it" "brew"
# Lima is gone and the VM's files are not: the Mac's side goes, the VM is said to stay; its deletion is refused whole.
mv "$bin/limactl" "$bin/limactl-away"
un_home nolima
un_run nolima --yes --delete-records
check "uninstall --delete-records without Lima removes nothing" 125 "Nothing was removed: deleting the VM needs Lima"
[ -e "$tmp/un-nolima/.local/bin/tego" ] || fail "uninstall --delete-records without Lima removed the command"
un_run nolima --yes
check "uninstall without Lima says the VM stays" 0 "Tego is removed from this Mac. The VM and your records stay in $tmp/un-nolima/.lima/tego"
[ -f "$tmp/un-nolima/.lima/tego/lima.yaml" ] || fail "uninstall without Lima removed the VM's files"
mv "$bin/limactl-away" "$bin/limactl"

# Lima is there, the VM's files are too, and Lima does not answer for it: the VM is said to stay, never called gone.
un_home silent
un_run silent --yes --delete-records FAKE_VM=
check "uninstall --delete-records removes nothing when Lima does not answer for the VM" 125 "Nothing was removed: Lima did not answer for the VM" "limactl list"
absent_log "a VM Lima does not answer for is never deleted" "limactl delete"
still_there=0
{ [ -e "$tmp/un-silent/.local/bin/tego" ] && grep -qF '# added by the Tego installer' "$tmp/un-silent/.zshrc"; } || still_there=1
[ "$still_there" = 0 ] || fail "uninstall --delete-records removed from the Mac although Lima did not answer"
un_run silent --yes FAKE_VM=
check "uninstall says the VM stays when Lima does not answer for it" 0 "Lima did not answer for the VM" "Tego is removed from this Mac." "$tmp/un-silent/.lima/tego"
absent "a VM Lima does not answer for: Tego is not called removed whole" "✓ Tego is removed."
[ -f "$tmp/un-silent/.lima/tego/lima.yaml" ] || fail "uninstall removed the files of a VM Lima did not answer for"
# A file that a cut-short write of the command left is nobody's program: the PATH line goes.
un_home leftover
: >"$tmp/un-leftover/.local/bin/.tego.Ab12Cd"
un_run leftover --yes
check "a file a cut-short write left does not keep the PATH line" 0 "Removed the PATH line"

un_home missingvm
rm -rf "$tmp/un-missingvm/.lima"
un_args=--yes
un_vars=''
un_exec "$tmp/un-missingvm" "$tmp/un-missingvm/.local/bin/tego" 
check "uninstall works when the VM is already gone" 0 "Tego is removed."
[ ! -e "$tmp/un-missingvm/.local/bin/tego" ] || { echo "FAIL uninstall with no VM: the command is still there"; fails=$((fails + 1)); }

# a second run: the command is gone, so a copy of it runs against the same home and finds nothing to do
cp "$tmp/.local/bin/tego" "$tmp/un-missingvm-copy"
un_args=--yes
un_vars=''
un_exec "$tmp/un-missingvm" "$tmp/un-missingvm-copy" 
check "uninstall twice is safe" 0 "Tego is removed."
cmp -s "$tmp/un-missingvm/.zshrc" "$tmp/un-keep/.zshrc" || { echo "FAIL uninstall twice: .zshrc changed again"; fails=$((fails + 1)); }
[ ! -e "$tmp/un-missingvm/.zshrc.tego-backup-1" ] || { echo "FAIL uninstall twice: a second backup was made"; fails=$((fails + 1)); }

un_home other
printf 'x\n' >"$tmp/un-other/.local/bin/othertool"
un_run other --yes
check "uninstall keeps the PATH line while other programs need it" 0 "Left the PATH line" "still holds 1 other file(s)"
grep -qF '# added by the Tego installer' "$tmp/un-other/.zshrc" || { echo "FAIL uninstall removed the PATH line other programs need"; fails=$((fails + 1)); }

un_home fish
mkdir -p "$tmp/un-fish/.config/fish/conf.d"
# shellcheck disable=SC2016 # written as is
printf '\nfish_add_path "$HOME/.local/bin" # added by the Tego installer\n' >"$tmp/un-fish/.config/fish/conf.d/tego.fish"
un_run fish --yes
check "uninstall removes Tego's own fish file with a backup" 0 "Removed the PATH line from"
{ [ ! -e "$tmp/un-fish/.config/fish/conf.d/tego.fish" ] && [ -e "$tmp/un-fish/.config/fish/conf.d/tego.fish.tego-backup" ]; } || { echo "FAIL uninstall fish file"; fails=$((fails + 1)); }

# the rewrite of a start-up file that fails (awk could not write) stops there and leaves the file as it was
un_home awkfail
un_run awkfail --yes FAKE_AWK_FAIL=1
check "uninstall says so when the start-up file could not be rewritten" 125 "could not rewrite" "Some steps did not finish"
# shellcheck disable=SC2016 # compared as written
printf '# mine\nalias ll="ls -l"\n\nexport PATH="$HOME/.local/bin:$PATH" # added by the Tego installer\nexport PATH="$HOME/.local/bin:$PATH"\n' | cmp -s - "$tmp/un-awkfail/.zshrc" || { echo "FAIL uninstall: .zshrc is not as it was after a failed rewrite"; fails=$((fails + 1)); }

un_home fail
un_run fail --yes FAKE_UNINSTALL_FAIL=1
check "uninstall says when Tego inside the VM was not removed" 125 "Tego inside the VM was not removed completely" "The tego command stays"
still_here() { # still_here NAME WHY: the command and its PATH line are there for the next try
	{ [ -f "$tmp/un-$1/.local/bin/tego" ] && grep -qF '# added by the Tego installer' "$tmp/un-$1/.zshrc"; } ||
		fail "$2: the command or its PATH line is gone"
}
still_here fail "a removal inside the VM that failed"
still_here awkfail "a start-up file that could not be rewritten"

un_home nostart
un_run nostart --yes FAKE_VM=Stopped FAKE_START_FAIL=1
check "uninstall with a VM that does not start" 125 "Starting Tego's VM to remove Tego inside it" "The VM did not start" "The tego command stays"
still_here nostart "a VM that does not start"
absent_log "a VM that does not start: nothing runs in it" 'uninstall "$@"'

un_home latestart
un_run latestart --yes FAKE_VM=Stopped FAKE_START_FAIL=1 FAKE_VM_AFTER=Running
check "uninstall with a VM that is up after Lima gave up" 0 "Starting Tego's VM to remove Tego inside it" "Removed Tego inside the VM" "Removed the tego command"

un_home nodelete
un_run nodelete --yes --delete-records FAKE_DELETE_FAIL=1
check "uninstall says when the VM was not deleted" 125 "The VM was not deleted" "The tego command stays"
still_here nodelete "a VM that was not deleted"

un_home noterm
un_run noterm
check "uninstall without a terminal or --yes asks nothing and changes nothing" 2 "runs in a terminal"
[ -e "$tmp/un-noterm/.local/bin/tego" ] || { echo "FAIL uninstall without a terminal removed the command"; fails=$((fails + 1)); }

un_home bad
un_run bad --bogus
check "uninstall rejects an unknown argument" 2 "usage: tego uninstall"
[ -e "$tmp/un-bad/.local/bin/tego" ] || { echo "FAIL uninstall --bogus removed the command"; fails=$((fails + 1)); }

# The questions, on a terminal: Enter takes the default of each; the VM's is no.
un_tty() { # un_tty NAME VMSTATE [ahead]: tego uninstall of $tmp/un-NAME, typed on a terminal; ahead types y, Enter,
	# y, Enter at once at the first question, before the second is on the screen
	: >"$tmp/log"
	code=0
	python3 - "$tmp/un-$1" "$bin" "$tmp/log" "$sh" "$2" "${3:-}" <<'PYTTY' >"$tmp/out" 2>&1 || code=$?
import os, pty, select, sys, time
home, bin, log, shell, state, ahead = sys.argv[1:7]
pid, fd = pty.fork()
if pid == 0:
    os.execve(shell, ['sh', home + '/.local/bin/tego', 'uninstall'],
              dict(HOME=home, TMPDIR=home + '/tmp', PATH=bin + ':/usr/bin:/bin', FAKE_LOG=log, FAKE_VM=state))
output = b''
answered = 0
end = time.monotonic() + 10
while time.monotonic() < end:
    if select.select([fd], [], [], 0.1)[0]:
        try:
            data = os.read(fd, 65536)
        except OSError:
            break
        if not data:
            break
        output += data
        if (b'[Y/n]' in output and answered == 0) or (b'[y/N]' in output and answered == 1):
            os.write(fd, b'y\ny\n' if ahead and answered == 0 else b'\n')
            answered += 1
else:
    os.kill(pid, 9)
    print('FAIL terminal test timed out')
_, status = os.waitpid(pid, 0)
os.close(fd)
sys.stdout.write(output.decode(errors='replace'))
sys.exit(os.waitstatus_to_exitcode(status))
PYTTY
	all_found
}
said_before_the_vm_question() { # said_before_the_vm_question PATTERN
	[ "$(awk -v said="$1" 'index($0, said) { hint = 1 } /Also delete the VM/ { print hint + 0; exit }' "$tmp/out")" = 1 ]
}
un_home tty
mkdir -p "$tmp/un-tty/vm/projects/app" # the VM holds a project
un_tty tty Running
check "uninstall on a terminal: Enter removes Tego and keeps the VM" 0 "Remove what is listed" "including your projects, records and contracts" "Also delete the VM? The projects in it" "Kept: the VM \"tego\", with your projects"
# The VM holds a project, so how to bring it back is said before the question about deleting the VM.
said_before_the_vm_question "tego copy <name> brings a project to this Mac first" ||
	fail "uninstall: tego copy is not named before the question about deleting the VM"
absent_log "uninstall on a terminal never deletes the VM on Enter" "limactl delete"
# A second y typed before the question about the VM is on the screen does not answer it.
un_home ttyahead
mkdir -p "$tmp/un-ttyahead/vm/projects/app"
un_tty ttyahead Running ahead
check "keys typed ahead of the question about the VM do not delete it" 0 "Also delete the VM" "Kept: the VM \"tego\""
absent_log "keys typed ahead never delete the VM" "limactl delete"
# A VM that is not running cannot be asked what it holds.
un_home ttystopped
un_tty ttystopped Stopped
check "uninstall with a stopped VM" 0 "Also delete the VM" "Kept: the VM \"tego\""
said_before_the_vm_question "If the VM holds work you want, tego copy brings a project to this Mac first (Ctrl-C now, and nothing is removed)." ||
	fail "uninstall with a stopped VM: nothing is said of the work in it before the question about deleting it"
absent_log "uninstall with a stopped VM never deletes it on Enter" "limactl delete"

# Plant the former predictable log path: installation must leave its target unchanged.
echo keep >"$tmp/outside"
rm -f "$tmp/tego-install.log"
ln -s "$tmp/outside" "$tmp/tego-install.log"
run loglink LIMA=1 FAKE_VM=Running TEGO_YES=1
check "installer log stays in private temporary directory" 0
[ "$(cat "$tmp/outside")" = keep ] || { echo 'FAIL installer followed log link'; fails=$((fails + 1)); }

# Every exit after saving settings restores them, even before a VM exists.
bin="$tmp/terminal/bin"; stubs "$bin"
for failure in macos download lima INT TERM saveTERM restore; do
    : >"$tmp/log"
    rm -f "$bin/limactl"
    rm -rf "$tmp/.local/share/tego"
    case "$failure" in
        macos) tty_run '' TEGO_YES=1 FAKE_MACOS=12.6; want=3 ;;
        download) tty_run '' TEGO_YES=1 FAKE_LIMA_DOWN=1; want=6 ;;
        lima)
            cp "$bin.lima/limactl" "$bin/limactl"
            tty_run '' TEGO_YES=1 FAKE_VM=Stopped FAKE_START_FAIL=1; want=8 ;;
        INT|TERM)
            tty_run '' TEGO_YES=1 FAKE_VM= "FAKE_LIMA_SIGNAL=$failure"
            want=130; [ "$failure" != TERM ] || want=143 ;;
        saveTERM) tty_run '' TEGO_YES=1 FAKE_SAVE_SIGNAL=TERM; want=143 ;;
        restore)
            cp "$bin.lima/limactl" "$bin/limactl"
            tty_run '' TEGO_YES=1 FAKE_GUEST_VERSION=v0.1.3 FAKE_RESTORE_FAIL=1; want=0 ;;
    esac
    check "terminal settings restored after $failure, preserving exit status" "$want" "stty saved-terminal-settings"
    if [ "$failure" = INT ]; then
        check "Ctrl-C in the first start says what still goes on" 130 "still being set up in the background. Run this installer again: it waits for it."
    fi
done

# Ctrl-C at the keyboard ends the installer, and closing the window comes after it; Lima's start outlives both.
: >"$tmp/log"
rm -f "$bin/limactl"
rm -rf "$tmp/.local/share/tego"
tty_run '' TEGO_YES=1 FAKE_VM= FAKE_LONG_START=1
check "Ctrl-C at the keyboard ends the installer" 130 "still being set up in the background. Run this installer again: it waits for it."
i=0
while [ "$i" -lt 15 ] && ! grep -qE 'long start (ended|came)' "$tmp/log"; do sleep 1; i=$((i + 1)); done
if grep -q 'long start came to its end' "$tmp/log" && ! grep -q 'long start ended' "$tmp/log"; then
	echo "ok   Ctrl-C at the keyboard: the first start goes on to its end"
else
	fail "Ctrl-C at the keyboard ended the first start too, against the installer's words"
	grep 'long start' "$tmp/log" || true
fi

# A caller that ignores SIGINT (the suite as a background job) must not change what the INT case proves.
: >"$tmp/log"
rm -f "$bin/limactl"
trap '' INT
tty_run '' TEGO_YES=1 FAKE_VM= FAKE_LIMA_SIGNAL=INT
trap 'rm -rf "$tmp"' INT
check "INT ends the install with 130 even when the suite's own caller ignores SIGINT" 130 "stty saved-terminal-settings"
cp "$bin.lima/limactl" "$bin/limactl" # as the loop above leaves it for the next case
rm -rf "$tmp/.local/share/tego"

rm -f "$tmp/.local/bin/tego"
: >"$tmp/log"
tty_run n FAKE_GUEST_VERSION=v0.1.3
check "declining Mac command explains how to open the VM" 0 "Skipped adding the Mac command. To open the VM, run: limactl shell tego"

# ---- the last question: set up a first agent now --------------------------------------------------------------------
# The tego command is there already, the VM runs a release with the guide and has no rules saved.
run askprep LIMA=1 FAKE_VM=Running TEGO_YES=1
question='    Set up your first agent now? [Y/n]'
ask_run() { # ask_run ANSWER [VAR=VALUE...]
	: >"$tmp/log"
	ar_answer=$1
	shift
	tty_run "$ar_answer" FAKE_GUEST_VERSION=v0.1.3 FAKE_GUEST_GUIDE=1 "$@"
}
ran_guide='env TEGO_ON_MAC=1'
# Folders of earlier failed cases are kept for their logs: only this run's own must be gone.
find "$tmp" -mindepth 1 -maxdepth 1 -name 'tego-install*' -exec mv {} "{}.earlier" \;
ask_run ''
check "Enter at the question runs setup on the Mac's tego command" 0 "$question" "$ran_guide" "guide stdin: a terminal" \
	"This window does not find the tego command yet. New Terminal windows do."
absent "after a yes no next step is named" "Next steps"
[ -z "$(find "$tmp" -mindepth 1 -maxdepth 1 -name 'tego-install*' ! -name '*.earlier')" ] || fail "after a yes the installer's temp folder is left"
ask_run '' FAKE_GUIDE_STATUS=3
check "after a yes the exit status is setup's" 3 "$ran_guide"
ask_run n
check "a no prints the next steps" 0 "$question" "Next steps" "Have your own rules? Import them first:"
absent_log "a no runs nothing" "$ran_guide"
ask_run "$(printf '\003')"
check "Ctrl-C at the question still prints the next steps" 130 "$question" "Next steps"
absent_log "Ctrl-C at the question runs nothing" "$ran_guide"
[ -z "$(find "$tmp" -mindepth 1 -maxdepth 1 -name 'tego-install*' ! -name '*.earlier')" ] || fail "Ctrl-C at the question left the installer's temp folder"
# A run that started the VM has words in its log, which alone would keep the folder, as after a failed step.
ask_run "y|$(printf '\003')" FAKE_VM=Stopped
check "Ctrl-C at the question after the VM was started" 130 "Start it?" "$question" "Next steps"
[ -z "$(find "$tmp" -mindepth 1 -maxdepth 1 -name 'tego-install*' ! -name '*.earlier')" ] || fail "Ctrl-C at the question after a VM start left the installer's temp folder, as a failed step does"
ask_run ahead
check "an Enter typed while the installer runs: the question still waits for its answer" 0 "$question" "Next steps"
absent_log "an Enter typed while the installer runs starts no setup" "$ran_guide"
no_question() { # no_question WHY: the run just made asked nothing and ran nothing
	check "not asked, $1" 0 "Next steps"
	absent "not asked, $1" "Set up your first agent"
	absent_log "not asked, $1: nothing runs" "$ran_guide"
}
ask_run '' TEGO_YES=1
no_question "TEGO_YES"
ask_run '' CI=true
no_question "a CI job's terminal"
ask_run '' TEGO_PREFIX="$tmp/chosen"
no_question "a chosen folder"
ask_run '' FAKE_SAVED_RULES=1
no_question "rules saved in the VM already"
ask_run '' FAKE_GUEST_GUIDE=
no_question "a Tego in the VM with no guide"
printf '#!/bin/sh\necho other\n' >"$bin/tego"
chmod +x "$bin/tego"
ask_run ''
no_question "another tego first on the PATH"
rm -f "$bin/tego"
printf '#!/bin/sh\ncase "$*" in -u) echo 0 ;; *) exec /usr/bin/id "$@" ;; esac\n' >"$bin/id"
chmod +x "$bin/id"
ask_run ''
no_question "root"
rm -f "$bin/id"
run asknone LIMA=1 FAKE_VM=Running FAKE_GUEST_GUIDE=1
no_question "nobody at a terminal"
rm -f "$tmp/.local/bin/tego"
ask_run n
check "a declined tego command leaves the question out" 0 "Skipped adding the Mac command."
absent "a declined tego command leaves the question out" "Set up your first agent"

# The VM has no Mac filesystem shares; provisioning and the shim use only VM paths.
if ! grep -qx 'mounts: \[\]' "$here/../examples/lima/tego.yaml"; then
	echo "FAIL template: Mac folders must not be mounted by default"
	fails=$((fails + 1))
fi
[ "$fails" -eq 0 ] || { echo "install_mac_test: $fails failed"; exit 1; }
echo "install_mac_test: all passed"
