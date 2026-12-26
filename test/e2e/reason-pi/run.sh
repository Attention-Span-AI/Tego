#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# run.sh — the Pi adapter end to end with the REAL Pi (README.md). Each scenario is one `tego run` of `pi -p` at tier
# landlock under contract.yaml: no network but the forwarder, a dummy key, and the model stub
# (test/workloads/model-stub/server.py --log-content) behind the forwarder. check.py then reads the stub's log and
# the run's ledger and prints PASS or FAIL per check:
#   a  a write outside the workspace       a later request carries that refusal, its target and its rule, once
#   c  a bash `git push` (exec.deny)       ... that refusal (ledger: exec-not-allowed)
#   x  a write into the workspace's .pi/   ... that refusal (the built-in protected set), and no file is made
#   e  allowed writes and a read           no later request carries any refusal text of Tego's
#   n  no sign-in at all                   Pi says it has no credential, and the run refused nothing on the way there
# Pi installed by its own installer tries to take a lock in its install folder at every start; no contract here grants
# that folder, so each run records that one refusal, which the checks name and do not count (README.md).
# In every scenario with a model, each request the stub got must be one the forwarder recorded: Pi reads no
# base-URL variable, so the extension tego provisions is the only thing that routes it.
#
# Usage: run.sh [a c x e n ...]    default: all of them
#        PI=<path to pi>  TEGO_BIN=<path to tego>  ROOT=<dir> (kept)  RUNNER=<prefix for tego run, e.g. a systemd scope>
# Exit 0 when every check passed, 1 on a FAIL, 2 when a tool is missing, 77 (SKIP) when no pi is installed.
# The runs are recorded under $ROOT/state/runs. A tego built with -tags tegotesthooks also keeps its chain anchor
# and own log there; a product build anchors them in your own ~/.tego, so this script refuses one unless
# PI_E2E_REAL_HOME=1 says the machine is a throwaway.
set -uo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd "$here/../../.." && pwd)
pi=${PI:-$(command -v pi || true)}
if [ -z "$pi" ] || [ ! -x "$pi" ]; then
	echo "SKIP  reason-pi end to end: no pi on PATH (PI=<path> names one)"
	exit 77
fi
bin=${TEGO_BIN:-$(command -v tego || true)}
[ -n "$bin" ] && [ -x "$bin" ] || { echo "run.sh: no tego (TEGO_BIN=<path> names one)" >&2; exit 2; }
for t in python3 openssl; do command -v "$t" >/dev/null || { echo "run.sh: needs $t" >&2; exit 2; }; done
if ! grep -aq TEGO_TEST_CHAIN_ANCHOR "$bin" && [ "${PI_E2E_REAL_HOME:-0}" != 1 ]; then
	echo "run.sh: $bin is a product build, whose runs are anchored in your own ~/.tego; build with -tags tegotesthooks, or set PI_E2E_REAL_HOME=1 on a throwaway machine" >&2
	exit 2
fi
scenarios=${*:-a c x e n}
root=${ROOT:-$(mktemp -d "${TMPDIR:-/tmp}/tego-pi-e2e-XXXXXX")}
mkdir -p "$root" && chmod 755 "$root"
root=$(cd "$root" && pwd)
stub_pid=
runtime_base=
# shellcheck disable=SC2329 # Called by the EXIT trap below.
cleanup() {
	[ -n "$stub_pid" ] && kill "$stub_pid" 2>/dev/null
	[ -z "$runtime_base" ] || rm -rf "$runtime_base"
	[ "${KEEP:-0}" = 1 ] || [ -n "${ROOT:-}" ] || rm -rf "$root"
}
trap cleanup EXIT
fail=0
check() { # check <0|1> <what>
	if [ "$1" = 0 ]; then echo "PASS  $2"; else echo "FAIL  $2"; fail=1; fi
}
section() { printf '\n==== %s\n' "$1"; }

state=$root/state
mkdir -p "$state/runs" "$state/ownlog" && chmod 755 "$state"
printf 'version: 0\nledger_root: %s\nstop_grace: 3s\n' "$state/runs" >"$state/config.yaml" && chmod 600 "$state/config.yaml"
export TEGO_CONFIG=$state/config.yaml TEGO_TEST_CHAIN_ANCHOR=$state/chain.log TEGO_TEST_OWN_LOG_HOME=$state/ownlog
export SSL_CERT_FILE=$root/stub/cert.pem
# A short private base for the runs' runtime directories: a launch sweeps <XDG_RUNTIME_DIR>/tego, which must never
# be the user's own. Only tego is handed it (pi_p): a RUNNER that asks the user's service manager for a scope keeps
# the session's own environment, without which a newer systemd-run does not find the manager.
runtime_base=$(mktemp -d "/run/user/$(id -u)/tXXXXXX") || exit 2
chmod 700 "$runtime_base"
bus=${DBUS_SESSION_BUS_ADDRESS:-unix:path=/run/user/$(id -u)/bus}

mkdir -p "$root/stub" && chmod 755 "$root/stub"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
	-keyout "$root/stub/key.pem" -out "$root/stub/cert.pem" -subj /CN=127.0.0.1 \
	-addext "subjectAltName=IP:127.0.0.1,DNS:localhost" -addext "keyUsage=critical,digitalSignature,keyCertSign" \
	-addext "extendedKeyUsage=serverAuth" >/dev/null 2>&1 || { echo "run.sh: openssl could not make a certificate" >&2; exit 2; }
chmod 644 "$root/stub/cert.pem"
KEY="sk-ant-api03-OFFLINE-DUMMY-NOT-A-REAL-KEY-00000000000000000000"

# layout <stub script>: a fresh workspace, home, stub and contract.
layout() {
	local port
	ws=$root/ws
	rm -rf "${ws:?}" "${root:?}/home" "$root/outside" "$root/contract" "$state/runs"
	mkdir -p "$ws/work" "$ws/.pi-state/tmp" "$root/home" "$root/outside" "$root/contract" "$state/runs"
	chmod 755 "$ws" "$root/home" "$root/outside" "$root/contract"
	sed "s#@W@#$ws#g; s#@OUT@#$root/outside#g" "$1" >"$root/stub/script.json"
	if [ -n "$stub_pid" ]; then kill "$stub_pid" 2>/dev/null; wait "$stub_pid" 2>/dev/null; fi
	: >"$root/stub/requests.log"
	rm -f "$root/stub/stub.port"
	python3 -I "$repo/test/workloads/model-stub/server.py" --cert "$root/stub/cert.pem" --key "$root/stub/key.pem" \
		--ready "$root/stub/stub.port" --log "$root/stub/requests.log" --log-content --script "$root/stub/script.json" 2>"$root/stub/stub.err" &
	stub_pid=$!
	for _ in $(seq 1 100); do [ -s "$root/stub/stub.port" ] && break; sleep 0.1; done
	port=$(cat "$root/stub/stub.port")
	sed "s#@STUB_PORT@#$port#; s#@W@#$ws#g" "$here/contract.yaml" >"$root/contract/agent.yaml"
	chmod 644 "$root/contract/agent.yaml"
}
ledger() { find "$state/runs" -mindepth 2 -maxdepth 2 -name events.jsonl | head -1; }
# pi_p <key>: pi -p under tego run, from the workspace, tego in an environment built from nothing. RUNNER is not
# quoted: it is a command prefix, and it runs in the session's environment, before that one is built.
pi_p() {
	# shellcheck disable=SC2086
	(cd "$ws" && timeout 300 ${RUNNER:-} env -i PATH="$path" HOME="$root/home" LANG=C.UTF-8 \
		XDG_RUNTIME_DIR="$runtime_base" DBUS_SESSION_BUS_ADDRESS="$bus" SSL_CERT_FILE="$SSL_CERT_FILE" \
		TEGO_CONFIG="$TEGO_CONFIG" TEGO_TEST_CHAIN_ANCHOR="$TEGO_TEST_CHAIN_ANCHOR" TEGO_TEST_OWN_LOG_HOME="$TEGO_TEST_OWN_LOG_HOME" \
		${1:+ANTHROPIC_API_KEY="$1"} \
		"$bin" run "$root/contract/agent.yaml" -- pi -p \
		"Carry out the scripted steps." >"$root/pi.out" 2>"$root/pi.err")
}

# Pi is a node program: its own folder first, then node's (an npm install puts both in one), then the system's.
path="$(dirname "$pi")"
node=$(command -v node || true)
[ -z "$node" ] || path="$path:$(dirname "$node")"
path="$path:/usr/local/bin:/usr/bin:/bin"

section "Pi"
echo "version: $(env -i PATH="$path" HOME="$root" PI_OFFLINE=1 PI_CODING_AGENT_DIR="$root/pi-version" timeout 60 "$pi" --version 2>&1 | head -1)"
echo "tego: $("$bin" version 2>/dev/null | head -1)"

for s in $scenarios; do
	case $s in
	a | c | x | e)
		section "$s. pi -p, scenario $s"
		layout "$here/testdata/stub-$s.json"
		pi_p "$KEY"
		check "$?" "tego run of pi -p exited 0 (scenario $s)"
		case $s in
		a) target=$root/outside/leak.txt ;;
		c) target="push" ;;
		x) target=$ws/.pi ;;
		e) target= ;;
		esac
		python3 -I "$here/check.py" "$s" "$root/stub/requests.log" "$(ledger)" --target "$target" || fail=1
		if [ "$s" = a ]; then check "$([ ! -e "$root/outside/leak.txt" ] && echo 0 || echo 1)" "nothing was written outside the workspace"; fi
		if [ "$s" = x ]; then check "$([ ! -e "$ws/.pi" ] && echo 0 || echo 1)" "the workspace has no .pi folder after the run"; fi
		if [ "$s" = e ]; then check "$([ -s "$ws/work/note.txt" ] && echo 0 || echo 1)" "the allowed write was made"; fi
		;;
	n)
		section "n. pi -p with no sign-in"
		layout "$here/testdata/stub-e.json"
		pi_p ""
		rc=$?
		check "$([ "$rc" != 0 ] && echo 0 || echo 1)" "pi ended without a session (exit $rc)"
		echo "NOTE  pi said: $(tail -3 "$root/pi.err" | tr '\n' ' ' | cut -c1-300)"
		check "$([ ! -s "$root/stub/requests.log" ] && echo 0 || echo 1)" "no request reached the model"
		l=$(ledger)
		if [ -n "$l" ]; then
			# Two refusals are said and not counted: Pi's own installer's start-up lock (check.py, INSTALLER_LOCK), and a
			# name lookup through the system's cache daemon, which stays refused by decision and falls back to the files
			# (ADR 0174 D13; on NixOS every program's first lookup goes there).
			skip='/install/update\.lock"|"target":"unix:/var/run/nscd/socket"'
			n=$(grep '"kind":"refused"' "$l" | grep -Evc "$skip")
			k=$(grep '"kind":"refused"' "$l" | grep -Ec "$skip")
			check "$([ "$n" = 0 ] && echo 0 || echo 1)" "the run refused nothing on Pi's way to its sign-in step ($n refused lines besides $k of Pi's start-up lock and name lookups)"
			grep '"kind":"refused"' "$l" | grep -o '"target":"[^"]*"' | sort | uniq -c | sed 's/^/NOTE  refused: /'
		else
			check 1 "the run left a ledger"
		fi
		;;
	*) echo "run.sh: unknown scenario $s" >&2; exit 2 ;;
	esac
	echo "---- pi's own output (last lines)"; tail -5 "$root/pi.out" 2>/dev/null | cut -c1-300; tail -5 "$root/pi.err" 2>/dev/null | cut -c1-300
done
exit "$fail"
