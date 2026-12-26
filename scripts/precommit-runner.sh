# shellcheck shell=bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# precommit-runner.sh — sourced by scripts/precommit.sh (and its test): the step list and the runner that runs a
# phase's steps up to PC_JOBS at a time and reports every step in the order it was added.
#
# pc_add PHASE JOB NAME KIND COMMAND...: adds a step. PHASE is static, tests or integration (any other is refused and
#   counted as a failure: a step of a phase never run would never report). Steps of one PHASE sharing a JOB run one
#   after another in one slot (two golangci-lint runs share a lock, so they share a job); jobs run concurrently. KIND
#   is "step" (a failure fails the run), "report" (its first line is printed after the name, never a failure) or
#   "note" (COMMAND is the text to print; nothing runs). COMMAND's words are kept exactly (a space or a * inside one
#   stays one word).
# pc_run PHASE...: runs the jobs of these phases together, at most PC_JOBS at once, the jobs named in PC_FIRST
#   (space-separated job names, the longest) started first, and prints each step, in the order added, as soon as it and
#   every step before it are done. PC_JOBS=1 runs the steps one after another in the order added.
# pc_stop: stops the running jobs and every process their steps started (an EXIT trap's interrupt).
# pc_finish: prints the verdict line (PC_VERDICT when set, else "precommit: every step passed"; PC_LABEL, when set,
#   replaces the word "precommit" in these lines, for scripts/ready.sh) and returns 0 when
#   every step passed; 1 when one failed or was never reported; 3 when no step failed but one was added as "notrun":
#   the verdict then names what did not run and never says every step passed (a step that cannot run is not a pass).
#
# Each step's output goes to its own file and its exit status and duration to another, written last by a rename:
# a step whose shell is killed leaves no status and is reported as FAIL, never as ok. Needs PC_TMP (a private
# directory) and PC_JOBS (a positive integer).

pc_phase=() pc_job=() pc_name=() pc_kind=() pc_cmd=() pc_failed=() pc_notrun=() pc_printed=0

# pc_inert I: step I runs nothing (a note, or a step that could not run).
pc_inert() { [ "${pc_kind[$1]}" = note ] || [ "${pc_kind[$1]}" = notrun ]; }

pc_add() {
	local phase=$1 job=$2 name=$3 kind=$4 cmd
	shift 4
	case "$phase" in static | tests | integration) ;; *)
		# Refused and counted as failed, so the verdict cannot pass over it.
		echo "precommit-runner: step '$name' has an unknown phase '$phase'" >&2
		pc_failed+=("$name")
		return 2
		;;
	esac
	if [ "$kind" = note ] || [ "$kind" = notrun ]; then cmd="$*"; else cmd="$(printf '%q ' "$@")"; fi
	pc_phase+=("$phase") pc_job+=("$job") pc_name+=("$name") pc_kind+=("$kind") pc_cmd+=("$cmd")
}

# pc_step I: runs step I with its output in PC_TMP/I.out, then writes "STATUS SECONDS" to PC_TMP/I.rc.
# A step's function sees the locals of every function that called it, so each one here, in pc_runjob and in pc_run begins
# with pc_: a local named start hid the script's array of that name, and go test got the seconds as a package.
pc_step() {
	local pc_i=$1 pc_began=$SECONDS pc_rc
	# pc_add stored the words quoted (printf %q), so eval gives back exactly the words it was given.
	eval "${pc_cmd[$pc_i]}" >"$PC_TMP/$pc_i.out" 2>&1
	pc_rc=$?
	printf '%s %s\n' "$pc_rc" "$((SECONDS - pc_began))" >"$PC_TMP/$pc_i.rc.new" && mv "$PC_TMP/$pc_i.rc.new" "$PC_TMP/$pc_i.rc"
}

# pc_runjob I...: one job's steps, in order.
pc_runjob() {
	local pc_n
	for pc_n in "$@"; do pc_step "$pc_n"; done
}

# pc_slowest FILE: one line with the five test packages that took longest, from the "ok <package> 12.3s" lines in a passing
# step's output; nothing for a step that ran no tests or took under ten seconds in each package.
pc_slowest() {
	awk '$1 == "ok" && $3 ~ /^[0-9.]+s$/ && $3 + 0 >= 10 { printf "%d %s\n", $3, $2 }' "$1" 2>/dev/null | sort -rn | head -n 5 |
		awk '{ sub(/^github\.com\/[^\/]+\/tego\//, "", $2); line = line (NR > 1 ? ", " : "") $2 " " $1 "s" } END { if (NR) print "    slowest packages: " line }'
}

pc_report() {
	local i=$1 rc=killed dur='?' name=${pc_name[$1]}
	[ "${#name}" -lt 48 ] || name="$name " # a long name keeps a space before its result
	if [ "${pc_kind[$i]}" = note ]; then
		printf '%-48s%s\n' "$name" "${pc_cmd[$i]}"
		return
	fi
	if [ "${pc_kind[$i]}" = notrun ]; then
		printf '%-48s%s\n' "$name" "NOT RUN: ${pc_cmd[$i]}"
		pc_notrun+=("${pc_name[$i]} (${pc_cmd[$i]})")
		return
	fi
	[ -s "$PC_TMP/$i.rc" ] && read -r rc dur <"$PC_TMP/$i.rc"
	if [ "${pc_kind[$i]}" = report ]; then
		printf '%-48s%s\n' "$name" "$(head -n 1 "$PC_TMP/$i.out" 2>/dev/null)"
		return
	fi
	if [ "$rc" = 0 ]; then
		printf '%-48s%s\n' "$name" "ok (${dur}s)"
		pc_slowest "$PC_TMP/$i.out"
		return
	fi
	printf '%-48s%s\n' "$name" "FAIL (${dur}s)"
	[ "$rc" != killed ] || echo "    no exit status: the step was killed before it finished"
	[ ! -e "$PC_TMP/$i.out" ] || sed 's/^/    /' "$PC_TMP/$i.out"
	pc_failed+=("${pc_name[$i]}")
}

# pc_flush: reports the steps that are done, in order, up to the first that is not.
pc_flush() {
	while [ "$pc_printed" -lt "${#pc_name[@]}" ]; do
		local i=$pc_printed
		pc_inert "$i" || [ -e "$PC_TMP/$i.rc" ] || [ -e "$PC_TMP/$i.gone" ] || return 0
		pc_report "$i"
		pc_printed=$((i + 1))
	done
}

pc_run() {
	local pc_wanted=" $* " pc_s pc_j pc_k pc_running pc_next=0 pc_turn
	local -a pc_queue=() pc_keys=() pc_started=()
	for pc_s in "${!pc_name[@]}"; do
		case "$pc_wanted" in *" ${pc_phase[$pc_s]} "*) ;; *) continue ;; esac
		! pc_inert "$pc_s" || continue
		pc_k=-1
		for pc_j in "${!pc_keys[@]}"; do [ "${pc_keys[$pc_j]}" = "${pc_job[$pc_s]}" ] && pc_k=$pc_j; done
		if [ "$pc_k" -lt 0 ]; then
			pc_keys+=("${pc_job[$pc_s]}") pc_queue+=("$pc_s")
		else
			pc_queue[pc_k]="${pc_queue[$pc_k]} $pc_s"
		fi
	done
	# The jobs PC_FIRST names start first; the print order stays the order added.
	for pc_turn in 1 0; do
		for pc_j in "${!pc_keys[@]}"; do
			case " ${PC_FIRST:-} " in *" ${pc_keys[$pc_j]} "*) [ "$pc_turn" = 1 ] && pc_started+=("${pc_queue[$pc_j]}") ;; *) [ "$pc_turn" = 0 ] && pc_started+=("${pc_queue[$pc_j]}") ;; esac
		done
	done
	pc_queue=("${pc_started[@]}")
	if [ "$PC_JOBS" -le 1 ]; then
		for pc_s in "${!pc_name[@]}"; do
			case "$pc_wanted" in *" ${pc_phase[$pc_s]} "*) ;; *) continue ;; esac
			! pc_inert "$pc_s" || continue
			pc_step "$pc_s"
			pc_flush
		done
	else
		while [ "$pc_next" -lt "${#pc_queue[@]}" ] || [ "$(jobs -rp | wc -l)" -gt 0 ]; do
			pc_running=$(jobs -rp | wc -l)
			while [ "$pc_running" -lt "$PC_JOBS" ] && [ "$pc_next" -lt "${#pc_queue[@]}" ]; do
				# shellcheck disable=SC2086 # a job is a list of step indices
				pc_runjob ${pc_queue[$pc_next]} &
				pc_running=$((pc_running + 1)) pc_next=$((pc_next + 1))
			done
			wait -n 2>/dev/null
			pc_flush
		done
		wait
	fi
	# A step that left no status (its job was killed, or it never started because an earlier step of its job was)
	# is reported as killed.
	for pc_j in "${pc_queue[@]}"; do
		for pc_s in $pc_j; do [ -e "$PC_TMP/$pc_s.rc" ] || : >"$PC_TMP/$pc_s.gone"; done
	done
	pc_flush
}

# pc_tree PID: PID and its descendants, each parent before its children.
pc_tree() {
	local c
	echo "$1"
	for c in $(cat /proc/"$1"/task/*/children 2>/dev/null || ps -o pid= --ppid "$1" 2>/dev/null); do pc_tree "$c"; done
}

# pc_stop: stops every running job and what its step started (go vet, golangci-lint, go test and their children),
# for the caller's EXIT trap: killing a job's shell alone left those running after an interrupt. Each job's shell
# is held (SIGSTOP) while its tree is read, so it starts no next step, then everything gets SIGTERM.
pc_stop() {
	local p
	local -a all=()
	for p in $(jobs -p); do
		kill -STOP "$p" 2>/dev/null
		mapfile -t -O "${#all[@]}" all < <(pc_tree "$p")
	done
	[ "${#all[@]}" -eq 0 ] || kill -TERM "${all[@]}" 2>/dev/null
	for p in $(jobs -p); do kill -CONT "$p" 2>/dev/null; done
}

pc_finish() {
	local i
	# A step never reported (its phase was never run) is a failure, never a pass left out of the count.
	for ((i = pc_printed; i < ${#pc_name[@]}; i++)); do
		if pc_inert "$i" || [ -e "$PC_TMP/$i.rc" ]; then
			pc_report "$i"
		else
			printf '%-48s%s\n' "${pc_name[$i]} " "FAIL (never ran: phase ${pc_phase[$i]} was not run)"
			pc_failed+=("${pc_name[$i]}")
		fi
	done
	pc_printed=${#pc_name[@]}
	if [ "${#pc_failed[@]}" -gt 0 ]; then
		echo "${PC_LABEL:-precommit}: failed: ${pc_failed[*]}" >&2
		return 1
	fi
	if [ "${#pc_notrun[@]}" -gt 0 ]; then
		echo "${PC_LABEL:-precommit}: every step that ran passed, but not every step ran: NOT RUN: ${pc_notrun[*]}; this is not a full gate"
		return 3
	fi
	echo "${PC_VERDICT:-${PC_LABEL:-precommit}: every step passed}"
}
