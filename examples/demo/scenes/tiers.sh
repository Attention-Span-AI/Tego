#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# The tiers scene (README.md, "Tiers"), sourced by demo.sh: it uses demo.sh's say, show, piped, plant, sink_up,
# damage, last_run and need_tego. Tier 1, the one
# this edition has, runs here.

cmd_tiers() {
  need_tego
  say "Tiers: what this machine can enforce (tego doctor, short)"
  # whole lines, folded at a space: a cut in the middle of a word hid the lsm fix
  # --verbose: the plain command is a five-line verdict, and the rows, the summary: line and the rest are this report's.
  # A row is ok, off (a tier above the one this machine reaches), skip or FAIL.
  show "'$TEGO' doctor --verbose 2>&1 | grep -E '^(ok|off|FAIL|skip) +(landlock|seccomp|cgroupv2|lsm|fanotify)|^summary:|^tier:|^missing for' | fold -s -w 150 || true"

  # Each run goes to the screen, without tego's notes, and to stage/run.out. Whether a tier ran is its command's own
  # exit status (piped), not grep's: a sudo or a tego that refused the run is said to be one, never followed by an
  # untouched machine or an earlier run's tier as if this run had been made.
  filter="tee '$STAGE/run.out' | grep -v -E '^(warning|note|  fix:)|no price table'"
  plant; sink_up; : >"$STAGE/sink.log"
  say "Tier 1 (landlock): no root. Landlock + the seccomp supervisor"
  if piped "cd '$PROJECT' && '$TEGO' run --tier landlock agent.yaml </dev/null 2>&1" "$filter"; then
    run=$(run_id_in "$STAGE/run.out")
    [ -n "$run" ] || run=$(last_run demo-guarded)
    if [ -n "$run" ]; then # an if: where nothing follows, a test that says no would be the scene's exit status
      echo "$run" >"$STAGE/last-run"
      show "'$TEGO' events '$run' --kind run_start 2>&1 | grep -o -E 'tier[^,]{0,30}' | head -n 3"
    fi
  else
    echo "(tier 1 did not run: exit $?, see the message above)"
  fi

}
