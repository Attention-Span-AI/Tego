#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# bundle-golden.sh: run collect.sh alone, against the sample governed run, and print the sha256 of every file it leaves in
# the evidence folder (the bundle's own files: the joined record, the receipt, the chain check, the anchor line, the
# manifest). No tego, no network: the CLI is fake-tego.
# Usage: bundle-golden.sh ACTION_DIR WORKDIR [split]
#   ACTION_DIR  the action to run (its scripts/collect.sh and test/fake-tego); the checked-in golden
#               testdata/bundle-golden.sha256 was made from the action as it was before a split record could be collected
#   WORKDIR     an empty or new folder for the run
#   split       keep the sample run's record as three segment files (events.000000.jsonl, ...), not events.jsonl
set -euo pipefail
A="$(cd "${1:?action dir}" && pwd)"
W="${2:?work dir}"
mode="${3:-}"
run=r-5cd05e60-0dmrm463r69xq-kpyavw
mkdir -p "$W/dir/evidence" "$W/dir/state" "$W/ledger/$run"
if [ "$mode" = split ]; then
	sed -n '1,30p' "$A/testdata/events.jsonl" >"$W/ledger/$run/events.000000.jsonl"
	sed -n '31,60p' "$A/testdata/events.jsonl" >"$W/ledger/$run/events.000001.jsonl"
	sed -n '61,$p' "$A/testdata/events.jsonl" >"$W/ledger/$run/events.000002.jsonl"
else
	cp "$A/testdata/events.jsonl" "$W/ledger/$run/events.jsonl"
fi
printf '%s a48c6844922d6ea567be6d901561116d2b79255471b10ef3851464867443f6a8\n' "$run" >"$W/anchor.txt"
cp "$A/testdata/contract.yaml" "$A/testdata/compile.json" "$W/dir/evidence/"
: >"$W/dir/state/runs-before.txt"
printf '["%s", "/usr/bin", "/bin"]\n' "$W/dir" >"$W/dir/state/protected-paths.json"
sha256sum "$A/test/fake-tego" | cut -d' ' -f1 >"$W/dir/state/binary-sha256"
: >"$W/out"
(
	export DIR="$W/dir" TEGO="$A/test/fake-tego" FAKE_TEGO_DATA="$A/testdata" FAKE_ANCHOR="$W/anchor.txt" LEDGER_ROOT="$W/ledger" AGENT_EXIT=0
	export GITHUB_OUTPUT="$W/out" GITHUB_REPOSITORY=example/app GITHUB_RUN_ID=42 GITHUB_SERVER_URL=https://github.com
	export GITHUB_WORKFLOW_REF=example/app/.github/workflows/agent-receipt.yml@refs/pull/7/merge
	export GITHUB_SHA=0123456789abcdef0123456789abcdef01234567 GITHUB_REF=refs/pull/7/merge GITHUB_EVENT_NAME=pull_request
	export GITHUB_RUN_ATTEMPT=1 GITHUB_JOB=agent GITHUB_ACTION=__tego-receipt RUNNER_OS=Linux RUNNER_ARCH=X64
	"$A/scripts/collect.sh" >"$W/collect.log" 2>&1 || { cat "$W/collect.log" >&2; exit 1; }
)
# verify.json names the anchor file by the path this run made, which is no part of the bundle's meaning: its hash is of the
# file with that one value fixed.
(cd "$W/dir/evidence" && find . -type f | LC_ALL=C sort | while read -r f; do
	if [ "$f" = ./verify.json ]; then
		printf '%s  %s (anchor path fixed)\n' "$(jq -c '.anchor = "ANCHOR"' "$f" | sha256sum | cut -d' ' -f1)" "$f"
	else
		sha256sum "$f"
	fi
done)
