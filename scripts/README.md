Operator scripts: `install.sh`, `release.sh`. Plain POSIX sh, reviewed like code. `install.sh` is
also a release asset (`.goreleaser.yaml`). Turning on BPF LSM at boot is the machine owner's step;
`tego doctor` says whether it is on. `install.ps1` is the Windows route: PowerShell that imports a dedicated Ubuntu 24.04 distribution in
WSL2 when it is missing and runs `install.sh` inside it. PowerShell stand-ins run on Linux; real Windows runs and browser handoff remain pending.
`install_windows_test.sh` uses Pester 5.7.1 and PSScriptAnalyzer 1.25.0, supplied on PSModulePath.
The two Windows command scripts and the guest provision/entry files are verified release assets.

Reusable output directories in coverage, benchmarks and BPF tooling pass
`safe-output-dir.sh`: nonempty directories need the tool's regular ownership
marker; symlinks, home, checkout roots and their ancestors are refused. A BPF
toolchain `stamp` alone no longer establishes ownership. Move old unmarked
outputs aside or choose fresh paths. `demo-credentials_test.sh`,
`demo-reset_test.sh` and `cleanup-guards_test.sh` exercise command redaction and
scratch-only cleanup in CI's `scripts-and-workflows` job and precommit.
[ADR 0129](../docs/adr/0129-demo-script-state.md) records the operator-tool boundary.

Developer scripts, not shipped: `guide-pdfs.sh [--check]` (prints the one-page guides, `docs/pdf/src/*.html`, to
`docs/pdf/` with the installed Google Chrome, and refuses a PDF that is not one US Letter page, breaks a command or has
text under 9 pt, as `guide-pdfs-check.py` finds; `guide-pdfs_test.sh` shows each refusal; by hand, since CI has no
Chrome step for it), `check-spdx.sh` (CI's SPDX header check),
`check-licenses.sh [dist-directory]` (license texts, linked dependency notices, the licence files the binaries embed for
`licenses`, and optional checksummed release archive), `stage-release-assets.py CHECKSUMS DESTINATION` (release.yml's
handoff to the signing job: every file the checksums file lists, found in GoReleaser's `dist/artifacts.json` or by
`.goreleaser.yaml`'s `checksum.extra_files` globs, checked against its hash and copied; Python 3 with PyYAML;
`TestReleaseAssetStaging` in examples/container and CI's `reproducible` job, on a full snapshot),
`install_test.sh` (install.sh's
verification paths, tego-control beside tego and its pin included, against a release laid out on local disk;
`make install-test`), `install_mac_test.sh` (install.sh's macOS path, which brings Lima and sets up the VM, against
stand-ins for Lima, its download and the Mac's own tools), `coverage.sh` (coverage
merged across the unit and integration suites; `make coverage`), which is bash, `bench-gate.sh` (CI's benchmark gate: the hot paths' benchmarks of this
checkout against a base checkout's, alternating rounds, decided by benchstat; bash; `make bench-gate
BASE=<dir>`) and `bench-gate_test.sh` (its decision and runs, with stand-ins for go and benchstat, or the pinned
benchstat when `BENCHSTAT` names it; `make bench-gate-test`), `timing-budgets.sh` (the absolute timing budgets,
ADR 0048 C8's, the plane fill's, the datagram flood's, ADR 0023 P1's Borrow ratio and the Rules page's 55k-line read (`TestInForceLongRunIsFast`), asserted as written with
`TEGO_TIMING_BUDGETS=1`; first in CI's bench-gate job, with `--hosted` (`TEGO_TIMING_BUDGETS=hosted`: a hosted runner's
system calls cost several times the reference box's, so C8's unguarded exec and script, which missed their Limits
there, are held to twice their figures); bash; `make budgets`, on an idle machine; its test list is held
to the tree's `testutil.TimingMode` callers by internal/testutil's `TestTimingBudgetsListsEveryBudgetTest`) and
`timing-budgets_test.sh` (its runs and decision, with a stand-in for go; `make budgets-test`), `gate-cost.sh [--jobs N] [--budget-minutes MIN] [-o DIR]` (runs the full gate once with an empty Go build cache and says its wall time, the sum of its steps, CPU, largest process and cache size, and fails when the gate failed, ran other than the asked number of jobs, or took longer than ci.yml's build-test allots; a heavy run, never beside another gate; a run with `GATE_COST_CMD` is a stand-in that measured nothing: marked STAND-IN, exit 3) with `gate-cost_test.sh` (a stand-in gate), `keep-test-capture.sh` (what `gated-test.sh` and `chrome-tests.sh` keep of a finished run: `tools/testcap`'s failed-test output, timing
table and slowest list, in `bin/test-capture` or `$TEGO_TEST_CAPTURE`; `keep-test-capture_test.sh`; never changes a step's status), `skipgate.sh`
(which reads `go test -json` and fails on a skip that `test/unit-skips.txt` does not allow, or with `--must-pass`
on a listed test that did not pass, as CI's unit step uses it, and names the tests a test binary
left unfinished when it timed out or crashed, with its panic and goroutine dump; bash and jq) with `skipgate_test.sh` (`make
skipgate-test`), `check-skiplists.sh` (the skip lists name tests that exist, once each; CI's build-test), `check-exits.sh`
(`os.Exit` only in `cmd/`, no bare exit code in `internal/cli`: checked by
`tools/checkexits` on the syntax tree; CI's build-test), `check-fd.sh` (ADR 0023's descriptor ownership:
`tools/fdcheck`'s birth rule, leases, listed sites, close-on-exec and per-package ratchet; `--base REV` holds the
baseline's per-kind totals and the F4 lists' to REV's, and each package's count of each kind, which rises only by
sites moved from another package with the declaration they are in; `make lint`, precommit, CI's build-test and
bench-gate)
with `check-fd_test.sh`
(golangci-lint on `testdata/fdlint`: one report per A4 primitive, the testutil denial, ADR 0021's text scope with
its negative control; CI's build-test), `check-edgelint_test.sh` (golangci-lint on `internal/control/web/testdata/edgelint`:
one report of the edge's socket ban, ADR 0100 (1d), on each marked dial, listen, name lookup, dialing HTTP client and
raw socket, none on what the edge is handed, and the edge's depguard denial of `net/rpc`, `net/smtp` and `log/syslog`;
CI's build-test and precommit), `deadcode-report.sh -o NEW_DIRECTORY` (ADR 0029 (4): deadcode v0.50.0
over ./cmd/tego in the four production profiles, linux amd64/arm64 x plain and integration, then
`tools/deadcodereport -gate`, which fails on an unreachable function `tools/deadcode-allow.txt` does not classify,
on a classification no profile finds and on a profile the tool could not analyze; bash; CI's deadcode-report job,
gating, and precommit's `deadcode-report` step) with `deadcode-report_test.sh` (its orchestration with stand-ins for go and deadcode; `make
deadcode-report-test`), `chrome-tests.sh [--full]` (the `-tags chrome` tests, which no other step compiles: every Test of a file with that tag, a skip or a missing browser fails; without `--full` it leaves out the eleven matrix tests that take most of the time; CI's chrome-tests job and precommit's browser step), `precommit.sh` (CI's
build-test checks before a commit; `make precommit` and `.githooks/pre-commit`; its steps run concurrently through `precommit-runner.sh`, `TEGO_PRECOMMIT_JOBS=1` serially, and `TEGO_PRECOMMIT_SINCE=<rev>` / `make precommit-affected BASE=<rev>` is the change-scoped in-between mode tools/affected selects for) with `precommit_test.sh` (precommit runs every self-test CI does; ci.yml gives each push its own concurrency group), `bpf-toolchain.sh` (fetches the pinned clang `make gen` compiles bpf/ with; CI's bpf-gen), `check-bpf-objects.sh` (`make gen` at a fixed path in a clean `git archive HEAD` copy must reproduce internal/bpf byte for byte, so a worktree's or other clang's BTF is caught; CI's bpf-gen, and precommit when bpf/ or internal/bpf/ differs from origin/main or TEGO_PRECOMMIT_BPF=1) and `--fix` (writes them), with `check-bpf-objects_test.sh` (a stand-in make; tampered, dropped and added files), `check-installer-repo.sh` (install.sh names
the repository a release is built in; release.yml runs it before building), `release_test.sh` (release.sh's push and tag refusals in a throwaway repository; `make release-test`), `tree-files.sh` (the tree's files, minus tracked files deleted from the working tree) with `tree-files_test.sh`, `fd-churn.sh` (a package's tests under `-race`, repeated, beside a create/open/close/unlink churn in another process: each ADR 0023 package migration's gate) with `fd-churn_test.sh` (its negative control, `testdata/fdchurn`'s double close, fails under it within `-count=50`; CI's build-test), and `in-user-manager.sh` (a
command inside the invoking user's systemd user manager, where an unprivileged run can place its agent).

Also here: `ready.sh` (`make ready`: every check a branch owes before a merge as one table, quick checks first, scoped by `tools/affected` to what the change since `BASE` reaches, `FULL=1` for everything, `HEAVY=<wrapper>` to run each check under a load limit; docs/OPERATIONS.md, "`make ready`") and `ready_test.sh` (its checks, scoping, table and exit statuses over stand-ins for go and the lint tools; `make ready-test`).

Also here: `vet-platforms.sh` (`go vet` and a build for the packages that compile for Windows, amd64 and arm64, and the portable ones for macOS; fails when a package gains a Windows or macOS file no list in it classes; `vet-platforms_test.sh` is its self-test), `fuzz-targets.sh [DIR]` (the nightly fuzz workflow's matrix: every `Fuzz` function, as JSON; a target behind a build tag the job cannot give it is left out with its reason on stderr, or fails the script when the tag is not classed in it), `regen.sh [--check] [--allow-dirty] [--only STEP] [--skip STEP] [--list]` (`make regen`, `make regen-check`: rewrites every file that follows from the code, each step being the guarding test's own update flag, so no inventory, count or golden is edited by hand; never writes what a person decides and says what it left; `--check` fails if any file is behind; bash, with `regen-goldens.py` and `regen-skiplists.py`; `regen_test.sh` is its self-test), `gated-test.sh` (`go test -json` in the user's systemd manager, held to a skip list), `gofmt-clean.sh` (fails naming the files gofmt would reformat; `make lint` and precommit), `lint-untagged.sh` (golangci-lint over the files the build tags leave out), `live-e2e.sh [work-dir]` (live blocks end to end against a looping probe agent, isolated from the person's own tego: a held-reads run refuses and frees the probe's reads within 2 s, a watched run only records; needs a built tego, run by hand), and the self-tests `check-licenses_test.sh`, `check-spdx_test.sh`, `deadcode-report_test.sh`, `fuzz-corpus_test.sh`, `fuzz-targets_test.sh`.
Also here: `tag-twins.py TAG PATTERN...` (which packages a `go test -tags TAG` run would only repeat: those whose test binary, and everything it links, is the same with and without the tag; CI's raced integration step runs the others, and the tests of a twin that sample by the shuffle seed again; `tag-twins_test.sh` holds each case to a throwaway module).
