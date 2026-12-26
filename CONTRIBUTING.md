# Contributing

Thank you for looking. This page is the short version of how to build, test and send a patch.

## Your first patch

You need Linux, Go 1.27, `make`, `python3`, `jq` and [golangci-lint](https://golangci-lint.run/) (CI uses v2.15.0). Most of
the code builds and tests as an ordinary user. If an AI agent helps you, it reads [AGENTS.md](AGENTS.md), and you should
still be able to explain every line of the change yourself.

```sh
git clone https://github.com/Attention-Span-AI/Tego
cd Tego
make build                              # bin/tego and bin/tego-control
go test -count=1 ./internal/rulefile/   # one package's tests: name the ones you touched
make lint                               # format, vet, golangci-lint, SPDX, the repository's own checks
```

Change the code, add a test, run the tests of the package you touched and `make lint`, then open a pull request. The
pull request template lists what to include. `make precommit` runs the whole gate and is slow (see below), so it is fine
to let CI do that part. The tests of `internal/cli` take longer than the ten minutes `go test` allows by itself: add
`-timeout 30m` there.

Tests that need root or a particular kernel skip themselves when they cannot run. A skip is never a pass: the skip lists
(`test/unit-skips.txt` and friends) say which skips are allowed, and CI fails on any other.

## Layout and rules

- Read `docs/REPO-LAYOUT.md` first. The import rules are enforced by `golangci-lint` (depguard), so a forbidden import
  fails `make lint`.
- One concept per package. Every package has a package comment, usually in `doc.go`, that says what it does, what it
  imports, and what it must not import. Keep it true.
- Behaviour is specified before it is built: `spec/` holds the versioned formats. If your change alters behaviour or a field, update the
  spec in the same pull request. Never renumber a rule.
- Decisions are recorded in `docs/adr/`. A decision that changes an accepted ADR is a new ADR, not an edit.
- No model calls anywhere in this repository (ADR 0003). Tego enforces and records; it never asks a model to judge.
- Exit codes come from `pkg/spec/identity`. Only `cmd/` calls `os.Exit`.

## File descriptors are owned values

Go's file descriptors are easy to leak, double-close or lend out by accident, so this repository has rules for them
(ADR 0023). `make lint` runs `scripts/check-fd.sh` (`tools/fdcheck`), which holds the ones golangci-lint cannot.

- Make a descriptor an owner in the expression that creates it: `sys.Own(unix.Openat(..., flags|unix.O_CLOEXEC, ...))`
  or one of the `sys` helpers (`sys.Pipe2`, `sys.PidfdOpenProcessFD`, and so on).
- Never close, dup or wrap a bare number. Lend it with `Borrow(fn)` (or `Hold` for a loop's lifetime), give it away with
  `Release`, close it with `Close`.
- Use an `*os.File`'s number only through `sys.FileDo`, `sys.Flock` or `sys.FstatFile`, never `Fd()`.
- A number lent to a callback is used inside that call only. Do not keep, return, send or capture it.
- A package not listed in `tools/fdcheck/baseline.txt` has no raw descriptor site at all. A listed package keeps at most
  the counted ones, and a commit that removes a site lowers its count (fdcheck prints the line to write). No count ever
  rises. A `//nolint` that silences forbidigo is itself a raw site.

A lint message that says "ADR 0023" names the forbidden primitive and the owner call to use instead.

## Tests

- Anything that needs root or a specific kernel goes under `test/integration` or `test/e2e` with a build tag, never in
  unit tests.
- Some files follow from the code: counts and rows of process starts, baseline readers and the adoption admission table, the descriptor ownership lists, golden files, and stale skip-list or dead-code entries. Do not edit them by hand. After your change, run `scripts/regen.sh --allow-dirty` (or `make regen ARGS=--allow-dirty`), read the diff and commit it; `scripts/regen.sh --check` (`make regen-check`) fails if one is behind. It names what only a person can write (a new process start's relation to `proc.Arm` and its sentence, a new baseline reader's route, a new dead-code class) and leaves alone the goldens whose update flag says "pinned". Each step is the guarding test's own update flag.
- Use `go test -count=1`. A cached result can hide a change that only a subprocess test notices.
- Tests must not touch your real `~/.tego` or `~/.config/tego`. Point them at a temporary directory.

## Licence, headers and sign-off

- AGPL-3.0-only (ADR 0184).
- Every source file needs an SPDX header: `AGPL-3.0-only` on a file of ours (`scripts/check-spdx.sh` checks it and refuses the
  old `Apache-2.0` one).
- Sign off your commits under the Developer Certificate of Origin: `git commit -s`.

## Before a commit

`make precommit` (`scripts/precommit.sh`) runs CI's build-test checks locally: gofmt, `go vet` untagged and with each build
tag, golangci-lint twice (with the tags and without, as CI does), the SPDX check, shellcheck when installed, the skip-list
and exit-code checks, the descriptor check, `tools/rulecheck` (rule ids unique, no reference to a rule that does not exist,
every relative Markdown link and anchor resolves), and the unit and unprivileged integration tests through
`scripts/skipgate.sh`. Every `go test` step runs with `-count=1`, so the gate takes its full time: about 20 to 25 minutes on
a developer machine. To run it before every commit:

```sh
git config core.hooksPath .githooks
```

`git commit --no-verify` skips the hook for a work-in-progress commit.

## After you open a pull request

CI runs two workflows on it: `ci.yml`, whose jobs are `build-test`, `build-test-arm64`, `scripts-and-workflows`,
`bench-gate`, `race`, `reproducible`, `coverage`, `deadcode-report`, `chrome-tests` and
`node-options`, and `container.yml`.
[`.github/workflows/README.md`](.github/workflows/README.md) says what each job checks.

- GitHub runs no workflow on a pull request from a fork until a maintainer approves the run, a safeguard for public
  repositories. This repository asks for that approval on every pull request from outside the project, not only on a
  first one, so a wait before the checks start is normal.
- A job that fails on something your change did not touch, such as a network fetch or a timing budget on a busy runner,
  can be re-run. Say so in the pull request and name the job, and a maintainer re-runs it.

How your change lands: this repository is published from a source repository by an export, so a pull request is not
merged here. Once it is approved, a maintainer ports your change into the source repository with you as its author, and
the next export publishes it in a commit that credits you (a `Co-authored-by` line) and names your pull request. The
pull request then shows as closed rather than merged, with a link to that commit. If the port has to differ from your
patch, the maintainer says why in the pull request.
