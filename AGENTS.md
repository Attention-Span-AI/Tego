# For AI agents working on this repository

Tego gives AI agents rules and keeps a record of what they did. You are helping a person send a patch to it, and that
person must be able to explain the change. [CONTRIBUTING.md](CONTRIBUTING.md) is the longer version of this page.

## Build and check

Linux, Go 1.27, `make`, golangci-lint, `python3` and `jq`. `make test` and `make integration` also need a systemd user
manager.

| Command | What it does |
|---|---|
| `make build` | `bin/tego` and `bin/tego-control` |
| `go test -count=1 ./internal/rulefile/` | the tests of one package: name the packages you touched |
| `make lint` | format, vet, golangci-lint, the licence headers and the repository's own checks |
| `make precommit-affected` | the checks that your change reaches: an in-between look |
| `make test`, `make integration` | the unit tests and the integration tests that need no root, as CI runs them |
| `make precommit` | the whole gate: about 20 to 25 minutes on a developer machine |

- Always use `-count=1`: a cached result can hide a change that only a started program notices.
- `internal/cli`, and `internal/runtime` with `-tags integration`, take longer than the ten minutes `go test` allows by
  itself: add `-timeout 30m`, or use the `make` targets.
- A skipped test is not a pass. The allowed skips are in `test/unit-skips.txt` and `test/integration-skips.txt`.

## Where things live

- `cmd/`: the programs. Only code here calls `os.Exit`; the exit codes come from `pkg/spec/identity`.
- `spec/`, `pkg/spec/`: the versioned formats and their types. `pkg/policy/`: matchers that do no I/O.
- `internal/policy/decide/`: the decision core, no I/O. `internal/runtime/`: runs and refusals. `internal/ledger/`: the
  record.
- `internal/check/`: reads records. `internal/control/`: the dashboard. `internal/cli/`: the commands.
- [docs/REPO-LAYOUT.md](docs/REPO-LAYOUT.md) has the rest, and who may import whom. `make lint` holds the import rules:
  read the rule that fails before you move code.

## How a change is made

- Behaviour is specified first: when it changes, or a field of a file or a record does, `spec/` changes with it.
- A test sits beside the code it tests, and fails without your change. One that needs root or a certain kernel goes under
  `test/integration` or `test/e2e` with a build tag.
- Write the expected result of a rule from the specification, never from what the code returns.
- A test, or a try by hand, never touches the person's own `~/.tego`, `~/.config/tego` or `~/.bash_history`. Setting `HOME`
  does not protect `~/.tego`: read [test/README.md](test/README.md) before a test starts `tego`.
- File descriptors are owned values ([ADR 0023](docs/adr/0023-owned-file-descriptors.md)).
- Nothing in this repository calls a model ([ADR 0003](docs/adr/0003-no-llm-inside.md)).
- A run is called a run or a session, not a sandbox.
- Every source file starts with an SPDX header, and every relative link in a page must resolve.

## Never

- Never edit a generated file by hand (golden files, counts, the lists of allowed skips and unused functions). Run
  `scripts/regen.sh --allow-dirty` and read what it changed. It names what a person has to decide.
- Never loosen a test, a lint rule, a count or a list of skips to get green. Say what fails and why.
- Never put a security problem into a public issue, pull request or discussion. Stop, tell the person, and show them
  [SECURITY.md](SECURITY.md).

## Sending it

Commit only when the person asks, and sign off (`git commit -s`). A maintainer ports an approved pull request instead of
merging it: [CONTRIBUTING.md](CONTRIBUTING.md) says how, under "After you open a pull request".
