# Common targets. `make help` lists them.
.PHONY: help ready regen regen-check build test integration lint precommit precommit-affected spdx licenses release doctor overhead e2e-reason execmatch-classes-long
GO ?= go
# Override for an isolated build without replacing the checkout's binaries.
BIN_DIR ?= bin
help:        ## list targets
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "}{printf "  %-12s %s\n", $$1, $$2}'
# The binary is static and not PIE as a release choice, so it runs on any distribution's loader or none.
# CGO_ENABLED=0 alone does not give a static binary:
# -buildmode=pie, which GOFLAGS or a distribution's Go can ask for, links a cgo-free binary against the loader
# too. -buildmode=exe on the command line overrides GOFLAGS.
# build writes the pair (ADR 0100 (1a), (1b)): bin/tego-control first, then bin/tego linked with its SHA-256
# (internal/handoff.controlSHA256), which `tego serve` and the other control nouns hand off to and nothing else; a
# tego built without it refuses the handoff [control-unpinned].
# check-control-pin.sh then checks the pin and that both print the same version.
build:       ## both static binaries: bin/tego pinned to bin/tego-control's SHA-256
	CGO_ENABLED=0 $(GO) build -buildmode=exe -trimpath -ldflags '-s -w' -o "$(BIN_DIR)/tego-control" ./cmd/tego-control
	chmod go-w "$(BIN_DIR)/tego-control"
	pin=$$(sha256sum "$(BIN_DIR)/tego-control" | cut -d' ' -f1) && \
		CGO_ENABLED=0 $(GO) build -buildmode=exe -trimpath \
		-ldflags "-s -w -X github.com/attention-span-ai/tego/internal/handoff.controlSHA256=$$pin" -o "$(BIN_DIR)/tego" ./cmd/tego
	./scripts/check-control-pin.sh "$(BIN_DIR)/tego" "$(BIN_DIR)/tego-control"
# test and integration are CI's steps: inside the user's systemd manager, held to their skip lists, integration
# built cgo-free, so release.sh check does not pass with the cgroup-placement tests skipped; -count=1, as CI and
# precommit run them (a cached pass can be stale for a test that runs go build or go list).
test:        ## unit tests, as CI runs them (user manager, test/unit-skips.txt)
	GO="$(GO)" ./scripts/gated-test.sh test/unit-skips.txt "$$($(GO) env CGO_ENABLED)" -count=1 ./...
integration: ## root-free integration tests (Landlock tier on this box), as CI runs them
	GO="$(GO)" ./scripts/gated-test.sh test/integration-skips.txt 0 -count=1 -tags integration ./...
lint:        ## precommit's static steps: format, both vets, licenses, spdx, both golangci-lint runs, skiplists, exits, descriptor ownership (check-fd), rulecheck, isocheck (required)
	./scripts/gofmt-clean.sh && $(GO) vet ./... && $(GO) vet -tags integration ./... && ./scripts/check-spdx.sh && python3 -I ./scripts/check-paths.py && GO="$(GO)" ./scripts/check-licenses.sh && golangci-lint run --config .golangci.yml && ./scripts/lint-untagged.sh && ./scripts/check-skiplists.sh && GO="$(GO)" ./scripts/check-exits.sh && GO="$(GO)" ./scripts/check-fd.sh && $(GO) run ./tools/rulecheck && $(GO) run ./tools/isocheck
# precommit is the merge gate: an inherited TEGO_PRECOMMIT_SINCE would make it the scoped check, so it is cleared.
precommit:   ## CI build-test's checks before a commit: gofmt, vets, both lints, spdx, skiplists, script self-tests, gated tests (.githooks); TEGO_PRECOMMIT_JOBS=1 runs them one at a time
	TEGO_PRECOMMIT_SINCE= GO="$(GO)" ./scripts/precommit.sh
# precommit-affected: BASE is a revision here (bench-gate's BASE is a checkout); main when unset.
precommit-affected: ## in-between check of what the change since BASE (a revision, default main) reaches (tools/affected); never a merge's gate
	TEGO_PRECOMMIT_SINCE="$(or $(BASE),main)" GO="$(GO)" ./scripts/precommit.sh
# ready: every check a branch owes before it is handed over, as one table (scripts/ready.sh has the list and the variables).
# BASE and FULL are passed only when set, so the script's own default base applies.
ready:       ## every check a branch owes before a merge, scoped to what BASE..HEAD reaches (FULL=1 for everything; HEAVY=<wrapper>; scripts/ready.sh)
	$(if $(BASE),BASE="$(BASE)") $(if $(FULL),FULL="$(FULL)") $(if $(HEAVY),HEAVY="$(HEAVY)") GO="$(GO)" ./scripts/ready.sh
regen:       ## regenerate every inventory, hash, count and golden that follows from the code (scripts/regen.sh; ARGS=--allow-dirty for an uncommitted change)
	GO="$(GO)" ./scripts/regen.sh $(ARGS)
regen-check: ## fail if scripts/regen.sh would change a file: the one check for every derived file
	GO="$(GO)" ./scripts/regen.sh --check
spdx:        ## SPDX header check
	./scripts/check-spdx.sh
licenses:    ## license texts and notices for the linked dependency versions
	GO="$(GO)" ./scripts/check-licenses.sh
release:     ## goreleaser snapshot
	goreleaser release --snapshot --clean
doctor:      ## run the built binary's doctor
	./bin/tego doctor
e2e-reason: ## the reason channel end to end with the real Claude Code and the model stub (test/e2e/reason-claude/run.sh; local, not in CI; exit 77 is a skip)
	./test/e2e/reason-claude/run.sh
execmatch-classes-long: ## the long sweep of the exec-rule comparison classes (test/execmatchdiff TestClass*), every command and option; about an hour, one process, run it on an idle box (EXECMATCH_SCRATCH=<dir>)
	EXECMATCH_SCRATCH=$${EXECMATCH_SCRATCH:?set EXECMATCH_SCRATCH to a scratch folder} test/execmatchdiff/long.sh --classes
overhead:    ## overhead benchmark (test/e2e/overhead); takes minutes, not part of `test`
	./test/e2e/kt3-overhead.sh
.PHONY: flaky flaky-test race vuln preset-freeze coverage install-test skipgate-test ready-test release-test harness-test bench-gate bench-gate-test budgets budgets-test deadcode-report-test
# race needs cgo, which every build of the binary itself turns off (see build): the detector's runtime is
# linked through it. The privileged suites are not raced here: they need root, which this target does not take.
race:        ## unit and unprivileged integration tests under the race detector (needs a C toolchain)
	CGO_ENABLED=1 ./scripts/in-user-manager.sh $(GO) test -count=1 -race -shuffle=on -p 4 ./...
	CGO_ENABLED=1 ./scripts/in-user-manager.sh $(GO) test -count=1 -race -shuffle=on -p 4 -tags integration ./...
vuln:        ## govulncheck: fails on a vulnerability the code can reach, lists the rest
	$(GO) run golang.org/x/vuln/cmd/govulncheck@v1.8.0 ./...
# VERSION is a tag name, which git lets hold $ ( ) ; and quotes. The recipe reads it as the shell variable make exports,
# so it is data: $(VERSION) here would paste it into the recipe's text, as code, in release.yml's job with the signing
# identity. A value set in the environment (VERSION="$TAG" make preset-freeze) also reaches the shell unexpanded by make.
preset-freeze: ## at a release cut (VERSION=vX.Y.Z): every preset revision is in pkg/spec/presets' released table with its sha256 (ADR 0068 D3)
	TEGO_RELEASE_VERSION="$$VERSION" $(GO) test -count=1 -run '^TestReleasedRevisionsAreFrozen$$' ./pkg/spec/presets
coverage:    ## merged coverage of the unit and unprivileged integration suites into bin/coverage (scripts/coverage.sh)
	GO="$(GO)" ./scripts/in-user-manager.sh ./scripts/coverage.sh -o bin/coverage
bench-gate:  ## CI's bench gate against BASE, a checkout of the base commit (needs benchstat; scripts/bench-gate.sh)
	GO="$(GO)" ./scripts/bench-gate.sh $(BASE)
bench-gate-test: ## scripts/bench-gate.sh's decision and runs, with stand-ins for go and benchstat
	./scripts/bench-gate_test.sh
budgets:     ## the absolute timing budgets as their specs write them (ADR 0048 C8, plan fill, flood, Borrow ratio, the 55k-line rules read); run on an idle machine
	GO="$(GO)" ./scripts/timing-budgets.sh
budgets-test: ## scripts/timing-budgets.sh's runs and decision, with a stand-in for go
	./scripts/timing-budgets_test.sh
deadcode-report-test: ## report collector orchestration with stand-ins, without downloading or running analysis
	./scripts/deadcode-report_test.sh
install-test: ## scripts/install.sh's verification paths against a release laid out on local disk
	./scripts/install_test.sh
flaky:       ## the tests of test/flaky-tests.txt N times alone and N times under busy loops (N=10, BURNERS=, PATTERN=): a table of passes (scripts/flaky.sh; never beside the gate)
	GO="$(GO)" ./scripts/flaky.sh $(if $(N),-n $(N)) $(if $(BURNERS),-b $(BURNERS)) $(if $(PATTERN),'$(PATTERN)')
flaky-test:  ## scripts/flaky.sh's table, counts and refusals, with a stand-in for go
	./scripts/flaky_test.sh
skipgate-test: ## scripts/skipgate.sh's allowlist and must-pass reading over canned go test -json streams
	./scripts/skipgate_test.sh
ready-test:  ## scripts/ready.sh's checks, scoping, table and exit statuses over stand-ins for go and the lint tools
	./scripts/ready_test.sh
release-test: ## scripts/release.sh push and tag refusals, check-control-pin.sh and check-release-tags.sh, in throwaway directories
	./scripts/release_test.sh
	./scripts/check-control-pin_test.sh
	./scripts/check-release-tags_test.sh
	./scripts/tree-files_test.sh
harness-test: ## the kill tests' and overhead harness's own shell tests, with stand-ins (no root or network)
	./scripts/check-spdx_test.sh
	./scripts/check-paths_test.sh
	./scripts/scrub-capture_test.sh
	./scripts/check-licenses_test.sh
	./scripts/fuzz-corpus_test.sh
	./scripts/fuzz-targets_test.sh
	./scripts/vet-platforms_test.sh
	./test/e2e/openssl30_test.sh
	./scripts/tag-twins_test.sh
	./test/e2e/lib_test.sh
	./test/e2e/kt4_test.sh
	./test/e2e/kt5_test.sh
	./test/e2e/kt2_pairs_test.sh
	./test/e2e/m0_demo_test.sh
	./test/e2e/overhead/kt3_test.sh
	./test/e2e/overhead/bench_test.sh
	./test/e2e/overhead/run_test.sh
	./test/e2e/pydeps_test.sh
