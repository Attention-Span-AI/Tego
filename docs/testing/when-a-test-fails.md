# When a test fails: what is kept, and where

> This edition has no kernel programs and none of the guests that test the root tiers (`test/vm`, except one file a workflow
> uses). What this page says of them, and of builds with `-tags tegobpf`, describes releases up to v0.2.0-rc.7 and builds made after it.

A test that fails once in fifty runs is explained only if its output was kept the one time. Every place that runs
`go test` now keeps it: the whole output of each failed test, the names of the tests a killed or timed-out test
binary was running, the seconds of every test, and the stream the files were read from. `tools/testcap` reads
`go test -json` and writes them; the scripts below call it. It decides nothing: the exit status of the step is `go
test`'s and the skip gate's, and the text a step prints is the text it printed before.

| Where the tests run | What is kept, and where |
|---|---|
| The gate's unit and integration steps (`make test`, `make integration`, `scripts/precommit.sh`; `scripts/gated-test.sh`) | `bin/test-capture/<list>/<stamp>-<pid>/` after a failed step, `bin/test-capture/<list>/latest/` after a passed one. `<list>` is `unit-skips` or `integration-skips`. `TEGO_TEST_CAPTURE` names another folder. A failed step's last line on standard error says the folder (and, for a stream that was cut off, the tool says so on a line before it). |
| The browser tests (`scripts/chrome-tests.sh`) | The same, under `chrome`. The script does not turn the browser tests' pictures on: when you set `TEGO_CHROME_SHOTS` to a folder before the run, a failed run's folder gets a copy of it as `shots/`. |
| `make flaky` (`scripts/flaky.sh`) | `<work>/logs/capture/`: one `timing.tsv` for every run (the first column names the run, `TestName.alone.3`), and `failures/<run>.<package>/` for each failed run. Each run's own output is still `<work>/logs/<test>.<series>.<n>.out`. |
| The root suites (`test/vm/root-suites.sh`, on a guest or as root on a runner) | `<VM_OUT>/logs/<suite>.capture/`, beside the suite's `.console` and `.json`. CI uploads `logs/` with the shard. |
| CI's unit and integration jobs | The artifact `build-test-json-unit` or `build-test-json-integration`, when the job failed: the stream, and `unit-capture/` or `integration-capture/` beside it. |

A failed run's folder holds:

- `failures/INDEX.txt`: one line per file, tab separated: the result (`fail` or `unfinished`), the package, the test (`-`
  for the package), the file.
- `failures/<package>/<Test>.txt`: the test's whole output as `go test -json` carried it, `=== RUN` lines and the
  output of its subtests included; a failed subtest has a file of its own. A name with a character a file name cannot
  hold gets a short hash. A test that ran more than once in a stream (`-count`) has one file per run, `Test.txt`,
  `Test.2.txt`, each with its own run's output. The first lines start with `testcap:` and say the package, the test, the result and the
  seconds.
- `failures/<package>/_package.txt`: written only where no failed test explains the failure: a build failure (with the
  compiler's output), a test binary that timed out or ended with tests running (named, with the dump of goroutines),
  a package cut off by a killed run, or a package that failed with no failed test. It holds everything the package
  printed.
- `timing.tsv`: one row for each test and each package: package, test (`-` for the package), result, seconds.
  A test that never ended has no seconds (`-`), and is not ranked.
- `slowest.txt`: the ten slowest tests and packages.
- `stream.json.gz` (gate and browser steps): the whole `go test -json` stream.

A passed step keeps only `timing.tsv` and `slowest.txt`, in `latest/`, replaced by the next pass. A failed step's
folder is kept until twenty newer ones exist (`TEGO_TEST_CAPTURE_KEEP`); the wrapper removes only the older run folders
of its own step. The tool is given two minutes (`TEGO_TESTCAP_TIMEOUT`); past that the step says "nothing kept, the
tool ran out of time" and a failed run keeps its stream alone.

## Every test passed, and the step failed: a folder left behind

The gate's unit and integration steps and the browser tests run with a `TMPDIR` of their own. When every test passed
and something is still in it, the step fails and names it: "the tests passed and left this in their temporary folder".
The name is the prefix the test gave (`os.MkdirTemp("", "tego-actor-")`), so search for it. The usual causes are a folder
made once for all tests that nothing removes, a copy of the test binary that ends in `os.Exit` or is killed, and a
Chrome that was killed. Give the folder to the test (`t.TempDir`, `t.Cleanup`), or make it inside the one `TestMain`
removes. Folders named `tego-kept-<pid>-` do not count: a test binary cannot remove its own as it ends, and the next one does. A
failed step is not checked for this.

## Reading one

```sh
cat bin/test-capture/unit-skips/*/failures/INDEX.txt     # which tests failed, and the file of each
sort -t$'\t' -k4 -n -r bin/test-capture/unit-skips/latest/timing.tsv | head   # the slowest tests of the last pass
```

## What it cannot tell you

- The root suites and `make flaky` convert the console text after the run (`go tool test2json` has no clock then), so
  a test's seconds are the ones it printed, to the hundredth, and a package's seconds are unknown.
- A stream cut off in the middle (a run killed outright) leaves the package it was in marked `unfinished`; the files of
  the packages before it were already written.
- Output that was not UTF-8 reaches the stream as U+FFFD; nothing here can bring the bytes back.
- A flaky test still needs its cause found: this keeps what the next failure needs, it explains nothing by itself.

## A failure that is the machine's `PATH`

The integration tests that start `git` inside a run (the exec-rule tests in `internal/runtime`: `execmiss_integration_test.go`,
`execrules_integration_test.go`, `execrules_loader_integration_test.go` and `livewords_integration_test.go`) expect the first
`git` on `PATH` to be the real program. A wrapper script found first (one in `~/.local/bin`, for example) makes several of
them fail with exec errors far from the cause, so the runtime integration binary stops before its first test and names the
folder (`testutil.GitOnPathError`). Run the integration tests with a `PATH` that does not hold that folder.
