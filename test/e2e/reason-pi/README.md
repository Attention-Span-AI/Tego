# The Pi adapter, end to end

`run.sh` runs the real Pi (the terminal agent `pi`, in print mode) under `tego run` at tier landlock, with a stand-in model behind
Tego's forwarder, and checks what the model was sent. It needs no account and reaches no outside host: the key is a
dummy and the model is `test/workloads/model-stub/server.py` on this machine.

It is the proof of the two things the Pi adapter does ([ADR 0181](../../../docs/adr/0181-pi-is-a-provisioned-harness.md)):

- **The model is told why.** After a refused action the next request to the model carries Tego's note, with the
  target and the rule the record names, once (scenarios `a`, `c`, `x`); an allowed action adds no note (`e`).
- **Model calls take the forwarder.** Pi reads no base-URL variable. The contract names no Anthropic address, so a
  request that did not go through the listener the extension points Pi at would be refused and the scenario would
  fail; `check.py` also holds the stub's request count to the record's `ssl_request source=forwarder` lines.

Scenario `x` is the built-in protected set: a write into the workspace's `.pi/` folder, where Pi would load an
extension from at its next start, is refused although the whole workspace is writable. Scenario `n` starts Pi with
no sign-in and holds that the run refused nothing on Pi's way to saying so.

One refusal is expected in every run when Pi was installed by its own installer: at each start Pi tries to take a lock
in its install folder, `~/.pi/agent/install/update.lock`, for its update clean-up. No contract here grants a write
into the folder Pi itself is installed in, so the run records one `mkdir-outside-contract`, Pi goes on, and the first
request's start text lists it. The checks name that line and do not count it. An npm install of Pi has no such folder.
Scenario n also leaves out a name lookup through the system's cache daemon (`unix:/var/run/nscd/socket`): it stays
refused by decision and the lookup falls back to the files (ADR 0174 D13). On NixOS Pi's start makes two of them.

## Running it

It runs where a real `pi` is installed. On a development machine build Tego with the test hooks so that the runs'
anchor and own log stay under the script's folder:

    go build -tags tegotesthooks -o /tmp/tego-e2e ./cmd/tego
    TEGO_BIN=/tmp/tego-e2e test/e2e/reason-pi/run.sh

With a product build the script refuses to start unless `PI_E2E_REAL_HOME=1` says the machine is a throwaway (a
guest). Over SSH a tier-landlock run needs a cgroup scope of the user's own manager:
`RUNNER="systemd-run --user --scope --quiet --"`.

Exit 0 when every check passed, 1 on a `FAIL`, 77 when no `pi` is installed. The suites do not run it: it needs the
real program, which changes on its own schedule. What was run, on which Pi version and where, is in
`docs/user/pi.md`.
