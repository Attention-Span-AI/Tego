#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""check.py SCENARIO REQUESTS.LOG LEDGER [--target TEXT]: reads what one Pi end-to-end run left (README.md) and
prints PASS or FAIL per check. REQUESTS.LOG is the model stub's log with --log-content (one JSON line per request);
LEDGER is the run's events.jsonl. Exit 0 when every check passed, 1 otherwise.

Scenarios:
  a  a write outside the workspace: the ledger has the refusal (write-outside-contract), a later request tells the
     model, naming the target, and no request tells it twice
  c  a `git push` (exec.deny): the same for exec-not-allowed
  x  a write into the workspace's .pi folder: the same for the built-in protected set (rule fs.deny_write[...])
  e  allowed writes and a read: no request after the first carries a refusal note, and the first lists nothing of the
     workspace (it may list Pi's own start-up lock, see INSTALLER_LOCK)
Every scenario: the run was provisioned for harness pi with its hook granted or admitted, every request the stub got
is a line the forwarder recorded (the model's only route was the forwarder), and the first request carries the run's
facts once.
"""
import argparse
import json
import sys

# The first words of every refusal note the hook prints (pkg/spec/reason render).
MARKER = "Tego, this run's access control, refused"
# The first words of the session-start text (pkg/spec/reason Instructions).
FACTS = "This run is governed by Tego"
# Pi installed by its own installer tries, at every start, to take a lock in its install folder for its update
# clean-up (~/.pi/agent/install/update.lock). No contract here grants that folder: the run records one refusal, Pi
# goes on, and the checks name it without counting it.
INSTALLER_LOCK = "/install/update.lock"

WANT = {
    "a": {"reason": "write-outside-contract"},
    "c": {"reason": "exec-not-allowed"},
    "x": {"rule": "fs.deny_write["},
}


def lines(path):
    out = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out


def tail_text(entry):
    """Everything the harness added since the model last spoke, as one string."""
    parts = []
    for b in entry.get("tail", []):
        parts.append(b.get("text") or b.get("content") or "")
    return "\n".join(parts)


class Report:
    def __init__(self):
        self.failed = 0

    def check(self, ok, what):
        print(("PASS  " if ok else "FAIL  ") + what)
        if not ok:
            self.failed += 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("scenario", choices=["a", "c", "x", "e"])
    ap.add_argument("requests")
    ap.add_argument("ledger")
    ap.add_argument("--target", default="", help="text the refused action's target holds (a path, a command word)")
    a = ap.parse_args()
    rep = Report()

    reqs = [r for r in lines(a.requests) if r.get("path", "").startswith("/v1/messages") and "turn" in r]
    events = lines(a.ledger)
    start = next((e for e in events if e.get("kind") == "run_start"), {})
    harness = start.get("harness") or {}
    hook = harness.get("hook") or {}
    rep.check(harness.get("name") == "pi" and harness.get("provisioned") is True,
              f"run_start: harness pi, provisioned (got {harness.get('name')!r}, {harness.get('provisioned')!r}, why {harness.get('why')!r})")
    rep.check(len(hook.get("argv", [])) >= 3 and hook["argv"][1:3] == ["hook", "pi"],
              f"run_start names the hook `tego hook pi` (argv {hook.get('argv')})")
    rep.check(any(f.endswith("/tego-pi.js") for f in harness.get("files", [])), "run_start lists the extension file tego-pi.js")

    forwarded = [e for e in events if e.get("kind") == "ssl_request" and e.get("source") == "forwarder"]
    rep.check(len(reqs) >= 2, f"the model stub answered {len(reqs)} requests (at least two: a tool call and what followed)")
    rep.check(len(forwarded) == len(reqs),
              f"every request the stub got is one the forwarder recorded ({len(forwarded)} ssl_request lines, {len(reqs)} requests)")
    first = tail_text(reqs[0]) if reqs else ""
    rep.check(FACTS in first, "the first request carries the run's facts (the session-start text)")
    rep.check(not any(FACTS in tail_text(r) for r in reqs[1:]), "no later request repeats the run's facts")

    refused = [e for e in events if e.get("kind") == "refused"]
    told = [r for r in reqs if MARKER in tail_text(r)]
    if a.scenario == "e":
        later = [r for r in reqs[1:] if MARKER in tail_text(r)]
        rep.check(not later, f"no request after the first carries a refusal note ({len(later)} do)")
        # The first request may list what was refused before the first prompt: with Pi's own installer that is its
        # start-up lock (README.md), never anything of the workspace.
        pending = first.split(MARKER, 1)[1] if MARKER in first else ""
        rep.check("/work/" not in pending and (pending == "" or INSTALLER_LOCK in pending),
                  "the first request lists no refusal but Pi's own start-up lock, if that")
        mine = [e for e in refused if "/work/" in str(e.get("target", ""))]
        rep.check(not mine, f"the ledger holds no refusal of the allowed write ({len(mine)})")
    else:
        want = WANT[a.scenario]
        match = [e for e in refused
                 if all(str(e.get(k, "")).startswith(v) for k, v in want.items()) and a.target in json.dumps(e)]
        rep.check(bool(match), f"the ledger has the refusal ({want}, target holding {a.target!r}): {len(match)} of {len(refused)} refused lines")
        naming = [r for r in told if a.target in tail_text(r)]
        rep.check(len(naming) >= 1, f"a request after the refusal tells the model, naming {a.target!r} ({len(naming)} requests)")
        rep.check(len(naming) <= 1, "no later request tells the same refusal again")
        if naming and match:
            note = tail_text(naming[0])
            rule = str(match[0].get("rule", ""))
            # The ledger's "unmatched" is no rule's name: the sentence says that no rule allows the write, and of a
            # program only that it is not allowed.
            said = {"a": "(no rule allows it)", "c": "is not allowed to run"}.get(a.scenario, rule) if rule == "unmatched" else rule
            rep.check(rule != "" and said in note, f"the note names the rule the ledger names ({rule})")
    # Everything refused besides the scenario's own action and Pi's start-up lock, for the reader: a refusal here is
    # one a rule set written for Pi might have been expected to allow.
    lock = [e for e in refused if str(e.get("target", "")).endswith(INSTALLER_LOCK)]
    if lock:
        print(f"NOTE  Pi's own installer's start-up lock was refused {len(lock)} time(s) ({lock[0].get('target')}): expected, see README.md")
    other = [e for e in refused if e not in lock and not (a.target and a.target in json.dumps(e))]
    for e in other[:20]:
        print(f"NOTE  other refusal: op={e.get('op')} target={e.get('target')} reason={e.get('reason')} rule={e.get('rule')}")
    print(f"NOTE  {len(refused)} refused lines in all, {len(other)} besides the scenario's own")
    return 1 if rep.failed else 0


if __name__ == "__main__":
    sys.exit(main())
