#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""List the golden-file updates scripts/regen.sh runs, one line per Go package.

A golden is rewritten by a test run with an update flag (flag.Bool("update...")) or an environment variable
(TEGO_UPDATE_...). This finds them in the tree's _test.go files, so the list is never kept by hand:

  DIR <TAB> go test flags <TAB> environment assignments <TAB> -run pattern

("-" stands for an empty column.)

Left out, because regen must not rewrite them: an update whose flag usage text (or whose environment line's
comment) starts with or contains "pinned" (a golden that holds bytes to what an earlier build wrote: a person
decides to move it), the flags regen.sh runs as steps of their own (named on the command line), and tests behind a
build tag other than the default build's: those are printed as "SKIPPED <TAB> file <TAB> why" instead.

With --flag NAME it lists instead the tests whose function body reads that flag (a step of regen.sh's own), as the
same lines. Pinned updates found are printed as "PINNED <TAB> -flag <TAB> dir" in the default listing.

Usage: regen-goldens.py ROOT [DEDICATED_FLAG ...] | regen-goldens.py ROOT --flag NAME
"""
import os
import re
import subprocess
import sys

FLAG = re.compile(r'(\w+)\s*:?=\s*flag\.Bool\(\s*"(update[a-z0-9-]*)"\s*,\s*false\s*,\s*"([^"]*)"')
ENV = re.compile(r'os\.Getenv\("(TEGO_UPDATE_[A-Z_]+)"\)[^\n]*')
TEST = re.compile(r"^func (Test(?!Main\b)\w+)\(", re.M)
DEFAULT_TAGS = {"linux", "amd64", "unix", "gc", "cgo_off"}


def build_ok(text):
    """True when the file's //go:build line holds in the default build (no extra tags, linux/amd64)."""
    for line in text.split("\n", 30):
        if line.startswith("//go:build "):
            expr = line[len("//go:build "):]
            py = re.sub(r"[A-Za-z_][A-Za-z0-9_.]*", lambda m: str(m.group(0) in DEFAULT_TAGS), expr)
            py = py.replace("&&", " and ").replace("||", " or ").replace("!", " not ")
            try:
                return bool(eval(py, {"__builtins__": {}}, {"True": True, "False": False}))  # noqa: S307
            except Exception:
                return False
        if line.startswith("package "):
            break
    return True


def test_bodies(text):
    """(name, body) for each top-level test function: its text up to the closing brace at column 0."""
    for m in re.finditer(r"^func (Test\w+)\(.*?^}\n", text, re.M | re.S):
        yield m.group(1), m.group(0)


def one_flag(root, name):
    out = subprocess.check_output(["git", "-C", root, "ls-files", "-z", "-c", "-o", "--exclude-standard", "--", "*_test.go"])
    for rel in sorted(p for p in out.decode().split("\0") if p):
        with open(os.path.join(root, rel), encoding="utf-8", errors="replace") as f:
            text = f.read()
        defs = [v for v, n, _ in FLAG.findall(text) if n == name]
        if not defs or not build_ok(text):
            continue
        # the variable may be declared in another file of the package: read the uses in the package's files
        tests = sorted(t for t, body in test_bodies(text) if any(re.search(r"\*" + re.escape(v) + r"\b", body) for v in defs))
        if tests:
            print("%s\t-%s\t-\t^(%s)$" % (os.path.dirname(rel) or ".", name, "|".join(tests)))


def main(root, dedicated):
    out = subprocess.check_output(["git", "-C", root, "ls-files", "-z", "-c", "-o", "--exclude-standard", "--", "*_test.go"])
    files = [p for p in out.decode().split("\0") if p]
    by_pkg = {}
    for rel in files:
        with open(os.path.join(root, rel), encoding="utf-8", errors="replace") as f:
            by_pkg.setdefault(os.path.dirname(rel) or ".", {})[rel] = f.read()
    for pkg in sorted(by_pkg):
        flags, envs, tests, skipped = [], [], set(), []
        defs = {}
        for rel, text in by_pkg[pkg].items():
            for var, name, usage in FLAG.findall(text):
                defs[var] = (name, usage, rel)
        for rel, text in sorted(by_pkg[pkg].items()):
            uses = [v for v in defs if re.search(r"\*" + re.escape(v) + r"\b", text)]
            used_flags = [defs[v][0] for v in uses if defs[v][0] not in dedicated and "pinned" not in defs[v][1]]
            used_envs = [m.group(1) for m in ENV.finditer(text) if "pinned" not in m.group(0)]
            if not used_flags and not used_envs:
                continue
            if not build_ok(text):
                skipped.append((rel, "needs a build tag the default build lacks"))
                continue
            flags += [f for f in used_flags if f not in flags]
            envs += [e for e in used_envs if e not in envs]
            tests.update(TEST.findall(text))
        for var, (name, usage, rel) in sorted(defs.items()):
            if "pinned" in usage and name not in dedicated:
                print("PINNED\t-%s\t%s" % (name, pkg))
        for rel, why in skipped:
            print("SKIPPED\t%s\t%s" % (rel, why))
        if tests:
            print("%s\t%s\t%s\t^(%s)$" % (pkg, " ".join("-" + f for f in flags) or "-", " ".join(e + "=1" for e in envs) or "-", "|".join(sorted(tests))))


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit("usage: regen-goldens.py ROOT [DEDICATED_FLAG ...] | regen-goldens.py ROOT --flag NAME")
    if len(sys.argv) == 4 and sys.argv[2] == "--flag":
        one_flag(sys.argv[1], sys.argv[3])
    else:
        main(sys.argv[1], set(sys.argv[2:]))
