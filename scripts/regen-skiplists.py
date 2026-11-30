#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Remove the skip-list entries scripts/check-skiplists.sh calls stale, for scripts/regen.sh.

An entry is "<package> <test> [row=ROW] # <reason>" in test/unit-skips.txt, test/integration-skips.txt,
test/vm/root-skips.txt and test/vm/root-must-pass.txt. This removes an entry only when its package directory is gone,
no `func <Test>(` is in that package's _test.go files, or the same package and test are listed twice (the later
line goes). An entry's reason is a person's sentence: it is never edited, and a skip the lists do not name yet is
not added (that is a decision about a test). Usage: regen-skiplists.py ROOT. Prints one "REGEN:" line per removal.
"""
import glob
import os
import re
import sys

LISTS = ["test/unit-skips.txt", "test/integration-skips.txt", "test/vm/root-skips.txt", "test/vm/root-must-pass.txt"]


def module(root):
    with open(os.path.join(root, "go.mod")) as f:
        for line in f:
            if line.startswith("module "):
                return line.split()[1]
    raise SystemExit("regen-skiplists: no module line in go.mod")


def has_func(root, pkg, top):
    pattern = re.compile(r"^func " + re.escape(top) + r"\(", re.M)
    for path in glob.glob(os.path.join(root, pkg, "*_test.go")):
        with open(path, encoding="utf-8", errors="replace") as f:
            if pattern.search(f.read()):
                return True
    return False


def main(root):
    prefix = module(root) + "/"
    for name in LISTS:
        path = os.path.join(root, name)
        if not os.path.exists(path):
            continue
        with open(path) as f:
            lines = f.read().split("\n")
        seen = set()
        out = []
        for number, line in enumerate(lines, 1):
            if not line or line.startswith("#"):
                out.append(line)
                continue
            entry = re.split(r"\s#", line, maxsplit=1)[0]
            fields = entry.split()
            if len(fields) < 2:
                out.append(line)  # malformed: check-skiplists says so, and a person fixes it
                continue
            pkg, test = fields[0], fields[1]
            pkg = pkg[len(prefix):] if pkg.startswith(prefix) else pkg
            top = test.split("/")[0]
            why = None
            if (pkg, test) in seen:
                why = "listed twice"
            elif not os.path.isdir(os.path.join(root, pkg)):
                why = "no such package directory"
            elif re.fullmatch(r"Test[A-Za-z0-9_]*", top) and not has_func(root, pkg, top):
                why = "no func %s( in its package" % top
            if why:
                print("REGEN: %s:%d entry removed (%s): %s %s" % (name, number, why, pkg, test))
                continue
            seen.add((pkg, test))
            out.append(line)
        text = "\n".join(out)
        if text != "\n".join(lines):
            with open(path, "w") as f:
                f.write(text)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: regen-skiplists.py ROOT")
    main(sys.argv[1])
