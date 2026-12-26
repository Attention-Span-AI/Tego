#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""tag-twins.py: which packages a run under a build tag still has to run, and which it would only repeat.

    scripts/tag-twins.py TAG PATTERN...

`go test -tags integration` over every package runs, in each package, the tests the untagged run already ran: the
tag adds files to some packages and changes none in most. Where the tag changes nothing at all, the tagged test
binary is the untagged one byte for byte, and running it again proves nothing the first run did not (it draws one
more shuffle order and one more clock-chosen quarter of the tests that sample, see below). The raced job in
.github/workflows/ci.yml asks this script which of its packages are such twins and runs the tagged step only for
the others, and scripts/coverage.sh --skip-twins leaves them out of its integration run.

A package P is a twin of its untagged self when, with TAG and without it, `go list -deps -test -json` gives the
same description (every field but the build cache's staleness) of P, of its internal and external test packages,
of the test main P.test, and of every package P.test depends on, the standard library included. That includes
the dependencies: a package whose own files are the same but which imports one the tag changes is not a twin.
Any difference, a package missing from either listing, or a package without test files is not a twin: when in
doubt the package stays in the run.

A twin whose tests sample by the clock-chosen -shuffle seed (testutil.ShuffleOffset: every fourth case of a slow
test per run) loses a second sample when it is not run again, so those tests are run again, and only those. A twin
that calls ShuffleOffset from anywhere but a Test function is not a twin: which tests it reaches cannot be told.

Standard output, one line each, for every package PATTERN names:
    run PKG             not a twin, or has no tests: run it with the tag
    twin PKG            a twin: the untagged run covers it
    rerun PKG<TAB>RE    a twin with sampling tests: run it again, -run '^(RE)$', with or without the tag
Exit 0 when listed; 1 when go list fails or a package listed is not one this script understands (a failed check
must not read as "nothing to run"), 2 on a usage error.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

# The build cache's opinion of a package, which differs between two listings of the same code.
NOISE = {"Stale", "StaleReason"}
# What only a package's own tests carry: a dependent never compiles them, so a dependency whose test files differ
# between the two listings is the same package to everything that imports it.
TESTKEYS = {"TestGoFiles", "XTestGoFiles", "TestImports", "XTestImports", "TestEmbedFiles", "XTestEmbedFiles",
            "TestEmbedPatterns", "XTestEmbedPatterns"}
SAMPLER = re.compile(r"\bShuffleOffset\(")
FUNC = re.compile(r"^func\s+(?:\([^)]*\)\s*)?(\w+)")
TESTFUNC = re.compile(r"^Test[A-Z0-9_]\w*$|^Test$")


class Entry:
    __slots__ = ("fp", "libfp", "deps", "match", "dir", "files")

    def __init__(self, fp: str, libfp: str, deps: List[str], match: List[str], dir_: str, files: List[str]) -> None:
        self.fp, self.libfp, self.deps, self.match, self.dir, self.files = fp, libfp, deps, match, dir_, files


def listing(go: str, tags: str, patterns: Sequence[str]) -> Dict[str, Entry]:
    cmd = [go, "list", "-deps", "-test", "-json"]
    if tags:
        cmd.append("-tags=" + tags)
    cmd += list(patterns)
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr)
        raise SystemExit(f"tag-twins: {' '.join(cmd)} failed ({proc.returncode})")
    out: Dict[str, Entry] = {}
    dec = json.JSONDecoder()
    text, i = proc.stdout, 0
    while True:
        while i < len(text) and text[i].isspace():
            i += 1
        if i >= len(text):
            break
        obj, i = dec.raw_decode(text, i)
        key = obj["ImportPath"]
        kept = {k: v for k, v in obj.items() if k not in NOISE}
        fp = hashlib.sha256(json.dumps(kept, sort_keys=True).encode()).hexdigest()
        lib = {k: v for k, v in kept.items() if k not in TESTKEYS}
        if "IgnoredGoFiles" in lib:  # the tag moves test files out of this list and into the test lists
            lib["IgnoredGoFiles"] = [f for f in lib["IgnoredGoFiles"] if not f.endswith("_test.go")]
        libfp = hashlib.sha256(json.dumps(lib, sort_keys=True).encode()).hexdigest()
        files = list(obj.get("TestGoFiles") or []) + list(obj.get("XTestGoFiles") or [])
        out[key] = Entry(fp, libfp, list(obj.get("Deps") or []), list(obj.get("Match") or []), obj.get("Dir", ""), files)
    return out


def closure(plain: Dict[str, Entry], pkg: str) -> Optional[Tuple[List[str], List[str]]]:
    """What must agree for pkg to be a twin: its own test-built packages in full, and everything the test main
    depends on as a library. None when pkg has no test main."""
    main = plain.get(pkg + ".test")
    if main is None:
        return None
    tag = f" [{pkg}.test]"
    own = [pkg, pkg + ".test", pkg + tag, pkg + "_test" + tag]
    libs = set(main.deps)
    if pkg in plain:
        libs.update(plain[pkg].deps)
    return own, sorted(libs - set(own))


def agree(plain: Dict[str, Entry], tagged: Dict[str, Entry], name: str, full: bool) -> bool:
    a, b = plain.get(name), tagged.get(name)
    if a is None or b is None:
        return a is None and b is None  # absent from both: the package has no external test package, say
    return a.fp == b.fp if full else a.libfp == b.libfp


def samplers(plain: Dict[str, Entry], pkg: str) -> Optional[List[str]]:
    """The Test functions of pkg that call ShuffleOffset; None when a call sits outside a Test function."""
    entry = plain[pkg]
    found: List[str] = []
    for name in entry.files:
        path = Path(entry.dir) / name
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError):
            return None
        current = ""
        for line in lines:
            m = FUNC.match(line)
            if m:
                current = m.group(1)
            if SAMPLER.search(line) and not line.lstrip().startswith("//"):
                if not TESTFUNC.match(current):
                    return None
                if current not in found:
                    found.append(current)
    return found


def classify(plain: Dict[str, Entry], tagged: Dict[str, Entry]) -> List[Tuple[str, str, str]]:
    rows: List[Tuple[str, str, str]] = []
    for pkg in sorted(k for k, e in plain.items() if e.match and " " not in k and not k.endswith(".test")):
        parts = closure(plain, pkg)
        if parts is None:
            rows.append(("run", pkg, ""))
            continue
        own, libs = parts
        if not (all(agree(plain, tagged, n, True) for n in own) and all(agree(plain, tagged, n, False) for n in libs)):
            rows.append(("run", pkg, ""))
            continue
        regex = samplers(plain, pkg)
        if regex is None:
            rows.append(("run", pkg, ""))
        elif regex:
            rows.append(("twin", pkg, ""))
            rows.append(("rerun", pkg, "|".join(regex)))
        else:
            rows.append(("twin", pkg, ""))
    return rows


def main(argv: Sequence[str]) -> int:
    if len(argv) < 3:
        sys.stderr.write(__doc__.split("\n\n", 1)[0] + "\n")
        return 2
    go = os.environ.get("GO", "go")
    tag, patterns = argv[1], argv[2:]
    plain = listing(go, "", patterns)
    tagged = listing(go, tag, patterns)
    rows = classify(plain, tagged)
    if not rows:
        sys.stderr.write("tag-twins: the patterns name no package\n")
        return 1
    for kind, pkg, rest in rows:
        print(f"{kind} {pkg}" + (f"\t{rest}" if kind == "rerun" else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
