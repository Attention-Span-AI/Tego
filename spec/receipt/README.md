<!-- SPDX-License-Identifier: AGPL-3.0-only -->

# The run receipt and its binding

`receipt-v1.schema.json` is the JSON `tego receipt --json` prints (`receipt_v` 1); `check-v1.schema.json` is the result
of `tego receipt --check`. Types: `pkg/spec/receipt`. A receipt that carries a `binding` ties itself to the record it was
computed from, so a copy of the receipt can be checked against a copy of the record on any machine. The binding binds;
it vouches for nothing (its `limits` say what it rests on).

## Binding versions

| `binding.v` | Written for | What `binding.chain` binds |
|---|---|---|
| 1 | a record kept in one file, by the first builds that bound receipts; no receipt checksum | `bytes` and `sha256` of `events.jsonl` |
| 2 | a record kept in one file | the same, with `binding.receipt_sha256`, `contract_hash`, `capabilities`, `binary_sha256` |
| 3 | a record kept in one file, with a machine baseline | version 2 and the baseline's hashes |
| 4 | **a record split into segment files** (`spec/record/v1/CHAIN.md` section 1a) | `bytes` and `sha256` of the segment files **joined in index order**, and `segments`, how many files that was |

A receipt is written in the version of the layout its record has: a record kept in one file, which is every record today,
is bound by 2 or 3 exactly as it always was; only a split record gets 4. A split record's version 4 carries version 3's baseline fields (`effective_hash`, `baseline_sha256`, `baseline_evidence_sha256`) exactly
when the receipt has a `baseline`, and none otherwise.

**Binding 4.** For the files `events.000000.jsonl` ... `events.00000N.jsonl` of a run directory, `chain.bytes` is the size
of their bytes joined and `chain.sha256` is what `cat events.000000.jsonl ... events.00000N.jsonl | sha256sum` prints:
the bytes and hash the same lines would have in one file. `chain.segments` is N+1, an empty file counted, and is present
in version 4 only; it is a count from 1 to 1,000,000. The checker holds the layout and the version to each other: version 4
over a record kept in one file, or version 2 or 3 over a split record, fails the `bytes` check, and so does a count that
is not the number of files the record holds. `run`, `lines`, `head`, `ended`, `torn_bytes` and `newer_lines` are the
joined record's, as for one file.

**A reader that does not read a version** answers `cannot-check` (exit 125) with the version and the versions it reads:
never a match. A tego that reads bindings 1 to 3 gives that answer to binding 4.

**The signed CI bundle** (`spec/ci-receipt/v1`) takes bindings 2 and 3 only. A split record's bundle holds the joined
record as the one file `run/events.jsonl` and the receipt of that file, which is binding 2 or 3.

## What `refusals.total` counts

One refused action, once. A refused line that mirrors a refused action line before it (the supervisor writes both) is that
action again, and a program search is one refusal, not one per folder: a refused `exec` line is folded into the same process's
earlier refused `exec` line when both have the same rule and reason, the same program name (the last component of the path),
the same `argv[0]` as the search's first try, which holds no `/` equal to the path (a start by path is no search), and the same
arguments after it, at a path (cleaned as text, no link followed) the search has not tried, no more than 5 seconds after the
search's previous try, with no other line of that process between them (a mirror of a refused start is not another line). The
record keeps every line. `refusals.folded` is how many lines were folded, absent for none; the first line's entry in
`refusals.list` carries `tried`, how many places the search tried, and its `target` is the first place. A receipt made by a build
before this counted every refused `exec` line, so a run that searched a `PATH` has a lower `total` now; no field of the receipt
changed meaning otherwise, `receipt_v` stays 1, a validator pinned to the schema published before this revision (which refuses
unknown members) rejects a receipt that carries `tried` or `folded`, while Tego's own check accepts old and new receipts alike,
and a receipt's numbers are compared by `tego receipt --check` only for the build that made it, so a receipt made earlier checks
as before.

## The file lists

Each list under `files` holds at most 1,000 paths, and `files.truncated` says that one stopped there: a count taken from a
full list is then a floor, and the receipt's text says "at least". A save made in one step (a temporary file the run created
itself, `X.<suffix>`, renamed to `X`) is listed as one write of `X`: its temporary name takes no place in a list.

## Which gaps `--require-ended` counts

`coverage.complete` is false for anything the receipt cannot vouch for. `--check --require-ended` asks something narrower:
did the run end, and is its record whole. Every gap of `coverage.gaps` fails it, with its field, code and words in the
`coverage` check, but these:

- a gap of class `declared-tier-limit`: the protection level's own limit, the same for every run at it;
- code `truncated`: a list of the receipt stops at its cap, and the record holds every line;
- `capture-off`, `model-time-unseen` and `capture-gap` when the record says that the contract declares no `models:` (a
  capture gap line with why `no-models`) and holds no other capture gap line. A run of a contract that sets
  `capture: off` writes no such line, so its token count still counts as unknown.

Everything else counts: lost or uncertain actions, rules the kernel skipped, a record mode that keeps refusals only,
unmetered or unpriced model responses, dropped messages, unpaired asks and a run with no `run_end`. When only the gaps
above are there, the result is `match` and the exit status 0, while `coverage_complete` and `complete` stay false, as
they read the receipt's own field.

## Vectors

`vectors/binding-v4.json` holds four split run directories (their files are those of chain vectors 134, 135, 137 and 138)
and the chain a receipt of each binds. The expectations are written by hand: `bytes` and `sha256` are what `wc -c` and
`sha256sum` print for the files joined (the same for all four, as the same lines split four ways), `head` is the id on the
last line, and `segments` counts the files, the empty ones too (2, 3, 3 and 3). `TestBindingV4Vectors`
(`internal/check/receipt`) holds the receipt's builder and checker to them, and holds the same bytes kept in one file to
binding 2 with the same `bytes` and `sha256`.
