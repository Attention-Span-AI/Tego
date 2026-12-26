# ADR 0170: Live ledger segments and a rebuildable history index

Status: **proposed 2026-11-24**; amended 2026-11-26 (the layout, below). The read path and the writer are built (the writer is off unless `record.segment_bytes` is set); the index is not. Record revision stays 41: nothing here adds a kind or a field.

## Context

One run is one `events.jsonl`, one hash chain, one lock (ADR 0004). A 24/7 agent either runs without a ceiling or ends at
`record.max_run_bytes` and restarts as a new run with new budgets and answers. `tego status`, `measure` and `drift` read the whole
file: `BenchmarkDerive` on this tree is linear (9,800 events 0.34 s, 137,200 events 6.4 s on a loaded box; OPERATIONS.md
has 24.7 s for 2.64 million events). The public v0.1.3 verifier reads only `events.jsonl`, and its `chain.log` is closed: any
line that is not `<run> <head>` makes the whole file `anchor-malformed`. So a design that writes segment lines into `chain.log`, as
an earlier sketch did, would turn every v0.1.3 verification red.

## Decision

1. **A segment boundary is a plain line boundary.** ~~`events.jsonl` stays segment 0. Later segments are
   `events.NNNNNN.jsonl` (six digits, 1 to 999999, consecutive).~~ Amended 2026-11-26, below: segment 0 is
   `events.000000.jsonl`, and a split run has no `events.jsonl`. The next segment's first line continues the chain: `seq` plus one,
   `prev` the last id. There is no marker line and no new kind. The concatenation of the segments is byte-identical to the file a
   never-rotating writer would write. `verify(run directory)` is defined as `verify(concatenation)` under the v0.1.3 rules and
   reason codes, plus the naming rules: a hole is `chain-broken` at the first line after it, a non-last segment without its
   final newline is `line-malformed`, a segment after `run_end` is `after-run-end`, empty segments contribute nothing.
2. **One read path.** `ledger.Segments` and `ledger.Stream` (a reader over the concatenation with global byte offsets) are the only
   way outside `internal/ledger` to read a ledger, so every offset a consumer holds keeps its meaning. A structure test forbids
   naming `EventsFile` elsewhere. Exports (`tego events`, the dashboard's download, the CI receipt's `run/events.jsonl`) stream the
   concatenation, which an unchanged v0.1.3 verifier verifies.
3. **The writer ships last and off.** It rotates before a line when the segment is at `RotateBytes` (128 MiB), fsyncs the old
   segment, creates the next with `O_EXCL`, then writes. A crash at any step leaves a consistent prefix: an empty trailing segment
   is reused, a torn first line is cut, a torn tail in a middle segment refuses the resume. A failed rotation is soft. Retiring the
   oldest segments of a live run needs a record revision and is not part of this decision.
4. **The index is a cache of carried folds**, one record per sealed segment (`fold(carried state, segment)`), kept in a user cache
   outside the ledger root, rebuilt from the ledger whenever missing or stale, versioned by the fold's code. It is used by `status`,
   `measure`, `drift` and the dashboard's historical tabs, which say so (`from_index`, a footer line, `--no-index`). `events --verify`,
   `receipt`, the Binder, the CI receipt and every decision never read it. Validation on use is size, inode, mtime, ctime, the last
   line's recomputed id and the boundary link: it does not prove a segment's interior, and says so.

## Consequences

- A rotated ended run read by a v0.1.3 tool is reported unverified (anchored head not the ledger head, measured on this tree), and
  `status` calls it `lost`; a rotated live run reads as a valid prefix. Hence the writer is opt-in first.
- `tego measure` is "recomputed from the ledger alone" today. An index-backed report weakens that for speed; the maintainers decide.
- Six slices, each green alone: read path, moved readers, spec and public tools, writer, index, faster resume. The first three change no
  run and no record.
- Rejected: marker kinds (a record minor and different bytes), chain.log lines (breaks v0.1.3), an index validated by hashing the
  prefix (sha256 runs near 154 MB/s here, about half the decode), an index inside the run directory (the ledger root is the
  integrity boundary and the control process cannot write there).
- C66 is not reproduced as worded: the dashboard's Signal is folded incrementally (`BenchmarkSignalLiveAppend` 0.58 ms for ten lines
  against 18.4 ms for a full pass of 100,000).

## Amendment 2026-11-26: a split run has no `events.jsonl`

**The layout.** A run that is split has the segments `events.000000.jsonl`, `events.000001.jsonl`, and so on, consecutive
from 000000, and no `events.jsonl`. Whether a run is split is decided when its Writer opens, before `run_start`, and
never changes; a run that is not split keeps `events.jsonl` exactly as before. `events.jsonl` beside any segment is
`ledger-replaced`. There is still no manifest or index file in the run directory: the order is the names, and the chain
carries everything else. Everything else in the Decision stands: a boundary is a line boundary, the first line of a
segment continues the chain, there is no new line, kind, field, record revision or reason code, and the writer ships last
and off.

**Why.** With `events.jsonl` as segment 0, a build that predates segments reads a split run that has ended as a run that
was lost: it reads segment 0's tail, finds no `run_end` and a free lock. Its `tego gc` sweeps every lost run whatever its
age: it opens a Writer, which resumes by walking `events.jsonl` (segment 0 here) and accepts it, and `Close` then appends a
`gap` and a `run_end` there. Those lines carry the `seq` and `prev` that segment 1's first line already carries, so the
chain forks, and the sweep adds a second `<run> <head>` line to `chain.log`, which a verifier reads as two heads for
one run (`anchor-malformed`). A split run that is still live reads to such a build as a valid prefix. Both break the rule
that an older reader fails clearly and never misreads. With no `events.jsonl`, an older build finds no record to read, and
nothing in it can be mistaken for the whole of one or written into. That was shown with the old binaries
on a split run (below).

**Built so far.** The read path: `ledger.Segments`, `ledger.Stream`, the reader, the verifier, the state probe, the
backward reader and the follower read both layouts, and the pure chain check (`chaincheck`) checks the naming rules
([`spec/record/v1/CHAIN.md`](../../spec/record/v1/CHAIN.md) §1a; shared vectors 134 to 156). The writer (stage b),
off unless the machine config sets `record.segment_bytes` (at least 64 KiB): `ledger.WithSegmentBytes` decides when
the Writer opens whether a run with no record yet is split, and a directory that holds `events.jsonl` stays one file
and one that holds segments stays split. Before a line, once the segment holds the size, the Writer fsyncs the blobs and
the segment, creates the next with `O_EXCL`, fsyncs the directory, then writes the line there; the segments joined are
byte-identical to the file a never-rotating Writer writes (a test over random sizes and line lengths holds it). A
failed rotation is soft and is told in tego's own log, not in the record: the line is written in the segment the run
has, and the next try waits for the segment to grow by an eighth of the size. The record has no line for it because the
only candidate is a new gap reason, which is a new reason code; the file is simply longer than the size. A resumed run
cuts a torn tail in the last segment only and reuses an empty last segment; a torn tail in a segment that another
follows is refused (`ErrUnverified`), as are `events.jsonl` beside a segment and a hole in the numbers
(`ErrSplitRecord`), so `tego gc` sweeps
a lost split run into its last segment and still never writes into a mixed one. `record.max_run_bytes` counts the
whole record. What is left: the index (decision 4) and a faster
resume.

**Shown with the old binaries (2026-12-18).** The published v0.2.0-rc.7 and v0.1.3 binaries, downloaded in an Ubuntu 25.10
guest with their checksums checked, were run on two run folders this Writer split (six segments each; one ended, one
live with its lock held, and the live one again once the lock was free, which is a lost run): `events --verify`,
`events`, `status`, `receipt` and `gc`. Every file of the run folders and the anchor file was hashed before and after:
the only change is `gc`'s own `.gc-stamp` at the ledger root, and `chain.log` still has its one line. v0.2.0-rc.7 reads
the folders as one record (the ended one verifies and is anchored; the live one verifies as not ended; the lost one is
shown as lost). v0.1.3 finds no record: `events` and `receipt` exit 125 "no run record", `events --verify` of the ended
run says its `events.jsonl` does not exist; its `status` says "never started" for the ended and the lost run and "running"
with no events for the live one, which is a wrong answer, not a clear failure, and why the setting stays off by default.
Both builds' `gc` scanned the runs and ended none of them.
