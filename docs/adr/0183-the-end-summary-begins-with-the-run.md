# ADR 0183: the end summary's pass over the record begins with the run

Status: **accepted 2026-12-23**; built. Amends ADR 0159 decision 1 (when the kept receipt's pass runs). No record field, no
receipt field and no word of the summary changes.

## Context

When a run ends, `tego run` and `tego watch` read its whole record once: the receipt, its binding and the chain check
ride one pass, and the closing line waits for it. The wait grows with the record. A record of 300,000 lines (161 MiB, a
script that calls a refused program 100,000 times) took 5.6 s on an idle guest and 15 to 26 s on a loaded one, and a
24/7 agent's record of millions of lines could not be read inside the 60 s ceiling on a busy machine: the run then
ended with "summary not available" and "chain not checked" over a whole record. A longer limit only moves the point
where that happens, and holds the exit longer.

The pass itself was measured first. It decoded each line three times and checked it twice (the chain check, the
binding and the view, each for itself), and a third of a decode was the sort of its keys. With one decode and one check
a line, the 300,000 lines cost 22 s of processor time under a profiler where they had cost 54, and 4.2 s of waiting
where it had been 15.7 (the least of three runs each, on a loaded development machine). That was taken first, and is not
enough by itself: the wait is still proportional to the record, and still 11 to 19 s when the machine is busier.

## Decision

1. **The same pass, begun with the run.** Once `run_start` is on disk and before the agent is released, the launcher
   starts the summary's pass on a goroutine. The scan, the chain check, the binding and the receipt builder are the
   ones a pass at the end uses; only where the bytes come from differs (`ledger.EarlyPass`): at the end of the file it
   looks again once a second, until the launcher says the writer is done. When the run ends, only what was written since
   is left to read.
2. **What was read early proves nothing about the file later.** The pass keeps a digest of the bytes it read. At the
   end the launcher opens the record anew by its name and reads it raw, whole, into a second digest. Only when the two
   are equal, over as many files in the same layout, does the early result stand, and "chain verified" with it. Any
   other outcome (a byte changed, a file cut, swapped, removed or added, a pass that failed, panicked or did not finish
   in time) runs the pass over the record as it is now, as before this ADR, inside the same time limit. So the summary
   says "chain verified" for the bytes on disk at the end, whoever changed them and when: a pass over those bytes, by
   the same code, gave that verdict.
3. **The writer never waits.** The pass opens its own read-only descriptors and shares no lock with the Writer. A pass
   that is slow, stopped or behind costs the recorder and the refusals nothing. It gives the processor up before each
   buffer it reads, so on a machine with one processor a held call waits for one buffer of lines at most.
4. **The limit stays.** 5 s and 200 ms a MiB, 60 s at most, for the whole of it: waiting for the pass, the raw read,
   and the full pass when it is needed. A chain check that finished is said even when the time ran out meanwhile.
5. **A fault ends the pass, not the run.** The goroutine recovers from a panic; the pass at the end then meets and
   reports the same fault.

## What it costs

- **Processor time: moved, not added.** The pass happens once either way, during the run instead of after it. What is
  added is one SHA-256 of the record during the run and one at the end. Writing 300,000 lines and summing them up cost 41
  microseconds a line with the early pass and 46 without (the least of three runs each: the difference is noise).
- **Memory for the length of the run**: the builder's state, about 0.8 MiB for the 300,000 lines, and a 64 KiB buffer. The
  builder held as much at the end before.
- **At the start of every run**: the SHA-256 of tego's own executable, which the kept receipt carries, is computed beside the
  agent's first moments (about 0.4 s of one processor on the loaded development machine). It was computed after the
  agent's exit before, out of the summary's 5 s.
- **Descriptors**: one more on the record (a split record also keeps up to the Stream's own small cache of segments).
- **An idle run**: one read a second that finds nothing.
- **A second read of the file's bytes at the end**, mostly from the page cache; from the disk when the machine has
  evicted them, at the disk's speed.

## Alternatives

- **Only the faster pass.** Smaller, and taken. It leaves the wait proportional to the record.
- **Trusting what was read early** (no second read). The agent of a run in a record-only mode can write its own run
  directory, and so can any program of the account outside a run: a change behind the pass would end as "chain
  verified".
- **`ledger.Follower`.** It ends by the run's lock and not by the launcher's word, has no torn tail and no binding, and
  the receipt would need a second way to be built.
- **No summary for a long record.** The closing line is where most people learn that something was refused.

## Proof

`TestEarlyPassGivesWhatAPassOverTheFinishedRecordGives` (events, binding and chain check, one file and segments),
`TestEarlyPassLeavesTheEndAFixedNumberOfLines` (100 and 10,000 lines: one line left at the end),
`TestUnchangedSeesEveryChange` (a byte, a cut, an addition, a replaced file, a segment changed, cut, removed, swapped or
added; while the run goes and after it), `TestEarlyPassNeverHoldsTheWriter` (a reader that takes no line at all) and
`TestEarlyPassEndsWithItsContext` in `internal/ledger`; `TestEarlySummaryIsTheSummaryMadeAtTheEnd` (words and kept copy
byte for byte: a normal end, a limit, segments, `record: off`, an incomplete record),
`TestEarlySummaryOfAChangedRecordIsReadAgain`, `TestEarlySummaryThatFailedIsMadeAtTheEnd` (a panic, a stopped pass, one
still not done when the time is up) and `TestRunBeginsItsSummaryWithTheRun` in `internal/cli`. Each fails with its part
of the change taken out through `go test -overlay`. `TestOnePassDecodesALineOnce` holds the one decode.
`BenchmarkEndSummary` has both passes at 1,000, 30,000 and 300,000 lines.
