// SPDX-License-Identifier: AGPL-3.0-only

// Package ledger is the only code that writes events.jsonl and the only store of the product: one run directory per
// run, an append-only event log, a per-run content-addressed blob store, the run lock, the host-wide chain anchor, a
// torn-line-tolerant reader and gc.
//
// What a reader must know:
//
//   - Writer (Open, WriteRunStart, Append, Blob, Close) owns the run directory: 0700, flock(LOCK_EX|LOCK_NB) on lock,
//     events.jsonl opened O_APPEND 0600. Append stamps run, agent, ts and mono_ns, assigns seq, prev and id, and issues
//     exactly one write(2) per line; it never fsyncs. Close appends run_end, fsyncs once, and anchors the final id in
//     chain.log, then, as root, hands the run directory to the ledger root's owner (handover.go). Append trusts its
//     input (I2); RedactStage and SplitBlobsStage (R9, R10, R11) are the stages internal/runtime composes ahead of it.
//   - As root, every directory the package writes into is reached one component at a time, a link in a directory
//     another user can change is refused, and the Writer names every file relative to the run directory it holds open
//     with O_NOFOLLOW. A store from NewBlobRepository walks to blobs/ by path: a user who replaces their ledger root
//     during a live root run can make its blobs land in another real directory the tree then names, never through a
//     link (a known residual).
//   - Reopening a run directory a dead process left resumes the chain, discarding a torn tail and recording a gap, so
//     gc's orphan sweep can end the run. Required local approvals use AppendSync and Sync (ADR 0154): every sync error
//     refuses, and a failed required append poisons further appends.
//   - Reader (OpenReader, Lines, Iter, Verify, State, Blob, Body) takes no lock. An unterminated last line that does not
//     decode is torn and ignored; a malformed line anywhere else is a hard error. State derives running, ended, lost or
//     empty from the file and the lock alone (I7). Verify re-hashes the chain and checks its head against chain.log;
//     Bind makes `tego receipt --json` bind the receipt to the lines its numbers came from.
//   - A run's record is events.jsonl or the segment files events.000000.jsonl and on (spec/record/v1/CHAIN.md §1a); a
//     Stream reads either with global byte offsets. A Writer splits a run only when asked (WithSegmentBytes): before a
//     line, once the segment holds that many bytes, it fsyncs the blobs and the segment, creates the next segment
//     O_EXCL and syncs the directory. Resume reads every segment; a folder that holds events.jsonl beside segments, or
//     segments with a number missing, is refused (ErrSplitRecord).
//   - Follower tails a live run, one buffer of at most MaxLineBytes, ending after run_end once the lock is free
//     (ErrRunLost when there is none). LiveWatch reports runs entering and leaving the live index. Both wake on
//     inotify with a 1 s poll backstop.
//   - EarlyPass is a Reader's one pass started while the run still writes, for the launcher's end summary; what it read
//     counts only once Unchanged has read the finished record raw and found the same bytes.
//
// Linux only: flock, O_APPEND write atomicity and CLOCK_MONOTONIC are what the design rests on.
//
// Imports: pkg/spec/record, golang.org/x/sys/unix (O_PATH and fstatat for the walk), standard library.
// Must not import: internal/runtime, internal/check, any capture/derive/enforce package.
package ledger
