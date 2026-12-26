// SPDX-License-Identifier: AGPL-3.0-only

// Package ledgerview is the dashboard's read model: a cached, read-only view of a ledger root's run directories
// (<root>/r-*/events.jsonl, or the segment files of a split run) as run summaries, events, refusal groups and pending
// asks, for internal/control/web to render. It opens files read-only, writes nothing and holds no lock: a run's lock
// is only probed, as the ledger's readers probe it (ledger.LockHeld), to tell a running run from a lost one.
//
// What a reader of this package needs to know:
//
//   - One Store per ledger root (store.go, cache.go) lives as long as the process. A request stats each events file:
//     an unchanged one costs nothing, a grown one costs its appended lines, a shorter or replaced one is read again.
//     Each change publishes a new immutable Run that concurrent requests share, and moves a revision (Snapshot.Rev,
//     Run.Rev) that only grows, so a live page knows what to redraw. A Run and the slices it holds must not be modified.
//   - Runs are decoded outside the Store's mutex. LoadNow is the snapshot for a caller that must answer at once: it
//     waits for no one's read and says Snapshot.Partial.
//   - A run is running only while its launcher holds its lock (livelock.go). Each reading of the live index is
//     numbered, and the store keeps the newer one when readings are applied out of order (liveReading).
//   - A record that cannot be read in full is never shown as a smaller count: Run.ReadError, Snapshot.ReadError and
//     Snapshot.LiveError qualify what the page says (docs/DASHBOARD.md, "Read model").
//   - Views derived from a run (timeline, refusal groups, Logs, signal, receipt, process tree) are built once per
//     published version. The chain check (chain.go) is the one place that reads through internal/ledger.
//
// The long account of the cache, its bounds, evidence rules and revisions is in docs/DASHBOARD.md ("Read model,
// bounds and speed", and "The read model's internals"); the threat model is ADR 0123.
//
// Imports: the standard library, pkg/spec/record, pkg/spec/backend, internal/control/linewords, internal/ledger/runstart,
// internal/ledger (VerifyRunDir, VerdictOf and AnchorHeads; OpenReader for the receipt; LockHeld for a run's live state
// and, with OpenRegular, a result's stamp), and the read-side cores internal/check/receipt, measure, livestatus,
// secretpath and syslookup, and internal/check/devnames (the Receipt's dev-shell sentences, through internal/shellword: it
// asks with lstat whether a few dev-shell files of the run's working folder are there, and reads none).
// Must not import: the engine (internal/runtime, internal/policy, internal/bpf, internal/cli).
package ledgerview
