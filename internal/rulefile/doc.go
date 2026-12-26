// SPDX-License-Identifier: AGPL-3.0-only

// Package rulefile is the I/O half of changing a contract (internal/check/rule is the pure half). It finds one event of
// a run and the contract file the run compiled (FindIn, FindAtIn), reads a contract through its guards (Read), replaces
// it (Replace), creates one where there is none (Create), and records every replacement in a journal that history and
// Undo read (ReadJournal, History, Revert, Undo) and retention prunes (Prune). `tego rule` and the dashboard both write
// through it, so they write the same bytes under the same checks. ADR 0160 holds why the journal is a plain history.
//
// What a reader must know:
//
//   - Guards: the contract's directory is opened through internal/platform/beneath (beneath.Root) with no symbolic
//     link anywhere on its path and pinned, and every later open, rename and sync is relative to that descriptor.
//     Read and Replace resolve the path once first, so a home reached through a link still works; Create never does:
//     its path is the folder the caller checked, and a link found on it now is refused by name. The file is opened O_NOFOLLOW and must be a
//     regular file of this user, one link, not writable by others, at most agent.MaxContractSize bytes.
//   - A write takes the contract's flock, rereads the file and compares its sha256 with the base the change was made
//     from (ErrStale otherwise), keeps the old and new text as blobs, writes <file>.bak and publishes through
//     registry.WriteFileAt, then appends the journal line. Until that line it holds locks/prune.lock shared, so Prune
//     never removes a blob the line is about to name. A cancelled context is refused before the commit; a rename
//     already submitted cannot be undone, so its outcome can stay uncertain.
//   - Revert(id) writes back the text before id only while the file holds id's new_sha256, so it never loses a later
//     change; Undo reverts the newest change not yet undone.
//
// Journal: <ledger_root>/.rule-changes/journal.jsonl (0700 folder; blobs/<sha256>.yaml and locks/ beside it), one
// fsync'ed JSON object per line, appended under locks/journal.lock; a reader skips a line that does not decode or has
// another "v". Fields: v (1), id ("rc-<UTC time>-<8 hex>"), op ("change", "revert", "live", "create"), at, uid, pid,
// via ("cli", "dashboard"), contract (absolute path, directory symlinks resolved), old_sha256, new_sha256, bak, run,
// line, summary, sentences, direction (narrows, widens, mixed), reverts (revert: the id it undid), of and live (live:
// the change the outcomes belong to, and [{run, block, ok, err, lift, by, serial, epoch, at, held, pending}]).
//
// Older readers: the version stays 1 and every new field is optional, absent from a line with nothing to say in it, so
// an older tego reads a new line as "who and which serial not known", never as a block lifted when it is not. A tego
// that rewrites the journal keeps each line whole (Prune copies lines as written).
//
// Retention (which lines stay: docs/OPERATIONS.md, and KeepChanges in prune.go): Prune removes a line only when no
// reader of the journal can need it (History, Undo and its lift of live blocks, a run's pending changes, Apply now and
// the feed answer as before). It rewrites journal.jsonl under
// journal.lock, then removes blobs no line names once older than the retention, and lock files of contracts with no
// line left. A contract file that does not answer (a stale mount) counts as there (ErrNotLooked). A root pass prunes the
// invoking user's journal with that user's ids; a journal of another user is ErrOtherOwner.
//
// Imports: internal/check/rule, internal/ledger, internal/platform/beneath, internal/platform/sys, internal/registry, pkg/spec/agent, pkg/spec/config,
// pkg/spec/identity, pkg/spec/record, pkg/spec/subpath, golang.org/x/sys/unix and the standard library.
// Must not import: internal/control, internal/runtime, internal/policy, internal/cli.
package rulefile
