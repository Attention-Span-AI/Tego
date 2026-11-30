// SPDX-License-Identifier: Apache-2.0

// Package ledgerview is the dashboard's read model: a cached, read-only view of a ledger root's run directories
// (<root>/r-*/events.jsonl, or the segment files of a split run) as run summaries, events, refusal groups and pending asks, for internal/control/web to
// render. It opens files read-only, writes nothing and holds no lock: a run's lock is only probed, as the ledger's
// readers probe it (ledger.LockHeld: it never waits, and takes nothing while a launcher holds the lock), to tell a
// running run from a lost one (livelock.go) and for a result's stamp (results.go).
//
// # The cache (store.go, cache.go, memo.go)
//
// One Store per ledger root (Open; Load and LoadRun use it) lives as long as the process. Per run it keeps the
// events file's identity (device, inode), size and mtime, the offset of the last complete line read, the decoded
// lines and the summary built from them. A request stats each events file: an unchanged one costs nothing, a grown
// one costs its appended lines, and one that got shorter or changed identity is read again from the start. A file looked at within
// racySlack of its last change is racy, as in git: a rewrite at the same size within one tick of a coarse clock keeps its stamps, so
// the next look at an unchanged stamp compares the digest of its last bytes and reads it from the start when they changed. Each
// change publishes a new immutable Run that concurrent requests share; the views derived from it (the timeline, the
// refusal groups, the Logs fold and text haystacks, the per-subject counts, the hits per rule key of the Rules page)
// are built once per published version, on first use. Logs (Snapshot.Query) folds each run where it lies and merges
// only the page across runs; its filter can come from a query string (querylang.go), its facets are counted in the
// same walk and kept per run version and filter (facets.go), and Snapshot.Each gives every matching line with its
// exact bytes for the downloads (export.go). Each line's program (Row.Program, the query's prog:, the Program facet)
// comes from the run's exec lines in one pass, continued as a live run grows (program.go), and Group gathers the
// matched lines by process, target or rule, kept per run version like the facets (group.go). Decoding itself keeps
// recent event windows bounded by count and an estimate that reserves room for these derived views (cache.go).
// Full-run counters and start/end metadata continue incrementally. Run.ReadError preserves the last file-reader
// failure separately from malformed-record Bad. A cached prefix remains available but is incomplete until a real
// read succeeds; unchanged-file shortcuts cannot clear that error. Snapshot.ReadError names a root or record
// failure; ReadErrorListed distinguishes a retained failed Run from an unlisted source failure.
// Snapshot.LiveError separately qualifies running and waiting status without suppressing readable records.
// Unfinished runs carry that scope in LiveError; their state can be unknown. Scoped immutable views are reused
// until their record or reason changes, and released on publication so they cannot pin an evicted window.
// Its own Run.ReadError qualifies a retained prefix without hiding known run-list presence. A run
// directory with no events file is skipped only without evidence of a recorded line. Prior reads,
// last-refusal.json and the configured chain anchor establish missing-record failures. A known run whose whole
// directory disappears remains a failure. An observed empty record file could have gained lines before it vanished,
// so it is also a known source. Evidence keeps one ID per observed record source for the store’s
// lifetime, outside the decoded-window byte budget. These failures and their
// recovery move the revision, so unreadable absence cannot silently become a smaller count.
// MaxResidentBytes budgets resident windows;
// eviction includes active runs and discards their signal/program caches. Root snapshots label evicted summaries
// partial and do not rehydrate every window; an individual run reloads its retained byte interval. WindowBefore
// scans earlier disk history with bounded retention, and a complete ledger download streams its exact bytes.
// A window's verdict is explicitly partial; full-history incremental Signal and a persistent offset index are
// not provided. Cold reads still cost O(file bytes). Active requests can retain older immutable versions, so this
// estimate is not an RSS cap. Each completed cold run publishes/evicts before the other cold reads finish.
// Pending approvals have a separate count/8 MiB estimated budget charging every retained string after window
// rotation; PendingCut discloses truncation. Full-ledger receipts instead return an explicit pending-ID limit error.
// Chain verdicts of ended runs are kept by (run directory, events file identity, size, mtime, ctime,
// last line's id, anchor path) and stand while the anchor answers for the run as it did when the verdict was reached:
// one view per chain.log (anchorview.go) answers for every run and every check, costs an lstat while the file is
// unchanged and one read after any change and at least every ten minutes, read without a lock and shared by the looks
// that need it, so another run's end checks nothing again and an edit the file's stamps show that changes the run's
// answer is checked before the page answers. One the stamps did not show (a write within a coarse clock's tick, or
// through a shared mapping's dirty page) is seen once the view is ten minutes old, which reads the file again. After
// ten minutes the kept verdict is still shown while the same run is checked again in the background, its events file
// read from disk and chain.log through the view; a check that finds another verdict than the one kept moves the
// revision, so open pages redraw, and one check per key runs at a time (chain.go). A run's Signal is
// kept per run and events-file version. A live pass is reused only while the same file grows, so another
// ledger with the same run id and local revision cannot supply its result or fold. The next version folds only the
// lines it gained (signalcache.go, signalfold.go); a line's paths are classified as secret or not once, as the Store
// takes the line (secretpath.go).
// The run page's heavy tabs keep their results per run in bounded caches (results.go: Results, StampRun): the Receipt
// here and, in internal/control/rulesview, Least privilege and Unused, each reused while the run's events file
// (device, inode, size, mtime, a digest of its last 4 KiB, live or not) and the rest of its key are the same, at most
// five minutes; a live run's costly result is reused for at least two seconds and twice its cost after it finished,
// and while another request computes the next one. LineAt hands the offset of a line it holds to the event page, for
// the rule service's read of that line. Safe for concurrent use.
//
// Runs are decoded outside the Store's mutex (store.go, bring): a request claims the runs whose file changed, decodes
// them on up to four goroutines, each owning its runState, and takes the mutex again only to publish; a run another
// request is reading is waited for, never read twice at once. LoadNow is the snapshot for callers that must answer at
// once (the live state): it waits for no one's read, shows such runs as last published and says Snapshot.Partial.
// PrewarmChain checks the overview's chains as the dashboard starts; VerifySnapshot counts a run still being checked
// in LedgerChain.Verifying instead of waiting for it.
//
// A refused action and the kind=refused line that mirrors it are one refusal: the cache marks the mirror as it takes
// each line (pair.go), so a run read in many appends is marked as one read of the whole file, and every count and
// view (Run.Refusals, RunRefusals, the timeline, Logs, FindSimilar) takes the one rule Event.Refusal from that mark.
//
// A command too long for its line (an exec's argv, run_start's command) is in the run's blobs/ directory, and the
// line names it by sha256 (argv_blob, command_blob). The cache reads that blob once, as it takes the line
// (blobargv.go): read-only, O_NOFOLLOW|O_NONBLOCK, a regular file of at most MaxBlobBytes whose content hashes to its
// name, and keeps at most MaxTargetBytes of it as the line's Target, so rows and the Logs search see the command the
// agent ran. A blob that fails any check leaves the program's path (Event.ArgvMissing); the line page reads the blob
// whole (BlobCommand). The line page's download opens a blob with the same checks under its own bound and streams it
// (OpenBlob): the file is hashed once before OpenBlob returns and again as Blob.Read hands it out, which withholds the
// last bytes of a blob that no longer hashes to its name, so a stream read to its end is always the checked content.
//
// # One line explained (explain.go, proc.go, blobs.go)
//
// Explain is everything the record says about one line, for the line page: the envelope and the line's place in the
// hash chain (its prev checked against the line before, both read by offset); the program its pid was running at the
// line and that program's parents up to tego's launcher, followed through exec_id and parent_exec_id (a parent that
// forked without starting a program ends the chain as "forked, no exec recorded"; a parent is never guessed, and a
// process's own working folder is not recorded); every key of the line in written order, labelled and put in words
// by internal/control/linewords (a key it does not know is shown as written and marked unknown); each blob the line
// names (<field>_blob, blob) read back and checked as ReadBlob checks it, a request body's splice named and not read;
// the question the line belongs to (its ask, answer and the line the answer let through or refused); the refusal it
// mirrors or is mirrored by; and one plain sentence. The run's process and ask index is built once per published
// version (runMemo); a warm Explain of a 12,000-line resident run takes about 0.1 ms. The page shows VerifyRun's
// verdict beside it (ChainWords); Explain itself does not hash.
//
// # The process tree (proctree.go)
//
// ProcessTree is the run's processes as a tree for the run page's Processes tab, built once per published version
// from the same index (exec_id, parent_exec_id, run_start's launcher): each process with every exec of it (refused
// attempts of one command in a row folded, with each path a PATH search tried), its lines, reads, writes, connects,
// hosts and refusals, and the totals under it. A process that forked without starting a program writes no exec line,
// so the record does not name its parent: it hangs from the launcher marked ParentUnknown, and no parent is guessed.
// Each process's lines are what Logs shows for its pid, and they add up to the run's lines but its mirrors. On a
// synthetic 200,000-line run of 24,579 processes the index and the tree take about 37 ms cold; the commands are
// masked only when a page shows them, and remembered.
//
// # Revisions (for live updates)
//
// The Store numbers every change it sees with a revision, which only grows; it starts at the clock in microseconds,
// so a restarted dashboard never repeats a number an open page still holds:
//
//   - Snapshot.Rev is the revision the snapshot reflects. Two snapshots with the same Rev hold the same runs with
//     the same lines, live states, pending asks and reader errors; a page whose Rev matches has nothing to redraw.
//   - Run.Rev is the revision at which that run last changed: lines appended, its file replaced or truncated, its
//     reader error changed, or live state changed (listed in <root>/.live with its lock held; each lock's probe is kept two seconds,
//     livelock.go). Snapshot.Changed(since) lists the runs with Rev > since. A run that left the root (gc) is
//     not listed, but Snapshot.Rev moved, so compare the run ids when Rev moved and Changed is empty.
//   - Run.LastSeq is the seq of the run's newest line read, the cursor for "rows after seq"; TimelineOf(run,
//     refusedOnly).Below(seq+1) is the number of timeline rows newer than seq.
//   - Store.Rev reads the current revision without looking at the ledger; Load (a cheap stat of each events file
//     when nothing changed) brings it up to date.
//
// A Run and the slices it holds (Events, Pending, Kinds) are shared and must not be modified; RunRefusals and
// Timeline.Rows return fresh rows a caller may label.
//
// The chain check (chain.go) is the one place it reads through internal/ledger: VerifyRun runs ledger.VerifyRunDir,
// the code `tego events <run> --verify` runs, against the same chain anchor, and reads its result as that command
// does (ledger.VerdictOf), on one run per request (the run page) or on the newest MaxChainRuns ended runs (the
// overview).
//
// The web pages read the ledger in this process, through this package.
//
// Imports: the standard library, pkg/spec/record, pkg/spec/backend (the capability ids run_start names),
// internal/control/linewords (the glossary and the credential mask),
// internal/ledger/runstart (the shared run-start metadata projection),
// internal/ledger (VerifyRunDir, VerdictOf and AnchorHeads; OpenReader for the receipt; LockHeld for a run's live state and, with OpenRegular, a result's stamp), and the read-side cores internal/check/receipt, measure, livestatus,
// secretpath and syslookup.
// Must not import: the engine (internal/runtime, internal/policy, internal/bpf, internal/cli).
package ledgerview
