// SPDX-License-Identifier: AGPL-3.0-only

// Package devnames says what a Nix dev shell may have changed for a run (ADR 0174 D20 and D22). At a run's start it says which
// program names of a contract now lead to another file than they did in the last run of that contract in the same folder, which
// names a dev shell now supplies that the last run found elsewhere, and which names are now found in a folder of the person's own
// that the last run found in a dev shell's folder or somewhere that was not the person's. A dev shell puts bare /nix/store
// folders at the front of PATH, and the project's own files (flake.nix and the others a shell is built from) choose which build
// of a program each folder holds, so an agent that may write them can change what an allowed name starts in the next run. At a
// run's end (ShellLines) it says which of those files the run changed, from the receipt's own lists of files, or that the run's
// record cannot say. Nothing here refuses or asks: it compares what the last run recorded (run_start.exec_bound and
// exec_bound_elsewhere) with what this run's compile found, names the runs that wrote the shell's files since, and returns the
// words.
//
// Silence says nothing: the package prints nothing on a first run, on a machine with no name to compare, or when no name it
// compares differs, and the words it does print state what it does not compare (a file that changed inside the person's own
// folders, a change made before the last run, names past the record's bound, variables that tell programs where to load code from)
// and that it speaks after the person's shell has already run the project's code. A file is read (its first bytes, to say what kind of file it is) only when, with every link resolved, it is a regular file under /nix/store, opened without blocking and without following a last link; a file in the person's own folders, a link that leaves the store, a FIFO and a device are never read. The last run is looked for among the newest MaxRunsScanned run folders, named from the folder names and opened one by one, and its start line is taken as it stands in the ledger folder, not verified. A silence from a ledger that cannot be read in the start's few seconds is a silence, not an answer. Every sentence about a file name or folder is written as the views write any agent text (record.Printable), so a control or bidirectional character is an escape.
//
// Imports: internal/check/receipt, internal/ledger, internal/platform/sys, internal/shellword, pkg/spec, golang.org/x/sys/unix
// Must not import: internal/runtime
package devnames
