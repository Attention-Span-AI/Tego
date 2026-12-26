// SPDX-License-Identifier: AGPL-3.0-only

// Package rule changes a contract's rules, as text, for the next run. It has two entries:
//
//   - Apply turns one thing a run did into a rule (tego rule, the dashboard's event page): a contract's text, one
//     ledger event of a run of it and an action (block, ask or allow) give the new text, a summary, a line diff and
//     the change's Direction. A line an ask entry decided (asked, approved, denied, timed out) blocks as "never":
//     at the entry's own scope an fs.ask_read entry moves to fs.deny_read with the same spelling, an fs.ask or
//     net.ask entry goes; a narrower scope refuses that path alone (EntryLevel is the entry's scope).
//   - ApplyEdits makes structured edits (the dashboard's Change rules form): one entry added to or removed from one of
//     eight lists, or "never" on an ask entry. It refuses an entry the file does not spell, the first entry of an
//     absent net: section or exec.allow list, and an entry that would break its line, and it says each change in
//     words (Asks you before it reads X → Can never read X) from the file's own reading (direction.go). That reading
//     decides no direction: the dashboard's rule service (internal/control/rules) compiles both texts, takes the
//     direction from the compiled comparison (ADR 0156) and words a side from the compiled facts where the rows can
//     read it; the file's words stand for a side they cannot.
//
// Which way a written change moves the next run is read here in one place (compiled.go: CompareTables,
// CompiledDirection, JournaledDirection), from the two compiled tables, for the dashboard and the command line alike.
//
// The edit is made on the YAML node tree, so the file's comments and key order are kept; where the change is one
// list item added to or removed from a block list the text is spliced line by line and every other byte is kept
// (a text whose lines end in LF or CR LF: with any other line break the parser counts, the tree writes the file).
// A removal takes every copy of its entry the list holds (a file may list one twice: compile warns redundant-rule),
// since a copy left would keep the rule. An added line carries "# from run <id> line #N, <date>" (Apply) or
// "# added via <via>, <date>" (ApplyEdits).
//
// What it never does: widen past the one path, program or host the event names (a folder only when the caller asks
// for it, and then the event's own directory), lift an entry the top-level file does not spell (a built-in
// protection, a profile's entry), switch exec: to deny-list mode, add the first entry of a net: section or an
// exec.allow list, add a net: entry beside net: {mode: open}, edit a section, a list or an entry another place in the
// file takes by a YAML alias (the edit would change both), or return a contract the caller's compiler refuses.
// Nothing here does I/O or reads a clock: the caller passes the date and the compiler (Request.Check,
// EditRequest.Check, which ApplyEdits requires).
//
// Imports: pkg/spec/record, pkg/spec/reason, pkg/spec/agent (the built-in deny_read list, the rule table), pkg/spec/agentdiff, pkg/spec/subpath, pkg/policy/execmatch, yaml.v3.
// Must not import: internal/runtime, internal/ledger, anything that does I/O.
package rule
