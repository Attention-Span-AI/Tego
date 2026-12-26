// SPDX-License-Identifier: AGPL-3.0-only

// Package entryfact reads, for each list entry of a contract, what the compiled table before and the one after do
// with the entry's own place: the file or folder an fs entry governs, the program an exec entry grants, the host and
// port a net entry names (agentdiff.EntryFact, whose types travel in the dashboard's helper result).
//
// The verdict is the decision core's, not a second reading of the rows: an allow or a refusal is decide.Evaluate's
// answer at the table's own tier, so it is true by construction at every tier a person can run (ADR 0100 amendment,
// ADR 0156). What the core cannot say is read here from the rows and nowhere else:
//
//   - the places of an entry (places.go): the rows whose declared spelling is the entry's, in either table;
//   - "asks" (asks.go): a refusal of the core that the run turns into a question for a person. A read is asked where
//     the core names an fs.ask_read row; a write or a connect where the core refuses, an fs.ask or net.ask row covers
//     the place and no floor of the run's ask layer takes the question away. A floor that is not read from the rows
//     is Unknown, never Asks (asks.go lists each).
//   - a fence entry of an Adjustable contract (the core names it live.fence[...] and calls it allowed) is what the run
//     refuses at start until the operator lifts it: Refuses, never Allows.
//   - Unknown, never a guess, for what neither the core nor the rows can say: a place that is no one place, a table
//     that did not compile, a program under command rules that decide by arguments, a tier the facts do not read.
//
// A fact is read at the tier of the table it is about, and only given when that is the tier the next run will have
// (OwnTier); a table compiled for any other level says Unknown, "the level of the next run is not known". A fact may add a
// refusal, a block or a warning to what a person is shown; it never takes one away (ADR 0100's amendment, condition C1).
// What a table is read from (the core's evaluator, the advisory tables, the held-read index) is built once per table;
// a request names at most MaxEntries entries.
//
// Imports: standard library, internal/policy/decide, pkg/spec/agent, pkg/spec/agentdiff, pkg/spec/backend.
// Must not import: the runtime, the BPF objects, the control plane, the command line.
package entryfact
