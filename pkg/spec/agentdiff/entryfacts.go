// SPDX-License-Identifier: AGPL-3.0-only

package agentdiff

// The types of the per-entry compiled fact live here, pure and shared, because they travel in the draft-compile helper's result;
// the fact itself, the places of an entry and the verdict at each, is made by internal/policy/entryfact, which reads the
// verdicts from the decision core.

// Entry is one list entry of a contract as its text spells it: Key is one of the lists a person edits ("fs.write",
// "fs.deny_read", "fs.ask_read", "fs.ask", "fs.deny_write", "exec.allow", "net.allow", "net.ask") and Spelling the
// entry as written ("./out/", "cat", "192.0.2.1:443").
type Entry struct{ Key, Spelling string }

// Op is what a fact is about.
type Op string

// The operations a fact is about.
const (
	OpRead    Op = "read"
	OpWrite   Op = "write"
	OpRun     Op = "run"
	OpConnect Op = "connect"
)

// Verdict is what a compiled table does with an operation at one place.
type Verdict string

// The verdicts. Asks is a question to a person: the decision core calls it refused, and the approval layer asks.
const (
	Allows  Verdict = "allows"
	Asks    Verdict = "asks"
	Refuses Verdict = "refuses"
	// Unknown is the answer when the compiled rows cannot say it by structure; Side.Why says why. It is never a
	// guess: a caller treats it as neither narrower nor wider.
	Unknown Verdict = "unknown"
)

// Side is the verdict of one table at one place, the entry that decides it ("fs.deny_read[./secret/]", "" when no
// entry does) and, for Unknown, why.
type Side struct {
	Verdict Verdict
	By      string
	Why     string
}

// EntryFact is what the table before and the table after do with one entry's own place: the file or folder an fs
// entry governs, the program an exec entry grants, the host and port a net entry names.
type EntryFact struct {
	Entry         Entry
	Op            Op
	At            string
	Before, After Side
}

// NoRowWhy starts the reason of an entry whose spelling no compiled row carries (a program not installed, a pattern that
// matched no file, another entry that took its place); an editor tells a pattern that matched nothing by it.
const NoRowWhy = "no compiled row is spelled"

// TierUnknownWhy is the reason of a side whose table was compiled at a level the next run may not have.
const TierUnknownWhy = "the level of the next run is not known"

// Place is a probe: what a table does with op at one place that no list entry names (the place of an event, the
// place an entry would govern where it compiled to no row). At is a clean absolute path for read, write and run, and
// "host:port" for a connect. Its answer is an EntryFact with a zero Entry.
type Place struct {
	Op Op
	At string
}
