// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/internal/testutil/ledgertest"
)

// segmentedFixture is the frozen v1 fixture run (98 lines, ended, anchored) under a ledger root of its own, with the
// contract copy and the folders drift reads, so that every command that reads a run's record has something to say
// about it. The run directory holds one events.jsonl until a test splits it.
type segmentedFixture struct {
	root, id, dir string
}

func newSegmentedFixture(t *testing.T) segmentedFixture {
	t.Helper()
	bin := t.TempDir() // drift compiles exec[jq]; it never runs it
	if err := os.WriteFile(filepath.Join(bin, "jq"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	root := gcRoot(t)
	data := fixtureBytes(t)
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	var first struct {
		Run string `json:"run"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatal(err)
	}
	f := segmentedFixture{root: root, id: first.Run, dir: filepath.Join(root, first.Run)}
	if err := os.Mkdir(f.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{ledger.EventsFile: string(data), ledger.LockFile: "", ledger.ContractFile: driftContract} {
		if err := os.WriteFile(filepath.Join(f.dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

// anchor writes the chain.log line the fixture's run would have: the id of its last line.
func (f segmentedFixture) anchor(t *testing.T) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(f.dir, ledger.EventsFile))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	var last struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &last); err != nil {
		t.Fatal(err)
	}
	path := ledger.DefaultAnchorPath(f.dir)
	writeAnchor(t, path, f.id+" "+last.ID+"\n")
	useAnchor(t, path)
}

// outcome is what a command printed and exited with.
type outcome struct {
	code     int
	out, err string
}

// splitNames is what a message calls a split record's files: the one file's name is the only difference the layouts
// are allowed to make in a message.
// withoutBinding is o with the binding block of a JSON receipt taken out: a receipt of a split record is binding 4, with the
// number of its files and the hash of the receipt, where the one file's is binding 2. Every figure beside it is the same.
func (o outcome) withoutBinding() outcome {
	var m map[string]any
	if json.Unmarshal([]byte(o.out), &m) != nil {
		return o
	}
	delete(m, "binding")
	b, err := json.MarshalIndent(m, "", " ")
	if err != nil {
		return o
	}
	o.out = string(b)
	return o
}

func (o outcome) named() outcome {
	o.out = strings.ReplaceAll(o.out, "events.*.jsonl", ledger.EventsFile)
	o.err = strings.ReplaceAll(o.err, "events.*.jsonl", ledger.EventsFile)
	return o
}

// idleRE is how long a finished run has been idle, which status prints against the clock of the moment it runs
// (status reads the time itself, so a test cannot give it one: the field is normalised instead).
var idleRE = regexp.MustCompile(`\d+h\d+m\d+s|"idle_s":[0-9.]+`)

// idlePadRE is the IDLE column's padding in status's table, in its heading and in a row: the column is as wide as the
// widest idle time, so it grows by one when that time gains a digit between two runs of the command, and the columns
// after it move with it.
var idlePadRE = regexp.MustCompile(`IDLE +`)

// timeless is o with everything that follows the moment the command ran taken out: the idle times, and the width of
// the column that holds them.
func (o outcome) timeless() outcome {
	o.out = idleRE.ReplaceAllString(o.out, "IDLE")
	o.out = idlePadRE.ReplaceAllString(o.out, "IDLE ")
	return o
}

// TestTimelessIgnoresTheIdleColumnAndNothingElse: two prints of status that differ only by the idle time and by the
// width that time gives its column compare equal, and a print that differs anywhere else does not, so the comparisons
// above still see a change in any other figure.
func TestTimelessIgnoresTheIdleColumnAndNothingElse(t *testing.T) {
	table := func(idle string, events int) outcome {
		pad := strings.Repeat(" ", 12-len(idle))
		return outcome{0, "RUN  AGENT  STATE  IDLE" + strings.Repeat(" ", 12-len("IDLE")) + "STEP  EVENTS\nr-1  a      ended  " + idle + pad + "3     " + strconv.Itoa(events) + "\n", ""}
	}
	if a, b := table("0h0m9s", 7).timeless(), table("0h0m10s", 7).timeless(); a != b {
		t.Errorf("an idle time that gained a digit reads as a change:\n%q\n%q", a.out, b.out)
	}
	if a, b := table("0h0m9s", 7).timeless(), table("0h0m9s", 8).timeless(); a == b {
		t.Errorf("a different event count reads as no change: %q", a.out)
	}
	if got := (outcome{0, `{"idle_s":12.5,"events":4}`, ""}).timeless(); got.out != `{IDLE,"events":4}` {
		t.Errorf("the JSON idle figure is not taken out: %q", got.out)
	}
}

func (f segmentedFixture) expand(args []string) []string {
	out := make([]string, len(args))
	for i, a := range args {
		a = strings.ReplaceAll(a, "{id}", f.id)
		out[i] = strings.ReplaceAll(a, "{dir}", f.dir)
	}
	return out
}

func (f segmentedFixture) run(t *testing.T, args []string) outcome {
	t.Helper()
	code, out, errs := run(t, f.expand(args)...)
	return outcome{code, out, errs}.timeless()
}

// recordCommands is every command and view that reads a run's record and can be run over a finished run, each in the
// forms the tests below compare. {id} and {dir} are the fixture's run.
var recordCommands = []struct {
	name string
	args []string
}{
	{"events", []string{"events", "{id}"}},
	{"events by directory", []string{"events", "{dir}"}},
	{"events --json", []string{"events", "{id}", "--json"}},
	{"events --cells", []string{"events", "{id}", "--cells"}},
	{"events --limit", []string{"events", "{id}", "--limit", "5"}},
	{"events --kind", []string{"events", "{id}", "--kind", "exec"}},
	{"events --last", []string{"events", "{id}", "--last"}},
	{"events --verify", []string{"events", "{id}", "--verify"}},
	{"events --verify --json", []string{"events", "{id}", "--verify", "--json"}},
	{"events --follow", []string{"events", "{id}", "--follow"}},
	{"events --follow --json", []string{"events", "{id}", "--follow", "--json"}},
	{"drift", []string{"drift", "{id}"}},
	{"drift --json", []string{"drift", "{id}", "--json"}},
	{"measure", []string{"measure", "{id}"}},
	{"measure --json", []string{"measure", "{id}", "--json"}},
	{"receipt", []string{"receipt", "{id}"}},
	{"receipt --json", []string{"receipt", "{id}", "--json"}},
	{"receipt --verify", []string{"receipt", "{id}", "--verify"}},
	{"status", []string{"status", "{id}"}},
	{"status --json", []string{"status", "{id}", "--json"}},
	{"status --all", []string{"status", "--all"}},
	{"session list", []string{"session", "list"}},
	{"session show", []string{"session", "show", "{id}"}},
	{"learn", []string{"learn", "{id}"}},
	{"route list", []string{"route", "list", "{id}"}},
	{"route list --json", []string{"route", "list", "{id}", "--json"}},
	{"mcp tools", []string{"mcp", "tools", "{id}"}},
	{"mcp tools --json", []string{"mcp", "tools", "{id}", "--json"}},
	{"stop", []string{"stop", "{id}"}},
	{"ask", []string{"ask", "{id}"}},
	{"pause", []string{"pause", "{id}"}},
	{"resume", []string{"resume", "{id}"}},
	{"block", []string{"block", "{id}", "read", "/tmp/x"}},
	{"unblock", []string{"unblock", "{id}", "read", "/tmp/x"}},
	{"lift", []string{"lift", "{id}", "read", "/tmp/x", "--yes"}},
	{"gc --dry-run", []string{"gc", "--dry-run"}},
}

// TestRecordCommandsReadASplitRecordAsTheOneFile: every command that reads a run's record prints the same bytes and
// exits with the same status over the same record held as one events.jsonl and split into three segments (CHAIN.md
// §1a), apart from the name of the file in a message.
func TestRecordCommandsReadASplitRecordAsTheOneFile(t *testing.T) {
	f := newSegmentedFixture(t)
	f.anchor(t)
	one := make([]outcome, len(recordCommands))
	for i, c := range recordCommands {
		one[i] = f.run(t, c.args)
	}
	ledgertest.SplitRecord(t, f.dir, 3)
	for i, c := range recordCommands {
		t.Run(c.name, func(t *testing.T) {
			got, want := f.run(t, c.args).named(), one[i]
			if c.name == "receipt --json" {
				got, want = got.withoutBinding(), want.withoutBinding()
			}
			if got != want {
				t.Fatalf("a split record reads differently from the one file\none file: exit %d\nstdout %s\nstderr %s\nsplit:    exit %d\nstdout %s\nstderr %s",
					want.code, want.out, want.err, got.code, got.out, got.err)
			}
		})
	}
}

// TestRecordCommandsAnswerOverTheFixtureAtAll: the table above compares two answers, so it would pass over two
// identical failures. Every form answers over the whole record (exit 0 or 1, never a usage or an I/O error), on stdout or,
// for the commands that say a finished run has nothing to act on, on stderr.
func TestRecordCommandsAnswerOverTheFixtureAtAll(t *testing.T) {
	f := newSegmentedFixture(t)
	f.anchor(t)
	for _, c := range recordCommands {
		t.Run(c.name, func(t *testing.T) {
			o := f.run(t, c.args)
			if o.code != 0 && o.code != 1 {
				t.Fatalf("exit %d\nstdout %s\nstderr %s", o.code, o.out, o.err)
			}
			if strings.TrimSpace(o.out+o.err) == "" {
				t.Fatal("no output")
			}
		})
	}
}

// brokenRecords are the damaged records every command is run over: the middle segment gone, and both layouts side by
// side. A record with a hole is damaged wherever a command looks at it (a hole is about lines that are not there; a
// broken chain, which the views that do not verify print as they are, is about lines that are).
var brokenRecords = []struct {
	name string
	make func(t *testing.T, f segmentedFixture)
	want string // what every command's diagnostic names
}{
	{"a missing middle segment", func(t *testing.T, f segmentedFixture) {
		ledgertest.SplitRecord(t, f.dir, 3)
		ledgertest.DropSegment(t, f.dir, 1)
	}, "segment events.000001.jsonl is missing"},
	{"both layouts", func(t *testing.T, f segmentedFixture) {
		whole, err := os.ReadFile(filepath.Join(f.dir, ledger.EventsFile))
		if err != nil {
			t.Fatal(err)
		}
		ledgertest.SplitRecord(t, f.dir, 3)
		if err := os.WriteFile(filepath.Join(f.dir, ledger.EventsFile), whole, 0o600); err != nil {
			t.Fatal(err)
		}
	}, "holds events.jsonl and segment files"},
}

// wantAnswer is what a command says over a damaged record: its exit status, and the words in its output (stderr, or
// stdout where the command prints its finding there, as --verify --json does).
type wantAnswer struct {
	code int
	// tail is a diagnostic code the line ends with, "" for none.
	tail string
	// lockOnly says the command answers from the run's lock and what it holds (a run that is not running has nothing for
	// it to act on) and reads no line of the record, so a hole changes nothing it says: its answer is what it was.
	lockOnly bool
	// words is what its output holds instead of a diagnostic about the hole (gc keeps a run it cannot read).
	words string
}

// refused is the answer of a command that reads the lines: the corrupt-ledger error, 125.
var refused = wantAnswer{code: 125, tail: "[ledger-corrupt]"}

// damagedAnswers is, per command form, what it answers over a damaged record. Every form answers: none prints a line of
// the record, and none exits 0.
var damagedAnswers = map[string]wantAnswer{
	"events":                 refused,
	"events by directory":    refused,
	"events --json":          refused,
	"events --cells":         refused,
	"events --limit":         refused,
	"events --kind":          refused,
	"events --last":          refused,
	"events --verify":        {code: 1},
	"events --verify --json": {code: 1},
	"events --follow":        refused,
	"events --follow --json": refused,
	"drift":                  refused,
	"drift --json":           refused,
	"measure":                refused,
	"measure --json":         refused,
	"receipt":                refused,
	"receipt --json":         refused,
	"receipt --verify":       refused,
	"status":                 refused,
	"status --json":          refused,
	"status --all":           refused,
	"session list":           {code: 125, tail: "[io]"},
	"session show":           refused,
	"learn":                  refused,
	"route list":             refused,
	"route list --json":      refused,
	"mcp tools":              refused,
	"mcp tools --json":       refused,
	"stop":                   {lockOnly: true},
	"ask":                    {lockOnly: true},
	"pause":                  {lockOnly: true},
	"resume":                 {lockOnly: true},
	"block":                  {lockOnly: true},
	"unblock":                {lockOnly: true},
	"lift":                   {lockOnly: true},
	"gc --dry-run":           {words: "scanned 1"},
}

// TestRecordCommandsOverADamagedRecord: for each of the command forms, a record split into segments with the middle one
// missing, and one with both layouts in its directory, give the stated exit status and a diagnostic that names what is
// wrong; nothing of the record is printed as if it were whole. The table has one row for every form the equality test
// runs.
func TestRecordCommandsOverADamagedRecord(t *testing.T) {
	for _, c := range recordCommands {
		if _, ok := damagedAnswers[c.name]; !ok {
			t.Errorf("no stated answer for %q", c.name)
		}
	}
	for _, broken := range brokenRecords {
		f := newSegmentedFixture(t)
		f.anchor(t)
		whole := make([]outcome, len(recordCommands))
		for i, c := range recordCommands {
			whole[i] = f.run(t, c.args)
		}
		broken.make(t, f)
		for i, c := range recordCommands {
			t.Run(broken.name+"/"+c.name, func(t *testing.T) {
				want := damagedAnswers[c.name]
				got := f.run(t, c.args).named()
				switch {
				case want.lockOnly:
					// It reads no line of the record: what it says of a run that is not running it says over any record.
					if got != whole[i] {
						t.Fatalf("a command that reads no line of the record answered differently:\nwhole:  %+v\ndamaged: %+v", whole[i], got)
					}
					return
				case want.words != "":
					if got.code != want.code || !strings.Contains(got.out, want.words) {
						t.Fatalf("exit %d, want %d with %q:\n%s%s", got.code, want.code, want.words, got.out, got.err)
					}
					return
				}
				if got.code != want.code {
					t.Fatalf("exit %d, want %d\nstdout %.300s\nstderr %.600s", got.code, want.code, got.out, got.err)
				}
				words := got.err + got.out
				if !strings.Contains(words, broken.want) {
					t.Errorf("the diagnostic does not name what is wrong (%q):\n%.600s", broken.want, words)
				}
				if strings.Contains(got.out, "run_start") && want.code != 1 && !strings.Contains(c.name, "--follow") {
					t.Errorf("a command that refused the record printed a line of it:\n%.300s", got.out)
				}
				if want.tail != "" && !strings.Contains(got.err, want.tail) {
					t.Errorf("stderr lacks %s:\n%.600s", want.tail, got.err)
				}
			})
		}
	}
}

// TestRecordCommandsThatWalkTheChainNameTheMissingSegment: the commands that check the chain as they read (verify,
// follow, the receipt's check) end in a finding or an error that names the segment the run directory goes past.
func TestRecordCommandsThatWalkTheChainNameTheMissingSegment(t *testing.T) {
	f := newSegmentedFixture(t)
	f.anchor(t)
	ledgertest.SplitRecord(t, f.dir, 3)
	ledgertest.DropSegment(t, f.dir, 1)
	for _, args := range [][]string{
		{"events", "{id}", "--verify"},
		{"events", "{id}", "--verify", "--json"},
		{"events", "{id}", "--follow"},
		{"receipt", "{id}", "--verify"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			o := f.run(t, args)
			if o.code == 0 {
				t.Fatalf("exit 0 over a record with a missing segment\n%s", o.out)
			}
			if !strings.Contains(o.out+o.err, "segment events.000001.jsonl is missing") && !strings.Contains(o.out+o.err, "hash chain broken") {
				t.Fatalf("no finding about the hole (exit %d)\nstdout %s\nstderr %s", o.code, o.out, o.err)
			}
		})
	}
}

// TestListingsShowADamagedRunAndTheOthers: over many runs, one with a segment missing is reported as damaged, with the
// reason, and the others are listed: never a listing that fails, or hides the readable runs, because one run is damaged.
// The exit is 125 because the table is missing a run.
func TestListingsShowADamagedRunAndTheOthers(t *testing.T) {
	f := newSegmentedFixture(t)
	f.anchor(t)
	good := []string{endedRunAs(t, f.root, [32]byte{1}, "alpha", time.Now()), endedRunAs(t, f.root, [32]byte{2}, "beta", time.Now())}
	ledgertest.SplitRecord(t, f.dir, 3)
	ledgertest.DropSegment(t, f.dir, 1)
	for _, args := range [][]string{{"session", "list"}, {"status", "--all"}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			o := f.run(t, args)
			if o.code != 125 {
				t.Errorf("exit %d, want 125 (the table is missing a run)", o.code)
			}
			if !strings.Contains(o.err, f.id) || !strings.Contains(o.err, "segment events.000001.jsonl is missing") {
				t.Errorf("stderr does not name the damaged run and why:\n%.600s", o.err)
			}
			for _, id := range good {
				if !strings.Contains(o.out, id[len(id)-4:]) && !strings.Contains(o.out, id) {
					t.Errorf("the readable run %s is not listed:\n%s", id, o.out)
				}
			}
			if strings.Contains(o.out, "retriever") && args[0] == "status" {
				t.Errorf("the damaged run was listed as if it were read:\n%s", o.out)
			}
		})
	}
	if o := f.run(t, []string{"session", "list"}); !strings.Contains(o.out, "damaged") {
		t.Errorf("session list does not show the run as damaged:\n%s", o.out)
	}
}
