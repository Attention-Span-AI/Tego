// SPDX-License-Identifier: AGPL-3.0-only

package receipt

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestShortReceiptListsTheProjectsFilesAndCountsTheRest: what a person looks for is what the run did to the project, so
// the short layout lists that, and counts the agent's own folder and the temporary files a line each, whole.
func TestShortReceiptListsTheProjectsFilesAndCountsTheRest(t *testing.T) {
	var cache []string
	for i := range 40 {
		cache = append(cache, fmt.Sprintf("/w/.tego/tmp/node-compile-cache/%d", i))
	}
	written := append(append([]string{"/w/.tego/pi/models-store.json", "/w/.tego/pi/sessions/a.jsonl"}, cache...), "/w/made.txt")
	rc := &Receipt{Cwd: "/w", Files: Files{Recorded: true, Written: written,
		Created: []string{"/w/.tego/pi", "/w/.tego/tmp/jiti", "/w/made.txt"}, Deleted: []string{"/w/.tego/pi/auth.json.lock"},
		Renamed: []Rename{{From: "/w/.tego/pi/a.tmp", To: "/w/.tego/pi/a"}, {From: "/w/b.tmp", To: "/w/b"}}}}
	rc.Run = "r-1"
	var b strings.Builder
	if err := rc.Short(&b); err != nil {
		t.Fatal(err)
	}
	want := `
Files written
  43 written, 3 created, 1 deleted, 2 renamed.
    Wrote made.txt
    Created made.txt
    Renamed b.tmp to b
    In Pi's own folder: 2 written, 1 created, 1 deleted, 1 renamed
    Temporary files: 40 written, 1 created
  tego events r-1 --kind fs lists every path.
`
	if !strings.Contains(b.String(), want) {
		t.Errorf("got\n%s\nwant %s", b.String(), want)
	}
	b.Reset()
	if err := rc.Text(&b); err != nil || !strings.Contains(b.String(), "    Wrote .tego/tmp/node-compile-cache/0\n") {
		t.Errorf("the whole layout lists paths as it did: %v\n%s", err, b.String())
	}
}

// TestShortReceiptNamesWhatAnAgentRunsLater: a file an agent runs code from later is the one a person must see, so it
// is listed by path, first, wherever it is; it is never only counted, in the receipt or in the closing line.
func TestShortReceiptNamesWhatAnAgentRunsLater(t *testing.T) {
	var ordinary []string
	for i := range 40 {
		ordinary = append(ordinary, fmt.Sprintf("/w/src/%d.go", i))
	}
	with := func(p string) []string { return append(slices.Clone(ordinary), p) }
	for _, folder := range []string{"/w/.tego/pi", "/h/.claude"} {
		extension, settings, session := folder+"/extensions/x.js", folder+"/settings.json", folder+"/sessions/a.jsonl"
		if folder == "/h/.claude" {
			extension = folder + "/hooks/x.sh"
		}
		name := (&Receipt{Cwd: "/w"}).shortPath
		for _, tc := range []struct {
			what  string
			files Files
			want  string
			apart bool
		}{
			{"a written extension", Files{Written: with(extension)}, "    Wrote " + name(extension) + "\n", false},
			{"a created settings file", Files{Created: with(settings)}, "    Created " + name(settings) + "\n", false},
			{"a deleted settings file", Files{Deleted: with(settings)}, "    Deleted " + name(settings) + "\n", false},
			{"a rename onto it", Files{Renamed: renamesOnto(ordinary, folder+"/settings.tmp", settings)},
				"    Renamed " + name(folder+"/settings.tmp") + " to " + name(settings) + "\n", false},
			{"a rename away from it", Files{Renamed: renamesOnto(ordinary, settings, folder+"/old.json")},
				"    Renamed " + name(settings) + " to " + name(folder+"/old.json") + "\n", false},
			{"a session file", Files{Written: with(session)}, "own folder: 1 written\n", true},
		} {
			tc.files.Recorded = true
			rc := &Receipt{Cwd: "/w", Files: tc.files}
			rc.Run = "r-1"
			var b strings.Builder
			if err := rc.Short(&b); err != nil {
				t.Fatal(err)
			}
			if got := b.String(); !strings.Contains(got, tc.want) || strings.Contains(got, "own folder:") != tc.apart {
				t.Errorf("%s, %s: want %q (counted apart: %v) in\n%s", folder, tc.what, tc.want, tc.apart, got)
			}
			if len(tc.files.Written) == 0 {
				continue
			}
			want := "41 files"
			if tc.apart {
				want = "40 files, and 1 in "
			}
			if got := rc.WroteWords(); !strings.HasPrefix(got, want) || strings.Contains(got, "own folder") != tc.apart {
				t.Errorf("%s, %s: the closing line says %q, want %q", folder, tc.what, got, want)
			}
		}
	}
}

// renamesOnto is a rename of each of the project's files and, last, the one from from to to.
func renamesOnto(ordinary []string, from, to string) []Rename {
	var renames []Rename
	for _, p := range ordinary {
		renames = append(renames, Rename{From: p + ".tmp", To: p})
	}
	return append(renames, Rename{From: from, To: to})
}

// TestShortReceiptListsEqualRefusalsOnce: the same action refused again and again is one line with its count and its
// first and last time, so what differs is not pushed past the end of the list.
func TestShortReceiptListsEqualRefusalsOnce(t *testing.T) {
	at := time.Date(2026, 12, 23, 18, 10, 25, 0, time.UTC)
	old := receiptClock
	receiptClock = func() *time.Location { return time.UTC }
	t.Cleanup(func() { receiptClock = old })
	refused := func(sec int, op, target string) Refusal {
		return Refusal{TS: at.Add(time.Duration(sec) * time.Second), Kind: "fs", Op: op, Target: target, Rule: "unmatched", Reason: "write-outside-contract"}
	}
	var list []Refusal
	for i := range 12 {
		list = append(list, refused(i, "open", "/h/again"))
	}
	list = append(list, refused(20, "open", "/h/outside.txt"), refused(21, "mkdir", "/h/again"))
	rc := &Receipt{Cwd: "/w"}
	rc.Run, rc.Refusals = "r-1", Refusals{Total: len(list), List: list}
	short := func() string {
		var b strings.Builder
		if err := rc.Short(&b); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	got := short()
	for _, want := range []string{
		"    18:10:25  open /h/again  no rule allows it (write-outside-contract), 12 times, last 18:10:36\n",
		"    18:10:45  open /h/outside.txt  no rule allows it (write-outside-contract)\n",
		"    18:10:46  mkdir /h/again  no rule allows it (write-outside-contract)\n",
		"    tego events r-1 --verdict refused lists them all\n",
		"  Tego refused 14 actions.\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("want %q in\n%s", want, got)
		}
	}
	// A list the receipt cut short says what it could not count.
	rc.Refusals.Total, rc.Refusals.ListTruncated = 500, true
	got = short()
	for _, want := range []string{"12 times or more, last 18:10:36", "and 486 more; tego events r-1 --verdict refused lists them all"} {
		if !strings.Contains(got, want) {
			t.Errorf("want %q in\n%s", want, got)
		}
	}
}
