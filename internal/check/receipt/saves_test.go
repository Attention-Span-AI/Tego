// SPDX-License-Identifier: AGPL-3.0-only

package receipt

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// savesAsRename is n saves the way Python's bytecode cache, editors and git write a file in one step: an exclusive
// create of a temporary name, then a rename onto the file. name gives the file of save i.
func savesAsRename(n int, name func(int) string) []line {
	fsl := func(p record.FSPayload) line {
		return line{kind: record.KindFS, at: 1, verdict: record.VerdictAllow, rule: "w", payload: p}
	}
	lines := []line{start("off", true)}
	for i := range n {
		tmp := fmt.Sprintf("%s.%d", name(i), 1000+i)
		lines = append(lines,
			fsl(record.FSPayload{Op: record.FSOpen, Path: tmp, Flags: oWronly | oCreat | oExcl}),
			fsl(record.FSPayload{Op: record.FSRename, Path: tmp, Path2: name(i)}))
	}
	return append(lines, end(time.Second, 0))
}

// TestManySavesByRenameAreAllCounted: the temporary name of a save leaves the lists when its rename is read, so more
// saves than a list holds neither empty the counts nor fill the lists with temporary names.
func TestManySavesByRenameAreAllCounted(t *testing.T) {
	distinct := func(i int) string { return fmt.Sprintf("/p/pkg/m%d.pyc", i) }
	for _, tc := range []struct {
		name    string
		saves   int
		file    func(int) string
		written int
		cut     bool
		inShort string
	}{
		{"fewer than a list holds", 600, distinct, 600, false, "Wrote 600 files, created 0, deleted 0, renamed 0."},
		{"more than a list holds", MaxPaths + 200, distinct, MaxPaths, true,
			"Wrote at least 1000 files, created 0, deleted 0, renamed 0."},
		{"one file saved over and over", MaxPaths + 200, func(int) string { return "/p/state.json" }, 1, false,
			"Wrote 1 file: state.json."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc := compute(t, savesAsRename(tc.saves, tc.file), Options{})
			f := rc.Files
			if len(f.Written) != tc.written || len(f.Renamed) != 0 || f.Truncated != tc.cut {
				t.Fatalf("written = %d, renamed = %d, truncated = %v; want %d, 0, %v", len(f.Written), len(f.Renamed), f.Truncated, tc.written, tc.cut)
			}
			for _, p := range f.Written {
				if !strings.HasSuffix(p, ".pyc") && !strings.HasSuffix(p, ".json") {
					t.Fatalf("a temporary name is listed: %s", p)
				}
			}
			var b bytes.Buffer
			if err := rc.Short(&b); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(b.String(), tc.inShort) {
				t.Errorf("the text lacks %q:\n%s", tc.inShort, b.String())
			}
		})
	}
}

// TestACutListIsCountedAsAtLeast: a list that stops at its cap gives a floor in every line that counts it.
func TestACutListIsCountedAsAtLeast(t *testing.T) {
	lines := []line{start("off", true)}
	for i := range MaxPaths + 5 {
		lines = append(lines, line{kind: record.KindFS, at: 1, verdict: record.VerdictAllow, rule: "w",
			payload: record.FSPayload{Op: record.FSUnlink, Path: fmt.Sprintf("/p/old/%d", i)}})
	}
	lines = append(lines, line{kind: record.KindFS, at: 1, verdict: record.VerdictAllow, rule: "w",
		payload: record.FSPayload{Op: record.FSOpen, Path: "/p/new", Flags: oWronly | oCreat}}, end(time.Second, 0))
	rc := compute(t, lines, Options{})
	var b bytes.Buffer
	if err := rc.Short(&b); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Wrote 1 file, created 0, deleted at least 1000, renamed 0.",
		"1 written, 0 created, at least 1000 deleted, 0 renamed."} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("the text lacks %q:\n%s", want, b.String())
		}
	}
	if s := rc.Summary(); !strings.Contains(s, "changed at least 1001 files") {
		t.Errorf("summary = %q", s)
	}
}
