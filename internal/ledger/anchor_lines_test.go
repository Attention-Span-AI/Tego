// SPDX-License-Identifier: AGPL-3.0-only

package ledger

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	linesRunA = "r-3f9c2a1b-0dnnqhl2q6800-k7m2aa"
	linesRunB = "r-3f9c2a1b-0dnnqhl2q6801-k7m2ab"
	linesRunC = "r-3f9c2a1b-0dnnqhl2q6802-k7m2ac"
)

func headOf(c string) string { return strings.Repeat(c, 64) }

// TestAnchorLines: the lines of chain.log in the order they were appended; a run named again keeps its first place and is
// marked, never moved to the end; two heads for one run, a line that is no anchor line and a torn tail are as AnchorHeads
// reads them. No later line moves a run: a run's late or repeated line is a doubt for whoever reads order from the file.
func TestAnchorLines(t *testing.T) {
	line := func(run, head string) string { return run + " " + head + "\n" }
	for _, c := range []struct {
		name    string
		body    *string
		want    []AnchorLine
		corrupt bool
	}{
		{name: "no file"},
		{name: "an empty file", body: new("")},
		{name: "in order", body: new(line(linesRunA, headOf("a")) + line(linesRunB, headOf("b")) + line(linesRunC, headOf("c"))),
			want: []AnchorLine{{linesRunA, headOf("a"), false, 0, 0}, {linesRunB, headOf("b"), false, 1, 1}, {linesRunC, headOf("c"), false, 2, 2}}},
		{name: "a line repeated with its head stays at its first place",
			body: new(line(linesRunA, headOf("a")) + line(linesRunB, headOf("b")) + line(linesRunA, headOf("a"))),
			want: []AnchorLine{{linesRunA, headOf("a"), true, 0, 2}, {linesRunB, headOf("b"), false, 1, 1}}},
		{name: "a line repeated twice", body: new(line(linesRunA, headOf("a")) + line(linesRunA, headOf("a")) + line(linesRunA, headOf("a"))),
			want: []AnchorLine{{linesRunA, headOf("a"), true, 0, 2}}},
		{name: "two heads for one run", body: new(line(linesRunA, headOf("a")) + line(linesRunA, headOf("b"))), corrupt: true},
		{name: "a torn last line is left out", body: new(line(linesRunA, headOf("a")) + linesRunB + " " + headOf("b")),
			want: []AnchorLine{{linesRunA, headOf("a"), false, 0, 0}}},
		{name: "a line with no head", body: new(linesRunA + "\n"), corrupt: true},
		{name: "a line that names no run", body: new("not-a-run " + headOf("a") + "\n"), corrupt: true},
		{name: "a head that is no digest", body: new(linesRunA + " abc\n"), corrupt: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "chain.log")
			if c.body != nil {
				if err := os.WriteFile(path, []byte(*c.body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			got, err := AnchorLines(path)
			if c.corrupt {
				if !errors.Is(err, ErrCorruptLedger) {
					t.Fatalf("AnchorLines = %v, %v; want ErrCorruptLedger", got, err)
				}
				return
			}
			if err != nil || len(got) != len(c.want) {
				t.Fatalf("AnchorLines = %+v, %v; want %+v", got, err, c.want)
			}
			for i := range got {
				if got[i] != c.want[i] {
					t.Fatalf("line %d = %+v, want %+v", i, got[i], c.want[i])
				}
			}
		})
	}
}
