// SPDX-License-Identifier: AGPL-3.0-only

package ledger

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// TestVerifyAlongIsVerify: the chain check that rides the one pass a view makes over the record (Reader.VerifyAlong) gives
// what Verify gives, report and error, over a run as written and over each way a record can be damaged: so tego run's end
// summary reads the ledger once for its receipt and its "chain verified", not twice.
func TestVerifyAlongIsVerify(t *testing.T) {
	type mutate func(t *testing.T, dir string)
	edit := func(f func(b []byte) []byte) mutate {
		return func(t *testing.T, dir string) {
			t.Helper()
			path := filepath.Join(dir, EventsFile)
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, f(b), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	dropLines := func(n int) mutate {
		return edit(func(b []byte) []byte {
			lines := bytes.SplitAfter(b, []byte("\n"))
			return bytes.Join(lines[:len(lines)-1-n], nil)
		})
	}
	for _, c := range []struct {
		name   string
		mutate mutate
		noAnch bool // verify without an anchor
		empty  bool // an anchor with no line for the run
	}{
		{name: "as written"},
		{name: "as written, no anchor", noAnch: true},
		{name: "no anchor line", empty: true},
		{name: "last line dropped", mutate: dropLines(1)},
		{name: "three lines dropped", mutate: dropLines(3)},
		{name: "a line altered", mutate: edit(func(b []byte) []byte {
			i := bytes.Index(b, []byte(`"why":"e1"`))
			b[i+len(`"why":"e`)] = '9'
			return b
		})},
		{name: "bytes after run_end", mutate: edit(func(b []byte) []byte { return append(b, `{"v":1,"seq":9`...) })},
		{name: "garbage after run_end", mutate: edit(func(b []byte) []byte { return append(b, "garbage\n"...) })},
		{name: "NUL tail", mutate: edit(func(b []byte) []byte { return append(b, make([]byte, 64)...) })},
		{name: "torn last line", mutate: edit(func(b []byte) []byte { return b[:len(b)-10] }), noAnch: true},
		{name: "a line twice", mutate: edit(func(b []byte) []byte {
			lines := bytes.SplitAfter(b, []byte("\n"))
			return bytes.Join(append(lines[:3:3], lines[2:]...), nil)
		})},
		{name: "empty record", mutate: edit(func([]byte) []byte { return nil })},
		{name: "a newer version's line", mutate: func(t *testing.T, dir string) {
			t.Helper()
			spliceVersionLine(t, dir, 2, "2", `"run":"`+testRef.ID+`","kind":"hologram","ts":"2031-01-01T00:00:00Z"`)
		}},
		{name: "split into segments", mutate: func(t *testing.T, dir string) {
			t.Helper()
			b := recordOf(t, dir)
			writeSegmented(t, dir, b, lineCuts(b)[:2])
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir, anchor := closedRun(t, 3)
			if c.mutate != nil {
				c.mutate(t, dir)
			}
			var a ChainAnchor = anchor
			switch {
			case c.noAnch:
				a = nil
			case c.empty:
				a = &memAnchor{}
			}
			want, wantErr := verifyErr(t, dir, a)

			r, err := OpenReader(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = r.Close() }()
			r.SkipNewerVersions()
			v, b := r.VerifyAlong(), r.Bind()
			events := iterWords(r) // a view that reads the whole record, as the receipt does
			// The view and the binder take the event and the check the Verifier made of a line: each must still give what it
			// gives in a pass of its own.
			alone, err := OpenReader(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = alone.Close() }()
			alone.SkipNewerVersions()
			if want := iterWords(alone); !reflect.DeepEqual(events, want) {
				t.Errorf("the view beside the checks\n got  %q\n want %q", events, want)
			}
			ab := alone.Bind()
			iterWords(alone)
			if got, want := b.Bound(), ab.Bound(); fmt.Sprint(got) != fmt.Sprint(want) {
				t.Errorf("bound beside the Verifier\n got  %+v\n want %+v", got, want)
			}
			got, gotErr := v.Finish(context.Background(), a)
			if !reflect.DeepEqual(got, want) {
				t.Errorf("report\n along  %+v\n verify %+v", got, want)
			}
			if (gotErr == nil) != (wantErr == nil) || (gotErr != nil && gotErr.Error() != wantErr.Error()) {
				t.Errorf("error\n along  %v\n verify %v", gotErr, wantErr)
			}
		})
	}
}

// iterWords is what one Iter pass over r yields, event by event and its error, in words.
func iterWords(r *Reader) []string {
	var out []string
	for e, err := range r.Iter() {
		if err != nil {
			return append(out, "error: "+err.Error())
		}
		line, err := e.MarshalLine()
		out = append(out, fmt.Sprintf("%s %v", line, err))
	}
	return out
}

// TestOnePassDecodesALineOnce: the chain check, the binding and the view of one pass read each line's JSON once between
// them, not once each. Decode is nearly all of what a pass allocates, so the count of allocations tells: with both
// checks a line costs its one decode and the check's few, far from a second decode.
func TestOnePassDecodesALineOnce(t *testing.T) {
	const lines = 400
	dir, _ := closedRun(t, lines)
	perLine := func(checks bool) float64 {
		return testing.AllocsPerRun(5, func() {
			r, err := OpenReader(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = r.Close() }()
			if checks {
				r.VerifyAlong()
				r.Bind()
			}
			for _, err := range r.Iter() {
				if err != nil {
					t.Fatal(err)
				}
			}
		}) / lines
	}
	view, all := perLine(false), perLine(true)
	t.Logf("allocations a line: the view alone %.1f, with both checks %.1f", view, all)
	// Measured: 1.7 times the view (2.0 in a race build), and 3.3 (4.0) when each of the three decodes for itself.
	if all > view*2.4 {
		t.Errorf("a pass with both checks allocates %.1f times a line, the view alone %.1f: a line is decoded more than once", all, view)
	}
}

// TestVerifyAlongReadsAgainWhenThePassStoppedShort: a view that stops before the end of the record leaves the walk short,
// and Finish then answers as Verify does, from a read of its own.
func TestVerifyAlongReadsAgainWhenThePassStoppedShort(t *testing.T) {
	dir, anchor := closedRun(t, 3)
	want, wantErr := verifyErr(t, dir, anchor)
	r, err := OpenReader(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	v := r.VerifyAlong()
	n := 0
	for range r.Lines() {
		if n++; n == 2 {
			break
		}
	}
	got, gotErr := v.Finish(context.Background(), anchor)
	if gotErr != nil || wantErr != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("a short pass: %+v %v, Verify %+v %v", got, gotErr, want, wantErr)
	}
}
