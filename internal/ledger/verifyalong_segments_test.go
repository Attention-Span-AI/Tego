// SPDX-License-Identifier: AGPL-3.0-only

package ledger

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// TestVerifyAlongAppliesTheNamingRules: over a record split into segment files, the chain check that rides a pass of
// Lines gives what Verify gives, report and error, for the two findings that only the names place (CHAIN.md §1a): a
// segment that has bytes and does not end in a newline before another that has bytes, and a hole in the indexes that only
// empty segments follow. Before the pass applied them it called both "verified".
func TestVerifyAlongAppliesTheNamingRules(t *testing.T) {
	split := func(t *testing.T, dir string, parts ...[]byte) {
		t.Helper()
		if err := os.Remove(filepath.Join(dir, EventsFile)); err != nil {
			t.Fatal(err)
		}
		for i, p := range parts {
			if err := os.WriteFile(filepath.Join(dir, SegmentName(i)), p, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, c := range []struct {
		name string
		cut  func(t *testing.T, dir string, data []byte)
	}{
		{"a segment without its final newline before one that has bytes", func(t *testing.T, dir string, data []byte) {
			i := bytes.IndexByte(data, '\n')
			split(t, dir, data[:i], data[i:]) // the first line, and a second file that starts with its newline
		}},
		{"a split with every segment whole", func(t *testing.T, dir string, data []byte) {
			i := bytes.IndexByte(data, '\n') + 1
			split(t, dir, data[:i], data[i:])
		}},
		{"a hole that only empty segments follow", func(t *testing.T, dir string, data []byte) {
			split(t, dir, data)
			if err := os.WriteFile(filepath.Join(dir, SegmentName(2)), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"a hole before a segment with bytes", func(t *testing.T, dir string, data []byte) {
			i := bytes.IndexByte(data, '\n') + 1
			split(t, dir, data[:i])
			if err := os.WriteFile(filepath.Join(dir, SegmentName(2)), data[i:], 0o600); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir, anchor := closedRun(t, 3)
			data, err := os.ReadFile(filepath.Join(dir, EventsFile))
			if err != nil {
				t.Fatal(err)
			}
			c.cut(t, dir, data)
			want, wantErr := verifyErr(t, dir, anchor)

			r, err := OpenReader(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = r.Close() }()
			v := r.VerifyAlong()
			for range r.Iter() {
			}
			got, gotErr := v.Finish(context.Background(), anchor)
			if !reflect.DeepEqual(got, want) {
				t.Errorf("report\n along  %+v\n verify %+v", got, want)
			}
			if (gotErr == nil) != (wantErr == nil) || (gotErr != nil && gotErr.Error() != wantErr.Error()) {
				t.Errorf("error\n along  %v\n verify %v", gotErr, wantErr)
			}
			if c.name != "a split with every segment whole" && wantErr == nil {
				t.Errorf("Verify accepts the record this test says it refuses")
			}
		})
	}
}
