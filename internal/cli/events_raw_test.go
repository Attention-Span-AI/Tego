// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	chainvectors "github.com/attention-span-ai/tego/spec/record/v1/vectors/chain"
)

// vectorRecord is the events.jsonl of the shared chain vector named name, and its run directory's name.
func vectorRecord(t *testing.T, name string) (dir string, data []byte) {
	t.Helper()
	vs, err := chainvectors.Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range vs {
		if strings.HasPrefix(v.File, name) {
			b, ok, err := v.Events()
			if err != nil || !ok {
				t.Fatalf("%s: %v %v", v.File, ok, err)
			}
			return v.Dir, b
		}
	}
	t.Fatalf("no vector %s", name)
	return "", nil
}

// writeRecord makes the run folder name under a fresh ledger root and writes data into it as one file, or cut after its
// first line into two segment files (the first line is run_start: a split run starts with it alone).
func writeRecord(t *testing.T, name string, data []byte, split bool) string {
	t.Helper()
	dir := filepath.Join(gcRoot(t), name)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	parts := map[string][]byte{ledger.EventsFile: data}
	if split {
		i := bytes.IndexByte(data, '\n') + 1
		parts = map[string][]byte{ledger.SegmentName(0): data[:i], ledger.SegmentName(1): data[i:]}
	}
	for n, b := range parts {
		if err := os.WriteFile(filepath.Join(dir, n), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// TestEventsRawIsTheStoredBytes: `tego events <run> --raw` prints the record's bytes as they are stored, joined in order
// for a record kept as segment files, for the three records `--json` does not reproduce: one whose last line has no final
// newline (`--json` adds one), one with a torn tail (`--json` drops it) and one with a line of a newer record version
// (`--json` skips it). It is what the CI step puts in the bundle, so the bytes must be the receipt's `chain.bytes`.
func TestEventsRawIsTheStoredBytes(t *testing.T) {
	cases := []struct {
		name   string
		vector string
		edit   func([]byte) []byte
	}{
		{"the last line has no final newline", "001-", func(b []byte) []byte { return bytes.TrimSuffix(b, []byte("\n")) }},
		{"a torn tail", "004-", func(b []byte) []byte { return b }},
		{"a line of a newer version", "005-", func(b []byte) []byte { return b }},
	}
	for _, c := range cases {
		for _, split := range []bool{false, true} {
			layout := "one file"
			if split {
				layout = "segments"
			}
			t.Run(c.name+", "+layout, func(t *testing.T) {
				name, data := vectorRecord(t, c.vector)
				data = c.edit(data)
				writeRecord(t, name, data, split)
				code, out, errs := run(t, "events", name, "--raw")
				if code != identity.ExitOK || out != string(data) {
					t.Fatalf("--raw: exit %d, stderr %q\n got %q\nwant %q", code, errs, out, data)
				}
				// The lines view is not the record's bytes, which is why the CI step does not use it.
				if _, js, _ := run(t, "events", name, "--json"); js == string(data) {
					t.Errorf("--json reproduces this record, so the case proves nothing: %q", js)
				}
			})
		}
	}
}

// TestEventsRawRefusesABrokenRecord: a missing segment, a segment that does not end in a newline before another that has
// bytes, and events.jsonl beside segments are not exported: the command fails and prints no byte.
func TestEventsRawRefusesABrokenRecord(t *testing.T) {
	name, data := vectorRecord(t, "001-")
	i := bytes.IndexByte(data, '\n') + 1
	j := i + bytes.IndexByte(data[i:], '\n') + 1
	for _, c := range []struct {
		name  string
		files map[string][]byte
		code  int
		want  string
	}{
		{"a hole", map[string][]byte{ledger.SegmentName(0): data[:i], ledger.SegmentName(2): data[i:]}, identity.ExitFinding, "segment events.000001.jsonl is missing"},
		{"the first segment missing", map[string][]byte{ledger.SegmentName(1): data}, identity.ExitFinding, "the first segment"},
		{"a segment without its final newline", map[string][]byte{ledger.SegmentName(0): data[:i-1], ledger.SegmentName(1): data[i-1:]}, identity.ExitFinding, "does not end in a newline"},
		{"events.jsonl beside segments", map[string][]byte{ledger.EventsFile: data[:j], ledger.SegmentName(0): data[j:]}, identity.ExitError, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := filepath.Join(gcRoot(t), name)
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			for n, b := range c.files {
				if err := os.WriteFile(filepath.Join(dir, n), b, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			code, out, errs := run(t, "events", name, "--raw")
			if code != c.code || out != "" || !strings.Contains(errs, c.want) {
				t.Errorf("exit %d (want %d), stdout %q, stderr %q (want %q)", code, c.code, out, errs, c.want)
			}
		})
	}
	if code, _, errs := run(t, "events", name, "--raw", "--json"); code != identity.ExitUsage || !strings.Contains(errs, "--raw takes no other flag") {
		t.Errorf("--raw --json: exit %d, %q", code, errs)
	}
}
