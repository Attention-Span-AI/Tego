// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// newerRun is a run whose record a newer Tego wrote: its run_start names a revision above this build's, and the build
// that wrote it.
func newerRun(t *testing.T) (id string) {
	t.Helper()
	root, anchor := summaryHarness(t)
	id = summaryLedger(t, root, anchor)
	p := filepath.Join(root, id, "events.jsonl")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	first, _, _ := strings.Cut(string(b), "\n")
	e, err := record.Decode([]byte(first))
	if err != nil {
		t.Fatal(err)
	}
	var start record.RunStartPayload
	if err := e.DecodePayload(&start); err != nil {
		t.Fatal(err)
	}
	start.RecordMinor, start.TegoVersion = record.Minor+1, "v9.9.9-rc.1"
	if err := e.SetPayload(start); err != nil {
		t.Fatal(err)
	}
	line, err := e.MarshalLine()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, append(line, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	return id
}

// TestANewerTegosRecordIsSaidInPlainWordsAndIsNoCorruption: reading a record whose revision this Tego does not know says
// that a newer Tego wrote it, names both builds and both revisions, says it is not damaged, gives the line that updates
// Tego, and carries its own code [newer-record], never [ledger-corrupt]. The status is the one of every record that cannot
// be read, 125: a record that does not check out is 1.
func TestANewerTegosRecordIsSaidInPlainWordsAndIsNoCorruption(t *testing.T) {
	id := newerRun(t)
	for _, args := range [][]string{{"receipt", id}, {"events", id}, {"status", id}, {"events", id, "--verify"}, {"receipt", id, "--verify"}} {
		code, out, errs := run(t, args...)
		if code != identity.ExitError {
			t.Errorf("%v: exit %d, want %d\n%s%s", args, code, identity.ExitError, out, errs)
		}
		for _, want := range []string{"this record was written by a newer Tego (v9.9.9-rc.1", "reads records up to revision " + strconv.Itoa(record.Minor),
			"this record is revision " + strconv.Itoa(record.Minor+1), "It is not damaged.", "Update Tego, then read it again: " + installLine, "release candidate", "[newer-record]"} {
			if !strings.Contains(errs, want) {
				t.Errorf("%v: stderr lacks %q:\n%s", args, want, errs)
			}
		}
		for _, no := range []string{"ledger-corrupt", "corrupt", "unsupported revision"} {
			if strings.Contains(errs, no) {
				t.Errorf("%v: stderr says %q:\n%s", args, no, errs)
			}
		}
	}
}
