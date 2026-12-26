// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// splitRunDir turns the one-file record of dir into two segment files (the first line, then the rest) and removes
// events.jsonl: a run a later release splits (CHAIN.md §1a). chain.log, the lock and every other file stay.
func splitRunDir(t *testing.T, dir string) (first, second string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, ledger.EventsFile))
	if err != nil {
		t.Fatal(err)
	}
	cut := bytes.IndexByte(data, '\n') + 1
	first, second = filepath.Join(dir, ledger.SegmentName(0)), filepath.Join(dir, ledger.SegmentName(1))
	if err := os.WriteFile(first, data[:cut], 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(second, data[cut:], 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, ledger.EventsFile)); err != nil {
		t.Fatal(err)
	}
	return first, second
}

// TestKeptReceiptOfASplitRunIsBinding4: a run whose record is split into two segments keeps a receipt of binding 4,
// the very bytes `tego receipt --json` prints, that `--check` and `--verify` both take; one byte changed in a segment
// fails `--verify` on the chain, before the kept copy is looked at; the last segment removed fails it the same way, and the first removed is a record that is not whole, so no receipt is made from what is left.
func TestKeptReceiptOfASplitRunIsBinding4(t *testing.T) {
	id, dir, anchor, res := keptRun(t)
	first, second := splitRunDir(t, dir)
	s, warn := finishKeeping(t.Context(), anchor, res)
	if warn != "" || s == nil || s.kept == nil {
		t.Fatalf("kept %v, warning %q", s != nil && s.kept != nil, warn)
	}
	path := filepath.Join(dir, ledger.ReceiptFile)
	kept, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		Binding struct {
			V     int `json:"v"`
			Chain struct {
				Segments int `json:"segments"`
				Bytes    int `json:"bytes"`
			} `json:"chain"`
		} `json:"binding"`
	}
	if err := json.Unmarshal(kept, &m); err != nil || m.Binding.V != 4 || m.Binding.Chain.Segments != 2 {
		t.Fatalf("the kept receipt of a split run: %v\n%s", err, kept)
	}
	if code, out, errs := run(t, "receipt", id, "--json"); code != identity.ExitOK || out != string(kept) {
		t.Fatalf("kept bytes differ from `tego receipt --json` (exit %d, stderr %q)\nkept %s\nnow  %s", code, errs, kept, out)
	}
	if code, out, errs := run(t, "receipt", "--check", path, dir); code != identity.ExitOK {
		t.Fatalf("--check: exit %d\n%s\n%s", code, out, errs)
	}
	if code, out, errs := run(t, "receipt", "--check", path, second); code != identity.ExitOK {
		t.Fatalf("--check naming a segment: exit %d\n%s\n%s", code, out, errs)
	}
	code, out, errs := run(t, "receipt", id, "--verify")
	if code != identity.ExitOK || !strings.Contains(out, "Chain: ") || !strings.Contains(out, "Kept receipt: "+path+" matches the record.") {
		t.Fatalf("--verify: exit %d\nstdout %s\nstderr %s", code, out, errs)
	}

	orig, err := os.ReadFile(second)
	if err != nil {
		t.Fatal(err)
	}
	changed := bytes.Replace(orig, []byte(`"kind":"run_end"`), []byte(`"kind":"run_enD"`), 1)
	if bytes.Equal(changed, orig) {
		t.Fatalf("no run_end in %s", orig)
	}
	if err := os.WriteFile(second, changed, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, errs := run(t, "receipt", id, "--verify"); code != identity.ExitFinding || !strings.Contains(errs, "does not verify") {
		t.Errorf("a changed segment: exit %d\nstdout %s\nstderr %s", code, out, errs)
	}
	if err := os.Remove(second); err != nil {
		t.Fatal(err)
	}
	if code, out, errs := run(t, "receipt", id, "--verify"); code != identity.ExitFinding || !strings.Contains(errs, "does not verify") {
		t.Errorf("a missing last segment: exit %d\nstdout %s\nstderr %s", code, out, errs)
	}
	if err := os.WriteFile(second, orig, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(first); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := run(t, "receipt", id, "--verify"); code != 125 || !strings.Contains(errs, "the record is not whole") {
		t.Errorf("a missing first segment: exit %d, stderr %s", code, errs)
	}
}

// TestKeptReceiptOfASplitRunInALaterFormIsUnchecked: a kept copy of a binding this tego does not read (here 5, as 4 is
// to an older tego) is exit 125 with the words of a later form: the record verified, only the copy is unchecked.
func TestKeptReceiptOfASplitRunInALaterFormIsUnchecked(t *testing.T) {
	id, dir, anchor, res := keptRun(t)
	splitRunDir(t, dir)
	if s, warn := finishKeeping(t.Context(), anchor, res); warn != "" || s == nil || s.kept == nil {
		t.Fatalf("not kept: %q", warn)
	}
	path := filepath.Join(dir, ledger.ReceiptFile)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, bytes.Replace(data, []byte(`"v": 4`), []byte(`"v": 5`), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs := run(t, "receipt", id, "--verify")
	if code != 125 || !strings.Contains(errs, "was made in a form this tego does not read") ||
		!strings.Contains(errs, "binding v 5, which another release of tego made: this tego reads binding v 1, 2, 3 and 4") {
		t.Errorf("exit %d\nstdout %s\nstderr %s", code, out, errs)
	}
}

// TestSplitRecordExportIsTheJoinedRecord: what the CI step puts in a bundle for a split run. `tego events <run> --json`
// prints the stored lines byte for byte, so for a split record it prints the segment files joined in order, and
// nothing else; the receipt `tego receipt <folder> --json` makes from that one file is binding 2 with the bytes, sha256,
// line count and head of the split receipt's chain (and no segments), which `--check` takes against the file. That is
// the bundle the unchanged verifier reads: one ordinary events.jsonl.
func TestSplitRecordExportIsTheJoinedRecord(t *testing.T) {
	id, dir, anchor, res := keptRun(t)
	first, second := splitRunDir(t, dir)
	if s, warn := finishKeeping(t.Context(), anchor, res); warn != "" || s == nil || s.kept == nil {
		t.Fatalf("not kept: %q", warn)
	}
	var want []byte
	for _, name := range []string{first, second} {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		want = append(want, b...)
	}
	code, out, errs := run(t, "events", id, "--json")
	if code != identity.ExitOK || out != string(want) {
		t.Fatalf("events --json (exit %d, stderr %q) is not the joined record\n got %q\nwant %q", code, errs, out, want)
	}

	bundle := filepath.Join(t.TempDir(), "run")
	if err := os.Mkdir(bundle, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundle, ledger.EventsFile), []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
	code, exported, errs := run(t, "receipt", bundle, "--json")
	if code != identity.ExitOK {
		t.Fatalf("receipt of the export: exit %d: %s", code, errs)
	}
	type chain struct {
		Bytes    int    `json:"bytes"`
		SHA256   string `json:"sha256"`
		Lines    int    `json:"lines"`
		Head     string `json:"head"`
		Segments int    `json:"segments"`
	}
	read := func(raw []byte) (int, chain) {
		var m struct {
			Binding struct {
				V     int   `json:"v"`
				Chain chain `json:"chain"`
			} `json:"binding"`
		}
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		return m.Binding.V, m.Binding.Chain
	}
	kept, err := os.ReadFile(filepath.Join(dir, ledger.ReceiptFile))
	if err != nil {
		t.Fatal(err)
	}
	vSplit, cSplit := read(kept)
	vFile, cFile := read([]byte(exported))
	if vSplit != 4 || vFile != 2 || cFile.Segments != 0 || cSplit.Segments != 2 {
		t.Fatalf("bindings: split v %d (%d segments), export v %d (%d segments)", vSplit, cSplit.Segments, vFile, cFile.Segments)
	}
	cSplit.Segments = 0
	if cSplit != cFile {
		t.Errorf("chain of the split receipt %+v, of the exported file %+v", cSplit, cFile)
	}
	receiptPath := filepath.Join(t.TempDir(), "receipt.json")
	if err := os.WriteFile(receiptPath, []byte(exported), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, errs := run(t, "receipt", "--check", receiptPath, bundle); code != identity.ExitOK {
		t.Errorf("--check of the export's receipt: exit %d\n%s\n%s", code, out, errs)
	}
	// The split receipt against the export is not a pass: the bytes agree, the layout the receipt binds does not.
	keptPath := filepath.Join(dir, ledger.ReceiptFile)
	if code, out, _ := run(t, "receipt", "--check", keptPath, bundle); code != identity.ExitFinding || !strings.Contains(out, "the record is one file") {
		t.Errorf("--check of the split receipt against the export: exit %d\n%s", code, out)
	}
}

// TestReceiptVerifyIsOnePass: `tego receipt <run> --verify` computes the receipt it prints and checks the chain in one
// pass over the same descriptors, so the chain it reports is the chain of the bytes the receipt was made from. The test
// puts another record under the run's names between the receipt's pass and the anchor's resolution (which runs after the
// receipt is made and before the chain is checked) and requires that the receipt is not vouched for by the chain of
// the record now on disk. The run is checked kept as one file and as segment files; each file is replaced by a rename.
func TestReceiptVerifyIsOnePass(t *testing.T) {
	for _, layout := range []string{"one file", "segments"} {
		t.Run(layout, func(t *testing.T) {
			id, dir := verifiedRun(t)
			root := filepath.Dir(dir)
			other := endedRun(t, root, time.Now().Add(time.Second))
			forged, err := os.ReadFile(filepath.Join(root, other, ledger.EventsFile))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.RemoveAll(filepath.Join(root, other)); err != nil {
				t.Fatal(err)
			}
			truth, err := os.ReadFile(filepath.Join(dir, ledger.EventsFile))
			if err != nil {
				t.Fatal(err)
			}
			cut := func(b []byte) [][]byte {
				i := bytes.IndexByte(b, '\n') + 1
				return [][]byte{b[:i], b[i:]}
			}
			names := []string{ledger.EventsFile}
			files := func(b []byte) [][]byte { return [][]byte{b} }
			if layout == "segments" {
				names = []string{ledger.SegmentName(0), ledger.SegmentName(1)}
				files = cut
				if err := os.Remove(filepath.Join(dir, ledger.EventsFile)); err != nil {
					t.Fatal(err)
				}
			}
			side := filepath.Join(t.TempDir(), "true")
			if err := os.Mkdir(side, 0o700); err != nil {
				t.Fatal(err)
			}
			for i, b := range files(truth) {
				if err := os.WriteFile(filepath.Join(side, names[i]), b, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			for i, b := range files(forged) {
				if err := os.WriteFile(filepath.Join(dir, names[i]), b, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			prev, swapped := anchorPath, false
			t.Cleanup(func() { anchorPath = prev })
			anchorPath = func(m *config.Machine) (string, error) {
				for _, n := range names { // the true record takes the names back, as new files
					if err := os.Rename(filepath.Join(side, n), filepath.Join(dir, n)); err != nil {
						t.Error(err)
					}
				}
				swapped = true
				return prev(m)
			}
			code, out, errs := run(t, "receipt", id, "--verify")
			if !swapped {
				t.Fatal("the swap did not run: the test proves nothing")
			}
			if code == identity.ExitOK || strings.Contains(out, "Chain: ") {
				t.Errorf("a receipt of one record printed beside the chain of another: exit %d\nstdout %s\nstderr %s", code, out, errs)
			}
		})
	}
}
