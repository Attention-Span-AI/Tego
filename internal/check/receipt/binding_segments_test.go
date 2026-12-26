// SPDX-License-Identifier: AGPL-3.0-only

package receipt

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// splitRecord turns the one-file record of dir into segment files holding counts[0], counts[1], ... lines (the rest in
// a last one when counts do not cover it), and removes events.jsonl: the layout of a run a later release splits
// (CHAIN.md §1a). It returns the segment names in index order.
func splitRecord(t testing.TB, dir string, counts ...int) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, ledger.EventsFile))
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.SplitAfter(data, []byte("\n"))
	if len(lines[len(lines)-1]) == 0 {
		lines = lines[:len(lines)-1]
	}
	var names []string
	for i := 0; len(lines) > 0; i++ {
		n := len(lines)
		if i < len(counts) && counts[i] < n {
			n = counts[i]
		}
		name := ledger.SegmentName(i)
		if err := os.WriteFile(filepath.Join(dir, name), bytes.Join(lines[:n], nil), 0o600); err != nil {
			t.Fatal(err)
		}
		names = append(names, name)
		lines = lines[n:]
	}
	if err := os.Remove(filepath.Join(dir, ledger.EventsFile)); err != nil {
		t.Fatal(err)
	}
	return names
}

// joined is the bytes of the named files of dir, in the order given: `cat <files>`.
func joined(t testing.TB, dir string, names []string) []byte {
	t.Helper()
	var out []byte
	for _, n := range names {
		b, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, b...)
	}
	return out
}

// splitPair is a three-segment record (2, 2 and 1 lines) of boundRun and its receipt, made as tego receipt --json makes
// it, with the current binding.
func splitPair(t *testing.T) (pair, []string) {
	t.Helper()
	r := ledgerOf(t, boundRun())
	dir := r.Dir()
	_ = r.Close()
	names := splitRecord(t, dir, 2, 2)
	return pair{dir: dir, receipt: receiptOf(t, dir, testBy, 0)}, names
}

func receiptBinding(t *testing.T, path string) (map[string]any, map[string]any) {
	t.Helper()
	var m map[string]any
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	b := obj(m, "binding")
	return b, obj(b, "chain")
}

// TestSplitRecordIsBindingV4: a run whose record is three segment files gets binding 4: chain.segments is 3, and
// chain.bytes and chain.sha256 are of the three files joined in index order, what `cat events.*.jsonl | sha256sum`
// prints. The same lines kept in one file give binding 2 and the same bytes, sha256, lines and head, and no segments.
func TestSplitRecordIsBindingV4(t *testing.T) {
	p, names := splitPair(t)
	b, c := receiptBinding(t, p.receipt)
	cat := joined(t, p.dir, names)
	sum := sha256.Sum256(cat)
	if b["v"] != float64(4) || c["segments"] != float64(3) || c["bytes"] != float64(len(cat)) || c["sha256"] != hex.EncodeToString(sum[:]) {
		t.Errorf("binding %v chain %v: want v 4, 3 segments, %d bytes, sha256 %x", b["v"], c, len(cat), sum)
	}
	// The same record in one file.
	one := t.TempDir()
	if err := os.WriteFile(filepath.Join(one, ledger.EventsFile), cat, 0o600); err != nil {
		t.Fatal(err)
	}
	b1, c1 := receiptBinding(t, receiptOf(t, one, testBy, 0))
	if b1["v"] != float64(2) {
		t.Errorf("the one-file record's binding is v %v, want 2", b1["v"])
	}
	if _, has := c1["segments"]; has {
		t.Errorf("a one-file record's chain has segments: %v", c1)
	}
	for _, k := range []string{"run", "lines", "head", "ended", "bytes", "sha256", "torn_bytes", "newer_lines"} {
		if fmt.Sprint(c[k]) != fmt.Sprint(c1[k]) {
			t.Errorf("chain.%s: split %v, one file %v", k, c[k], c1[k])
		}
	}
}

// TestSplitRecordRoundTrip: the receipt of a three-segment run checks against it, every check passing; one byte changed
// in a middle segment is a mismatch; a segment removed makes the chain check fail first, with its reason.
func TestSplitRecordRoundTrip(t *testing.T) {
	p, names := splitPair(t)
	res := checked(t, p, testBy)
	wantResult(t, res, CheckMatch, identity.ExitOK)
	for _, s := range res.Checks {
		if s.Result != StepPass {
			t.Errorf("check %s: %s (%s)", s.Name, s.Result, s.Why)
		}
	}
	if res.BindingVersion != 4 {
		t.Errorf("the check read binding v %d", res.BindingVersion)
	}
	// Naming the first segment, or any file of the record, names the same run folder.
	for _, name := range names {
		got := Check(context.Background(), CheckInput{Receipt: p.receipt, Record: filepath.Join(p.dir, name), By: testBy})
		if got.Result != CheckMatch {
			t.Errorf("record %s: %s", name, got.Result)
		}
	}

	t.Run("a byte changed in a middle segment", func(t *testing.T) {
		p, names := splitPair(t)
		mid := filepath.Join(p.dir, names[1])
		data, err := os.ReadFile(mid)
		if err != nil {
			t.Fatal(err)
		}
		i := bytes.Index(data, []byte(`"agent":"fixture"`))
		if i < 0 {
			t.Fatalf("no agent in %s", data)
		}
		data[i+9] = 'F'
		if err := os.WriteFile(mid, data, 0o600); err != nil {
			t.Fatal(err)
		}
		res := checked(t, p, testBy)
		wantResult(t, res, CheckMismatch, identity.ExitFinding)
		if s := step(res, "chain"); s.Result != StepFail {
			t.Errorf("chain: %+v", s)
		}
		if s := step(res, "bytes"); s.Result != StepFail || !strings.Contains(s.Why, "the record (3 segments)") {
			t.Errorf("bytes: %+v", s)
		}
	})

	t.Run("a segment removed", func(t *testing.T) {
		p, names := splitPair(t)
		if err := os.Remove(filepath.Join(p.dir, names[1])); err != nil {
			t.Fatal(err)
		}
		res := checked(t, p, testBy)
		wantResult(t, res, CheckMismatch, identity.ExitFinding)
		first := firstFailed(res)
		if first.Name != "chain" || !strings.Contains(first.Why, "chain") || !strings.Contains(first.Why, names[1]) {
			t.Errorf("the first failed check is %+v, want the chain check naming %s", first, names[1])
		}
		if s := step(res, "bytes"); s.Result != StepFail || !strings.Contains(s.Why, "2 segment files") {
			t.Errorf("bytes: %+v", s)
		}
	})

	t.Run("the last segment removed", func(t *testing.T) {
		p, names := splitPair(t)
		if err := os.Remove(filepath.Join(p.dir, names[2])); err != nil {
			t.Fatal(err)
		}
		res := checked(t, p, testBy)
		wantResult(t, res, CheckMismatch, identity.ExitFinding)
		if first := firstFailed(res); first.Name != "chain" {
			t.Errorf("the first failed check is %+v, want chain (the receipt binds the head the cut tail held)", first)
		}
	})
}

func firstFailed(res *CheckResult) CheckStep {
	for _, s := range res.Checks {
		if s.Result == StepFail {
			return s
		}
	}
	return CheckStep{}
}

// TestBindingV4NeedsASplitRecord: binding v 4 and the layout agree both ways. A v4 receipt checked against the same
// bytes kept in one file (a joined export) fails the bytes check and says why; a receipt of binding 2 against a split
// record fails it too; chain.segments must be a count and belongs to v 4 alone; and the count must be the files held.
func TestBindingV4NeedsASplitRecord(t *testing.T) {
	p, names := splitPair(t)
	one := t.TempDir()
	if err := os.WriteFile(filepath.Join(one, ledger.EventsFile), joined(t, p.dir, names), 0o600); err != nil {
		t.Fatal(err)
	}
	res := Check(context.Background(), CheckInput{Receipt: p.receipt, Record: one, By: testBy})
	wantResult(t, res, CheckMismatch, identity.ExitFinding)
	if s := step(res, "bytes"); s.Result != StepFail || !strings.Contains(s.Why, "the record is one file") {
		t.Errorf("bytes: %+v", s)
	}
	for _, name := range []string{"chain", "head", "run"} {
		if s := step(res, name); s.Result != StepPass {
			t.Errorf("%s: %+v (the joined export is a record that verifies)", name, s)
		}
	}

	// A binding of version 2 over the split record.
	r := ledgerOf(t, boundRun())
	flat := r.Dir()
	_ = r.Close()
	oldReceipt := receiptOf(t, flat, testBy, 0)
	splitRecord(t, flat, 2, 2)
	res = Check(context.Background(), CheckInput{Receipt: oldReceipt, Record: flat, By: testBy})
	wantResult(t, res, CheckMismatch, identity.ExitFinding)
	if s := step(res, "bytes"); s.Result != StepFail || !strings.Contains(s.Why, "binds one file") {
		t.Errorf("bytes: %+v", s)
	}

	for name, c := range map[string]struct {
		edit func(b, c map[string]any)
		want string
	}{
		"segments zero":       {func(b, c map[string]any) { c["segments"] = float64(0) }, "a count from 1 to"},
		"segments negative":   {func(b, c map[string]any) { c["segments"] = float64(-1) }, "a count from 1 to"},
		"two, not three":      {func(b, c map[string]any) { c["segments"] = float64(2) }, "the receipt binds 2"},
		"segments on v 2":     {func(b, c map[string]any) { b["v"] = float64(2) }, "belongs to binding v 4"},
		"segments removed":    {func(b, c map[string]any) { delete(c, "segments") }, "a count from 1 to"},
		"a million and one":   {func(b, c map[string]any) { c["segments"] = float64(1_000_001) }, "a count from 1 to"},
		"segments not number": {func(b, c map[string]any) { c["segments"] = "3" }, ""},
	} {
		t.Run(name, func(t *testing.T) {
			p, _ := splitPair(t)
			editFactsReceipt(t, p.receipt, func(m map[string]any) { c.edit(obj(m, "binding"), obj(obj(m, "binding"), "chain")) })
			res := checked(t, p, testBy)
			if res.Result == CheckMatch {
				t.Fatalf("an edited binding matches: %+v", res.Checks)
			}
			var why []string
			for _, s := range res.Checks {
				why = append(why, s.Name+": "+s.Why)
			}
			if c.want != "" && !strings.Contains(strings.Join(why, "\n"), c.want) {
				t.Errorf("no check says %q:\n%s", c.want, strings.Join(why, "\n"))
			}
		})
	}
}

// TestSplitRecordWithABaselineIsBindingV4: a run with a machine baseline that is also split carries binding 3's baseline
// fields in binding 4, and checks.
func TestSplitRecordWithABaselineIsBindingV4(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "spec", "record", "v1", "fixtures", "baseline", "applied.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ledger.EventsFile), data, 0o600); err != nil {
		t.Fatal(err)
	}
	lines := bytes.Count(data, []byte("\n"))
	splitRecord(t, dir, lines/3, lines/3)
	by := MadeBy{TegoVersion: "0.2.0-test", Commit: "b123"}
	r, err := ledger.OpenReader(dir)
	if err != nil {
		t.Fatal(err)
	}
	rc, err := Compute(context.Background(), r, Options{Bind: &by, BinarySHA256: strings.Repeat("a", 64)})
	_ = r.Close()
	if err != nil {
		t.Fatal(err)
	}
	b := rc.Binding
	if b.V != SegmentedBindingVersion || b.Chain == nil || b.Chain.Segments != 3 || rc.Baseline == nil ||
		!lowerSHA256(b.EffectiveHash) || !lowerSHA256(b.BaselineSHA256) || !lowerSHA256(b.BaselineEvidenceSHA256) {
		t.Fatalf("binding %+v chain %+v", b, b.Chain)
	}
	var out bytes.Buffer
	if err := rc.JSON(&out); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "receipt.json")
	if err := os.WriteFile(path, out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := Check(context.Background(), CheckInput{Receipt: path, Record: dir, By: by}); got.Result != CheckMatch {
		t.Fatalf("the split baseline receipt does not check: %+v", got)
	}
	for _, v := range []int{1, 2, 3} {
		r, err := ledger.OpenReader(dir)
		if err != nil {
			t.Fatal(err)
		}
		_, err = Compute(context.Background(), r, Options{Bind: &by, BindVersion: v, BinarySHA256: strings.Repeat("a", 64)})
		_ = r.Close()
		if err == nil || !strings.Contains(err.Error(), "requires binding 4") {
			t.Errorf("binding %d over a split record: %v", v, err)
		}
	}
}

// TestOneFileRecordRefusesBinding4: asked for binding 4 over a record kept in one file, Compute refuses and writes none.
func TestOneFileRecordRefusesBinding4(t *testing.T) {
	r := ledgerOf(t, boundRun())
	_, err := Compute(context.Background(), r, Options{Bind: &testBy, BindVersion: 4, BinarySHA256: strings.Repeat("a", 64)})
	if err == nil || !strings.Contains(err.Error(), "is for a record split into segments") {
		t.Errorf("binding 4 over one file: %v", err)
	}
}

// oldGateSource is, verbatim, the three lines of internal/check/receipt/check.go as that file stood in the build before
// binding 4 (a build that reads bindings 1 to 3 only, as v0.2.0-rc.2 does): the case that refuses a binding version it does not read, and the
// words it answers with. oldReaderGate below is those lines written as a function, with BindingVersion 2 and
// BaselineBindingVersion 3; TestOldGateIsTheOldCode holds them to the hash of that release's text.
const oldGateSource = `	case b.V != 1 && b.V != BindingVersion && b.V != BaselineBindingVersion:
		k.res.versionNotRead = true
		k.step("receipt", StepNotChecked, fmt.Sprintf("binding v %d, which another release of tego made: this tego reads binding v 1, %d and %d", b.V, BindingVersion, BaselineBindingVersion))`

func oldReaderGate(v int) (readsIt bool, why string) {
	if v != 1 && v != 2 && v != 3 {
		return false, fmt.Sprintf("binding v %d, which another release of tego made: this tego reads binding v 1, %d and %d", v, 2, 3)
	}
	return true, ""
}

// oldGateSourceSHA256 is the SHA-256 of oldGateSource's text, as the reader shipped in v0.2.0-rc.2 holds it (those
// three lines of its internal/check/receipt/check.go, checked against that release's file when the pin was made).
const oldGateSourceSHA256 = "121983430cc6caa79ba7aaba33fa1c37bb2c3df415e11d3a23fdcf9cb46adb3d"

// TestOldGateIsTheOldCode: the pinned lines are the old reader's lines. The text above is held to the hash of the
// reader that shipped in v0.2.0-rc.2, so a change to the lines, or to oldReaderGate's words they stand for, fails here
// on any checkout, with no repository history to read.
func TestOldGateIsTheOldCode(t *testing.T) {
	sum := sha256.Sum256([]byte(oldGateSource))
	if got := hex.EncodeToString(sum[:]); got != oldGateSourceSHA256 {
		t.Errorf("oldGateSource is not the text of the reader shipped in v0.2.0-rc.2: sha256 %s, pinned %s", got, oldGateSourceSHA256)
	}
	// oldReaderGate answers with the words of the pinned lines for the versions it does not read.
	if _, why := oldReaderGate(4); !strings.Contains(oldGateSource, "this tego reads binding v 1, %d and %d") ||
		!strings.Contains(why, "this tego reads binding v 1, 2 and 3") {
		t.Errorf("oldReaderGate's words are not the pinned lines: %q", why)
	}
}

// TestOlderBuildAnswersABinding4ReceiptWithALaterForm: the build before binding 4 does not read v 4, and says so as
// the form of another release, which the CLI turns into exit 125 and "made in a form this tego does not read" (never a
// match, never a mismatch); this build, given the same receipt, reads it. The old gate is the pinned copy above; the
// words this build gives a version it does not read are the same in shape.
func TestOlderBuildAnswersABinding4ReceiptWithALaterForm(t *testing.T) {
	p, _ := splitPair(t)
	b, _ := receiptBinding(t, p.receipt)
	v := int(b["v"].(float64))
	reads, why := oldReaderGate(v)
	if reads || !strings.Contains(why, "another release of tego made") || !strings.Contains(why, "reads binding v 1, 2 and 3") {
		t.Fatalf("the older build's gate for v %d: reads %v %q", v, reads, why)
	}
	// This build's own gate for a version after 4 is the same sentence with 4 added to the list.
	editReceipt(t, p.receipt, func(m map[string]any) { obj(m, "binding")["v"] = float64(5) })
	res := Check(context.Background(), CheckInput{Receipt: p.receipt, Record: p.dir, By: testBy})
	s := step(res, "receipt")
	if !res.VersionNotRead() || res.Result != CheckCannot || res.ExitCode() != identity.ExitError ||
		!strings.Contains(s.Why, "binding v 5, which another release of tego made: this tego reads binding v 1, 2, 3 and 4") {
		t.Errorf("binding 5: %+v %+v", res.Result, s)
	}
}

// TestBindingV4Vectors holds the receipt of a split record to the hand-written vectors of spec/receipt/vectors: the
// chain each run directory binds (lines, head, bytes, sha256 as `sha256sum` prints it for the segment files joined in
// index order, and the number of files, an empty one counted). The same joined bytes in one file are binding 2 with the
// same bytes and sha256 and no segments.
func TestBindingV4Vectors(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "spec", "receipt", "vectors", "binding-v4.json"))
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Vectors []struct {
			Name  string            `json:"name"`
			Dir   string            `json:"dir"`
			Files map[string]string `json:"files"`
			Chain BoundChain        `json:"chain"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(data, &file); err != nil || len(file.Vectors) < 4 {
		t.Fatalf("the vectors: %v (%d)", err, len(file.Vectors))
	}
	for _, v := range file.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), v.Dir)
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			for name, text := range v.Files {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			path := receiptOf(t, dir, testBy, 0)
			b, c := receiptBinding(t, path)
			got, err := json.Marshal(c)
			if err != nil {
				t.Fatal(err)
			}
			want, err := json.Marshal(v.Chain)
			if err != nil {
				t.Fatal(err)
			}
			var gotChain, wantChain map[string]any
			if json.Unmarshal(got, &gotChain) != nil || json.Unmarshal(want, &wantChain) != nil || fmt.Sprint(gotChain) != fmt.Sprint(wantChain) || b["v"] != float64(4) {
				t.Errorf("binding v %v chain %v, the vector says %v", b["v"], c, wantChain)
			}
			if res := Check(context.Background(), CheckInput{Receipt: path, Record: dir, By: testBy}); res.Result != CheckMatch {
				t.Errorf("the receipt does not check: %+v", res.Checks)
			}
			one := t.TempDir()
			if err := os.WriteFile(filepath.Join(one, ledger.EventsFile), joinedByIndex(v.Files), 0o600); err != nil {
				t.Fatal(err)
			}
			b1, c1 := receiptBinding(t, receiptOf(t, one, testBy, 0))
			if b1["v"] != float64(2) || c1["sha256"] != v.Chain.SHA256 || c1["bytes"] != float64(v.Chain.Bytes) || c1["segments"] != nil {
				t.Errorf("the same bytes in one file: binding v %v chain %v", b1["v"], c1)
			}
		})
	}
}

// joinedByIndex is the files' bytes in segment index order (the names sort the same way: six digits).
func joinedByIndex(files map[string]string) []byte {
	var names []string
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	var out []byte
	for _, n := range names {
		out = append(out, files[n]...)
	}
	return out
}

// TestEmptySegmentPlantedInTheFolder: an empty segment file added to the folder of a split record, with the receipt left as
// it was, changes no byte of the record and the count of its files: the bytes check fails on the count and says the bytes
// are the same (a case the chain and the hash alone cannot tell).
func TestEmptySegmentPlantedInTheFolder(t *testing.T) {
	p, names := splitPair(t)
	if err := os.WriteFile(filepath.Join(p.dir, ledger.SegmentName(len(names))), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	res := Check(context.Background(), CheckInput{Receipt: p.receipt, Record: p.dir, By: testBy})
	wantResult(t, res, CheckMismatch, identity.ExitFinding)
	s := step(res, "bytes")
	if s.Result != StepFail || !strings.Contains(s.Why, "the record is 4 segment files") || !strings.Contains(s.Why, "the receipt binds 3") ||
		!strings.Contains(s.Why, "bytes are the same") {
		t.Errorf("bytes: %+v", s)
	}
	for _, name := range []string{"chain", "head", "run"} {
		if s := step(res, name); s.Result != StepPass {
			t.Errorf("%s: %+v (the record verifies: an empty segment adds no line)", name, s)
		}
	}
	// The same bytes in one file under a binding 4 receipt say so too.
	one := t.TempDir()
	if err := os.WriteFile(filepath.Join(one, ledger.EventsFile), joined(t, p.dir, names), 0o600); err != nil {
		t.Fatal(err)
	}
	res = Check(context.Background(), CheckInput{Receipt: p.receipt, Record: one, By: testBy})
	if s := step(res, "bytes"); !strings.Contains(s.Why, "bytes are the same") {
		t.Errorf("bytes: %+v", s)
	}
}

// TestSegmentedReceiptIsPinned: the receipt and the check of a record split into three segment files are byte for byte
// the pinned files in testdata/segmented (a complete binding 4 receipt, its receipt_sha256 and the order of its fields), and
// the pinned chain.sha256 is what sha256sum prints for the files joined. Rewrite them with TEGO_UPDATE_SEGMENTED_GOLDENS=1
// only to change what a release has written.
func TestSegmentedReceiptIsPinned(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "spec", "record", "v1", "fixtures", "run-fixture.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "evidence")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ledger.EventsFile), data, 0o600); err != nil {
		t.Fatal(err)
	}
	lines := bytes.Count(data, []byte("\n"))
	names := splitRecord(t, dir, lines/3, lines/3)
	by := MadeBy{TegoVersion: "v0.2.0-test", Commit: "0123456789abcdef0123456789abcdef01234567"}
	r, err := ledger.OpenReader(dir)
	if err != nil {
		t.Fatal(err)
	}
	r.SkipNewerVersions()
	rc, err := Compute(context.Background(), r, Options{Bind: &by, BinarySHA256: strings.Repeat("a", 64), Prices: flatPrices{}, Home: "/home/u"})
	_ = r.Close()
	if err != nil {
		t.Fatal(err)
	}
	var receiptJSON bytes.Buffer
	if err := rc.JSON(&receiptJSON); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "receipt.json")
	if err := os.WriteFile(path, receiptJSON.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	res := Check(context.Background(), CheckInput{Receipt: path, Record: dir, By: by})
	var checkJSON bytes.Buffer
	if err := res.JSON(&checkJSON); err != nil {
		t.Fatal(err)
	}
	cat := joined(t, dir, names)
	sum := sha256.Sum256(cat)
	if rc.Binding.V != 4 || rc.Binding.Chain.Segments != 3 || rc.Binding.Chain.SHA256 != hex.EncodeToString(sum[:]) || rc.Binding.Chain.Bytes != int64(len(cat)) {
		t.Fatalf("binding %+v chain %+v", rc.Binding, rc.Binding.Chain)
	}
	golden := func(name string, got []byte) {
		file := filepath.Join("testdata", "segmented", name)
		if os.Getenv("TEGO_UPDATE_SEGMENTED_GOLDENS") != "" {
			if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, got, 0o644); err != nil {
				t.Fatal(err)
			}
			return
		}
		want, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s changed:\n got %s\nwant %s", file, got, want)
		}
	}
	golden("v4-run-fixture.receipt.json", receiptJSON.Bytes())
	golden("v4-run-fixture.check.json", checkJSON.Bytes())
}
