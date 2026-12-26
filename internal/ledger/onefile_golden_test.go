// SPDX-License-Identifier: AGPL-3.0-only

package ledger

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/record/chaincheck"
	chainvectors "github.com/attention-span-ai/tego/spec/record/v1/vectors/chain"
)

// The one-file layout is every run in the field, and the segmented read path (segments.go) must leave what a user sees
// of it unchanged. testdata/onefile-reports.golden holds what the reader said about every chain vector and every
// ledger fixture in the tree BEFORE the read path learned segments: it was made once, by this file's renderer
// (renderOneFileReports) run from a scratch copy of the tree at the commit before segments.go, and committed as it
// came. TestOneFileLayoutUnchanged renders the same reports from the code under test and compares every byte.
// A fixture whose bytes change later has its lines replaced by hand with what the reader then says, and only the fields
// its bytes decide (its size, its line count, the line and offset an error names) may differ from the lines that stood.
//
// Per run it holds: Verify over the files with no anchor, in the integrity scope the vectors use and in the
// schema scope `tego events --verify` uses, and with the anchor where the vector or fixture has one; the state; the
// lines Iter yields (count and the error that ended it); the lines Backward yields; and the size.

const (
	oneFileGolden        = "testdata/onefile-reports.golden"
	oneFilePrivateGolden = "testdata/onefile-reports-private.golden"
)

// fixtureGlobs name the ledger fixtures in the tree, relative to the repository root. A pattern that matches nothing
// (the public tree leaves private fixtures out) contributes nothing.
var fixtureGlobs = []string{
	"spec/record/v1/fixtures/*.jsonl",
	"spec/record/v1/fixtures/baseline/*.jsonl",
	"test/fixtures/ledger/*/events.jsonl",
	"action/testdata/events.jsonl",
	"internal/check/receipt/testdata/*/events.jsonl",
	"internal/runtime/testdata/prebaseline/*.jsonl",
	"internal/runtime/testdata/*_golden.jsonl",
	"internal/runtime/supervisor/testdata/golden/events.jsonl",
	"internal/runtime/capture/forwarder/testdata/golden/events.jsonl",
}

const stubRun = "r-3f9c2a1b-0dllq06ts7400-p3fl15"

// oneFileCase is one run directory's files: events.jsonl (nil for none) and chain.log (anchor nil: not given).
type oneFileCase struct {
	key    string
	dir    string
	events []byte
	hasEv  bool
	anchor []byte
	given  bool
	absent bool
}

func oneFileCases(t testing.TB) []oneFileCase {
	t.Helper()
	var out []oneFileCase
	vs, err := chainvectors.Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range vs {
		events, has, err := v.Events()
		if err != nil {
			t.Fatal(err)
		}
		anchor, given, absent, err := v.Anchor()
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, oneFileCase{key: "vector/" + v.File, dir: v.Dir, events: events, hasEv: has, anchor: anchor,
			given: given, absent: absent})
	}
	root := filepath.Join("..", "..")
	for _, g := range fixtureGlobs {
		paths, err := filepath.Glob(filepath.Join(root, filepath.FromSlash(g)))
		if err != nil {
			t.Fatal(err)
		}
		sort.Strings(paths)
		for _, p := range paths {
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			c := oneFileCase{key: "fixture/" + filepath.ToSlash(strings.TrimPrefix(p, root+string(filepath.Separator))),
				dir: stubRun, events: b, hasEv: true}
			if first, _, _ := bytes.Cut(b, []byte{'\n'}); len(first) > 0 {
				var l struct {
					Run string `json:"run"`
				}
				if json.Unmarshal(first, &l) == nil && IsRunID(l.Run) {
					c.dir = l.Run
				}
			}
			out = append(out, c)
			if a, err := os.ReadFile(strings.TrimSuffix(p, ".jsonl") + ".chain.log"); err == nil {
				ca := c
				ca.key += "+anchor"
				ca.anchor, ca.given = a, true
				out = append(out, ca)
			}
		}
	}
	return out
}

// reportOf is the stable text of one reader answer.
func reportOf(rep VerifyReport, err error) string {
	verdict, reason := chaincheck.Reason(rep, err, func(err error) bool { return errors.Is(err, os.ErrNotExist) })
	b, merr := json.Marshal(struct {
		Verdict, Reason string
		Report          VerifyReport
		Err             string
	}{verdict, reason, rep, errText(err)})
	if merr != nil {
		return "marshal: " + merr.Error()
	}
	return string(b)
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// renderOneFileReports is what the reader says about c, one line per question, with the temporary directory the case
// was written under named "<root>".
func renderOneFileReports(t testing.TB, c oneFileCase) []string { return renderReports(t, c, nil) }

// renderReports is renderOneFileReports for a record cut at the byte offsets cuts into segment files (writeSegmented);
// nil cuts is the one file.
func renderReports(t testing.TB, c oneFileCase, cuts []int) []string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "runs", c.dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	switch {
	case c.hasEv && cuts != nil:
		writeSegmented(t, dir, c.events, cuts)
	case c.hasEv:
		if err := os.WriteFile(filepath.Join(dir, EventsFile), c.events, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var anchor ChainAnchor
	if c.given {
		path := filepath.Join(root, "chain.log")
		if !c.absent {
			if err := os.WriteFile(path, c.anchor, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		anchor = NewFileChainAnchor(path)
	}
	norm := func(s string) string { return strings.ReplaceAll(s, root, "<root>") }
	var out []string
	add := func(what, s string) { out = append(out, c.key+"\t"+what+"\t"+norm(s)) }
	rep, err := VerifyRunDirChain(context.Background(), dir, anchor)
	add("verify-integrity", reportOf(rep, err))
	rep, err = VerifyRunDir(context.Background(), dir, anchor)
	add("verify-schema", reportOf(rep, err))
	if anchor != nil {
		rep, err = VerifyRunDirChain(context.Background(), dir, nil)
		add("verify-integrity-unanchored", reportOf(rep, err))
	}
	r, err := OpenReader(dir)
	if err != nil {
		add("open", err.Error())
		return out
	}
	defer func() { _ = r.Close() }()
	st, serr := r.State()
	add("state", fmt.Sprintf("%s|%s", st, errText(serr)))
	size, zerr := r.Size()
	add("size", fmt.Sprintf("%d|%s", size, errText(zerr)))
	n, lerr := 0, error(nil)
	for _, ierr := range r.Iter() {
		if ierr != nil {
			lerr = ierr
			break
		}
		n++
	}
	add("iter", fmt.Sprintf("%d|%s", n, errText(lerr)))
	n, lerr = 0, nil
	first := ""
	for en, berr := range r.Backward() {
		if berr != nil {
			lerr = berr
			break
		}
		if n == 0 {
			first = fmt.Sprintf("seq %d", en.Event.Seq)
		}
		n++
	}
	add("backward", fmt.Sprintf("%d|%s|%s", n, first, errText(lerr)))
	n = 0
	for range r.Lines() {
		n++
	}
	add("lines", fmt.Sprint(n))
	return out
}

// TestOneFileLayoutUnchanged is the proof that a run whose record is one file reads exactly as it did before segments:
// the reports above for every chain vector that existed then and every ledger fixture, byte for byte against the
// golden made from the unchanged code.
func TestOneFileLayoutUnchanged(t *testing.T) {
	raw, err := os.ReadFile(oneFileGolden)
	if err != nil {
		t.Fatal(err)
	}
	// The reports of the fixtures the public tree does not carry are in a golden it does not carry either.
	if more, err := os.ReadFile(oneFilePrivateGolden); err == nil {
		raw = append(raw, more...)
	} else if !os.IsNotExist(err) {
		t.Fatal(err)
	}
	want := map[string][]string{} // case key -> its lines
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		key, _, ok := strings.Cut(line, "\t")
		if !ok {
			t.Fatalf("golden line without a key: %q", line)
		}
		want[key] = append(want[key], line)
	}
	compared := 0
	seen := map[string]bool{}
	for _, c := range oneFileCases(t) {
		seen[c.key] = true
		w, ok := want[c.key]
		if !ok {
			continue // a vector or fixture made after the golden: held by the vectors' own runners
		}
		t.Run(c.key, func(t *testing.T) {
			got := renderOneFileReports(t, c)
			if strings.Join(got, "\n") != strings.Join(w, "\n") {
				t.Errorf("%s: the one-file reader's answer changed\n got:\n%s\nwant:\n%s", c.key, strings.Join(got, "\n"),
					strings.Join(w, "\n"))
			}
		})
		compared++
	}
	for key := range want {
		if strings.HasPrefix(key, "vector/") && !seen[key] {
			t.Errorf("the golden holds %s, and no such vector exists any more", key)
		}
	}
	if compared < 130 {
		t.Fatalf("only %d cases compared against the golden: the vectors alone are 133", compared)
	}
	t.Logf("%d cases compared byte for byte", compared)
}
