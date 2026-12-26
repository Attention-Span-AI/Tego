// SPDX-License-Identifier: AGPL-3.0-only

package receipt

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/ledger"
)

// updateOneFile rewrites the goldens of TestOneFileReceiptsAreUnchanged. They were written by the tree before binding 4
// (the commit that made the first segmented read path, with no binding 4 in it) and are pinned: a change to one is a
// change to a receipt a release has already written.
const updateOneFile = "TEGO_UPDATE_ONEFILE_GOLDENS"

// TestOneFileReceiptsAreUnchanged: the receipt `tego receipt --json` writes for a record kept in one file, and the
// result of checking it against that record, are byte for byte what the tree before binding 4 wrote, for a record at
// binding 2, one at binding 3 (a machine baseline) and one at binding 1. Binding 4 is written for a split record only;
// this is the proof that no record that is one file moved.
func TestOneFileReceiptsAreUnchanged(t *testing.T) {
	fixtures := filepath.Join("..", "..", "..", "spec", "record", "v1", "fixtures")
	by := MadeBy{TegoVersion: "v0.2.0-test", Commit: "0123456789abcdef0123456789abcdef01234567"}
	cases := []struct {
		name, fixture string
		bindVersion   int
		want          int
	}{
		{"v2-run-fixture", "run-fixture.jsonl", 0, 2},
		{"v2-held-reads", "held-reads.jsonl", 0, 2},
		{"v3-baseline-applied", filepath.Join("baseline", "applied.jsonl"), 0, 3},
		{"v1-run-fixture", "run-fixture.jsonl", 1, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join(fixtures, c.fixture))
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
			r, err := ledger.OpenReader(dir)
			if err != nil {
				t.Fatal(err)
			}
			r.SkipNewerVersions()
			rc, err := Compute(context.Background(), r, Options{Bind: &by, BindVersion: c.bindVersion, BinarySHA256: strings.Repeat("a", 64),
				Prices: flatPrices{}, Home: "/home/u"})
			_ = r.Close()
			if err != nil {
				t.Fatal(err)
			}
			if rc.Binding.V != c.want || rc.Binding.Chain == nil || rc.Binding.Chain.Segments != 0 {
				t.Fatalf("binding v %d chain %+v, want v %d and no segments", rc.Binding.V, rc.Binding.Chain, c.want)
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
			golden := func(suffix string, got []byte) {
				file := filepath.Join("testdata", "onefile", c.name+suffix)
				if os.Getenv(updateOneFile) != "" {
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
			golden(".receipt.json", receiptJSON.Bytes())
			golden(".check.json", checkJSON.Bytes())
		})
	}
}
