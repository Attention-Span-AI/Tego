// SPDX-License-Identifier: AGPL-3.0-only

package drift

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

func BenchmarkDriftFold(b *testing.B) {
	source, err := os.ReadFile(filepath.Join("..", "..", "..", "spec", "record", "v1", "fixtures", "run-fixture.jsonl"))
	if err != nil {
		b.Fatal(err)
	}
	dir := b.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ledger.EventsFile), bytes.Repeat(source, 1400), 0o600); err != nil {
		b.Fatal(err)
	}
	r, err := ledger.OpenReader(dir)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = r.Close() })
	rt := &agent.RuleTable{}
	for _, tc := range []struct {
		name string
		fold func() error
	}{
		{"prefiltered", func() error { _, err := ComputeCtx(context.Background(), r, rt); return err }},
		{"full-decode", func() error { _, err := computeFull(context.Background(), r, rt); return err }},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if err := tc.fold(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
