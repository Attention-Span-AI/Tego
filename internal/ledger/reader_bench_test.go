// SPDX-License-Identifier: AGPL-3.0-only

package ledger

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// benchRun is a closed run of n file events, anchored in memory.
func benchRun(b *testing.B, n int) (string, *memAnchor) {
	b.Helper()
	dir := filepath.Join(b.TempDir(), testRef.ID)
	anchor := &memAnchor{}
	w, err := Open(dir, testRef, WithAnchor(anchor))
	if err != nil {
		b.Fatal(err)
	}
	_ = w.WriteRunStart(startPayload())
	for i := 0; i < n; i++ {
		if err := w.Append(fsEvent("/home/u/proj/out/report.md", nil)); err != nil {
			b.Fatal(err)
		}
	}
	if err := w.Close(record.RunEndPayload{Reason: record.RunEndExit}); err != nil {
		b.Fatal(err)
	}
	return dir, anchor
}

// BenchmarkVerifyFullRun is Verify over a closed, anchored run of 10,000 events: the cost of a full chain check.
func BenchmarkVerifyFullRun(b *testing.B) {
	dir, anchor := benchRun(b, 10_000)
	r, err := OpenReader(dir)
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rep, err := r.Verify(context.Background(), anchor)
		if err != nil || rep.Lines != 10_002 {
			b.Fatal(rep, err)
		}
	}
}

// BenchmarkOpenReaderState is what every run directory costs a pass that looks at many: open the reader, read its
// state, close it.
func BenchmarkOpenReaderState(b *testing.B) {
	dir, _ := benchRun(b, 100)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r, err := OpenReader(dir)
		if err != nil {
			b.Fatal(err)
		}
		if st, err := r.State(); err != nil || st != StateEnded {
			b.Fatal(st, err)
		}
		_ = r.Close()
	}
}

// BenchmarkBackwardLast is the newest line of a long run through Backward, as `tego events --last` takes it.
func BenchmarkBackwardLast(b *testing.B) {
	dir, _ := benchRun(b, 10_000)
	r, err := OpenReader(dir)
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for _, err := range r.Backward() {
			if err != nil {
				b.Fatal(err)
			}
			break
		}
	}
}
