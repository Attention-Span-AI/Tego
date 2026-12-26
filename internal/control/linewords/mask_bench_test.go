// SPDX-License-Identifier: AGPL-3.0-only

package linewords

import (
	"strings"
	"testing"
)

// BenchmarkMaskNow1MiB measures the masker over one 1 MiB line of ordinary command text with a few
// credentials spread through it, the worst case a row from a large blob can present.
func BenchmarkMaskNow1MiB(b *testing.B) {
	unit := "curl -s https://example.com/api/v1/items?page=2 -H 'Authorization: Bearer abcdef123456' && " +
		"echo 4f74d9d40a7f1d8035d1234f77b3e1c2a9b8c7d6 /usr/lib/x86_64-linux-gnu/libssl.so.3 550e8400-e29b-41d4-a716-446655440000 "
	line := strings.Repeat(unit, (1<<20)/len(unit)+1)[:1<<20]
	b.SetBytes(int64(len(line)))
	for b.Loop() {
		MaskNow(line)
	}
}
