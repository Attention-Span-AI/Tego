// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"io"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// BenchmarkSessionList is tego session list with a month of sessions, 60 records of 6,000 lines.
func BenchmarkSessionList(b *testing.B) {
	root := gcRoot(b)
	for i := range 60 {
		_, end := listedRun(b, root, "shop", time.Now().Add(-time.Duration(60-i)*12*time.Hour), 6000, 20)
		end()
	}
	var out bytes.Buffer
	if code := Main([]string{"tego", "session", "list"}, &out, io.Discard); code != identity.ExitOK || bytes.Count(out.Bytes(), []byte("shop-")) < 20 {
		b.Fatalf("exit %d\n%s", code, out.String())
	}
	for b.Loop() {
		Main([]string{"tego", "session", "list"}, io.Discard, io.Discard)
	}
}
