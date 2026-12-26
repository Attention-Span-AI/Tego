// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"os"
	"path/filepath"
	"testing"
)

// A terminal (or ">file 2>&1") is one stream: tego scan prints its Scope, Rules and Sources block once there. Two
// different streams each get it.
func TestScanFooterIsOnceOnOneStream(t *testing.T) {
	dir := t.TempDir()
	open := func(name string) *os.File {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		return f
	}
	a, a2, b := open("a"), open("a"), open("b")
	if !sameStream(a, a2) {
		t.Error("two descriptors of one file are two streams")
	}
	if sameStream(a, b) {
		t.Error("two files are one stream")
	}
	if !sameStream(&outputWriter{dst: a}, &outputWriter{dst: a2}) {
		t.Error("the command's wrapped writers are not looked through")
	}
	if sameStream(&outputWriter{dst: a}, new(testBuffer)) {
		t.Error("a buffer is the same stream as a file")
	}
}

type testBuffer struct{}

func (*testBuffer) Write(p []byte) (int, error) { return len(p), nil }
