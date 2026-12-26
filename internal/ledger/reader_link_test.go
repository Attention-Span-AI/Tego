// SPDX-License-Identifier: AGPL-3.0-only

package ledger

import (
	"io"
	"os"
	"path/filepath"
	"testing"
)

// A ledger file that has a second hard link (a backup made with links) is read as any other: the readers open it
// read-only and never write through it, and the chain's hashes and the anchor carry its integrity. The write-side
// opens and the anchor's refuse such a file (docs/GAPS.md SEC07).
func TestReadersOpenAHardLinkedLedgerFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "events.jsonl")
	if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(path, filepath.Join(dir, "backup.jsonl")); err != nil {
		t.Fatal(err)
	}
	f, err := openRegular(path)
	if err != nil {
		t.Fatalf("a hard-linked ledger file was refused to a reader: %v", err)
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(f)
	if err != nil || string(b) != "{}\n" {
		t.Fatalf("read %q, %v", b, err)
	}
}
