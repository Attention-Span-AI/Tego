// SPDX-License-Identifier: AGPL-3.0-only

package ledger

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// TestRunRepositoryIDsNamesTheRunFoldersWithoutOpeningThem: IDs lists the run-shaped folders from their names alone, so a folder
// with nothing in it is listed (List would read its first line) and a file or a folder of another shape is not.
func TestRunRepositoryIDsNamesTheRunFoldersWithoutOpeningThem(t *testing.T) {
	root := t.TempDir()
	const a, b = "r-00000000-0000000000001-aaaaaa", "r-00000000-0000000000002-aaaaaa"
	for _, d := range []string{a, b, "not-a-run"} {
		if err := os.Mkdir(filepath.Join(root, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "r-00000000-0000000000003-aaaaaa"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ids, err := NewRunRepository(root).IDs(context.Background())
	if err != nil || !slices.Equal(ids, []string{a, b}) {
		t.Fatalf("IDs = %v, %v", ids, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := NewRunRepository(root).IDs(ctx); err == nil {
		t.Error("a cancelled listing is not an answer")
	}
}
