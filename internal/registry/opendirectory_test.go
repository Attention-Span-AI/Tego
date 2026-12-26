// SPDX-License-Identifier: AGPL-3.0-only

package registry

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// OpenDirectory is OpenDirectoryContext without cancellation, for these tests: rulefile, its one production caller,
// opens its folders through internal/platform/beneath now.
func OpenDirectory(path string, create bool) (*Directory, error) {
	return OpenDirectoryContext(context.Background(), path, create)
}

func TestOpenDirectoryThroughALinkSaysItIsALink(t *testing.T) {
	root := t.TempDir()
	real := filepath.Join(root, "persist")
	link := filepath.Join(root, "tego")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	for _, create := range []bool{false, true} {
		_, err := OpenDirectory(filepath.Join(link, "agents"), create)
		if err == nil {
			t.Fatalf("create=%v: a path through a link opened", create)
		}
		for _, want := range []string{link + " is a link", "real folder", "bind mount"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("create=%v: error %q lacks %q", create, err, want)
			}
		}
	}
	if _, err := OpenDirectory(filepath.Join(real, "agents"), true); err != nil {
		t.Fatalf("the real folder does not open: %v", err)
	}
}
