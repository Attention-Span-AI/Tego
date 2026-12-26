// SPDX-License-Identifier: AGPL-3.0-only

package registry

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A registry entry that is a link into the Nix store is refused as before, and the refusal now names the cause and what
// to do (home-manager's xdg.configFile and environment.etc make such links).
func TestEntryThatIsALinkIntoTheStoreNamesTheCause(t *testing.T) {
	l := newLayout(t)
	store := filepath.Join(t.TempDir(), "store")
	old := nixStore
	nixStore = store
	t.Cleanup(func() { nixStore = old })
	target := filepath.Join(store, "0123456789abcdfghijklmnpqrsvwxyz-retriever.yaml")
	if err := os.MkdirAll(store, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("retriever"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(l.user, AgentsDir), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(l.user, AgentsDir, "retriever.yaml")); err != nil {
		t.Fatal(err)
	}
	_, err := l.places.Resolve("retriever")
	if code(err) != CodeEntry {
		t.Fatalf("err = %v, want %s", err, CodeEntry)
	}
	for _, want := range []string{"a link into the Nix store", "environment.etc", "home-manager", "copy the file", "tego run " + target} {
		if !strings.Contains(err.Error(), want) && !strings.Contains(fixOf(err), want) {
			t.Errorf("the refusal lacks %q: %v / %s", want, err, fixOf(err))
		}
	}
	// A link that leads elsewhere gets no store note.
	if got := storeLinkNote(filepath.Join(l.user, "nothing")); got != "" {
		t.Errorf("a missing file got a note: %s", got)
	}
}

func fixOf(err error) string {
	if e, ok := err.(*Error); ok {
		return e.Fix
	}
	return ""
}
