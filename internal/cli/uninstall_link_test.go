// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// ~/.config/tego as a link into a dotfiles tree: --delete-records removes the link, never the folder it points to.
func TestDeleteRecordsRemovesALinkedConfigFolderAsALinkOnly(t *testing.T) {
	r := newRig(t)
	if err := os.RemoveAll(r.path(".config/tego")); err != nil {
		t.Fatal(err)
	}
	dots := r.path("dotfiles/tego")
	for rel, data := range map[string]string{"agent.env": "TOKEN='x'\n", "agents/claude.yaml": "contract\n", "other-tool.conf": "mine\n", "nvim/init.lua": "-- mine\n"} {
		write(t, filepath.Join(dots, rel), data)
	}
	if err := os.Symlink(dots, r.path(".config/tego")); err != nil {
		t.Fatal(err)
	}
	// without --delete-records the link stays: removing the saved sign-ins does not unlink the folder
	r.env.yes, r.env.interactive = true, false
	if code := r.run(""); code != identity.ExitOK {
		t.Fatalf("exit %d\n%s", code, r.out)
	}
	if st, err := os.Lstat(r.path(".config/tego")); err != nil || st.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("a plain removal unlinked ~/.config/tego:\n%s", r.out)
	}
	r.env.deleteRecords, r.env.yes, r.env.interactive = true, true, false
	if code := r.run(""); code != identity.ExitOK {
		t.Fatalf("exit %d\n%s", code, r.out)
	}
	// agent.env is Tego's own file and goes by name, link or not (as before); the rest of the folder is not Tego's to empty
	for _, rel := range []string{"agents/claude.yaml", "other-tool.conf", "nvim/init.lua"} {
		if _, err := os.Stat(filepath.Join(dots, rel)); err != nil {
			t.Errorf("%s in the folder the link pointed to was deleted:\n%s", rel, r.out)
		}
	}
	if _, err := os.Lstat(r.path(".config/tego")); err == nil {
		t.Errorf("the link itself stayed")
	}
	if !strings.Contains(r.out.String(), "was a link to "+dots+": Tego removed the link only, and the folder it pointed to is left as it is.") {
		t.Errorf("the screen does not say the folder it pointed to stays:\n%s", r.out)
	}
}
