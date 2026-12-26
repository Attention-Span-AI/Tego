// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/rulefile"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// TestGuideRemovesWhatItMadeInTheFolderItMadeItIn: tego setup makes the rules' folders in the project, then checks the
// rules; when the check refuses, it removes what it made. The project folder replaced by an empty one right after the
// folders were made (guideMade is the seam) makes the check refuse, and the folders are removed from the folder they
// were made in, held from one open, not looked for at the path. By path, the removal opened the replacement, found
// nothing, and left .tego/review/tmp behind in the real project.
func TestGuideRemovesWhatItMadeInTheFolderItMadeItIn(t *testing.T) {
	f := onFixture(t, "fresh")
	a := guideAgents[len(guideAgents)-1] // another program
	m, _, err := loadMachine(config.TrustWarn)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	rc, err := newWalk(strings.NewReader("2\n"), &out, false).rules(context.Background(), m, a.label, a, f.Project)
	if err != nil {
		t.Fatal(err)
	}
	moved := f.Project + ".moved"
	guideMade = func() {
		if _, err := os.Lstat(filepath.Join(f.Project, ".tego", "review")); err != nil {
			t.Errorf("the rules' folder was not made: %v", err)
		}
		if err := os.Rename(f.Project, moved); err != nil {
			t.Error(err)
		}
		if err := os.Mkdir(f.Project, 0o700); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { guideMade = nil })
	var errs bytes.Buffer
	if _, _, code := guideSaveRules(context.Background(), m, a, "/bin/sh", "review", f.Project, rc, nil, rulefile.Change{}, &errs); code == identity.ExitOK {
		t.Fatalf("the check passed in an empty replacement: %s", &errs)
	}
	if _, err := os.Lstat(filepath.Join(moved, ".tego")); err == nil {
		t.Errorf("the folders made are left in the project folder: %s", &errs)
	}
	if es, err := os.ReadDir(f.Project); err != nil || len(es) != 0 {
		t.Errorf("the replacement holds %v (%v)", es, err)
	}
}
