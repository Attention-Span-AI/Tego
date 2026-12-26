// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestPlanNewSaysNoWhereCreateWouldMakeAFolderThroughALink: a folder the contract needs made, behind a link, is a
// folder Create does not make, so the preview says so rather than OK, and names the link.
func TestPlanNewSaysNoWhereCreateWouldMakeAFolderThroughALink(t *testing.T) {
	for name, target := range map[string]string{"a link that leads nowhere": "nowhere", "a link to a folder": "real"} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			dir := f.newProject(t, "linked")
			if err := os.Mkdir(filepath.Join(dir, "real"), 0o700); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(dir, "gate")
			if err := os.Symlink(filepath.Join(dir, target), link); err != nil {
				t.Fatal(err)
			}
			req := NewReq{Dir: dir, Presets: []string{"repo-only-writes"}, Writes: []string{"gate/sub"}, Command: "sh"}
			p, err := f.s.PlanNew(context.Background(), req)
			if err != nil {
				t.Fatal(err)
			}
			if p.OK {
				_, cerr := f.s.CreateNew(context.Background(), req, p.Base)
				t.Fatalf("the preview says OK; Create then answers %v", cerr)
			}
			if !strings.Contains(strings.Join(p.Problems, "\n"), link+" is a symbolic link") {
				t.Errorf("the preview does not name the link:\n%q\n%q", p.Problems, p.Diagnostics)
			}
		})
	}
}
