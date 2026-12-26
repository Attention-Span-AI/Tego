// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// TestARefusedRulesEditSaysHowToGoOn: the two commands a refused edit prints work on the kept text, for saved rules
// and for a rules file of one's own, and editing the kept text again keeps it under the same name.
func TestARefusedRulesEditSaysHowToGoOn(t *testing.T) {
	const good = "version: 0\nname: helper\ncommand: [\"/bin/sh\"]\n"
	editor := func(t *testing.T, script string) {
		t.Helper()
		p := filepath.Join(t.TempDir(), "editor")
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+script+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("VISUAL", p)
	}
	const breakIt = `printf 'invalid: [\n' >> "$1"`
	const fixIt = `sed '/^invalid:/d' "$1" > "$1.fixed" && printf '# fixed\n' >> "$1.fixed" && cat "$1.fixed" > "$1"`

	t.Run("saved rules", func(t *testing.T) {
		w := newRegistryWorld(t)
		path := w.contract(t, filepath.Join(w.user, "agents", "helper.yaml"), "helper")
		editor(t, breakIt)
		code, out, errs := run(t, "rules", "edit", "helper")
		keep := path + ".rejected"
		if want := "To go on from your edit: tego rules edit " + keep + ", then tego rules import " + keep + "\n"; code != identity.ExitFinding || !strings.Contains(out, want) {
			t.Fatalf("refused edit: exit %d\nstdout %s\nstderr %s\nwant %q", code, out, errs, want)
		}
		// The kept text, edited and still wrong, stays where it is.
		editor(t, `printf '# again\n' >> "$1"`)
		if code, out, errs = run(t, "rules", "edit", keep); code != identity.ExitFinding || !strings.Contains(out, "your edit is in "+keep+"\n") ||
			strings.Contains(out, ".rejected.rejected") || !strings.Contains(out, "tego rules import "+keep+"\n") {
			t.Fatalf("edit of the kept text: exit %d\nstdout %s\nstderr %s", code, out, errs)
		}
		editor(t, fixIt)
		if code, out, errs = run(t, "rules", "edit", keep); code != identity.ExitOK {
			t.Fatalf("fix of the kept text: exit %d\nstdout %s\nstderr %s", code, out, errs)
		}
		if code, out, errs = run(t, "rules", "import", "--force", keep); code != identity.ExitOK {
			t.Fatalf("import of the kept text: exit %d\nstdout %s\nstderr %s", code, out, errs)
		}
		if b, err := os.ReadFile(path); err != nil || !strings.Contains(string(b), "# again\n# fixed\n") {
			t.Fatalf("saved rules: %q %v", b, err)
		}
	})

	t.Run("saved rules with no name line", func(t *testing.T) {
		w := newRegistryWorld(t)
		keep := filepath.Join(w.project, "helper.yaml.rejected")
		if err := os.WriteFile(keep, []byte(strings.Replace(good, "name: helper\n", "", 1)), 0o600); err != nil {
			t.Fatal(err)
		}
		if code, out, errs := run(t, "rules", "import", keep); code != identity.ExitOK {
			t.Fatalf("import: exit %d\nstdout %s\nstderr %s", code, out, errs)
		}
		if b, err := os.ReadFile(filepath.Join(w.user, "agents", "helper.yaml")); err != nil || !strings.Contains(string(b), "name: helper\n") {
			t.Fatalf("saved rules: %q %v", b, err)
		}
	})

	t.Run("own file", func(t *testing.T) {
		w := newRegistryWorld(t)
		path := filepath.Join(w.project, "agent.yaml")
		if err := os.WriteFile(path, []byte(good), 0o600); err != nil {
			t.Fatal(err)
		}
		editor(t, breakIt)
		code, out, errs := run(t, "rules", "edit", path)
		keep := path + ".rejected"
		if want := "To go on from your edit: tego rules edit " + keep + ", then cp " + keep + " " + path + "\n"; code != identity.ExitFinding || !strings.Contains(out, want) {
			t.Fatalf("refused edit: exit %d\nstdout %s\nstderr %s\nwant %q", code, out, errs, want)
		}
		editor(t, fixIt)
		if code, out, errs = run(t, "rules", "edit", keep); code != identity.ExitOK {
			t.Fatalf("fix of the kept text: exit %d\nstdout %s\nstderr %s", code, out, errs)
		}
		if b, err := os.ReadFile(keep); err != nil || string(b) != good+"# fixed\n" {
			t.Fatalf("kept text: %q %v", b, err)
		}
	})
}
