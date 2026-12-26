// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/attention-span-ai/tego/internal/registry"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// copyLines are the lines of out that name another copy of the rules.
func copyLines(out string) []string {
	var lines []string
	for l := range strings.SplitSeq(out, "\n") {
		if strings.HasPrefix(l, "! ") && strings.Contains(l, " differs from the saved rules: ") {
			lines = append(lines, l)
		}
	}
	return lines
}

// TestRulesEditNamesADifferentCopyInTheProject: the saved rules of an agent are what tego run <name> reads. A file
// <name>.yaml in the agent's project (the file the rules were imported from, copied there with the folder) is not
// read, and after an edit of the saved rules it says something else. The edit says which copy runs, once per such
// file, for <name>.yaml and <name>.yml in the project and in the folder the command was typed in; a copy with the
// saved text, and an edit by path, get no line.
func TestRulesEditNamesADifferentCopyInTheProject(t *testing.T) {
	const rules = "version: 0\nname: lab\ncommand: [\"./tool\"]\n"
	for _, tc := range []struct {
		name string
		// project and typed are the files written into the linked project and into the folder the command is typed in.
		project, typed map[string]string
		byPath         bool
		odd            func(t *testing.T, at string) // puts something that is no regular file at the project's lab.yaml
		want           []string                      // the folder and file of each copy named, in order
	}{
		// The project is a folder an agent may write: a pipe or a link at the name is neither waited on nor followed.
		{name: "a pipe at the name", odd: func(t *testing.T, at string) {
			if err := syscall.Mkfifo(at, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "a link at the name", project: map[string]string{"elsewhere": "version: 0\n"}, odd: func(t *testing.T, at string) {
			if err := os.Symlink("elsewhere", at); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "the imported file is still in the project", project: map[string]string{"lab.yaml": rules}, want: []string{"project/lab.yaml"}},
		{name: "a .yml copy", project: map[string]string{"lab.yml": rules}, want: []string{"project/lab.yml"}},
		{name: "a copy where the command was typed", typed: map[string]string{"lab.yaml": "version: 0\n"}, want: []string{"typed/lab.yaml"}},
		{name: "a copy that says the same", project: map[string]string{"lab.yaml": rules + "# edited\n"}},
		{name: "no copy", project: map[string]string{"other.yaml": rules}},
		{name: "an edit by path", project: map[string]string{"lab.yaml": rules}, byPath: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newRegistryWorld(t)
			project := linkedAgent(t, w)
			folders := map[string]string{"project": project, "typed": w.project}
			for f, text := range tc.project {
				if err := os.WriteFile(filepath.Join(project, f), []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			for f, text := range tc.typed {
				if err := os.WriteFile(filepath.Join(w.project, f), []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.odd != nil {
				tc.odd(t, filepath.Join(project, "lab.yaml"))
			}
			saved := filepath.Join(w.user, registry.AgentsDir, "lab.yaml")
			arg := "lab"
			if tc.byPath {
				arg = saved
				t.Chdir(project) // ./tool is there
			}
			editWith(t, "# edited")
			code, out, errs := run(t, "rules", "edit", arg)
			if code != identity.ExitOK {
				t.Fatalf("exit %d\nstdout %s\nstderr %s", code, out, errs)
			}
			got := copyLines(out)
			if len(got) != len(tc.want) {
				t.Fatalf("lines about another copy: %q, want %d\n%s", got, len(tc.want), out)
			}
			for i, w := range tc.want {
				folder, file, _ := strings.Cut(w, "/")
				want := "! " + filepath.Join(folders[folder], file) + " differs from the saved rules: tego run lab reads " + saved + ", not that file"
				if got[i] != want {
					t.Errorf("line %d\n got %s\nwant %s", i, got[i], want)
				}
			}
		})
	}
}

// TestRulesImportNamesADifferentCopy: after an import, a file <name>.yaml with other text in the folder the command
// runs in, or in the project the agent is linked to, is named as a copy tego run does not read. The file that was
// imported is not: its text is what was saved, but for a name: line the import may add.
func TestRulesImportNamesADifferentCopy(t *testing.T) {
	t.Run("another copy in the folder and in the project", func(t *testing.T) {
		w, src := importWorld(t, "from-elsewhere.yaml", "version: 0\nname: lab\ncommand: [\"/bin/sh\"]\n# newer\n")
		project := linkedAgent(t, w)
		for _, f := range []string{filepath.Join(project, "lab.yaml"), filepath.Join(w.project, "lab.yml")} {
			if err := os.WriteFile(f, []byte(importRules), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		code, out, errs := run(t, "rules", "import", "--force", src)
		if code != identity.ExitOK {
			t.Fatalf("exit %d:\n%s%s", code, out, errs)
		}
		saved := filepath.Join(w.user, registry.AgentsDir, "lab.yaml")
		want := []string{
			"! " + filepath.Join(project, "lab.yaml") + " differs from the saved rules: tego run lab reads " + saved + ", not that file",
			"! " + filepath.Join(w.project, "lab.yml") + " differs from the saved rules: tego run lab reads " + saved + ", not that file",
		}
		if got := copyLines(out); strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Errorf("lines about another copy:\n%s\nwant\n%s\nin\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"), out)
		}
	})
	t.Run("the imported file itself", func(t *testing.T) {
		w := newRegistryWorld(t)
		src := filepath.Join(w.project, "lab.yaml")
		if err := os.WriteFile(src, []byte("version: 0\ncommand: [\"/bin/sh\"]\n"), 0o600); err != nil { // no name: line: the import adds one
			t.Fatal(err)
		}
		code, out, errs := run(t, "rules", "import", "lab.yaml")
		if code != identity.ExitOK || !strings.HasPrefix(saved(t, w, "lab"), "name: lab\n") {
			t.Fatalf("exit %d:\n%s%s", code, out, errs)
		}
		if got := copyLines(out); len(got) != 0 {
			t.Errorf("the file just imported is named as another copy: %q", got)
		}
	})
}
