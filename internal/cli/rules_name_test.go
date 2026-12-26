// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// rulesNameForms are ways to write the same rules file: with is the text as saved under the name other, named says
// that the file gives itself the name lab.
var rulesNameForms = []struct {
	what, text, with string
	named            bool
}{
	{"a comment after the name", "version: 0\nname: lab # the lab\n", "version: 0\nname: other # the lab\n", true},
	{"quotes", "name: \"lab\"\nversion: 0\n", "name: other\nversion: 0\n", true},
	{"line ends of Windows", "version: 0\r\nname: lab\r\ncapture: off\r\n", "version: 0\r\nname: other\r\ncapture: off\r\n", true},
	{"a byte order mark", "\ufeffname: lab\nversion: 0\n", "\ufeffname: other\nversion: 0\n", true},
	{"a byte order mark and no name", "\ufeffversion: 0\n", "\ufeffname: other\nversion: 0\n", false},
	{"the document marker", "---\nversion: 0\n", "---\nname: other\nversion: 0\n", false},
	{"a comment, then the document marker", "# mine\n\n---\nversion: 0\n", "# mine\n\n---\nname: other\nversion: 0\n", false},
	{"a name with no value", "version: 0\nname:\ncapture: off\n", "version: 0\nname: other\ncapture: off\n", false},
	{"no name", "# mine\nversion: 0\n", "name: other\n# mine\nversion: 0\n", false},
	{"a name: that is not the file's own", "version: 0\nmcp:\n  servers:\n    - name: lab\n", "name: other\nversion: 0\nmcp:\n  servers:\n    - name: lab\n", false},
}

// TestTheRulesOwnName: the import and the guide read a rules file's name and set it in every form the file may have.
func TestTheRulesOwnName(t *testing.T) {
	for _, c := range rulesNameForms {
		file := filepath.Join(t.TempDir(), "rules.yaml")
		if err := os.WriteFile(file, []byte(c.text), 0o600); err != nil {
			t.Fatal(err)
		}
		want := ""
		if c.named {
			want = "lab"
		}
		if got := rulesFileName(file); got != want {
			t.Errorf("%s: the guide reads the name %q, want %q", c.what, got, want)
		}
		if got, code := ownRules("other", file, io.Discard); code != identity.ExitOK || string(got) != c.with {
			t.Errorf("%s: the guide saves (exit %d)\n%q, want\n%q", c.what, code, got, c.with)
		}
		name, text, err := importName("/home/me/other.yaml", []byte(c.text))
		wantName, wantText := "other", c.with
		if c.named {
			wantName, wantText = "lab", c.text
		}
		if err != nil || name != wantName || string(text) != wantText {
			t.Errorf("%s: imported as %q, %v:\n%q, want %q:\n%q", c.what, name, err, text, wantName, wantText)
		}
	}
}

// TestANameThatCannotBeSet: a name written where no line of its own holds it is read, and never set wrongly.
func TestANameThatCannotBeSet(t *testing.T) {
	file := filepath.Join(t.TempDir(), "rules.yaml")
	if err := os.WriteFile(file, []byte("{version: 0, name: lab}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := rulesFileName(file); got != "lab" {
		t.Errorf("read as %q", got)
	}
	var errs strings.Builder
	if text, code := ownRules("other", file, &errs); code == identity.ExitOK || !strings.Contains(errs.String(), "name: other") {
		t.Errorf("exit %d, %q, said %q", code, text, &errs)
	}
}
