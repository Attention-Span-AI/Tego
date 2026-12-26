// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/check/rule"
	"github.com/attention-span-ai/tego/internal/rulefile"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// TestConfirm: only a yes at a terminal, or one given before, goes on.
func TestConfirm(t *testing.T) {
	oldIn, oldTerm := confirmInput, stdinIsTerminal
	t.Cleanup(func() { confirmInput, stdinIsTerminal = oldIn, oldTerm })
	for _, tc := range []struct {
		yes, terminal bool
		typed         string
		code          int
		ok            bool
	}{
		{true, false, "", identity.ExitOK, true},
		{false, false, "y\n", identity.ExitUsage, false},
		{false, true, "y\n", identity.ExitOK, true},
		{false, true, "\n", identity.ExitFinding, false},
		{false, true, "", identity.ExitFinding, false},
	} {
		confirmInput, stdinIsTerminal = strings.NewReader(tc.typed), func() bool { return tc.terminal }
		var out, errs bytes.Buffer
		if code, ok := Confirm("thing do", "Do it?", tc.yes, &out, &errs); code != tc.code || ok != tc.ok {
			t.Errorf("%+v: %d %v\n%s%s", tc, code, ok, out.String(), errs.String())
		}
		if asked := strings.Contains(out.String(), "Do it? [y/N]"); asked != (tc.terminal && !tc.yes) {
			t.Errorf("%+v: asked %v", tc, asked)
		}
	}
}

// TestChangeLines: what goes and what comes each have a title, a long part is cut, and no change says so.
func TestChangeLines(t *testing.T) {
	if got := ChangeLines(rule.Comparison{}); len(got) != 1 || !strings.Contains(got[0], "the same as before") {
		t.Errorf("no change: %q", got)
	}
	more := make([]string, maxChangeLines+3)
	for i := range more {
		more[i] = "a thing"
	}
	got := ChangeLines(rule.Comparison{Less: []string{"another"}, More: more, Unordered: []string{"env"}})
	if len(got) != 2+1+maxChangeLines+1+1 || got[1] != "  another" || got[len(got)-2] != "  and 3 more" || !strings.Contains(got[len(got)-1], "env changes") {
		t.Errorf("%q", got)
	}
}

// TestOpenRules: a rules file is opened by its path, through a link, or by the name of a saved agent, on a machine where no
// agent ran yet too, and is written back only over the text that was read.
func TestOpenRules(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m := config.Builtin()
	m.Home = filepath.Join(dir, "home")
	m.LedgerRoot.Value = filepath.Join(dir, "state", "runs") // the first run would make it
	m.Registry.Value = filepath.Join(dir, "saved")
	agents := filepath.Join(m.Registry.Value, "agents")
	path, link := filepath.Join(agents, "bot.yaml"), filepath.Join(dir, "link.yaml")
	const text = "version: 0\nname: bot\ncommand: [/bin/true]\n"
	if err := errors.Join(os.MkdirAll(agents, 0o700), os.Chmod(dir, 0o700),
		os.WriteFile(path, []byte(text), 0o600), os.Symlink(path, link)); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	for _, arg := range []string{path, link, "bot", "saved/agents/bot.yaml"} {
		r, err := OpenRules(m, arg)
		if err != nil || r.Path != path || string(r.Text) != text {
			t.Fatalf("%s: %+v, %v", arg, r, err)
		}
	}
	if _, err := OpenRules(m, "nobody"); err == nil {
		t.Error("a name nobody has was opened")
	}
	first, err := OpenRules(m, path)
	if err != nil {
		t.Fatal(err)
	}
	if said, err := first.Replace(t.Context(), []byte(text+"# one\n"), "one line", rule.Narrows); err != nil || !strings.Contains(said, "tego rules undo") {
		t.Errorf("replace: %q, %v", said, err)
	}
	if _, err := first.Replace(t.Context(), []byte(text+"# two\n"), "another", rule.Narrows); !errors.Is(err, rulefile.ErrStale) {
		t.Errorf("a file that changed since was written over: %v", err)
	}
}
