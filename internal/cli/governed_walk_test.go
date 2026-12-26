// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/handoff"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// governedElsewhere names, for every command and tree verb that the walk below does not run, why it needs no refusal
// of its own here: it writes neither rules nor settings, or the process it speaks to refuses a caller inside a run.
var governedElsewhere = map[string]string{
	"adopt":           "puts running processes under rules it reads; writes none",
	"agents":          "reads",
	"alternate":       "the run's ask socket refuses a caller inside a run",
	"approve":         "the run's ask socket refuses a caller inside a run",
	"ask":             "the run's ask socket refuses a caller inside a run, forget included",
	"compile":         "checks a rules file; writes none",
	"contracts":       "reads",
	"dashboard":       "the dashboard refuses a caller inside a run",
	"dashboard-relay": "refuses inside a run (dashboard_relay.go outsideRuns)",
	"deny":            "the run's ask socket refuses a caller inside a run",
	"dns":             "a query",
	"doctor":          "reads",
	"drift":           "reads",
	"events":          "reads",
	"licenses":        "reads",
	"machine":         "check, test and a root boot check; no rules or settings",
	"machine warm":    "a root boot check; no rules or settings",
	"measure":         "reads",
	"receipt":         "reads a run; writes its own output file",
	"refused-rules":   "reads",
	"rules history":   "reads",
	"rules undo":      "tego-control refuses a widening from inside a run (internal/control/cli)",
	"run":             "starts a run under rules it reads",
	"scan":            "reads",
	"session":         "its verbs are the commands listed here",
	"session list":    "reads",
	"status":          "reads",
	"test":            "self-check",
	"version":         "reads",
	"watch":           "starts a run",
}

// TestEveryWriterOfRulesOrSettingsRefusesInsideARun walks every command and tree verb: one that writes rules or
// settings refuses a caller inside a run, and a new one fails here until it is put in one of the two lists.
func TestEveryWriterOfRulesOrSettingsRefusesInsideARun(t *testing.T) {
	const noRun = "r-00000000-000000000000a-aaaaaa"
	inside := func(t *testing.T) { t.Helper(); governedCaller(t, nil); callerRun(t, "", nil) }
	args := func(a ...string) func(*testing.T) []string {
		return func(t *testing.T) []string { inside(t); return a }
	}
	// fileKept fails the test if the refused command changed the file at path.
	fileKept := func(t *testing.T, path string) {
		t.Helper()
		before, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if after, err := os.ReadFile(path); err != nil || string(after) != string(before) {
				t.Errorf("%s was changed from inside a run: %v\n%s", path, err, after)
			}
		})
	}
	refused := map[string]func(*testing.T) []string{
		"allow": args("allow", "--yes", "example.com", "lab"),
		"block": func(t *testing.T) []string {
			_, id, _ := liveRun(t)
			inside(t)
			return []string{"block", id, "exec", "curl"}
		},
		"grant": func(t *testing.T) []string {
			noTerminal(t, false, "")
			_, id := adjustableRun(t)
			inside(t)
			return []string{"grant", id, "read", "/srv/billing", "--yes"}
		},
		"init": func(t *testing.T) []string {
			dir := t.TempDir()
			if code, _, errs := run(t, "init", dir); code != identity.ExitOK {
				t.Fatalf("init: exit %d %s", code, errs)
			}
			fileKept(t, filepath.Join(dir, initContract))
			inside(t)
			return []string{"init", "--force", "--live-mode", "adjustable", dir}
		},
		"gc":    args("gc"),
		"learn": args("learn", noRun, "--save", "lab"),
		"lift": func(t *testing.T) []string {
			noTerminal(t, false, "")
			_, id := adjustableRun(t)
			inside(t)
			return []string{"lift", id, "read", "/srv/billing", "--yes"}
		},
		"mcp": func(t *testing.T) []string {
			_, id := mcpRun(t, true)
			inside(t)
			return []string{"mcp", "allow", id, "files", "delete_file", "--yes"}
		},
		"pause":  args("pause", noRun),
		"resume": args("resume", noRun),
		"restore": func(t *testing.T) []string {
			_, id := adjustableRun(t)
			inside(t)
			return []string{"restore", id, "read", "/srv/billing"}
		},
		"route": args("route", "clear", noRun, "anthropic"),
		"rule": func(t *testing.T) []string {
			dir, contract := refusedWriteRun(t)
			fileKept(t, contract)
			inside(t)
			return []string{"rule", dir, "1", "--allow"}
		},
		"rules create": nil, // the init command under its tree name
		"rules edit": func(t *testing.T) []string {
			w, src := importWorld(t, "lab.yaml", importRules)
			if code, _, errs := run(t, "rules", "import", src); code != identity.ExitOK {
				t.Fatalf("import: exit %d %s", code, errs)
			}
			editor := filepath.Join(t.TempDir(), "ed")
			if err := os.WriteFile(editor, []byte("#!/bin/sh\necho '# edited' >> \"$1\"\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			t.Setenv("VISUAL", editor)
			t.Cleanup(func() {
				if got := saved(t, w, "lab"); got != importRules {
					t.Errorf("rules edit inside a run changed the saved rules:\n%s", got)
				}
			})
			inside(t)
			return []string{"rules", "edit", "lab"}
		},
		"rules import": func(t *testing.T) []string {
			w, src := importWorld(t, "lab.yaml", importRules)
			t.Cleanup(func() {
				if got := saved(t, w, "lab"); got != "" {
					t.Errorf("rules import inside a run saved rules:\n%s", got)
				}
			})
			inside(t)
			return []string{"rules", "import", src}
		},
		"claude":    args("claude"),
		"codex":     args("codex"),
		"pi":        args("pi"),
		"setup":     args("setup"),
		"stop":      args("stop", noRun),
		"unblock":   args("unblock", noRun, "exec", "curl"),
		"uninstall": args("uninstall"),
		"update":    args("update"),
	}

	var names []string
	handed := map[string]bool{}
	for _, n := range handoff.Nouns() {
		handed[n.Name] = true // tego-control's own nouns; the dashboard and its CLI refuse a caller inside a run
	}
	for _, c := range commands() {
		if !handed[c.Name] {
			names = append(names, c.Name)
		}
	}
	for _, n := range trees() {
		for _, v := range n.verbs {
			if v.cmd != nil || n.name == "rules" && v.name == "create" {
				names = append(names, n.name+" "+v.name)
			}
		}
	}
	for _, name := range names {
		argv, ran := refused[name]
		if _, other := governedElsewhere[name]; other == ran {
			t.Errorf("%q: put it in exactly one of the two lists: it refuses inside a run, or it says why it need not", name)
		}
		if argv == nil {
			continue
		}
		t.Run(name, func(t *testing.T) {
			code, out, errs := run(t, argv(t)...)
			if code == identity.ExitOK || !strings.Contains(errs, "[governed]") {
				t.Errorf("from inside a run: exit %d stdout %q stderr %q, want a [governed] refusal", code, out, errs)
			}
		})
	}
}
