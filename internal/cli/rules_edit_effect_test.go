// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/check/rule"
	"github.com/attention-span-ai/tego/internal/registry"
	"github.com/attention-span-ai/tego/internal/rulefile"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// editedRules saves before as the project's agent.yaml, runs `tego rules edit` with an editor that replaces the text
// with after, and returns what it printed. The edit must be saved. The project has the folders a and b, and files.
func editedRules(t *testing.T, before, after string, files ...string) (stdout, stderr string) {
	t.Helper()
	w := newRegistryWorld(t)
	for _, d := range []string{"a", "b"} {
		if err := os.Mkdir(filepath.Join(w.project, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range files {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(w.project, f)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(w.project, f), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(w.project, "agent.yaml")
	if err := os.WriteFile(path, []byte(before), 0o600); err != nil {
		t.Fatal(err)
	}
	editToText(t, after)
	code, out, errs := run(t, "rules", "edit", path)
	if code != identity.ExitOK || !strings.HasPrefix(out, "✓ Saved and checked "+path+"\n") {
		t.Fatalf("exit %d\nstdout %s\nstderr %s", code, out, errs)
	}
	if now, err := os.ReadFile(path); err != nil || string(now) != after {
		t.Fatalf("the edit was not saved as written (%v):\n%s", err, now)
	}
	return out, errs
}

// TestRulesEditSaysWhatASavedEditAllows: a saved edit that lets the next run do more says so, and names what, in the
// compiled comparison's words (the dashboard's "This will newly allow"). A file cut short in the editor (a line "..."
// ends a YAML document) loses its net: and env: sections and still checks: the person is told that the whole
// environment is passed, in plain words, and nothing about the network, since a file with no net: section gets the
// default one (ADR 0179), which allows less than the section that was cut. An edit that writes net: {mode: open} is
// told that every IP destination is now allowed. The edit stands either way. An edit that allows nothing more prints
// no such line.
func TestRulesEditSaysWhatASavedEditAllows(t *testing.T) {
	const head = "version: 0\nname: helper\ncommand: [\"/bin/sh\"]\nfs:\n  write: [\"./a\"]\n"
	const rest = "net:\n  allow: [\"tcp://127.0.0.1:6443\"]\nenv:\n  pass: [\"PATH\", \"HOME\"]\n  set:\n    KUBECONFIG: \"/dev/null\"\n"
	const says = "! This edit allows more from the next run"
	t.Run("the net: and env: sections are cut off", func(t *testing.T) {
		out, _ := editedRules(t, head+rest, head+"...\n")
		if want := says + ": the rules have no env.pass list now, so the agent gets every variable of yours that env.deny, Tego's own refusals and the credential filter do not remove\n"; strings.Count(out, want) != 1 {
			t.Errorf("want %q once:\n%s", want, out)
		}
		// The network is not said to be open: the cut left the default section, which names no destination.
		for _, wrong := range []string{"every IP destination", "the rules say net: {mode: open} now", "without a destination allow list", "Pass all environment variables"} {
			if strings.Contains(out, wrong) {
				t.Errorf("a cut-off net: section is said to allow more (%q):\n%s", wrong, out)
			}
		}
	})
	t.Run("net: {mode: open} is written and the env: section is cut off", func(t *testing.T) {
		out, _ := editedRules(t, head+rest, head+"net: {mode: open}\n...\n")
		for _, want := range []string{
			says + ":\n",
			"!   the rules say net: {mode: open} now, so every IP destination is allowed\n",
			"!   the rules have no env.pass list now, so the agent gets every variable of yours that env.deny, Tego's own refusals and the credential filter do not remove\n",
		} {
			if strings.Count(out, want) != 1 {
				t.Errorf("want %q once:\n%s", want, out)
			}
		}
		// The comparison's own words for the same two facts are not printed beside the plain ones.
		for _, twice := range []string{"without a destination allow list", "Pass all environment variables"} {
			if strings.Contains(out, twice) {
				t.Errorf("the same widening is said twice (%q):\n%s", twice, out)
			}
		}
	})
	t.Run("one write entry is added", func(t *testing.T) {
		out, _ := editedRules(t, head, strings.Replace(head, `["./a"]`, `["./a", "./b"]`, 1))
		lines := 0
		for l := range strings.SplitSeq(out, "\n") {
			if strings.HasPrefix(l, says) {
				lines++
				if !strings.HasPrefix(l, says+": Write ") || !strings.HasSuffix(l, "/proj/b") {
					t.Errorf("the line does not name the new write entry: %q", l)
				}
			}
		}
		if lines != 1 {
			t.Errorf("want one line that says the edit allows more:\n%s", out)
		}
	})
	t.Run("the exec.allow list is removed", func(t *testing.T) {
		out, _ := editedRules(t, head+"exec:\n  allow: [\"/bin/sh\", \"/bin/true\"]\n", head)
		if want := says + ": the rules have no exec.allow list now, so any program that no exec.deny entry names may start\n"; !strings.Contains(out, want) {
			t.Errorf("want %q:\n%s", want, out)
		}
	})
	t.Run("eight write entries are added", func(t *testing.T) {
		entries := `["./a"`
		for i := range 8 {
			entries += fmt.Sprintf(`, "./new%d"`, i)
		}
		out, _ := editedRules(t, head, strings.Replace(head, `["./a"]`, entries+"]", 1))
		var named []string
		for l := range strings.SplitSeq(out, "\n") {
			if strings.HasPrefix(l, "!   Write ") {
				named = append(named, l)
			}
		}
		more := 0
		for l := range strings.SplitSeq(unquoted(out), "\n") {
			if strings.HasPrefix(l, "!   and 2 more: tego rules check ") && strings.HasSuffix(l, "/proj/agent.yaml prints the rules in full") {
				more++
			}
		}
		if !strings.Contains(out, says+":\n") || len(named) != 6 || more != 1 {
			t.Errorf("want the heading, six of the eight entries and one line for the two more:\n%s", out)
		}
	})
	t.Run("one entry added, one taken", func(t *testing.T) {
		out, _ := editedRules(t, head, strings.Replace(head, `["./a"]`, `["./b"]`, 1))
		lines, added := 0, 0
		for l := range strings.SplitSeq(out, "\n") {
			if !strings.HasPrefix(l, "!") {
				continue
			}
			if strings.HasPrefix(l, says) {
				lines++
			}
			if strings.HasPrefix(l, says+": Write ") && strings.HasSuffix(l, "/proj/b") {
				added++
			}
			if strings.HasSuffix(l, "/proj/a") {
				t.Errorf("the entry the edit took is named as something it allows: %q", l)
			}
		}
		if lines != 1 || added != 1 {
			t.Errorf("want one line naming only the added entry:\n%s", out)
		}
	})
	for name, after := range map[string]string{
		"a comment":              head + rest + "# edited\n",
		"a write entry is taken": strings.Replace(head, `["./a"]`, `[]`, 1) + rest,
	} {
		t.Run("nothing more: "+name, func(t *testing.T) {
			// Line by line: the saved file's path, which the output names, holds this test's name.
			out, _ := editedRules(t, head+rest, after)
			for l := range strings.SplitSeq(out, "\n") {
				if strings.HasPrefix(l, says) || strings.HasPrefix(l, notCompared) || strings.HasPrefix(l, oldUncompiled) {
					t.Errorf("an edit that allows nothing more, and changes nothing the comparison cannot order, says so: %q", l)
				}
			}
		})
	}
}

// TestRulesEditSaysWhatASavedEditTakes: a saved edit that lets the next run do less names what is gone, in the same
// words as one that allows more, and nothing it says is a warning.
func TestRulesEditSaysWhatASavedEditTakes(t *testing.T) {
	const head = "version: 0\nname: helper\ncommand: [\"/bin/sh\"]\nfs:\n  write: [\"./a\"]\n"
	tools := func(lists string) string {
		return head + "ask: {timeout: 2m}\nmcp:\n  - name: github\n    url: https://mcp.example.com/\n    tools: " + lists + "\n"
	}
	for _, tc := range []struct {
		name, before, after string
		want                []string
	}{
		{"one tool", tools("{deny: []}"), tools("{deny: [delete_repo]}"),
			[]string{"This edit allows less from the next run, no longer: Call the tool delete_repo of the server github"}},
		{"a tool that asks now, and one refused", tools("{deny: []}"), tools("{ask: [push], deny: [delete_repo]}"),
			[]string{"This edit allows less from the next run, no longer:", "  Call the tool delete_repo of the server github", "  Call the tool push of the server github without asking"}},
		{"one tool for another", tools("{allow: [get]}"), tools("{allow: [put]}"),
			[]string{"! This edit allows more from the next run: Call the tool put of the server github", "This edit allows less from the next run, no longer: Call the tool get of the server github"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, _ := editedRules(t, tc.before, tc.after)
			if want := strings.Join(tc.want, "\n") + "\n"; !strings.Contains(out, "\n"+want) {
				t.Errorf("want the lines\n%s\ngot\n%s", want, out)
			}
			if strings.Contains(out, notCompared) {
				t.Errorf("an ordered change is said not to be compared:\n%s", out)
			}
		})
	}
}

// TestRulesEditTakesAFolderAway: a folder leaves the rules, and it holds files Tego refuses to write there. The person
// reads that the edit allows less. Nothing about those files is said where nothing of them opened, and where a folder
// the agent could write in goes, only what did.
func TestRulesEditTakesAFolderAway(t *testing.T) {
	const head = "version: 0\nname: helper\ncommand: [\"/bin/sh\"]\nfs:\n"
	project := func(out string) string {
		var lines []string
		for l := range strings.SplitSeq(out, "\n") {
			for _, start := range []string{"Write ", "Ask to write ", "Change the mode, owner or attributes of "} {
				if before, rest, ok := strings.Cut(l, start); ok {
					if i := strings.LastIndex(rest, "/proj/"); i >= 0 {
						l = before + start + rest[i+len("/proj/"):]
					}
					break
				}
			}
			lines = append(lines, l)
		}
		return strings.Join(lines, "\n")
	}
	const more, less = "This edit allows more from the next run", "This edit allows less from the next run, no longer"
	for _, tc := range []struct {
		name, before, after string
		want                []string
		not                 string
	}{
		{"a folder to ask in", "  ask: [\"./a\", \"./b\"]\n", "  ask: [\"./b\"]\n", []string{less + ": Ask to write a\n"}, more},
		{"a folder to write in", "  write: [\"./a\", \"./b\"]\n", "  write: [\"./b\"]\n", []string{more + ":\n!   Change the mode, owner or attributes of a/.bashrc (it was refused)\n!   Change the mode, owner or attributes of a/.vscode (it was refused)\n",
			less + ": Write a\n"}, "Write a/."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, _ := editedRules(t, head+tc.before, head+tc.after, "a/.vscode/tasks.json", "a/.bashrc")
			out = project(out)
			for _, want := range tc.want {
				if !strings.Contains(out, want) {
					t.Errorf("want %q in\n%s", want, out)
				}
			}
			if strings.Contains(out, tc.not) {
				t.Errorf("%q is said:\n%s", tc.not, out)
			}
		})
	}
}

const (
	notCompared   = "! This edit changes rules Tego does not compare ("
	oldUncompiled = "! The rules before this edit did not compile, so the edit was not compared with them: tego rules check "
)

// unquoted is out without the single quotes a path is shell-quoted in when it holds a character a shell reads.
func unquoted(out string) string { return strings.ReplaceAll(out, "'", "") }

// TestRulesEditSaysWhatItDidNotCompare: the comparison orders some families of rules and not others (an env.set value,
// net.listen, HTTP and MCP rules, models and more), and it orders nothing when the old text did not compile. A saved
// edit that changes such a family, or replaces a text that did not compile, prints one line that says the rules were
// not compared and where to read them in full; it claims no widening, and the edit stands.
func TestRulesEditSaysWhatItDidNotCompare(t *testing.T) {
	const head = "version: 0\nname: helper\ncommand: [\"/bin/sh\"]\nfs:\n  write: [\"./a\"]\n"
	const env = "env:\n  pass: [\"PATH\", \"HOME\"]\n  set:\n    KUBECONFIG: \"/dev/null\"\n"
	t.Run("an env.set value and a listener", func(t *testing.T) {
		after := head + "net:\n  allow: []\n  listen: [\"tcp://127.0.0.1:3118\"]\n" + strings.Replace(env, "/dev/null", "/dev/zero", 1)
		out, _ := editedRules(t, head+"net:\n  allow: []\n"+env, after)
		want := notCompared + "environment assignments, listeners): tego rules check "
		if strings.Count(out, "! This edit changes rules") != 1 || !strings.Contains(out, want) || !strings.Contains(unquoted(out), "/proj/agent.yaml prints the rules in full\n") {
			t.Errorf("want one line %q...:\n%s", want, out)
		}
		if strings.Contains(out, "! This edit allows more") {
			t.Errorf("a change the comparison cannot order is said to allow more:\n%s", out)
		}
	})
	t.Run("a program that is not installed", func(t *testing.T) {
		out, _ := editedRules(t, head+"exec:\n  allow: [\"/bin/sh\"]\n", head+"exec:\n  allow: [\"/bin/sh\", \"no-such-program-here\"]\n")
		if want := notCompared + "exec.allow \"no-such-program-here\"): tego rules check "; strings.Count(out, want) != 1 {
			t.Errorf("want %q once:\n%s", want, out)
		}
	})
	// A saved agent with no linked project starts wherever its run is typed: a refused write named from that folder may lie
	// in a place written in full. With the link the two are compared in the project.
	for _, linked := range []bool{false, true} {
		t.Run(fmt.Sprintf("a refused write of a saved agent, linked %v", linked), func(t *testing.T) {
			w := newRegistryWorld(t)
			rules := "version: 0\nname: helper\ncommand: [\"/bin/sh\"]\nfs:\n  write: [\"" + w.project + "/\"]\n"
			file := saveRules(t, w, "helper", rules+"  deny_write: [\"./keep\"]\n")
			t.Chdir(t.TempDir())
			if linked {
				if err := os.WriteFile(filepath.Join(filepath.Dir(file), "helper"+registry.ProjectExt), []byte(w.project+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			editToText(t, rules)
			code, out, errs := run(t, "rules", "edit", "helper")
			if code != identity.ExitOK {
				t.Fatalf("exit %d %s%s", code, out, errs)
			}
			want, not, direction := notCompared+"fs.deny_write \"./keep\"): tego rules check ", "! This edit allows more", rule.Mixed
			if linked {
				want, not, direction = "! This edit allows more", notCompared, rule.Widens
			}
			if strings.Count(out, want) != 1 || strings.Contains(out, not) {
				t.Errorf("want %q once and no %q:\n%s", want, not, out)
			}
			es, err := rulefile.History(w.runs, file)
			if err != nil || len(es) != 1 || es[0].Direction != string(direction) {
				t.Errorf("the change history: %+v %v, want one change that is %s", es, err, direction)
			}
		})
	}
	t.Run("the old text did not compile", func(t *testing.T) {
		out, _ := editedRules(t, head+"fs2: {}\n", head)
		if strings.Count(out, oldUncompiled) != 1 || !strings.Contains(unquoted(out), "/proj/agent.yaml prints the rules in full\n") {
			t.Errorf("want one line %q...:\n%s", oldUncompiled, out)
		}
	})
}

// TestRulesEditPrintsTheWarningsTheEditBrought: tego rules edit printed a compile's errors and never its warnings, so
// a saved edit that the compiler warns about said only "Saved and checked". The warnings the new text has and the old
// text had not are printed after the save; one both texts have is not repeated at every edit.
func TestRulesEditPrintsTheWarningsTheEditBrought(t *testing.T) {
	const value = "not-a-real-token-4f1d"
	t.Setenv("GITHUB_TOKEN", value)
	const head = "version: 0\nname: helper\ncommand: [\"/bin/sh\"]\n"
	const env = "env:\n  pass: [\"PATH\", \"HOME\"]\n"
	out, errs := editedRules(t, head+env, head)
	if strings.Count(errs, "[secret-env]") != 1 || !strings.Contains(errs, "warning: ") || !strings.Contains(errs, "GITHUB_TOKEN") {
		t.Errorf("the warning the edit brought (no env.pass, a credential-like variable in the environment) is not printed once:\n%s", errs)
	}
	// The variable is named; its value is in no output.
	if strings.Contains(out, value) || strings.Contains(errs, value) {
		t.Errorf("the credential-like variable's value is printed:\nstdout %s\nstderr %s", out, errs)
	}
	out, errs = editedRules(t, head, head+"# edited\n")
	if strings.Contains(errs, "[secret-env]") {
		t.Errorf("a warning the file already had is printed again:\n%s", errs)
	}
	if strings.Contains(out, value) || strings.Contains(errs, value) {
		t.Errorf("the credential-like variable's value is printed:\nstdout %s\nstderr %s", out, errs)
	}
}
