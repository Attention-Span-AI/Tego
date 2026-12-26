// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"charm.land/huh/v2"
	"github.com/attention-span-ai/tego/internal/setup"
	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	uv "github.com/charmbracelet/ultraviolet"
)

// One form shares one set of styles per shade, so nothing that draws may change them: after a list, a checklist and a
// text field were drawn and answered with one theme, its styles are still what a new build gives.
func TestGuideThemeIsBuiltOnceAndNeverChanged(t *testing.T) {
	g := newWalk(nil, io.Discard, true)
	theme := g.theme()
	dark, light := theme.Theme(true), theme.Theme(false)
	if theme.Theme(true) != dark || theme.Theme(false) != light || dark == light {
		t.Fatal("the theme was built again for a shade it already has, or both shades share one")
	}
	enter := uv.KeyPressEvent{Code: uv.KeyEnter}
	var one int
	var several []int
	var text string
	for name, field := range map[string]huh.Field{
		"list":      huh.NewSelect[int]().Title("Which one?").Options(huh.NewOption("a", 0), huh.NewOption("b", 1)).Value(&one),
		"checklist": huh.NewMultiSelect[int]().Title("Which ones?").Options(huh.NewOption("a", 0), huh.NewOption("b", 1)).Value(&several),
		"text":      huh.NewInput().Title("What?").Placeholder("an example").Value(&text),
	} {
		form := huh.NewForm(huh.NewGroup(field)).WithTheme(theme)
		var model huh.Model = form
		model, _ = model.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
		for _, key := range []tea.Msg{uv.KeyPressEvent{Code: uv.KeyDown}, uv.KeyPressEvent{Code: 'a', Text: "a"}, enter} {
			model, _ = model.Update(key)
			_ = model.View()
		}
		if !reflect.DeepEqual(dark, g.styles(true)) || !reflect.DeepEqual(light, g.styles(false)) {
			t.Errorf("drawing the %s changed the styles the whole form shares", name)
		}
	}
}

// Exercise the actual adapter and every question, independently of later route
// choices. An early answer during a walk is fine; a live field losing its input
// subscription is not. The controlling-PTY routes also exercise the decoder.
func TestGuideQuestionKeyWalks(t *testing.T) {
	seen := map[string]bool{}
	for _, route := range guidePTYRoutes() {
		for _, step := range route.steps {
			if seen[step.prompt] || step.prompt == startKeys { // the screen's own keys are no form
				continue
			}
			seen[step.prompt] = true
			t.Run(step.prompt, func(t *testing.T) {
				t.Parallel()
				ctx := testutil.Context(t) // a field that stopped listening ends here, named by its sequence
				random := rand.New(rand.NewPCG(48, 2))
				alphabet := []tea.Msg{
					uv.KeyPressEvent{Code: 'a', Text: "a"}, uv.KeyPressEvent{Code: 'n', Text: "n"},
					uv.KeyPressEvent{Code: '/', Text: "/"}, uv.KeyPressEvent{Code: uv.KeyEscape},
					uv.KeyPressEvent{Code: uv.KeyTab}, uv.KeyPressEvent{Code: uv.KeyUp}, uv.KeyPressEvent{Code: uv.KeyDown},
					uv.KeyPressEvent{Code: uv.KeyEnd}, uv.KeyPressEvent{Code: 'n', Mod: uv.ModCtrl},
					uv.KeyPressEvent{Code: ' ', Text: " "}, uv.KeyPressEvent{Code: uv.KeyEnter},
					uv.KeyPressEvent{Code: uv.KeyBackspace}, uv.PasteEvent{Content: "pasted"},
					uv.KeyPressEvent{Code: uv.KeyTab, Mod: uv.ModShift},
				}
				for sequence := range 300 {
					var events []tea.Msg
					if sequence == 0 {
						// Enter finishes filtering in both Select and MultiSelect.
						for _, c := range "/no" {
							events = append(events, uv.KeyPressEvent{Code: c, Text: string(c)})
						}
						events = append(events, uv.KeyPressEvent{Code: uv.KeyEnter})
					} else {
						for range 1 + random.IntN(16) {
							events = append(events, alphabet[random.IntN(len(alphabet))])
						}
					}
					events = append(events, uv.KeyPressEvent{Code: uv.KeyEscape}, uv.KeyPressEvent{Code: uv.KeyEscape})
					kind := "select"
					switch {
					case step.prompt == "Which rules?":
						kind = "multi"
						// Toggle the first item and submit; if that unchecked
						// the sole item, toggle it back and submit again.
						events = append(events, uv.KeyPressEvent{Code: uv.KeyHome}, uv.KeyPressEvent{Code: ' ', Text: " "}, uv.KeyPressEvent{Code: uv.KeyEnter}, uv.KeyPressEvent{Code: ' ', Text: " "})
					case strings.HasPrefix(step.prompt, "Paste "), strings.HasPrefix(step.prompt, "Path "), strings.HasPrefix(step.prompt, "What command"), strings.HasPrefix(step.prompt, "Other hosts"):
						kind = "text"
						events = append(events, uv.KeyPressEvent{Code: 'u', Mod: uv.ModCtrl}, uv.PasteEvent{Content: "valid.example"})
					}
					events = append(events, uv.KeyPressEvent{Code: uv.KeyEnter}, uv.KeyPressEvent{Code: uv.KeyEnter})
					input := &guideEvents{events: make(chan tea.Msg, len(events))}
					for _, event := range events {
						input.events <- event
					}
					g := newWalk(nil, io.Discard, true)
					g.accessible, g.ctx, g.terminal = false, ctx, &guideTerminal{input: input}
					items := []choice{{name: "no-secrets", checked: true}, {name: "repo-only-writes", checked: true}, {name: "no-prod", checked: true}}
					var err error
					switch kind {
					case "select":
						_, err = g.chooseOne(step.prompt, items)
					case "multi":
						_, err = g.chooseSeveral(step.prompt, items)
					case "text":
						valid := validToken
						if strings.HasPrefix(step.prompt, "Other hosts") {
							valid = func(s string) error { return setup.ValidateHosts(splitList(s)) }
						}
						_, err = g.typeText(step.prompt, "", strings.HasPrefix(step.prompt, "Paste "), valid)
					}
					if err != nil {
						t.Fatalf("seed 48/2 sequence %d (%s): %v", sequence, kind, err)
					}
				}
			})
		}
	}
}

// TestFirstScreenOfTheRulesSetupWrites: in a terminal at Basic, the start of a run of the rules tego setup writes prints
// one line for all of its notes, found in three steps, and nothing else. A refusal of theirs that does not hold here is
// printed in full above it. Piped output keeps every note.
func TestFirstScreenOfTheRulesSetupWrites(t *testing.T) {
	old := stderrIsTerminal
	t.Cleanup(func() { stderrIsTerminal = old })
	home, dir, bin := t.TempDir(), t.TempDir(), t.TempDir()
	for _, d := range []string{filepath.Join(dir, ".git", "hooks"), filepath.Join(home, ".ssh"), filepath.Join(dir, ".tego", "tmp"), filepath.Join(dir, ".tego", "claude")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for path, mode := range map[string]os.FileMode{filepath.Join(dir, ".git", "config"): 0o600, filepath.Join(dir, "key.pem"): 0o600, filepath.Join(bin, "claude"): 0o700} {
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"), mode); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(dir)
	m, _, err := config.LoadSources(config.Sources{}, home, os.Getuid(), config.TrustAbort)
	if err != nil {
		t.Fatal(err)
	}
	r, err := setup.Compose(setup.Options{Presets: []string{"no-secrets,no-prod,repo-only-writes"}, Writes: []string{dir + "/"},
		Name: "p", Dir: dir, Home: home, Agent: "claude-code", Interactive: true})
	if err != nil {
		t.Fatal(err)
	}
	notices := func(text string) (agent.Diagnostic, []agent.Diagnostic) {
		t.Helper()
		c, ds, err := agent.LoadBytes(filepath.Join(home, "p.yaml"), []byte(text), profileSources(m))
		if err != nil {
			t.Fatalf("load: %v %v", err, ds)
		}
		_, cds, err := agent.Compile(c, m, agent.Offline(), agent.WithHome(home), agent.WithPATH(bin+":/usr/bin:/bin"), agent.WithCwd(dir), agent.WithTiers(builtTiers()...))
		if err != nil {
			t.Fatalf("compile: %v %v\n%s", err, cds, text)
		}
		ds = agent.ForTier(append(ds, cds...), "landlock")
		for _, d := range ds {
			if !d.LevelNote() && !d.Informational() {
				return d, ds
			}
		}
		return agent.Diagnostic{}, ds
	}
	// The three writes of a run: the load's, the compile's, and those of the level it got.
	start := func(ds []agent.Diagnostic) string {
		var out bytes.Buffer
		o := runOptions{once: &probeOnce{rules: "shop"}}
		writeRunNotices(&out, ds[:1], o)
		writeRunNotices(&out, ds[1:2], o)
		writeRunNotices(&out, ds[2:], o)
		o.once.sayNotes(&out)
		o.once.sayNotes(&out) // a run says them at its start and, when it was refused, at its end
		return out.String()
	}

	open, ds := notices(string(r.Contract))
	if open.Code != "" {
		t.Errorf("setup's rules hold something that is not refused: %v", open)
	}
	stderrIsTerminal = func() bool { return true }
	if got := start(ds); !strings.HasPrefix(got, "! ") || strings.Count(got, "\n") != 1 || !strings.HasSuffix(got, ". To read them: tego rules check shop\n") {
		t.Errorf("the first screen is not the one line:\n%s", got)
	}
	stderrIsTerminal = func() bool { return false }
	if got := start(ds); !strings.Contains(got, ".git/hooks") || strings.Contains(got, "To read them") {
		t.Errorf("piped output does not hold every note:\n%s", got)
	}

	text := strings.Replace(string(r.Contract), "\nfs:\n", "\nfs:\n  reads: direct\n  deny_read: [key.pem]\n", 1)
	open, ds = notices(text)
	if open.Code != agent.CodeUnenforced {
		t.Fatalf("a deny_read inside the write folder under reads: direct gives no such warning: %v", ds)
	}
	stderrIsTerminal = func() bool { return true }
	if got := start(ds); !strings.Contains(got, "key.pem is unenforced in the landlock tier") || !strings.HasSuffix(got, ". To read them: tego rules check shop\n") {
		t.Errorf("a refusal that does not hold here is not on the first screen:\n%s", got)
	}
}
