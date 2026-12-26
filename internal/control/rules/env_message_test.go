// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/control/rulesview"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// A short env.set value is a run of letters found all over a message: the editor's error stays whole, and still shows
// no value.
func TestShortEnvValueLeavesTheErrorReadable(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.s.Compile = nil // the real compiler, as the dashboard runs it
	m := config.Builtin()
	m.Home = f.s.Home
	f.s.Machine, f.s.PATH = m, "/usr/bin:/bin"
	writeFile(t, f.contract, strings.Replace(baseText, "exec:\n", "env:\n  set:\n    A: \"e\"\n    B: \"o\"\n    C: \"er\"\nexec:\n", 1))
	ref := f.ref(t, f.contract)
	editor, err := rulesview.EditableEnv(f.text(t))
	if err != nil {
		t.Fatal(err)
	}
	raw := editor + "limits:\n  wall: banana\n"
	p, err := f.s.PlanRaw(context.Background(), RawReq{Ref: ref.Ref, Base: ref.Base, Text: []byte(raw)})
	if err != nil || p.EnvRefused {
		t.Fatalf("PlanRaw: %v %+v", err, p)
	}
	if !strings.Contains(p.Err, "does not compile") || !strings.Contains(p.Err, "banana") || strings.Contains(p.Err, rulesview.Hidden) {
		t.Fatalf("the editor's error is cut up, or shows no cause:\n%s", p.Err)
	}
}

// Every value the message holds is hidden: a short one where it stands alone, a longer one wherever it is, and values
// that lie in or over one another as one.
func TestScrubHidesValuesAndKeepsWords(t *testing.T) {
	const h = rulesview.Hidden
	for name, tc := range map[string]struct {
		msg, want string
		vals      []string
	}{
		"a short value inside words":   {"every entry is read", "every entry is read", []string{"e", "r"}},
		"a short value as a path part": {"the folder /x/e is not there", "the folder /x/" + h + " is not there", []string{"e"}},
		"a short value quoted":         {`got "e" here`, `got "` + h + `" here`, []string{"e"}},
		"after a printed newline":      {`got "a\nxy\txy" here`, `got "a\n` + h + `\t` + h + `" here`, []string{"xy"}},
		"a short value before a dot":   {"file ab.sock in /run", "file " + h + ".sock in /run", []string{"ab"}},
		"a short place":                {"mkdir /t/ab/tmp: denied", "mkdir " + h + "/tmp: denied", []string{"/t/ab"}},
		"a long value inside a word":   {"pre-longsecretsuf", "pre-" + h + "suf", []string{"longsecret"}},
		"a value inside a longer one":  {"seen a-long-secret here", "seen " + h + " here", []string{"a", "a-long-secret"}},
		"two values that overlap":      {"[abcXXXXXdefgh]", "[" + h + "]", []string{"abcXXXXX", "XXXXXdefgh"}},
		"values that spell the marker": {"x value hidden y", h + " " + h + " " + h + " y", []string{"x", "value", "hidden"}},
		"a value printed quoted":       {`got "p\"w" here`, `got "` + h + `" here`, []string{`p"w`}},
		"a long value printed quoted":  {`got "pass\nword-9" here`, `got "` + h + `" here`, []string{"pass\nword-9"}},
		"no values":                    {"nothing to do", "nothing to do", []string{""}},
	} {
		t.Run(name, func(t *testing.T) {
			if got := scrub(tc.msg, tc.vals); got != tc.want {
				t.Fatalf("scrub(%q, %q) = %q, want %q", tc.msg, tc.vals, got, tc.want)
			}
		})
	}
}

// TestCheckNeverShowsAnEnvValue: in the dashboard's editor, the error of a text that does not compile never shows an
// env value, whatever its length: neither a value of env.set the service put back, nor a value typed where a
// variable's name belongs (A40; rule (a) of pkg/spec/identity envtext.go). The compiler prints no value, so the
// message is whole: nothing in it had to be cut out.
func TestCheckNeverShowsAnEnvValue(t *testing.T) {
	t.Parallel()
	for _, v := range []string{"@", "@&", "@&;", "@&;-a-long-secret-value"} {
		t.Run(strconv.Itoa(len(v))+" bytes", func(t *testing.T) { // the value is kept out of the test's own paths
			f := newFixture(t)
			// The real compiler, as the dashboard runs it (no test hook), with the machine's built-in settings.
			f.s.Compile = nil
			m := config.Builtin()
			m.Home = f.s.Home
			f.s.Machine, f.s.PATH = m, "/usr/bin:/bin"
			writeFile(t, f.contract, strings.Replace(baseText, "exec:\n", "env:\n  set:\n    TOKEN: \""+v+"\"\nexec:\n", 1))
			ref := f.ref(t, f.contract)
			// The editor's text: the set value reads (value hidden), and the edit puts the value where a name belongs.
			raw := strings.Replace(f.text(t), "TOKEN: \""+v+"\"", "TOKEN: "+rulesview.Hidden, 1)
			raw = strings.Replace(raw, "env:\n", "env:\n  pass: [PATH, \""+v+"\"]\n", 1)
			p, err := f.s.PlanRaw(context.Background(), RawReq{Ref: ref.Ref, Base: ref.Base, Text: []byte(raw)})
			if err != nil || p.EnvRefused {
				t.Fatalf("PlanRaw: %v %+v", err, p)
			}
			if !strings.Contains(p.Err, "does not compile") || !strings.Contains(p.Err, "env.pass.1: this entry is not an environment variable name") {
				t.Fatalf("the editor's error does not call the entry by its position:\n%s", p.Err)
			}
			if strings.Contains(p.Err, "@") || strings.Contains(p.Err, rulesview.Hidden) {
				t.Fatalf("the editor's error shows, or had to cut out, the env value %q:\n%s", v, p.Err)
			}
		})
	}
}
