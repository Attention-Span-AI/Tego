// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// secretEnviron is a launching environment with secret-looking variables, each value distinctive so a test can
// show it is printed nowhere.
var secretEnviron = []string{
	"PATH=/usr/bin", "HOME=/home/u", "LANG=C.UTF-8",
	"GITHUB_TOKEN=value-gh-0001", "AWS_SECRET_ACCESS_KEY=value-aws-0002", "STRIPE_API_KEY=value-stripe-0003",
	"DB_PASSWORD=value-db-0004", "TOKENIZER_PATH=/opt/tok", "AWS_ACCESS_KEY_ID=AKIDEXAMPLE",
}

func secretEnvDiags(ds []Diagnostic) []Diagnostic {
	var out []Diagnostic
	for _, d := range ds {
		if d.Code == CodeSecretEnv {
			out = append(out, d)
		}
	}
	return out
}

// TestSecretEnvWarnsWhenTheWholeEnvironmentPasses (ADR 0067): a contract with no env.pass passes the launcher's
// environment to the agent less the variables that look like credentials, so compile names those it leaves out, once,
// as a warning, with the fix. Names that only look alike (TOKENIZER_PATH, AWS_ACCESS_KEY_ID) are not named.
func TestSecretEnvWarnsWhenTheWholeEnvironmentPasses(t *testing.T) {
	f := newFixture(t)
	_, ds := f.compile(f.load("version: 0\nname: a\ncommand: [python]\n"), WithEnviron(secretEnviron))
	got := secretEnvDiags(ds)
	if len(got) != 1 {
		t.Fatalf("%d secret-env diagnostics, want 1:\n%s", len(got), render(ds))
	}
	d := got[0]
	if d.Severity != SeverityWarning {
		t.Errorf("severity %q, want warning", d.Severity)
	}
	if want := "AWS_SECRET_ACCESS_KEY, DB_PASSWORD, GITHUB_TOKEN, STRIPE_API_KEY"; !strings.Contains(d.Message, want) {
		t.Errorf("message %q does not name %s in order", d.Message, want)
	}
	for _, not := range []string{"TOKENIZER_PATH", "AWS_ACCESS_KEY_ID", "LANG"} {
		if strings.Contains(d.Message, not) {
			t.Errorf("message names %s, which does not look secret: %q", not, d.Message)
		}
	}
	if !strings.Contains(d.Message, "are not passed to the agent") {
		t.Errorf("message %q does not say they are left out", d.Message)
	}
	if d.Fix != "name in env.keep each one the agent needs (its model key, for example)" {
		t.Errorf("fix %q", d.Fix)
	}
}

// TestSecretEnvNeverPrintsAValue: the option keeps names only, so no value reaches the compiler, and no diagnostic
// and nothing in the compiled table carries one.
func TestSecretEnvNeverPrintsAValue(t *testing.T) {
	var o compileOptions
	WithEnviron(append([]string{"=C:=x", "NOVALUE"}, secretEnviron...))(&o)
	for _, n := range o.envNames {
		if strings.ContainsAny(n, "=") || strings.HasPrefix(n, "value-") {
			t.Errorf("WithEnviron kept %q, want names only", n)
		}
	}
	if len(o.envNames) != len(secretEnviron)+1 { // "=C:=x" has no name; "NOVALUE" is a name
		t.Errorf("WithEnviron kept %d names: %q", len(o.envNames), o.envNames)
	}
	f := newFixture(t)
	rt, ds := f.compile(f.load("version: 0\nname: a\ncommand: [python]\n"), WithEnviron(secretEnviron))
	all := render(ds) + fmt.Sprintf("%#v", *rt)
	for _, kv := range secretEnviron {
		v := kv[strings.IndexByte(kv, '=')+1:]
		if strings.HasPrefix(v, "value-") && strings.Contains(all, v) {
			t.Errorf("value %q printed:\n%s", v, render(ds))
		}
	}
}

// TestSecretEnvOrderIsDeterministic: the names come out sorted and once, whatever order the environment lists them
// in and however often one repeats.
func TestSecretEnvOrderIsDeterministic(t *testing.T) {
	f := newFixture(t)
	c := f.load("version: 0\nname: a\ncommand: [python]\n")
	reversed := make([]string, 0, len(secretEnviron)+1)
	for i := len(secretEnviron) - 1; i >= 0; i-- {
		reversed = append(reversed, secretEnviron[i])
	}
	reversed = append(reversed, "GITHUB_TOKEN=again")
	_, a := f.compile(c, WithEnviron(secretEnviron))
	_, b := f.compile(c, WithEnviron(reversed))
	da, db := secretEnvDiags(a), secretEnvDiags(b)
	if len(da) != 1 || len(db) != 1 || da[0].Message != db[0].Message {
		t.Errorf("messages differ by environment order:\n%s\n%s", render(da), render(db))
	}
	if strings.Count(db[0].Message, "GITHUB_TOKEN") != 1 {
		t.Errorf("GITHUB_TOKEN named more than once: %q", db[0].Message)
	}
}

// TestSecretEnvSilentCases: an env.pass list (the author chose what passes, empty included), a contract whose
// env.deny and env.set leave no inherited secret, an environment with none, and a compile given no environment
// warn nothing; a profile's env.pass counts, since the warning reads the merged contract.
func TestSecretEnvSilentCases(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.profiles() // copies testdata/profiles, so the file below joins them
	f.file(filepath.Join(f.root, "profiles", "passes.yaml"), "env:\n  pass: [PATH, GITHUB_TOKEN]\n", 0o644)
	cases := []struct {
		name, yaml string
		environ    []string
	}{
		{"env.pass present", "version: 0\nname: a\ncommand: [python]\nenv:\n  pass: [PATH, HOME, GITHUB_TOKEN]\n", secretEnviron},
		{"env.pass empty", "version: 0\nname: a\ncommand: [python]\nenv:\n  pass: []\n  set: {PATH: \"" + f.bin + "\"}\n", secretEnviron},
		{"env.pass from a profile", "version: 0\nname: a\nextends: passes\ncommand: [python]\n", secretEnviron},
		{"denied and set", "version: 0\nname: a\ncommand: [python]\nenv:\n  deny: [GITHUB_TOKEN, AWS_SECRET_ACCESS_KEY]\n  set: {STRIPE_API_KEY: test, DB_PASSWORD: test}\n", secretEnviron},
		{"no secret names", "version: 0\nname: a\ncommand: [python]\n", []string{"PATH=/usr/bin", "HOME=/h", "TOKENIZER_PATH=/x"}},
		{"no environment given", "version: 0\nname: a\ncommand: [python]\n", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var extra []CompileOption
			if tc.environ != nil {
				extra = append(extra, WithEnviron(tc.environ))
			}
			_, ds := f.compile(f.load(tc.yaml), extra...)
			if got := secretEnvDiags(ds); len(got) != 0 {
				t.Errorf("secret-env fired:\n%s", render(got))
			}
		})
	}
}

// TestSecretEnvKeepAndValueShapes: a name env.keep lists is not named (the run passes it); a variable whose name says
// nothing but whose value is a token is named, and the value is printed nowhere; a proxy whose URL holds a password is
// not (the run passes it: it is how the run reaches the network), nor a TEGO_* name, which no run inherits.
func TestSecretEnvKeepAndValueShapes(t *testing.T) {
	f := newFixture(t)
	token := "ghp_" + strings.Repeat("a", 36)
	environ := append([]string{"MY_UPLOAD=" + token, "HTTPS_PROXY=http://u:" + strings.Repeat("p", 8) + "@proxy:3128", "TEGO_PROBE_TOKEN=x"}, secretEnviron...)
	_, ds := f.compile(f.load("version: 0\nname: a\ncommand: [python]\nenv:\n  keep: [GITHUB_TOKEN]\n"), WithEnviron(environ))
	got := secretEnvDiags(ds)
	if len(got) != 1 {
		t.Fatalf("%d secret-env diagnostics, want 1:\n%s", len(got), render(ds))
	}
	if want := "AWS_SECRET_ACCESS_KEY, DB_PASSWORD, MY_UPLOAD, STRIPE_API_KEY"; !strings.Contains(got[0].Message, want) {
		t.Errorf("message %q does not name %s", got[0].Message, want)
	}
	for _, not := range []string{"GITHUB_TOKEN", "HTTPS_PROXY", "TEGO_PROBE_TOKEN", token} {
		if strings.Contains(render(ds), not) {
			t.Errorf("the diagnostics name %s:\n%s", not, render(ds))
		}
	}
}

// TestSecretEnvSilentForAGeneratedContract: a contract Tego generated passes every variable (WithWholeEnvironment), so
// nothing is left out and nothing is named.
func TestSecretEnvSilentForAGeneratedContract(t *testing.T) {
	f := newFixture(t)
	rt, ds := f.compile(f.load("version: 0\nname: a\ncommand: [python]\n"), WithEnviron(secretEnviron), WithWholeEnvironment())
	if got := secretEnvDiags(ds); len(got) != 0 {
		t.Errorf("secret-env fired:\n%s", render(got))
	}
	if rt.EnvFilter() != record.EnvFilterWhole || rt.DropsCredential("GITHUB_TOKEN", "x") {
		t.Errorf("filter %q drops GITHUB_TOKEN %v, want whole and no", rt.EnvFilter(), rt.DropsCredential("GITHUB_TOKEN", "x"))
	}
}

// TestDropsCredential is the run's decision for one inherited variable, by filter: under a pass list and for a
// generated contract nothing is dropped as a credential; otherwise a credential's name or value is, unless env.keep
// names it, and a proxy's value never is.
func TestDropsCredential(t *testing.T) {
	token := "sk-ant-" + strings.Repeat("x", 40)
	inherit := &RuleTable{EnvKeep: []string{"ANTHROPIC_API_KEY"}}
	for _, tc := range []struct {
		name        string
		rt          *RuleTable
		key, value  string
		wantDropped bool
	}{
		{"a credential's name", inherit, "GITHUB_TOKEN", "x", true},
		{"a credential's value", inherit, "UPLOAD", token, true},
		{"kept", inherit, "ANTHROPIC_API_KEY", token, false},
		{"an ordinary variable", inherit, "TOKENIZERS_PARALLELISM", "false", false},
		{"a proxy with a password", inherit, "https_proxy", "http://u:pw@proxy:3128", false},
		{"another URL with a password", inherit, "DATABASE_URL", "postgres://u:pw@db/app", true},
		{"under a pass list", &RuleTable{Env: []string{"GITHUB_TOKEN"}}, "GITHUB_TOKEN", "x", false},
		{"a generated contract", &RuleTable{EnvWhole: true}, "GITHUB_TOKEN", "x", false},
	} {
		if got := tc.rt.DropsCredential(tc.key, tc.value); got != tc.wantDropped {
			t.Errorf("%s: DropsCredential(%s) = %v, want %v", tc.name, tc.key, got, tc.wantDropped)
		}
	}
}

// TestEnvKeepCompiles: env.keep reaches the table less what env.deny removes and less a runtime name, which is warned
// about as env.pass's is, in words that read.
func TestEnvKeepCompiles(t *testing.T) {
	f := newFixture(t)
	path := filepath.Join(f.project, "agent.yaml")
	f.file(path, "version: 0\nname: a\ncommand: [python]\nenv:\n  keep: [ANTHROPIC_API_KEY, GH_TOKEN, TEGO_RUN_ID]\n  deny: [GH_TOKEN]\n", 0o644)
	c, loaded, err := Load(path, f.profiles())
	if err != nil {
		t.Fatalf("load: %v\n%s", err, render(loaded))
	}
	rt, ds := f.compile(c)
	ds = append(loaded, ds...)
	if strings.Join(rt.EnvKeep, ",") != "ANTHROPIC_API_KEY" || rt.Env != nil || rt.EnvFilter() != record.EnvFilterCredentials {
		t.Errorf("keep %v pass %v filter %q", rt.EnvKeep, rt.Env, rt.EnvFilter())
	}
	reserved := withCode(ds, CodeEnvRuntimeReserved)
	if len(reserved) != 1 || !strings.Contains(reserved[0].Message, "env.keep TEGO_RUN_ID is set by the runtime and cannot be kept by the contract") {
		t.Errorf("reserved: %s", render(reserved))
	}
	if len(withCode(ds, CodeRedundantRule)) != 1 {
		t.Errorf("want one redundant-rule warning for GH_TOKEN kept and denied:\n%s", render(ds))
	}
}

func TestEnvProjectDirectoryTokenDoesNotExpandShellVariables(t *testing.T) {
	f := newFixture(t)
	c := f.load("version: 0\nname: a\ncommand: [python]\nenv:\n  set:\n    TMPDIR: '${TEGO_PROJECT_DIR}/.tego/tmp'\n    LITERAL: '$HOME/${UNSET}/$(false)'\n")
	rt, ds := f.compile(c)
	if HasErrors(ds) {
		t.Fatal(render(ds))
	}
	if !filepath.IsAbs(rt.Set["TMPDIR"]) || strings.Contains(rt.Set["TMPDIR"], ProjectDirToken) {
		t.Fatalf("TMPDIR: %q", rt.Set["TMPDIR"])
	}
	if rt.Set["LITERAL"] != "$HOME/${UNSET}/$(false)" {
		t.Fatalf("literal changed: %q", rt.Set["LITERAL"])
	}
	if c.Env.Set["TMPDIR"] != ProjectDirToken+"/.tego/tmp" {
		t.Fatal("compile changed the source contract and its hash")
	}
}

func TestCodexHomeSourceIsInformationalButOverridesStillWarn(t *testing.T) {
	f := newFixture(t)
	c := f.load("version: 0\nname: a\ncommand: [python]\ncapture: forwarder\nmodels:\n  - {provider: openai, host: api.openai.com, port: 443}\nenv:\n  set:\n    CODEX_HOME: /config/source\n    TEGO_RUN_ID: wrong\n    OPENAI_BASE_URL: http://elsewhere\n")
	_, ds := f.compile(c)
	found := map[string]bool{}
	for _, d := range ds {
		if d.Code != CodeEnvRuntimeReserved {
			continue
		}
		for _, name := range []string{"CODEX_HOME", "TEGO_RUN_ID", "OPENAI_BASE_URL"} {
			if strings.Contains(d.Message, name) {
				found[name] = true
				if d.Informational() != (name == "CODEX_HOME") {
					t.Errorf("%s: informational=%v: %+v", name, d.Informational(), d)
				}
			}
		}
	}
	for _, name := range []string{"CODEX_HOME", "TEGO_RUN_ID", "OPENAI_BASE_URL"} {
		if !found[name] {
			t.Errorf("no diagnostic for %s: %+v", name, ds)
		}
	}
}

// A run started through sudo loses the dev shell's variables (sudo's env_reset), so tego/nix-dev-shell passes nothing and a
// build in the run fails. Compile says so in one WARNING (a plain run prints warnings and leaves notes out) when the preset is
// extended, SUDO_UID is in the environment and none of the dev shell's variables is.
func TestDevShellUnderSudoIsAWarning(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	withPreset := func() *Contract {
		c := f.load("version: 0\nname: a\ncommand: [python]\n")
		c.Extends = ExtendsList{"tego/no-secrets", "tego/nix-dev-shell"}
		return c
	}
	sudo := []string{"PATH=/usr/bin", "HOME=/root", "SUDO_UID=1000", "SUDO_USER=u"}
	shell := append([]string{"NIX_CFLAGS_COMPILE=-isystem /x", "IN_NIX_SHELL=impure"}, sudo...)
	for name, tc := range map[string]struct {
		c    *Contract
		env  []string
		want int
	}{
		"through sudo, no shell variable": {withPreset(), sudo, 1},
		"through sudo with -E":            {withPreset(), shell, 0},
		"not through sudo":                {withPreset(), []string{"PATH=/usr/bin"}, 0},
		"no environment given":            {withPreset(), nil, 0},
		"another preset":                  {f.load("version: 0\nname: a\ncommand: [python]\n"), sudo, 0},
	} {
		_, ds := f.compile(tc.c, WithEnviron(tc.env))
		got := withCode(ds, CodeDevShellSudo)
		if len(got) != tc.want {
			t.Errorf("%s: %d notes, want %d:\n%s", name, len(got), tc.want, render(ds))
			continue
		}
		if tc.want == 1 && (got[0].Class() != SeverityWarning || got[0].Informational() || got[0].IsError() || !strings.Contains(got[0].Message, "env_reset") || !strings.Contains(got[0].Fix, "-E")) {
			t.Errorf("%s: the note %+v", name, got[0])
		}
	}
}
