// SPDX-License-Identifier: AGPL-3.0-only

package setup

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/agentknow"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"gopkg.in/yaml.v3"
)

// codexRules is what the rules for Codex with a login of its own say, however they are written.
type codexRules struct {
	Command []string `yaml:"command"`
	Capture string   `yaml:"capture"`
	FS      struct {
		Write     []string `yaml:"write"`
		DenyRead  []string `yaml:"deny_read"`
		DenyWrite []string `yaml:"deny_write"`
	} `yaml:"fs"`
	Net struct {
		Allow []string `yaml:"allow"`
	} `yaml:"net"`
	Env struct {
		Pass []string          `yaml:"pass"`
		Set  map[string]string `yaml:"set"`
	} `yaml:"env"`
}

func readCodexRules(t *testing.T, text string) codexRules {
	t.Helper()
	var c codexRules
	if err := yaml.Unmarshal([]byte(text), &c); err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	for i, h := range c.Net.Allow {
		c.Net.Allow[i] = strings.TrimPrefix(h, "tcp://")
	}
	slices.Sort(c.Net.Allow)
	return c
}

// keptCodex composes the rules tego setup writes for Codex with the login id, and returns the home they are for.
func keptCodex(t *testing.T, id string, more func(*Options)) (home, dir string, r *Result) {
	t.Helper()
	home, dir = project(t, ".codex/history.jsonl", ".codex/sessions/", ".codex/packages/"), project(t, "src/")
	if err := os.MkdirAll(filepath.Join(home, agentknow.ByProgram("codex").Kept(id).Folder), 0o700); err != nil {
		t.Fatal(err)
	}
	o := Options{Presets: []string{"no-secrets,no-prod,repo-only-writes"}, Dir: dir, Home: home, Agent: "codex", Interactive: true, KeptLogin: id}
	if more == nil {
		o.Writes = []string{dir + "/"}
	} else {
		more(&o)
	}
	return home, dir, compose(t, o)
}

func codexOnPath(t *testing.T, home string) CheckEnv {
	t.Helper()
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "codex"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	m, _, err := config.LoadSources(config.Sources{}, home, os.Getuid(), config.TrustAbort)
	if err != nil {
		t.Fatal(err)
	}
	return CheckEnv{Machine: m, Options: []agent.CompileOption{agent.WithPATH(bin + ":/usr/bin:/bin"), agent.WithHome(home)}}
}

// TestCodexWithALoginOfItsOwn: the rules reach the hosts of the login that was chosen and no other, Codex's folder is
// the one that holds that login, what Codex only reads there is held, the person's own ~/.codex files that are there stay
// unreadable, and no key is passed: the full-screen program reads none from a variable.
func TestCodexWithALoginOfItsOwn(t *testing.T) {
	for id, hosts := range map[string][]string{
		"chatgpt": {"auth.openai.com:443", "chatgpt.com:443"},
		"api-key": {"api.openai.com:443"},
	} {
		t.Run(id, func(t *testing.T) {
			home, dir, r := keptCodex(t, id, nil)
			folder := filepath.Join(home, ".local/share/tego/codex-"+id)
			c := readCodexRules(t, string(r.Contract))
			if want := []string{"codex", "--no-daemon", "--sandbox", "danger-full-access"}; !slices.Equal(c.Command, want) {
				t.Errorf("command %q, want %q", c.Command, want)
			}
			if !slices.Equal(c.Net.Allow, hosts) {
				t.Errorf("net.allow %q, want %q", c.Net.Allow, hosts)
			}
			if c.Env.Set["CODEX_HOME"] != folder || !slices.Contains(c.FS.Write, folder+"/") {
				t.Errorf("CODEX_HOME %q and fs.write %q, want %s in both", c.Env.Set["CODEX_HOME"], c.FS.Write, folder)
			}
			if want := []string{"~/.codex/history.jsonl", "~/.codex/sessions/"}; !slices.Equal(c.FS.DenyRead, want) {
				t.Errorf("fs.deny_read %q, want %q (config.toml is not there, and an entry must name what is)", c.FS.DenyRead, want)
			}
			// Every project's runs share the folder: what Codex only reads there, no run may write for the next one.
			for _, p := range []string{"AGENTS.md", "AGENTS.override.md", "agents/", ".env", "hooks.json", "hooks/"} {
				if !slices.Contains(c.FS.DenyWrite, folder+"/"+p) {
					t.Errorf("fs.deny_write %q lacks %s", c.FS.DenyWrite, p)
				}
			}
			// Tego makes the held places of a project's folder, never these.
			if text := string(r.Contract); !strings.Contains(text, "so no run may make or change them") || strings.Contains(text, "Tego makes") {
				t.Errorf("the rules' text on the held places is not so for a kept login:\n%s", text)
			}
			if len(c.Env.Pass) > 0 {
				t.Errorf("%q is passed to a program that reads no key from a variable", c.Env.Pass)
			}
			if strings.Contains(string(r.Contract), ".tego/codex") {
				t.Errorf("Codex has a second folder in the project:\n%s", r.Contract)
			}
			if ds, ok := CheckFile(r.Contract, filepath.Join(t.TempDir(), "p.yaml"), dir, codexOnPath(t, home)); !ok {
				t.Errorf("the rules do not compile: %v\n%s", ds, r.Contract)
			}
		})
	}
	dir := project(t, "src/")
	for name, o := range map[string]Options{
		"an ID the agent has none of": {Agent: "codex", Interactive: true, Home: dir, KeptLogin: "github"},
		"an agent with no such login": {Agent: "claude-code", Interactive: true, Home: dir, KeptLogin: "chatgpt"},
		"one task in print mode":      {Agent: "codex", Home: dir, KeptLogin: "chatgpt"},
		"no home":                     {Agent: "codex", Interactive: true, KeptLogin: "chatgpt"},
	} {
		o.Name, o.Dir, o.Presets, o.Writes = "p", dir, []string{"repo-only-writes"}, []string{"src/"}
		if _, err := Compose(o); !IsUsage(err) {
			t.Errorf("%s: %v, want a usage error", name, err)
		}
	}
}

// TestCodexReadOnlyReviewWritesItsLoginFolder: under Read-only review Codex may still renew its login, and nothing else
// outside its state folder passes the check.
func TestCodexReadOnlyReviewWritesItsLoginFolder(t *testing.T) {
	home, dir, r := keptCodex(t, "chatgpt", func(o *Options) { o.ReadOnlyProject = true })
	env, kept := codexOnPath(t, home), filepath.Join(home, ".local/share/tego/codex-chatgpt")
	label := filepath.Join(t.TempDir(), "p.yaml")
	if ds, ok := CheckReviewFile(r.Contract, label, dir, env, ".tego/codex/", kept); !ok {
		t.Fatalf("refused: %v\n%s", ds, r.Contract)
	}
	if ds, ok := CheckReviewFile(r.Contract, label, dir, env, ".tego/codex/", ""); ok || !strings.Contains(ds[len(ds)-1].Message, "resolves outside") {
		t.Errorf("a write outside the state folder passed with no kept login: %v %v", ok, ds)
	}
}

// TestChatGPTPlanRulesAreOne: the example contract, the rules tego setup writes and the one-page Mac guide say the same
// about what a ChatGPT plan needs: the command, the hosts, the terminal devices, no capture, and a folder of Codex's own.
// The one source is agentknow's row and this package's descriptor; the other two are held to it here.
func TestChatGPTPlanRulesAreOne(t *testing.T) {
	read := func(rel string) string {
		b, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	home, _, r := keptCodex(t, "chatgpt", nil)
	setup := readCodexRules(t, string(r.Contract))

	example := readCodexRules(t, read("examples/agents/codex-chatgpt.yaml"))
	compared := map[string]codexRules{"the example": example}
	// The Mac guide that installs the pre-release brings rules of its own. From v0.2.0 on it sends the person to
	// tego setup to choose Codex, and holds none.
	page := read("docs/pdf/src/tego-mac.html")
	if _, block, found := strings.Cut(page, "&lt;&lt;'END'\n"); found {
		text, _, ended := strings.Cut(block, "\nEND\n")
		if !ended {
			t.Fatal("the Mac guide's rules for ChatGPT have no end: compare what it says now")
		}
		compared["the Mac guide"] = readCodexRules(t, text)
	} else if strings.Contains(page, "version: 0") || !strings.Contains(page, "<b>Codex</b>") {
		t.Fatal("the Mac guide neither brings rules for ChatGPT nor says to choose Codex: compare what it says now")
	}

	devices := func(list []string) (out []string) {
		for _, w := range list {
			if strings.HasPrefix(w, "/dev/") {
				out = append(out, w)
			}
		}
		slices.Sort(out)
		return out
	}
	for name, c := range compared {
		if !slices.Equal(c.Command, setup.Command) {
			t.Errorf("%s starts %q, tego setup %q", name, c.Command, setup.Command)
		}
		// Glibc's name cache is a lookup's shortcut, not a host: a refusal of it costs nothing.
		hosts := slices.DeleteFunc(slices.Clone(c.Net.Allow), func(h string) bool { return h == "unix:/var/run/nscd/socket" })
		if !slices.Equal(hosts, setup.Net.Allow) {
			t.Errorf("%s reaches %q, tego setup %q", name, hosts, setup.Net.Allow)
		}
		if !slices.Equal(devices(c.FS.Write), devices(setup.FS.Write)) {
			t.Errorf("%s writes the devices %q, tego setup %q", name, devices(c.FS.Write), devices(setup.FS.Write))
		}
		if c.Capture != setup.Capture || c.Capture != "off" {
			t.Errorf("%s: capture %q, tego setup %q", name, c.Capture, setup.Capture)
		}
		if c.Env.Set["CODEX_HOME"] == "" {
			t.Errorf("%s gives Codex no folder of its own", name)
		}
	}
	if got := strings.Replace(example.Env.Set["CODEX_HOME"], "/home/USER", home, 1); got != setup.Env.Set["CODEX_HOME"] {
		t.Errorf("the example keeps the login in %s, tego setup in %s", got, setup.Env.Set["CODEX_HOME"])
	}
	held := slices.Clone(example.FS.DenyWrite)
	for i, p := range held {
		held[i] = strings.Replace(p, "/home/USER", home, 1)
	}
	if !slices.Equal(held, setup.FS.DenyWrite) {
		t.Errorf("the example holds %q, tego setup %q", held, setup.FS.DenyWrite)
	}
	// The built-in list holds ~/.codex/auth.json whether it is there or not, so setup's rules do not repeat it.
	want := []string{"~/.codex/auth.json"}
	if !slices.Contains(agent.BuiltInDenyRead(), ".codex/auth.json") {
		t.Error("the built-in list no longer holds ~/.codex/auth.json: name it in agentknow's Private")
	}
	for _, p := range agentknow.ByProgram("codex").Private {
		want = append(want, "~/"+p)
	}
	slices.Sort(want)
	slices.Sort(example.FS.DenyRead)
	if !slices.Equal(example.FS.DenyRead, want) {
		t.Errorf("the example keeps %q unreadable, tego setup %q", example.FS.DenyRead, want)
	}
}
