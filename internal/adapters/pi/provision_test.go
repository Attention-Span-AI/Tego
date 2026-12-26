// SPDX-License-Identifier: AGPL-3.0-only

package pi

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/adapters/claudecode"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/harness"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

const (
	testExe    = "/opt/tego/bin/tego"
	testRunDir = "/run/user/1000/tego/r-3f9c2a1b-0dllq06ts7400-k7m2pq"
	testReason = testRunDir + "/last-refusal.json"
	testFile   = testRunDir + "/" + ExtensionFile
)

// testRun is a run of argv whose forwarder listens for models.
func testRun(argv []string, models []harness.ModelListener) harness.Run {
	return harness.Run{
		RunID: "r-3f9c2a1b-0dllq06ts7400-k7m2pq", Tier: "landlock", RuntimeDir: testRunDir, ReasonFile: testReason,
		StateDir: testRunDir + "/hook-state", TegoExe: testExe, Argv: argv, Models: models,
		ReadUserFile: func(p string) ([]byte, error) {
			return nil, errors.New("the Pi provisioner reads no file of the user's: " + p)
		},
	}
}

// provision provisions run and checks what every provision must be: accepted by harness.Provision.Check.
func provision(t *testing.T, run harness.Run) harness.Provision {
	t.Helper()
	p, err := Provisioner{}.Provision(run)
	if err != nil {
		t.Fatalf("Provision(%q): %v", run.Argv, err)
	}
	if err := p.Check(run); err != nil {
		t.Fatalf("Provision(%q) is refused by Check: %v", run.Argv, err)
	}
	return p
}

// literal is the JSON value the extension assigns to the constant name, decoded into v.
func literal(t *testing.T, js []byte, name string, v any) {
	t.Helper()
	prefix := "const " + name + " = "
	for line := range strings.SplitSeq(string(js), "\n") {
		if rest, ok := strings.CutPrefix(line, prefix); ok {
			if err := json.Unmarshal([]byte(strings.TrimSuffix(rest, ";")), v); err != nil {
				t.Fatalf("the extension's %s is not JSON: %v: %s", name, err, rest)
			}
			return
		}
	}
	t.Fatalf("the extension assigns no %s:\n%s", name, js)
}

var wantHook = []string{testExe, claudecode.Verb, claudecode.HarnessPi, "--reason", testReason, "--mode", claudecode.ModeJSON}

// TestAPiCommandIsGivenTheExtension: a resolved pi command that starts a session gets -e and the file's path right
// after argv[0], its own arguments after them in order (a "--" and the prompt that follows it stay where they were),
// one file in the runtime directory holding the hook's exact argv, that hook, and TEGO_PI_EXTENSION.
func TestAPiCommandIsGivenTheExtension(t *testing.T) {
	for _, argv := range [][]string{
		{"/usr/bin/pi"},
		{"/home/u/.local/bin/pi", "-p", "--", "Describe this project."},
		{"pi", "--agent-dir", "/w/.tego/pi", "--model", "anthropic/sonnet", "--no-extensions", "fix the test"},
		// A prompt that is a subcommand's word is a prompt: Pi reads a subcommand only as its first argument.
		{"pi", "-p", "install"},
		{"pi", "--", "install"},
	} {
		p := provision(t, testRun(argv, nil))
		want := append([]string{argv[0], "-e", testFile}, argv[1:]...)
		if !slices.Equal(p.Argv, want) {
			t.Errorf("argv %q, want %q", p.Argv, want)
		}
		if len(p.Files) != 1 || p.Files[0].Dir != harness.Runtime || p.Files[0].Name != ExtensionFile {
			t.Fatalf("%q: files %+v, want one, %s in the runtime directory", argv, p.Files, ExtensionFile)
		}
		if !slices.Equal(p.Env, []string{envPiExtension + "=" + testFile}) {
			t.Errorf("%q: env %q", argv, p.Env)
		}
		if p.Hook == nil || !slices.Equal(p.Hook.Argv, wantHook) {
			t.Errorf("%q: hook %+v, want %q", argv, p.Hook, wantHook)
		}
		var hook []string
		literal(t, p.Files[0].Bytes, "hook", &hook)
		if !slices.Equal(hook, wantHook) {
			t.Errorf("%q: the file starts %q, and the run admits exactly %q", argv, hook, wantHook)
		}
		if !strings.Contains(p.Summary, "pi is given -e "+testFile) {
			t.Errorf("%q: summary %q", argv, p.Summary)
		}
	}
}

// TestASubcommandIsProvisionedNothing: pi install, pi auth and the other subcommands start no session, and -e before
// one would make Pi read it as a prompt. Pi takes --agent-dir and its value out first, so a subcommand after them is
// one too.
func TestASubcommandIsProvisionedNothing(t *testing.T) {
	for _, argv := range [][]string{
		{"pi", "install", "npm:@example/pi-tools"}, {"pi", "remove", "x"}, {"pi", "uninstall", "x"}, {"pi", "update"},
		{"pi", "list"}, {"pi", "config", "--local"}, {"pi", "auth", "login", "anthropic"}, {"pi", "mcp", "list"},
		{"/usr/bin/pi", "--agent-dir", "/w/.tego/pi", "install", "./x"},
	} {
		p := provision(t, testRun(argv, []harness.ModelListener{anthropicAt("api.anthropic.com", "http://127.0.0.1:4010")}))
		if p.Argv != nil || len(p.Files) != 0 || len(p.Env) != 0 || p.Hook != nil {
			t.Errorf("%q is provisioned %+v, want nothing", argv, p)
		}
		if !strings.Contains(p.Summary, "starts no session") {
			t.Errorf("%q: summary %q does not say why", argv, p.Summary)
		}
	}
}

// TestAWrapperKeepsItsArgv: harness: pi on a command that is not pi itself (a script that starts it) changes no
// argument, a subcommand's word among them included, and hands the file's path in TEGO_PI_EXTENSION.
func TestAWrapperKeepsItsArgv(t *testing.T) {
	p := provision(t, testRun([]string{"/opt/bin/run-pi.sh", "install", "-e", "mine.ts"}, nil))
	if p.Argv != nil {
		t.Errorf("a wrapper's argv became %q", p.Argv)
	}
	if len(p.Files) != 1 || !slices.Equal(p.Env, []string{envPiExtension + "=" + testFile}) || p.Hook == nil {
		t.Errorf("a wrapper's provision %+v", p)
	}
	if !strings.Contains(p.Summary, `a wrapper passes -e "$`+envPiExtension+`"`) {
		t.Errorf("summary %q", p.Summary)
	}
}

// anthropicAt is the listener at url of an anthropic entry for host.
func anthropicAt(host, url string) harness.ModelListener {
	return harness.ModelListener{Provider: "anthropic", Host: host, Port: 443, URL: url}
}

// at is the listener n of an entry, on loopback.
func at(provider, host string, port, n int) harness.ModelListener {
	return harness.ModelListener{Provider: provider, Host: host, Port: port, URL: fmt.Sprintf("http://127.0.0.1:%d", 4000+n)}
}

// TestRoutesAreTheForwardersListeners: Pi reads no base-URL variable, so the file holds every entry's address with its
// listener, and a base URL for Pi's own provider of an entry's API style where the entry's host is that provider's or
// no provider's (a gateway, a stand-in). An entry for another provider's host moves no provider there: its key would go
// with it. The provision names what is routed; a run with no forwarder routes nothing.
func TestRoutesAreTheForwardersListeners(t *testing.T) {
	for _, tc := range []struct {
		name   string
		models []harness.ModelListener
		home   map[string]string
		ids    []string
		words  string
	}{
		{"no forwarder", nil, map[string]string{}, nil, ""},
		{"the two vendors", []harness.ModelListener{at("anthropic", "api.anthropic.com", 443, 1), at("openai", "api.openai.com", 443, 2)},
			map[string]string{"anthropic": "http://127.0.0.1:4001", "openai": "http://127.0.0.1:4002/v1"}, []string{"anthropic", "openai"},
			"Pi's anthropic and openai model calls go through the run's forwarder"},
		{"a gateway", []harness.ModelListener{at("Anthropic", "llm.corp.example", 8443, 1)},
			map[string]string{"anthropic": "http://127.0.0.1:4001"}, []string{"anthropic"},
			"so does each call of a provider of yours (models.json) to llm.corp.example:8443"},
		{"a gateway beside the vendor", []harness.ModelListener{at("openai", "api.openai.com", 443, 1), at("openai", "llm.corp.example", 443, 2)},
			map[string]string{"openai": "http://127.0.0.1:4001/v1"}, []string{"openai"}, "to llm.corp.example:443"},
		{"a gateway before the vendor", []harness.ModelListener{at("openai", "llm.corp.example", 443, 1), at("openai", "api.openai.com", 443, 2)},
			map[string]string{"openai": "http://127.0.0.1:4002/v1"}, []string{"openai"}, "to llm.corp.example:443"},
		{"a local server and a gateway before the vendor, and the vendor twice", []harness.ModelListener{at("openai", "127.0.0.1", 11434, 1), at("openai", "llm.corp.example", 443, 2),
			at("openai", "api.openai.com", 443, 3), at("openai", "api.openai.com", 8443, 4)},
			map[string]string{"openai": "http://127.0.0.1:4003/v1"}, []string{"openai"}, "to 127.0.0.1:11434"},
		{"two gateways", []harness.ModelListener{at("openai", "llm.corp.example", 443, 1), at("openai", "llm2.corp.example", 443, 2)},
			map[string]string{"openai": "http://127.0.0.1:4001/v1"}, []string{"openai"}, "to llm.corp.example:443"},
		{"another provider's host", []harness.ModelListener{at("openai", "openrouter.ai", 443, 1)}, map[string]string{}, []string{"openrouter"},
			"Pi's openrouter model calls go through the run's forwarder"},
		{"Gemini by either name, and Mistral", []harness.ModelListener{at("google", "GenerativeLanguage.googleapis.com.", 443, 1), at("mistral", "api.mistral.ai", 443, 2)},
			map[string]string{"google": "http://127.0.0.1:4001/v1beta", "mistral": "http://127.0.0.1:4002"}, []string{"google", "mistral"},
			"Pi's google and mistral model calls"},
		{"hosts with the account in them", []harness.ModelListener{at("azure", "corp.openai.azure.com", 443, 1), at("gemini", "europe-west1-aiplatform.googleapis.com", 443, 2)},
			map[string]string{}, []string{"azure", "google-vertex"}, "Pi's azure and google-vertex model calls"},
		{"a local server in its own API", []harness.ModelListener{at("ollama", "127.0.0.1", 11434, 1)}, map[string]string{}, nil,
			"so does each call of a provider of yours (models.json) to 127.0.0.1:11434"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := provision(t, testRun([]string{"pi"}, tc.models))
			var home map[string]string
			literal(t, p.Files[0].Bytes, "routes", &home)
			if !maps.Equal(home, tc.home) {
				t.Errorf("base URLs %v, want %v", home, tc.home)
			}
			var entries []entry
			literal(t, p.Files[0].Bytes, "models", &entries)
			if len(entries) != len(tc.models) {
				t.Errorf("entries %v for %d listeners", entries, len(tc.models))
			}
			// The launcher names these when it drops the provision: the routes go with the file.
			if !slices.Equal(p.Routes, tc.ids) {
				t.Errorf("the provision says it routes %q, want %q", p.Routes, tc.ids)
			}
			if !strings.Contains(p.Summary, tc.words) || (tc.words == "" && strings.Contains(p.Summary, "forwarder")) {
				t.Errorf("summary %q, want %q in it", p.Summary, tc.words)
			}
			if len(p.Unrouted) != 0 {
				t.Errorf("warned %q", p.Unrouted)
			}
		})
	}
}

// TestAProviderWithNoRouteIsNamed: where the run has a forwarder, a provider the command chooses that no entry takes is
// named with what would route it, or with why nothing would; so is Bedrock beside an entry of its own, whose calls
// cannot be sent to a listener. Such a provider is not among the routed.
func TestAProviderWithNoRouteIsNamed(t *testing.T) {
	anthropic := []harness.ModelListener{at("anthropic", "api.anthropic.com", 443, 1)}
	bedrock := append(slices.Clone(anthropic), at("bedrock", "bedrock-runtime.us-east-1.amazonaws.com", 443, 2))
	for _, tc := range []struct {
		name   string
		models []harness.ModelListener
		argv   []string
		want   string
	}{
		{"the routed one", anthropic, []string{"pi", "--model", "anthropic/claude-sonnet-5"}, ""},
		{"no provider named", anthropic, []string{"pi", "--model", "sonnet"}, ""},
		{"one of the person's own", anthropic, []string{"pi", "--model", "mine/m"}, ""},
		{"in a prompt", anthropic, []string{"pi", "-p", "--", "--model", "groq/x"}, ""},
		{"no forwarder", nil, []string{"pi", "--model", "groq/x"}, ""},
		{"another provider", anthropic, []string{"pi", "--model", "groq/llama"},
			"the command chooses Pi's groq models, and no models: entry of the contract takes their calls to the run's forwarder: " +
				"an enforcing run refuses them, never passes them around it; add {provider: openai, host: api.groq.com, port: 443} to models:"},
		{"by --provider, which wins", anthropic, []string{"pi", "--provider", "xai", "--model", "anthropic/x"}, "Pi's xai models"},
		{"a host with the account in it", anthropic, []string{"pi", "--provider", "azure", "--model", "gpt-5.4"}, "host: <the host you use>"},
		{"an API no reader reads", anthropic, []string{"pi", "--model", "radius/auto"}, "Tego reads no answer of this provider's API, so choose another provider"},
		{"Bedrock with no entry", anthropic, []string{"pi", "--model", "amazon-bedrock/x"}, "Tego cannot route this provider's calls"},
		{"Bedrock with an entry", bedrock, []string{"pi", "--model", "amazon-bedrock/x"},
			"Pi's amazon-bedrock model calls do not go through the run's forwarder, although the contract's models: names bedrock-runtime.us-east-1.amazonaws.com:443"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := provision(t, testRun(tc.argv, tc.models))
			if tc.want == "" {
				if len(p.Unrouted) != 0 {
					t.Errorf("warned %q", p.Unrouted)
				}
				return
			}
			if len(p.Unrouted) != 1 || !strings.Contains(p.Unrouted[0], tc.want) {
				t.Errorf("warned %q, want one with %q", p.Unrouted, tc.want)
			}
			if slices.Contains(p.Routes, idBedrock) {
				t.Errorf("Bedrock is among the routed: %q", p.Routes)
			}
		})
	}
}

// TestTheProviderTableIsUsable: every row names a style a counted API has, and every API a parser reads that Pi speaks
// has a row.
func TestTheProviderTableIsUsable(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range piProviders {
		if p.id == "" || p.host == "" || p.host != hostOf(p.host) {
			t.Errorf("row %+v", p)
		}
		for _, s := range p.styles {
			seen[s] = true
			if !agent.BudgetCounts(s) {
				t.Errorf("%s: no parser reads the style %q", p.id, s)
			}
		}
	}
	for _, s := range []string{styleAnthropic, styleOpenAI, styleGemini, styleMistral, styleAzure, styleBedrock} {
		if !seen[s] {
			t.Errorf("no provider of Pi's speaks %s", s)
		}
	}
}

// TestTheFileHoldsAnyPathAsData: the hook's argv and the routes are written as JSON, so a runtime directory or an
// executable whose path holds a quote, a backslash, a newline or a line separator stays one string and no code.
func TestTheFileHoldsAnyPathAsData(t *testing.T) {
	run := testRun([]string{"pi"}, []harness.ModelListener{anthropicAt("api.anthropic.com", "http://127.0.0.1:1/\";process.exit(1);//")})
	run.TegoExe = "/opt/it's \"here\"\\\n\u2028/tego"
	run.ReasonFile = run.RuntimeDir + "/`${x}`/last-refusal.json"
	p := provision(t, run)
	var hook []string
	literal(t, p.Files[0].Bytes, "hook", &hook)
	if len(hook) != len(wantHook) || hook[0] != run.TegoExe || hook[4] != run.ReasonFile {
		t.Errorf("the file's hook %q does not hold the paths as given", hook)
	}
	var routes map[string]string
	literal(t, p.Files[0].Bytes, "routes", &routes)
	if routes["anthropic"] != run.Models[0].URL {
		t.Errorf("the file's route %q", routes["anthropic"])
	}
	if n := strings.Count(string(p.Files[0].Bytes), "process.exit"); n != 2 {
		t.Errorf("process.exit appears %d times in the file, want twice, inside the strings of the route and the entry", n)
	}
	if strings.Contains(string(p.Files[0].Bytes), "%!") {
		t.Error("the file's template and its values do not fit")
	}
}

// TestARunItCannotProvisionIsRefused: with no command, no reason file or no absolute tego path the hook could not
// run, and a run recorded as provisioned would tell the agent nothing.
func TestARunItCannotProvisionIsRefused(t *testing.T) {
	for name, change := range map[string]func(*harness.Run){
		"no command":             func(r *harness.Run) { r.Argv = nil },
		"no reason file":         func(r *harness.Run) { r.ReasonFile = "" },
		"no runtime directory":   func(r *harness.Run) { r.RuntimeDir = "" },
		"a relative tego binary": func(r *harness.Run) { r.TegoExe = "tego" },
	} {
		run := testRun([]string{"pi"}, nil)
		change(&run)
		if _, err := (Provisioner{}).Provision(run); !errors.Is(err, errProvision) {
			t.Errorf("%s: %v, want a refusal", name, err)
		}
	}
}

// TestNamesMatchTheEngines: the adapter may not import the package this name lives in, so a test holds them equal.
func TestNamesMatchTheEngines(t *testing.T) {
	if envPiExtension != identity.EnvPiExtension {
		t.Errorf("envPiExtension %q, identity.EnvPiExtension %q", envPiExtension, identity.EnvPiExtension)
	}
	if harness.Pi != claudecode.HarnessPi || harness.Detect(piName) != harness.Pi {
		t.Errorf("the hook's word %q, the harness %q, and what a command named %s detects as, %q, differ",
			claudecode.HarnessPi, harness.Pi, piName, harness.Detect(piName))
	}
}
