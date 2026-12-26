// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// forwarderOnlyKey is a key of the contract that only Tego's forwarder acts on, and what a contract that has it beside
// capture: off gets for it.
type forwarderOnlyKey struct {
	yaml string // the contract's lines that write it; the key's own line holds "# HERE"
	code string // the finding's code: a warning's, or a refusal's
	err  bool   // the contract is refused, not warned
}

const someModel = "models:\n  - {provider: anthropic, host: api.example.com, port: 443}\n"

// forwarderOnlyKeys are the keys that do nothing where no request passes through the forwarder.
var forwarderOnlyKeys = map[string]forwarderOnlyKey{
	"limits.tokens":   {"limits:\n  tokens: 1000 # HERE\n", identity.CodeBudgetUnmetered, false},
	"limits.cost_usd": {"limits:\n  cost_usd: 1.5 # HERE\n", identity.CodeBudgetUnmetered, false},
	"limits.repeats":  {"limits:\n  repeats: 5 # HERE\n", identity.CodeBudgetUnmetered, false},
	"limits.window":   {"limits:\n  tokens: 1000\n  window: 24h # HERE\n", CodeForwarderOnly, false},
	"models":          {"net: {}\nmodels:\n  - {provider: anthropic, host: api.example.com, port: 443} # HERE\n", CodeForwarderOnly, false},
	"models.tls":      {"models:\n  - provider: ollama\n    host: localhost\n    port: 11434\n    tls: false # HERE\n", CodeContradiction, true},
	"models.routes": {"models: # HERE\n  - provider: anthropic\n    host: api.example.com\n    port: 443\n    routes:\n" +
		"      - {name: other, host: llm.example.com, port: 443}\n", CodeContradiction, true},
	"net.http":    {someModel + "net:\n  http: # HERE\n    - {host: api.example.com, allow: [/v1/messages]}\n", CodeSchema, true},
	"net.proxy":   {someModel + "net:\n  proxy: # HERE\n    http2: true\n", CodeSchema, true},
	"credentials": {"credentials: # HERE\n  - {name: key, env: MY_KEY, allow: [\"api.example.com:443\"]}\n", CodeContradiction, true},
}

// actElsewhere are the keys something else than the forwarder acts on, a section whole where its name stands alone:
// the kernel's rules, the supervisor, the launcher, the record or the MCP relay. ask.hold is one: hold: request, the one
// value that needs the forwarder, is refused without it (validateAsk).
var actElsewhere = strings.Fields(`
	version name revision extends command learn fs exec env mcp record tier capture
	io_uring keyring ipc setuid host_sockets keep_descendants harness reason ask gate live
	prompt skills visibility docker containers
	net.mode net.assurance net.allow net.ask net.listen net.own_servers net.ingress net.limits net.dns
	limits.cpu limits.cpu_weight limits.memory limits.memory_high limits.pids limits.wall limits.stall_after
`)

// TestForwarderOnlyKeysAreListed: every key of the contract is in one of the two lists above, so a new one is
// classified by the person who adds it. A key that only the forwarder reads then needs its finding
// (compiler.forwarderOnly, or a refusal), which TestForwarderOnlyKeysSaySo asks for.
func TestForwarderOnlyKeysAreListed(t *testing.T) {
	seen := map[string]bool{}
	listed := func(path string) bool {
		_, only := forwarderOnlyKeys[path]
		elsewhere := slices.Contains(actElsewhere, path)
		if only && elsewhere {
			t.Errorf("%s is in both lists", path)
		}
		seen[path] = only || elsewhere
		return only || elsewhere
	}
	mapOf := func(f *field) map[string]*field {
		for f.elem != nil {
			f = f.elem
		}
		return f.fields
	}
	for name, f := range contractSchema.fields {
		if listed(name) {
			continue
		}
		children := mapOf(f)
		if len(children) == 0 {
			t.Errorf("%s is a new key: add it to forwarderOnlyKeys when only the forwarder reads it, to actElsewhere when not", name)
		}
		for child := range children {
			if !listed(name + "." + child) {
				t.Errorf("%s.%s is a new key: add it to forwarderOnlyKeys when only the forwarder reads it, to actElsewhere when not", name, child)
			}
		}
	}
	// models is listed whole; two of its keys are refusals of their own.
	for child := range mapOf(contractSchema.fields["models"]) {
		if !slices.Contains([]string{"provider", "host", "port", "tls", "routes"}, child) {
			t.Errorf("models.%s is a new key: only the forwarder reads models:, so say what it does under capture: off", child)
		}
		seen["models."+child] = true
	}
	for _, path := range slices.Concat(actElsewhere, slices.Collect(maps.Keys(forwarderOnlyKeys))) {
		if !seen[path] {
			t.Errorf("%s is listed, and the contract has no such key", path)
		}
	}
}

// TestForwarderOnlyKeysSaySo: under capture: off each such key is said once, at its own line, with what to write.
func TestForwarderOnlyKeysSaySo(t *testing.T) {
	for name, key := range forwarderOnlyKeys {
		t.Run(name, func(t *testing.T) {
			text := "version: 0\nname: direct\ncommand: [/bin/true]\ncapture: off\n" + key.yaml
			line := 1 + strings.Count(text[:strings.Index(text, "# HERE")], "\n")
			c, ds, err := LoadBytes("direct.yaml", []byte(text), nil)
			if err == nil {
				_, ds, err = Compile(c, &config.Machine{}, Offline(), WithMountInfo(""))
			}
			if (err != nil) != key.err {
				t.Fatalf("error %v, want one: %v\n%s", err, key.err, render(ds))
			}
			first, _, _ := strings.Cut(name, ".")
			last := name[strings.LastIndex(name, ".")+1:]
			var got []Diagnostic
			for _, d := range ds {
				if d.Code == key.code && d.IsError() == key.err && strings.Contains(d.Message, first) && strings.Contains(d.Message, last) {
					got = append(got, d)
				}
			}
			if len(got) != 1 {
				t.Fatalf("%d findings [%s], want one:\n%s", len(got), key.code, render(ds))
			}
			d := got[0]
			if !key.err && (d.Line != line || d.Fix == "") {
				t.Errorf("at line %d with the fix %q, want line %s and a fix", d.Line, d.Fix, strconv.Itoa(line))
			}
		})
	}
}

// TestForwarderOnlyWarnsOnlyWhereNothingIsCaptured: with a forwarder there is nothing to say, nor for models: where no
// net: section is written, since its endpoints are then what the run may reach.
func TestForwarderOnlyWarnsOnlyWhereNothingIsCaptured(t *testing.T) {
	for name, text := range map[string]string{
		"the forwarder": "capture: forwarder\nnet: {}\nlimits: {tokens: 1000, window: 24h}\n" + someModel,
		"no net: key":   "capture: off\n" + someModel,
	} {
		c, ds, err := LoadBytes("direct.yaml", []byte("version: 0\nname: direct\ncommand: [/bin/true]\n"+text), nil)
		if err != nil {
			t.Fatalf("%s: %v\n%s", name, err, render(ds))
		}
		_, ds, err = Compile(c, &config.Machine{}, Offline(), WithMountInfo(""))
		if err != nil {
			t.Fatalf("%s: %v\n%s", name, err, render(ds))
		}
		for _, d := range ds {
			if d.Code == CodeForwarderOnly || d.Code == identity.CodeBudgetUnmetered {
				t.Errorf("%s: %s", name, d.Error())
			}
		}
	}
}
