// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// TestCompileShowsOwnServers: net.own_servers is a line of tego compile's table and a key of its --json where the rules
// turn it on, and nowhere else; at a tier that needs root a warning says that it does nothing.
func TestCompileShowsOwnServers(t *testing.T) {
	w := newRegistryWorld(t)
	path := filepath.Join(w.project, "agent.yaml")
	compile := func(t *testing.T, body string, more ...string) (out, errs string) {
		t.Helper()
		if err := os.WriteFile(path, []byte("version: 0\nname: helper\ncommand: [\"/bin/sh\"]\nnet:\n  allow: []\n"+body), 0o600); err != nil {
			t.Fatal(err)
		}
		code, out, errs := run(t, append([]string{"compile", path, "--offline"}, more...)...)
		if code != identity.ExitOK {
			t.Fatalf("exit %d\n%s%s", code, out, errs)
		}
		return out, errs
	}
	const key = "  own_servers: true\n"
	for body, want := range map[string]bool{key: true, "  own_servers: false\n": false, "": false} {
		text, _ := compile(t, body)
		if strings.Contains(text, "\nservers ") != want {
			t.Errorf("%q: the table says:\n%s", body, text)
		}
		out, _ := compile(t, body, "--json")
		var keys map[string]json.RawMessage
		if err := json.Unmarshal([]byte(out), &keys); err != nil {
			t.Fatalf("json: %v\n%s", err, out)
		}
		if raw, ok := keys["net_own_servers"]; ok != want || ok && string(raw) != "true" {
			t.Errorf("%q: net_own_servers is %q", body, raw)
		}
	}
	out, errs := compile(t, key+"tier: bpflsm\n")
	if !strings.Contains(out+errs, "net.own_servers") || !strings.Contains(out+errs, "unenforced") {
		t.Errorf("nothing says that the key does nothing at a tier that needs root:\n%s%s", out, errs)
	}
}

// TestCompileShowsListeners: tego compile printed a contract's net.allow entries and nothing about net.listen, in the
// table and in --json, so a person could not see that a port was granted to listen on. A declared list is printed
// after the destinations and is net_listen in --json, each entry in the shape of a destination; an explicit empty list
// is an empty list there, and a contract that declares none has no such key, as before.
func TestCompileShowsListeners(t *testing.T) {
	w := newRegistryWorld(t)
	const head = "version: 0\nname: helper\ncommand: [\"/bin/sh\"]\nnet:\n  allow: [\"tcp://127.0.0.1:6443\"]\n"
	compile := func(t *testing.T, body string, more ...string) string {
		t.Helper()
		path := filepath.Join(w.project, "agent.yaml")
		if err := os.WriteFile(path, []byte(head+body), 0o600); err != nil {
			t.Fatal(err)
		}
		code, out, errs := run(t, append([]string{"compile", path, "--offline"}, more...)...)
		if code != identity.ExitOK {
			t.Fatalf("exit %d\n%s%s", code, out, errs)
		}
		return out
	}
	listed := "  listen: [\"tcp://127.0.0.1:3118\"]\n"
	text := compile(t, listed)
	for _, want := range []string{"\nlisten    1 entries\n", "  net.listen[tcp://127.0.0.1:3118]  tcp    127.0.0.1:3118  static     -    allow\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("the table lacks %q:\n%s", want, text)
		}
	}
	if text := compile(t, ""); strings.Contains(text, "\nlisten ") {
		t.Errorf("a contract with no listener list prints a listen part:\n%s", text)
	}
	for _, tc := range []struct{ name, body, want string }{
		{"a declared listener", listed, `[{"raw":"tcp://127.0.0.1:3118","host":"127.0.0.1","port":3118,"proto":"tcp","static":true,"rule":"net.listen[tcp://127.0.0.1:3118]"}]`},
		{"an explicit empty list", "  listen: []\n", `[]`},
		{"no list", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var keys map[string]json.RawMessage
			out := compile(t, tc.body, "--json")
			if err := json.Unmarshal([]byte(out), &keys); err != nil {
				t.Fatalf("json: %v\n%s", err, out)
			}
			var got string
			if raw, ok := keys["net_listen"]; ok {
				var b bytes.Buffer
				if err := json.Compact(&b, raw); err != nil {
					t.Fatal(err)
				}
				got = b.String()
			}
			if got != tc.want {
				t.Errorf("net_listen is %q, want %q", got, tc.want)
			}
		})
	}
}
