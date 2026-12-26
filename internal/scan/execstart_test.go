// SPDX-License-Identifier: AGPL-3.0-only

package scan

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/scan/result"
)

func TestUnitSystemdDifferential(t *testing.T) {
	var oracle struct {
		SystemdVersion string `json:"systemd_version"`
		Cases          []struct {
			Name            string   `json:"name"`
			Input           string   `json:"input"`
			SystemdCommands []string `json:"systemd_commands"`
			Exec            []struct {
				Program   string `json:"program"`
				Arguments int    `json:"arguments"`
			} `json:"exec"`
		} `json:"cases"`
	}
	if e := json.Unmarshal(fixtureContent(t, "systemd-execstart.json"), &oracle); e != nil {
		t.Fatal(e)
	}
	if oracle.SystemdVersion == "" || len(oracle.Cases) == 0 {
		t.Fatal("missing systemd oracle provenance")
	}
	for _, tc := range oracle.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			if len(tc.SystemdCommands) != len(tc.Exec) {
				t.Fatal("systemd command count differs from expected observations")
			}
			doc, e := parseUnit(t.Context(), strings.NewReader(tc.Input))
			if e != nil || len(doc.Exec) != len(tc.Exec) {
				t.Fatalf("%s reported %q; scan returned %+v (%v)", oracle.SystemdVersion, tc.SystemdCommands, doc, e)
			}
			for i, want := range tc.Exec {
				got := doc.Exec[i]
				if got.Program != want.Program || got.Arguments != want.Arguments {
					t.Fatalf("%s reported %q; scan returned %+v, want %+v", oracle.SystemdVersion, tc.SystemdCommands[i], got, want)
				}
			}
			assertNoCanary(t, doc)
		})
	}
}

// Port of TestRvEscapedBackslashIsNotContinuation from the independent review.
func TestUnitEscapedBackslashIsNotContinuation(t *testing.T) {
	doc, e := parseUnit(t.Context(), strings.NewReader("[Service]\nEnvironment=A=b\\\\\nExecStart=/usr/bin/codex\n"))
	if e != nil || len(doc.Exec) != 1 || doc.Exec[0].Program != "codex-native" {
		t.Fatalf("escaped backslash hid the following start: %+v (%v)", doc, e)
	}
}

// Port of TestRvNodeWrapperExpansion, including values deliberately discarded
// while scanning. Expansion uncertainty must not become a clean no-match.
func TestExecStartExpansionIsUnresolved(t *testing.T) {
	for _, raw := range []string{
		`/usr/bin/node $CODEX_JS`,
		`/usr/bin/node ${HOME}/.npm/lib/node_modules/@openai/codex/bin/codex.js`,
		`/usr/bin/node %h/script.js`,
		`/usr/bin/node ${SCRIPT}`,
		`/usr/bin/node --token $CODEX_JS`,
		`/usr/bin/node --token ${CODEX_JS}`,
		`/usr/bin/node --token %h/script.js`,
		`/usr/bin/node --require=%h/script.js`,
		`/usr/bin/node /opt/@openai/codex/bin/codex.js --token $SECRET`,
		`/usr/bin/true $CMD`,
		`/usr/bin/true --password ${SECRET}`,
		`/usr/bin/codex --token $SECRET`,
		`@/usr/bin/node $ARGV0 /opt/@openai/codex/bin/codex.js`,
		`/usr/bin/node "\x24CODEX_JS"`,
		`/$ROOT/codex`,
		`%h/codex`,
	} {
		t.Run(raw, func(t *testing.T) {
			got, e := parseExecStart([]byte(raw + " --key " + mcpCanary))
			if e == nil || fixedReason(e) != "unresolved" {
				t.Fatalf("expansion passed without uncertainty: %+v (%v)", got, e)
			}
			if got != (unitExec{}) {
				t.Fatalf("partial expansion evidence retained: %+v", got)
			}
			assertNoCanary(t, got)
			assertNoCanary(t, e)
		})
	}
}

func TestExecStartMeasuredWordBound(t *testing.T) {
	const maxArguments = 256
	for _, prefix := range []string{"codex ", "@codex argv0 "} {
		t.Run(prefix, func(t *testing.T) {
			got, e := parseExecStart([]byte(prefix + strings.Repeat("arg ", maxArguments)))
			if e != nil || got.Arguments != maxArguments || got.Program != "codex-native" {
				t.Fatalf("within measured argument cap: %+v (%v)", got, e)
			}
			got, e = parseExecStart([]byte(prefix + strings.Repeat("arg ", maxArguments+1)))
			if e != errLimit || got != (unitExec{}) {
				t.Fatalf("argument cap not enforced: %+v (%v)", got, e)
			}
		})
	}
}

func TestExecStartLaunchWrappersAreUnresolved(t *testing.T) {
	for _, base := range []string{"sh", "bash", "dash", "zsh", "env", "tego", "nohup", "timeout", "nice", "setsid", "stdbuf", "npx", "bunx", "uvx", "tmux", "screen"} {
		t.Run(base, func(t *testing.T) {
			got, e := parseExecStart([]byte("/usr/bin/" + base + " /usr/local/bin/codex --key " + mcpCanary))
			if e == nil || fixedReason(e) != "unresolved" || got != (unitExec{}) {
				t.Fatalf("launcher passed without uncertainty: %+v (%v)", got, e)
			}
			assertNoCanary(t, got)
			assertNoCanary(t, e)
		})
	}
}

func TestExecStartLiteralDollarsAndFixedSpecifier(t *testing.T) {
	for _, tc := range []struct{ raw, program string }{
		{`/usr/bin/true $$VALUE`, ""},
		{`:/usr/bin/node ${HOME}/.npm/lib/node_modules/@openai/codex/bin/codex.js`, "codex-node"},
		{`/usr/bin/node %h/.npm/lib/node_modules/@openai/codex/bin/codex.js`, "codex-node"},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			got, e := parseExecStart([]byte(tc.raw))
			if e != nil || got.Program != tc.program {
				t.Fatalf("literal argument or fixed script suffix became unresolved: %+v (%v)", got, e)
			}
		})
	}
}

func TestUnitUnresolvedLaunchIsDisclosed(t *testing.T) {
	for _, raw := range []string{
		`|codex`,
		`| codex`,
		`@|codex login`,
		`-:|codex`,
		`|@-:!codex login`,
		`/usr/bin/node $CODEX_JS`,
		`/usr/bin/node %h/script.js`,
		`/usr/bin/true --password ${SECRET}`,
		`/usr/bin/nohup /usr/local/bin/codex`,
		`/usr/bin/npx -y @openai/codex`,
		`/usr/bin/timeout 1h codex`,
	} {
		t.Run(raw, func(t *testing.T) {
			o := commandOptions(t)
			if e := os.RemoveAll(filepath.Join(o.ProcRoot, "20")); e != nil {
				t.Fatal(e)
			}
			o.Check = true
			writeSettings(t, o.Directory, ".config/systemd/user/unresolved-agent.service", []byte("[Service]\nEnvironment=CODEX_JS="+mcpCanary+"\nExecStart="+raw+"\n"))
			s := Collect(t.Context(), o).Snapshot
			found := false
			for _, src := range s.Sources {
				if src.Kind == "E" && src.Locator != nil && strings.HasSuffix(string(*src.Locator), "/unresolved-agent.service") {
					found = src.State == "not-read" && src.Reason == "unresolved"
				}
			}
			if !found || s.Counts.Units != 0 || s.Check != "none-observed" || s.ExitCode() != 0 || s.Status != "partial" {
				t.Fatalf("unresolved unit was not disclosed: source=%t units=%d check=%s exit=%d status=%s", found, s.Counts.Units, s.Check, s.ExitCode(), s.Status)
			}
			if _, e := result.Encode(s); e != nil {
				t.Fatal(e)
			}
			for _, verbose := range []bool{false, true} {
				var out, errs bytes.Buffer
				if e := result.Render(&out, &errs, s, false, verbose, nil); e != nil {
					t.Fatal(e)
				}
				text := out.String() + errs.String()
				if strings.Contains(text, "No match") || strings.Contains(text, "No agent") {
					t.Fatalf("uncertainty printed negative summary: %s", text)
				}
				if !strings.Contains(text, "unresolved-agent.service") || !strings.Contains(text, "could not be determined") {
					t.Fatalf("missing named uncertainty (verbose %t): %s", verbose, text)
				}
			}
			assertNoCanary(t, s)
		})
	}
}

// Installed systemd.service(5), systemd 257.9, COMMAND LINES table 2:
// @, -, :, +, !, !!, their permitted combinations, and the special forms
// immediately following the table. Shell prefix | is documented in v260.
func TestExecStartDocumentedForms(t *testing.T) {
	for _, tc := range []struct {
		name, raw  string
		args       int
		unresolved bool
	}{
		{"argv0", "@codex custom arg", 1, false},
		{"ignore-failure", "-codex arg", 1, false},
		{"literal-environment", ":codex $USER", 1, false},
		{"full-privileges", "+codex arg", 1, false},
		{"credentials", "!codex arg", 1, false},
		{"ambient-fallback", "!!codex arg", 1, false},
		{"combined", "+:-@codex custom $TEST", 1, false},
		{"combined-reordered", "@-:!!codex custom $TEST", 1, false},
		{"quoted-path-spaces", `"/opt/program files/codex" arg`, 1, false},
		{"absolute", "/usr/bin/codex arg", 1, false},
		{"unquoted-midword", `/usr/bin/co"dex" arg`, 1, false},
		{"literal-dollar", "codex $$USER", 1, false},
		{"environment-word", "codex $USER", 0, true},
		{"environment-part", "codex prefix${USER}", 0, true},
		{"executable-environment", "$COMMAND arg", 0, true},
		{"executable-specifier", "%h/codex arg", 0, true},
		{"argument-specifier", "codex %h", 1, false},
		{"escaped-semicolon", `codex / >/dev/null & \; ls`, 5, false},
		{"shell-explicit", "sh -c codex", 0, true},
		{"shell-prefix", "|codex", 0, true},
		{"shell-standalone", "| codex", 0, true},
		{"shell-argv0", "@|codex login", 0, true},
		{"shell-after-prefixes", "+:-@|codex login", 0, true},
		{"shell-ambient-fallback", "!!|codex", 0, true},
		{"shell-escaped", `"\x7ccodex"`, 0, true},
		{"shell-before-prefixes", "|@-:!codex login", 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseExecStart([]byte(tc.raw))
			if tc.unresolved {
				if err != errUnresolved || got != (unitExec{}) {
					t.Fatalf("want unresolved without evidence, got %+v (%v)", got, err)
				}
			} else if err != nil || got.Program != "codex-native" || got.Arguments != tc.args {
				t.Fatalf("documented form: %+v (%v), want codex with %d args", got, err, tc.args)
			}
		})
	}
}

func TestUnitCombinedBudgetAfterFinalCommand(t *testing.T) {
	for _, suffix := range []string{"# padding\n", "; padding\n", "\n", "[Unit]\n", "Description=padding\n"} {
		t.Run(strings.TrimSpace(suffix), func(t *testing.T) {
			// Two physical lines and one ExecStart word leave 4093 physical lines.
			prefix := "[Service]\nExecStart=codex\n"
			good := prefix + strings.Repeat(suffix, unitTokenLimit-3)
			doc, err := parseUnit(t.Context(), strings.NewReader(good))
			if err != nil || len(doc.Exec) != 1 {
				t.Fatalf("exact combined cap refused: %+v (%v)", doc, err)
			}
			doc, err = parseUnit(t.Context(), strings.NewReader(good+suffix))
			if err != errLimit || len(doc.Exec) != 0 {
				t.Fatalf("post-command line bypassed combined cap: %+v (%v)", doc, err)
			}
		})
	}
}

func TestUnitDocumentedResetAndMultipleCommands(t *testing.T) {
	doc, err := parseUnit(t.Context(), strings.NewReader("[Service]\nType=oneshot\nExecStart=claude\nExecStart=\nExecStart=codex one\nExecStart=codex two three\n"))
	if err != nil || !doc.Reset || len(doc.Exec) != 2 || doc.Exec[0].Program != "codex-native" || doc.Exec[0].Arguments != 1 || doc.Exec[1].Arguments != 2 {
		t.Fatalf("documented reset/multiple commands: %+v (%v)", doc, err)
	}
}
