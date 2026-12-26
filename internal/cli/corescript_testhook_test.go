// SPDX-License-Identifier: AGPL-3.0-only

//go:build tegotesthooks

package cli

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// ubuntuRustMarkers are the strings agent reads Ubuntu's build of the Rust core tools by: the check of a start's name,
// and the package note of a version whose reading of a script's own name was read.
const ubuntuRustMarkers = "\x00uucore\x00coreutils 0.10.0 (multi-call binary)\x00Security violation: Requested utility `\x00` does not match executable name\x00" +
	"\x00{\"type\":\"deb\",\"os\":\"ubuntu\",\"name\":\"rust-coreutils\",\"version\":\"0.10.0-1ubuntu2~26.04.1\",\"architecture\":\"amd64\"}\x00"

// coreScriptLayouts are the two systems whose core tools are one Rust program file (ADR 0174 D23), each with the
// refusal its build gives a #!/usr/bin/env script by the script's own name, "" for none: Ubuntu's reads the end of the
// name; of NixOS's that reading was not read, so every such script is refused.
var coreScriptLayouts = map[string]struct {
	lay     func(h *nixLearnHost, tools ...string)
	refused map[string]string
}{
	"Ubuntu": {(*nixLearnHost).ubuntuRustTools, map[string]string{"install.sh": "exec.args[install]", "build.py": ""}},
	"NixOS":  {(*nixLearnHost).nixRustTools, map[string]string{"install.sh": "exec.args[coreutils]", "build.py": "exec.args[coreutils]"}},
}

// ubuntuRustTools lays out the Rust core tools as Ubuntu does: one file with a hard link per tool in the package's own
// folder, and the tools' names on the PATH as links to those.
func (h *nixLearnHost) ubuntuRustTools(tools ...string) {
	h.t.Helper()
	dir := filepath.Join(h.root, "usr", "lib", "cargo", "bin", "coreutils")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		h.t.Fatal(err)
	}
	file := filepath.Join(dir, "coreutils")
	if err := os.WriteFile(file, []byte(string(elfStatic())+ubuntuRustMarkers), 0o555); err != nil {
		h.t.Fatal(err)
	}
	for _, n := range tools {
		if err := os.Link(file, filepath.Join(dir, n)); err != nil {
			h.t.Fatal(err)
		}
		h.link(n, filepath.Join(dir, n))
	}
}

// nixRustTools lays them out as NixOS's uutils-coreutils-noprefix does: one store file whose folder links each tool's
// name to it, under the profile's names.
func (h *nixLearnHost) nixRustTools(tools ...string) {
	h.t.Helper()
	file := h.storeFile("uuuu4444uuuu4444uuuu4444uuuu4444-uutils-coreutils-noprefix-0.13.0/bin/coreutils", string(elfStatic())+rustCoreutilsMarkers)
	for _, n := range tools {
		if err := os.Symlink("coreutils", filepath.Join(filepath.Dir(file), n)); err != nil {
			h.t.Fatal(err)
		}
		h.link(n, filepath.Join(filepath.Dir(file), n))
	}
}

// envScripts writes the layout's scripts into the project folder, each `#!<profile>/env bash`, and returns env's path.
func (h *nixLearnHost) envScripts(names map[string]string) (env string) {
	h.t.Helper()
	env = filepath.Join(h.sys, "env")
	for n := range names {
		if err := os.WriteFile(filepath.Join(h.projectDir, n), []byte("#!"+env+" bash\ntrue\n"), 0o755); err != nil {
			h.t.Fatal(err)
		}
	}
	return env
}

// TestCompileAnswersACoreToolScriptAsTheRunDoes (ADR 0174 D23): `tego compile --test` and `tego compile --exec` give a
// script whose #! interpreter is the Rust core tools' file the answer its run gets, by the script's own name and the
// #! path as written, at both decision tiers; and env started by its path under the profile, which leads to a file
// named coreutils on NixOS, is env.
func TestCompileAnswersACoreToolScriptAsTheRunDoes(t *testing.T) {
	for name, tc := range coreScriptLayouts {
		t.Run(name, func(t *testing.T) {
			h := newNixLearnHost(t)
			tc.lay(h, "env", "ls", "rm")
			env := h.envScripts(tc.refused)
			t.Setenv("PATH", h.sys+":/usr/bin:/bin")
			fixedEnviron(t)
			buildsTiers(t, backend.TierLandlock, backend.TierCgroup)
			t.Chdir(h.projectDir)

			contract, table := "version: 0\nname: scripts\ncommand: [sh]\nexec:\n  allow: [bash, env, ls", "version: 0\ntests:\n"
			table += "  - {name: env, action: exec, path: " + env + ", argv: [env, bash], expect: allow}\n"
			for s, rule := range tc.refused {
				contract += ", ./" + s
				expect := "allow"
				if rule != "" {
					expect = "refused, rule: " + strconv.Quote(rule)
				}
				table += "  - {name: " + s + ", action: exec, path: ./" + s + ", script: " + env + ", script_arg: bash, expect: " + expect + "}\n"
			}
			for f, body := range map[string]string{"agent.yaml": contract + "]\n", "table.yaml": table} {
				if err := os.WriteFile(f, []byte(body), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if code, out, errs := run(t, "compile", "agent.yaml", "--offline", "--test", "table.yaml", "--tier", "landlock,cgroup"); code != identity.ExitOK {
				t.Errorf("compile --test: exit %d\nstdout %s\nstderr %s", code, out, errs)
			}
			for s, rule := range tc.refused {
				code, out, errs := run(t, "compile", "agent.yaml", "--offline", "--exec", "./"+s, "--tier", "landlock,cgroup")
				if code != identity.ExitOK {
					t.Fatalf("compile --exec %s: exit %d\nstdout %s\nstderr %s", s, code, out, errs)
				}
				want := ": allow "
				if rule != "" {
					want = ": refused " + rule
				}
				if strings.Count(out, want) != 2 {
					t.Errorf("compile --exec %s does not say %q at both tiers:\n%s", s, want, out)
				}
			}
			if _, out, _ := run(t, "compile", "agent.yaml", "--offline", "--exec", env+" bash", "--tier", "landlock"); !strings.Contains(out, "landlock: allow ") {
				t.Errorf("env by its path is not allowed:\n%s", out)
			}
		})
	}
}
