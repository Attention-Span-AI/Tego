// SPDX-License-Identifier: AGPL-3.0-only

//go:build tegotesthooks

package entryfact

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/agentdiff"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// The strings compile recognises the Rust core tools by: NixOS's package, and Ubuntu's build with its check of a start's
// name and the package note of a version whose reading of a script's own name was read.
const (
	nixRustMarkers    = "\x00uucore\x00coreutils 0.13.0 (multi-call binary)\x00"
	ubuntuRustMarkers = "\x00uucore\x00coreutils 0.10.0 (multi-call binary)\x00Security violation: Requested utility `\x00` does not match executable name\x00" +
		"\x00{\"type\":\"deb\",\"os\":\"ubuntu\",\"name\":\"rust-coreutils\",\"version\":\"0.10.0-1ubuntu2~26.04.1\",\"architecture\":\"amd64\"}\x00"
)

// staticELF is an x86-64 executable's header with one loaded segment and no interpreter.
func staticELF() string {
	zeros := func(n int) string { return strings.Repeat("\x00", n) }
	return "\x7fELF\x02\x01\x01" + zeros(9) + // e_ident
		"\x02\x00\x3e\x00\x01\x00\x00\x00" + zeros(8) + // e_type, e_machine, e_version, e_entry
		"\x40" + zeros(7) + zeros(12) + // e_phoff, e_shoff, e_flags
		"\x40\x00\x38\x00\x01\x00" + zeros(6) + // e_ehsize, e_phentsize, e_phnum, no sections
		"\x01" + zeros(55) // the PT_LOAD header
}

// TestAScriptsFactIsTheRunsAnswer (ADR 0174 D23): where the core tools are one Rust program file, a script whose #! line
// names /usr/bin/env can be refused by its own name, and its fact says so with the refusal's rule: install.sh on
// Ubuntu's build, every such script on NixOS's. The program an entry for a tool names, a script of another interpreter
// and a script the rule admits stay allowed, and a program a folder entry reaches is Unknown, since compile reads no
// file beneath a folder.
func TestAScriptsFactIsTheRunsAnswer(t *testing.T) {
	for name, tc := range map[string]struct {
		dir, markers string
		symlinks     bool
		buildRefused bool
	}{
		"Ubuntu": {"usr/lib/cargo/bin/coreutils", ubuntuRustMarkers, false, false},
		"NixOS":  {"nix/store/uuuu4444uuuu4444uuuu4444uuuu4444-uutils-coreutils-noprefix-0.13.0/bin", nixRustMarkers, true, true},
	} {
		t.Run(name, func(t *testing.T) {
			root, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			at := func(p string) string { return filepath.Join(root, p) }
			ok := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			for _, d := range []string{tc.dir, "sw/bin", "nix/store", "home", "w", "tools"} {
				ok(os.MkdirAll(at(d), 0o755))
			}
			t.Cleanup(agent.SetWrapperSeamsForTest(at("nix/store"), func(p string, st *syscall.Stat_t) error {
				if err := syscall.Lstat(p, st); err != nil {
					return err
				}
				if strings.HasPrefix(p, root) {
					st.Uid = 0
					if st.Mode&syscall.S_IFMT != syscall.S_IFLNK {
						st.Mode &^= 0o022
					}
				}
				return nil
			}))
			core := at(filepath.Join(tc.dir, "coreutils"))
			ok(os.WriteFile(core, []byte(staticELF()+tc.markers), 0o555))
			for _, n := range []string{"env", "ls", "install"} {
				link := at(filepath.Join(tc.dir, n))
				if tc.symlinks {
					ok(os.Symlink("coreutils", link))
				} else {
					ok(os.Link(core, link))
				}
				ok(os.Symlink(link, at(filepath.Join("sw/bin", n))))
			}
			env := at("sw/bin/env")
			for p, text := range map[string]string{
				"w/install.sh": "#!" + env + " bash\n", "w/build.py": "#!" + env + " bash\n", "w/plain.sh": "#!/bin/sh\n", "tools/run": "#!" + env + " bash\n",
			} {
				ok(os.WriteFile(at(p), []byte(text), 0o755))
			}
			text := "version: 0\nname: t\ncommand: [sh]\ntier: landlock\nexec:\n  allow: [sh, env, ls, " +
				strings.Join([]string{at("w/install.sh"), at("w/build.py"), at("w/plain.sh"), at("tools") + "/"}, ", ") + "]\n"
			c, _, err := agent.LoadBytes(at("agent.yaml"), []byte(text), &agent.ProfileChain{})
			ok(err)
			m := config.Builtin()
			m.LedgerRoot.Value = at("ledger")
			rt, ds, err := agent.Compile(c, m, agent.WithCwd(root), agent.WithHome(at("home")), agent.WithMountInfo(""), agent.Offline(),
				agent.WithPATH(at("sw/bin")+":/usr/bin:/bin"))
			if err != nil {
				t.Fatalf("compile: %v\n%v", err, ds)
			}
			if rt.ExecCommands == nil || !rt.ExecCommands.OnlyCoreToolNames() {
				t.Fatal("the core tools' name rule is not the table's only command rule")
			}
			build, buildRule := agentdiff.Allows, ""
			installRule := "exec.args[install]"
			if tc.buildRefused {
				build, buildRule, installRule = agentdiff.Refuses, "exec.args[coreutils]", ""
			}
			for _, w := range []struct {
				what, at string
				want     agentdiff.Verdict
				by       string
			}{
				{"a script whose name ends with a core tool's", at("w/install.sh"), agentdiff.Refuses, installRule},
				{"a script of another name", at("w/build.py"), build, buildRule},
				{"a script of another interpreter", at("w/plain.sh"), agentdiff.Allows, ""},
				{"a granted core tool", at("sw/bin/ls"), agentdiff.Allows, "exec[ls]"},
				{"the folder entry's own place", at("tools"), agentdiff.Allows, ""},
				{"a program beneath a folder entry", at("tools/run"), agentdiff.Unknown, ""},
			} {
				sideIs(t, w.what, SideAt(rt, agentdiff.OpRun, w.at, true), w.want, w.by)
			}
		})
	}
}
