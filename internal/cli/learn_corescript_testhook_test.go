// SPDX-License-Identifier: AGPL-3.0-only

//go:build tegotesthooks

package cli

import (
	"path/filepath"
	"strings"
	"testing"
)

// TestLearnListsAScriptTheCoreToolsRuleRefuses (ADR 0174 D23): learn asks the rules it proposes whether a script the run
// started can start under its own name. One the core tools' name rule refuses is no entry, since none starts it: it is
// listed with the reason and with what does start it, and nothing is proposed for its sake alone. A script the rule
// admits is an entry as before.
func TestLearnListsAScriptTheCoreToolsRuleRefuses(t *testing.T) {
	for name, tc := range coreScriptLayouts {
		t.Run(name, func(t *testing.T) {
			h := newNixLearnHost(t)
			tc.lay(h, "env", "ls", "rm")
			env := h.envScripts(tc.refused)
			dirs := []string{h.sys}
			starts := []ranExec{{filepath.Join(h.sys, "ls"), "ls"}}
			kept := 0
			for s, rule := range tc.refused {
				starts = append(starts, ranExec{filepath.Join(h.projectDir, s), "./" + s})
				if rule == "" {
					kept++
				}
			}
			out := h.learned(dirs, []string{"bash", "-c", "make"}, ranExec{h.sysBash, "bash"}, starts...)
			for s, rule := range tc.refused {
				p := filepath.Join(h.projectDir, s)
				listed := strings.Contains(out, "# observed, not allowed: "+p+" ")
				if entry := entryLine(out, p) != "" || entryLine(out, "./"+s) != ""; entry != (rule == "") || listed == entry {
					t.Errorf("%s: an entry %v, listed as left out %v; its rule is %q:\n%s", s, entry, listed, rule, out)
				}
				if rule != "" && (!strings.Contains(out, rule) || !strings.Contains(out, "(ADR 0174 D23); start it through its interpreter (bash "+p+")")) {
					t.Errorf("%s is listed without its refusal and what starts it:\n%s", s, out)
				}
			}
			if entry := entryLine(out, env) != "" || entryLine(out, "env") != ""; entry != (kept > 0) {
				t.Errorf("env is an entry: %v, with %d scripts kept that need it:\n%s", entry, kept, out)
			}
			if entryLine(out, "ls") == "" {
				t.Errorf("ls, which the run started, is no entry:\n%s", out)
			}
		})
	}
}

// TestLearnSaysTheCommandItselfIsSuchAScript: a run whose own command is a script the core tools' name rule refuses
// would stop at its first start under the learned contract, so learn says so.
func TestLearnSaysTheCommandItselfIsSuchAScript(t *testing.T) {
	h := newNixLearnHost(t)
	h.ubuntuRustTools("env", "ls", "rm")
	h.envScripts(map[string]string{"install.sh": ""})
	p := filepath.Join(h.projectDir, "install.sh")
	out := h.learned([]string{h.sys}, []string{"./install.sh"}, ranExec{p, "./install.sh"}, ranExec{h.sysBash, "bash"})
	if n := strings.Count(out, "# observed, not allowed: "+p+" "); n != 1 {
		t.Errorf("the command's script is listed %d times, want once:\n%s", n, out)
	}
}
