// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/attention-span-ai/tego/internal/check/receipt"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// coreToolAt tells whether a refused start's path leads to a core tools file of one program (GNU's, the Rust one) and
// which tool of it a name runs, "" for none; tests replace it.
var coreToolAt = agent.CoreToolAt

// coreToolLines is a line for each core tool the run refused because its contract grants that name nowhere, on a
// system whose core tools are one program file (GNU's, ADR 0174 D18; the Rust one, D23), at most maxSameFile names: the
// person sees why ls ran and rm did not, and what to add. Only a refusal by the file's name rule gets one
// (nameRuleRefusal): a worded allow refuses under the same rule name, and adding the name would drop the person's
// words. A start that used the file as coreutils itself, or whose names picked no one tool of it, is told so and never
// advised to add coreutils, which lets every core tool start. The words read the refused start's path as it is now (a
// display, not a decision); a path that no longer leads to such a file gets no line.
func coreToolLines(rc *receipt.Receipt) string {
	var b strings.Builder
	seen := map[string]bool{}
	for _, r := range rc.Refusals.List {
		name, ok := strings.CutPrefix(r.Rule, "exec.args[")
		if r.Kind != string(record.KindExec) || !ok || !strings.HasSuffix(name, "]") {
			continue
		}
		name = strings.TrimSuffix(name, "]")
		kind, tool, core := coreToolAt(r.Target, name)
		if !core && rc.RefusalCommandVia(r.Seq) == "multicall" {
			line := coreScriptLine(r.Target, name)
			if line == "" || seen[r.Target] {
				continue
			}
			seen[r.Target] = true
			if len(seen) > maxSameFile {
				fmt.Fprintf(&b, "  and more core tools refused the same way\n")
				break
			}
			b.WriteString(line)
			continue
		}
		if !core || !nameRuleRefusal(kind, rc.RefusalCommandVia(r.Seq), r.Target, name) {
			continue
		}
		key := name
		if tool == "" {
			key = ""
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		if len(seen) > maxSameFile {
			fmt.Fprintf(&b, "  and more core tools refused the same way\n")
			break
		}
		switch {
		case tool != "":
			fmt.Fprintf(&b, "  %s: refused, the core tools are one program file on this system, and only the names the contract grants "+
				"start from it: add %s to exec.allow\n", record.Printable(r.Target), record.Printable(name))
		case kind == agent.CoreKindRust:
			fmt.Fprintf(&b, "  %s: refused, the core tools are one program file on this system, and this start's names pick no one "+
				"core tool of it (a link of another name, another argv[0], coreutils itself)\n", record.Printable(r.Target))
		default:
			fmt.Fprintf(&b, "  %s: refused, the core tools are one program file on this system, and this start ran it as coreutils itself, "+
				"not as a core tool\n", record.Printable(r.Target))
		}
	}
	return b.String()
}

// coreScriptLine is the line for a #! script the Rust core tools' name rule refused as name: the script's interpreter is
// a tool of that file (env), and the file can take the tool to run from the script's own pathname, so a script named
// install.sh is refused though the contract grants env and bash. Adding install to exec.allow would not start it, since
// its names would then pick two tools, so the line says what does: its interpreter started directly. Another name helps
// on Ubuntu's build only (NixOS's refuses every such script), so the line does not advise one. It is empty for a target
// that is no such script now, as coreToolLines reads the paths.
func coreScriptLine(target, name string) string {
	interp, ok := scriptInterpreter(target)
	if !ok {
		return ""
	}
	kind, tool, core := coreToolAt(interp, filepath.Base(interp))
	if !core || kind != agent.CoreKindRust || tool == "" {
		return ""
	}
	if name == tool {
		return fmt.Sprintf("  %s: refused, its #! line starts %s, and the core tools are one program file on this system, from which only the "+
			"names the contract grants start: add %s to exec.allow\n", record.Printable(target), tool, tool)
	}
	return fmt.Sprintf("  %s: refused, its #! line starts %s, and the core tools are one program file on this system, which can take the "+
		"tool to run from the script's own name: start the script through its interpreter (as in bash install.sh)\n", record.Printable(target), tool)
}

// scriptInterpreter is the interpreter path of the #! script at path, false for a file that is none; tests replace it.
var scriptInterpreter = func(path string) (string, bool) {
	interp, _, ok, err := agent.ReadShebangLine(path)
	return interp, ok && err == nil && filepath.IsAbs(interp)
}

// nameRuleRefusal reports whether a refusal exec.args[name] of a start of a core tools file at target is the file's name
// rule's, from the command_via its line carries. GNU's rule refuses via argv0, shebang or loader, and a worded entry by
// name. The Rust rule refuses via multicall, as a worded entry does for a start that names its tool in argv[1]
// (coreutils rm): the name rule reads the pathname first and refuses such a start as coreutils, so a refusal under a
// tool's own name is the name rule's only when the pathname picks a tool too.
func nameRuleRefusal(kind, via, target, name string) bool {
	if kind != agent.CoreKindRust {
		return via == "argv0" || via == "shebang" || via == "loader"
	}
	if via != "multicall" {
		return false
	}
	if name == "coreutils" {
		return true
	}
	_, byPath, _ := coreToolAt(target, filepath.Base(target))
	return byPath != ""
}
