// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const toolsContract = `version: 0
name: t
command: ["python"]
mcp:
  - name: files
    command: ["python3", "/opt/fake-mcp/server.py"]
    tools:
%s`

// TestMCPToolsAccepted: the three lists load as written, and the server is relayed.
func TestMCPToolsAccepted(t *testing.T) {
	c, ds := loadDiags(t, strings.Replace(toolsContract, "%s",
		"      allow: [read_file, list_dir, \"ns:tool/x\"]\n      deny: [delete_file]\n      ask: [write_file]\nask: {timeout: 2m}\n", 1))
	if c == nil {
		t.Fatalf("refused: %s", render(ds))
	}
	tl := c.MCP[0].Tools
	if tl == nil || !slices.Equal(tl.Allow, []string{"read_file", "list_dir", "ns:tool/x"}) || !slices.Equal(tl.Deny, []string{"delete_file"}) ||
		!slices.Equal(tl.Ask, []string{"write_file"}) || !c.MCP[0].Relayed() {
		t.Fatalf("tools = %+v", tl)
	}
	if !MCPToolNameOK("read_file") || MCPToolNameOK("a b") || MCPToolNameOK(strings.Repeat("x", 129)) {
		t.Fatal("MCPToolNameOK")
	}
}

// TestMCPToolsRefused: a bad name, a name in two lists, an ask list without an ask: section, an unknown key.
func TestMCPToolsRefused(t *testing.T) {
	for _, tc := range []struct{ name, tools, words string }{
		{"bad name", "      deny: [\"rm -rf\"]\n", "is not a tool name"},
		{"two lists", "      allow: [x]\n      deny: [x]\n", "is in tools.allow and tools.deny"},
		{"ask without broker", "      ask: [write_file]\n", "add ask: {timeout: 2m}"},
		{"unknown key", "      maybe: [x]\n", "maybe"},
		{"not a list", "      deny: x\n", "deny"},
		// A key with no value read as absent: the relay off, or every tool allowed where `allow: []` allows none (R1).
		{"null tools", "", "write `tools: {}`"},
		{"null allow", "      allow:\n", "write `allow: []`"},
		{"null deny", "      deny:\n", "write `deny: []`"},
		{"null ask", "      ask:\n", "write `ask: []`"},
		{"tilde allow", "      allow: ~\n", "write `allow: []`"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, ds := loadDiags(t, strings.Replace(toolsContract, "%s", tc.tools, 1))
			if c != nil {
				t.Fatalf("loaded: %s", render(ds))
			}
			if !hasCode(ds, CodeSchema) || !strings.Contains(render(ds), tc.words) {
				t.Errorf("want [schema] %q, got:\n%s", tc.words, render(ds))
			}
		})
	}
}

// TestRelayRefusesADebuggerGrant: a contract that relays a stdio server and grants a debugger or tracer is refused,
// naming both, since the run refuses the attach the program exists to make (ADR 0126, "Amendment 2026-12-21"). The
// same grant beside a server that is not relayed, or a relayed url server, which has no process in the run, compiles.
func TestRelayRefusesADebuggerGrant(t *testing.T) {
	t.Parallel()
	const words = "which attaches to other processes"
	for _, tc := range []struct {
		name, mcp, allow string
		refused          bool
	}{
		{"relayed stdio, gdb", "    command: [\"mcp-postgres\"]\n    tools: {deny: [drop_table]}\n", "gdb", true},
		{"relayed stdio, strace pattern", "    command: [\"mcp-postgres\"]\n    tools: {}\n", "strace -f *", true},
		{"relayed stdio, versioned name by path", "    command: [\"mcp-postgres\"]\n    tools: {}\n", "BIN/gdb-12", true},
		{"relayed stdio, Delve", "    command: [\"mcp-postgres\"]\n    tools: {}\n", "dlv", true},
		{"relayed stdio, Debian's multiarch gdb", "    command: [\"mcp-postgres\"]\n    tools: {}\n", "gdb-multiarch", true},
		{"relayed stdio, a live-process sampler", "    command: [\"mcp-postgres\"]\n    tools: {}\n", "py-spy", true},
		{"stdio not relayed, gdb", "    command: [\"mcp-postgres\"]\n", "gdb", false},
		{"relayed url, gdb", "    url: \"http://mcp.internal:8080/mcp\"\n    tools: {}\n", "gdb", false},
		{"relayed stdio, no tracer", "    command: [\"mcp-postgres\"]\n    tools: {}\n", "static-tool", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			for _, name := range []string{"gdb", "gdb-12", "strace", "dlv", "gdb-multiarch", "py-spy"} {
				f.file(filepath.Join(f.bin, name), string(elf64("", 2)), 0o755)
			}
			allow := strings.ReplaceAll(tc.allow, "BIN", f.bin)
			c := f.load("version: 0\nname: t\ncommand: [\"python\"]\nexec:\n  allow: [python, mcp-postgres, " + filepath.Join(f.bin, "env") +
				", \"" + allow + "\"]\nmcp:\n  - name: postgres\n" + tc.mcp)
			_, ds, _ := Compile(c, f.machine, f.opts()...)
			got := hasCode(ds, CodeContradiction) && strings.Contains(render(ds), words) && strings.Contains(render(ds), `mcp "postgres"`)
			if got != tc.refused {
				t.Errorf("refused %v, want %v:\n%s", got, tc.refused, render(ds))
			}
			// The message says what the run refuses, not how the relay could be passed.
			if got && !strings.Contains(render(ds), "so that no process of the run attaches to the relay's processes") {
				t.Errorf("the refusal's reason is not the neutral one:\n%s", render(ds))
			}
		})
	}
}

// TestRelayRefusesAServerWhereTheRunWrites: a relayed stdio server whose program, or a script its command names, lies
// under an fs.write entry, an fs.ask entry or env.set's TMPDIR is refused, naming the server, the file and the place,
// since a process of the run could change the code the relay starts (ADR 0126, amendment 2026-12-21 (5)). So is a
// script whose path passes a link or a name there (the run could replace it), one not there yet, and an interpreter's
// first operand whatever its name. A data file there, a server outside them, and a server that is not relayed compile.
func TestRelayRefusesAServerWhereTheRunWrites(t *testing.T) {
	t.Parallel()
	const words = "so the server would run code the run wrote"
	for _, tc := range []struct {
		name, extra, command, place string
		refused                     bool
	}{
		{"program under fs.write", "fs:\n  write: [./tools/]\n", `["PROJECT/tools/mcp-files"]`, "PROJECT/tools", true},
		{"script under fs.write", "fs:\n  write: [./out/]\n", `[python, ./out/server.py]`, "PROJECT/out", true},
		{"#! script without an extension under fs.write", "fs:\n  write: [./out/]\n", `[python, -u, PROJECT/out/serve]`, "PROJECT/out", true},
		{"script through a link in fs.write", "fs:\n  write: [./out/]\n", `[python, -u, PROJECT/out/link.py]`, "PROJECT/out", true},
		{"script through a linked folder in fs.write", "fs:\n  write: [./out/]\n", `[python, -u, PROJECT/out/lib/server.py]`, "PROJECT/out", true},
		{"script not there yet under fs.write", "fs:\n  write: [./out/]\n", `[python, -u, PROJECT/out/new.py]`, "PROJECT/out", true},
		{"relative script not there yet", "fs:\n  write: [./out/]\n", `[python, -u, ./out/new.mjs]`, "PROJECT/out", true},
		{"script under a folder not there yet", "fs:\n  write: [./out/]\n", `[python, -u, PROJECT/out/later/server.py]`, "PROJECT/out", true},
		// The walk passes out/sub, which the run can make a link, so the ".." after it leaves from where the run chose.
		{"relative script through .. after a folder in fs.write", "fs:\n  write: [./out/]\n", `[python, -u, ./out/sub/../../config/server.py]`, "PROJECT/out", true},
		{"script through .. after a folder in fs.write", "fs:\n  write: [./out/]\n", `[python, -u, PROJECT/out/sub/../../config/server.py]`, "PROJECT/out", true},
		{"script in an option's value under fs.write", "fs:\n  write: [./out/]\n", `[node, --require=PROJECT/out/hook.js, PROJECT/config/server.py]`, "PROJECT/out", true},
		{"relative script in a short option's value, not there yet", "fs:\n  write: [./out/]\n", `[node, "-r=./out/new.cjs", PROJECT/config/server.py]`, "PROJECT/out", true},
		{"#! script in an option's value under fs.write", "fs:\n  write: [./out/]\n", `[python, --init=PROJECT/out/serve, PROJECT/config/server.py]`, "PROJECT/out", true},
		{"script in an option's value outside", "fs:\n  write: [./out/]\n", `[node, --require=PROJECT/config/hook.js, PROJECT/config/server.py]`, "", false},
		{"data file in an option's value under fs.write", "fs:\n  write: [./out/]\n", `[python, PROJECT/config/server.py, --db=./out/data.db]`, "", false},
		// The limits the pages state: after an option, a file with no source extension and no #! is taken for data,
		// and an option's value is never the interpreter's operand.
		{"after an option, a file without extension or #!", "fs:\n  write: [./out/]\n", `[python, -u, PROJECT/out/plain]`, "", false},
		{"an option's value without extension or #!", "fs:\n  write: [./out/]\n", `[python, --run=PROJECT/out/plain]`, "", false},
		{"interpreter's operand without extension or #!", "fs:\n  write: [./out/]\n", `[python3, PROJECT/out/plain]`, "PROJECT/out", true},
		{"operand of a shell of the exec.allow table", "fs:\n  write: [./out/]\n", `[fish, PROJECT/out/plain]`, "PROJECT/out", true},
		{"interpreter's operand a folder", "fs:\n  write: [./out/]\n", `[node, PROJECT/out/app/]`, "PROJECT/out", true},
		{"interpreter's operand not there yet", "fs:\n  write: [./out/]\n", `[python, ./out/later]`, "PROJECT/out", true},
		{"data file not there yet", "fs:\n  write: [./out/]\n", `[python, PROJECT/config/server.py, --db, ./out/new.db]`, "", false},
		{"script outside reached through a link outside", "fs:\n  write: [./out/]\n", `[python, -u, PROJECT/config/link.py]`, "", false},
		{"script under fs.ask", "fs:\n  ask: [./out/]\nask: {timeout: 2m}\n", `[python, ./out/server.py]`, "PROJECT/out", true},
		{"script under the run's .tego/tmp", "fs:\n  write: [./.tego/tmp/]\n", `[python, ./.tego/tmp/server.py]`, "PROJECT/.tego/tmp", true},
		{"script under env.set TMPDIR", "env:\n  set: {TMPDIR: PROJECT/scratch}\n", `[python, PROJECT/scratch/server.py]`, "PROJECT/scratch", true},
		{"data file under fs.write", "fs:\n  write: [./out/]\n", `[python, PROJECT/config/server.py, --db, ./out/data.db]`, "", false},
		{"server outside every write entry", "fs:\n  write: [./out/]\n", `[python, PROJECT/config/server.py]`, "", false},
		// A URL names no local file, so a writable start folder says nothing about it.
		{"a URL with a source extension", "fs:\n  write: [./]\n", `[mcp-server, "https://host/app.js"]`, "", false},
		{"a URL in an option's value", "fs:\n  write: [./]\n", `[mcp-server, "--url=https://host/x.php"]`, "", false},
		{"a URL after the interpreter's script", "fs:\n  write: [./]\n", `[python3, BIN/server.py, "https://host/app.js"]`, "", false},
		{"a URL after python's module", "fs:\n  write: [./]\n", `[python3, -m, pkg, --base-url, "https://host/api.php"]`, "", false},
		{"a URL in an option's value before the script", "fs:\n  write: [./]\n", `[node, "--endpoint=https://host/x.js", BIN/server.py]`, "", false},
		{"a URL for deno, which fetches it", "fs:\n  write: [./]\n", `[deno, run, "https://host/app.ts"]`, "", false},
		// An interpreter opens its script's word as a path, whatever it looks like.
		{"a URL as the interpreter's operand", "fs:\n  write: [./]\n", `[python3, "https://host/app.py"]`, "PROJECT", true},
		{"a URL where the script stands, after an option", "fs:\n  write: [./]\n", `[python3, -u, "https://host/app.py"]`, "PROJECT", true},
		{"a URL as a wrapped interpreter's script", "fs:\n  write: [./]\n", `[mcp-server, python3, "https://host/app.py"]`, "PROJECT", true},
		// A file that follows an option may be that option's value, so the script may still be to come.
		{"a URL as the script after node -r", "fs:\n  write: [./]\n", `[node, -r, BIN/preload.js, "https://host/app.js"]`, "PROJECT", true},
		{"a URL as the script after node --import", "fs:\n  write: [./]\n", `[node, --import, BIN/preload.js, "https://host/app.js"]`, "PROJECT", true},
		{"a URL as the script after python -W", "fs:\n  write: [./]\n", `[python3, -W, BIN/server.py, "https://host/app.py"]`, "PROJECT", true},
		{"a URL as the script after bash --rcfile", "fs:\n  write: [./]\n", `[bash, --rcfile, BIN/preload.sh, "https://host/run.sh"]`, "PROJECT", true},
		{"a URL as the script after ruby -r", "fs:\n  write: [./]\n", `[ruby, -r, BIN/preload.rb, "https://host/app.rb"]`, "PROJECT", true},
		// The price of it: after a flag that takes no value, the URL is still read as a path.
		{"a URL after a script that follows a flag", "fs:\n  write: [./]\n", `[python3, -u, BIN/server.py, "https://host/app.py"]`, "PROJECT", true},
		// A file URL names its path.
		{"a file URL under fs.write", "fs:\n  write: [./out/]\n", `[mcp-server, "file://PROJECT/out/hook.js"]`, "PROJECT/out", true},
		{"a file URL in an option's value", "fs:\n  write: [./out/]\n", `[node, "--import=file://PROJECT/out/hook.js", BIN/server.py]`, "PROJECT/out", true},
		{"a file URL with an escape", "fs:\n  write: [./out/]\n", `[mcp-server, "file://localhost/PROJECT/out/h%6Fok.js"]`, "PROJECT/out", true},
		{"a file URL outside", "fs:\n  write: [./out/]\n", `[mcp-server, "file://BIN/server.py"]`, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			for _, name := range []string{"python", "python3", "node", "bash", "ruby", "fish", "deno", "mcp-server"} {
				f.file(filepath.Join(f.bin, name), string(elf64("", 2)), 0o755)
			}
			f.file(filepath.Join(f.bin, "server.py"), "import sys\n", 0o644)
			for _, d := range []string{"tools", "out", "out/app", "out/sub", "scratch", "config", filepath.Join(".tego", "tmp")} {
				if err := os.MkdirAll(filepath.Join(f.project, d), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			f.file(filepath.Join(f.project, "tools", "mcp-files"), string(elf64("", 2)), 0o755)
			for _, p := range []string{"out/server.py", ".tego/tmp/server.py", "scratch/server.py", "config/server.py"} {
				f.file(filepath.Join(f.project, p), "import sys\n", 0o644)
			}
			f.file(filepath.Join(f.project, "out", "serve"), "#!/usr/bin/env python3\n", 0o644)
			f.file(filepath.Join(f.project, "out", "data.db"), "SQLite format 3\x00", 0o644)
			f.file(filepath.Join(f.project, "out", "plain"), "import sys\n", 0o644)
			f.file(filepath.Join(f.project, "out", "app", "package.json"), "{}\n", 0o644)
			// Links whose targets lie outside every write entry: the run can still replace a link in out/.
			for link, target := range map[string]string{"out/link.py": "../config/server.py", "out/lib": "../config",
				"config/link.py": "server.py"} {
				if err := os.Symlink(target, filepath.Join(f.project, link)); err != nil {
					t.Fatal(err)
				}
			}
			body := "version: 0\nname: t\ncommand: [python]\n" + tc.extra + "mcp:\n  - name: files\n    command: " + tc.command + "\n    tools: {}\n"
			for _, relayed := range []bool{true, false} {
				yaml := strings.ReplaceAll(strings.ReplaceAll(body, "PROJECT", f.project), "BIN", f.bin)
				if !relayed {
					yaml = strings.ReplaceAll(yaml, "    tools: {}\n", "")
				}
				_, ds, _ := Compile(f.load(yaml), f.machine, f.opts()...)
				out := render(ds)
				got := hasCode(ds, CodeContradiction) && strings.Contains(out, words) && strings.Contains(out, `mcp "files"`)
				if want := tc.refused && relayed; got != want {
					t.Fatalf("relayed %v: refused %v, want %v:\n%s", relayed, got, want, out)
				}
				if got && !strings.Contains(out, strings.ReplaceAll(tc.place, "PROJECT", f.project)) {
					t.Errorf("the refusal does not name %s:\n%s", tc.place, out)
				}
			}
		})
	}
}

// TestRelayRefusesAProgramThatLoadsFromWhereTheRunWrites: the launcher pins a relayed server's program, so a name on
// its way that the run can replace (a link in a write entry, a writable folder ahead of it on PATH) does not change
// which file runs, and compiles. What the kernel still looks up by name to run that file is compared by every name its
// walk looks up: a script's #! interpreter, an ELF loader, and for #!/usr/bin/env NAME, env's search for NAME on the
// start PATH (ADR 0126, amendment 2026-12-22 (9)).
func TestRelayRefusesAProgramThatLoadsFromWhereTheRunWrites(t *testing.T) {
	t.Parallel()
	const words = "so the server would run code the run wrote"
	for _, tc := range []struct {
		name, program, head, path, place, said string
		refused                                bool
	}{
		{name: "program through a link in fs.write", program: "./out/py", place: ""},
		{name: "bare program with a writable folder ahead of it on PATH", program: "python", path: "PROJECT/out/bin:BIN"},
		{name: "#! interpreter under fs.write", head: "#!PROJECT/out/python\n", place: "PROJECT/out", refused: true},
		{name: "#! interpreter through a link in fs.write", head: "#!PROJECT/out/py\n", place: "PROJECT/out/py", refused: true},
		{name: "relative #! interpreter through fs.write", head: "#!out/python\n", place: "PROJECT/out", refused: true},
		{name: "#! interpreter outside", head: "#!BIN/python\n"},
		{name: "env's program in a writable folder ahead on PATH", head: "#!/usr/bin/env python\n", path: "PROJECT/out:BIN", place: "PROJECT/out", refused: true},
		{name: "env -S's program in a writable folder ahead on PATH", head: "#!/usr/bin/env -S python -u\n", path: "PROJECT/out/later:BIN", place: "PROJECT/out", refused: true},
		{name: "env's program found before any writable folder", head: "#!/usr/bin/env python\n", path: "BIN:PROJECT/out"},
		{name: "env's program by a path through fs.write", head: "#!/usr/bin/env ./out/py\n", place: "PROJECT/out/py", refused: true},
		{name: "env with an option compile cannot follow", head: "#!/usr/bin/env -i python\n", refused: true, said: "compile cannot tell which program env starts"},
		{name: "ELF loader under fs.write", head: "elf:PROJECT/out/ld.so", place: "PROJECT/out", refused: true},
		{name: "ELF loader outside", head: "elf:BIN/ld.so"},
		{name: "env as the program, its program in a writable folder ahead on PATH", program: "/usr/bin/env, python", path: "PROJECT/out:BIN", place: "PROJECT/out", refused: true},
		{name: "env as the program, its program found first", program: "/usr/bin/env, python", path: "BIN:PROJECT/out"},
		// env searches the PATH its own words set, not the start PATH.
		{name: "env as the program, a writable folder on the PATH it sets", program: "/usr/bin/env, 'PATH=PROJECT/out:BIN', python", path: "BIN", place: "PROJECT/out", refused: true},
		{name: "env as the program, no writable folder on the PATH it sets", program: "/usr/bin/env, 'PATH=BIN', python", path: "PROJECT/out/bin:BIN"},
		{name: "env -S with a writable folder on the PATH it sets", head: "#!/usr/bin/env -S PATH=PROJECT/out python\n", path: "BIN", place: "PROJECT/out", refused: true},
		{name: "env -S with a quoted program", head: "#!/usr/bin/env -S \"python\" -u\n", path: "PROJECT/out:BIN", refused: true, said: "compile cannot tell which program env starts"},
		{name: "env -S with a variable in its program", head: "#!/usr/bin/env -S ${HOME}/python\n", refused: true, said: "compile cannot tell which program env starts"},
		{name: "env -S with a quote after its program", head: "#!/usr/bin/env -S python -c \"pass\"\n", path: "BIN"},
		// The walk passes out/sub, which the run can make a link, so the ".." after it leaves from where the run chose.
		{name: "relative #! interpreter through .. after a folder in fs.write", head: "#!out/sub/../../config/py\n", place: "PROJECT/out", refused: true},
		{name: "env's program through .. after a folder in fs.write", head: "#!/usr/bin/env ./out/sub/../../config/py\n", place: "PROJECT/out", refused: true},
		// What env finds is a program the kernel runs by name too: its own #! line and loader are read.
		{name: "env's program is a script with its interpreter under fs.write", head: "#!/usr/bin/env shim\n", path: "BIN", place: "PROJECT/out", refused: true},
		{name: "env as the program, its program a script with its interpreter under fs.write", program: "/usr/bin/env, shim", path: "BIN", place: "PROJECT/out", refused: true},
		{name: "a chain of #! lines that does not end", head: "#!/usr/bin/env loop\n", path: "BIN", refused: true, said: "compile cannot tell what runs it"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			fill := func(s string) string {
				return strings.ReplaceAll(strings.ReplaceAll(s, "PROJECT", f.project), "BIN", f.bin)
			}
			for _, name := range []string{"python", "ld.so"} {
				f.file(filepath.Join(f.bin, name), string(elf64("", 2)), 0o755)
			}
			f.file(filepath.Join(f.bin, "shim"), fill("#!PROJECT/out/python\n"), 0o755)
			f.file(filepath.Join(f.bin, "loop"), "#!/usr/bin/env loop\n", 0o755)
			for _, d := range []string{"out/sub", "config"} {
				if err := os.MkdirAll(filepath.Join(f.project, d), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			f.file(filepath.Join(f.project, "out", "python"), string(elf64("", 2)), 0o755)
			f.file(filepath.Join(f.project, "config", "py"), string(elf64("", 2)), 0o755)
			if err := os.Symlink(filepath.Join(f.bin, "python"), filepath.Join(f.project, "out", "py")); err != nil {
				t.Fatal(err)
			}
			program := fill(tc.program)
			if program == "" {
				program = filepath.Join(f.project, "config", "srv")
				body := fill(tc.head)
				if loader, elf := strings.CutPrefix(body, "elf:"); elf {
					body = string(elf64(loader, 2))
				}
				f.file(program, body, 0o755)
			}
			opts := f.opts()
			if tc.path != "" {
				opts = f.opts(WithPATH(fill(tc.path)))
			}
			yaml := "version: 0\nname: t\ncommand: [" + filepath.Join(f.bin, "python") + "]\nfs:\n  write: [./out/]\nmcp:\n  - name: files\n    command: [" +
				program + "]\n    tools: {}\n"
			_, ds, _ := Compile(f.load(yaml), f.machine, opts...)
			out := render(ds)
			said := words
			if tc.said != "" {
				said = tc.said
			}
			got := hasCode(ds, CodeContradiction) && strings.Contains(out, said) && strings.Contains(out, `mcp "files"`)
			if got != tc.refused {
				t.Fatalf("refused %v, want %v:\n%s", got, tc.refused, out)
			}
			if got && tc.place != "" && !strings.Contains(out, fill(tc.place)) {
				t.Errorf("the refusal does not name %s:\n%s", fill(tc.place), out)
			}
		})
	}
}

// TestRelayProgramCheckAtTheRunsStart: the launcher's check of the file it pins is compile's: a program that lies in
// a place the run writes is refused, one outside every such place passes.
func TestRelayProgramCheckAtTheRunsStart(t *testing.T) {
	f := newFixture(t)
	f.file(filepath.Join(f.bin, "python"), string(elf64("", 2)), 0o755)
	for _, d := range []string{"out", "config"} {
		if err := os.MkdirAll(filepath.Join(f.project, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	yaml := "version: 0\nname: t\ncommand: [python]\nfs:\n  write: [./out/]\nenv:\n  set: {TMPDIR: ./scratch}\nmcp:\n  - name: files\n    command: [python]\n    tools: {}\n"
	rt, ds, err := Compile(f.load(yaml), f.machine, f.opts()...)
	if err != nil || rt == nil {
		t.Fatalf("compile: %v\n%s", err, render(ds))
	}
	if got := rt.MCPServerProgram("files"); got != filepath.Join(f.bin, "python") {
		t.Fatalf("the server's program is %q, want %s", got, filepath.Join(f.bin, "python"))
	}
	for p, refused := range map[string]bool{
		filepath.Join(f.project, "out", "python"):     true,
		filepath.Join(f.project, "scratch", "python"): true,
		filepath.Join(f.project, "config", "python"):  false,
		filepath.Join(f.bin, "python"):                false,
	} {
		if err := rt.RelayProgramCheck("files", p); (err != nil) != refused {
			t.Errorf("%s: %v, want refused %v", p, err, refused)
		}
	}
}

// TestRelayProgramCheckMakesEveryCheckAgain: a file can change between compile and the run's start, so the launcher's
// check reads what compile read once more: the program's #! interpreter and the scripts the command names, not only
// where the program lies.
func TestRelayProgramCheckMakesEveryCheckAgain(t *testing.T) {
	f := newFixture(t)
	f.file(filepath.Join(f.bin, "python"), string(elf64("", 2)), 0o755)
	for _, d := range []string{"out", "config"} {
		if err := os.MkdirAll(filepath.Join(f.project, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	inOut, srv, hook := filepath.Join(f.project, "out", "python"), filepath.Join(f.project, "config", "srv"), filepath.Join(f.project, "config", "hook.py")
	f.file(inOut, string(elf64("", 2)), 0o755)
	good := "#!" + filepath.Join(f.bin, "python") + "\n"
	f.file(srv, good, 0o755)
	f.file(hook, "", 0o644)
	yaml := "version: 0\nname: t\ncommand: [" + filepath.Join(f.bin, "python") + "]\nfs:\n  write: [./out/]\nmcp:\n  - name: files\n    command: [" +
		srv + ", ./config/hook.py]\n    tools: {}\n"
	rt, ds, err := Compile(f.load(yaml), f.machine, f.opts()...)
	if err != nil || rt == nil {
		t.Fatalf("compile: %v\n%s", err, render(ds))
	}
	check := func(when, want string) {
		t.Helper()
		err := rt.RelayProgramCheck("files", srv)
		if want == "" && err != nil {
			t.Errorf("%s: %v, want no refusal", when, err)
		}
		if want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: %v, want a refusal naming %s", when, err, want)
		}
	}
	check("nothing changed", "")
	f.file(srv, "#!"+inOut+"\n", 0o755)
	check("the program's interpreter moved under fs.write", inOut)
	f.file(srv, good, 0o755)
	check("the program put back", "")
	if err := os.Rename(hook, hook+".was"); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(f.project, "out", "hook.py")
	if err := os.Symlink(target, hook); err != nil {
		t.Fatal(err)
	}
	check("the script made a link into fs.write", target)
	if err := rt.RelayProgramCheck("absent", srv); err == nil {
		t.Error("a server the contract does not relay passed the check")
	}
}

// TestRelayRefusesAScriptNoWalkPlaces: a relayed server's script whose path no walk places (a loop of links) has
// names compile never reached, so beside any place the run writes it is refused; with no such place there is nothing
// to keep it off, and it compiles.
func TestRelayRefusesAScriptNoWalkPlaces(t *testing.T) {
	const words = "compile cannot tell where this script lies"
	for _, tc := range []struct {
		name, extra string
		refused     bool
	}{
		{"beside a write entry", "fs:\n  write: [./out/]\n", true},
		{"with nowhere to write", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.file(filepath.Join(f.bin, "python"), string(elf64("", 2)), 0o755)
			for _, d := range []string{"out", "config"} {
				if err := os.MkdirAll(filepath.Join(f.project, d), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			for link, target := range map[string]string{"config/a.py": "b.py", "config/b.py": "a.py"} {
				if err := os.Symlink(target, filepath.Join(f.project, link)); err != nil {
					t.Fatal(err)
				}
			}
			yaml := "version: 0\nname: t\ncommand: [python]\n" + tc.extra + "mcp:\n  - name: files\n    command: [python, -u, " +
				filepath.Join(f.project, "config", "a.py") + "]\n    tools: {}\n"
			_, ds, _ := Compile(f.load(yaml), f.machine, f.opts()...)
			out := render(ds)
			if got := hasCode(ds, CodeContradiction) && strings.Contains(out, words) && strings.Contains(out, `mcp "files"`); got != tc.refused {
				t.Fatalf("refused %v, want %v:\n%s", got, tc.refused, out)
			}
		})
	}
}

// TestMCPToolsRefusedUnderObserve: a relayed server needs an enforcing tier.
func TestMCPToolsRefusedUnderObserve(t *testing.T) {
	f := newFixture(t)
	c := f.load(`version: 0
name: t
command: ["python"]
mcp:
  - name: postgres
    command: ["mcp-postgres"]
    tools: {deny: [drop_table]}
`)
	_, ds, _ := Compile(c, f.machine, f.opts(WithObserve())...)
	if !strings.Contains(render(ds), "around the relay") {
		t.Errorf("no observe refusal: %s", render(ds))
	}
	_, ds = f.compile(c)
	if strings.Contains(render(ds), "around the relay") {
		t.Errorf("refused at an enforcing tier: %s", render(ds))
	}
}
