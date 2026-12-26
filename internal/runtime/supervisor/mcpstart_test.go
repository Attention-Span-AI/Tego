// SPDX-License-Identifier: AGPL-3.0-only

//go:build amd64 || arm64

package supervisor

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// realFiles is the fake kernel with the real one's walks and identities, so a script is found as a run finds it: from
// the folder of the process, through links, by its inode.
type realFiles struct{ *fakeKernel }

func (k realFiles) ExecImage(q pathQuery) (execImage, error) { return sysKernel{}.ExecImage(q) }

func (k realFiles) StatID(p string) (fileID, error) {
	if strings.HasPrefix(p, "/proc/") {
		return k.fakeKernel.StatID(p)
	}
	return sysKernel{}.StatID(p)
}

// mcpProject is a folder with interpreters, runners, servers and files beside them, and the task that starts them.
type mcpProject struct {
	dir  string
	tid  int
	slot int // the next exec's place in the fake memory, which keeps what was put first
}

func newMCPProject(t *testing.T) *mcpProject {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p := &mcpProject{dir: dir}
	const elf = "\x7fELF\x02\x01\x01"
	for name, text := range map[string]string{
		"bin/python3": elf, "bin/node": elf, "bin/bash": elf, "bin/docker": elf, "bin/uvx": elf, "bin/cat": elf, "bin/env": elf, "bin/deno": elf, "bin/bun": elf,
		"bin/npx": "#!/usr/bin/env node\n", "bin/pnpm": "#!/usr/bin/env node\n", "bin/tool": "#!/usr/bin/python3\n", "bin/serve": "#!/usr/bin/python3\n", "bin/server-bin": elf,
		"bin/poetry": "#!/usr/bin/python3\n", "bin/bundle": "#!/usr/bin/ruby\n", "bin/conda": "#!/usr/bin/python3\n",
		"bin2/python3": elf + "2", "bin2/python3.12": elf + "3", "bin2/node-20": elf + "4", "bin2/docker": elf + "5", "bin2/npx": "#!/usr/bin/env node\n//2\n", "bin2/server-bin": elf + "6",
		"server.py": "#!/usr/bin/env python3\n", "test_server.py": "", "lint.py": "", "other/server.py": "", "manage.py": "",
		"dist/index.js": "", "eslint.js": "", "serve.sh": "", "pkg/__main__.py": "", "web.ts": "", "other.ts": "",
	} {
		file := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(text), 0o755); err != nil { //nolint:gosec // G306: a program of the test
			t.Fatal(err)
		}
	}
	if err := os.Symlink("server.py", filepath.Join(dir, "link.py")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../bin/python3", filepath.Join(dir, "bin2", "py")); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	p.tid = selfTask(t)
	return p
}

// server is one mcp entry; relayed puts it behind the relay.
func (p *mcpProject) server(name string, relayed bool, command ...string) agent.MCPServer {
	s := agent.MCPServer{Name: name, Command: command}
	if relayed {
		s.Tools = &agent.MCPTools{}
	}
	return s
}

// policy is the contract of servers, whose programs lie in bin; allow names programs the rules give the agent too, none
// for a contract with no exec: section.
func (p *mcpProject) policy(servers []agent.MCPServer, allow ...string) *Policy {
	c := &agent.Contract{MCP: servers}
	pol := contractPolicy(c, nil, nil)
	pol.Rules.Cwd = p.dir
	sources := map[string][]string{}
	var order []string
	add := func(name, source string) {
		if sources[name] == nil {
			order = append(order, name)
		}
		sources[name] = append(sources[name], source)
	}
	for _, s := range servers {
		add(s.Command[0], agent.ExecSourceMCP+":"+s.Name)
	}
	for _, name := range allow {
		add(name, agent.ExecSourceAllow)
	}
	if len(allow) > 0 {
		c.Exec = &agent.ExecSection{Allow: allow}
	}
	for _, name := range order {
		file := filepath.Join(p.dir, "bin", filepath.Base(name))
		pol.Rules.Exec = append(pol.Rules.Exec, agent.ExecRule{Raw: name, Path: file, Basename: filepath.Base(name), ByName: true,
			Source: strings.Join(sources[name], ","), Verdict: agent.VerdictAllow})
	}
	return pol
}

// exec is one exec by a process in the project's folder: the words of line, the first of them the program's path in it.
func (p *mcpProject) exec(t *testing.T, f *fakeKernel, l *Loop, line string) {
	t.Helper()
	p.execWords(t, f, l, strings.Fields(strings.ReplaceAll(line, "PROJECT", p.dir))...)
}

func (p *mcpProject) execWords(t *testing.T, f *fakeKernel, l *Loop, argv ...string) {
	t.Helper()
	file := argv[0]
	if !filepath.IsAbs(file) {
		file = filepath.Join(p.dir, file)
	}
	execAt(l, f, nrFor(t, "execve"), p.tid, p.slot, file, argv...)
	p.slot++
}

// load gives the loop's kernel the project's files, and the exec'ing process a place in the process table.
func (p *mcpProject) load(t *testing.T, pol *Policy, opts Options) (*Loop, *fakeKernel, *testSink) {
	t.Helper()
	f := newFake()
	f.tgid[p.tid] = 40
	f.stats[40] = procStat{ppid: 7, start: 1234}
	f.stats[7] = procStat{ppid: 1, start: 100}
	sink := &testSink{}
	opts.kernel, opts.Workers, opts.LandlockTruncate = realFiles{f}, 1, true
	l, err := New(testListener(), pol, sink, opts)
	if err != nil {
		t.Fatal(err)
	}
	return l, f, sink
}

// lines are the exec line and the names of the mcp lines in sink.
func (p *mcpProject) lines(t *testing.T, sink *testSink) (exec *record.Event, mcp []string) {
	t.Helper()
	exec = &record.Event{}
	for _, ev := range sink.all() {
		switch ev.Kind {
		case record.KindExec:
			exec = ev
		case record.KindMCP:
			mcp = append(mcp, strings.TrimSuffix(strings.TrimPrefix(ev.Rule, "mcp["), "]"))
		}
	}
	return exec, mcp
}

// starts is the table of what is a start of a relayed server and what is not. rule is the server refused, "" for an
// exec the gate leaves alone.
var starts = []struct{ name, line, rule string }{
	{"the declared command", "bin/python3 server.py", "files"},

	{"another file of the program with the declared words", "bin2/python3 server.py", "files"},
	{"another version with the declared words", "bin2/python3.12 server.py", "files"},
	{"a link to the interpreter with the declared words", "bin2/py server.py", "files"},
	{"another docker with the declared words", "bin2/docker run -i image", "box"},
	{"another file of a binary server's name", "bin2/server-bin --stdio", "binary"},
	{"another node, named with its version", "bin2/node-20 dist/index.js", "web"},

	{"other options before the script", "bin/python3 -u -X dev server.py", "files"},
	{"other words after the script", "bin/python3 server.py --port 1", "files"},
	{"the script by an absolute path", "bin/python3 PROJECT/server.py", "files"},
	{"the script by another spelling", "bin2/python3.12 -- ./dist/../server.py", "files"},
	{"the script through a link", "bin/python3 link.py", "files"},
	{"the script itself", "server.py --port 1", "files"},
	{"the script by env", "bin/env X=1 python3 server.py", "files"},
	{"a folder's __main__.py", "bin/python3 pkg/__main__.py", "folder"},
	{"the folder with other options", "bin/python3 -u pkg", "folder"},
	{"node's script without its ending", "bin/node dist/index", "web"},
	{"node's folder", "bin/node --enable-source-maps dist", "web"},
	{"another interpreter of the same script", "bin/bun run dist/index.js", "web"},
	{"deno", "bin/deno run -A ./dist/index.js", "web"},
	{"a shell's script", "bin/bash -x serve.sh", "shell"},
	{"the #! program under its interpreter", "bin/python3 bin/serve", "program"},
	{"the #! program with other words", "bin/serve --other", "program"},
	{"a source runner's file under node", "bin/node --import tsx web.ts", "typed"},
	{"the source runner of the file", "bin/npx tsx web.ts", "typed"},
	{"the agent's own program as the server", "bin/tool --quiet mcp", "verb"},

	{"the package without its version", "bin/npx -y @scope/server PROJECT", "npm"},
	{"the package with another version", "bin/npx @scope/server@latest", "npm"},
	{"the package by its option", "bin/npx --package=@scope/server@2 server /", "npm"},
	{"the package after an option the table does not have", "bin/npx --new-option @scope/server", "npm"},
	{"the package by another runner", "bin/pnpm dlx @scope/server", "npm"},
	{"the package by another npx", "bin2/npx -y @scope/server@1.2 /data", "npm"},
	{"the package by npx as node's script", "bin/node bin/npx @scope/server", "npm"},
	{"a Python package pinned", "bin/uvx mcp_server.git==1.0", "py"},
	{"a Python package by its option", "bin/uvx --python 3.12 --from mcp-server-git[cli] mcp-server-git", "py"},

	{"the script read as data", "bin/cat server.py", ""},
	{"a linter given the script", "bin/python3 lint.py server.py", ""},
	{"a module given the script", "bin/python3 -m black server.py", ""},
	{"code that names the script", "bin/python3 -c print(1) server.py", ""},
	{"node's linter given the script", "bin/node eslint.js dist/index.js", ""},
	{"node checking the script", "bin/node --check dist/index.js", ""},
	{"a shell checking the script", "bin/bash -n serve.sh", ""},
	{"the test beside it", "bin/python3 test_server.py", ""},
	{"a script of the same name elsewhere", "bin/python3 other/server.py", ""},
	{"another start of the interpreter", "bin/python3 -c print(1)", ""},
	{"another file by the same source runner", "bin/npx tsx other.ts", ""},
	{"another package", "bin/npx prettier server.py", ""},
	{"a package given the server's", "bin/npx publint @scope/server", ""},
	{"another scope's package", "bin/npx @other/server", ""},
	{"another Python package", "bin/uvx ruff check server.py", ""},
	{"another use of docker", "bin/docker run -i other", ""},
	{"another use of the binary", "bin/server-bin --version", ""},
	{"the agent's own program for something else", "bin/tool build", ""},
	{"a server no relay carries", "bin2/python3 manage.py runmcp", ""},
}

func (p *mcpProject) servers() []agent.MCPServer {
	return []agent.MCPServer{
		p.server("files", true, "python3", "server.py"),
		p.server("folder", true, "python3", "pkg"),
		p.server("web", true, "node", "dist/index.js"),
		p.server("typed", true, "npx", "tsx", "web.ts"),
		p.server("shell", true, "bash", "serve.sh"),
		p.server("box", true, "docker", "run", "-i", "image"),
		p.server("binary", true, "server-bin", "--stdio"),
		p.server("program", true, "serve"),
		p.server("verb", true, "tool", "mcp"),
		p.server("npm", true, "npx", "-y", "@scope/server@1.2", "/data"),
		p.server("py", true, "uvx", "mcp-server-git"),
		p.server("open", false, "python3", "manage.py", "runmcp"),
	}
}

// TestAStartOfARelayedServerIsRecognised: an exec that starts a relayed server is refused however it is spelled, and
// an exec that only names the server's files, or starts something beside it, is not (ADR 0126, amendment 2026-12-23).
func TestAStartOfARelayedServerIsRecognised(t *testing.T) {
	p := newMCPProject(t)
	never := func(server string, _ int, _ bool) bool { return server == "open" }
	for _, tc := range starts {
		t.Run(tc.name, func(t *testing.T) {
			l, f, sink := p.load(t, p.policy(p.servers()), Options{MCPRelayed: never})
			p.exec(t, f, l, tc.line)
			ev, mcp := p.lines(t, sink)
			if tc.rule == "" {
				wantExecAnswer(t, f, record.VerdictAllow)
				return
			}
			wantExecAnswer(t, f, record.VerdictRefused)
			if want := "mcp[" + tc.rule + "].relay"; ev.Rule != want || ev.Reason != record.ReasonExecNotAllowed || len(mcp) != 0 {
				t.Errorf("line %s, %s, mcp lines %q; want %s", ev.Rule, ev.Reason, mcp, want)
			}
		})
	}
}

// TestAServersOwnProcessStartsItAgain: a process the relay knows for the server's own starts it in every form, with no
// line of a new start. Where the relay cannot tell whose the process is, only the declared command is refused; another
// process is refused in every form.
func TestAServersOwnProcessStartsItAgain(t *testing.T) {
	p := newMCPProject(t)
	for _, tc := range []struct {
		name       string
		own, known bool
		exact      record.Verdict
		other      record.Verdict
	}{
		{"the server's", true, true, record.VerdictAllow, record.VerdictAllow},
		{"another's", false, true, record.VerdictRefused, record.VerdictRefused},
		{"not told", false, false, record.VerdictRefused, record.VerdictAllow},
	} {
		for line, want := range map[string]record.Verdict{"bin/python3 server.py": tc.exact, "bin/python3 server.py --worker": tc.other,
			"bin2/python3 server.py": tc.other, "bin/npx @scope/server": tc.other} {
			t.Run(tc.name+"/"+line, func(t *testing.T) {
				asked := map[string]int{}
				l, f, sink := p.load(t, p.policy(p.servers()), Options{
					MCPRelayed: func(string, int, bool) bool { return false },
					MCPOwns:    func(server string, pid int) (own, known bool) { asked[server] = pid; return tc.own, tc.known },
				})
				p.exec(t, f, l, line)
				wantExecAnswer(t, f, want)
				if _, mcp := p.lines(t, sink); len(mcp) != 0 {
					t.Errorf("mcp lines %q for a process the relay did not start", mcp)
				}
				server := "files"
				if strings.Contains(line, "npx") {
					server = "npm"
				}
				if len(asked) != 1 || asked[server] != 40 {
					t.Errorf("asked of %v, want %s and process 40", asked, server)
				}
			})
		}
	}
}

// TestAVectorNotReadWholeMayStartTheServer: of an interpreter or a runner whose vector this loop could not read to its end, the gate
// refuses what the part it read leaves open, and lets through what that part already says is something else. A program
// of the agent's own beside a server `tool mcp` runs when the part read lacks that word, for the agent's own long arguments.
func TestAVectorNotReadWholeMayStartTheServer(t *testing.T) {
	p := newMCPProject(t)
	for _, tc := range []struct {
		words []string
		ok    bool
	}{
		{[]string{"bin/poetry", "run"}, false},
		{[]string{"bin/poetry", "run", "pytest"}, false}, // timeout 60 my-server reads the same way
		{[]string{"bin/poetry", "install"}, true},
		{[]string{"bin/serve", "mcp"}, false},
		{[]string{"bin/serve", "build"}, true},
		{[]string{"bin2/python3.12"}, false},
		{[]string{"bin2/python3.12", "-u"}, false},
		{[]string{"bin2/python3.12", "server.py"}, false},
		{[]string{"bin2/python3.12", "lint.py", "server.py"}, true},
		{[]string{"bin2/python3.12", "-c", "print(1)"}, true},
		{[]string{"bin2/npx", "@scope/ser"}, false},
		{[]string{"bin2/npx", "prettier"}, true},
		{[]string{"bin/tool", "--quiet"}, false}, // --serve may follow
	} {
		t.Run(strings.Join(tc.words, " "), func(t *testing.T) {
			servers := append(p.servers(), p.server("option", true, "tool", "--serve"), p.server("run", true, "poetry", "run", "my-server"))
			if tc.words[0] == "bin/serve" {
				servers = []agent.MCPServer{p.server("verb", true, "serve", "mcp")}
			}
			l, f, _ := p.load(t, p.policy(servers), Options{MCPRelayed: func(string, int, bool) bool { return false }})
			const pathAddr, argvAddr = 0x100000, 0x110000
			f.put(pathAddr, cstr(filepath.Join(p.dir, tc.words[0])))
			execFixture(f, argvAddr, append(append([]string{}, tc.words...), strings.Repeat("x", argMax+1)))
			l.handle(notifFor(nrFor(t, "execve"), p.tid, pathAddr, argvAddr, 0))
			want := record.VerdictRefused
			if tc.ok {
				want = record.VerdictAllow
			}
			wantExecAnswer(t, f, want)
		})
	}
}

// TestTheLineOfAServerNoRelayCarriesIsWrittenOnce: the mcp line names a declared server's start in the spellings the
// gate knows, once for a process that becomes it through a wrapper, not for its worker, and never for what is no start:
// help, another command of its script, or the words of another folder's script.
func TestTheLineOfAServerNoRelayCarriesIsWrittenOnce(t *testing.T) {
	p := newMCPProject(t)
	type step struct {
		pid  int    // the process, 40 the client's child
		exe  string // what it runs before the exec
		line string
	}
	for _, tc := range []struct {
		name  string
		steps []step
		want  string
	}{
		{"the declared command", []step{{40, "client", "bin/python3 server.py"}}, "files"},
		{"another interpreter", []step{{40, "client", "bin2/python3.12 server.py"}}, "files"},
		{"other options", []step{{40, "client", "bin/python3 -u server.py"}}, "files"},
		{"the script itself", []step{{40, "client", "server.py"}}, "files"},
		{"a wrapper that execs the interpreter", []step{{40, "client", "bin/python3 server.py"}, {40, "wrapper", "bin2/python3 server.py"}}, "files"},
		{"a search that did not start the first", []step{{40, "client", "bin/python3 server.py"}, {40, "client", "bin2/python3 server.py"}}, "files files"},
		{"the server's worker", []step{{40, "client", "bin/python3 server.py"}, {40, "python3", ""}, {41, "python3", "bin/python3 server.py --worker"}}, "files"},
		{"two of one script told apart by their words", []step{{40, "client", "bin/python3 -u manage.py runmcp"}}, "open"},
		{"another command of the script", []step{{40, "client", "bin/python3 manage.py migrate"}}, ""},
		{"another program by the same poetry run", []step{{40, "client", "bin/poetry run pytest"}}, ""},
		{"the server by poetry run", []step{{40, "client", "bin/poetry run my-server --port 1"}}, "ran"},
		{"help", []step{{40, "client", "bin/python3 server.py --help"}}, ""},
		{"the words with another folder's script", []step{{40, "client", "bin2/python3 other/server.py"}}, ""},
		{"a package, which only the relay's gate reads", []step{{40, "client", "bin/npx -y @scope/server"}}, ""},
		{"another file of a runner's name, which may be any program", []step{{40, "client", "bin2/npx @scope/server"}}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			servers := []agent.MCPServer{p.server("files", false, "python3", "server.py"), p.server("open", false, "python3", "manage.py", "runmcp"),
				p.server("work", false, "python3", "manage.py", "runwork"), p.server("npm", false, "npx", "@scope/server"),
				p.server("ran", false, "poetry", "run", "my-server")}
			l, f, sink := p.load(t, p.policy(servers), Options{})
			f.stats[41] = procStat{ppid: 40, start: 2000}
			for _, s := range tc.steps {
				f.tgid[p.tid] = s.pid
				f.statIDs["/proc/"+strconv.Itoa(s.pid)+"/exe"] = fakeID(s.exe)
				if s.line != "" {
					p.exec(t, f, l, s.line)
				}
			}
			if _, mcp := p.lines(t, sink); strings.Join(mcp, " ") != tc.want {
				t.Errorf("mcp lines %q, want %q", mcp, tc.want)
			}
		})
	}
}

// TestAProgramOnlyTheServerUsesNeedsNoWord: where the rules give the program to nobody but the server, every start of it is the
// server's, its own word or not; a program the agent has for itself is the server only with that word (in the table above).
func TestAProgramOnlyTheServerUsesNeedsNoWord(t *testing.T) {
	p := newMCPProject(t)
	for _, tc := range []struct {
		allow string
		want  record.Verdict
	}{{"cat", record.VerdictRefused}, {"tool", record.VerdictAllow}} {
		pol := p.policy([]agent.MCPServer{p.server("verb", true, "tool", "mcp")}, tc.allow)
		l, f, _ := p.load(t, pol, Options{MCPRelayed: func(string, int, bool) bool { return false }})
		p.exec(t, f, l, "bin/tool build")
		wantExecAnswer(t, f, tc.want)
	}
}

// TestAProgramOfTheAgentsOwnIsTheServerByItsWords: beside a relayed server of a #! program the rules also give the
// agent, the program's other work runs, whatever the declared arguments begin with, and its start as the server does not.
// A container runner is never the server itself, script or not: only the declared command is.
func TestAProgramOfTheAgentsOwnIsTheServerByItsWords(t *testing.T) {
	p := newMCPProject(t)
	if err := os.WriteFile(filepath.Join(p.dir, "bin/podman"), []byte("#!/bin/sh\n"), 0o755); err != nil { //nolint:gosec // G306: a program of the test
		t.Fatal(err)
	}
	words := func(s ...string) []string { return s }
	for _, tc := range []struct {
		server  []string
		runs    []string
		refused []string
	}{
		{words("podman", "run", "-i", "image"), words("run -i other", "ps", "run --rm other"), words("run -i image")},
		{words("tool", "--mcp"), words("build", "--version", "build --mcps"), words("--mcp", "--quiet --mcp", "--mcp=on")},
		{words("tool", "--transport=stdio"), words("build"), words("--transport stdio")},
		{words("tool", "stdio"), words("build"), words("stdio --verbose")},
		{words("tool", "--config", "tool.json", "mcp"), words("build"), words("mcp", "--config=other.json mcp")},
		{words("tool", "mcp", "serve"), words("build", "serve"), words("mcp serve --verbose", "mcp", "mcp other")},
		{words("tool"), nil, words("build")}, // no word says which start is the server's

		// run and exec say only that what follows runs, so they need one of the words that say what.
		{words("poetry", "run", "my-server"), words("run pytest", "run pytest tests/my", "install", "show my-server", "run"),
			words("run my-server", "run my-server --port 1", "-C lib run --quiet my-server", "run -- my-server", "run timeout 60 my-server",
				"run PROJECT/venv/bin/my-server", "run dev:my-server")},
		{words("bundle", "exec", "my-server"), words("exec rspec", "install"), words("exec my-server", "exec ./exe/my-server")},
		{words("bundle", "exec", "./exe/my-server"), words("exec rspec"), words("exec my-server", "exec exe/my-server")},
		// What the server is given is no part of its name: another folder of data is the same server.
		{words("poetry", "run", "my-server", "data", "--root", "."), words("run pytest", "run black ."), words("run my-server other", "run my-server")},
		{words("poetry", "run", "timeout", "60", "my-server"), words("run pytest"), words("run my-server", "run timeout 9 my-server")},
		{words("poetry", "run", "python", "-u", "server.py", "--root", "."), words("run pytest", "run black ."),
			words("run python server.py", "run python3.12 server.py", "run ./server.py", "run python lint.py")},
		{words("poetry", "run", "python", "-m", "my_server"), words("run pytest"), words("run python3 -m my_server")},
		{words("poetry", "run", "mcp", "run", "server.py"), words("run coverage run lint.py"), words("run mcp run server.py", "run python server.py")},
		{words("poetry", "run", "env", "X=1", "my-server"), words("run pytest"), words("run my-server")},
		// An option may take the next word or not, so both words after it count; a value joined to it leaves one.
		{words("conda", "run", "-n", "env", "my-server"), words("run -n other pytest", "run pytest", "env list"),
			words("run -p PROJECT my-server", "run --name=env my-server", "run -n env pytest")},
		{words("conda", "run", "--name=env", "my-server"), words("run --name=env pytest", "run -n env pytest"), words("run -n env my-server")},
		{words("poetry", "-C", "lib", "run", "my-server"), words("run pytest", "install"),
			words("run my-server", "run PROJECT/venv/bin/my-server", "-C lib run pytest")},
		{words("tool", "--mode", "run", "mcp"), words("build", "run fast"), words("mcp", "--mode run", "--mode=fast mcp")},
		// With no such word after it, run is the program's own command.
		{words("tool", "run"), words("build"), words("run", "run --port 1")},
		{words("tool", "run", "stdio"), words("build"), words("run", "run sse")},
		{words("tool", "run", "--mcp"), words("build"), words("run", "run --mcp")},
		{words("tool", "run", "--port", "80"), words("build"), words("run", "run --port 81")},
	} {
		for _, allow := range [][]string{nil, {tc.server[0]}} {
			for want, lines := range map[record.Verdict][]string{record.VerdictAllow: tc.runs, record.VerdictRefused: tc.refused} {
				for _, line := range lines {
					t.Run(strings.Join(tc.server, " ")+"/"+line+"/allow "+strings.Join(allow, ""), func(t *testing.T) {
						pol := p.policy([]agent.MCPServer{p.server("own", true, tc.server...)}, allow...)
						l, f, _ := p.load(t, pol, Options{MCPRelayed: func(string, int, bool) bool { return false }})
						p.exec(t, f, l, "bin/"+tc.server[0]+" "+line)
						wantExecAnswer(t, f, want)
					})
				}
			}
		}
	}
}

// TestAWholeCommandInOneWordNamesTheServer: `bundle exec` and `hatch run` take a command as one word too.
func TestAWholeCommandInOneWordNamesTheServer(t *testing.T) {
	p := newMCPProject(t)
	for command, want := range map[string]record.Verdict{"my-server --port 1": record.VerdictRefused, "rspec --fail-fast": record.VerdictAllow} {
		l, f, _ := p.load(t, p.policy([]agent.MCPServer{p.server("own", true, "bundle", "exec", "my-server")}, "bundle"),
			Options{MCPRelayed: func(string, int, bool) bool { return false }})
		p.execWords(t, f, l, "bin/bundle", "exec", command)
		wantExecAnswer(t, f, want)
	}
}

// TestAFileReplacedDuringTheRun: the relay's server runs its script by name, so a script a person saved again is still
// the server's, and its program as the run found it when it started, so another file put at that name is not the server.
func TestAFileReplacedDuringTheRun(t *testing.T) {
	p := newMCPProject(t)
	servers := []agent.MCPServer{p.server("files", true, "python3", "./server.py"), p.server("program", true, "serve")}
	for _, tc := range []struct {
		replaced, line string
		want           record.Verdict
	}{
		{"server.py", "bin/python3 server.py --port 1", record.VerdictRefused},
		{"server.py", "server.py --port 1", record.VerdictRefused},
		{"bin/serve", "bin/python3 bin/serve", record.VerdictAllow},
	} {
		t.Run(tc.line, func(t *testing.T) {
			l, f, _ := p.load(t, p.policy(servers), Options{MCPRelayed: func(string, int, bool) bool { return false }})
			file := filepath.Join(p.dir, tc.replaced)
			if err := os.WriteFile(file+".new", []byte("#!/usr/bin/python3\n"), 0o755); err != nil { //nolint:gosec // G306: a program of the test
				t.Fatal(err)
			}
			if err := os.Rename(file+".new", file); err != nil {
				t.Fatal(err)
			}
			p.exec(t, f, l, tc.line)
			wantExecAnswer(t, f, tc.want)
		})
	}
}

// TestAnUnrelatedProgramCostsOneLook: an exec of a program that can start no declared server reads no argv for the
// gate and walks no file but its own.
func TestAnUnrelatedProgramCostsOneLook(t *testing.T) {
	p := newMCPProject(t)
	l, f, _ := p.load(t, p.policy(p.servers()), Options{MCPRelayed: func(string, int, bool) bool { t.Error("the relay was asked"); return false }})
	c, cat := l.table.Load(), p.dir+"/bin/cat"
	img, err := sysKernel{}.ExecImage(pathQuery{tid: p.tid, dirfd: atFDCWD, path: cat, joined: cat}.as(agent.LookupFollow))
	if err != nil {
		t.Fatal(err)
	}
	if l.mayStartServer(c, cat, img) {
		t.Fatal("cat may start a server")
	}
	if n := testing.AllocsPerRun(100, func() { l.mayStartServer(c, cat, img) }); n > 1 {
		t.Errorf("the second look allocates %v times", n)
	}
	p.exec(t, f, l, "bin/cat server.py")
	wantExecAnswer(t, f, record.VerdictAllow)
}
