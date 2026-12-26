// SPDX-License-Identifier: AGPL-3.0-only

//go:build amd64 || arm64

package supervisor

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/attention-span-ai/tego/pkg/policy/execmatch"
	"github.com/attention-span-ai/tego/pkg/policy/execmatch/rows"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// commandWords is what the words of a command say it runs, read the same way for a declared MCP server's command and
// for an exec: an interpreter's script, or the package a package runner fetches and runs. It says nothing of files; a
// zero one is a command that names neither.
type commandWords struct {
	// kind is the interpreter's (agent.CommandKind), "" for any other program.
	kind string
	// scripts are the words the interpreter may take for its script, in order. The first that names a file is it.
	scripts []string
	// open says no word names a script, and no option gives code or a module instead.
	open bool
	// packages are the runner's, their versions dropped (packageName), and tool the program of them it starts, "" when
	// the package's own.
	packages []string
	tool     string
	// rest are the words after the script or the package.
	rest []string
}

// optionWords is how a command line is read up to its first operand: the options that take the next word, those that
// give code in place of a script, those whose value is the operand looked for, and the words that must come before it.
type optionWords struct {
	flags, values, code, operand []string
	sub                          [][]string // each step one of its words, in order
}

// interpreterOptions are the kinds execmatch has no row for (the shell entry is fish's, csh's and tcsh's).
var interpreterOptions = map[string]optionWords{
	"php":   {values: []string{"-c", "-d", "-z", "-t", "-S"}, code: []string{"-r", "-R", "-B", "-E", "-l"}, operand: []string{"-f"}},
	"lua":   {values: []string{"-l", "-e"}},
	"tcl":   {values: []string{"-encoding", "-c"}, operand: []string{"-f"}},
	"guile": {values: []string{"-L", "-C", "-x", "-l", "-e"}, code: []string{"-c"}, operand: []string{"-s"}},
	"shell": {values: []string{"-C", "-d", "-o", "-p", "-D", "-f"}, code: []string{"-c", "-n"}},
	"bun": {values: []string{"--cwd", "-r", "--preload", "--require", "--import", "--env-file", "--port", "-d", "--define", "-l", "--loader", "--conditions"},
		code: []string{"-e", "--eval", "-p", "--print"}},
	"deno": {values: []string{"-c", "--config", "--import-map", "--lock", "--seed", "--cert", "--location", "--ext", "-L", "--log-level", "--preload"}},
}

// scriptSubcommands are the words an interpreter may take before its script.
var scriptSubcommands = map[string][]string{"bun": {"run"}, "deno": {"run", "serve"}}

// uvValues are uv's options that take the next word, before and after its subcommand.
var uvValues = []string{"--with", "--with-requirements", "--with-editable", "--python", "-p", "--index", "--default-index", "--index-url", "-i",
	"--extra-index-url", "--find-links", "-f", "--index-strategy", "--keyring-provider", "--resolution", "--prerelease", "--fork-strategy", "--exclude-newer",
	"--link-mode", "--upgrade-package", "-P", "--reinstall-package", "--refresh-package", "--config-setting", "-C", "--cache-dir", "--directory", "--project",
	"--config-file", "--color", "--env-file", "--constraints", "-c", "--overrides", "--allow-insecure-host", "--extra", "--group", "--only-group", "--package"}

var uvFlags = []string{"--isolated", "--refresh", "--no-cache", "-n", "--offline", "-q", "--quiet", "-v", "--verbose", "--native-tls", "--no-config",
	"--reinstall", "--upgrade", "-U", "--no-progress", "--managed-python", "--no-managed-python", "--no-python-downloads", "--pre", "--no-project", "--no-sync",
	"--frozen", "--locked", "--no-dev", "--script", "-s", "--no-env-file", "--all-extras", "--active", "--exact"}

var npmValues = []string{"--registry", "--cache", "--userconfig", "--prefix", "--loglevel", "-w", "--workspace"}

var npmFlags = []string{"-y", "--yes", "-n", "--no", "--no-install", "-q", "--quiet", "-s", "--silent", "-d", "--offline", "--prefer-offline", "--prefer-online", "--ignore-existing"}

// packageRunners fetch a package and run a program of it. operand names the option that names the package.
var packageRunners = map[string]optionWords{
	"npx":  {values: npmValues, flags: npmFlags, code: []string{"-c", "--call"}, operand: []string{"-p", "--package"}},
	"npm":  {values: npmValues, flags: npmFlags, code: []string{"-c", "--call"}, operand: []string{"--package"}, sub: [][]string{{"exec", "x"}}},
	"pnpx": {values: []string{"--reporter", "-C", "--dir", "--allow-build"}, flags: npmFlags, code: []string{"-c", "--shell-mode"}, operand: []string{"--package"}},
	"pnpm": {values: []string{"--reporter", "-C", "--dir", "--allow-build"}, flags: npmFlags, code: []string{"-c", "--shell-mode"}, operand: []string{"--package"}, sub: [][]string{{"dlx"}}},
	"yarn": {values: []string{"--cwd"}, flags: npmFlags, operand: []string{"-p", "--package"}, sub: [][]string{{"dlx"}}},
	"bunx": {flags: append([]string{"--bun", "-b", "--verbose"}, npmFlags...), operand: []string{"-p", "--package"}},
	"uvx":  {values: uvValues, flags: uvFlags, operand: []string{"--from"}},
	"uv":   {values: uvValues, flags: uvFlags, operand: []string{"--from"}, sub: [][]string{{"tool"}, {"run"}}},
	"pipx": {values: []string{"--python", "--pip-args", "--index-url", "-i", "--backend"}, flags: []string{"--no-cache", "-v", "--verbose", "-q", "--quiet", "--pypackages", "--system-site-packages"},
		operand: []string{"--spec"}, sub: [][]string{{"run"}}},
}

// sourceRunners are programs, and packages, that run the source file they are given: what one starts is that file,
// not the package, so `npx tsx server.ts` is read as `node server.ts` is.
var sourceRunners = map[string]bool{"tsx": true, "ts-node": true, "ts-node-esm": true, "vite-node": true, "nodemon": true, "mcp": true, "fastmcp": true}

// commandDepth bounds the programs that name another one: `env uv run python server.py` is three.
const commandDepth = 6

// readsWords reports whether readCommand reads anything from a command of this program name.
func readsWords(name string) bool {
	_, runner := packageRunners[name]
	return runner || sourceRunners[name] || agent.CommandKind(name) != "" || execmatch.LoaderName(name)
}

// readCommand reads a command: name is its program's file name, args the words after it.
func readCommand(name string, args []string) commandWords { return readCommandAt(name, args, 0) }

func readCommandAt(name string, args []string, depth int) commandWords {
	if depth == commandDepth {
		return commandWords{}
	}
	name = path.Base(name)
	if execmatch.LoaderName(name) {
		if _, argv, out := execmatch.LoaderProgram(append([]string{name}, args...)); out == execmatch.LoaderRuns {
			// argv[0] may be --argv0's: the program is the word before the ones that follow it.
			return readCommandAt(args[len(args)-len(argv)], argv[1:], depth+1)
		}
		return commandWords{}
	}
	if sourceRunners[name] {
		return sourceWords(args)
	}
	switch kind := agent.CommandKind(name); kind {
	case "":
	case "env":
		for i, w := range args {
			if strings.HasPrefix(w, "-") {
				return commandWords{}
			}
			if !strings.Contains(w, "=") {
				return readCommandAt(w, args[i+1:], depth+1)
			}
		}
		return commandWords{}
	case "multicall":
		if len(args) == 0 {
			return commandWords{}
		}
		return readCommandAt(args[0], args[1:], depth+1)
	case "awk":
		return commandWords{}
	default:
		if kind == "bun" && len(args) > 0 && args[0] == "x" {
			return readCommandAt("bunx", args[1:], depth+1)
		}
		return interpreterWords(kind, name, args, depth)
	}
	runner, ok := packageRunners[name]
	if !ok {
		return commandWords{}
	}
	if name == "uv" {
		if at, _, _ := (optionWords{values: uvValues, flags: uvFlags, code: []string{"-m", "--module"}, sub: [][]string{{"run"}}}).read(args); len(at) > 0 {
			return uvRunWords(args[at[0]:], depth)
		}
	}
	return packageWords(runner, args, depth)
}

// interpreterWords reads an interpreter's command.
func interpreterWords(kind, name string, args []string, depth int) commandWords {
	w := commandWords{kind: kind}
	var at []int
	var elsewhere bool
	row := interpreterRow(kind, name)
	if row != nil {
		at, elsewhere = row.ScriptWords(args)
	} else {
		o := interpreterOptions[kind]
		if subs := scriptSubcommands[kind]; subs != nil {
			// `bun run server.ts` and `bun server.ts` both run it.
			sub := o
			sub.sub = [][]string{subs}
			if at, _, elsewhere = sub.read(args); len(at) == 0 && !elsewhere {
				at, _, elsewhere = o.read(args)
			}
		} else {
			at, _, elsewhere = o.read(args)
		}
	}
	for _, i := range at {
		if row != nil {
			// npx and npm are scripts of node: `node /usr/bin/npx pkg` runs what `npx pkg` runs.
			script := path.Base(args[i])
			if tool, ok := row.Interp.Scripts[script]; ok {
				script = tool
			}
			if _, ok := packageRunners[script]; ok {
				return readCommandAt(script, args[i+1:], depth+1)
			}
		}
		w.scripts = append(w.scripts, args[i])
	}
	if len(at) > 0 {
		w.rest = args[at[0]+1:]
	}
	w.open = len(at) == 0 && !elsewhere
	return w
}

// interpreterRow is the option grammar of an interpreter: its own, or its kind's for a version no row lists. nil for a
// kind execmatch has no row of (interpreterOptions).
func interpreterRow(kind, name string) *execmatch.Row {
	if row := rows.Builtin().Lookup(name); row != nil && row.Interp != nil {
		return row
	}
	switch {
	case kind == "python":
		name = "python3"
	case name == "ash":
		name = "dash"
	case kind == "shell":
		return nil // fish, csh and tcsh; their options are not sh's
	default:
		name = kind
	}
	return rows.Builtin().Lookup(name)
}

// uvRunWords reads what `uv run` runs: a source file, or a command.
func uvRunWords(args []string, depth int) commandWords {
	if agent.SourceFile(args[0]) {
		return commandWords{kind: "python", scripts: args[:1], rest: args[1:]}
	}
	return readCommandAt(args[0], args[1:], depth+1)
}

// sourceWords reads the source files a source runner is given.
func sourceWords(args []string) commandWords {
	var w commandWords
	for i, a := range args {
		if !strings.HasPrefix(a, "-") && agent.SourceFile(a) {
			if w.scripts = append(w.scripts, a); len(w.scripts) == 1 {
				w.rest = args[i+1:]
			}
		}
	}
	return w
}

// packageWords reads a package runner's command. An option the runner's table does not have may take the next word,
// so then both words may be the package.
func packageWords(o optionWords, args []string, depth int) commandWords {
	at, named, elsewhere := o.read(args)
	if elsewhere || len(at) == 0 && len(named) == 0 {
		return commandWords{}
	}
	var w commandWords
	if len(at) > 0 {
		w.rest = args[at[0]+1:]
		w.tool = packageName(args[at[0]])
	}
	if len(named) == 0 {
		for _, i := range at {
			named = append(named, args[i])
		}
	}
	for _, p := range named {
		if strings.HasPrefix(p, ".") || strings.HasPrefix(p, "/") {
			w.scripts = append(w.scripts, p) // a package in a folder is that folder
			continue
		}
		w.packages = append(w.packages, packageName(p))
	}
	// A package that runs the file or the program it is given is read as that.
	if sourceRunners[w.tool] || agent.CommandKind(w.tool) != "" {
		if in := readCommandAt(w.tool, w.rest, depth+1); len(in.scripts) > 0 {
			return in
		}
	}
	return w
}

// read finds the first operand of args past the options and o.sub: its index, and the index of the word after it when an
// option o does not have came before (it may have taken the first as its value). named are the values of o's operand
// options; elsewhere reports an option that gives code.
func (o optionWords) read(args []string) (at []int, named []string, elsewhere bool) {
	sub, unsure := o.sub, false
	for i := 0; i < len(args); i++ {
		w := args[i]
		name, value, joined := strings.Cut(w, "=")
		switch {
		case w == "--" && len(sub) == 0:
			if i+1 < len(args) {
				at = append(at, i+1)
			}
			return at, named, false
		case !strings.HasPrefix(w, "-"):
			if len(sub) > 0 {
				if slices.Contains(sub[0], w) {
					sub, unsure = sub[1:], false
					continue
				}
				if unsure {
					unsure = false
					continue
				}
				return nil, nil, false
			}
			at = append(at, i)
			if !unsure {
				return at, named, false
			}
			unsure = false
		case slices.Contains(o.code, name):
			return at, named, true
		case slices.Contains(o.operand, name):
			if !joined {
				if i++; i >= len(args) {
					return at, named, false
				}
				value = args[i]
			}
			named = append(named, value)
			unsure = false
		case slices.Contains(o.values, w):
			i++
			unsure = false
		default:
			unsure = !joined && !slices.Contains(o.flags, w)
		}
	}
	return at, named, false
}

// pythonNameEnd is where the name of a Python requirement ends (extras, a version, a marker), and nameRuns the runs its
// names are compared without (PEP 503).
var (
	pythonNameEnd = regexp.MustCompile(`[\[<>=!~; ].*$`)
	nameRuns      = regexp.MustCompile(`[-_.]+`)
)

// packageName is a package word without its version, spelled one way: @scope/server@1.2 is @scope/server, and
// mcp_server[cli]==1.0 mcp-server.
func packageName(word string) string {
	if strings.Contains(word, "://") || strings.HasPrefix(word, "git+") {
		word, _, _ = strings.Cut(word, "#")
		if i := strings.LastIndexByte(word, '@'); i > strings.LastIndexByte(word, '/') {
			word = word[:i]
		}
		return strings.TrimSuffix(word, ".git")
	}
	if i := strings.LastIndexByte(word, '@'); i > 0 {
		word = word[:i]
	}
	word = pythonNameEnd.ReplaceAllString(word, "")
	return strings.ToLower(nameRuns.ReplaceAllString(word, "-"))
}

// samePackage reports whether an exec's runner runs a package of a declared command's. Where the declared command
// names several, the program it starts of them must be the same too.
func (w commandWords) samePackage(declared commandWords) bool {
	for _, p := range declared.packages {
		if slices.Contains(w.packages, p) && (len(declared.packages) == 1 || path.Base(w.tool) == path.Base(declared.tool)) {
			return true
		}
	}
	return false
}
