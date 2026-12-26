// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
	"gopkg.in/yaml.v3"
)

// MCPTools is an mcp[] entry's tools: mapping (ADR 0126 §1): exact tool names the relay allows,
// denies or holds for a person. Allow present (even empty) denies every tool it does not list. A present tools: key,
// even `tools: {}`, puts the server behind Tego's MCP relay; the decision itself is internal/check/mcptool's.
type MCPTools struct {
	Allow []string `yaml:"allow,omitempty"`
	Deny  []string `yaml:"deny,omitempty"`
	Ask   []string `yaml:"ask,omitempty"`
}

// MarshalYAML keeps an explicit empty list in Canonical, as EnvSection keeps `pass: []`: `allow: []` denies every tool,
// and omitempty would drop it and hash the contract as one that allows them all (R13).
func (t MCPTools) MarshalYAML() (any, error) {
	n := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for _, l := range []struct {
		key  string
		list []string
	}{{"allow", t.Allow}, {"deny", t.Deny}, {"ask", t.Ask}} {
		if l.list == nil {
			continue
		}
		seq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		if len(l.list) == 0 {
			seq.Style = yaml.FlowStyle
		}
		for _, v := range l.list {
			seq.Content = append(seq.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: v})
		}
		n.Content = append(n.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: l.key}, seq)
	}
	if len(n.Content) == 0 {
		n.Style = yaml.FlowStyle
	}
	return n, nil
}

// Relayed reports whether the server declares relay mediation. A business marker
// keeps this true even if a caller loses tools; it must never select a direct path.
func (s MCPServer) Relayed() bool { return s.Tools != nil || s.BusinessRules != nil }

// RelaysStdioServer reports whether the table's contract puts a stdio server (one with a command) behind the relay:
// a run whose shim and server live inside the run, which its filter keeps every process of the run from attaching to
// (ADR 0126, "Amendment 2026-12-21"). A url server has no process in the run.
func (rt *RuleTable) RelaysStdioServer() bool {
	return rt != nil && rt.Contract != nil && rt.Contract.relaysStdioServer() >= 0
}

// relaysStdioServer is the index of the contract's first relayed stdio server, -1 when it has none.
func (c *Contract) relaysStdioServer() int {
	for i, s := range c.MCP {
		if s.Relayed() && len(s.Command) > 0 {
			return i
		}
	}
	return -1
}

// tracerName matches the programs whose work is to attach to another process: debuggers (Delve's dlv among them, and
// Debian's gdb-multiarch), syscall tracers, and the tools that dump or sample a live process.
var tracerName = regexp.MustCompile(`^(rust-)?(gdb|gdbgui|gdbserver|gdb-multiarch|lldb|lldb-server|lldb-dap|lldb-vscode|strace|ltrace|rr|dlv|gcore|eu-stack|py-spy)([-0-9.]*)?$`)

// relayAttachConflict refuses an exec.allow entry that starts a debugger or tracer in a contract that relays a stdio
// server. Such a run refuses ptrace and the calls beside it to every process of the run (RelaysStdioServer), so the
// program would fail on its first attach; the refusal names the conflict instead of lifting the guard for it (ADR
// 0126, "Amendment 2026-12-21"). A program the contract does not name, under a deny-list or no exec: section, meets
// the same EPERM at run time.
func (k *compiler) relayAttachConflict() {
	c := k.c
	server := c.relaysStdioServer()
	if server < 0 || c.Exec == nil {
		return
	}
	for i, e := range c.Exec.Allow {
		words := strings.Fields(e)
		if len(words) == 0 {
			continue
		}
		if name := path.Base(words[0]); tracerName.MatchString(name) {
			k.ds.errorf(k.pos("exec.allow."+strconv.Itoa(i)), CodeContradiction,
				"exec.allow %q starts %s, which attaches to other processes, and mcp %q is behind Tego's relay: a run that relays a stdio server refuses ptrace, process_vm_readv, process_vm_writev and pidfd_getfd to every process of the run, so that no process of the run attaches to the relay's processes, and %s would fail there",
				e, name, c.MCP[server].Name, name).
				fix("remove %s from exec.allow, or debug in a run whose contract relays no stdio server", name)
		}
	}
}

// scriptExt are the file name endings of the source an interpreter runs: an argument of a relayed server's command
// with one of them, or a file that starts with #!, is the server's code.
var scriptExt = []string{".py", ".pyw", ".pyc", ".pyz", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx",
	".rb", ".pl", ".pm", ".php", ".lua", ".sh", ".bash", ".jar", ".wasm"}

// relayServerWritable refuses a relayed stdio server whose program, or a script its command names, lies where a
// process of the run can write: under an fs.write entry (the run's own .tego/tmp among them) or an fs.ask entry, or
// under the folder env.set's TMPDIR names. The relay would decide the calls of code the run chose (ADR 0126,
// amendment 2026-12-21 (5)). A script is compared by every name its path's walk looks up, not only where it leads: a
// link or a name not there yet in such a folder is one the run can make or replace, and the interpreter opens the
// script by its path, which nothing pins. The program is compared only where it leads: the launcher pins that file
// when the run starts and the server's stage runs it and no other, whatever a name on its way leads to later
// (mcprelay PinProgram; amendment 2026-12-22 (8)). What the kernel still looks up by name when it runs the program is
// compared by every walked name too (relayProgramLoads). What an interpreter loads besides (its module path, an npx
// or uvx cache) is not resolved here; the pages say so.
func (k *compiler) relayServerWritable() {
	places := k.runWritable()
	for i, s := range k.c.MCP {
		if !s.Relayed() || s.BusinessRules != nil || len(s.Command) == 0 {
			continue
		}
		k.relayedCommandWritable(k.pos("mcp."+strconv.Itoa(i)+".command"), s.Name, k.rt.MCPServerProgram(s.Name), s.Command, places)
	}
}

// relayedCommandWritable is relayServerWritable for one server, whose command starts program ("" when the exec rules
// found none). RelayProgramCheck makes the same checks again when the run starts.
func (k *compiler) relayedCommandWritable(at Pos, server, program string, command []string, places []writablePlace) {
	if program != "" {
		resolved := k.resolve(program)
		if w, ok := enclosingPlace(places, resolved); ok {
			k.refuseWritableCode(at, server, program, resolved, w)
		} else {
			k.relayProgramLoads(at, server, resolved, resolved, places)
			if path.Base(command[0]) == "env" || path.Base(resolved) == "env" {
				if found := k.refuseWritableEnvSearch(at, server, resolved, command[1:], false, places); found != "" {
					k.relayProgramLoads(at, server, resolved, k.resolve(found), places)
				}
			}
		}
	}
	for _, p := range k.scriptArgs(command) {
		k.refuseWritableScript(at, server, p, places)
	}
}

// fromStart is p as the kernel reads it from the run's start folder: joined, not cleaned, so a ".." is walked.
func (k *compiler) fromStart(p string) string {
	if filepath.IsAbs(p) || k.o.cwd == "" {
		return p
	}
	return strings.TrimSuffix(k.o.cwd, "/") + "/" + p
}

// writableReach is how a path meets the places the run writes: it leads into w (name ""), a name its walk looks up
// lies in w (name), or no walk places it, so the names past where the walk stopped are compared with nothing (unplaced).
type writableReach struct {
	w        writablePlace
	resolved string
	name     string
	unplaced bool
}

// reachesWritable is how p meets places, and whether it does. A path no walk places (a loop of links, a folder on the
// way compile cannot search) is refused beside any writable place, as R10 refuses such a target.
func (k *compiler) reachesWritable(p string, places []writablePlace) (writableReach, bool) {
	resolved := k.resolve(p)
	if w, ok := enclosingPlace(places, resolved); ok {
		return writableReach{w: w, resolved: resolved}, true
	}
	walk := k.walkTarget(p)
	if !walk.placed && len(places) > 0 {
		return writableReach{unplaced: true}, true
	}
	for _, n := range walk.names {
		if w, ok := enclosingPlace(places, filepath.Dir(n)); ok {
			return writableReach{w: w, name: n}, true
		}
	}
	return writableReach{}, false
}

// refuseWritableScript refuses the script p when it leads into one of places, or when a name its walk looks up lies
// in one: there the run can replace a link, or make the file or a folder on its way.
func (k *compiler) refuseWritableScript(at Pos, server, p string, places []writablePlace) {
	r, ok := k.reachesWritable(p, places)
	switch {
	case !ok:
	case r.unplaced:
		k.ds.errorf(at, CodeContradiction,
			"mcp %q is behind Tego's relay and its command runs %s, which no walk places (a loop of links on its path, or a folder on the way that cannot be searched): compile cannot tell where this script lies, so it cannot show that the script stays off the places the run writes",
			server, p).
			fix("name the script by a path that leads to a file compile can reach")
	case r.name == "":
		k.refuseWritableCode(at, server, p, r.resolved, r.w)
	default:
		k.ds.errorf(at, CodeContradiction,
			"mcp %q is behind Tego's relay and its command runs %s, whose path goes through %s in %s%s (%s): a process of the run can replace that name, so the server would run code the run wrote",
			server, p, r.name, r.w.declared, resolvedNote(r.w.declared, r.w.resolved), r.w.what).
			fix("name the script by a path outside every fs.write and fs.ask entry and env.set's TMPDIR, or narrow %s", r.w.declared)
	}
}

// maxScriptChain bounds the #! lines read for a program. The kernel follows 5 in one exec (fs/exec.c), and env starts
// a new exec for each program it finds (a version manager's shim, then its shell), so the bound is above both.
const maxScriptChain = 16

// relayProgramLoads refuses a relayed server whose program, pinned at the run's start, makes the kernel look up by
// name something the run can change: the #! interpreter of a script, of each script in its chain, and an ELF loader
// (PT_INTERP), each compared by every name its walk looks up; and for a #! line that runs env, env's search for its
// program (refuseWritableEnvSearch) and what that program loads the same way. The chain is read from file: the
// pinned program, or the one env starts for it. The pinned file itself is no name the run can change.
func (k *compiler) relayProgramLoads(at Pos, server, program, file string, places []writablePlace) {
	for range maxScriptChain {
		interp, arg, ok, err := ReadShebangLine(file)
		if err != nil || !ok {
			if loader, err := ReadInterp(file); err == nil && loader != "" {
				k.refuseWritableLoad(at, server, program, "ELF loader", k.fromStart(loader), places)
			}
			return
		}
		interp = k.fromStart(interp)
		if k.refuseWritableLoad(at, server, program, "#! interpreter", interp, places) {
			return
		}
		if path.Base(interp) == "env" {
			words, split := []string{arg}, false
			if rest, ok := strings.CutPrefix(arg, "-S"); ok {
				words, split = strings.Fields(rest), true
			}
			if interp = k.refuseWritableEnvSearch(at, server, program, words, split, places); interp == "" {
				return
			}
		}
		file = k.resolve(interp)
	}
	if len(places) > 0 {
		k.ds.errorf(at, CodeContradiction,
			"mcp %q is behind Tego's relay and its program %s starts through more than %d #! lines: compile cannot tell what runs it, so it cannot show that it stays off the places the run writes",
			server, program, maxScriptChain).
			fix("name the server's interpreter and script in its command")
	}
}

// refuseWritableLoad refuses the server when p, which the kernel looks up by name to run program (what names how),
// meets places; it reports whether it did.
func (k *compiler) refuseWritableLoad(at Pos, server, program, what, p string, places []writablePlace) bool {
	r, ok := k.reachesWritable(p, places)
	switch {
	case !ok:
		return false
	case r.unplaced:
		k.ds.errorf(at, CodeContradiction,
			"mcp %q is behind Tego's relay and its program %s runs through the %s %s, which no walk places: compile cannot tell where it lies, so it cannot show that it stays off the places the run writes",
			server, program, what, p).
			fix("install the server so that its %s lies at a path compile can reach", what)
	case r.name == "":
		k.ds.errorf(at, CodeContradiction,
			"mcp %q is behind Tego's relay and its program %s runs through the %s %s%s, which lies in %s%s (%s): a process of the run can change that file, so the server would run code the run wrote",
			server, program, what, p, resolvedNote(p, r.resolved), r.w.declared, resolvedNote(r.w.declared, r.w.resolved), r.w.what).
			fix("install the server's %s outside every fs.write and fs.ask entry and env.set's TMPDIR, or narrow %s", what, r.w.declared)
	default:
		k.ds.errorf(at, CodeContradiction,
			"mcp %q is behind Tego's relay and its program %s runs through the %s %s, whose path goes through %s in %s%s (%s): a process of the run can replace that name, so the server would run code the run wrote",
			server, program, what, p, r.name, r.w.declared, resolvedNote(r.w.declared, r.w.resolved), r.w.what).
			fix("install the server's %s outside every fs.write and fs.ask entry and env.set's TMPDIR, or narrow %s", what, r.w.declared)
	}
	return true
}

// refuseWritableEnvSearch refuses an env, run by a #! line or as the server's program, whose program the run can
// choose, and returns the program env starts, "" when it refused, or found none. words are env's arguments (a #!
// line's, split when it says -S): NAME=VALUE words set variables, and the first other word is the program. A name
// with a slash is looked up from the start folder; a bare one is searched on PATH, the start one or the one a word
// sets, where a folder searched before the one that holds it, or that one, in a place the run writes, can be given a
// file of that name. An option of env's own before the program, or a -S word that quotes or expands, is one compile
// cannot follow, so it is refused beside any writable place.
func (k *compiler) refuseWritableEnvSearch(at Pos, server, program string, words []string, split bool, places []writablePlace) string {
	name, searched := "", k.rt.PATH
	for _, w := range words {
		if strings.HasPrefix(w, "-") || split && strings.ContainsAny(w, `'"\$`) {
			if len(places) > 0 {
				k.ds.errorf(at, CodeContradiction,
					"mcp %q is behind Tego's relay and its program %s runs env with the word %s: compile cannot tell which program env starts, so it cannot show that it stays off the places the run writes",
					server, program, w).
					fix("write the #! line as #!/usr/bin/env NAME or #!/usr/bin/env -S NAME ..., or name the interpreter by its path")
			}
			return ""
		}
		if v, ok := strings.CutPrefix(w, "PATH="); ok {
			searched = v
		} else if !strings.Contains(w, "=") {
			name = w
			break
		}
	}
	if name == "" {
		return ""
	}
	if strings.Contains(name, "/") {
		name = k.fromStart(name)
		if k.refuseWritableLoad(at, server, program, "program env starts", name, places) {
			return ""
		}
		return name
	}
	for _, dir := range strings.Split(searched, ":") {
		// execvp's rule, as searchPath reads it: an empty or relative entry lies under the start folder.
		dir = k.fromStart(dir)
		if r, ok := k.reachesWritable(dir, places); ok {
			if r.unplaced {
				k.refuseWritableLoad(at, server, program, "PATH folder", dir, places)
				return ""
			}
			how := "lies in"
			if r.name != "" {
				how = "is reached through " + r.name + ", in"
			}
			k.ds.errorf(at, CodeContradiction,
				"mcp %q is behind Tego's relay and its program %s runs env, which searches PATH for %s, and the folder %s it searches %s %s%s (%s): a process of the run can put a %s there, so the server would run code the run wrote",
				server, program, name, dir, how, r.w.declared, resolvedNote(r.w.declared, r.w.resolved), r.w.what, name).
				fix("name the interpreter by its path in the #! line, or put the folders the run writes after the one that holds %s on PATH", name)
			return ""
		}
		cand := strings.TrimSuffix(dir, "/") + "/" + name
		if fi, err := os.Stat(cand); err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0 {
			if k.refuseWritableLoad(at, server, program, "program env starts", cand, places) {
				return ""
			}
			return cand
		}
	}
	return ""
}

// refuseWritableCode refuses the program or script p, which leads to resolved in the writable place w.
func (k *compiler) refuseWritableCode(at Pos, server, p, resolved string, w writablePlace) {
	k.ds.errorf(at, CodeContradiction,
		"mcp %q is behind Tego's relay and its command runs %s%s, which lies in %s%s (%s): a process of the run can change that file, so the server would run code the run wrote",
		server, p, resolvedNote(p, resolved), w.declared, resolvedNote(w.declared, w.resolved), w.what).
		fix("install the server outside every fs.write and fs.ask entry and env.set's TMPDIR, or narrow %s", w.declared)
}

// enclosingPlace is the first of places at or above p.
func enclosingPlace(places []writablePlace, p string) (writablePlace, bool) {
	for _, w := range places {
		if w.resolved != "" && isAncestorOrSelf(w.resolved, p) {
			return w, true
		}
	}
	return writablePlace{}, false
}

// writablePlace is a folder a process of the run can write, as relayServerWritable names it.
type writablePlace struct{ declared, resolved, what string }

// runWritable are the folders a process of the run can write: its write and ask entries and env.set's TMPDIR.
func (k *compiler) runWritable() []writablePlace {
	var out []writablePlace
	for _, r := range k.rt.FS {
		if r.Kind == FSWrite && !r.StdDevice {
			out = append(out, writablePlace{r.Path, r.Resolved, "fs.write"})
		}
	}
	for _, r := range k.rt.FSAsk {
		out = append(out, writablePlace{r.Path, r.Resolved, "fs.ask"})
	}
	if t := k.rt.Set["TMPDIR"]; t != "" {
		if !filepath.IsAbs(t) && k.o.cwd != "" {
			t = filepath.Join(k.o.cwd, t)
		}
		if filepath.IsAbs(t) {
			out = append(out, writablePlace{t, k.resolve(t), "env.set TMPDIR"})
		}
	}
	return out
}

// MCPServerProgram is the program the exec rules resolved for a relayed server's command[0] (its path as the PATH
// search or the command found it, links not followed), "" when none did. The relay pins the file it leads to when
// the run starts (mcprelay.PinProgram).
func (rt *RuleTable) MCPServerProgram(server string) string {
	for _, r := range rt.Exec {
		if r.Path != "" && slices.Contains(strings.Split(r.Source, ","), ExecSourceMCP+":"+server) {
			return r.Path
		}
	}
	return ""
}

// RelayProgramCheck makes compile's checks of a relayed server's command (relayServerWritable) again when the run
// starts, with program the file the launcher just pinned for it: where the program lies, what the kernel looks up by
// name to run it, and the scripts the command names. The error is the first refusal. So a file, a link or a #! line
// changed between compile and the run's start is refused as compile would have.
func (rt *RuleTable) RelayProgramCheck(server, program string) error {
	i := slices.IndexFunc(rt.Contract.MCP, func(s MCPServer) bool { return s.Name == server && s.Relayed() && len(s.Command) > 0 })
	if i < 0 {
		return fmt.Errorf("mcp %q is no relayed stdio server of the contract", server)
	}
	k := &compiler{c: rt.Contract, rt: rt, o: compileOptions{cwd: rt.Cwd}, acc: outsideCompile}
	k.relayedCommandWritable(Pos{}, server, program, rt.Contract.MCP[i].Command, k.runWritable())
	for _, d := range k.ds.list {
		if d.IsError() {
			return errors.New(d.Message)
		}
	}
	if len(k.probeErrs) > 0 {
		return k.probeErrs[0]
	}
	return nil
}

// scriptArgs are the words of a server's command after its program that name a script, as absolute paths: the first
// operand of an interpreter (commandKind) when no option comes before it, whatever it is; a word ending in a
// script extension, there or not; an existing regular file that starts with #!. The value of an option word written
// with "=" (--require=./hook.js) is read by the last two rules; an option's value in a word of its own is a word like
// any other. A relative word is read from the run's start folder, where the relay starts the server (ADR 0126,
// amendment 2026-12-21 (6)), and is joined, not cleaned, so a ".." is walked as the kernel walks it. Other files (a
// database, a configuration) are data the server may well write. A URL names no local file (wordPaths), except where
// an interpreter may still take it for its script: a file right after an option may be that option's value, so it does
// not end the wait for the script.
func (k *compiler) scriptArgs(command []string) []string {
	_, interpreter := commandKind(path.Base(command[0]))
	// awaiting is the kind of an interpreter a word has named and whose script no later word has, "" when none is.
	awaiting := opensAsPath(command[0])
	var out []string
	for i, a := range command[1:] {
		p, operand, option := a, interpreter && i == 0, strings.HasPrefix(a, "-")
		if option {
			// An option is no operand; what follows its "=", if anything, may still name a file.
			_, p, _ = strings.Cut(a, "=")
			operand = false
		}
		named := false
		for _, p := range wordPaths(p, awaiting != "" && !option) {
			if p = k.fromStart(p); !filepath.IsAbs(p) {
				continue
			}
			if !operand && !slices.Contains(scriptExt, filepath.Ext(p)) {
				if mode, err := k.look(p, true); err != nil || mode != unix.S_IFREG {
					continue
				}
				if _, _, ok, err := ReadShebangLine(p); err != nil || !ok {
					continue
				}
			}
			out, named = append(out, p), true
		}
		switch kind := opensAsPath(a); {
		case kind != "":
			awaiting = kind
		case named && !option && !strings.HasPrefix(command[i], "-"), takesProgram(awaiting, a): // command[i] is the word before a
			awaiting = ""
		}
	}
	return out
}

// opensAsPath is the kind of the interpreter word names when it opens its script's word as a path even where the word
// looks like a URL, "" for any other word. deno is not one: it fetches a URL.
func opensAsPath(word string) string {
	if kind, operand := commandKind(path.Base(word)); operand || kind == "bun" {
		return kind
	}
	return ""
}

// takesProgram reports whether an interpreter of kind takes its program from option and the word after it, so that no
// later word is a script of its own.
func takesProgram(kind, option string) bool {
	switch kind {
	case "python":
		return option == "-m" || option == "-c"
	case "shell":
		return option == "-c"
	case "node":
		return option == "-e" || option == "-p"
	}
	return false
}

// urlWord is a word that starts as a URL does.
var urlWord = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.-]*)://`)

// wordPaths are what p, a word of a command or an option's value, may name as a local file. A URL names none, but a
// file: URL names its path. Where p can be the script an interpreter opens, it is read as a path whatever it looks
// like: the interpreter looks it up from the start folder, where the run may have made a folder of that name.
func wordPaths(p string, script bool) []string {
	m := urlWord.FindStringSubmatch(p)
	switch {
	case p == "":
		return nil
	case m == nil:
		return []string{p}
	}
	var out []string
	if script {
		out = append(out, p)
	}
	if strings.EqualFold(m[1], "file") {
		if u, err := url.Parse(p); err == nil && (u.Host == "" || strings.EqualFold(u.Host, "localhost")) && u.Path != "" {
			out = append(out, u.Path)
		} else {
			out = append(out, p[len(m[0]):])
		}
	}
	return out
}

// mcpToolNameRE is a tool name the rules can name: MCP's own name rule widened by ':' and '/', which real servers use.
var mcpToolNameRE = regexp.MustCompile(`^[A-Za-z0-9_.:/-]{1,128}$`)

// MCPToolNameOK reports whether name is a tool name a rule can name (^[A-Za-z0-9_.:/-]{1,128}$).
func MCPToolNameOK(name string) bool { return mcpToolNameRE.MatchString(name) }

// validateMCPTools checks every mcp[].tools: names by the tool rule, no name in two lists, and an ask list only where
// the contract has an ask: section, whose broker holds the call (ADR 0126 §1).
func validateMCPTools(ds *diags, c *Contract) {
	for i, s := range c.MCP {
		if s.Tools == nil {
			continue
		}
		key := "mcp." + strconv.Itoa(i) + ".tools"
		in := map[string]string{}
		for _, l := range []struct {
			name string
			list []string
		}{{"allow", s.Tools.Allow}, {"deny", s.Tools.Deny}, {"ask", s.Tools.Ask}} {
			for j, t := range l.list {
				at := c.origins[key+"."+l.name+"."+strconv.Itoa(j)]
				if !mcpToolNameRE.MatchString(t) {
					ds.errorf(at, CodeSchema, "mcp %q tools.%s %q is not a tool name (^[A-Za-z0-9_.:/-]{1,128}$)", s.Name, l.name, t)
					continue
				}
				if other, dup := in[t]; dup {
					ds.errorf(at, CodeSchema, "mcp %q tool %q is in tools.%s and tools.%s", s.Name, t, other, l.name).
						fix("keep %q in one list", t)
					continue
				}
				in[t] = l.name
			}
		}
		if len(s.Tools.Ask) > 0 && c.Ask.Kind == 0 {
			ds.errorf(c.origins[key+".ask"], CodeSchema, "mcp %q tools.ask needs the contract's ask: section, whose broker holds the call for a person", s.Name).
				fix("add ask: {timeout: 2m}")
		}
	}
}
