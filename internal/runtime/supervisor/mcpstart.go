// SPDX-License-Identifier: AGPL-3.0-only

//go:build amd64 || arm64

package supervisor

import (
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/attention-span-ai/tego/internal/fifo"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// mcpStart is a declared MCP server as its starts are recognised beyond the one mcpServerOf reads, the declared file
// with exactly the declared words (ADR 0126, amendment 2026-12-23): by the kind of its program, by the file its
// interpreter runs, by the package its runner fetches.
type mcpStart struct {
	mcpServer
	file  string // the file name of the declared program
	kind  string // that name's kind (agent.CommandKind)
	words commandWords
	// scripts are the files the declared command's interpreter runs, found at launch.
	scripts []scriptFile
	// program is the declared program where it can itself be a script; its #! line is read when an exec reaches it.
	program *scriptFile
	// serving are the words of the declared command that may say what a program of the agent's own does as this server
	// (`tool mcp`): without them, such a program is not the server. nil where the program is there for the server alone,
	// or the declared command has no word.
	serving *servingWords
}

// servingWords tell the starts of a server from the other work of its program.
type servingWords struct {
	// alone are the words that each mark a start by themselves, wherever they stand.
	alone []string
	// run is the declared one of runWords, and runs what the words after it name (ranNames): a start has run and,
	// after it, one of runs. Both are empty where the command has no such word.
	run  string
	runs []string
	// option says the first declared argument is no plain word, so a start may have it in any place.
	option bool
}

// scriptFile is a script by its path and the identity it had at launch.
type scriptFile struct {
	path string
	id   fileID
	held bool // id was read
}

// mcpNamedCache bounds the memory of names and of named starts, first in, first out.
const mcpNamedCache = 1024

// mcpStartMemory is what the loop keeps between execs to recognise and to name a server's start.
type mcpStartMemory struct {
	mu sync.Mutex
	// reads holds readsWords by program name, so an exec of an unrelated program costs one look.
	reads *fifo.Map[string, bool]
	// named holds the processes whose exec was named a server's start (mcpLine).
	named *fifo.Map[int, namedStart]
}

// namedStart is a process whose exec was named a server's start: exe is the program it ran before that exec, so a
// process that still runs it never became the server.
type namedStart struct {
	start uint64
	exe   fileID
}

// transportWords are the first words of a server's command that pick how it talks, not what it is.
var transportWords = []string{"stdio", "sse", "http", "streamable-http"}

// runWords are commands of a program that say only that it runs what follows (`poetry run pytest`, `bundle exec rspec`).
var runWords = []string{"run", "exec"}

// containerRunners start a server that lies in an image. One may be a #! script itself (a wrapper around the real
// program), and that script is not the server: `docker run` of another image is other work.
var containerRunners = map[string]bool{"docker": true, "podman": true, "nerdctl": true}

// resolveMCPStarts reads each declared server's command as readCommand reads an exec's, and finds its files. Like
// resolveExecEntries it runs once, before the agent does: a name the agent makes lead elsewhere later moves nothing.
func (l *Loop) resolveMCPStarts(c *compiled) {
	rt := c.pol.Rules
	if len(c.mcp) == 0 || rt.Contract == nil {
		return
	}
	for _, declared := range rt.Contract.MCP {
		for at, servers := range c.mcp {
			for _, sv := range servers {
				if sv.name != declared.Name {
					continue
				}
				file := path.Base(at)
				s := mcpStart{mcpServer: sv, file: file, kind: agent.CommandKind(file), words: readCommand(file, sv.args)}
				for _, w := range s.words.scripts {
					if s.scripts = l.declaredScripts(s.words.kind, fromFolder(rt.Cwd, w)); s.scripts[0].held {
						break
					}
				}
				if !readsWords(file) && !containerRunners[file] {
					p := l.scriptAt(at)
					s.program = &p
					if c.agentsOwn(at) {
						s.serving = servingWordsOf(sv.args)
					}
				}
				c.mcpStarts = append(c.mcpStarts, s)
			}
		}
	}
	c.mcpFileNames, c.mcpScripts, c.mcpScriptPaths = map[string]bool{}, map[fileID]bool{}, map[string]bool{}
	for i := range c.mcpStarts {
		s := &c.mcpStarts[i]
		c.mcpFileNames[s.file] = true
		files := s.scripts
		if s.program != nil {
			files = append(slices.Clone(files), *s.program)
		}
		for _, f := range files {
			c.mcpScriptPaths[path.Clean(f.path)] = true
			if f.held {
				c.mcpScripts[f.id] = true
			}
		}
	}
}

// fromFolder is word as a process in dir finds it, not cleaned.
func fromFolder(dir, word string) string {
	if filepath.IsAbs(word) || dir == "" {
		return word
	}
	return strings.TrimSuffix(dir, "/") + "/" + word
}

func (l *Loop) scriptAt(p string) scriptFile {
	id, err := l.k.StatID(p)
	return scriptFile{path: p, id: id, held: err == nil}
}

// declaredScripts are the file a script word names, and the one inside it when it is a folder; the word alone, not
// held, when there is none yet.
func (l *Loop) declaredScripts(kind, p string) []scriptFile {
	inside, beside := scriptNames(kind, p)
	f := l.scriptAt(p)
	if !f.held {
		for _, b := range beside {
			if bf := l.scriptAt(b); bf.held {
				return []scriptFile{bf}
			}
		}
		return []scriptFile{f}
	}
	out := []scriptFile{f}
	for _, in := range inside {
		if inf := l.scriptAt(in); inf.held {
			out = append(out, inf)
		}
	}
	return out
}

// scriptNames are the files an interpreter of kind runs for a script word that is a folder, and for one that names no file.
func scriptNames(kind, p string) (inside, beside []string) {
	switch kind {
	case "python":
		return []string{p + "/__main__.py"}, nil
	case "node", "bun":
		return []string{p + "/index.js"}, []string{p + ".js"}
	}
	return nil, nil
}

// agentsOwn reports whether the rules give the agent the program at p for more than starting servers.
func (c *compiled) agentsOwn(p string) bool {
	if c.execUnrestricted {
		return true
	}
	for i := range c.pol.Rules.Exec {
		e := &c.pol.Rules.Exec[i]
		if e.IsDir {
			if strings.HasPrefix(p, trimDir(cleanPath(e.Path))+"/") {
				return true
			}
			continue
		}
		if cleanPath(e.Path) != p {
			continue
		}
		for _, src := range strings.Split(e.Source, ",") {
			if !strings.HasPrefix(src, agent.ExecSourceMCP+":") {
				return true
			}
		}
	}
	return false
}

// plainWord reports whether a word is neither an option nor a path, an address or a setting.
func plainWord(w string) bool {
	return w != "" && !strings.HasPrefix(w, "-") && !strings.ContainsAny(w, "/.:=@")
}

// plainVerb is the first word of a server's arguments when it is a plain word that is not a transport's.
func plainVerb(args []string) string {
	if len(args) == 0 || !plainWord(args[0]) || slices.Contains(transportWords, args[0]) {
		return ""
	}
	return args[0]
}

// servingWordsOf reads a server's arguments for the words that may have its program serve: the first one, and where that
// is no plain word (`tool --config f mcp`) each plain word after it too, since any of them may be the program's command.
// One of runWords says nothing of the server by itself, so it counts with what it runs.
func servingWordsOf(args []string) *servingWords {
	if len(args) == 0 {
		return nil
	}
	s := &servingWords{option: !plainWord(args[0])}
	for i, w := range args {
		if s.run == "" && slices.Contains(runWords, w) {
			if runs := ranNames(args[i+1:]); len(runs) > 0 {
				s.run, s.runs = w, runs
				continue
			}
		}
		if i == 0 || s.option && plainWord(w) {
			s.alone = append(s.alone, w)
		}
		if !s.option {
			break
		}
	}
	return s
}

// ranNames are the names of what the words after one of runWords run, none where no word is that for certain: then the
// word was the program's own command (`tool run --port 80`, `tool run stdio`). The program is the first word. An option
// before it may take that word as its value, so then the next one counts as well. The plain words after the program
// count too, for a program that runs another one (`timeout 60 my-server`), and so does an interpreter's script, which
// can be started by itself.
func ranNames(args []string) []string {
	var names []string
	program, valued := false, false // the program was among the words; the option before may take this one
	for i, w := range args {
		if strings.HasPrefix(w, "-") {
			if program {
				break
			}
			valued = w != "--" && !strings.Contains(w, "=")
			continue
		}
		if strings.Contains(w, "=") {
			continue // `env X=1 my-server`
		}
		if program && !plainWord(w) {
			break
		}
		if slices.Contains(transportWords, w) || slices.Contains(runWords, w) {
			if !program {
				return nil
			}
			continue
		}
		names = append(names, ranName(w))
		for _, script := range readCommand(w, args[i+1:]).scripts {
			names = append(names, ranName(script))
		}
		program, valued = program || !valued, false
	}
	if !program {
		return nil
	}
	return names
}

// ranName is a word as the name of a program: without its folder, and without the environment `hatch run dev:tool` puts
// before it.
func ranName(w string) string {
	w = path.Base(w)
	return w[strings.LastIndexByte(w, ':')+1:]
}

// mark reports whether args have the words of a start of the server. A vector not read whole (cut) also has them where
// the part read leaves them open: an option may stand in any place, and what `run` runs comes after it.
func (s *servingWords) mark(args []string, cut bool) bool {
	if cut && s.option || saysOneOf(args, s.alone) {
		return true
	}
	at := slices.Index(args, s.run)
	if len(s.runs) == 0 || at < 0 {
		return false
	}
	// One word may hold a whole command: `bundle exec "my-server --port 1"`.
	return cut || slices.ContainsFunc(strings.Fields(strings.Join(args[at+1:], " ")), func(w string) bool {
		w = ranName(w)
		kind := agent.CommandKind(w)
		return slices.ContainsFunc(s.runs, func(name string) bool { return name == w || kind != "" && agent.CommandKind(name) == kind })
	})
}

// saysOneOf reports whether args hold one of words, an option with any value joined to it.
func saysOneOf(args, words []string) bool {
	word := func(w string) string {
		if strings.HasPrefix(w, "-") {
			w, _, _ = strings.Cut(w, "=")
		}
		return w
	}
	return slices.ContainsFunc(args, func(a string) bool {
		return slices.ContainsFunc(words, func(w string) bool { return word(a) == word(w) })
	})
}

// mcpExec is an exec as the recogniser reads it.
type mcpExec struct {
	n     *notif
	names []string // the file names of its program: the line's, and the walked image's where that is another
	kind  string
	img   execImage
	words commandWords
	args  []string
	cut   bool // the vector was not read whole
	// files are the script the exec's interpreter runs, once looked says they were looked up; none when no word names one.
	files  []fileID
	looked bool
}

// mayStartServer reports whether an exec of this program can be a start of a declared server in any form, on its file
// name and identity alone.
func (l *Loop) mayStartServer(c *compiled, name string, img execImage) bool {
	if len(c.mcpStarts) == 0 {
		return false
	}
	if img.here && c.mcpScripts[img.id] || c.mcpScriptPaths[name] {
		return true
	}
	for _, n := range programNames(name, img) {
		if c.mcpFileNames[n] || l.readsWords(n) {
			return true
		}
	}
	return false
}

// readsWords is readsWords from the loop's memory.
func (l *Loop) readsWords(name string) bool {
	m := &l.mcpMemory
	m.mu.Lock()
	defer m.mu.Unlock()
	reads, ok := m.reads.Get(name)
	if !ok {
		if m.reads == nil {
			m.reads = fifo.New[string, bool](mcpNamedCache)
		}
		reads = readsWords(name)
		m.reads.Put(name, reads)
	}
	return reads
}

// programNames are the file names an exec's program goes by.
func programNames(name string, img execImage) []string {
	names := []string{path.Base(name)}
	// npx is a link to npx-cli.js.
	if link := strings.TrimSuffix(path.Base(strings.TrimSuffix(img.link, deletedSuffix)), "-cli.js"); link != names[0] {
		names = append(names, link)
	}
	return names
}

// readMCPExec reads an exec's words by the first of its names that has a reading.
func (l *Loop) readMCPExec(n *notif, name string, img execImage, argv []string, cut bool) *mcpExec {
	x := &mcpExec{n: n, names: programNames(name, img), img: img, cut: cut}
	argv0 := ""
	if len(argv) > 0 {
		argv0, x.args = path.Base(argv[0]), argv[1:]
	}
	for _, name := range x.names {
		if !l.readsWords(name) {
			continue
		}
		x.kind = agent.CommandKind(name)
		if x.kind == "multicall" && agent.CommandKind(argv0) != "multicall" {
			name = argv0 // busybox run by the name of one of its programs
		}
		x.words = readCommand(name, x.args)
		break
	}
	return x
}

// sameProgram reports form 2's program: another file of the declared program's kind, or of its file name where it is
// of none.
func (x *mcpExec) sameProgram(s *mcpStart) bool {
	if s.kind != "" {
		return x.kind == s.kind
	}
	return slices.Contains(x.names, s.file)
}

// scriptFiles are the identities of the file the exec's interpreter runs: the first script word that names one, looked up
// as the process that starts it does, from its own folder.
func (l *Loop) scriptFiles(x *mcpExec) []fileID {
	if x.looked {
		return x.files
	}
	x.looked = true
	look := func(p string) (execImage, bool) {
		img, err := l.k.ExecImage(pathQuery{tid: x.n.pid, dirfd: atFDCWD, path: p, joined: p}.as(agent.LookupFollow))
		return img, err == nil
	}
	for _, w := range x.words.scripts {
		if w == "" || w == "-" {
			continue
		}
		inside, beside := scriptNames(x.words.kind, w)
		if img, ok := look(w); ok {
			x.files = append(x.files, img.id)
			if !img.regular {
				for _, p := range inside {
					if in, ok := look(p); ok {
						x.files = append(x.files, in.id)
					}
				}
			}
			break
		}
		for _, p := range beside {
			if img, ok := look(p); ok {
				x.files = append(x.files, img.id)
			}
		}
		if len(x.files) > 0 {
			break
		}
	}
	return x.files
}

// is reports whether the script f is one of files: by the identity it had at launch, or has now that a person replaced
// it, since an interpreter opens its script by name.
func (l *Loop) is(f scriptFile, files []fileID) bool {
	if len(files) == 0 {
		return false
	}
	if f.held && slices.Contains(files, f.id) {
		return true
	}
	now, err := l.k.StatID(f.path)
	return err == nil && slices.Contains(files, now)
}

func (l *Loop) isAny(fs []scriptFile, files []fileID) bool {
	return slices.ContainsFunc(fs, func(f scriptFile) bool { return l.is(f, files) })
}

// runsScript reports form 3: the exec's interpreter runs the server's script or its #! program, or the exec's image
// is that file itself.
func (l *Loop) runsScript(x *mcpExec, s *mcpStart) bool {
	image := []fileID{x.img.id}
	files := l.scriptFiles(x)
	if l.isAny(s.scripts, files) || l.isAny(s.scripts, image) {
		return true
	}
	// The relay runs the program found at launch, so another file at its name since is not the server.
	if s.program == nil || !s.program.held {
		return false
	}
	if s.serving != nil && !s.serving.mark(x.args, x.cut) {
		return false
	}
	return slices.Contains(files, s.program.id) || x.img.id == s.program.id && l.isShebang(x)
}

// isShebang reports whether the exec's image is a #! script.
func (l *Loop) isShebang(x *mcpExec) bool {
	head := x.img.head
	if head == nil {
		img, err := l.k.ExecImage(pathQuery{tid: x.n.pid, dirfd: atFDCWD, path: x.img.link, joined: x.img.link, head: true}.as(agent.LookupFollow))
		if err != nil || img.id != x.img.id {
			return false
		}
		head = img.head
	}
	_, _, _, ok := parseShebang(head)
	return ok
}

// startsOf are the relayed servers an exec is a start of by forms 2 to 4 of the amendment (another program with the
// declared words, the server's script, its package), in the contract's order: the first form that has one. A vector
// not read whole is a start of every server the part read could be, since the kernel's copy may hold what this read did
// not.
func (l *Loop) startsOf(c *compiled, x *mcpExec) []string {
	words := func(s *mcpStart) bool {
		return x.sameProgram(s) && (equalArgs(s.args, x.args) || x.cut && argsBegin(s.args, append([]string{""}, x.args...)))
	}
	if !x.cut && slices.ContainsFunc(c.mcpStarts, func(s mcpStart) bool { return !s.relayed && words(&s) }) &&
		!slices.ContainsFunc(c.mcpStarts, func(s mcpStart) bool { return s.relayed && words(&s) }) {
		return nil // another server's own words, one no relay carries, though it may run the same script
	}
	for _, form := range []func(*mcpStart) bool{
		words,
		func(s *mcpStart) bool { return l.runsScript(x, s) },
		func(s *mcpStart) bool { return x.words.samePackage(s.words) },
		func(s *mcpStart) bool { return x.cut && l.cutStart(x, s) },
	} {
		var names []string
		for i := range c.mcpStarts {
			if s := &c.mcpStarts[i]; s.relayed && form(s) {
				names = append(names, s.name)
			}
		}
		if len(names) > 0 {
			return names
		}
	}
	return nil
}

// cutStart reports whether an exec whose vector was not read whole could run the server's script or package: its script
// word is missing or names no file, or its package word begins the declared one.
func (l *Loop) cutStart(x *mcpExec, s *mcpStart) bool {
	if len(s.scripts) > 0 && (x.words.open || len(x.words.scripts) > 0 && len(l.scriptFiles(x)) == 0) {
		return true
	}
	return slices.ContainsFunc(x.words.packages, func(p string) bool {
		return slices.ContainsFunc(s.words.packages, func(d string) bool { return strings.HasPrefix(d, p) })
	})
}

// mcpLine names the declared server whose start an allowed exec is, for the record's mcp line, "" for none. The exact
// command is named whatever else is known of it. The other spellings of a server's program and script (forms 2 and 3)
// are named only for a server no relay carries, since a relay lets those through for a server's own processes alone,
// and only where they are one server's start for certain: the script the same file, one server left, no question for
// help, and not a process of a start already named (a wrapper that execs the real interpreter, a server's worker).
// Asked before the exec is answered: it reads the process.
func (l *Loop) mcpLine(c *compiled, n *notif, name string, img execImage, argv []string, truncated bool, gate mcpGate) string {
	if len(c.mcp) == 0 || gate.own {
		return ""
	}
	if server := c.mcpServerOf(name, img, argv); server != "" {
		l.nameStart(n)
		return server
	}
	if truncated || len(argv) == 0 || !l.mayStartServer(c, name, img) {
		return ""
	}
	x := l.readMCPExec(n, name, img, argv, false)
	if slices.ContainsFunc(x.args, func(a string) bool { return a == "--help" || a == "-h" || a == "--version" || a == "-V" }) {
		return ""
	}
	var found []*mcpStart
	exact := false
	for i := range c.mcpStarts {
		s := &c.mcpStarts[i]
		if s.relayed && l.mcpRelayed != nil {
			continue
		}
		// Another file of a name of no kind (npx) may be any program, so its words start nothing for certain.
		words := s.kind != "" && x.sameProgram(s) && equalArgs(s.args, x.args) && (len(s.scripts) == 0 || l.isAny(s.scripts, l.scriptFiles(x)))
		if words && !exact {
			found, exact = nil, true
		}
		if words || !exact && l.runsScript(x, s) && startsAsDeclared(x, s) {
			found = append(found, s)
		}
	}
	if len(found) > 1 {
		found = slices.DeleteFunc(found, func(s *mcpStart) bool { return !slices.Equal(s.words.rest, x.words.rest) })
	}
	if len(found) != 1 || l.inNamedStart(n) {
		return ""
	}
	l.nameStart(n)
	return found[0].name
}

// startsAsDeclared reports that an exec of the server's script says the word that has it serve (`manage.py runmcp`).
func startsAsDeclared(x *mcpExec, s *mcpStart) bool {
	verb := plainVerb(s.words.rest)
	return verb == "" || slices.Contains(x.args, verb)
}

// nameStart remembers that n's exec was named a server's start.
func (l *Loop) nameStart(n *notif) {
	pid, err := l.k.Tgid(n.pid)
	if err != nil {
		return
	}
	_, start, err := l.k.ProcStat(pid)
	exe, eerr := l.k.StatID(procExe(pid))
	if err != nil || eerr != nil || !l.valid(n) {
		return
	}
	m := &l.mcpMemory
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.named == nil {
		m.named = fifo.New[int, namedStart](mcpNamedCache)
	}
	m.named.Put(pid, namedStart{start: start, exe: exe})
}

// inNamedStart reports whether n's process, or one above it, became a server already named.
func (l *Loop) inNamedStart(n *notif) bool {
	pid, err := l.k.Tgid(n.pid)
	if err != nil {
		return false
	}
	for range lineageDepth {
		ppid, start, err := l.k.ProcStat(pid)
		if err != nil {
			return false
		}
		l.mcpMemory.mu.Lock()
		e, ok := l.mcpMemory.named.Get(pid)
		l.mcpMemory.mu.Unlock()
		if ok && e.start == start {
			if exe, err := l.k.StatID(procExe(pid)); err == nil && exe != e.exe {
				return true
			}
		}
		if ppid <= 1 {
			return false
		}
		pid = ppid
	}
	return false
}

func procExe(pid int) string { return "/proc/" + strconv.Itoa(pid) + "/exe" }
