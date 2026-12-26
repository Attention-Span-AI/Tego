// SPDX-License-Identifier: AGPL-3.0-only

package scan

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/attention-span-ai/tego/internal/scan/catalog"
	"github.com/attention-span-ai/tego/internal/watch/sig"
)

type unitExec struct {
	words      int
	Program    string
	Arguments  int
	Specifiers bool
	Path       string
}
type unitDocument struct {
	Exec        []unitExec
	Reset       bool
	Trigger     string
	ServiceType *string
}

// parseExecStart implements a bounded subset of systemd's ExecStart word parser,
// without a shell or any expansion. At most one word is held transiently for
// catalog matching; values after secret-like flags are not materialized.
func parseExecStart(raw []byte) (unitExec, error) {
	return parseConfiguredCommand(raw, false)
}

// parseConfiguredCommand shares catalog matching and value dropping between unit
// and cron commands. Cron uses shell lexical rules without evaluating a shell.
func parseConfiguredCommand(raw []byte, cron bool) (unitExec, error) {
	if len(raw) > unitLineBytes {
		return unitExec{}, errLimit
	}
	if !utf8.Valid(raw) {
		return unitExec{}, errSyntax
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return unitExec{}, nil
	}
	p := &commandParser{raw: raw, cron: cron, prefixes: map[byte]int{}, bestRule: 1000}
	for {
		p.raw = bytes.TrimLeft(p.raw, " \t\r")
		if len(p.raw) == 0 || cron && p.raw[0] == '#' {
			break
		}
		if e := p.readWord(); e != nil {
			return unitExec{}, e
		}
	}
	if p.words == 0 || p.at && p.words < 2 {
		return unitExec{}, errSyntax
	}
	p.out.words = p.words
	p.out.Arguments = p.words - 1
	if p.at {
		p.out.Arguments--
	}
	return p.out, nil
}

// commandParser reads a command line one word at a time. Only the program word and, for a node program, the
// argument that may name a catalog wrapper are held; every other word is checked and dropped.
type commandParser struct {
	raw        []byte
	cron       bool
	out        unitExec
	prefixes   map[byte]int // systemd's leading characters on the program word, counted
	at         bool         // an '@' prefix: the second word is argv[0], not an argument
	words      int
	nodeRows   []catalog.Row // the catalog, once the program is node
	secretNext bool          // the previous word was a secret-like flag: drop its value
	bestRule   int           // index of the best wrapper row matched so far
}

// keepsWord says whether the value of the word being read is needed.
func (p *commandParser) keepsWord() bool {
	return p.words == 1 || len(p.nodeRows) > 0 && !p.secretNext && !(p.at && p.words == 2)
}

// readWord reads the next word and applies it: the first one names the program, later ones may name a wrapper.
func (p *commandParser) readWord() error {
	p.words++
	maxWords := unitArgumentLimit + 1
	if p.at {
		maxWords++
	}
	if p.words > maxWords {
		return errLimit
	}
	word, specifiers, e := p.scanWord(p.keepsWord())
	if e != nil {
		return e
	}
	if p.words == 1 {
		return p.firstWord(word)
	}
	if len(p.nodeRows) > 0 && !(p.at && p.words == 2) {
		return p.wrapperArgument(word, specifiers)
	}
	return nil
}

// scanWord consumes one word with systemd's (or the shell's) quoting and escapes. The text is returned only when keep
// is set. The second result says the word has a '%' specifier.
func (p *commandParser) scanWord(keep bool) (string, bool, error) {
	quote := byte(0)
	var word strings.Builder
	dollar, specifiers := false, false
	for len(p.raw) > 0 {
		b := p.raw[0]
		p.raw = p.raw[1:]
		if quote != 0 && b == quote {
			quote = 0
			continue
		}
		if quote == 0 && (b == '\'' || b == '"') {
			// config_parse_exec uses EXTRACT_UNQUOTE, including midword quotes.
			quote = b
			continue
		}
		if quote == 0 && (b == ' ' || b == '\t' || b == '\r') {
			break
		}
		if p.cron && (quote != '\'' && (b == '$' || b == '`') || quote == 0 && strings.ContainsRune(";&|<>(){}~*?[", rune(b))) {
			return "", false, errUnresolved
		}
		if b < 0x20 || b == 0x7f || !p.cron && quote == 0 && b == ';' {
			return "", false, errUnsupported
		}
		r := rune(b)
		if b >= utf8.RuneSelf {
			var rawRune [utf8.UTFMax]byte
			rawRune[0] = b
			n := copy(rawRune[1:], p.raw)
			var size int
			r, size = utf8.DecodeRune(rawRune[:n+1])
			p.raw = p.raw[size-1:]
		}
		if b == '\\' && (!p.cron || quote != '\'') {
			if len(p.raw) == 0 {
				return "", false, errSyntax
			}
			if p.cron {
				p.cronEscape(quote, keep, &word)
				continue
			}
			var e error
			if r, e = p.systemdEscape(); e != nil {
				return "", false, e
			}
		}
		if !p.cron && r == '%' {
			p.out.Specifiers = true
			specifiers = true
		}
		// Inspect expansions even in words whose values are discarded. Holding
		// the value is unnecessary, including after secret-like flags and @ argv0.
		if !p.cron && dollar && (r == '{' || r == '_' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') && (p.words == 1 || p.prefixes[':'] == 0) {
			return "", false, errUnresolved
		}
		if !p.cron && dollar && r == '$' {
			dollar = false
		} else {
			dollar = !p.cron && r == '$'
		}
		if keep {
			word.WriteRune(r)
		}
	}
	if quote != 0 {
		return "", false, errSyntax
	}
	return word.String(), specifiers, nil
}

// cronEscape reads the character after a backslash the way a shell does. In double quotes a backslash quotes only
// the four bytes $ ` " \ and is otherwise kept as it is.
func (p *commandParser) cronEscape(quote byte, keep bool, word *strings.Builder) {
	if quote == '"' && !strings.ContainsRune("$`\"\\", rune(p.raw[0])) {
		if keep {
			word.WriteByte('\\')
		}
		return
	}
	r, n := utf8.DecodeRune(p.raw)
	p.raw = p.raw[n:]
	if keep {
		word.WriteRune(r)
	}
}

// systemdEscape reads the character after a backslash as systemd's C-style escapes: \n, \x41, \u0041, \101.
func (p *commandParser) systemdEscape() (rune, error) {
	b := p.raw[0]
	p.raw = p.raw[1:]
	switch b {
	case 'a':
		return '\a', nil
	case 'b':
		return '\b', nil
	case 'f':
		return '\f', nil
	case 'n':
		return '\n', nil
	case 'r':
		return '\r', nil
	case 't':
		return '\t', nil
	case 'v':
		return '\v', nil
	case 's':
		return ' ', nil
	case '\\', '"', '\'', ';':
		return rune(b), nil
	case 'x', 'u', 'U':
		n := 2
		if b == 'u' {
			n = 4
		}
		if b == 'U' {
			n = 8
		}
		if len(p.raw) < n {
			return 0, errSyntax
		}
		v, e := strconv.ParseUint(string(p.raw[:n]), 16, 32)
		if e != nil || v == 0 || v > utf8.MaxRune || v >= 0xd800 && v <= 0xdfff {
			return 0, errSyntax
		}
		p.raw = p.raw[n:]
		return rune(v), nil
	}
	if b < '0' || b > '7' || len(p.raw) < 2 {
		return 0, errUnsupported
	}
	v, e := strconv.ParseUint(string(append([]byte{b}, p.raw[:2]...)), 8, 8)
	if e != nil || v == 0 {
		return 0, errSyntax
	}
	p.raw = p.raw[2:]
	return rune(v), nil
}

// firstWord applies the program word: strips systemd's prefix characters, refuses what cannot be resolved without a
// shell or a search path, and records the catalog program the word names.
func (p *commandParser) firstWord(v string) error {
	for !p.cron && len(v) > 0 && strings.ContainsRune("-@:+!|", rune(v[0])) {
		b := v[0]
		if b == '|' {
			return errUnresolved
		}
		p.prefixes[b]++
		if p.prefixes[b] > 1 && !(b == '!' && p.prefixes[b] == 2) {
			return errSyntax
		}
		if b == '@' {
			p.at = true
		}
		v = v[1:]
	}
	if p.prefixes['+'] > 0 && p.prefixes['!'] > 0 {
		return errSyntax
	}
	if !serverName(v) {
		return errSyntax
	}
	if strings.Contains(v, "%") {
		return errUnresolved
	}
	if p.cron && (strings.ContainsAny(v, "=*?[") || v == "!") {
		return errUnresolved
	}
	p.out.Program = mcpProgram(v)
	base := v
	if i := strings.LastIndexByte(base, '/'); i >= 0 {
		base = base[i+1:]
	}
	if base == "node" {
		p.nodeRows = catalog.Rows()
	}
	if p.cron {
		switch base {
		case "cd", "if", "for", "while", "until", "case", "exec", "command", "eval", ".", "source", "time", "then", "do", "select", "function", "ash", "csh", "tcsh", "ksh", "fish", "busybox", "ion", "nu", "xonsh", "pwsh", "powershell":
			return errUnresolved
		}
	}
	switch base {
	case "sh", "bash", "dash", "zsh", "env", "tego", "nohup", "timeout", "nice", "setsid", "stdbuf", "npx", "bunx", "uvx", "tmux", "screen":
		return errUnresolved
	}
	if p.out.Program == "" && strings.Contains(v, "/") && !strings.HasPrefix(v, "/") {
		return errUnsupported
	}
	return nil
}

// wrapperArgument looks at one argument of a node command. Catalog wrapper patterns have exactly one argument token.
// It is matched while scanning and only the winning id is kept, never a token sequence.
func (p *commandParser) wrapperArgument(token string, specifiers bool) error {
	if p.secretNext {
		if specifiers && p.out.Program == "" {
			return errUnresolved
		}
		p.secretNext = false
		return nil
	}
	p.secretNext = secretArgumentNext(token)
	if strings.HasPrefix(token, "-") {
		if specifiers && p.out.Program == "" {
			return errUnresolved
		}
		return nil
	}
	matched := false
	for n, row := range p.nodeRows {
		if len(row.Rule.Argv) == 2 && row.Rule.Match(sig.Facts{Exe: "node", Argv: []string{"node", token}}) {
			matched = true
			if n < p.bestRule {
				p.out.Program = row.ID
				p.bestRule = n
			}
		}
	}
	if specifiers && !matched && p.out.Program == "" {
		return errUnresolved
	}
	return nil
}

func secretArgumentNext(token string) bool {
	name, _, attached := strings.Cut(token, "=")
	if attached || !strings.HasPrefix(name, "-") {
		return false
	}
	name = strings.ToLower(name)
	for _, word := range []string{"token", "secret", "password", "passwd", "credential", "authorization", "header", "key"} {
		if strings.Contains(name, word) {
			return true
		}
	}
	return false
}

// parseUnit reads a systemd unit file for what the scan needs: ExecStart= lines, Type=, and a timer's Unit=. Every
// other line is checked for syntax and dropped.
func parseUnit(ctx context.Context, r io.Reader) (unitDocument, error) {
	p := &unitParser{out: unitDocument{Exec: []unitExec{}}}
	s := bufio.NewScanner(io.LimitReader(r, manifestBytes+1))
	s.Buffer(make([]byte, unitLineBytes), unitLineBytes+1)
	for s.Scan() {
		if e := ctx.Err(); e != nil {
			return unitDocument{}, e
		}
		if e := p.addLine(s.Bytes()); e != nil {
			return unitDocument{}, e
		}
	}
	if e := s.Err(); e != nil {
		return unitDocument{}, errSize
	}
	if len(p.logical) > 0 {
		if e := p.applyLine(); e != nil {
			return unitDocument{}, e
		}
		clear(p.logical)
	}
	return p.out, nil
}

// unitParser joins physical lines into logical ones (a trailing backslash continues the line) and applies each.
type unitParser struct {
	out                  unitDocument
	section              string
	total, lines, tokens int
	logical              []byte
}

// addLine checks one physical line against the limits and adds it to the logical line, which it applies when complete.
func (p *unitParser) addLine(line []byte) error {
	p.total += len(line) + 1
	line = bytes.TrimSuffix(line, []byte{'\r'})
	p.lines++
	if p.total > manifestBytes {
		return errSize
	}
	if p.lines+p.tokens > unitTokenLimit {
		return errLimit
	}
	for _, b := range line {
		if b < 0x20 && b != '\t' && b != '\r' {
			return errSyntax
		}
	}
	if !utf8.Valid(line) {
		return errSyntax
	}
	trim := bytes.TrimSpace(line)
	if len(trim) > 0 && (trim[0] == '#' || trim[0] == ';') {
		return nil
	}
	if len(p.logical)+len(line) > unitLineBytes {
		return errLimit
	}
	p.logical = append(p.logical, line...)
	backslashes := 0
	for i := len(line) - 1; i >= 0 && line[i] == '\\'; i-- {
		backslashes++
	}
	if backslashes%2 != 0 {
		// conf-parser.c replaces only the final unescaped backslash with space.
		p.logical[len(p.logical)-1] = ' '
		return nil
	}
	if e := p.applyLine(); e != nil {
		return e
	}
	// The input buffer and this one logical line are the only places argument
	// and Environment= bytes live; they never enter a returned structure.
	clear(p.logical)
	p.logical = p.logical[:0]
	return nil
}

// applyLine applies a section header or a Key=value line.
func (p *unitParser) applyLine() error {
	v := bytes.TrimSpace(p.logical)
	if len(v) == 0 {
		return nil
	}
	if v[0] == '[' {
		if v[len(v)-1] != ']' {
			return errSyntax
		}
		p.section = string(v[1 : len(v)-1])
		return nil
	}
	k, value, ok := bytes.Cut(v, []byte{'='})
	if !ok {
		return errSyntax
	}
	k = bytes.TrimSpace(k)
	value = bytes.TrimSpace(value)
	switch {
	case p.section == "Service" && bytes.Equal(k, []byte("ExecStart")):
		return p.execStart(value)
	case p.section == "Service" && bytes.Equal(k, []byte("Type")):
		return p.serviceType(string(value))
	case p.section == "Timer" && bytes.Equal(k, []byte("Unit")):
		if !configuredUnitName(string(value)) || !bytes.HasSuffix(value, []byte(".service")) {
			return errUnsupported
		}
		p.out.Trigger = string(value)
	}
	return nil
}

// execStart adds a command; an empty value clears the commands so far.
func (p *unitParser) execStart(value []byte) error {
	if len(value) == 0 {
		p.out.Exec = []unitExec{}
		p.out.Reset = true
		return nil
	}
	x, e := parseExecStart(value)
	if e != nil {
		return e
	}
	p.tokens += x.words
	if p.tokens+p.lines > unitTokenLimit {
		return errLimit
	}
	p.out.Exec = append(p.out.Exec, x)
	if len(p.out.Exec) > unitExecLimit {
		return errLimit
	}
	return nil
}

func (p *unitParser) serviceType(v string) error {
	switch v {
	case "", "simple", "exec", "forking", "oneshot", "dbus", "notify", "notify-reload", "idle":
		p.out.ServiceType = &v
		return nil
	}
	return errUnsupported
}
