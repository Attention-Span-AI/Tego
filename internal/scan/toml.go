// SPDX-License-Identifier: AGPL-3.0-only

package scan

import (
	"bufio"
	"context"
	"crypto/sha256"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

// tomlStream accepts ordinary tables, dotted/quoted keys, single-line strings,
// arrays and inline tables. Multiline strings and array tables are explicitly
// unsupported, including in ignored subtrees; a prefix is never salvaged.
type tomlStream struct{ manifestStream }

func (s *tomlStream) whitespace(lines bool) error {
	for {
		b, e := s.peek()
		if e == io.EOF {
			return nil
		}
		if e != nil {
			return e
		}
		if b == '#' {
			for {
				b, e = s.peek()
				if e == io.EOF {
					return nil
				}
				if e != nil {
					return e
				}
				if b == '\n' {
					break
				}
				if e = s.commentRune(); e != nil {
					return e
				}
			}
			if !lines {
				return nil
			}
			continue
		}
		if b == ' ' || b == '\t' || b == '\r' || lines && b == '\n' {
			if _, e = s.byte(); e != nil {
				return e
			}
			continue
		}
		return nil
	}
}

// Comments are discarded, but must still be valid UTF-8 text.
func (s *tomlStream) commentRune() error {
	b, e := s.byte()
	if e != nil {
		return e
	}
	if b < 0x20 && b != '\t' && b != '\r' {
		return errSyntax
	}
	if b < utf8.RuneSelf {
		return nil
	}
	var raw [utf8.UTFMax]byte
	raw[0] = b
	n := 1
	for !utf8.FullRune(raw[:n]) && n < len(raw) {
		raw[n], e = s.byte()
		if e != nil {
			return errSyntax
		}
		n++
	}
	r, size := utf8.DecodeRune(raw[:n])
	if r == utf8.RuneError && size == 1 {
		return errSyntax
	}
	return nil
}

// tomlString reads the bytes of one quoted TOML string and counts them against the 4096 byte limit.
type tomlString struct {
	s   *tomlStream
	n   int
	out strings.Builder
}

// next reads one byte of the string; the end of input inside a string is a syntax error.
func (t *tomlString) next() (byte, error) {
	b, e := t.s.byte()
	if e != nil {
		return 0, errSyntax
	}
	t.n++
	return b, nil
}

// string reads a basic ("...") or literal ('...') single-line string. The text is kept only when keep is set.
func (s *tomlStream) string(keep bool) (string, error) {
	q, e := s.byte()
	if e != nil {
		return "", e
	}
	if q != '"' && q != '\'' {
		return "", errSyntax
	}
	t := &tomlString{s: s}
	for {
		b, e := t.next()
		if e != nil {
			return "", e
		}
		if t.n > 4096 {
			return "", errLimit
		}
		if b == q {
			return t.out.String(), nil
		}
		if b < 0x20 || b == 0x7f {
			return "", errUnsupported
		}
		if b == '\\' && q == '"' {
			var written bool
			if b, written, e = t.escape(keep); e != nil {
				return "", e
			}
			if written {
				continue
			}
		}
		if b >= 0x80 {
			raw, e := t.multibyte(b)
			if e != nil {
				return "", e
			}
			if keep {
				t.out.Write(raw)
			}
		} else if keep {
			t.out.WriteByte(b)
		}
	}
}

// escape reads the character after a backslash in a basic string. It returns the byte the escape stands for, or,
// for \u and \U, writes the code point itself and says so.
func (t *tomlString) escape(keep bool) (byte, bool, error) {
	b, e := t.next()
	if e != nil {
		return 0, false, e
	}
	switch b {
	case 'b':
		return '\b', false, nil
	case 't':
		return '\t', false, nil
	case 'n':
		return '\n', false, nil
	case 'f':
		return '\f', false, nil
	case 'r':
		return '\r', false, nil
	case '"', '\\':
		return b, false, nil
	case 'u', 'U':
		width := 4
		if b == 'U' {
			width = 8
		}
		var v uint32
		for range width {
			c, e := t.next()
			if e != nil {
				return 0, false, e
			}
			v <<= 4
			switch {
			case c >= '0' && c <= '9':
				v += uint32(c - '0')
			case c >= 'a' && c <= 'f':
				v += uint32(c - 'a' + 10)
			case c >= 'A' && c <= 'F':
				v += uint32(c - 'A' + 10)
			default:
				return 0, false, errSyntax
			}
		}
		if v > utf8.MaxRune || v >= 0xd800 && v <= 0xdfff {
			return 0, false, errSyntax
		}
		if keep {
			t.out.WriteRune(rune(v))
		}
		return 0, true, nil
	}
	return 0, false, errSyntax
}

// multibyte reads the rest of a UTF-8 sequence that starts with first and returns its bytes.
func (t *tomlString) multibyte(first byte) ([]byte, error) {
	var raw [4]byte
	raw[0] = first
	i := 1
	for !utf8.FullRune(raw[:i]) && i < 4 {
		var e error
		if raw[i], e = t.next(); e != nil {
			return nil, e
		}
		i++
	}
	r, k := utf8.DecodeRune(raw[:i])
	if r == utf8.RuneError && k == 1 {
		return nil, errSyntax
	}
	return raw[:i], nil
}

// key reads a possibly dotted key: bare parts, or quoted ones, at most 32 parts and 4096 bytes in all.
func (s *tomlStream) key() ([]string, error) {
	keys := []string{}
	bytes := 0
	for {
		if e := s.token(); e != nil {
			return nil, e
		}
		if e := s.whitespace(false); e != nil {
			return nil, e
		}
		b, e := s.peek()
		if e != nil {
			return nil, e
		}
		var key string
		if b == '"' || b == '\'' {
			key, e = s.string(true)
		} else {
			key, e = s.bareKey()
		}
		if e != nil {
			return nil, e
		}
		bytes += len(key)
		if len(keys) > 0 {
			bytes++
		}
		if bytes > 4096 {
			return nil, errLimit
		}
		keys = append(keys, key)
		if len(keys) > 32 {
			return nil, errLimit
		}
		if e = s.whitespace(false); e != nil {
			return nil, e
		}
		b, e = s.peek()
		if e != nil {
			return nil, e
		}
		if b != '.' {
			return keys, nil
		}
		if _, e = s.byte(); e != nil {
			return nil, e
		}
	}
}

// bareKey reads letters, digits, '_' and '-'; it must not be empty.
func (s *tomlStream) bareKey() (string, error) {
	var out strings.Builder
	for {
		b, e := s.peek()
		if e == io.EOF {
			break
		}
		if e != nil {
			return "", e
		}
		if !alphaNum(b) && b != '_' && b != '-' {
			break
		}
		if _, e = s.byte(); e != nil {
			return "", e
		}
		out.WriteByte(b)
		if out.Len() > 4096 {
			return "", errLimit
		}
	}
	if out.Len() == 0 {
		return "", errSyntax
	}
	return out.String(), nil
}

// value reads one value. A string is returned when keep is set; an array or inline table returns its element count.
func (s *tomlStream) value(depth int, keep bool) (string, int, error) {
	if depth > 32 {
		return "", 0, errLimit
	}
	if e := s.token(); e != nil {
		return "", 0, e
	}
	if e := s.whitespace(false); e != nil {
		return "", 0, e
	}
	b, e := s.peek()
	if e != nil {
		return "", 0, e
	}
	switch b {
	case '"', '\'':
		v, e := s.string(keep)
		return v, 0, e
	case '[', '{':
		n, e := s.collection(depth, b, keep)
		return "", n, e
	}
	return "", 0, s.primitive()
}

// collection reads an array (open is '[') or an inline table (open is '{') and returns its element count. Elements
// are checked and dropped. An array that keeps its strings may hold strings only.
func (s *tomlStream) collection(depth int, open byte, keep bool) (int, error) {
	if _, e := s.byte(); e != nil {
		return 0, e
	}
	closer := byte(']')
	if open == '{' {
		closer = '}'
	}
	count := 0
	seen := map[[32]byte]bool{}
	for {
		if e := s.whitespace(open == '['); e != nil {
			return 0, e
		}
		c, e := s.peek()
		if e != nil {
			return 0, e
		}
		if c == closer {
			_, e = s.byte()
			return count, e
		}
		count++
		if count > 128 {
			return 0, errLimit
		}
		if open == '{' {
			if e = s.tableEntryKey(seen); e != nil {
				return 0, e
			}
		} else if keep && c != '"' && c != '\'' {
			return 0, errSyntax
		}
		if _, _, e = s.value(depth+1, false); e != nil {
			return 0, e
		}
		if e = s.whitespace(open == '['); e != nil {
			return 0, e
		}
		c, e = s.byte()
		if e != nil {
			return 0, e
		}
		if c == closer {
			return count, nil
		}
		if c != ',' {
			return 0, errSyntax
		}
		if open == '{' {
			// No trailing comma in an inline table.
			if e = s.whitespace(false); e != nil {
				return 0, e
			}
			c, e = s.peek()
			if e != nil || c == closer {
				return 0, errSyntax
			}
		}
	}
}

// tableEntryKey reads the key and '=' of an inline table entry and refuses a repeated key.
func (s *tomlStream) tableEntryKey(seen map[[32]byte]bool) error {
	k, e := s.key()
	if e != nil {
		return e
	}
	h := tomlPathHash(k)
	if seen[h] {
		return errSyntax
	}
	seen[h] = true
	if e = s.want('='); e != nil {
		return e
	}
	return s.whitespace(false)
}

// primitive reads a boolean or an integer and drops it. Unrecognised primitives refuse rather than guessing TOML
// syntax. Numbers are transient tokens; canonical spellings avoid accepting malformed forms.
func (s *tomlStream) primitive() error {
	var out strings.Builder
	for {
		b, e := s.peek()
		if e == io.EOF {
			break
		}
		if e != nil {
			return e
		}
		if strings.ContainsRune(" \t\r\n#,]}", rune(b)) {
			break
		}
		if _, e = s.byte(); e != nil {
			return e
		}
		out.WriteByte(b)
		if out.Len() > 4096 {
			return errLimit
		}
	}
	v := out.String()
	if v == "true" || v == "false" {
		return nil
	}
	if v == "" {
		return errSyntax
	}
	if i, e := strconv.ParseInt(v, 10, 64); e == nil && strconv.FormatInt(i, 10) == v {
		return nil
	}
	return errUnsupported
}

// tomlPathHash identifies a dotted key or table path by a digest, so no key text is kept to detect duplicates.
func tomlPathHash(parts []string) [32]byte {
	return sha256.Sum256([]byte(strings.Join(parts, "\x00")))
}

// parseMCPTOML reads the [mcp_servers.NAME] tables of a Codex config.toml: each server's command, url and number of
// args. Every other key is checked and dropped.
func parseMCPTOML(ctx context.Context, r io.Reader) ([]mcpServer, error) {
	p := &mcpTOMLParser{
		s:       tomlStream{manifestStream{ctx: ctx, r: bufio.NewReaderSize(io.LimitReader(r, manifestBytes+1), 4096)}},
		out:     []mcpServer{},
		indices: map[string]int{},
		tables:  map[[32]byte]bool{},
		seen:    map[[32]byte]bool{},
		parents: map[[32]byte]bool{},
	}
	s := &p.s
	for {
		if e := s.whitespace(true); e != nil {
			return nil, e
		}
		b, e := s.peek()
		if e == io.EOF {
			return p.out, nil
		}
		if e != nil {
			return nil, e
		}
		if b == '[' {
			e = p.tableHeader()
		} else {
			e = p.assignment()
		}
		if e != nil {
			return nil, e
		}
		if e = s.whitespace(false); e != nil {
			return nil, e
		}
		b, e = s.byte()
		if e == io.EOF {
			return p.out, nil
		}
		if e != nil {
			return nil, e
		}
		if b != '\n' {
			return nil, errUnsupported
		}
	}
}

// mcpTOMLParser reads a TOML file line by line. It keeps digests of the paths it has seen, to refuse a key defined
// twice or a key that is also a table, as TOML does.
type mcpTOMLParser struct {
	s            tomlStream
	out          []mcpServer
	indices      map[string]int // server name to its index in out
	tables       map[[32]byte]bool
	seen         map[[32]byte]bool // paths assigned a value
	parents      map[[32]byte]bool // paths that are a proper prefix of another
	section      []string
	sectionBytes int
}

// server returns the index of the named server, adding it on first use.
func (p *mcpTOMLParser) server(name string) (int, error) {
	if !serverName(name) {
		return 0, errUnsupported
	}
	if i, ok := p.indices[name]; ok {
		return i, nil
	}
	if len(p.out) >= 128 {
		return 0, errLimit
	}
	i := len(p.out)
	p.indices[name] = i
	p.out = append(p.out, mcpServer{Name: name, Transport: "unknown"})
	return i, nil
}

// prefixAssigned says a proper prefix of path was assigned a value, so path would sit inside a scalar.
func (p *mcpTOMLParser) prefixAssigned(path []string) bool {
	for n := 1; n < len(path); n++ {
		if p.seen[tomlPathHash(path[:n])] {
			return true
		}
	}
	return false
}

func (p *mcpTOMLParser) markParents(path []string) {
	for n := 1; n < len(path); n++ {
		p.parents[tomlPathHash(path[:n])] = true
	}
}

// tableHeader reads [a.b.c] and makes it the current section. Array tables ([[x]]) are unsupported.
func (p *mcpTOMLParser) tableHeader() error {
	s := &p.s
	if e := s.want('['); e != nil {
		return e
	}
	section, e := s.key()
	if e != nil {
		return e
	}
	p.section = section
	if e = s.want(']'); e != nil {
		return errUnsupported
	}
	p.sectionBytes = len(strings.Join(section, "\x00"))
	h := tomlPathHash(section)
	if p.tables[h] || p.seen[h] || p.prefixAssigned(section) {
		return errSyntax
	}
	p.tables[h] = true
	p.markParents(section)
	if len(section) >= 2 && section[0] == "mcp_servers" {
		if _, e = p.server(section[1]); e != nil {
			return e
		}
	}
	return nil
}

// assignment reads key = value in the current section. A value under mcp_servers.NAME is applied to that server.
func (p *mcpTOMLParser) assignment() error {
	s := &p.s
	key, e := s.key()
	if e != nil {
		return e
	}
	if e = s.want('='); e != nil {
		return e
	}
	if e = s.whitespace(false); e != nil {
		return e
	}
	keyBytes := len(strings.Join(key, "\x00"))
	if len(p.section) > 0 {
		keyBytes++
	}
	if p.sectionBytes+keyBytes > 4096 {
		return errLimit
	}
	full := append(append([]string{}, p.section...), key...)
	h := tomlPathHash(full)
	if p.seen[h] || p.tables[h] || p.parents[h] || p.prefixAssigned(full) {
		return errSyntax
	}
	p.seen[h] = true
	p.markParents(full)
	if full[0] == "mcp_servers" && len(full) < 3 {
		return errUnsupported
	}
	selected := len(full) == 3 && full[0] == "mcp_servers"
	idx, field := -1, ""
	if selected {
		if idx, e = p.server(full[1]); e != nil {
			return e
		}
		field = full[2]
	}
	b, e := s.peek()
	if e != nil {
		return e
	}
	keep := field == "command" || field == "args"
	if (field == "command" || field == "url") && b != '"' && b != '\'' || field == "args" && b != '[' {
		return errSyntax
	}
	v, n, e := s.value(0, keep)
	if e != nil {
		return e
	}
	if !selected {
		return nil
	}
	return p.setField(idx, field, v, n)
}

// setField applies a server's command, url or args. A server is a command or a URL, not both.
func (p *mcpTOMLParser) setField(idx int, field, v string, n int) error {
	server := &p.out[idx]
	switch field {
	case "command":
		if server.Transport == "http" {
			return errUnsupported
		}
		server.Program = mcpProgram(v)
		server.Transport = "stdio"
	case "url":
		if server.Transport == "stdio" {
			return errUnsupported
		}
		server.Transport = "http"
		server.Program = ""
	case "args":
		server.Arguments = n
	}
	return nil
}
