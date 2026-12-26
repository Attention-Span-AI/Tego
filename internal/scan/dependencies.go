// SPDX-License-Identifier: AGPL-3.0-only

package scan

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/attention-span-ai/tego/internal/scan/catalog"
)

const manifestBytes = 1 << 20

// manifestStream never materializes a document or an ignored string. Only keys
// are decoded, transiently; duplicate detection retains their digests, not text.
type manifestStream struct {
	ctx           context.Context
	r             *bufio.Reader
	bytes, tokens int
}

func (s *manifestStream) byte() (byte, error) {
	if err := s.ctx.Err(); err != nil {
		return 0, err
	}
	b, err := s.r.ReadByte()
	if err != nil {
		return 0, err
	}
	s.bytes++
	if s.bytes > manifestBytes {
		return 0, errSize
	}
	return b, nil
}
func (s *manifestStream) peek() (byte, error) {
	if err := s.ctx.Err(); err != nil {
		return 0, err
	}
	b, e := s.r.Peek(1)
	if e != nil {
		return 0, e
	}
	return b[0], nil
}
func (s *manifestStream) space() error {
	for {
		b, e := s.peek()
		if e == io.EOF {
			return nil
		}
		if e != nil {
			return e
		}
		if b != ' ' && b != '\t' && b != '\r' && b != '\n' {
			return nil
		}
		if _, e = s.byte(); e != nil {
			return e
		}
	}
}
func (s *manifestStream) want(b byte) error {
	v, e := s.byte()
	if e != nil {
		return e
	}
	if v != b {
		return errSyntax
	}
	return nil
}

// colon reads the ':' between an object key and its value, with the space around it.
func (s *manifestStream) colon() error {
	if e := s.space(); e != nil {
		return e
	}
	if e := s.want(':'); e != nil {
		return e
	}
	return s.space()
}

// endOfEntry reads what follows a member or an element: the closing byte ends the container (true), a comma
// continues it. The space after a comma is skipped.
func (s *manifestStream) endOfEntry(closer byte) (bool, error) {
	if e := s.space(); e != nil {
		return false, e
	}
	b, e := s.byte()
	if e != nil {
		return false, e
	}
	if b == closer {
		return true, nil
	}
	if b != ',' {
		return false, errSyntax
	}
	return false, s.space()
}

func (s *manifestStream) token() error {
	s.tokens++
	if s.tokens > 4096 {
		return errLimit
	}
	return s.ctx.Err()
}
func (s *manifestStream) quoted(keep bool) (string, error) {
	var out strings.Builder
	var consume func(rune)
	if keep {
		consume = func(r rune) { out.WriteRune(r) }
	}
	if e := s.jsonString(4096, consume); e != nil {
		return "", e
	}
	return out.String(), nil
}

// jsonString validates and decodes one scalar. A zero limit discards input up to
// the file bound. Only the bounded selected-string caller supplies a buffer.
func (s *manifestStream) jsonString(limit int, consume func(rune)) error {
	if e := s.want('"'); e != nil {
		return e
	}
	in := &jsonStringReader{s: s, limit: limit}
	for {
		b, e := in.next()
		if e != nil {
			return e
		}
		var r rune
		switch {
		case b == '"':
			return nil
		case b < 0x20:
			return errSyntax
		case b == '\\':
			r, e = in.escape()
		case b >= 0x80:
			r, e = in.multibyte(b)
		default:
			r = rune(b)
		}
		if e != nil {
			return e
		}
		if consume != nil {
			consume(r)
		}
	}
}

// jsonStringReader reads the bytes of one JSON string and counts the string's content against the limit: the bytes between
// the quotes, as written, so an escape counts for all its bytes and the closing quote for none.
type jsonStringReader struct {
	s     *manifestStream
	limit int
	n     int
}

// next reads the byte the string's loop acts on: content, or the closing quote that ends the string.
func (in *jsonStringReader) next() (byte, error) {
	b, e := in.read()
	if e != nil {
		return 0, e
	}
	if b == '"' {
		return b, nil
	}
	if e = in.count(); e != nil {
		return 0, e
	}
	return b, nil
}

// take reads one more byte of the content, the byte after a backslash or inside a character.
func (in *jsonStringReader) take() (byte, error) {
	b, e := in.read()
	if e != nil {
		return 0, e
	}
	if e = in.count(); e != nil {
		return 0, e
	}
	return b, nil
}

func (in *jsonStringReader) read() (byte, error) {
	b, e := in.s.byte()
	switch {
	case e == io.EOF:
		return 0, errSyntax
	case e != nil:
		return 0, e
	}
	return b, nil
}

func (in *jsonStringReader) count() error {
	in.n++
	if in.limit > 0 && in.n > in.limit {
		return errLimit
	}
	return nil
}

// hex4 reads the four hex digits of a \u escape.
func (in *jsonStringReader) hex4() (uint16, error) {
	var v uint16
	for range 4 {
		b, e := in.take()
		if e != nil {
			return 0, e
		}
		v <<= 4
		switch {
		case b >= '0' && b <= '9':
			v += uint16(b - '0')
		case b >= 'a' && b <= 'f':
			v += uint16(b - 'a' + 10)
		case b >= 'A' && b <= 'F':
			v += uint16(b - 'A' + 10)
		default:
			return 0, errSyntax
		}
	}
	return v, nil
}

// escape reads the character after a backslash.
func (in *jsonStringReader) escape() (rune, error) {
	esc, e := in.take()
	if e != nil {
		return 0, e
	}
	switch esc {
	case '"', '\\', '/':
		return rune(esc), nil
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
	case 'u':
		return in.unicode()
	}
	return 0, errSyntax
}

// unicode reads a \u escape; a high surrogate must be followed by a \u low surrogate, and a low one may not come alone.
func (in *jsonStringReader) unicode() (rune, error) {
	u, e := in.hex4()
	if e != nil {
		return 0, e
	}
	if u >= 0xdc00 && u <= 0xdfff {
		return 0, errSyntax
	}
	if u < 0xd800 || u > 0xdbff {
		return rune(u), nil
	}
	for _, want := range []byte{'\\', 'u'} {
		b, e := in.take()
		if e != nil {
			return 0, e
		}
		if b != want {
			return 0, errSyntax
		}
	}
	v, e := in.hex4()
	if e != nil {
		return 0, e
	}
	if v < 0xdc00 || v > 0xdfff {
		return 0, errSyntax
	}
	return 0x10000 + ((rune(u) - 0xd800) << 10) + rune(v) - 0xdc00, nil
}

// multibyte reads the rest of a UTF-8 sequence that starts with first.
func (in *jsonStringReader) multibyte(first byte) (rune, error) {
	var raw [utf8.UTFMax]byte
	raw[0] = first
	i := 1
	for !utf8.FullRune(raw[:i]) && i < len(raw) {
		var e error
		if raw[i], e = in.take(); e != nil {
			return 0, e
		}
		i++
	}
	r, size := utf8.DecodeRune(raw[:i])
	if r == utf8.RuneError && size == 1 {
		return 0, errSyntax
	}
	return r, nil
}

// quotedMatch retains only a matching supplied name. Unknown keys, including
// long project paths, are compared transiently without materializing them.
func (s *manifestStream) quotedMatch(names ...string) (string, error) {
	possible := make([]bool, len(names))
	for i := range possible {
		possible[i] = true
	}
	offset := 0
	e := s.jsonString(0, func(r rune) {
		var raw [utf8.UTFMax]byte
		chunk := utf8.AppendRune(raw[:0], r)
		for i, name := range names {
			if possible[i] && (offset+len(chunk) > len(name) || name[offset:offset+len(chunk)] != string(chunk)) {
				possible[i] = false
			}
		}
		offset += len(chunk)
	})
	if e != nil {
		return "", e
	}
	for i, name := range names {
		if possible[i] && offset == len(name) {
			return name, nil
		}
	}
	return "", nil
}

// skipJSON validates ignored data with constant storage per nesting level.
// It charges bytes and depth, never selected tokens or duplicate-key maps.
func (s *manifestStream) skipJSON(depth int) error {
	if depth > 32 {
		return errLimit
	}
	if e := s.space(); e != nil {
		return e
	}
	b, e := s.peek()
	if e != nil {
		return e
	}
	switch b {
	case '{', '[':
		return s.skipContainer(depth, b)
	case '"':
		return s.jsonString(0, nil)
	case 't', 'f', 'n':
		return s.literal(b)
	}
	return s.skipJSONNumber()
}

// skipContainer skips an object or array that starts with open.
func (s *manifestStream) skipContainer(depth int, open byte) error {
	if _, e := s.byte(); e != nil {
		return e
	}
	closer := byte(']')
	if open == '{' {
		closer = '}'
	}
	if e := s.space(); e != nil {
		return e
	}
	c, e := s.peek()
	if e != nil {
		return e
	}
	if c == closer {
		return s.want(closer)
	}
	for {
		if open == '{' {
			if e = s.jsonString(0, nil); e != nil {
				return e
			}
			if e = s.space(); e != nil {
				return e
			}
			if e = s.want(':'); e != nil {
				return e
			}
		}
		if e = s.skipJSON(depth + 1); e != nil {
			return e
		}
		if done, e := s.endOfEntry(closer); done || e != nil {
			return e
		}
	}
}

// literal reads true, false or null, whichever starts with first.
func (s *manifestStream) literal(first byte) error {
	text := "null"
	switch first {
	case 't':
		text = "true"
	case 'f':
		text = "false"
	}
	for i := range text {
		if e := s.want(text[i]); e != nil {
			return e
		}
	}
	return nil
}

// peekOrZero is peek that reads the end of input as a zero byte.
func (s *manifestStream) peekOrZero() (byte, error) {
	b, e := s.peek()
	if e == io.EOF {
		return 0, nil
	}
	return b, e
}

// takeIf consumes the next byte when it is one of chars.
func (s *manifestStream) takeIf(chars string) (bool, error) {
	b, e := s.peekOrZero()
	if e != nil || b == 0 || strings.IndexByte(chars, b) < 0 {
		return false, e
	}
	_, e = s.byte()
	return e == nil, e
}

// skipDigits consumes one or more decimal digits.
func (s *manifestStream) skipDigits() error {
	n := 0
	for {
		b, e := s.peekOrZero()
		if e != nil {
			return e
		}
		if b < '0' || b > '9' {
			if n == 0 {
				return errSyntax
			}
			return nil
		}
		if _, e = s.byte(); e != nil {
			return e
		}
		n++
	}
}

// skipJSONNumber validates a number by the JSON grammar: -?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?
func (s *manifestStream) skipJSONNumber() error {
	if _, e := s.takeIf("-"); e != nil {
		return e
	}
	b, e := s.peekOrZero()
	if e != nil {
		return e
	}
	switch {
	case b == '0':
		if _, e = s.byte(); e != nil {
			return e
		}
	case b >= '1' && b <= '9':
		if e = s.skipDigits(); e != nil {
			return e
		}
	default:
		return errSyntax
	}
	if dot, e := s.takeIf("."); e != nil || dot {
		if e != nil {
			return e
		}
		if e = s.skipDigits(); e != nil {
			return e
		}
	}
	exp, e := s.takeIf("eE")
	if e != nil || !exp {
		return e
	}
	if _, e = s.takeIf("+-"); e != nil {
		return e
	}
	return s.skipDigits()
}

// What value is reading: the manifest's top object, a dependency table, or any other subtree.
const (
	manifestOther           = 0
	manifestRoot            = 1
	manifestDependencyTable = 2
)

// value's selected mode is used only for a top-level dependency table. Every
// other subtree is validated and streamed without extracting its values.
func (s *manifestStream) value(depth int, mode int, found map[string]catalog.Dependency) error {
	if depth > 32 {
		return errLimit
	}
	if e := s.token(); e != nil {
		return e
	}
	if e := s.space(); e != nil {
		return e
	}
	b, e := s.peek()
	if e != nil {
		return e
	}
	switch b {
	case '{':
		return s.object(depth, mode, found)
	case '[':
		return s.array(depth, found)
	case '"':
		_, e = s.quoted(false)
		return e
	case 't', 'f', 'n':
		return s.literal(b)
	}
	return s.number()
}

// object reads an object. In the root, the four npm dependency tables are read with names kept; in a table, each
// value must be a string and each name a catalog package is noted.
func (s *manifestStream) object(depth, mode int, found map[string]catalog.Dependency) error {
	if e := s.want('{'); e != nil {
		return e
	}
	seen := map[[32]byte]bool{}
	entries := 0
	if e := s.space(); e != nil {
		return e
	}
	b, e := s.peek()
	if e != nil {
		return e
	}
	if b == '}' {
		return s.want('}')
	}
	for {
		if e = s.token(); e != nil {
			return e
		}
		key, e := s.quoted(true)
		if e != nil {
			return e
		}
		h := sha256.Sum256([]byte(key))
		if seen[h] {
			return errSyntax
		}
		seen[h] = true
		entries++
		if mode == manifestDependencyTable && entries > 128 {
			return errLimit
		}
		if e = s.colon(); e != nil {
			return e
		}
		if e = s.member(depth, mode, key, found); e != nil {
			return e
		}
		if done, e := s.endOfEntry('}'); done || e != nil {
			return e
		}
	}
}

// member reads the value of key in an object of the given mode.
func (s *manifestStream) member(depth, mode int, key string, found map[string]catalog.Dependency) error {
	next := manifestOther
	if mode == manifestRoot && (key == "dependencies" || key == "devDependencies" || key == "optionalDependencies" || key == "peerDependencies") {
		next = manifestDependencyTable
		if b, e := s.peek(); e != nil || b != '{' {
			if e != nil {
				return e
			}
			return errSyntax
		}
	}
	if mode == manifestDependencyTable {
		if b, e := s.peek(); e != nil || b != '"' {
			if e != nil {
				return e
			}
			return errSyntax
		}
	}
	if e := s.value(depth+1, next, found); e != nil {
		return e
	}
	if mode == manifestDependencyTable {
		if d, ok := catalog.DependencyNamed("npm", key); ok {
			found[d.ID] = d
		}
	}
	return nil
}

func (s *manifestStream) array(depth int, found map[string]catalog.Dependency) error {
	if e := s.want('['); e != nil {
		return e
	}
	if e := s.space(); e != nil {
		return e
	}
	b, e := s.peek()
	if e != nil {
		return e
	}
	if b == ']' {
		return s.want(']')
	}
	for {
		if e = s.value(depth+1, manifestOther, found); e != nil {
			return e
		}
		if e = s.space(); e != nil {
			return e
		}
		b, e = s.byte()
		if e != nil {
			return e
		}
		if b == ']' {
			return nil
		}
		if b != ',' {
			return errSyntax
		}
	}
}

// number reads a number as bounded transient input, never a retained observation.
func (s *manifestStream) number() error {
	raw := make([]byte, 0, 32)
	for {
		b, e := s.peek()
		if e == io.EOF {
			break
		}
		if e != nil {
			return e
		}
		if !strings.ContainsRune("0123456789eE+.-", rune(b)) {
			break
		}
		if len(raw) == 4096 {
			return errLimit
		}
		b, e = s.byte()
		if e != nil {
			return e
		}
		raw = append(raw, b)
	}
	if len(raw) == 0 || !json.Valid(raw) {
		return errSyntax
	}
	return nil
}

func parseJSONDependencies(ctx context.Context, r io.Reader) ([]catalog.Dependency, error) {
	s := manifestStream{ctx: ctx, r: bufio.NewReaderSize(io.LimitReader(r, manifestBytes+1), 4096)}
	if e := s.space(); e != nil {
		return nil, e
	}
	b, e := s.peek()
	if e != nil || b != '{' {
		return nil, errSyntax
	}
	found := map[string]catalog.Dependency{}
	if e = s.value(0, manifestRoot, found); e != nil {
		return nil, e
	}
	if e = s.space(); e != nil {
		return nil, e
	}
	if _, e = s.peek(); e != io.EOF {
		return nil, errSyntax
	}
	return orderedDependencies(found), nil
}
func orderedDependencies(found map[string]catalog.Dependency) []catalog.Dependency {
	out := []catalog.Dependency{}
	for _, d := range catalog.Dependencies() {
		if _, ok := found[d.ID]; ok {
			out = append(out, d)
		}
	}
	return out
}

// Requirements lines stay in the scanner's bounded input buffer. Names alone
// are normalized for lookup; specifiers, markers and comments are never copied.
func parseRequirements(ctx context.Context, r io.Reader) ([]catalog.Dependency, error) {
	s := bufio.NewScanner(io.LimitReader(r, manifestBytes+1))
	s.Buffer(make([]byte, 4096), 4097)
	found := map[string]catalog.Dependency{}
	total, lines, entries := 0, 0, 0
	for s.Scan() {
		if e := ctx.Err(); e != nil {
			return nil, e
		}
		line := s.Bytes()
		total += len(line) + 1
		lines++
		if total > manifestBytes {
			return nil, errSize
		}
		if lines > 4096 {
			return nil, errLimit
		}
		if !utf8.Valid(line) {
			return nil, errSyntax
		}
		p := requirementLine{b: line}
		p.space()
		if p.end() || p.b[p.i] == '#' {
			continue
		}
		entries++
		if entries > 128 {
			return nil, errLimit
		}
		name, e := p.requirement()
		if e != nil {
			return nil, e
		}
		if d, ok := catalog.DependencyNamed("python", name); ok {
			found[d.ID] = d
		}
	}
	if s.Err() != nil {
		return nil, errSize
	}
	return orderedDependencies(found), nil
}

// requirement reads one requirement line (PEP 508) after its leading space: name, extras, version specifiers,
// marker. It returns the normalized name and refuses what it cannot read.
func (p *requirementLine) requirement() (string, error) {
	name, ok := p.name()
	if !ok {
		return "", errUnsupported
	}
	normalized := normalizeRequirementName(name)
	p.space()
	if p.take('[') {
		if e := p.extras(); e != nil {
			return "", e
		}
		p.space()
	}
	parens := p.take('(')
	p.space()
	if !p.end() && strings.ContainsRune("<>=!~", rune(p.b[p.i])) {
		for {
			if !p.specifier() {
				return "", errUnsupported
			}
			p.space()
			if !p.take(',') {
				break
			}
			p.space()
		}
	} else if parens {
		return "", errSyntax
	}
	if parens {
		if !p.take(')') {
			return "", errSyntax
		}
		p.space()
	}
	if p.take(';') {
		if !p.marker(0) {
			return "", errUnsupported
		}
		p.space()
	}
	if !p.end() && p.b[p.i] != '#' {
		return "", errUnsupported
	}
	return normalized, nil
}

// extras reads the names of [a, b] after the opening bracket, through the closing one.
func (p *requirementLine) extras() error {
	for {
		p.space()
		if _, ok := p.name(); !ok {
			return errSyntax
		}
		p.space()
		if p.take(']') {
			return nil
		}
		if !p.take(',') {
			return errSyntax
		}
	}
}

// normalizeRequirementName applies PEP 503: fold case and runs of '.', '_' and '-'.
func normalizeRequirementName(name []byte) string {
	var normalized strings.Builder
	sep := false
	for _, c := range name {
		if c == '.' || c == '_' || c == '-' {
			if !sep {
				normalized.WriteByte('-')
			}
			sep = true
			continue
		}
		sep = false
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		normalized.WriteByte(c)
	}
	return normalized.String()
}

type requirementLine struct {
	b []byte
	i int
}

func (p *requirementLine) end() bool { return p.i == len(p.b) }
func (p *requirementLine) space() {
	for !p.end() && (p.b[p.i] == ' ' || p.b[p.i] == '\t' || p.b[p.i] == '\r') {
		p.i++
	}
}
func (p *requirementLine) take(b byte) bool {
	if !p.end() && p.b[p.i] == b {
		p.i++
		return true
	}
	return false
}
func alphaNum(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9'
}
func (p *requirementLine) name() ([]byte, bool) {
	start := p.i
	for !p.end() && (alphaNum(p.b[p.i]) || p.b[p.i] == '.' || p.b[p.i] == '_' || p.b[p.i] == '-') {
		p.i++
	}
	return p.b[start:p.i], p.i > start && alphaNum(p.b[start]) && alphaNum(p.b[p.i-1])
}
func (p *requirementLine) specifier() bool {
	start := p.i
	for !p.end() && strings.ContainsRune("<>=!~", rune(p.b[p.i])) {
		p.i++
	}
	op := string(p.b[start:p.i])
	switch op {
	case "<", ">", "<=", ">=", "==", "!=", "~=", "===":
	default:
		return false
	}
	p.space()
	start = p.i
	for !p.end() && (alphaNum(p.b[p.i]) || strings.ContainsRune(".*+!_-", rune(p.b[p.i]))) {
		p.i++
	}
	return p.i > start
}
func (p *requirementLine) word(w string) bool {
	if len(p.b)-p.i < len(w) || string(p.b[p.i:p.i+len(w)]) != w {
		return false
	}
	end := p.i + len(w)
	if end < len(p.b) && (alphaNum(p.b[end]) || p.b[end] == '_') {
		return false
	}
	p.i = end
	return true
}
func (p *requirementLine) operand() bool {
	p.space()
	if p.end() {
		return false
	}
	if q := p.b[p.i]; q == '\'' || q == '"' {
		p.i++
		for !p.end() && p.b[p.i] != q {
			if p.b[p.i] < 0x20 || p.b[p.i] == '\\' {
				return false
			}
			p.i++
		}
		return p.take(q)
	}
	for _, w := range []string{"python_version", "python_full_version", "os_name", "sys_platform", "platform_release", "platform_system", "platform_version", "platform_machine", "platform_python_implementation", "implementation_name", "implementation_version", "extra"} {
		if p.word(w) {
			return true
		}
	}
	return false
}
func (p *requirementLine) marker(depth int) bool {
	if depth > 32 {
		return false
	}
	p.space()
	if p.take('(') {
		if !p.marker(depth + 1) {
			return false
		}
		p.space()
		if !p.take(')') {
			return false
		}
	} else {
		if !p.operand() {
			return false
		}
		p.space()
		start := p.i
		if p.word("not") {
			p.space()
			if !p.word("in") {
				return false
			}
		} else if !p.word("in") {
			for !p.end() && strings.ContainsRune("<>=!~", rune(p.b[p.i])) {
				p.i++
			}
			op := string(p.b[start:p.i])
			switch op {
			case "<", ">", "<=", ">=", "==", "!=", "~=", "===":
			default:
				return false
			}
		}
		if !p.operand() {
			return false
		}
	}
	p.space()
	if p.word("and") || p.word("or") {
		return p.marker(depth + 1)
	}
	return true
}
