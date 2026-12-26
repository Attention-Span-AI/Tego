// SPDX-License-Identifier: AGPL-3.0-only

package record

import (
	"net"
	"net/netip"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Printable returns s safe to write to a terminal as one cell of a line. A ledger holds text the agent
// chose (file names, argv, hosts, header values), and the human-readable views print it: a control byte in
// it could move the cursor, clear a row or retitle the terminal, and a newline could forge a row. Every C0
// and C1 control, DEL, every invisible format character (Unicode category Cf: the bidirectional overrides,
// isolates and marks, zero-width characters), the line and paragraph separators (Zl, Zp) and the tag block
// (U+E0000-U+E007F) are written as Go escapes, and so is each byte of invalid UTF-8. Everything else, printable Unicode included,
// is left as it is. --json output is never passed through it: it is the byte-exact form.
func Printable(s string) string {
	if isPlain(s) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 8)
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			b.WriteString(`\x`)
			b.WriteString(strconv.FormatUint(uint64(s[i])|0x100, 16)[1:])
		case unsafeRune(r):
			q := strconv.QuoteRuneToASCII(r)
			b.WriteString(q[1 : len(q)-1])
		default:
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	return b.String()
}

// isPlain is the fast path: printable ASCII only.
func isPlain(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 || c >= 0x7f {
			return false
		}
	}
	return true
}

// unsafeRune reports a rune Printable escapes: a control, or an Invisible one.
func unsafeRune(r rune) bool {
	if r < 0x20 || r == 0x7f || r >= 0x80 && r <= 0x9f {
		return true
	}
	return Invisible(r)
}

// Invisible reports whether r is a character that does not show as itself, so a view of agent-chosen text must not
// print it as it is: a bidirectional override, embedding, isolate or mark reorders the text after it (a file named
// "a\u202etxt.exe" reads as "aexe.txt", and the view's own words after it run backwards), and a zero-width or tag
// character hides in a name. It is every format character (Unicode category Cf), the line and paragraph separators
// (Zl, Zp) and the tag block (U+E0000-U+E007F). The bidi controls are named by their code points as well as by
// category, so they are caught whatever Unicode tables a build has. Printable escapes each one for a terminal, and the
// dashboard writes each as a visible literal (internal/control/web, visibleText).
func Invisible(r rune) bool {
	switch {
	case r < 0x80:
		return false
	case r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069, r == 0x200e, r == 0x200f, r == 0x061c:
		return true
	}
	return unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) || r >= 0xe0000 && r <= 0xe007f
}

// AskOpWord is the operation a held request asks about, as the word every page, sentence and terminal line shares. A
// file open the contract's fs.ask entry holds is a write (that entry asks before a change), and one an
// fs.ask_read entry holds is a read, so neither is worded "open": the word names what the person is asked to allow.
// Any other op is returned as it is. The dashboard's linewords.AskOp is this function; the terminal commands, which
// may not link the dashboard's packages, call it here.
func AskOpWord(op, rule string) string {
	if op != "open" {
		return op
	}
	switch {
	case strings.HasPrefix(rule, "fs.ask_read["):
		return "read"
	case strings.HasPrefix(rule, "fs.ask["):
		return "write"
	}
	return op
}

// AskTargetWords is the target of a held connection or datagram as a person reads it: the host the rule that asked names,
// the port, and the address the program chose, "www.example.com:443 (192.0.2.1)", with ", UDP" after the address of a
// datagram's destination. A yes covers the address: names can share one, so the host is the rule's and need not be the
// one the program looked up. Any other request, and one whose rule names an address, is its target as recorded.
func AskTargetWords(rule, target string) string {
	entry, ok := strings.CutPrefix(rule, "net[")
	if !ok || !strings.HasSuffix(entry, "]") {
		return target
	}
	entry = strings.TrimPrefix(strings.TrimPrefix(strings.TrimSuffix(entry, "]"), "tcp://"), "udp://")
	addr, udp := strings.CutPrefix(target, "udp://")
	to, err := netip.ParseAddrPort(addr)
	host, _, herr := net.SplitHostPort(entry)
	if err != nil || herr != nil || host == "" {
		return target
	}
	if _, err := netip.ParseAddr(host); err == nil || strings.ContainsAny(host, "/:") {
		return target
	}
	words := host + ":" + strconv.Itoa(int(to.Port())) + " (" + to.Addr().String()
	if udp {
		words += ", UDP"
	}
	return words + ")"
}

// CoversCreateWords is the sentence a held removal or move adds when a yes to it also covers writing that name anew
// (AskPayload.CoversCreate), "" when it does not. Every surface that shows such a question prints it.
func CoversCreateWords(op string, covers bool) string {
	switch {
	case !covers:
		return ""
	case op == FSRename:
		return "A yes also lets this program write the file anew under its old name: editors and other tools replace a file by moving it away first."
	}
	return "A yes also lets this program write the file anew: git and other tools replace a file by deleting it first."
}

// RefusedOpWord is the operation of a refused line as the pages and the receipt word it. The record names a refused
// file watch by its system call: inotify_add_watch, fanotify_mark, and fcntl for a dnotify watch, which is the only
// fcntl refused under another rule than the signal's (signal-scope). Any other op is returned as it is.
func RefusedOpWord(op, rule string) string {
	switch {
	case op == "inotify_add_watch", op == "fanotify_mark", op == "fcntl" && rule != "signal-scope":
		return "watch"
	}
	return op
}
