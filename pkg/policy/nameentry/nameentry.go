// SPDX-License-Identifier: AGPL-3.0-only

package nameentry

import (
	"encoding/binary"
	"slices"
	"strings"
)

// The caps on a run's name entries, which the plane's slot holds: name rows (exact, prefix, exception and exemption-only
// rows), arms per row, scope directories (exemption parents included), distinct prefix lengths and prefilter leads; and
// entries, which the kernel's rule_idx tag names in six bits (ADR 0043 D8).
const (
	RowsMax     = 64
	ArmsMax     = 8
	ScopesMax   = 8
	PrefixesMax = 4
	LeadsMax    = 8
	EntriesMax  = 64
)

// LiteralMax is the longest literal a name row carries (the plane's row holds 255 bytes of name); a longer name cannot
// be keyed, so no entry is made of it.
const LiteralMax = 255

// The literal floors (ADR 0043 Terms): a glob's final component is a name entry only when its literal is at least this
// long, so `k*` or `a` keep the compile-time expansion.
const (
	ExactFloor  = 2
	PrefixFloor = 3
)

// Fold is name with the ASCII letters A-Z lowered and every other byte kept (ADR 0043 D2): no Unicode folding.
func Fold(name string) string {
	for i := 0; i < len(name); i++ {
		if c := name[i]; c >= 'A' && c <= 'Z' {
			b := []byte(name)
			for j := i; j < len(b); j++ {
				b[j] = FoldByte(b[j])
			}
			return string(b)
		}
	}
	return name
}

// FoldByte is one byte of Fold.
func FoldByte(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}

// FoldEqual reports whether name, ASCII-folded, equals folded, without allocating.
func FoldEqual(name, folded string) bool {
	if len(name) != len(folded) {
		return false
	}
	for i := 0; i < len(name); i++ {
		if FoldByte(name[i]) != folded[i] {
			return false
		}
	}
	return true
}

// Class classifies a glob's final component (ADR 0043 Terms): a literal free of `*?[\` of at least two bytes is an exact
// entry, and such a literal of at least three bytes followed by one `*` a prefix entry; any other component (a suffix,
// a class, a bare `*`, a literal under the floor) is none, and keeps the compile-time expansion alone. literal is
// folded.
func Class(component string) (literal string, prefix, ok bool) {
	lit, star := strings.CutSuffix(component, "*")
	if strings.ContainsAny(lit, `*?[\`) {
		return "", false, false
	}
	switch {
	case star && len(lit) >= PrefixFloor:
		return Fold(lit), true, true
	case !star && len(lit) >= ExactFloor:
		return Fold(lit), false, true
	}
	return "", false, false
}

// Matches reports whether a final name, as the dentry spells it, matches the literal: compared ASCII-folded, the whole
// name for an exact literal and its start for a prefix. It allocates nothing.
func Matches(literal string, prefix bool, name string) bool {
	if !prefix {
		return FoldEqual(name, literal)
	}
	return len(name) >= len(literal) && FoldEqual(name[:len(literal)], literal)
}

// hostBigEndian is this host's byte order.
var hostBigEndian = binary.NativeEndian.Uint16([]byte{0, 1}) == 1

// Key is the key a name row is written under in the plane's name map (ADR 0043 D9): FNV-1a over the length and the
// folded literal as eight-byte words in the host's byte order, zero-padded (the exec rows' internal/bpf PlaneNameKey over
// folded bytes), with bit 63 cleared, bit 62 set for a prefix key and clear for an exact one, and 0 (the config row's
// key) replaced by 1. A prefix row's key is the key of its literal's bytes, which the kernel computes over a name's
// first len(literal) bytes. ok is false for a literal the kernel cannot carry (empty, or longer than LiteralMax).
// bpf/decide_names.h's name check is its kernel twin, over the dentry's words as the kernel loads them. It allocates
// nothing.
func Key(literal string, prefix bool) (key uint64, ok bool) {
	return KeyIn(literal, prefix, hostBigEndian)
}

// KeyIn is Key with the words read big-endian or little-endian: the host's order is Key's, and the other is the key a
// host of that byte order writes and its kernel looks up.
func KeyIn(literal string, prefix, bigEndian bool) (key uint64, ok bool) {
	if literal == "" || len(literal) > LiteralMax {
		return 0, false
	}
	h := uint64(0xcbf29ce484222325) ^ uint64(len(literal))
	for i := 0; i < len(literal); i += 8 {
		var w uint64
		for j := 0; j < 8 && i+j < len(literal); j++ {
			shift := 8 * j
			if bigEndian {
				shift = 8 * (7 - j)
			}
			w |= uint64(FoldByte(literal[i+j])) << shift
		}
		h = (h ^ w) * 0x100000001b3
	}
	h &^= 1 << 63
	if prefix {
		h |= 1 << 62
	} else {
		h &^= 1 << 62
	}
	if h == 0 {
		h = 1
	}
	return h, true
}

// Lead is a literal's prefilter word (ADR 0043 D2): its first eight bytes, folded.
func Lead(literal string) string {
	if len(literal) > 8 {
		return literal[:8]
	}
	return literal
}

// MinimalLeads is leads without one another lead is a prefix of: a name that passes the shorter passes the longer's test
// too, so the slot header keeps the shorter alone (`.env` covers `.env.`'s lead). Sorted.
func MinimalLeads(leads map[string]bool) []string {
	var out []string
	for l := range leads {
		covered := false
		for o := range leads {
			if o != l && strings.HasPrefix(l, o) {
				covered = true
				break
			}
		}
		if !covered {
			out = append(out, l)
		}
	}
	slices.Sort(out)
	return out
}
