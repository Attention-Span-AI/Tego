// SPDX-License-Identifier: AGPL-3.0-only

package openai

import (
	"bytes"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"slices"
	"strings"
)

// walker reads one JSON text front to back with one decoder, so a member nobody reads (a message's text, a tool's
// schema) is skipped as it goes by and is never copied again by a second decoder over it. Every method reports false
// when the text is malformed or the caller's reading refused it; the walker is then of no more use.
type walker struct{ dec *jsontext.Decoder }

func newWalker(raw []byte) *walker {
	return &walker{dec: jsontext.NewDecoder(bytes.NewReader(raw), asWritten)}
}

// object reads the next value, which must be an object, and calls read(i) for each member named names[i]: read must
// consume that member's value (value, object or array). Every other member is skipped, and may repeat. A named member
// written twice, or in another case (strings.EqualFold, the Unicode fold a server may apply), makes the object
// unread: which of the two a server would have read is not known.
func (w *walker) object(names []string, read func(i int) bool) bool {
	if tok, err := w.dec.ReadToken(); err != nil || tok.Kind() != '{' {
		return false
	}
	seen := make([]bool, len(names))
	for w.dec.PeekKind() != '}' {
		name, err := w.dec.ReadToken()
		if err != nil {
			return false
		}
		key := name.String() // valid only until the next read
		switch i := slices.Index(names, key); {
		case i >= 0 && !seen[i]:
			seen[i] = true
			if !read(i) {
				return false
			}
		case i >= 0, slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(key, n) }):
			return false
		default:
			if w.dec.SkipValue() != nil {
				return false
			}
		}
	}
	_, err := w.dec.ReadToken()
	return err == nil
}

// array reads the next value, which must be an array, and calls read for each element: read must consume one value.
func (w *walker) array(read func() bool) bool {
	if tok, err := w.dec.ReadToken(); err != nil || tok.Kind() != '[' {
		return false
	}
	for w.dec.PeekKind() != ']' {
		if !read() {
			return false
		}
	}
	_, err := w.dec.ReadToken()
	return err == nil
}

// value reads the next value of any kind and returns a copy of its bytes.
func (w *walker) value() (jsontext.Value, bool) {
	v, err := w.dec.ReadValue()
	if err != nil {
		return nil, false
	}
	return v.Clone(), true
}

// optionalArray reads the next value, which must be an array or null (no elements).
func (w *walker) optionalArray(read func() bool) bool {
	if w.dec.PeekKind() == 'n' {
		return w.dec.SkipValue() == nil
	}
	return w.array(read)
}

// end reports that nothing but white space follows what was read.
func (w *walker) end() bool {
	_, err := w.dec.ReadToken()
	return errors.Is(err, io.EOF)
}

// text decodes v, which must be a JSON string of valid UTF-8, and reports false for anything else (null included).
func text(v jsontext.Value) (s string, ok bool) {
	if len(v) == 0 || v.Kind() != '"' || jsonv2.Unmarshal(v, &s) != nil {
		return "", false
	}
	return s, true
}

// integer decodes v, which must be a JSON number holding a whole number of 0 to max.
func integer(v jsontext.Value, max int) (n int, ok bool) {
	if len(v) == 0 || v.Kind() != '0' || jsonv2.Unmarshal(v, &n) != nil || n < 0 || n > max {
		return 0, false
	}
	return n, true
}
