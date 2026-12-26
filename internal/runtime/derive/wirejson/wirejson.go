// SPDX-License-Identifier: AGPL-3.0-only

// Package wirejson is the exact-case, no-duplicate reading of the accounting keys of a model answer that every
// usage reader past the first two shares (R29). A name that sets a charge matches only as written ("USAGE" or
// "Prompt_Tokens" is an unknown member, never the usage charged), and one written twice is refused, since which of the
// two the API meant is not known. Unrelated repeated names (a tool call's arguments, an extension) stay lenient.
//
// Imports: standard library only. It reads bytes it is handed and owns none.
package wirejson

import (
	"bytes"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"maps"
	"slices"
)

// AsWritten is the decoder option set: duplicate names and invalid UTF-8 reach the reader, which decides on them.
var AsWritten = jsonv2.JoinOptions(jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true))

// Shape is the accounting names of one object, at most 16, and the nested objects whose names are tracked too.
type Shape struct {
	Names  []string
	Nested map[string]*Shape
}

// Unique refuses an object that writes one of its accounting names twice (also when one is spelled with a JSON escape:
// the decoder resolves escapes before comparing), at any depth sh tracks. A value that is not an object is left to the
// ordinary decode, which checks its type.
func Unique(data []byte, sh *Shape) error {
	d := jsontext.NewDecoder(bytes.NewBuffer(data), AsWritten)
	tok, err := d.ReadToken()
	if err != nil {
		return err
	}
	if tok.Kind() != '{' {
		return nil
	}
	var seen uint16
	for d.PeekKind() != '}' {
		key, err := d.ReadToken()
		if err != nil {
			return err
		}
		name := key.String()
		if i := slices.Index(sh.Names, name); i >= 0 {
			bit := uint16(1) << i
			if seen&bit != 0 {
				return fmt.Errorf("duplicate accounting key %q", name)
			}
			seen |= bit
		}
		value, err := d.ReadValue()
		if err != nil {
			return err
		}
		if inner := sh.Nested[name]; inner != nil {
			if err := Unique(value, inner); err != nil {
				return err
			}
		}
	}
	_, err = d.ReadToken()
	return err
}

// Unmarshal decodes data into v, reading each accounting name once and only as written. Data that holds anything
// after its one JSON value is an error.
func Unmarshal(data []byte, v any, sh *Shape) error {
	if err := Unique(data, sh); err != nil {
		return err
	}
	return jsonv2.Unmarshal(data, v, AsWritten)
}

// NonNegative reports the first of the named counts that is negative. A nil count is not stated and is skipped.
func NonNegative(what string, counts map[string]*int) error {
	for _, name := range slices.Sorted(maps.Keys(counts)) {
		if n := counts[name]; n != nil && *n < 0 {
			return fmt.Errorf("%s: %s is negative", what, name)
		}
	}
	return nil
}

// Val is *p, or 0 for nil.
func Val(p *int) int {
	if p == nil {
		return 0
	}
	return *p
}
