// SPDX-License-Identifier: AGPL-3.0-only

package sse

import "bytes"

// Frame is one event-stream frame: the event name and the data payload, several data lines joined by newlines.
type Frame struct {
	Name string
	Data []byte
}

// Scan splits an event stream into frames and hands each to yield, stopping at yield's first error. Comments (`:`
// lines), `retry:` and `id:` directives and blank separators never reach yield. CR, LF and CRLF all end a line. A frame
// with one data line aliases body instead of copying it. wire false also accepts the collected form: one JSON object
// per line.
func Scan(body []byte, wire bool, yield func(Frame) error) error {
	var (
		name     string
		data     []byte
		haveData bool
		owned    bool // data is a copy this walk made, so appending to it cannot write into body
	)
	flush := func() error {
		f, dispatch := Frame{Name: name, Data: data}, haveData
		name, data, haveData, owned = "", nil, false, false
		if !dispatch {
			return nil
		}
		return yield(f)
	}
	for rest := WithoutBOM(body); len(rest) > 0; {
		var line []byte
		line, rest, _ = CutLine(rest)
		switch {
		case len(line) == 0:
			if err := flush(); err != nil {
				return err
			}
		case line[0] == ':':
		case line[0] == '{' && !wire:
			if err := flush(); err != nil {
				return err
			}
			if err := yield(Frame{Data: line}); err != nil {
				return err
			}
		default:
			field, value := SplitField(line)
			switch string(field) {
			case "event":
				name = string(value)
			case "data":
				switch {
				case !haveData:
					data = value
				case !owned:
					data = append(bytes.Clone(data), '\n')
					data = append(data, value...)
					owned = true
				default:
					data = append(data, '\n')
					data = append(data, value...)
				}
				haveData = true
			}
		}
	}
	return flush()
}
