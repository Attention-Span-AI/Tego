// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

// event is one line of `go test -json`, the fields this tool reads.
type event struct {
	Action      string
	Package     string
	Test        string
	Output      string
	Elapsed     *float64 // absent from a stream that test2json converted without live timestamps
	ImportPath  string   // build-output and build-fail events name the package build, not the package
	FailedBuild string   // a package's own fail event names the build that failed
}

// readStream calls fn for every test event of r; a line that is not one (a message from go itself on a mixed stream,
// bytes that are not UTF-8) is skipped. cut reports a last line cut off before its newline that starts like an event
// but does not parse.
func readStream(r io.Reader, fn func(ev *event)) (cut bool, err error) {
	br := bufio.NewReaderSize(r, 1<<20)
	for {
		line, rerr := br.ReadBytes('\n')
		if ev := parseEvent(line); ev != nil {
			fn(ev)
		} else if rerr != nil && len(bytes.TrimSpace(line)) > 0 && bytes.TrimSpace(line)[0] == '{' {
			cut = true
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return cut, nil
			}
			return cut, rerr
		}
	}
}

// parseEvent returns the event a line holds, or nil when the line is not one.
func parseEvent(line []byte) *event {
	line = bytes.TrimSpace(line)
	if len(line) == 0 || line[0] != '{' {
		return nil
	}
	var ev event
	if json.Unmarshal(line, &ev) != nil || ev.Action == "" {
		return nil
	}
	return &ev
}
