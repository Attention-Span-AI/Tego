// SPDX-License-Identifier: AGPL-3.0-only

package testutil

import "testing"

// The places GNOME's terminal (VTE 0.80) gave for the same bytes on 2026-12-26.
func TestCursorAfter(t *testing.T) {
	const three = "one\r\ntwo\r\nthree\r\n"
	for _, tc := range []struct {
		name, out    string
		line, column int
	}{
		{"text", three + "four", 3, 4},
		{"colours move nothing", "\x1b[1mone\x1b[0m\r\n", 1, 0},
		{"the alternate screen left on the main one", three + "\x1b[?1049l", 0, 0},
		{"the same with the place saved first", three + "\x1b7\x1b[?1049l", 3, 0},
		{"the alternate screen entered and left", three + "\x1b[?1049hfull\r\nscreen\x1b[?1049l", 3, 0},
		{"the same with a place saved on the alternate one", three + "\x1b[?1049hfull\r\nscreen\x1b7\x1b[?1049l", 3, 0},
		{"a sequence cut short", three + "\x1b[?10", 3, 0},
	} {
		if line, column := CursorAfter(tc.out); line != tc.line || column != tc.column {
			t.Errorf("%s: the cursor is at line %d, column %d; want %d, %d", tc.name, line, column, tc.line, tc.column)
		}
	}
}
