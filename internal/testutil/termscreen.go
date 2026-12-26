// SPDX-License-Identifier: AGPL-3.0-only

package testutil

import "strings"

// CursorAfter is the line and the column, from 0, where a terminal's cursor stands after out was written to it. It knows
// as much of a terminal as a reset after a full-screen program needs: two screens, each with its own cursor and its own
// saved one (ESC 7), and the alternate screen entered and left (?1049h, ?1049l). Leaving it puts the main screen's cursor
// back to its saved place even when the main screen was on already, and to the top left where nothing was saved, as
// xterm, GNOME's terminals and the Windows console do. Other sequences move nothing here.
func CursorAfter(out string) (line, column int) {
	type place struct{ line, column int }
	var at, saved [2]place // the main screen, the alternate one
	on := 0
	for len(out) > 0 {
		size := 1
		switch {
		case strings.HasPrefix(out, "\x1b7"):
			size = 2
			saved[on] = at[on]
		case strings.HasPrefix(out, "\x1b["):
			size = len(out)
			if i := strings.IndexFunc(out[2:], func(r rune) bool { return r >= '@' && r <= '~' }); i >= 0 {
				size = 2 + i + 1
			}
			switch out[:size] {
			case "\x1b[?1049h":
				saved[0], on = at[0], 1
			case "\x1b[?1049l":
				at[0], on = saved[0], 0
			}
		case out[0] == '\r':
			at[on].column = 0
		case out[0] == '\n':
			at[on].line++
		default:
			at[on].column++
		}
		out = out[size:]
	}
	return at[on].line, at[on].column
}
