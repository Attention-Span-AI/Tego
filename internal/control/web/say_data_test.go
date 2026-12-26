// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"html"
	"regexp"
	"strings"
	"testing"
)

// TestPagesThatNameTheirCountForAScreenReaderDo: place.js
// says the chosen item of a control and then the first of `main [data-say]`, Logs' #h-res, Runs' pager line or a run
// timeline's rows line, in a polite status region, after a view changes in place. The pages that carry data-say do carry
// words in it, never an empty element (a view change would then say only the chosen item), and Rules, Detections and
// Runs are among them. What a screen reader makes of the region is a person's to hear; the region itself, and its place
// in the accessibility tree, is TestViewChangeIsSaidInChrome's.
func TestPagesThatNameTheirCountForAScreenReaderDo(t *testing.T) {
	s := newServer(t, fixture(t))
	c := login(t, s)
	tags := regexp.MustCompile(`(?s)<[^>]*>`)
	word := regexp.MustCompile(`[0-9A-Za-z]`)
	for _, path := range []string{"/runs", "/rules", "/detections"} {
		page := get(t, s, c, path)
		n := 0
		for rest := page; ; {
			i := strings.Index(rest, " data-say")
			if i < 0 {
				break
			}
			open := strings.LastIndex(rest[:i], "<")
			name := strings.Fields(rest[open+1 : i])[0]
			end := strings.Index(rest[i:], ">")
			body := rest[i+end+1:]
			if j := strings.Index(body, "</"+name+">"); j >= 0 {
				body = body[:j]
			}
			text := strings.Join(strings.Fields(html.UnescapeString(tags.ReplaceAllString(body, " "))), " ")
			if !word.MatchString(text) {
				t.Errorf("%s: a data-say <%s> has no words: %q", path, name, text)
			}
			n++
			rest = rest[i+end+1:]
		}
		if n == 0 {
			t.Errorf("%s has no data-say element: a view change on it says only the chosen item", path)
		}
	}
}
