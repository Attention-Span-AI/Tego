// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"html"
	"regexp"
	"strings"
	"testing"
)

// TestLinePageSaysEachFactOnce (C113): "Decided by" is on the line page once (the decision, not again as a field of
// Every field), and the target is written with the run's home as ~/ in the What happened panel as it is in the
// decision, with the full path in its title.
func TestLinePageSaysEachFactOnce(t *testing.T) {
	s := newServer(t, pw3Fixture(t))
	c := login(t, s)
	page := get(t, s, c, "/runs/"+pw3Enf+"/lines/1")
	if n := strings.Count(page, "Decided by"); n != 1 {
		t.Errorf("the line page says Decided by %d times, want once", n)
	}
	mustContain(t, "the target", page, `<span class="mono ev-wrap" title="/w/x/home/.ssh/id_rsa">~/.ssh/id_rsa</span>`)
}

// TestWatchedLinePageUsesPlainActionWords (C119): the panel on a watched run's line page is headed in plain words,
// and no page names it by its old label.
func TestWatchedLinePageUsesPlainActionWords(t *testing.T) {
	t.Parallel()
	s := newServer(t, pw3Fixture(t))
	c := login(t, s)
	for _, run := range []string{pw3Watch, pw3Enf} {
		page := get(t, s, c, "/runs/"+run+"/lines/1")
		mustContain(t, run+" line page", page, `<h2 id="h-act">What to do about this</h2>`)
		if strings.Contains(page, "Act on this") {
			t.Errorf("%s line page still says Act on this", run)
		}
	}
}

// TestLongHostIdentityIsRecoverable (C112): a computer name too long for the header is cut there, and its whole
// name is one click away, visible and selectable as text; a short name has no such control.
func TestLongHostIdentityIsRecoverable(t *testing.T) {
	s := newServer(t, pw3Fixture(t))
	c := login(t, s)
	const long = "build-workstation-17.engineering.example-corp.internal"
	s.host = long
	page := get(t, s, c, "/")
	mustContain(t, "the header", page, `<details class="host-more"><summary>Whole name</summary>`, `translate="no" tabindex="0">`+long+`</code>`)
	s.host = "laptop"
	if page = get(t, s, c, "/"); strings.Contains(page, "host-more") {
		t.Error("a short name offers a whole-name control")
	}
}

// TestAskDeniedLinePageHasOneDecidedBy (night-dash line page, ST-10): the line a person's "no" refused (the 1:40 line
// of the demo: an fs.ask_read entry, answered from the dashboard) says "Decided by" once, in the decision, and not again
// as a field of Every field or of the question. The long rule key is written in the decision's sentence, the Rule row and
// the question's "asked by": three places, one fact each, and not more.
func TestAskDeniedLinePageHasOneDecidedBy(t *testing.T) {
	root, _ := factsFixture(t)
	s := newServer(t, root)
	c := login(t, s)
	const key = "fs.ask_read[./c/]"
	page := get(t, s, c, "/runs/"+factsRun+"/lines/7")
	visible := folds.ReplaceAllString(page, "")
	if n := strings.Count(visible, "Decided by"); n != 1 {
		t.Errorf("the line page says Decided by %d times, want once", n)
	}
	shown := regexp.MustCompile(`title="[^"]*"`).ReplaceAllString(visible, "") // the key in full stays in titles
	if n := strings.Count(shown, key); n != 1 {
		t.Errorf("the rule key %s is written %d times outside the folds, want once (the Rule row)", key, n)
	}
	const short = `fs.ask_read "./c/"`
	mustContain(t, "the short form", html.UnescapeString(visible), `id="ev-rule"`, short, `<a class="link mono ev-wrap" href="#ev-rule" title="`+key+`">`+short+`</a>`)
}
