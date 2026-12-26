// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

import (
	"os"
	"strings"
	"testing"
	"time"
)

// TestFreeEditCanBeSavedInChrome: after Check the person ticks "I checked this text" and presses "Save the free edit".
// Ticking the box must leave Save pressable; typing in the text again must disable it until the next Check.
func TestFreeEditCanBeSavedInChrome(t *testing.T) {
	f := newChangeFix(t)
	s, addr, _ := liveServer(t, f.root, 10*time.Second, 30*time.Second)
	s.cfg.Rules, s.cfg.Setup, s.cfg.Machine = f.svc, f.svc, f.svc.Machine
	ref := f.ref(t, f.source).Ref
	c := placeChrome(t)
	tb := sweepTab(t, c, t.Name(), 1280, 900, "light")
	c.call(t, tb.session, "Page.navigate", map[string]any{"url": "http://" + addr + "/rules/change?c=" + ref + "&raw=1&view=full&t=tok123"})
	tb.until(t, "the editor", `document.readyState==='complete'&&!!document.getElementById('yaml-text')`)
	tb.eval(t, `(function(){var e=document.getElementById('yaml-text');e.value=e.value.replace('allow: [sh, git]','allow: [sh, git, cat]');e.dispatchEvent(new Event('input',{bubbles:true}));return ''})()`)
	tb.eval(t, `document.querySelector('#builder-edit button[value="check"]').click();''`)
	tb.until(t, "the checked text", `!!document.querySelector('input[name=ack]')`)
	save := `document.querySelector('#builder-change-save button[value=save]')`
	if tb.eval(t, save+`.disabled`) != "false" {
		t.Fatalf("Save is disabled right after Check")
	}
	tb.eval(t, `document.querySelector('input[name=ack]').click();''`)
	if tb.eval(t, save+`.disabled`) != "false" {
		t.Errorf("ticking \"I checked this text\" disabled Save the free edit")
	}
	tb.eval(t, `(function(){var e=document.getElementById('yaml-text');e.value=e.value+'\n# more\n';e.dispatchEvent(new Event('input',{bubbles:true}));return ''})()`)
	if tb.eval(t, save+`.disabled`) != "true" {
		t.Errorf("changing the text left Save enabled")
	}
	tb.eval(t, `(function(){var e=document.getElementById('yaml-text');e.value=e.value.replace('\n# more\n','');e.dispatchEvent(new Event('input',{bubbles:true}));return ''})()`)
	tb.eval(t, `document.querySelector('#builder-edit button[value="check"]').click();''`)
	tb.until(t, "the second check", `!!document.querySelector('input[name=ack]')&&!document.querySelector('input[name=ack]').checked`)
	tb.eval(t, `document.querySelector('input[name=ack]').click();''`)
	tb.eval(t, save+`.click();''`)
	tb.until(t, "the saved file", `!document.querySelector('input[name=ack]')`)
	got, err := os.ReadFile(f.source)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "allow: [sh, git, cat]") {
		t.Errorf("the free edit was not saved:\n%s", got)
	}
}
