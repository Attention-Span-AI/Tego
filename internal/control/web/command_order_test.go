// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/control/rules"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

const commandOrderRun = "r-aaaa-0007-commands"

// TestACommandEntryIsOrderedByTheCompiledComparison is the change of a command entry end to end, with the real rule
// service: its compiles find a stand-in kubectl, and k2, a second name of its file, on the service's PATH. On the line of
// a kubectl command refused as unlisted (writeUnlistedRun), Allow next time at This command adds `kubectl set resources`
// beside `kubectl get`: the compiled comparison orders it as widening, so the Save asks the acknowledgement, and its Undo
// narrows, so the Undo asks none and is written without it. On the Change rules page, removing that entry narrows, and
// its Undo widens. An entry for k2 narrows what kubectl may do (the file is read as both, and k2 is held to its words)
// while it lets the program k2 start: mixed.
func TestACommandEntryIsOrderedByTheCompiledComparison(t *testing.T) {
	t.Parallel()
	root, base := t.TempDir(), t.TempDir()
	proj, home, bin := filepath.Join(base, "proj"), filepath.Join(base, "home"), filepath.Join(base, "bin")
	for _, d := range []string{proj, home, bin} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	kubectl := filepath.Join(bin, "kubectl")
	if err := os.WriteFile(kubectl, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("kubectl", filepath.Join(bin, "k2")); err != nil {
		t.Fatal(err)
	}
	contract := filepath.Join(proj, "agent.yaml")
	writeUnlistedRun(t, root, commandOrderRun, contract, kubectl)
	s := newServer(t, root)
	svc := &rules.Service{Ledger: root, Home: home, Machine: &config.Machine{Home: home}, PATH: bin + ":/usr/bin:/bin", Now: s.cfg.Now}
	s.cfg.Rules = svc
	c := login(t, s)
	line := "/runs/" + commandOrderRun + "/lines/1"
	addOnTheLine := func(t *testing.T) string {
		t.Helper()
		preview := do(s, "GET", line+"?a=allow&cmd=1", "127.0.0.1:8484", c).Body.String()
		_, check, _ := strings.Cut(preview, `id="act-check"`)
		if !strings.Contains(check, `title="The next run may do more">Widens</span>`) || !strings.Contains(check, `<input type="checkbox" name="ack"`) {
			t.Fatalf("adding kubectl set resources is not checked as a widening that asks:\n%s", check)
		}
		form := url.Values{"a": {"allow"}, "cmd": {"1"}, "csrf": {s.csrf}, "base": {baseOf(t, preview)}}
		// The widening Save posted as a form that never ticked the box is refused and writes nothing.
		before := readText(t, contract)
		if page := follow(t, s, c, post(s, line, form, own, "", c)); !strings.Contains(page, "Not saved · tick") || readText(t, contract) != before {
			t.Fatalf("the widening Save with no acknowledgement was not refused, and the contract is\n%s", readText(t, contract))
		}
		form.Set("ack", ackIn(t, preview))
		saved := follow(t, s, c, post(s, line, form, own, "", c))
		mustContain(t, "the saved state", saved, "ev-saved", `id="act-undo"`)
		if !strings.Contains(readText(t, contract), "    - kubectl set resources # from run "+commandOrderRun+" line #1") {
			t.Fatalf("the contract is\n%s", readText(t, contract))
		}
		_, undo, _ := strings.Cut(saved, `id="act-undo"`)
		undo, _, _ = strings.Cut(undo, "</form>")
		return undo
	}
	undo := addOnTheLine(t)
	if strings.Contains(undo, `name="ack"`) {
		t.Errorf("the Undo of the added command asks the acknowledgement, though it narrows:\n%s", undo)
	}
	id := regexp.MustCompile(`name="undo" value="([^"]+)"`).FindStringSubmatch(undo)
	newBase := regexp.MustCompile(`name="base" value="([^"]+)"`).FindStringSubmatch(undo)
	if id == nil || newBase == nil {
		t.Fatalf("no Undo id or base:\n%s", undo)
	}
	follow(t, s, c, post(s, line, url.Values{"csrf": {s.csrf}, "undo": {id[1]}, "base": {newBase[1]}}, own, "", c))
	if got := readText(t, contract); got != unlistedContract {
		t.Fatalf("the Undo posted with no acknowledgement did not give the text back:\n%s", got)
	}

	addOnTheLine(t)
	ref := func(t *testing.T) rules.ContractRef {
		t.Helper()
		cs, err := svc.Contracts()
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range cs {
			if r.Path == contract {
				return r
			}
		}
		t.Fatalf("no contract %s in %+v", contract, cs)
		return rules.ContractRef{}
	}
	r := ref(t)
	q := url.Values{"c": {r.Ref}, "base": {r.Base}, "op": {"remove"}, "key": {"exec.allow"}, "v": {"kubectl set resources"}}
	preview := do(s, "GET", "/rules/change/preview?"+q.Encode(), "127.0.0.1:8484", c).Body.String()
	if !strings.Contains(preview, "Narrows</span>") || strings.Contains(preview, `<input type="checkbox" name="ack"`) {
		t.Fatalf("removing kubectl set resources is not checked as a narrowing:\n%s", preview)
	}
	q.Set("ack", hiddenAckIn(t, preview))
	q.Set("csrf", s.csrf)
	saved := follow(t, s, c, post(s, "/rules/change", q, own, "", c))
	if strings.Contains(readText(t, contract), "kubectl set resources") {
		t.Fatalf("the removal was not written:\n%s", saved)
	}
	if !strings.Contains(revertForm(t, saved), `name="ack"`) {
		t.Errorf("the Undo of the removal does not ask the acknowledgement, though it widens:\n%s", revertForm(t, saved))
	}
	// Posted as the page's form without the box ticked, that Undo is refused and the entry stays removed.
	removed := readText(t, contract)
	undoID := regexp.MustCompile(`name="id" value="([^"]+)"`).FindStringSubmatch(saved)
	undoBase := regexp.MustCompile(`action="/rules/revert"[^>]*>(?:<[^>]+>)*?<input type="hidden" name="base" value="([0-9a-f]+)"`).FindStringSubmatch(saved)
	if undoID == nil || undoBase == nil {
		t.Fatalf("no Undo id or base on the Saved page:\n%s", saved)
	}
	undoForm := url.Values{"c": {r.Ref}, "id": {undoID[1]}, "base": {undoBase[1]}, "csrf": {s.csrf}}
	if page := follow(t, s, c, post(s, "/rules/revert", undoForm, own, "", c)); !strings.Contains(page, "Next run may do more") || readText(t, contract) != removed {
		t.Fatalf("the widening Undo with no acknowledgement was not refused, and the contract is\n%s", readText(t, contract))
	}

	r = ref(t)
	q = url.Values{"c": {r.Ref}, "base": {r.Base}, "op": {"add"}, "key": {"exec.allow"}, "v": {"k2 describe"}}
	preview = do(s, "GET", "/rules/change/preview?"+q.Encode(), "127.0.0.1:8484", c).Body.String()
	mustContain(t, "the preview of k2 describe", preview, "Mixed</span>", `<input type="checkbox" name="ack"`,
		"The arguments a program may run with: the next run may do less than before", "Programs it may run: the next run may do more than before")
}
