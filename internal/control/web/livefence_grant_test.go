// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/liveblock"
)

// TestGrantHasItsOwnAddressAndWords: new access in a run's fence is granted, not lifted, and the dashboard says so
// everywhere the person meets it: the Rules page's Grant… form goes to /runs/<run>/grant, the preview there and its
// confirm post to the same address, and its notices say grant; a refused program's Lift… keeps /lift and its words.
// The old address still answers for either, as a link kept from before does.
func TestGrantHasItsOwnAddressAndWords(t *testing.T) {
	t.Parallel()
	s, c, dir := liveFenceServer(t)
	run := "/runs/" + adjRun
	forms := regexp.MustCompile(`<form class="lf-form" method="get" action="([^"]+)" aria-label="([^"]+)">`)
	rows := map[string]string{}
	for _, m := range forms.FindAllStringSubmatch(get(t, s, c, "/rules?run="+url.QueryEscape(adjRun)), -1) {
		rows[m[2]] = m[1]
	}
	if got := rows["Grant: Read /srv/exports"]; got != run+"/grant" {
		t.Errorf("the Rules page's Grant… form goes to %q, want %q (forms %v)", got, run+"/grant", rows)
	}
	if got := rows["Lift: Run /usr/bin/psql"]; got != run+"/lift" {
		t.Errorf("the Rules page's Lift… form goes to %q, want %q (forms %v)", got, run+"/lift", rows)
	}

	_, body := previewForm(t, s, c, run+"/grant?kind=read&value=/srv/exports&for=perm")
	mustContain(t, "the grant preview", body, `action="`+run+`/grant"`, "Grant now", "The grant has no end on this run")
	if strings.Contains(body, "The lift has no end") {
		t.Error("a grant's preview says the lift has no end")
	}
	_, body = previewForm(t, s, c, run+"/lift?kind=exec&value=/usr/bin/psql&for=perm")
	mustContain(t, "the lift preview", body, `action="`+run+`/lift"`, "Lift now", "The lift has no end on this run")

	// The old address still takes a grant's preview, and its confirm goes to the new one.
	form, body := previewForm(t, s, c, run+"/lift?kind=read&value=/srv/exports&for=1h")
	mustContain(t, "a grant previewed at the old address", body, `action="`+run+`/grant"`, "tego grant "+adjRun+" read /srv/exports --for 1h")

	form.Set("understand", "yes")
	got := post(s, run+"/grant", form, own, "", c)
	if got.Code == 404 || got.Code == 405 {
		t.Fatalf("POST %s/grant answered %d", run, got.Code)
	}
	if ch := overlayChanges(t, dir); len(ch) != 1 || ch[0].Op != liveblock.OpLift || ch[0].Value != "/srv/exports" {
		t.Fatalf("the confirm at /grant wrote %+v, want the grant as a lift of read /srv/exports", ch)
	}
}

// TestGrantAndLiftSayTheirOwnVerbWhenTheyCannotBeDone: the words a preview and a confirm give when the dashboard has
// no rule service, and when the run is not running, name the verb the person chose.
func TestGrantAndLiftSayTheirOwnVerbWhenTheyCannotBeDone(t *testing.T) {
	t.Parallel()
	s, c, _ := liveFenceServer(t)
	s.cfg.Rules = nil
	run := "/runs/" + adjRun
	_, body := previewForm(t, s, c, run+"/grant?kind=read&value=/srv/exports&for=1h")
	mustContain(t, "a grant without a rule service", body, "Granting is off here · use tego grant")
	_, body = previewForm(t, s, c, run+"/lift?kind=exec&value=/usr/bin/psql&for=1h")
	mustContain(t, "a lift without a rule service", body, "Lifting is off here · use tego lift")
	form := url.Values{"csrf": {s.csrf}, "kind": {"read"}, "value": {"/srv/exports"}, "understand": {"yes"}}
	mustContain(t, "a grant's confirm without a rule service", follow(t, s, c, post(s, run+"/grant", form, own, "", c)),
		"cannot confirm a grant. Use tego grant in a terminal.")
	form.Set("kind", "exec")
	form.Set("value", "/usr/bin/psql")
	mustContain(t, "a lift's confirm without a rule service", follow(t, s, c, post(s, run+"/lift", form, own, "", c)),
		"cannot confirm a lift. Use tego lift in a terminal.")
}

// TestAFenceAddressEndsInOneVerb: an address names its run by what is left once the one verb it ends with is taken
// off. /runs/x/grant/lift is run "x/grant" asked to lift, and /runs/x/lift/grant is run "x/lift" asked to grant: neither
// names run x, and the dashboard answers 404, no such run.
func TestAFenceAddressEndsInOneVerb(t *testing.T) {
	for address, want := range map[string]string{
		"/runs/x/lift":       "x",
		"/runs/x/grant":      "x",
		"/runs/x/grant/lift": "x/grant",
		"/runs/x/lift/grant": "x/lift",
	} {
		if got := fenceRunOf(address); got != want {
			t.Errorf("fenceRunOf(%q) = %q, want %q", address, got, want)
		}
	}
	s, c, _ := liveFenceServer(t)
	for _, address := range []string{"/runs/" + adjRun + "/grant/lift", "/runs/" + adjRun + "/lift/grant"} {
		w := doRaw(s, "GET", address+"?kind=read&value=/srv/exports&for=perm", "127.0.0.1:8484", c)
		if body := w.Body.String(); w.Code != http.StatusNotFound || !strings.Contains(body, "No such run") || strings.Contains(body, "Grant now") || strings.Contains(body, "Lift now") {
			t.Errorf("GET %s answered %d, want 404 \"No such run\" and no change offered on run %s", address, w.Code, adjRun)
		}
	}
}
