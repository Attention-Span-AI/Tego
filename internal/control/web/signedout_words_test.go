// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"net/http"
	"strings"
	"testing"
)

// The plain 401 and 421 lines are the first thing a person sees when a link or a forward is wrong. They name the one
// command a person has typed (tego dashboard, which on Linux prints the link), never tego-control, and the 401 says a
// restart makes a new link.
func TestSignedOutAndWrongHostLinesNameTegoDashboard(t *testing.T) {
	s := newServer(t, fixture(t))
	for name, host := range map[string]string{"401": "127.0.0.1:8484", "421": "evil.example:8484"} {
		body := do(s, "GET", "/", host, nil).Body.String()
		if strings.Contains(body, "tego-control") || strings.Contains(body, "opens it") {
			t.Errorf("%s names tego-control or says tego dashboard opens it: %q", name, body)
		}
		if !strings.Contains(body, "tego dashboard") {
			t.Errorf("%s does not name tego dashboard: %q", name, body)
		}
	}
	if w := do(s, "GET", "/", "127.0.0.1:8484", nil); w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "new link") {
		t.Errorf("the 401 line does not say a restart makes a new link: %d %q", w.Code, w.Body.String())
	}
}
