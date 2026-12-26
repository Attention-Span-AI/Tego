// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"net/http"
	"strings"
	"testing"
)

// TestLogsKeyHelpNamesEscape: Escape closes a row opened in place (static/logs.js), so the Logs footer's Keys line and
// the Keyboard shortcuts disclosure say it beside j, k, Enter, o and /.
func TestLogsKeyHelpNamesEscape(t *testing.T) {
	s := newServer(t, fixture(t))
	c := login(t, s)
	w := do(s, "GET", "/logs", "127.0.0.1:8484", c)
	if w.Code != http.StatusOK {
		t.Fatalf("logs: %d", w.Code)
	}
	body := w.Body.String()
	for _, want := range []string{"<kbd>Esc</kbd> closes it", "Escape closes a row opened here"} {
		if !strings.Contains(body, want) {
			t.Errorf("the Logs page lacks %q", want)
		}
	}
}
