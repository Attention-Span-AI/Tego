// SPDX-License-Identifier: AGPL-3.0-only

package anthropic

import (
	"net/http"
	"testing"

	"github.com/attention-span-ai/tego/internal/runtime/derive"
)

// A client whose base address is expected to end in /v1 posts to /messages when it is given one without: the Vercel
// AI SDK's Anthropic provider does, at the address Tego sets. On a declared host a POST there is read as the Messages
// API, so its tokens are counted; before, its spend was unknown. Nothing else changes: the other methods and the
// paths around it, and Anthropic's own host, are read as before.
func TestPostToShortMessagesPathIsCounted(t *testing.T) {
	const gw = "gateway.example.com"
	d := derive.NewDispatcher([]derive.Parser{New(gw)})
	turn := `{"id":"msg_1","type":"message","role":"assistant","model":"claude-opus-5","content":[],` +
		`"stop_reason":"end_turn","usage":{"input_tokens":150000,"output_tokens":9}}`
	read := func(method, path, host, body string) derive.Facts {
		t.Helper()
		req := request([]byte(`{"model":"claude-opus-5","max_tokens":64,"messages":[]}`))
		req.Method, req.Path = method, path
		res, err := d.Handle(req, response([]byte(body), "application/json"), derive.Meta{Provider: "anthropic", Host: host})
		if err != nil {
			t.Fatal(err)
		}
		return res.Facts
	}
	for _, p := range []string{"/messages", "/messages?beta=true", "/messages/"} {
		if f := read(http.MethodPost, p, gw, turn); f.Usage == nil || f.Usage.Input != 150000 || f.Unmetered {
			t.Errorf("POST %s: facts %+v, want the turn's usage", p, f)
		}
		if f := read(http.MethodPost, p, gw, `{"ok":true}`); !f.Unmetered {
			t.Errorf("POST %s answered by something else: facts %+v, want unmetered", p, f)
		}
		if d.Silent("anthropic", gw, http.MethodPost, p) {
			t.Errorf("POST %s: silent", p)
		}
	}
	for _, c := range []struct{ method, path string }{
		{http.MethodGet, "/messages"}, {http.MethodPut, "/messages"}, {http.MethodPost, "/Messages"},
		{http.MethodPost, "/messages/batches"}, {http.MethodPost, "/messages;x"}, {http.MethodPost, "/anthropic/messages"},
	} {
		if f := read(c.method, c.path, gw, turn); f.Usage != nil || !f.Unmetered {
			t.Errorf("%s %s: facts %+v, want a path the parser does not read", c.method, c.path, f)
		}
	}
	if !d.Silent("anthropic", "api.anthropic.com", http.MethodPost, "/messages") {
		t.Error("POST /messages on api.anthropic.com, which serves no such path, is not silent")
	}
}
