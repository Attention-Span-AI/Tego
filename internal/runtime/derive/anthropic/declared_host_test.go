// SPDX-License-Identifier: AGPL-3.0-only

package anthropic

import (
	"testing"

	"github.com/attention-span-ai/tego/internal/runtime/derive"
)

// TestDeclaredHostPathsOutsideV1FailClosed: "outside /v1 is silent" is a fact
// about api.anthropic.com. A models[] entry declaring provider anthropic on a gateway reaches Claude under a
// prefix of the gateway's own; there a Messages call outside /v1 was silent, metered at zero and never
// reported unmetered, so a token or cost budget went unenforced with nothing to say so.
func TestDeclaredHostPathsOutsideV1FailClosed(t *testing.T) {
	const gw = "gateway.example.com"
	d := derive.NewDispatcher([]derive.Parser{New(gw)})
	turn := `{"id":"msg_1","type":"message","role":"assistant","model":"claude-opus-5","content":[],` +
		`"stop_reason":"end_turn","usage":{"input_tokens":150000,"output_tokens":9}}`
	for _, p := range []string{"/model/claude-opus-5/invoke-with-response-stream", "/api/anthropic/V1;x/messages",
		"/v2/messages", "/anthropic/messages", "/anthropic/v1/messages/batches", "/api;x/v1/messages",
		// After one decode a remaining percent escape is still ambiguous. A gateway
		// that decodes again may serve a billed API; it cannot be free telemetry (R25).
		"/api/%2576%2531/messages", "/api/%2576%2531/models", "/api/%252Fv1/messages"} {
		for _, meta := range []derive.Meta{{Provider: "anthropic", Host: gw}, {Host: gw}, {Provider: "anthropic"}} {
			if d.Silent(meta.Provider, meta.Host, "POST", p) {
				t.Errorf("%s on %q: silent, want a path the parser does not read", p, meta.Host)
			}
			req := request([]byte(`{"model":"claude-opus-5","max_tokens":64,"messages":[]}`))
			req.Path = p
			res, err := d.Handle(req, response([]byte(turn), "application/json"), meta)
			if err != nil {
				t.Fatal(err)
			}
			if !res.Facts.Unmetered {
				t.Errorf("%s on %q: answered 2xx and not unmetered (facts %+v)", p, meta.Host, res.Facts)
			}
		}
	}
	// The Messages API under a gateway's own prefix is read for its usage, and an answer there that states none is
	// unmetered as on any path.
	for _, p := range []string{"/anthropic/v1/messages", "/api/v1/messages", "/inference/v1/messages?beta=true",
		"/v1/account/gateway/anthropic/v1/messages"} {
		for body, metered := range map[string]bool{turn: true, `{"id":"msg_1","type":"message"}`: false} {
			req := request([]byte(`{"model":"claude-opus-5","max_tokens":64,"messages":[]}`))
			req.Path = p
			res, err := d.Handle(req, response([]byte(body), "application/json"), derive.Meta{Provider: "anthropic", Host: gw})
			if err != nil {
				t.Fatal(err)
			}
			if counted := res.Facts.Usage != nil && res.Facts.Usage.Input == 150000; counted != metered || res.Facts.Unmetered == metered {
				t.Errorf("%s: counted %v, unmetered %v, want metered %v (facts %+v)", p, counted, res.Facts.Unmetered, metered, res.Facts)
			}
		}
		if d.Silent("anthropic", gw, "POST", p) {
			t.Errorf("%s: silent", p)
		}
	}
	if !d.Silent("anthropic", gw, "POST", "/anthropic/v1/messages/count_tokens") {
		t.Error("token counting under a prefix is not silent")
	}
	// A harness's telemetry and the root path stay silent on a declared host, and Anthropic's own host keeps
	// reading everything outside /v1 as silent.
	for _, p := range []string{"/", "/api/event_logging/batch", "/API/oauth/profile"} {
		if !d.Silent("anthropic", gw, "POST", p) {
			t.Errorf("%s on the declared host: not silent", p)
		}
	}
	for _, p := range []string{"/anthropic/v1/messages", "/api/hello", "/health"} {
		if !d.Silent("anthropic", "api.anthropic.com", "POST", p) {
			t.Errorf("%s on api.anthropic.com: not silent", p)
		}
	}
}
