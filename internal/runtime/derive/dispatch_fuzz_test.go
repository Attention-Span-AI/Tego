// SPDX-License-Identifier: AGPL-3.0-only

package derive_test

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/attention-span-ai/tego/internal/runtime/derive"
	"github.com/attention-span-ai/tego/internal/runtime/derive/anthropic"
	"github.com/attention-span-ai/tego/internal/runtime/derive/openai"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// errorCounter is a log handler that counts the lines written at error level, which is where the dispatcher puts a
// panic it recovered.
type errorCounter struct{ n *atomic.Int64 }

func (errorCounter) Enabled(context.Context, slog.Level) bool { return true }
func (h errorCounter) Handle(_ context.Context, r slog.Record) error {
	if r.Level >= slog.LevelError {
		h.n.Add(1)
	}
	return nil
}
func (h errorCounter) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h errorCounter) WithGroup(string) slog.Handler      { return h }

// FuzzDispatcherHandle sends arbitrary requests and answers through the dispatcher with the real Anthropic and OpenAI
// parsers, as the forwarder and the uprobe path do. Every exchange derives without an error (R29: a body no parser
// can read is one unparsed decision, never a crash or an error), no parser panics even where the dispatcher would
// recover it (a recovered panic is a bug the parser's own fuzz target should have found), an unparsed decision
// carries one of the closed reasons and names no tool (it may stand beside the decisions of the half that was read),
// usage is never negative, and reading the same exchange twice gives the same facts.
func FuzzDispatcherHandle(f *testing.F) {
	for _, name := range []string{"anthropic/testdata/messages-response.json", "anthropic/testdata/messages-stream.sse"} {
		if b, err := os.ReadFile(name); err == nil {
			f.Add(uint8(0), uint16(200), "/v1/messages", strings.HasSuffix(name, ".sse"), []byte(`{"model":"m","max_tokens":9,"messages":[]}`), b)
		}
	}
	f.Add(uint8(1), uint16(200), "/v1/chat/completions", false, []byte(`{"model":"m","messages":[]}`),
		[]byte(`{"id":"c","object":"chat.completion","model":"m","choices":[{"message":{"role":"assistant","content":"x","tool_calls":[{"id":"t","type":"function","function":{"name":"n","arguments":"{}"}}]}}],"usage":{"prompt_tokens":3,"completion_tokens":4}}`))
	f.Add(uint8(1), uint16(200), "/v1/responses", true, []byte(`{"model":"m","stream":true}`),
		[]byte("event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"usage\":{\"input_tokens\":1,\"output_tokens\":2}}}\n\n"))
	f.Add(uint8(2), uint16(500), "/", false, []byte(nil), []byte("not json"))
	f.Add(uint8(0), uint16(200), "/v1/messages", false, []byte(`{`), []byte(`{"id":"m","usage":{"input_tokens":-1}}`))
	f.Fuzz(func(t *testing.T, which uint8, status uint16, path string, sse bool, reqBody, respBody []byte) {
		var panics atomic.Int64
		d := derive.NewDispatcher([]derive.Parser{anthropic.New("api.anthropic.com"), openai.New("api.openai.com")},
			derive.WithLogger(slog.New(errorCounter{&panics})))
		provider := [...]string{anthropic.Provider, openai.Provider, "unknown"}[int(which)%3]
		req := &derive.Message{Method: http.MethodPost, Path: path, Proto: "HTTP/1.1", Header: http.Header{}, Body: reqBody, Decoded: true}
		resp := &derive.Message{Status: 100 + int(status)%500, Header: http.Header{}, Body: respBody, SSE: sse, WireSSE: sse, Decoded: true}
		meta := derive.Meta{Run: "r-1", Source: record.SourceForwarder, Provider: provider, Host: "api.example.com"}
		first, err := d.Handle(req, resp, meta)
		if err != nil {
			t.Fatalf("Handle returned %v", err)
		}
		if got := panics.Load(); got != 0 {
			t.Fatalf("a parser panicked and the dispatcher recovered it (%d)", got)
		}
		for _, ev := range first.Events {
			if ev == nil {
				t.Fatal("a nil event")
			}
		}
		for _, dec := range first.Facts.Decisions {
			if !dec.Unparsed {
				continue
			}
			if dec.Tool != "" || dec.ToolUseID != "" || dec.InputHash != "" || dec.Text ||
				(dec.Why != derive.WhySchema && dec.Why != derive.WhyEncoding && dec.Why != derive.WhyH2) {
				t.Fatalf("unparsed decision %+v", dec)
			}
		}
		if u := first.Facts.Usage; u != nil && (u.Input < 0 || u.Output < 0 || u.CacheRead < 0 || u.CacheWrite < 0) {
			t.Fatalf("negative usage %+v", u)
		}
		second, err := d.Handle(req, resp, meta)
		if err != nil || !reflect.DeepEqual(first.Facts, second.Facts) {
			t.Fatalf("the same exchange derived twice differently: %+v then %+v (%v)", first.Facts, second.Facts, err)
		}
	})
}
