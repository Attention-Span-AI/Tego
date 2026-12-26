// SPDX-License-Identifier: AGPL-3.0-only

package derive_test

import (
	"errors"
	"net/http"
	"testing"

	"github.com/attention-span-ai/tego/internal/runtime/derive"
	"github.com/attention-span-ai/tego/internal/runtime/derive/bedrock"
	"github.com/attention-span-ai/tego/internal/runtime/derive/cohere"
	"github.com/attention-span-ai/tego/internal/runtime/derive/gemini"
	"github.com/attention-span-ai/tego/internal/runtime/derive/ollama"
	"github.com/attention-span-ai/tego/internal/runtime/derive/openai"
)

// providerTarget is one parser the budgets' other providers added, with a path it reads.
type providerTarget struct {
	parser derive.Parser
	method string
	path   string
}

var providerTargets = []providerTarget{
	{gemini.New(), "POST", "/v1beta/models/m:generateContent"},
	{gemini.New(), "POST", "/v1beta/models/m:streamGenerateContent"},
	{bedrock.New(), "POST", "/model/m/converse"},
	{bedrock.New(), "POST", "/model/m/converse-stream"},
	{ollama.New(), "POST", "/api/chat"},
	{ollama.New(), "POST", "/api/generate"},
	{cohere.New(), "POST", "/v2/chat"},
	{openai.NewAzure(), "POST", "/openai/v1/chat/completions"},
	{openai.NewAzure(), "POST", "/openai/v1/responses"},
	{openai.NewMistral(), "POST", "/v1/chat/completions"},
}

// FuzzOtherProviderParsers holds the properties of every reading of network-controlled bytes (§9 Fuzzing) for the
// parsers of Gemini, Bedrock, Ollama, Cohere, Azure OpenAI and Mistral: no panic whatever the body, a failure is a schema
// or encoding error with no usage beside it, a cut-short answer is never accepted, and an accepted usage holds no
// negative count and no count past what a sum of them can hold.
func FuzzOtherProviderParsers(f *testing.F) {
	for _, s := range []string{
		``, `{}`, `[]`, `null`, `{"usageMetadata":{"promptTokenCount":3,"totalTokenCount":3}}`,
		`{"usage":{"inputTokens":1,"outputTokens":2}}`, `{"done":true,"prompt_eval_count":1,"eval_count":2}`,
		`{"usage":{"billed_units":{"input_tokens":1,"output_tokens":2}}}`, `{"usage":{"prompt_tokens":1,"completion_tokens":2}}`,
		"data: {\"usageMetadata\":{}}\n\n", "event: message-end\ndata: {\"type\":\"message-end\"}\n\n",
		"\x00\x00\x00\x10\x00\x00\x00\x00", `[{"usageMetadata":{"promptTokenCount":-1}}]`,
	} {
		for i := range providerTargets {
			f.Add(uint8(i), uint8(0), []byte(s))
		}
	}
	f.Fuzz(func(t *testing.T, which, flags uint8, body []byte) {
		tg := providerTargets[int(which)%len(providerTargets)]
		cut := flags&1 != 0
		req := &derive.Message{Method: tg.method, Path: tg.path, Body: []byte(`{"model":"m"}`), Decoded: true, Header: http.Header{}}
		resp := &derive.Message{Status: 200, Header: http.Header{}, Body: body, Decoded: true, Truncated: cut,
			SSE: flags&2 != 0, WireSSE: flags&2 != 0}
		facts, err := tg.parser.Parse(req, resp)
		if err != nil {
			if !errors.Is(err, derive.ErrSchema) && !errors.Is(err, derive.ErrEncoding) {
				t.Fatalf("%s %s failed with %v, neither a schema nor an encoding error", tg.parser.Provider(), tg.path, err)
			}
			if facts.Usage != nil {
				t.Fatalf("%s %s returned usage %+v beside the error %v", tg.parser.Provider(), tg.path, *facts.Usage, err)
			}
			return
		}
		if cut && facts.Usage != nil {
			t.Fatalf("%s %s accepted a truncated answer: %+v", tg.parser.Provider(), tg.path, *facts.Usage)
		}
		if u := facts.Usage; u != nil {
			const limit = 1 << 41
			for _, n := range []int{u.Input, u.Output, u.CacheRead, u.CacheWrite, u.CacheWrite1h} {
				if n < 0 || n > limit {
					t.Fatalf("%s %s accepted usage %+v", tg.parser.Provider(), tg.path, *u)
				}
			}
			if u.CacheWrite1h > u.CacheWrite {
				t.Fatalf("%s %s: %d 1-hour writes of %d", tg.parser.Provider(), tg.path, u.CacheWrite1h, u.CacheWrite)
			}
		}
	})
}
