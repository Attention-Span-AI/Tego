// SPDX-License-Identifier: AGPL-3.0-only

package openai

import (
	"errors"
	"testing"

	"github.com/attention-span-ai/tego/internal/runtime/derive"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

const (
	azureChat      = "/openai/deployments/my-gpt/chat/completions?api-version=2024-10-21"
	azureV1Chat    = "/openai/v1/chat/completions"
	azureV1Respons = "/openai/v1/responses"
)

const chatAnswer = `{"id":"chatcmpl-9","model":"gpt-x-2026","choices":[{"index":0,"message":{"role":"assistant","content":"ok"}}],
"usage":{"prompt_tokens":12,"completion_tokens":7,"total_tokens":19,"prompt_tokens_details":{"cached_tokens":4}}}`

// Azure OpenAI answers have the shapes of the OpenAI APIs and its paths carry a prefix: the deployment form and the v1
// API are read, with the same mapping; a path of the OpenAI parser is not Azure's.
func TestAzurePathsAreReadAsOpenAI(t *testing.T) {
	p := NewAzure("res.openai.azure.com")
	if p.Provider() != AzureProvider || p.Version() != AzureParserVersion || len(p.Hosts()) != 1 {
		t.Fatalf("provider %q version %q hosts %v", p.Provider(), p.Version(), p.Hosts())
	}
	want := record.Usage{Input: 8, Output: 7, CacheRead: 4}
	for _, path := range []string{azureChat, azureV1Chat} {
		f, err := p.Parse(request(path, chatReq), answer(200, "application/json", chatAnswer))
		if err != nil || !sameUsage(f.Usage, want) || f.Model != "gpt-x-2026" || f.ParserVersion != AzureParserVersion {
			t.Errorf("%s: usage %+v model %q version %q err %v", path, f.Usage, f.Model, f.ParserVersion, err)
		}
	}
	resp := `{"id":"resp_1","model":"gpt-x","usage":{"input_tokens":10,"output_tokens":3,"input_tokens_details":{"cached_tokens":2}}}`
	f, err := p.Parse(request(azureV1Respons, `{"model":"my-gpt","input":"hi"}`), answer(200, "application/json", resp))
	if err != nil || !sameUsage(f.Usage, record.Usage{Input: 8, Output: 3, CacheRead: 2}) {
		t.Fatalf("responses: usage %+v err %v", f.Usage, err)
	}
}

func TestAzureAnswerThatNamesNoModelUsesTheRequests(t *testing.T) {
	body := `{"usage":{"prompt_tokens":1,"completion_tokens":2}}`
	f, err := NewAzure().Parse(request(azureChat, `{"model":"my-gpt","messages":[]}`), answer(200, "application/json", body))
	if err != nil || f.Model != "my-gpt" {
		t.Fatalf("model %q err %v", f.Model, err)
	}
}

func TestAzureSilentAndUnreadPaths(t *testing.T) {
	az, oa := NewAzure(), New()
	for _, tc := range []struct {
		method, target string
		azSilent       bool
	}{
		{"GET", "/openai/models?api-version=2024-10-21", true}, {"GET", "/openai/v1/models/gpt-x", true}, {"GET", "/", true},
		{"POST", azureChat, false}, {"POST", "/openai/deployments/d/embeddings", false}, {"POST", "/v1/chat/completions", false},
		{"POST", "/openai/deployments//chat/completions", false}, {"POST", "/openai/deployments/a/b/chat/completions", false},
	} {
		if az.Silent(tc.method, tc.target) != tc.azSilent {
			t.Errorf("azure %s %s: silent %v", tc.method, tc.target, !tc.azSilent)
		}
	}
	// The openai parser reads the endpoint under any prefix, Azure's among them; the azure parser reads its own paths
	// only: an answer of another is an unread path, which fails closed.
	if f, err := oa.Parse(request(azureChat, chatReq), answer(200, "application/json", chatAnswer)); err != nil || f.Usage == nil {
		t.Errorf("the openai parser did not read an Azure path: %+v %v", f, err)
	}
	if _, err := az.Parse(request(ChatCompletionsPath, chatReq), answer(200, "application/json", chatAnswer)); !errors.Is(err, derive.ErrSchema) {
		t.Errorf("the azure parser read an OpenAI path: %v", err)
	}
	if _, err := az.Parse(request("/openai/deployments/d/embeddings", `{}`), answer(200, "application/json", chatAnswer)); !errors.Is(err, derive.ErrSchema) {
		t.Errorf("the azure parser read an embeddings path: %v", err)
	}
}

// A streamed Azure chat completion states usage only when the client asked for it, as OpenAI's does, and a stream that
// does not is the answer whose spend cannot be read, with the note that says what to change.
func TestAzureStream(t *testing.T) {
	with := "data: {\"id\":\"c\",\"model\":\"m\",\"choices\":[{\"delta\":{\"content\":\"a\"}}]}\n\n" +
		"data: {\"id\":\"c\",\"model\":\"m\",\"choices\":[],\"usage\":{\"prompt_tokens\":5,\"completion_tokens\":2}}\n\ndata: [DONE]\n\n"
	f, err := NewAzure().Parse(request(azureV1Chat, chatReq), answer(200, "text/event-stream", with))
	if err != nil || !sameUsage(f.Usage, record.Usage{Input: 5, Output: 2}) || !f.Stream {
		t.Fatalf("usage %+v err %v", f.Usage, err)
	}
	without := "data: {\"id\":\"c\",\"model\":\"m\",\"choices\":[{\"delta\":{\"content\":\"a\"}}]}\n\ndata: [DONE]\n\n"
	_, err = NewAzure().Parse(request(azureV1Chat, chatReq), answer(200, "text/event-stream", without))
	if !errors.Is(err, derive.ErrSchema) || noteOf(err) != derive.NoteStreamWithoutUsage {
		t.Fatalf("err = %v note %q", err, noteOf(err))
	}
}

// Mistral's chat completions are the Chat Completions API's, under provider mistral.
func TestMistralChatCompletions(t *testing.T) {
	p := NewMistral("api.mistral.ai")
	if p.Provider() != MistralProvider || p.Version() != MistralParserVersion {
		t.Fatalf("provider %q version %q", p.Provider(), p.Version())
	}
	f, err := p.Parse(request(ChatCompletionsPath, chatReq), answer(200, "application/json", chatAnswer))
	if err != nil || !sameUsage(f.Usage, record.Usage{Input: 8, Output: 7, CacheRead: 4}) || f.ParserVersion != MistralParserVersion {
		t.Fatalf("usage %+v version %q err %v", f.Usage, f.ParserVersion, err)
	}
}

// Mistral's tool call has an optional id and arguments that may be an object: a call the reader does not take with
// certainty keeps the usage and records one unparsed decision.
func TestMistralToolCallWithObjectArgumentsKeepsUsage(t *testing.T) {
	body := `{"id":"c","model":"m","choices":[{"index":0,"message":{"role":"assistant","tool_calls":[{"type":"function","index":0,"function":{"name":"f","arguments":{"a":1}}}]}}],
"usage":{"prompt_tokens":3,"completion_tokens":4,"total_tokens":7}}`
	f, err := NewMistral().Parse(request(ChatCompletionsPath, chatReq), answer(200, "application/json", body))
	if err != nil || !sameUsage(f.Usage, record.Usage{Input: 3, Output: 4}) {
		t.Fatalf("usage %+v err %v", f.Usage, err)
	}
	if len(f.Decisions) != 1 || !f.Decisions[0].Unparsed {
		t.Fatalf("decisions = %+v", f.Decisions)
	}
}

// Each variant is dispatched to by its own provider name.
func TestVariantsDispatchByProvider(t *testing.T) {
	d := derive.NewDispatcher([]derive.Parser{New(), NewAzure("a.example"), NewMistral("m.example")})
	for provider, path := range map[string]string{"azure": azureV1Chat, "mistral": ChatCompletionsPath, "openai": ChatCompletionsPath} {
		res, err := d.Handle(request(path, chatReq), answer(200, "application/json", chatAnswer), derive.Meta{Run: "r", Provider: provider})
		if err != nil || res.Facts.Usage == nil || res.Facts.Unmetered {
			t.Errorf("%s: facts %+v err %v", provider, res.Facts, err)
		}
	}
	res, _ := d.Handle(request(azureChat, chatReq), answer(200, "application/json", `<html>`), derive.Meta{Run: "r", Provider: "azure"})
	if !res.Facts.Unmetered {
		t.Error("an unreadable Azure answer is unmetered")
	}
}
