// SPDX-License-Identifier: AGPL-3.0-only

package gemini

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/runtime/derive"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

const (
	betaPath   = "/v1beta/models/gemini-test-1.0:generateContent"
	streamPath = "/v1beta/models/gemini-test-1.0:streamGenerateContent?alt=sse"
)

func golden(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func exchange(path, contentType, body string, status int) (*derive.Message, *derive.Message) {
	h := http.Header{}
	h.Set("Content-Type", contentType)
	sseBody := strings.HasPrefix(contentType, "text/event-stream")
	return &derive.Message{Method: "POST", Path: path, Body: []byte(`{}`), Decoded: true, Header: http.Header{}},
		&derive.Message{Status: status, Header: h, Body: []byte(body), Decoded: true, SSE: sseBody, WireSSE: sseBody}
}

func parse(t *testing.T, path, contentType, body string, status int) (derive.Facts, error) {
	t.Helper()
	req, resp := exchange(path, contentType, body, status)
	return New().Parse(req, resp)
}

func noteOf(err error) string {
	var n derive.UnmeteredNoter
	if errors.As(err, &n) {
		return n.UnmeteredNote()
	}
	return ""
}

// A whole answer: the prompt minus its cached part plus the tool-use prompt is the input, the cached part the cache
// read, and the candidates plus the thoughts (billed as output, counted apart by the API) the output.
func TestWholeAnswerUsage(t *testing.T) {
	f, err := parse(t, betaPath, "application/json", golden(t, "v1beta-whole.json"), 200)
	if err != nil {
		t.Fatal(err)
	}
	want := record.Usage{Input: 120 - 100 + 5, Output: 30 + 40, CacheRead: 100}
	if f.Usage == nil || !reflect.DeepEqual(*f.Usage, want) {
		t.Fatalf("usage = %+v, want %+v", f.Usage, want)
	}
	if f.Model != "gemini-test-1.0" || f.ResponseID != "resp-whole-1" || f.Stream || len(f.Decisions) != 0 {
		t.Fatalf("facts = %+v", f)
	}
}

// A stream in either framing the API may use is counted by its last chunk, which carries the totals; the first chunk's
// smaller counts are not added to it.
func TestStreamUsageInBothFramings(t *testing.T) {
	for _, tc := range []struct {
		name, contentType, file string
		want                    record.Usage
	}{
		{"server-sent events", "text/event-stream", "v1beta-stream.sse", record.Usage{Input: 50, Output: 8 + 12}},
		{"JSON array", "application/json", "v1-stream-array.json", record.Usage{Input: 9, Output: 3}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, err := parse(t, streamPath, tc.contentType, golden(t, tc.file), 200)
			if err != nil {
				t.Fatal(err)
			}
			if f.Usage == nil || !reflect.DeepEqual(*f.Usage, tc.want) || !f.Stream {
				t.Fatalf("usage = %+v stream = %v, want %+v", f.Usage, f.Stream, tc.want)
			}
		})
	}
}

// The model of an answer that names none is the one the path names, on the Gemini API and on Vertex AI.
func TestModelFromThePath(t *testing.T) {
	body := `{"usageMetadata":{"promptTokenCount":3,"candidatesTokenCount":4,"totalTokenCount":7}}`
	for path, want := range map[string]string{
		"/v1beta/models/gemini-a:generateContent":                                                 "gemini-a",
		"/v1/projects/p1/locations/us-central1/publishers/google/models/gemini-b:generateContent": "gemini-b",
		"/v1beta/models/gemini-c:streamGenerateContent":                                           "gemini-c",
	} {
		f, err := parse(t, path, "application/json", body, 200)
		if err != nil || f.Model != want {
			t.Errorf("%s: model %q err %v, want %q", path, f.Model, err, want)
		}
	}
}

func TestErrorAnswerStatesNoUsageAndSpentNothing(t *testing.T) {
	f, err := parse(t, betaPath, "application/json", golden(t, "error-429.json"), 429)
	if err != nil || f.Usage != nil {
		t.Fatalf("usage %+v err %v", f.Usage, err)
	}
}

// Anything that leaves spend unreadable is a schema error, which the Dispatcher turns into one unparsed decision and an
// unmetered exchange: a budget never passes it unseen.
func TestUnreadableAnswers(t *testing.T) {
	cases := map[string]struct{ path, body string }{
		"a 2xx answer without usage": {betaPath, `{"candidates":[]}`},
		"a total above its counters": {betaPath, `{"usageMetadata":{"promptTokenCount":3,"candidatesTokenCount":4,"totalTokenCount":9}}`},
		"more cached than prompt":    {betaPath, `{"usageMetadata":{"promptTokenCount":3,"cachedContentTokenCount":4,"totalTokenCount":3}}`},
		"a negative count":           {betaPath, `{"usageMetadata":{"promptTokenCount":-3,"totalTokenCount":0}}`},
		"a count no API states":      {betaPath, `{"usageMetadata":{"promptTokenCount":9007199254740991,"totalTokenCount":9007199254740991}}`},
		"a name in another case":     {betaPath, `{"UsageMetadata":{"promptTokenCount":3,"totalTokenCount":3}}`},
		"a counter written twice":    {betaPath, `{"usageMetadata":{"promptTokenCount":3,"promptTokenCount":1,"totalTokenCount":3}}`},
		"not an object":              {betaPath, `[1,2]`},
		"an empty body":              {betaPath, ``},
		"a path this parser skips":   {"/v1beta/interactions", `{"usageMetadata":{"promptTokenCount":3,"totalTokenCount":3}}`},
		"an embedding path":          {"/v1beta/models/m:embedContent", `{"usageMetadata":{"promptTokenCount":3,"totalTokenCount":3}}`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := parse(t, tc.path, "application/json", tc.body, 200)
			if !errors.Is(err, derive.ErrSchema) {
				t.Fatalf("err = %v, want a schema error", err)
			}
		})
	}
}

// A stream whose usage fell from one chunk to the next is not a cumulative report, and adding or taking any of it would
// be a guess.
func TestStreamUsageThatFallsIsUnreadable(t *testing.T) {
	body := "data: {\"usageMetadata\":{\"promptTokenCount\":9,\"candidatesTokenCount\":5,\"totalTokenCount\":14}}\n\n" +
		"data: {\"usageMetadata\":{\"promptTokenCount\":9,\"candidatesTokenCount\":2,\"totalTokenCount\":11}}\n\n"
	if _, err := parse(t, streamPath, "text/event-stream", body, 200); !errors.Is(err, derive.ErrSchema) {
		t.Fatalf("err = %v", err)
	}
}

func TestStreamThatChangesModelIsUnreadable(t *testing.T) {
	body := "data: {\"modelVersion\":\"a\",\"usageMetadata\":{\"promptTokenCount\":1,\"totalTokenCount\":1}}\n\n" +
		"data: {\"modelVersion\":\"b\",\"usageMetadata\":{\"promptTokenCount\":1,\"totalTokenCount\":1}}\n\n"
	if _, err := parse(t, streamPath, "text/event-stream", body, 200); !errors.Is(err, derive.ErrSchema) {
		t.Fatalf("err = %v", err)
	}
}

// A function call need carry no id on this wire: it is read by its name and the hash of its args as written, in a whole
// answer and across a stream's chunks alike. Where the wire states an id it is not kept: no request is read for the
// results, so nothing could close what it opens.
func TestFunctionCallsAreReadByNameAndArgs(t *testing.T) {
	sum := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	want := []derive.Decision{{Tool: "f", InputHash: sum(`{"a": 1}`)}, {Tool: "g", InputHash: sum("")}}
	const usage = `"usageMetadata":{"promptTokenCount":3,"candidatesTokenCount":4,"totalTokenCount":7}`
	for name, tc := range map[string]struct{ path, contentType, body string }{
		"whole": {betaPath, "application/json", `{"candidates":[{"content":{"role":"model","parts":[{"functionCall":{"id":"x1","name":"f","args":{"a": 1}}},{"text":"t"},{"functionCall":{"name":"g"}}]},"index":0}],` + usage + `}`},
		"streamed": {streamPath, "text/event-stream", `data: {"candidates":[{"content":{"parts":[{"functionCall":{"name":"f","args":{"a": 1}}}]}}]}` + "\n\n" +
			`data: {"candidates":[{"content":{"parts":[{"functionCall":{"name":"g"}}]}}],` + usage + `}` + "\n\n"},
	} {
		t.Run(name, func(t *testing.T) {
			f, err := parse(t, tc.path, tc.contentType, tc.body, 200)
			if err != nil || f.Usage == nil || f.Usage.Input != 3 || f.Usage.Output != 4 || !reflect.DeepEqual(f.Decisions, want) {
				t.Fatalf("usage %+v err %v decisions %+v, want %+v", f.Usage, err, f.Decisions, want)
			}
		})
	}
}

// An answer with a call that cannot be told keeps its usage, counts none of its calls and records one unparsed decision:
// no name, args streamed in pieces, a candidate past the first.
func TestUnreadableFunctionCallsKeepUsage(t *testing.T) {
	const good = `{"functionCall":{"name":"f","args":{}}}`
	for name, candidates := range map[string]string{
		"no name":            `[{"content":{"parts":[` + good + `,{"functionCall":{"args":{}}}]}}]`,
		"not an object":      `[{"content":{"parts":[{"functionCall":"f"}]}}]`,
		"args not an object": `[{"content":{"parts":[{"functionCall":{"name":"f","args":[1]}}]}}]`,
		"name written twice": `[{"content":{"parts":[{"functionCall":{"name":"f","name":"g"}}]}}]`,
		"partial args":       `[{"content":{"parts":[{"functionCall":{"name":"f","partialArgs":[{"jsonPath":"$.a","stringValue":"x"}]}}]}}]`,
		"to be continued":    `[{"content":{"parts":[{"functionCall":{"name":"f","willContinue":true}}]}}]`,
		"a second candidate": `[{"content":{"parts":[` + good + `]}},{"content":{"parts":[` + good + `]},"index":1}]`,
		"too long a name":    `[{"content":{"parts":[{"functionCall":{"name":"` + strings.Repeat("n", 257) + `"}}]}}]`,
		"too many calls":     `[{"content":{"parts":[` + strings.Repeat(good+",", 256) + good + `]}}]`,
	} {
		t.Run(name, func(t *testing.T) {
			body := `{"candidates":` + candidates + `,"usageMetadata":{"promptTokenCount":3,"candidatesTokenCount":4,"totalTokenCount":7}}`
			f, err := parse(t, betaPath, "application/json", body, 200)
			if err != nil || f.Usage == nil || f.Usage.Output != 4 {
				t.Fatalf("usage %+v err %v", f.Usage, err)
			}
			if len(f.Decisions) != 1 || !f.Decisions[0].Unparsed || f.Decisions[0].Why != derive.WhySchema {
				t.Fatalf("decisions = %+v", f.Decisions)
			}
		})
	}
}

// A service tier that bills at another rate marks the answer modified, which no price table prices.
func TestServiceTierIsModified(t *testing.T) {
	for tier, modified := range map[string]bool{"standard": false, "unspecified": false, "flex": true, "priority": true, "other": true} {
		body := `{"usageMetadata":{"promptTokenCount":3,"totalTokenCount":3,"serviceTier":"` + tier + `"}}`
		f, err := parse(t, betaPath, "application/json", body, 200)
		if err != nil || f.Usage.Modified != modified {
			t.Errorf("%s: %+v err %v, want modified %v", tier, f.Usage, err, modified)
		}
	}
}

// A body a capture cap or an early close cut short is a prefix: a usage found in it may be an earlier count.
func TestCutOffAnswerIsNotRead(t *testing.T) {
	req, resp := exchange(streamPath, "text/event-stream", golden(t, "v1beta-stream.sse"), 200)
	resp.Truncated = true
	_, err := New().Parse(req, resp)
	if !errors.Is(err, derive.ErrSchema) || noteOf(err) != derive.NoteAnswerCutOff {
		t.Fatalf("err = %v note %q", err, noteOf(err))
	}
}

// A model turn is read wherever a host serves it: Vertex AI's two forms and a gateway's prefix. What only looks like one
// is not read.
func TestAModelTurnIsKnownByHowItsPathEnds(t *testing.T) {
	for target, want := range map[string]pathKind{
		"/v1/projects/p/locations/l/publishers/google/models/gemini-x:streamGenerateContent?alt=sse": pathStream,
		"/v1/publishers/google/models/gemini-x:generateContent":                                      pathGenerate,
		"/inference/google/v1beta/models/gemini-x:streamGenerateContent":                             pathStream,
		"/v1beta/models/:generateContent":                                                            pathOther,
		"/v1beta/models/gemini-x:embedContent":                                                       pathOther,
		"/v1beta/models/gemini-x:generateContent/x":                                                  pathOther,
		"/v1beta/tunedModels/gemini-x:generateContent":                                               pathOther,
		"/inference/google/v1beta/models/gemini-x:countTokens":                                       pathOther,
	} {
		kind, model := classify("POST", target)
		if kind != want || (kind != pathOther && model != "gemini-x") {
			t.Errorf("POST %s: kind %d model %q, want kind %d", target, kind, model, want)
		}
		if kind, _ := classify("GET", target); kind == pathGenerate || kind == pathStream {
			t.Errorf("GET %s is read as a model turn", target)
		}
	}
}

func TestSilentPaths(t *testing.T) {
	p := New()
	for _, tc := range []struct {
		method, target string
		silent         bool
	}{
		{"GET", "/", true}, {"GET", "/v1beta/models", true}, {"GET", "/v1beta/models/gemini-a", true},
		{"POST", "/v1beta/models/gemini-a:countTokens", true},
		{"POST", betaPath, false}, {"POST", "/v1beta/models/gemini-a:embedContent", false},
		{"POST", "/", false}, {"GET", "/v1beta/models%2Fx:generateContent", false}, {"POST", "/v2/models/a:generateContent", false},
	} {
		if got := p.Silent(tc.method, tc.target); got != tc.silent {
			t.Errorf("%s %s: silent %v, want %v", tc.method, tc.target, got, tc.silent)
		}
	}
}

// Through the Dispatcher an answer this parser cannot read is one unparsed decision and, on a 2xx, an unmetered
// exchange: the line a token or cost budget ends the run on.
func TestDispatcherMakesAnUnreadableAnswerUnmetered(t *testing.T) {
	d := derive.NewDispatcher([]derive.Parser{New("generativelanguage.googleapis.com")})
	req, resp := exchange(betaPath, "application/json", `<html>gateway</html>`, 200)
	res, err := d.Handle(req, resp, derive.Meta{Run: "r", Provider: Provider, Host: "generativelanguage.googleapis.com"})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Facts.Unmetered || len(res.Facts.Decisions) != 1 || !res.Facts.Decisions[0].Unparsed {
		t.Fatalf("facts = %+v", res.Facts)
	}
	req, resp = exchange(betaPath, "application/json", golden(t, "error-429.json"), 429)
	res, _ = d.Handle(req, resp, derive.Meta{Run: "r", Provider: Provider})
	if res.Facts.Unmetered {
		t.Fatal("an error answer spent nothing")
	}
}
