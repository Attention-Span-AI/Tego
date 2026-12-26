// SPDX-License-Identifier: AGPL-3.0-only

package bedrock

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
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
	model      = "anthropic.claude-test-v1:0"
	convPath   = "/model/" + model + "/converse"
	streamPath = "/model/" + model + "/converse-stream"
)

func read(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// header writes one string header of the AWS event stream.
func header(name, value string) []byte {
	b := []byte{byte(len(name))}
	b = append(b, name...)
	b = append(b, 7)
	b = binary.BigEndian.AppendUint16(b, uint16(len(value)))
	return append(b, value...)
}

// message writes one event-stream message as the AWS format states it: a prelude of the total and header lengths with the
// CRC of those eight bytes, the headers, the payload, and the CRC of all that precedes it.
func awsMessage(headers []byte, payload []byte) []byte {
	total := 12 + len(headers) + len(payload) + 4
	b := binary.BigEndian.AppendUint32(nil, uint32(total))
	b = binary.BigEndian.AppendUint32(b, uint32(len(headers)))
	b = binary.BigEndian.AppendUint32(b, crc32.ChecksumIEEE(b))
	b = append(append(b, headers...), payload...)
	return binary.BigEndian.AppendUint32(b, crc32.ChecksumIEEE(b))
}

func event(eventType, payload string) []byte {
	h := append(header(":event-type", eventType), header(":content-type", "application/json")...)
	h = append(h, header(":message-type", "event")...)
	return awsMessage(h, []byte(payload))
}

// events encodes a golden of lines "eventType json" as an event stream.
func events(t *testing.T, golden string) []byte {
	t.Helper()
	var out []byte
	for _, line := range strings.Split(strings.TrimSpace(read(t, golden)), "\n") {
		typ, payload, _ := strings.Cut(line, " ")
		out = append(out, event(typ, payload)...)
	}
	return out
}

func parse(t *testing.T, path string, status int, body []byte) (derive.Facts, error) {
	t.Helper()
	req := &derive.Message{Method: "POST", Path: path, Body: []byte(`{}`), Decoded: true, Header: http.Header{}}
	resp := &derive.Message{Status: status, Header: http.Header{}, Body: body, Decoded: true}
	return New().Parse(req, resp)
}

func noteOf(err error) string {
	var n derive.UnmeteredNoter
	if errors.As(err, &n) {
		return n.UnmeteredNote()
	}
	return ""
}

// Bedrock states that inputTokens holds only the tokens the cache did not carry, so the counters map straight over, and
// the cacheDetails entry of the 1-hour lifetime is the 1-hour part of the writes.
func TestWholeAnswerUsageAndCall(t *testing.T) {
	f, err := parse(t, convPath, 200, []byte(read(t, "converse-whole.json")))
	if err != nil {
		t.Fatal(err)
	}
	want := record.Usage{Input: 30, Output: 11, CacheRead: 70, CacheWrite: 30, CacheWrite1h: 10}
	if f.Usage == nil || !reflect.DeepEqual(*f.Usage, want) {
		t.Fatalf("usage = %+v, want %+v", f.Usage, want)
	}
	if f.Model != model || f.StopReason != "tool_use" || f.Stream {
		t.Fatalf("facts = %+v", f)
	}
	if len(f.Decisions) != 1 || f.Decisions[0].ToolUseID != "tooluse_abc" || f.Decisions[0].Tool != "read_file" || f.Decisions[0].InputHash == "" {
		t.Fatalf("decisions = %+v", f.Decisions)
	}
}

// The stream's usage is its metadata event's, and the call its blocks assemble is the call the whole answer states, with
// the same hash of the same input text.
func TestStreamUsageAndTheSameCall(t *testing.T) {
	whole, err := parse(t, convPath, 200, []byte(read(t, "converse-whole.json")))
	if err != nil {
		t.Fatal(err)
	}
	f, err := parse(t, streamPath, 200, events(t, "converse-stream.events"))
	if err != nil {
		t.Fatal(err)
	}
	want := record.Usage{Input: 30, Output: 11, CacheRead: 70, CacheWrite: 30}
	if f.Usage == nil || !reflect.DeepEqual(*f.Usage, want) || !f.Stream {
		t.Fatalf("usage = %+v stream %v, want %+v", f.Usage, f.Stream, want)
	}
	if !reflect.DeepEqual(f.Decisions, whole.Decisions) {
		t.Fatalf("decisions = %+v, whole answer's %+v", f.Decisions, whole.Decisions)
	}
}

// An event written as the union of the reference's response syntax is read too.
func TestStreamEventWrittenAsTheUnion(t *testing.T) {
	body := event("metadata", `{"metadata":{"usage":{"inputTokens":2,"outputTokens":3,"totalTokens":5}}}`)
	f, err := parse(t, streamPath, 200, body)
	if err != nil || f.Usage == nil || f.Usage.Input != 2 || f.Usage.Output != 3 {
		t.Fatalf("usage = %+v err %v", f.Usage, err)
	}
}

func TestErrorAnswerSpentNothing(t *testing.T) {
	f, err := parse(t, convPath, 429, []byte(`{"message":"Too many requests"}`))
	if err != nil || f.Usage != nil {
		t.Fatalf("usage %+v err %v", f.Usage, err)
	}
}

func TestUnreadableWholeAnswers(t *testing.T) {
	cases := map[string]string{
		"no usage":                   `{"output":{},"stopReason":"end_turn"}`,
		"no output count":            `{"usage":{"inputTokens":3}}`,
		"a negative count":           `{"usage":{"inputTokens":-3,"outputTokens":1}}`,
		"a count no API states":      `{"usage":{"inputTokens":9007199254740991,"outputTokens":9007199254740991}}`,
		"a name in another case":     `{"Usage":{"inputTokens":3,"outputTokens":1}}`,
		"a counter written twice":    `{"usage":{"inputTokens":3,"inputTokens":1,"outputTokens":1}}`,
		"more detailed than written": `{"usage":{"inputTokens":3,"outputTokens":1,"cacheWriteInputTokens":1,"cacheDetails":[{"inputTokens":5,"ttl":"5m"}]}}`,
		"a total above its counters": `{"usage":{"inputTokens":3,"outputTokens":1,"totalTokens":5}}`,
		"a total above all four":     `{"usage":{"inputTokens":3,"outputTokens":1,"cacheReadInputTokens":2,"cacheWriteInputTokens":1,"totalTokens":8}}`,
		"not an object":              `"usage"`,
		"an empty body":              ``,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := parse(t, convPath, 200, []byte(body)); !errors.Is(err, derive.ErrSchema) {
				t.Fatalf("err = %v, want a schema error", err)
			}
		})
	}
}

// totalTokens is defined only as input plus generated tokens, so a total at or below the sum of the four counters is
// read (the counters are used, the higher figure); only a total above it is spend no counter shows. A stream's metadata
// event is held to the same rule.
func TestTotalTokensAgainstItsCounters(t *testing.T) {
	for name, total := range map[string]string{"equal": "7", "below": "4", "absent": ""} {
		field := ""
		if total != "" {
			field = `,"totalTokens":` + total
		}
		body := `{"usage":{"inputTokens":3,"outputTokens":1,"cacheReadInputTokens":2,"cacheWriteInputTokens":1` + field + `}}`
		f, err := parse(t, convPath, 200, []byte(body))
		if err != nil || f.Usage == nil || f.Usage.Input != 3 || f.Usage.Output != 1 || f.Usage.CacheRead != 2 || f.Usage.CacheWrite != 1 {
			t.Errorf("%s: usage %+v err %v", name, f.Usage, err)
		}
	}
	equal := event("metadata", `{"usage":{"inputTokens":3,"outputTokens":1,"totalTokens":4}}`)
	if f, err := parse(t, streamPath, 200, equal); err != nil || f.Usage == nil || f.Usage.Input != 3 || f.Usage.Output != 1 {
		t.Errorf("stream with a total equal to its counters: usage %+v err %v", f.Usage, err)
	}
	above := event("metadata", `{"usage":{"inputTokens":3,"outputTokens":1,"totalTokens":5}}`)
	if _, err := parse(t, streamPath, 200, above); !errors.Is(err, derive.ErrSchema) {
		t.Fatalf("stream with a total above its counters: err = %v, want a schema error", err)
	}
}

func TestUnreadableStreams(t *testing.T) {
	good := event("metadata", `{"usage":{"inputTokens":1,"outputTokens":1}}`)
	exception := awsMessage(append(header(":exception-type", "throttlingException"), header(":message-type", "exception")...), []byte(`{"message":"slow down"}`))
	corrupt := bytes.Clone(good)
	corrupt[len(corrupt)-1] ^= 0xff
	badPrelude := bytes.Clone(good)
	badPrelude[9] ^= 0xff
	cases := map[string][]byte{
		"a stream with no metadata event":     event("messageStop", `{"stopReason":"end_turn"}`),
		"an exception in the stream":          append(bytes.Clone(good), exception...),
		"a message CRC that does not match":   corrupt,
		"a prelude CRC that does not match":   badPrelude,
		"a stream that ends inside a message": good[:len(good)-3],
		"two metadata events":                 append(bytes.Clone(good), good...),
		"bytes that are no event stream":      []byte("data: {}\n\n"),
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := parse(t, streamPath, 200, body); !errors.Is(err, derive.ErrSchema) {
				t.Fatalf("err = %v, want a schema error", err)
			}
		})
	}
}

// A call the reader cannot take with certainty keeps the usage and records one unparsed decision.
func TestUnreadableCallKeepsUsage(t *testing.T) {
	body := `{"output":{"message":{"content":[{"toolUse":{"name":"f","input":{}}}]}},"usage":{"inputTokens":3,"outputTokens":4}}`
	f, err := parse(t, convPath, 200, []byte(body))
	if err != nil || f.Usage == nil || f.Usage.Input != 3 {
		t.Fatalf("usage %+v err %v", f.Usage, err)
	}
	if len(f.Decisions) != 1 || !f.Decisions[0].Unparsed {
		t.Fatalf("decisions = %+v", f.Decisions)
	}
}

func TestServiceTierAndUnknownLifetimeAreModified(t *testing.T) {
	for _, body := range []string{
		`{"usage":{"inputTokens":1,"outputTokens":1},"serviceTier":{"type":"priority"}}`,
		`{"usage":{"inputTokens":1,"outputTokens":1,"cacheWriteInputTokens":1,"cacheDetails":[{"inputTokens":1,"ttl":"30m"}]}}`,
	} {
		f, err := parse(t, convPath, 200, []byte(body))
		if err != nil || !f.Usage.Modified {
			t.Errorf("%s: %+v err %v, want modified", body, f.Usage, err)
		}
	}
}

func TestCutOffAnswerIsNotRead(t *testing.T) {
	req := &derive.Message{Method: "POST", Path: streamPath, Decoded: true, Header: http.Header{}}
	resp := &derive.Message{Status: 200, Header: http.Header{}, Body: events(t, "converse-stream.events"), Decoded: true, Truncated: true}
	_, err := New().Parse(req, resp)
	if !errors.Is(err, derive.ErrSchema) || noteOf(err) != derive.NoteAnswerCutOff {
		t.Fatalf("err = %v note %q", err, noteOf(err))
	}
}

func TestPaths(t *testing.T) {
	arn := "arn:aws:bedrock:us-east-1:123456789012:inference-profile/us.anthropic.claude-x"
	for _, tc := range []struct {
		method, target string
		kind           pathKind
		model          string
	}{
		{"POST", convPath, pathConverse, model},
		{"POST", streamPath + "?x=1", pathStream, model},
		{"POST", "/model/" + strings.ReplaceAll(arn, "/", "%2F") + "/converse", pathConverse, arn},
		{"POST", "/model/" + model + "/invoke", pathOther, ""},
		{"POST", "/model/" + model + "/invoke-with-response-stream", pathOther, ""},
		{"GET", convPath, pathOther, ""},
		{"POST", "/model//converse", pathOther, ""},
		{"POST", "/models/" + model + "/converse", pathOther, ""},
	} {
		kind, m := classify(tc.method, tc.target)
		if kind != tc.kind || m != tc.model {
			t.Errorf("%s %s: %v %q, want %v %q", tc.method, tc.target, kind, m, tc.kind, tc.model)
		}
	}
}

// Through the Dispatcher an answer this parser cannot read is one unparsed decision and, on a 2xx, an unmetered exchange.
func TestDispatcherMakesAnUnreadableAnswerUnmetered(t *testing.T) {
	d := derive.NewDispatcher([]derive.Parser{New("bedrock-runtime.us-east-1.amazonaws.com")})
	req := &derive.Message{Method: "POST", Path: "/model/" + model + "/invoke", Decoded: true, Header: http.Header{}}
	resp := &derive.Message{Status: 200, Header: http.Header{}, Body: []byte(`{}`), Decoded: true}
	res, err := d.Handle(req, resp, derive.Meta{Run: "r", Provider: Provider})
	if err != nil || !res.Facts.Unmetered || len(res.Facts.Decisions) != 1 || !res.Facts.Decisions[0].Unparsed {
		t.Fatalf("facts = %+v err %v", res.Facts, err)
	}
}
