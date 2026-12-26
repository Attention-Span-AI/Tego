// SPDX-License-Identifier: AGPL-3.0-only

package pi

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/spec/harness"
	"github.com/attention-span-ai/tego/pkg/spec/reason"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// drive runs the provisioned extension of run in Node with a stand-in for Pi (driverJS): it loads the file, answers what
// scenario asks and decodes the driver's answer into out. The stand-in has Pi 1.11.0's names; what the real Pi does with
// them is shown by test/e2e/reason-pi.
func drive(t *testing.T, run harness.Run, scenario, out any) {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("no node to run the extension in")
	}
	p := provision(t, run)
	dir := t.TempDir()
	ext, driver := filepath.Join(dir, ExtensionFile), filepath.Join(dir, "drive.js")
	if err := os.WriteFile(ext, p.Files[0].Bytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(driver, []byte(driverJS), 0o600); err != nil {
		t.Fatal(err)
	}
	in, err := json.Marshal(scenario)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(testutil.Context(t), node, driver, ext)
	cmd.Stdin = bytes.NewReader(in)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	b, err := cmd.Output()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, stderr.String())
	}
	if err := json.Unmarshal(b, out); err != nil {
		t.Fatalf("the driver's answer: %v\n%s", err, b)
	}
}

// driverJS loads the extension with a stand-in for Pi and answers one scenario read from standard input:
//
//	urls     each is fetched as a string, a URL and a Request; the answer is where the replaced fetch received it
//	events   each [name, event, mode] goes to the extension's handlers in order; the answer is what they returned
//	models   each is selected; the answer is what the person is told
//	old      true gives the stand-in no registerMcpServer
const driverJS = `
"use strict";
const scenario = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
const answer = { fetched: [], returned: [], told: [], providers: {}, servers: {} };
globalThis.fetch = async (input, init) => {
	const r = new Request(input, init);
	answer.fetched.push([r.url, r.method, r.headers.get("authorization") ?? "", r.body ? await r.text() : ""].join(" "));
};
const handlers = {};
const pi = {
	on: (name, f) => (handlers[name] ??= []).push(f),
	registerProvider: (id, config) => (answer.providers[id] = config.baseUrl),
	registerMcpServer: (name, config) => {
		if (!/^[A-Za-z0-9_-]+$/.test(name)) throw new Error("bad name");
		answer.servers[name] = config;
	},
};
if (scenario.old) delete pi.registerMcpServer;
const load = () => {
	delete require.cache[require.resolve(process.argv[2])];
	require(process.argv[2])(pi);
};
(async () => {
	load();
	if (scenario.reload) load();
	const ctx = (mode, model) => ({ mode, model, hasUI: mode === "tui" || mode === "rpc", ui: { notify: (text) => answer.told.push(text) } });
	console.error = (text) => answer.told.push("stderr: " + text);
	const init = { method: "POST", headers: { authorization: "Bearer k" }, body: "b" };
	for (const url of scenario.urls ?? []) {
		await fetch(url, init);
		await fetch(new URL(url), init);
		await fetch(new Request(url, init));
	}
	for (const [name, event, mode] of scenario.events ?? []) {
		for (const f of handlers[name] ?? []) answer.returned.push((await f(event, ctx(mode))) ?? null);
	}
	for (const model of scenario.models ?? []) {
		for (const f of handlers.model_select) await f({ model }, ctx("tui"));
	}
	process.stdout.write(JSON.stringify(answer));
})();
`

// driven is the driver's answer.
type driven struct {
	Fetched   []string
	Returned  []json.RawMessage
	Told      []string
	Providers map[string]string
	Servers   map[string]map[string]any
}

// TestRequestsGoToTheListenerOfTheirAddress: with a forwarder the process's fetch sends a request for the address of a
// models[] entry to that entry's listener with its path, method, headers and body unchanged, however the caller spells
// the request and whatever provider of Pi's it is, one a person defined among them; a host that has an entry for each
// of two APIs is served by the one of the request's API; every other request goes where it was going.
func TestRequestsGoToTheListenerOfTheirAddress(t *testing.T) {
	run := testRun([]string{"pi"}, []harness.ModelListener{
		{Provider: "openai", Host: "openrouter.ai", Port: 443, URL: "http://127.0.0.1:4001"},
		{Provider: "anthropic", Host: "OpenRouter.ai.", Port: 443, URL: "http://127.0.0.1:4002"},
		{Provider: "openai", Host: "127.0.0.1", Port: 11434, URL: "http://127.0.0.1:4003"},
		{Provider: "google", Host: "generativelanguage.googleapis.com", Port: 443, URL: "http://127.0.0.1:4004"},
	})
	want := [][2]string{
		{"https://openrouter.ai/api/v1/chat/completions", "http://127.0.0.1:4001/api/v1/chat/completions"},
		{"https://openrouter.ai/api/v1/messages?beta=true", "http://127.0.0.1:4002/api/v1/messages?beta=true"},
		{"https://openrouter.ai/api/v1/models/user", "http://127.0.0.1:4001/api/v1/models/user"},
		{"http://localhost:11434/v1/chat/completions", "http://127.0.0.1:4003/v1/chat/completions"},
		{"http://[::1]:11434/v1/chat/completions", "http://127.0.0.1:4003/v1/chat/completions"},
		{"http://0.0.0.0:11434/v1/chat/completions", "http://127.0.0.1:4003/v1/chat/completions"},
		{"https://generativelanguage.googleapis.com/v1beta/models/m:streamGenerateContent?alt=sse", "http://127.0.0.1:4004/v1beta/models/m:streamGenerateContent?alt=sse"},
		// Not an entry's address: another port, another host, a longer name.
		{"http://localhost:11435/v1/chat/completions", "http://localhost:11435/v1/chat/completions"},
		{"https://api.groq.com/openai/v1/chat/completions", "https://api.groq.com/openai/v1/chat/completions"},
		{"https://openrouter.ai.example/api/v1/chat/completions", "https://openrouter.ai.example/api/v1/chat/completions"},
	}
	var urls, lines []string
	for _, w := range want {
		urls = append(urls, w[0])
		line := w[1] + " POST Bearer k b"
		lines = append(lines, line, line, line)
	}
	var got driven
	drive(t, run, map[string]any{"urls": urls, "reload": true}, &got)
	if !slices.Equal(got.Fetched, lines) {
		t.Errorf("fetched\n%s\nwant\n%s", strings.Join(got.Fetched, "\n"), strings.Join(lines, "\n"))
	}
	got = driven{}
	drive(t, testRun([]string{"pi"}, nil), map[string]any{"urls": urls[:1]}, &got)
	if len(got.Fetched) != 3 || got.Fetched[0] != urls[0]+" POST Bearer k b" {
		t.Errorf("a run with no forwarder sent %q", got.Fetched)
	}
}

// TestThePersonIsToldOfAModelWithNoRoute: a selected model whose calls no listener takes is said to the person, with its
// provider and the entry that would route it; one whose API Tego reads no answer of, and Bedrock's, with what is so
// about them; a routed one, and one whose address is not known yet, is not.
func TestThePersonIsToldOfAModelWithNoRoute(t *testing.T) {
	models := []harness.ModelListener{
		{Provider: "anthropic", Host: "api.anthropic.com", Port: 443, URL: "http://127.0.0.1:4001"},
		{Provider: "bedrock", Host: "bedrock-runtime.us-east-1.amazonaws.com", Port: 443, URL: "http://127.0.0.1:4002"},
	}
	selected := []map[string]string{
		{"provider": "anthropic", "api": "anthropic-messages", "baseUrl": "http://127.0.0.1:4001"},
		{"provider": "claude-too", "api": "anthropic-messages", "baseUrl": "https://api.anthropic.com"},
		{"provider": "azure", "api": "azure-openai-responses", "baseUrl": ""},
		{"provider": "google-vertex", "api": "google-vertex", "baseUrl": "https://{location}-aiplatform.googleapis.com"},
		{"provider": "groq", "api": "openai-completions", "baseUrl": "https://api.groq.com/openai/v1"},
		{"provider": "ollama", "api": "openai-completions", "baseUrl": "http://localhost:11434/v1"},
		{"provider": "radius", "api": "pi-messages", "baseUrl": "https://radius.pi.dev/v1"},
		{"provider": "amazon-bedrock", "api": "bedrock-converse-stream", "baseUrl": "https://bedrock-runtime.us-east-1.amazonaws.com"},
	}
	var got driven
	drive(t, testRun([]string{"pi"}, models), map[string]any{"models": selected}, &got)
	want := []string{
		"Pi's groq (api.groq.com) do not go through this run's forwarder, so the run refuses them. To use it, add {provider: openai, host: api.groq.com, port: 443} to models:",
		"Pi's ollama (localhost:11434) do not go through this run's forwarder, so the run refuses them. To use it, add {provider: openai, host: localhost, port: 11434, tls: false} to models:",
		"Tego reads no answer of this provider's API (pi-messages)",
		"Pi's amazon-bedrock (bedrock-runtime.us-east-1.amazonaws.com) do not go through this run's forwarder, so the run refuses them. Pi signs each",
	}
	if len(got.Told) != len(want) {
		t.Fatalf("told %d lines, want %d:\n%s", len(got.Told), len(want), strings.Join(got.Told, "\n"))
	}
	for i, w := range want {
		if !strings.Contains(got.Told[i], w) {
			t.Errorf("told %q, want %q", got.Told[i], w)
		}
	}
	got = driven{}
	drive(t, testRun([]string{"pi"}, nil), map[string]any{"models": selected}, &got)
	if len(got.Told) != 0 {
		t.Errorf("a run with no forwarder told %q", got.Told)
	}
}

// answeringHook is a run whose hook answers every event with the event's own name as its text.
func answeringHook(t *testing.T) harness.Run {
	t.Helper()
	exe := filepath.Join(t.TempDir(), "tego")
	script := "#!/bin/sh\nread -r p\ne=${p#*:\\\"}; e=${e%%\\\"*}\n" +
		"printf '{\"hookSpecificOutput\":{\"hookEventName\":\"%s\",\"additionalContext\":\"told at %s\"}}' \"$e\" \"$e\"\n"
	if err := os.WriteFile(exe, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	run := testRun([]string{"pi"}, nil)
	run.TegoExe = exe
	return run
}

// TestARefusalListedAtTheEndKeepsPiGoingOnce: when Pi would stop, what the hook has for the model is added as a message
// that keeps it going, once for a prompt, as Claude Code's Stop hook does. In print and JSON mode nothing is asked,
// since the turn a note adds would take the place of the task's answer; nor after an answer that failed or was stopped.
func TestARefusalListedAtTheEndKeepsPiGoingOnce(t *testing.T) {
	end := map[string]any{"entries": []any{map[string]any{"type": "custom"}}, "outcome": "completed"}
	failed := map[string]any{"entries": []any{}, "outcome": "error"}
	var got driven
	drive(t, answeringHook(t), map[string]any{"events": []any{
		[]any{"agent_before_settle", end, "print"},
		[]any{"agent_before_settle", end, "json"},
		[]any{"agent_before_settle", failed, "tui"},
		[]any{"agent_before_settle", end, "tui"},
		[]any{"agent_before_settle", end, "tui"},
		[]any{"before_agent_start", map[string]any{}, "rpc"},
		[]any{"agent_before_settle", end, "rpc"},
	}}, &got)
	const note = `{"entries":[{"type":"custom"},{"type":"custom_message","customType":"tego","content":"told at Stop","display":false}],"continue":true}`
	want := []string{"null", "null", "null", note, "null",
		`{"message":{"customType":"tego","content":"told at SessionStart","display":false}}`, note}
	var returned []string
	for _, r := range got.Returned {
		returned = append(returned, string(r))
	}
	if !slices.Equal(returned, want) {
		t.Errorf("the handlers returned\n%s\nwant\n%s", strings.Join(returned, "\n"), strings.Join(want, "\n"))
	}
}

// TestARefusalReachesTheModelAndThePerson: a tool's result and the end of a turn with tool calls carry the hook's text to
// the model, what they held before kept. A note Pi does not show (display: false) is told to the person in one line, the
// first refusal's own sentence with the count; a tool's result is not told again, since Pi shows it, and neither is a text
// with no refusal in it. In print mode nothing is told beside the answer.
func TestARefusalReachesTheModelAndThePerson(t *testing.T) {
	refusal := func(path string) reason.Entry {
		return reason.Entry{Op: "write", Target: path, Reason: record.ReasonWriteOutsideContract, Rule: "fs.write"}
	}
	one := reason.Text(record.ReasonWriteOutsideContract, "write", "/r/a", "fs.write")
	turn := map[string]any{"entries": []any{map[string]any{"type": "custom"}}, "toolResults": []any{map[string]any{}}}
	noTools := map[string]any{"entries": []any{}, "toolResults": []any{}}
	result := map[string]any{"content": []any{map[string]any{"type": "text", "text": "Exit 1"}}, "structuredContent": map[string]any{"code": 1}}
	end := map[string]any{"entries": []any{}, "outcome": "completed"}
	all := func(mode string) []any {
		return []any{[]any{"before_agent_start", map[string]any{}, mode}, []any{"tool_result", result, mode},
			[]any{"turn_end", turn, mode}, []any{"turn_end", noTools, mode}, []any{"agent_before_settle", end, mode}}
	}
	for _, tc := range []struct {
		name, text, mode string
		told             []string
	}{
		{"one", reason.Render([]reason.Entry{refusal("/r/a")}, 0), "tui", []string{one, one, one}},
		{"three, one of them twice", reason.Render([]reason.Entry{refusal("/r/a"), refusal("/r/a"), refusal("/r/b")}, 0), "tui",
			[]string{one + " (the first of 3)", one + " (the first of 3)", one + " (the first of 3)"}},
		{"at the start", reason.RenderSessionStart("/r/reason", []reason.Entry{refusal("/r/a")}, 4), "tui",
			[]string{one + " (the first of 5)", one + " (the first of 5)", one + " (the first of 5)"}},
		{"no refusal", reason.HookInstructions("/r/reason"), "tui", nil},
		{"print mode", reason.Render([]reason.Entry{refusal("/r/a")}, 0), "print", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			answer, err := json.Marshal(map[string]any{"hookSpecificOutput": map[string]string{"additionalContext": tc.text}})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "answer"), answer, 0o600); err != nil {
				t.Fatal(err)
			}
			run := testRun([]string{"pi"}, nil)
			run.TegoExe = filepath.Join(dir, "tego")
			if err := os.WriteFile(run.TegoExe, []byte("#!/bin/sh\nread -r p\ncat '"+dir+"/answer'\n"), 0o700); err != nil {
				t.Fatal(err)
			}
			var got driven
			drive(t, run, map[string]any{"events": all(tc.mode)}, &got)
			if !slices.Equal(got.Told, tc.told) {
				t.Errorf("told %q, want %q", got.Told, tc.told)
			}
			quoted, err := json.Marshal(tc.text)
			if err != nil {
				t.Fatal(err)
			}
			note := `{"type":"custom_message","customType":"tego","content":` + string(quoted) + `,"display":false}`
			want := []string{
				`{"message":{"customType":"tego","content":` + string(quoted) + `,"display":false}}`,
				`{"content":[{"text":"Exit 1","type":"text"},{"type":"text","text":` + string(quoted) + `}],"structuredContent":{"code":1}}`,
				`{"entries":[{"type":"custom"},` + note + `]}`,
				"null",
				`{"entries":[` + note + `],"continue":true}`,
			}
			if tc.mode == "print" {
				want[4] = "null"
			}
			for i, w := range want {
				if i >= len(got.Returned) || string(got.Returned[i]) != w {
					t.Errorf("handler %d returned %s\nwant %s", i, got.Returned, w)
				}
			}
		})
	}
}

// TestTheRelaysServersAreRegisteredInPi: a run with servers behind Tego's MCP relay has the relay's client config in its
// runtime directory; the extension registers each server of it in Pi as the file writes it, for the session alone, and
// says which one Pi did not take. A Pi with no such call says so and the session goes on.
func TestTheRelaysServersAreRegisteredInPi(t *testing.T) {
	run := testRun([]string{"pi"}, nil)
	run.RuntimeDir = t.TempDir()
	run.ReasonFile = run.RuntimeDir + "/last-refusal.json"
	config := `{"mcpServers": {"files": {"command": "/opt/tego", "args": ["mcp", "relay", "--server", "files", "--", "python3", "/opt/s.py"]},` +
		`"web": {"type": "http", "url": "http://127.0.0.1:4100/web"}, "a.b": {"command": "x"}}}`
	if err := os.WriteFile(filepath.Join(run.RuntimeDir, mcpConfigFile), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	start := map[string]any{"events": []any{[]any{"session_start", map[string]any{}, "print"}}}
	t.Setenv("PI_CODING_AGENT_DIR", t.TempDir())
	var got driven
	drive(t, run, start, &got)
	files, web := got.Servers["files"], got.Servers["web"]
	if len(got.Servers) != 2 || files["command"] != "/opt/tego" || len(files["args"].([]any)) != 7 || web["url"] != "http://127.0.0.1:4100/web" {
		t.Errorf("registered %v", got.Servers)
	}
	if len(got.Told) != 1 || got.Told[0] != "stderr: Tego: Pi did not take the tool server a.b: bad name" {
		t.Errorf("told %q", got.Told)
	}
	// A server of the same name in Pi's own file stands before the relay's: the person is told which file to change.
	own := t.TempDir()
	t.Setenv("PI_CODING_AGENT_DIR", own)
	if err := os.WriteFile(filepath.Join(own, "mcp.json"), []byte(`{"mcpServers": {"files": {"command": "python3"}, "mine": {"command": "x"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	got = driven{}
	drive(t, run, start, &got)
	if len(got.Told) != 2 || !strings.HasPrefix(got.Told[1], "stderr: Tego: "+own+"/mcp.json has a tool server named files too, and Pi takes that one") {
		t.Errorf("with a server of the same name in Pi's own file, told %q", got.Told)
	}
	got = driven{}
	start["old"] = true
	drive(t, run, start, &got)
	if len(got.Told) != 1 || !strings.Contains(got.Told[0], "takes no tool servers from an extension") {
		t.Errorf("an old Pi told %q", got.Told)
	}
	if p := provision(t, run); !strings.Contains(p.Summary, "(Tego's MCP relay) are registered in Pi") {
		t.Errorf("summary %q", p.Summary)
	}
	if p := provision(t, testRun([]string{"pi"}, nil)); strings.Contains(p.Summary, "relay") {
		t.Errorf("a run with no relay: summary %q", p.Summary)
	}
}
