// SPDX-License-Identifier: AGPL-3.0-only

package events

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// fixtureReader opens the frozen v1 fixture ledger as a run directory. The fixture is the contract every
// view is built against, so the views can be written and tested before the runtime
// emits a single real event.
func fixtureReader(t *testing.T) *ledger.Reader {
	t.Helper()
	src := filepath.Join("..", "..", "..", "spec", "record", "v1", "fixtures", "run-fixture.jsonl")
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ledger.EventsFile), data, 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := ledger.OpenReader(dir)
	if err != nil {
		t.Fatalf("open fixture reader: %v", err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r
}

func TestJSONIsByteForByteWhatTheLedgerStored(t *testing.T) {
	r := fixtureReader(t)
	var out bytes.Buffer
	n, err := JSON(t.Context(), &out, r, Filter{})
	if err != nil {
		t.Fatalf("JSON: %v", err)
	}
	if n == 0 {
		t.Fatal("no events written")
	}
	src, err := os.ReadFile(filepath.Join(r.Dir(), ledger.EventsFile))
	if err != nil {
		t.Fatal(err)
	}
	// Every line must come back exactly as stored: the chain hashed those bytes, so a caller can verify a
	// line copied out of this output. Re-encoding a decoded event could differ and would break that.
	if !bytes.Equal(bytes.TrimRight(src, "\n"), bytes.TrimRight(out.Bytes(), "\n")) {
		t.Error("JSON output is not byte-identical to the stored ledger")
	}
}

func TestFilterKindAndVerdict(t *testing.T) {
	r := fixtureReader(t)
	var out bytes.Buffer
	n, err := JSON(t.Context(), &out, r, Filter{Kinds: []record.Kind{record.KindFS}, Verdicts: []record.Verdict{record.VerdictRefused}})
	if err != nil {
		t.Fatalf("JSON: %v", err)
	}
	if n == 0 {
		t.Fatal("the fixture has a refused fs event; the filter found none")
	}
	for line := range strings.SplitSeq(strings.TrimRight(out.String(), "\n"), "\n") {
		var e record.Event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		if e.Kind != record.KindFS || e.Verdict != record.VerdictRefused {
			t.Errorf("filter let through kind=%s verdict=%s", e.Kind, e.Verdict)
		}
	}
}

func TestFilterLimitStopsEarly(t *testing.T) {
	r := fixtureReader(t)
	var out bytes.Buffer
	n, err := JSON(t.Context(), &out, r, Filter{Limit: 3})
	if err != nil {
		t.Fatalf("JSON: %v", err)
	}
	if n != 3 || strings.Count(strings.TrimRight(out.String(), "\n"), "\n") != 2 {
		t.Errorf("limit 3 produced %d events", n)
	}
}

func TestParseFilterRejectsUnknownValues(t *testing.T) {
	for _, tc := range []struct{ name, kind, source, verdict string }{
		{"kind", "fss", "", ""},
		{"source", "", "kernal", ""},
		{"verdict", "", "", "allowed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var kinds, sources, verdicts []string
			if tc.kind != "" {
				kinds = []string{tc.kind}
			}
			if tc.source != "" {
				sources = []string{tc.source}
			}
			if tc.verdict != "" {
				verdicts = []string{tc.verdict}
			}
			// A typo must be an error: silently matching nothing would read as "the run did not do that".
			if _, err := ParseFilter(kinds, sources, verdicts, nil, nil, 0); err == nil {
				t.Error("no error for an unknown value")
			}
		})
	}
}

func TestTableRendersEveryFixtureEvent(t *testing.T) {
	r := fixtureReader(t)
	var out bytes.Buffer
	n, err := Table(t.Context(), &out, r, Filter{})
	if err != nil {
		t.Fatalf("Table: %v", err)
	}
	lines := strings.Split(strings.TrimRight(out.String(), "\n"), "\n")
	if len(lines) != n+1 {
		t.Fatalf("%d rows for %d events (plus a header)", len(lines), n)
	}
	if !strings.HasPrefix(lines[0], "SEQ") {
		t.Errorf("header = %q", lines[0])
	}
	for i, l := range lines[1:] {
		if strings.TrimSpace(l) == "" {
			t.Errorf("row %d is blank", i)
		}
	}
}

func TestSummaryCoversEveryKindInTheFixture(t *testing.T) {
	r := fixtureReader(t)
	seen := map[record.Kind]bool{}
	for e, err := range r.Iter() {
		if err != nil {
			t.Fatal(err)
		}
		seen[e.Kind] = true
		// A view must not fail on a payload a newer writer extended; Summary reads leniently and returns
		// "" rather than panicking on a missing or differently typed field.
		_ = Summary(e)
	}
	for _, k := range []record.Kind{record.KindRunStart, record.KindExec, record.KindFS, record.KindNet, record.KindRunEnd} {
		if !seen[k] {
			t.Errorf("fixture has no %s event; the views are built against it", k)
		}
	}
}

func TestSummaryToleratesAMissingPayload(t *testing.T) {
	for _, k := range record.Kinds {
		if got := Summary(&record.Event{Kind: k}); strings.Contains(got, "panic") {
			t.Errorf("%s: %q", k, got)
		}
	}
}

// TestSummaryShowsWhatAnExecRan: argv is a JSON array, and reading it as a string made every exec's summary
// its binary alone.
func TestSummaryShowsWhatAnExecRan(t *testing.T) {
	e := &record.Event{Kind: record.KindExec}
	if err := e.SetPayload(record.ExecPayload{Path: "/usr/bin/rg", Argv: []string{"rg", "-n", "needle"}}); err != nil {
		t.Fatal(err)
	}
	if got := Summary(e); got != "rg -n needle" {
		t.Errorf("Summary = %q, want the argv", got)
	}
	bare := &record.Event{Kind: record.KindExec}
	if err := bare.SetPayload(record.ExecPayload{Path: "/usr/bin/rg"}); err != nil {
		t.Fatal(err)
	}
	if got := Summary(bare); got != "/usr/bin/rg" {
		t.Errorf("Summary with no argv = %q, want the path", got)
	}
}

func TestSummaryKeepsFractionalLimitValues(t *testing.T) {
	e := &record.Event{Kind: record.KindLimit, Payload: []byte(`{"which":"cost_usd","value":0.52,"ceiling":0.5}`)}
	if got, want := Summary(e), "cost_usd=0.52 ceiling=0.5"; got != want {
		t.Errorf("Summary = %q, want %q", got, want)
	}
	e = &record.Event{Kind: record.KindLimit, Payload: []byte(`{"which":"tokens","value":3,"ceiling":1e19}`)}
	if got := Summary(e); strings.Contains(got, "-9223372036854775808") {
		t.Errorf("Summary overflowed: %q", got)
	}
	e = &record.Event{Kind: record.KindAnswer, Payload: []byte(`{"by":"human","after_s":0.4}`)}
	if got := Summary(e); !strings.Contains(got, "after 0.4s") {
		t.Errorf("Summary = %q, want after 0.4s", got)
	}
}

// A held read and an alternate read plainly: the ask says read, the answer names the alternate,
// and the open it completed names the file delivered and the one it stands for.
func TestSummarySaysHeldReadsAndAlternates(t *testing.T) {
	for _, tc := range []struct {
		kind    record.Kind
		payload string
		want    string
	}{
		{record.KindAsk, `{"ask_id":"q-1","hold":"open","op":"read","target":"/home/u/.aws/credentials"}`, "open read /home/u/.aws/credentials"},
		{record.KindAsk, `{"ask_id":"q-1","hold":"open","op":"open","target":"/w/held/a"}`, "open /w/held/a"},
		{record.KindAsk, `{"ask_id":"q-1","hold":"mutation","op":"unlink","target":"/w/held/a"}`, "mutation /w/held/a"},
		{record.KindAsk, `{"ask_id":"q-1","hold":"connect","op":"connect","target":"192.0.2.7:443"}`, "connect 192.0.2.7:443"},
		{record.KindAsk, `{"ask_id":"q-1","hold":"mutation","op":"unlink","target":"/w/held/a","covers_create":true}`, "mutation /w/held/a (" + record.CoversCreateWords("unlink", true) + ")"},
		{record.KindAnswer, `{"ask_id":"q-1","by":"uid:1000 pid:7","after_s":2,"approved":false,"alternate":"/home/u/fake","alternate_dev":2049,"alternate_ino":7}`, "alternate /home/u/fake (not the file asked for) by uid:1000 pid:7 after 2s"},
		{record.KindAnswer, `{"ask_id":"q-1","by":"standing:q-0","after_s":0,"approved":false,"alternate":"/home/u/fake"}`, "alternate /home/u/fake (not the file asked for) by standing:q-0 after 0s"},
		{record.KindAnswer, `{"ask_id":"q-1","by":"uid:1000 pid:7","after_s":2,"approved":true}`, "approved by uid:1000 pid:7 after 2s"},
		{record.KindAnswer, `{"ask_id":"q-1","by":"uid:26743 pid:912 dashboard","after_s":2,"approved":true}`, "approved by uid:26743 pid:912, answered in the dashboard by the person signed in to it after 2s"},
		{record.KindAnswer, `{"ask_id":"q-1","by":"timeout","after_s":300,"approved":false,"answer_reason":"ask-timeout"}`, "refused ask-timeout by timeout after 300s"},
		{record.KindAnswer, `{"ask_id":"q-1","by":"human","after_s":1}`, "by human after 1s"},
		{record.KindFS, `{"op":"open","path":"/home/u/fake","alternate_for":"/home/u/.aws/credentials"}`, "open /home/u/fake (alternate for /home/u/.aws/credentials)"},
	} {
		if got := Summary(&record.Event{Kind: tc.kind, Payload: []byte(tc.payload)}); got != tc.want {
			t.Errorf("%s: Summary = %q, want %q", tc.kind, got, tc.want)
		}
	}
}

// An mcp line says which server and, for a tool call, which tool: "mcp call
// db_query".
func TestSummarySaysMCPCalls(t *testing.T) {
	for payload, want := range map[string]string{
		`{"name":"postgres","command":["mcp-postgres"],"transport":"stdio"}`: "postgres stdio",
		`{"name":"postgres","transport":"http"}`:                             "postgres http",
		`{"name":"postgres","transport":"http","tool":"db_query"}`:           "postgres http call db_query",
	} {
		if got := Summary(&record.Event{Kind: record.KindMCP, Payload: []byte(payload)}); got != want {
			t.Errorf("Summary(%s) = %q, want %q", payload, got, want)
		}
	}
}

// TestSummaryNamesWhatAHostSocketGives: a refused connect to a socket the built-in list names shows what the socket
// gives, after the destination; a net line with no `what` (any other destination, or an older record) is as before.
func TestSummaryNamesWhatAHostSocketGives(t *testing.T) {
	e := &record.Event{Kind: record.KindNet}
	if err := e.SetPayload(record.NetPayload{Proto: "unix", Dst: "unix:/nix/var/nix/daemon-socket/socket", What: "the Nix daemon (the system service that builds as root)"}); err != nil {
		t.Fatal(err)
	}
	if got, want := Summary(e), "unix unix:/nix/var/nix/daemon-socket/socket [the Nix daemon (the system service that builds as root)]"; got != want {
		t.Errorf("Summary = %q, want %q", got, want)
	}
	old := &record.Event{Kind: record.KindNet}
	if err := old.SetPayload(record.NetPayload{Proto: "unix", Dst: "unix:/nix/var/nix/daemon-socket/socket"}); err != nil {
		t.Fatal(err)
	}
	if got, want := Summary(old), "unix unix:/nix/var/nix/daemon-socket/socket"; got != want {
		t.Errorf("an older record: Summary = %q, want %q", got, want)
	}
}

// TestSummarySaysWhatBecameOfAnOwnServer: a line of net.own_servers shows the address a server got, a port that was in use
// and a port nobody listened on; the same payload under another rule is as before.
func TestSummarySaysWhatBecameOfAnOwnServer(t *testing.T) {
	for _, tc := range []struct {
		p    record.NetPayload
		rule string
		want string
	}{
		{record.NetPayload{Op: "bind", Proto: "tcp", Dst: "0.0.0.0:3000", Bound: "127.0.0.1:3000"}, agent.OwnServersRule, "tcp 0.0.0.0:3000 [opened on 127.0.0.1:3000]"},
		{record.NetPayload{Op: "bind", Proto: "tcp", Dst: "127.0.0.1:3000", SyscallRet: -98, SyscallErrno: 98}, agent.OwnServersRule, "tcp 127.0.0.1:3000 [the port was in use]"},
		{record.NetPayload{Proto: "tcp", Dst: "127.0.0.1:3000", SyscallRet: -111, SyscallErrno: 111}, agent.OwnServersRule, "tcp 127.0.0.1:3000 [nobody listened there]"},
		{record.NetPayload{Proto: "tcp", Dst: "127.0.0.1:3000"}, agent.OwnServersRule, "tcp 127.0.0.1:3000"},
		{record.NetPayload{Proto: "tcp", Dst: "127.0.0.1:3000", SyscallRet: -111, SyscallErrno: 111}, "net[127.0.0.1:3000]", "tcp 127.0.0.1:3000"},
	} {
		e := &record.Event{Kind: record.KindNet, Rule: tc.rule}
		if err := e.SetPayload(tc.p); err != nil {
			t.Fatal(err)
		}
		if got := Summary(e); got != tc.want {
			t.Errorf("Summary = %q, want %q", got, tc.want)
		}
	}
}

// TestSummarySaysARefusedBuiltInRowIsBuiltIn: round ten, A. A refusal by the built-in secret-manager rows named
// fs.deny_read[/run/secrets] and looked like a rule the person wrote; the line now says the place is protected on every
// machine that has it. A declared entry elsewhere reads as before.
func TestSummarySaysARefusedBuiltInRowIsBuiltIn(t *testing.T) {
	for rule, want := range map[string]string{
		"fs.deny_read[/run/secrets]":          "open /run/secrets.d/1/app_token [a built-in row: Tego protects this place on every machine that has it]",
		"fs.deny_read[/run/user/1000/agenix]": "open /run/secrets.d/1/app_token [a built-in row: Tego protects this place on every machine that has it]",
		"fs.deny_read[/run/user/x/agenix]":    "open /run/secrets.d/1/app_token",
		"fs.deny_read[/srv/mine]":             "open /run/secrets.d/1/app_token",
		"fs.write[/run/secrets]":              "open /run/secrets.d/1/app_token",
	} {
		e := &record.Event{Kind: record.KindFS, Rule: rule}
		if err := e.SetPayload(record.FSPayload{Op: "open", Path: "/run/secrets.d/1/app_token"}); err != nil {
			t.Fatal(err)
		}
		if got := Summary(e); got != want {
			t.Errorf("%s: Summary = %q, want %q", rule, got, want)
		}
	}
}
