// SPDX-License-Identifier: AGPL-3.0-only

package ledger_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/pkg/spec/record"
	chainvectors "github.com/attention-span-ai/tego/spec/record/v1/vectors/chain"
)

// TestSharedChainVectorOfRevision43IsWhatTheWriterWrites: shared vector 160 (a run_start with resolvers and exec_path)
// holds, byte for byte, the members the real Writer writes for the payload below, so the Rust crates read what a run of
// this revision writes. The chain check reads no payload member; this holds the bytes.
func TestSharedChainVectorOfRevision43IsWhatTheWriterWrites(t *testing.T) {
	vs, err := chainvectors.Load()
	if err != nil {
		t.Fatal(err)
	}
	var events []byte
	for _, v := range vs {
		if v.Name == "good-resolvers-and-exec-path-run-start-fields" {
			e, has, err := v.Events()
			if err != nil || !has {
				t.Fatalf("events: %v %v", has, err)
			}
			events = e
		}
	}
	if events == nil {
		t.Fatal("no vector good-resolvers-and-exec-path-run-start-fields: make_inputs.py writes it")
	}
	vecKeys, vecRaw := topLevel(t, bytes.SplitN(events, []byte("\n"), 2)[0])

	const id = "r-3f9c2a1b-0dllq06ts7400-p3fl15"
	dir := filepath.Join(t.TempDir(), id)
	w, err := ledger.Open(dir, record.RunRef{ID: id, Agent: "retriever"})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.WriteRunStart(record.RunStartPayload{Tier: "landlock", Capture: "off", Command: []string{"gcc"}, RecordMinor: record.Minor,
		Resolvers:    []string{"192.0.2.53:53", "[2001:db8::53]:53"},
		ExecPath:     []string{"/nix/store/x-gcc-wrapper-16.2.0/bin", "/usr/local/bin", "", "/usr/bin"},
		ExecPathFrom: record.ExecPathInherited}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(record.RunEndPayload{Reason: "exit"}); err != nil {
		t.Fatal(err)
	}
	written, err := os.ReadFile(filepath.Join(dir, ledger.EventsFile))
	if err != nil {
		t.Fatal(err)
	}
	wKeys, wRaw := topLevel(t, bytes.SplitN(written, []byte("\n"), 2)[0])
	for _, k := range []string{"resolvers", "exec_path", "exec_path_from"} {
		if len(wRaw[k]) == 0 || !bytes.Equal(vecRaw[k], wRaw[k]) {
			t.Errorf("%s: the vector holds %s, the Writer writes %s", k, vecRaw[k], wRaw[k])
		}
	}
	// The members the vector and the Writer both have come in the same order.
	common := func(keys []string, other map[string]json.RawMessage) []string {
		return slices.DeleteFunc(slices.Clone(keys), func(k string) bool { _, ok := other[k]; return !ok })
	}
	if a, b := common(vecKeys, wRaw), common(wKeys, vecRaw); !slices.Equal(a, b) {
		t.Errorf("member order: the vector %s, the Writer %s", strings.Join(a, " "), strings.Join(b, " "))
	}
}

// TestAnOlderLedgerIsWrittenWithoutAskID: a line that names an ask goes to a ledger of revision 43 with the member and to
// one of revision 42 without it, so a run that goes on in an older ledger is never refused for a field its revision lacks.
func TestAnOlderLedgerIsWrittenWithoutAskID(t *testing.T) {
	for _, c := range []struct {
		minor int
		want  bool
	}{{record.MinorAttemptMarks, false}, {record.MinorAskResolverPath, true}} {
		const id = "r-3f9c2a1b-0dllq06ts7400-p3fl15"
		dir := filepath.Join(t.TempDir(), id)
		w, err := ledger.Open(dir, record.RunRef{ID: id, Agent: "retriever"})
		if err != nil {
			t.Fatal(err)
		}
		if err := w.WriteRunStart(record.RunStartPayload{Tier: "landlock", Capture: "off", Command: []string{"x"}, RecordMinor: c.minor}); err != nil {
			t.Fatal(err)
		}
		ev := &record.Event{Kind: record.KindFS, Source: record.SourceLandlock, PID: 48212, TID: 48212, Cgroup: 9001,
			Rule: "fs.write[./out]", Verdict: record.VerdictAllow, Authority: record.AuthorityHuman, Attr: record.Unattributed()}
		if err := ev.SetPayload(record.FSPayload{Op: record.FSOpen, Path: "/srv/proj/out/a.md", Flags: 0x241}); err != nil {
			t.Fatal(err)
		}
		if err := ev.SetAskID("q-0011"); err != nil {
			t.Fatal(err)
		}
		if err := w.Append(ev); err != nil {
			t.Fatalf("minor %d: %v", c.minor, err)
		}
		if err := w.Close(record.RunEndPayload{Reason: "exit"}); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(filepath.Join(dir, ledger.EventsFile))
		if err != nil {
			t.Fatal(err)
		}
		if got := bytes.Contains(b, []byte(`"ask_id":"q-0011"`)); got != c.want {
			t.Errorf("minor %d: ask_id written %t, want %t", c.minor, got, c.want)
		}
	}
}

// askedRequest is the ssl_request line of a model request a person approved, as the forwarder writes it, naming the ask.
func askedRequest(t *testing.T) *record.Event {
	t.Helper()
	ev := &record.Event{Kind: record.KindSSLRequest, Source: record.SourceForwarder, PID: 48212, Cgroup: 44821}
	if err := ev.SetPayload(record.SSLRequestPayload{Endpoint: "anthropic", Method: "POST", Path: "/v1/messages", Host: "api.anthropic.com", RequestID: "req-1", Size: 120}); err != nil {
		t.Fatal(err)
	}
	if err := ev.SetAskID("q-00112233445566778899aabbccddeeff"); err != nil {
		t.Fatal(err)
	}
	return ev
}

// TestSharedChainVectorOfAnAskedModelRequestIsWhatTheWriterWrites: shared vector 162 holds, byte for byte, the members the
// real Writer writes for an approved model request's ssl_request line with its ask_id, in the Writer's order, so the Rust
// crates read what a run of this revision writes. A ledger of revision 42 is written without the member.
func TestSharedChainVectorOfAnAskedModelRequestIsWhatTheWriterWrites(t *testing.T) {
	vs, err := chainvectors.Load()
	if err != nil {
		t.Fatal(err)
	}
	var events []byte
	for _, v := range vs {
		if v.Name == "good-ssl-request-line-with-ask-id" {
			e, has, err := v.Events()
			if err != nil || !has {
				t.Fatalf("events: %v %v", has, err)
			}
			events = e
		}
	}
	if events == nil {
		t.Fatal("no vector good-ssl-request-line-with-ask-id: make_inputs.py writes it")
	}
	vecKeys, vecRaw := topLevel(t, bytes.Split(events, []byte("\n"))[1])
	for _, minor := range []int{record.MinorAskResolverPath, record.MinorAttemptMarks} {
		const id = "r-3f9c2a1b-0dllq06ts7400-p3fl15"
		dir := filepath.Join(t.TempDir(), id)
		w, err := ledger.Open(dir, record.RunRef{ID: id, Agent: "retriever"})
		if err != nil {
			t.Fatal(err)
		}
		if err := w.WriteRunStart(record.RunStartPayload{Tier: "landlock", Capture: "off", Command: []string{"x"}, RecordMinor: minor}); err != nil {
			t.Fatal(err)
		}
		if err := w.Append(askedRequest(t)); err != nil {
			t.Fatalf("minor %d: %v", minor, err)
		}
		if err := w.Close(record.RunEndPayload{Reason: "exit"}); err != nil {
			t.Fatal(err)
		}
		written, err := os.ReadFile(filepath.Join(dir, ledger.EventsFile))
		if err != nil {
			t.Fatal(err)
		}
		wKeys, wRaw := topLevel(t, bytes.Split(written, []byte("\n"))[1])
		if minor < record.MinorAskResolverPath {
			if _, has := wRaw["ask_id"]; has {
				t.Errorf("minor %d: ask_id written on an ssl_request", minor)
			}
			continue
		}
		for _, k := range []string{"ask_id", "endpoint", "host", "method", "path", "request_id", "size"} {
			if len(wRaw[k]) == 0 || !bytes.Equal(vecRaw[k], wRaw[k]) {
				t.Errorf("%s: the vector holds %s, the Writer writes %s", k, vecRaw[k], wRaw[k])
			}
		}
		common := func(keys []string, other map[string]json.RawMessage) []string {
			return slices.DeleteFunc(slices.Clone(keys), func(k string) bool { _, ok := other[k]; return !ok })
		}
		if a, b := common(vecKeys, wRaw), common(wKeys, vecRaw); !slices.Equal(a, b) {
			t.Errorf("member order: the vector %s, the Writer %s", strings.Join(a, " "), strings.Join(b, " "))
		}
	}
}
