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

// topLevel is a JSON object's members in the order they are written, each with its raw value.
func topLevel(t *testing.T, line []byte) (keys []string, raw map[string]json.RawMessage) {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(line))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		t.Fatalf("not an object: %v %v", tok, err)
	}
	raw = map[string]json.RawMessage{}
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			t.Fatal(err)
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			t.Fatal(err)
		}
		keys = append(keys, k.(string))
		raw[k.(string)] = v
	}
	return keys, raw
}

// TestSharedChainVectorWithBuiltInRowsIsWhatTheWriterWrites: shared vector 158 (a run_start with builtin_rows and the
// omitted counts of link_exemptions and derived_execs) holds, byte for byte, the members the real Writer writes for the
// payload below, in the order it writes them, so a reader of the shared vectors (the Go checks and the Rust crates) reads
// what a NixOS run writes and not a hand-made look-alike. The chain check itself reads no payload member
// (TestSharedChainVectorsOnDisk holds the verdict); this holds the bytes.
func TestSharedChainVectorWithBuiltInRowsIsWhatTheWriterWrites(t *testing.T) {
	vs, err := chainvectors.Load()
	if err != nil {
		t.Fatal(err)
	}
	var events []byte
	for _, v := range vs {
		if v.Name == "good-builtin-rows-and-omitted-counts" {
			e, has, err := v.Events()
			if err != nil || !has {
				t.Fatalf("events: %v %v", has, err)
			}
			events = e
		}
	}
	if events == nil {
		t.Fatal("no vector good-builtin-rows-and-omitted-counts: make_inputs.py writes it")
	}
	vecKeys, vecRaw := topLevel(t, bytes.SplitN(events, []byte("\n"), 2)[0])

	const id = "r-3f9c2a1b-0dllq06ts7400-p3fl15"
	dir := filepath.Join(t.TempDir(), id)
	w, err := ledger.Open(dir, record.RunRef{ID: id, Agent: "retriever"})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.WriteRunStart(record.RunStartPayload{Tier: "landlock", Capture: "off", Command: []string{"gh"}, RecordMinor: record.Minor,
		BuiltInRows:           []string{"/run/secrets", "/run/secrets.d", "/run/keys", "/var/lib/sops-nix"},
		LinkExemptionsOmitted: 3, DerivedExecsOmitted: 5,
		LinkExemptions: []record.LinkExemption{{Site: record.LinkSiteLoader, Path: "/nix/store/x-glibc-2.44-79/lib/ld-linux-x86-64.so.2",
			Dev: "253:1", Ino: 42, Nlink: 2, UID: 0, Mode: "0555", Mount: "/nix/store", FSType: "ext4", ProtectedHardlinks: "1"}},
		DerivedExecs: []record.DerivedExec{{Entry: "gh", Level: record.DerivedInterpreter, Path: "/nix/store/y-bash-5.3p20/bin/bash",
			Chain: []string{"/nix/store/z-gh-2.106.1/bin/gh", "/nix/store/y-bash-5.3p20/bin/bash"}}}}); err != nil {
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

	for _, k := range []string{"builtin_rows", "derived_execs", "derived_execs_omitted", "link_exemptions", "link_exemptions_omitted"} {
		if !bytes.Equal(vecRaw[k], wRaw[k]) {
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
