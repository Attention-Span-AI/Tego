// SPDX-License-Identifier: AGPL-3.0-only

package askproto

import (
	"errors"
	"strings"
	"testing"
	"unicode/utf8"
)

// TestDecodeStandingAndForget: a standing list takes no other field; a forget names one ask id or all, never both and
// never neither, all is only ever true, and only a forget (and an answer) may say where the person is.
func TestDecodeStandingAndForget(t *testing.T) {
	nonce := strings.Repeat("a", NonceLen)
	id := "q-" + strings.Repeat("a", 32)
	head := `{"nonce":"` + nonce + `",`
	for _, c := range []struct {
		name, cmd string
		ok        bool
	}{
		{"standing", `{"action":"standing","nonce":"` + nonce + `"}`, true},
		{"standing with an id", head + `"action":"standing","ask_id":"` + id + `"}`, false},
		{"standing with all", head + `"action":"standing","all":true}`, false},
		{"standing with via", head + `"action":"standing","via":"dashboard"}`, false},
		{"forget one", head + `"action":"forget","ask_id":"` + id + `"}`, true},
		{"forget one from the dashboard", head + `"action":"forget","ask_id":"` + id + `","via":"dashboard"}`, true},
		{"forget all", head + `"action":"forget","all":true}`, true},
		{"forget all from the dashboard's relay", head + `"action":"forget","all":true,"via":"dashboard relay"}`, true},
		{"forget neither", head + `"action":"forget"}`, false},
		{"forget both", head + `"action":"forget","ask_id":"` + id + `","all":true}`, false},
		{"forget all false", head + `"action":"forget","all":false}`, false},
		{"forget a bad id", head + `"action":"forget","ask_id":"q-1"}`, false},
		{"forget with an answer", head + `"action":"forget","ask_id":"` + id + `","approve":true}`, false},
		{"forget with remember", head + `"action":"forget","ask_id":"` + id + `","remember":true}`, false},
		{"forget with a made-up via", head + `"action":"forget","all":true,"via":"phone"}`, false},
		{"forget with an empty via", head + `"action":"forget","all":true,"via":""}`, false},
		{"answer with all", head + `"action":"answer","ask_id":"` + id + `","approve":true,"all":true}`, false},
		{"list with all", head + `"action":"list","all":true}`, false},
		{"detail with all", head + `"action":"detail","ask_id":"` + id + `","all":true}`, false},
		{"all given twice", head + `"action":"forget","all":true,"all":true}`, false},
		{"all null", head + `"action":"forget","all":null}`, false},
	} {
		_, err := DecodeCommand([]byte(c.cmd))
		if c.ok != (err == nil) || (err != nil && !errors.Is(err, ErrProtocol)) {
			t.Errorf("%s: %v, want ok=%v", c.name, err, c.ok)
		}
	}
}

func TestNotStandingHasACode(t *testing.T) {
	if Code(ErrNotStanding) != CodeNotStanding {
		t.Fatalf("Code(ErrNotStanding) = %q", Code(ErrNotStanding))
	}
	r, err := DecodeResponse([]byte(`{"error":"` + ErrNotStanding.Error() + `","code":"` + CodeNotStanding + `"}`))
	if !errors.Is(err, ErrNotStanding) || r.Code != CodeNotStanding {
		t.Fatalf("DecodeResponse = %+v, %v", r, err)
	}
}

// TestCutKeepsTheStartAndTheEnd: a listed value over its bound keeps its start and its end, so two answers whose
// paths differ only in the file name list apart (a cut at the end listed both as the same prefix), within the bound,
// at rune boundaries, marked; a value within the bound is whole and not marked.
func TestCutKeepsTheStartAndTheEnd(t *testing.T) {
	deep := "/home/person/projects/" + strings.Repeat("nested/", 20)
	a, cutA := Cut(deep+"token-staging.txt", MaxSummaryTarget)
	b, cutB := Cut(deep+"token-production.txt", MaxSummaryTarget)
	if !cutA || !cutB || a == b {
		t.Fatalf("two paths that differ only in their file name were cut to %q and %q (cut %v %v)", a, b, cutA, cutB)
	}
	for _, c := range []struct {
		name, s string
		max     int
	}{
		{"a path", deep + "token-staging.txt", MaxSummaryTarget},
		{"a rule", `fs.ask["` + deep + `secret.json"]`, MaxSummaryRule},
		{"two-byte runes at every cut", strings.Repeat("é", 200), MaxSummaryTarget},
		{"four-byte runes at every cut", strings.Repeat("𝄞", 100), MaxSummaryRule},
		{"one byte over", strings.Repeat("x", MaxSummaryTarget+1), MaxSummaryTarget},
		{"a bound with no room for both ends", "abcdefgh", 4},
	} {
		got, cut := Cut(c.s, c.max)
		if !cut || len(got) > c.max || !utf8.ValidString(got) {
			t.Errorf("%s: Cut = %q (%d bytes, cut %v), want a valid cut of at most %d bytes", c.name, got, len(got), cut, c.max)
			continue
		}
		if c.max < len(cutMark)+2 {
			if !strings.HasPrefix(c.s, got) {
				t.Errorf("%s: Cut = %q, want a start of %q", c.name, got, c.s)
			}
			continue
		}
		head, tail, ok := strings.Cut(got, cutMark)
		if !ok || !strings.HasPrefix(c.s, head) || !strings.HasSuffix(c.s, tail) || len(tail) < len(head) || head == "" {
			t.Errorf("%s: Cut = %q, want a start of %q, the mark and a longer end of it", c.name, got, c.s)
		}
		if c.max-len(got) > 3 {
			t.Errorf("%s: Cut = %q (%d bytes) leaves more than a rune's room under the bound %d", c.name, got, len(got), c.max)
		}
	}
	for _, s := range []string{"", "short", strings.Repeat("y", MaxSummaryTarget)} {
		if got, cut := Cut(s, MaxSummaryTarget); cut || got != s {
			t.Errorf("Cut(%q) = %q, %v; want it whole and not marked", s, got, cut)
		}
	}
}
