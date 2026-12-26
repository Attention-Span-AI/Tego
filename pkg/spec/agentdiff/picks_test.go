// SPDX-License-Identifier: AGPL-3.0-only

package agentdiff

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// picks turns bytes into choices, so that one builder of small tables serves the property test (random bytes) and the
// fuzz target (the fuzzer's). A list of bytes that ran out chooses 0.
type picks []byte

func (p *picks) n(limit int) int {
	if len(*p) == 0 {
		return 0
	}
	v := int((*p)[0]) % limit
	*p = (*p)[1:]
	return v
}

// some are the members of from a byte chooses.
func (p *picks) some(from []string) []string {
	out := []string{}
	set := p.n(256)
	for i, v := range from {
		if set&(1<<i) != 0 {
			out = append(out, v)
		}
	}
	return out
}

// listed is some, or no list at all.
func (p *picks) listed(from []string) []string {
	if p.n(4) == 0 {
		return nil
	}
	return p.some(from)
}

// asked is one thing an agent can do and how a table answers it, 0 refused to 2 allowed.
type asked struct {
	what   string
	answer func(*agent.RuleTable) int
}

// agrees holds one family's answer for a pair of tables to the answers the run-time decider gives: Narrowed and
// Unchanged let nothing through more, Widened lets something through more, and Swapped lets something through less too.
// CannotClassify is always allowed, and returned.
func agrees(t *testing.T, name string, a, b *agent.RuleTable, universe []asked) Result {
	t.Helper()
	compare := families[slices.IndexFunc(families, func(f family) bool { return f.Family == name })].compare
	r := compare(a, b)
	swapped := r.Direction == Widened && compare(b, a).Direction == Widened
	if r.Direction == CannotClassify {
		return r
	}
	looser, stricter := "", ""
	for _, q := range universe {
		switch x, y := q.answer(a), q.answer(b); {
		case y > x:
			looser = q.what
		case y < x:
			stricter = q.what
		}
	}
	want := Unchanged
	switch {
	case looser != "":
		want = Widened
	case stricter != "":
		want = Narrowed
	}
	if r.Direction != want || swapped != (looser != "" && stricter != "") || (r.Direction == Widened) != (len(r.NewlyAllowed) > 0) {
		t.Fatalf("%s: %+v, swapped %v, but the decider lets through more: %q, and less: %q\nbefore: %s\nafter: %s",
			name, r, swapped, looser, stricter, showOpen(a), showOpen(b))
	}
	return r
}

// showOpen is what the comparisons of picks' tables read of one.
func showOpen(t *agent.RuleTable) string {
	var b strings.Builder
	for _, s := range t.Contract.MCP {
		fmt.Fprintf(&b, "\n  %s %q tools %#v", s.Name, s.Command, s.Tools)
	}
	fmt.Fprintf(&b, "\n  http %+v\n  dns %+v %+v denied %v", t.HTTP, t.DNS, t.DNSQueries, t.DeniedResolved)
	return b.String()
}

// randomPairs asks property about pairs drawn from random bytes and says how often each direction came up. One of the
// directions that hardly came up fails: the property would hold nothing there.
func randomPairs(t *testing.T, property func(*testing.T, []byte) Direction, directions ...Direction) {
	t.Helper()
	t.Parallel()
	pairs := 200_000
	if testing.Short() || raceEnabled {
		pairs = 20_000
	}
	r := rand.New(rand.NewPCG(20261224, 1))
	counts := map[Direction]int{}
	data := make([]byte, 64)
	for range pairs {
		for i := range data {
			data[i] = byte(r.Uint32())
		}
		counts[property(t, data)]++
	}
	t.Logf("%d pairs: %v", pairs, counts)
	for _, d := range directions {
		if counts[d] < pairs/500 {
			t.Errorf("%s came up %d times in %d pairs", d, counts[d], pairs)
		}
	}
}
