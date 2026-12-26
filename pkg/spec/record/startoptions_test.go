// SPDX-License-Identifier: AGPL-3.0-only

package record

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// run_start.start_options tells a run that was given no option ([]) from a ledger that does not say (absent), and
// holds nothing but option words: a path, a value of more than letters or a free text is refused.
func TestRunStartStartOptions(t *testing.T) {
	for _, c := range []struct {
		name string
		opts *[]string
		want string // what the JSON holds, "" for no member
	}{
		{"does not say", nil, ""},
		{"none given", &[]string{}, `"start_options":[]`},
		{"given", &[]string{"--tier=cgroup", "--offline"}, `"start_options":["--tier=cgroup","--offline"]`},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := RunStartPayload{RecordMinor: MinorAskResolverPath, StartOptions: c.opts}
			if err := p.ValidateFields(); err != nil {
				t.Fatal(err)
			}
			b, err := json.Marshal(p)
			if err != nil {
				t.Fatal(err)
			}
			if has := strings.Contains(string(b), "start_options"); has != (c.want != "") || !strings.Contains(string(b), c.want) {
				t.Fatalf("payload %s, want %q", b, c.want)
			}
			var back RunStartPayload
			if err := json.Unmarshal(b, &back); err != nil {
				t.Fatal(err)
			}
			if (back.StartOptions == nil) != (c.opts == nil) || back.StartOptions != nil && !slices.Equal(*back.StartOptions, *c.opts) {
				t.Fatalf("read back %v, want %v", back.StartOptions, c.opts)
			}
		})
	}
	many := make([]string, MaxStartOptions+1)
	for i := range many {
		many[i] = "--o" + strings.Repeat("o", i)
	}
	for i, bad := range [][]string{many, {"--status-file=/run/x"}, {"--tier=Cgroup"}, {"tier"}, {"--tier cgroup"},
		{"--offline", "--offline"}, {"--record=full;id"}} {
		t.Run("refused "+strconv.Itoa(i), func(t *testing.T) {
			p := RunStartPayload{RecordMinor: MinorAskResolverPath, StartOptions: &bad}
			if err := p.ValidateFields(); err == nil || !strings.Contains(err.Error(), "start-options") {
				t.Fatalf("%q: %v, want a start-options refusal", bad, err)
			}
		})
	}
}
