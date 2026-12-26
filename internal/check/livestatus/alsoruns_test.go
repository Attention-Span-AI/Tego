// SPDX-License-Identifier: AGPL-3.0-only

package livestatus

import (
	"slices"
	"testing"
)

// TestAlsoRunsAndFenceKeys: what a lift of an exec fence entry lets run besides its own file is what its wrapper walk
// derived (the chain of a derived exec starts at the entry's file), and the fence's entries are named kind:value.
func TestAlsoRunsAndFenceKeys(t *testing.T) {
	raw := []byte(`{"tier":"cgroup","record_minor":99,"live_mode":"adjustable",` +
		`"live_fence":{"sha256":"x","entries":[{"kind":"exec","value":"/nix/store/a-gh/bin/gh","source":"new","rule":"r"},` +
		`{"kind":"net","value":"api.example.com:443","source":"new","rule":"r"}]},` +
		`"derived_execs":[{"entry":"gh","level":"makeWrapper target","path":"/nix/store/a-gh/bin/.gh-wrapped","chain":["/nix/store/a-gh/bin/gh","/nix/store/a-gh/bin/.gh-wrapped"]},` +
		`{"entry":"aws","level":"makeWrapper target","path":"/nix/store/b-aws/bin/.aws-wrapped","chain":["/nix/store/b-aws/bin/aws","/nix/store/b-aws/bin/.aws-wrapped"]}]}`)
	f := FromStartJSON(raw)
	if got := f.AlsoRuns("/nix/store/a-gh/bin/gh"); !slices.Equal(got, []string{"/nix/store/a-gh/bin/.gh-wrapped"}) {
		t.Errorf("AlsoRuns(gh) = %v, want only gh's own target", got)
	}
	if got := f.AlsoRuns("/nix/store/b-aws/bin/aws"); len(got) != 1 {
		t.Errorf("AlsoRuns(aws) = %v", got)
	}
	if got := f.AlsoRuns("jq"); got != nil {
		t.Errorf("AlsoRuns(a name) = %v, want none", got)
	}
	if got := f.FenceKeys(); !slices.Equal(got, []string{"exec:/nix/store/a-gh/bin/gh", "net:api.example.com:443"}) {
		t.Errorf("FenceKeys = %v", got)
	}
}
