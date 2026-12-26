// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"testing"

	"github.com/attention-span-ai/tego/internal/control/rules"
)

// TestLiveBlockCovers: a live block on a folder covers the paths beneath it, and a block on / covers every path.
func TestLiveBlockCovers(t *testing.T) {
	write := &rules.ActPlan{Kind: "write", What: "/etc/x"}
	for _, tc := range []struct {
		name        string
		p           *rules.ActPlan
		kind, value string
		want        bool
	}{
		{"the folder itself", write, "write", "/etc", true},
		{"a folder written with a slash", write, "write", "/etc/", true},
		{"the path itself", write, "path", "/etc/x", true},
		{"the root", write, "write", "/", true},
		{"a path block on the root", write, "path", "/", true},
		{"a folder that only shares the prefix", write, "write", "/et", false},
		{"another folder", write, "write", "/var", false},
		{"the other kind", write, "read", "/etc", false},
		{"an empty value", write, "write", "", false},
		{"exec by its base name", &rules.ActPlan{Kind: "exec", Program: "/usr/bin/git"}, "exec", "git", true},
		{"net by its host", &rules.ActPlan{Kind: "net", Dest: "1.2.3.4:443", Host: "example.org"}, "net", "example.org", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := liveBlockCovers(tc.p, tc.kind, tc.value); got != tc.want {
				t.Errorf("liveBlockCovers(%+v, %q, %q) = %v, want %v", tc.p, tc.kind, tc.value, got, tc.want)
			}
		})
	}
}
