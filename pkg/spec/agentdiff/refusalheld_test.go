// SPDX-License-Identifier: AGPL-3.0-only

package agentdiff

import (
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

func TestRefusalHeld(t *testing.T) {
	rw := agent.AccessWriteSet
	table := func(rows ...agent.FSRule) *agent.RuleTable { return &agent.RuleTable{FS: rows} }
	for _, c := range []struct {
		name   string
		rt     *agent.RuleTable
		path   string
		write  bool
		held   bool
		reopen string
	}{
		{"a refusal that covers the path", table(agent.FSRule{Kind: agent.FSDenyRead, Path: "/p"}), "/p/docs/token", false, true, ""},
		{"the refusal's own path", table(agent.FSRule{Kind: agent.FSDenyRead, Path: "/p/docs/token"}), "/p/docs/token", false, true, ""},
		{"no refusal row at all", table(agent.FSRule{Kind: agent.FSWrite, Path: "/p/out", Access: rw}), "/p/docs/token", false, false, ""},
		{"a refusal beside the path", table(agent.FSRule{Kind: agent.FSDenyRead, Path: "/p/secret"}), "/p/docs/token", false, false, ""},
		{"an ask_read question is no refusal", table(agent.FSRule{Kind: agent.FSDenyRead, Path: "/p", AskRead: true}), "/p/docs/token", false, false, ""},
		{"a write entry beneath the refusal reopens a read", table(agent.FSRule{Kind: agent.FSDenyRead, Path: "/p"},
			agent.FSRule{Kind: agent.FSWrite, Path: "/p/docs", Access: rw, Raw: "/p/docs/"}), "/p/docs/token", false, false, "/p/docs/"},
		{"a write entry elsewhere beneath it reopens nothing here", table(agent.FSRule{Kind: agent.FSDenyRead, Path: "/p"},
			agent.FSRule{Kind: agent.FSWrite, Path: "/p/out", Access: rw}), "/p/docs/token", false, true, ""},
		{"a write entry above the refusal does not reopen it", table(agent.FSRule{Kind: agent.FSWrite, Path: "/p", Access: rw},
			agent.FSRule{Kind: agent.FSDenyRead, Path: "/p/docs"}), "/p/docs/token", false, true, ""},
		{"a write entry at the refusal's own path is not nearer", table(agent.FSRule{Kind: agent.FSDenyRead, Path: "/p/docs"},
			agent.FSRule{Kind: agent.FSWrite, Path: "/p/docs", Access: rw}), "/p/docs/token", false, true, ""},
		{"a deny_write is held", table(agent.FSRule{Kind: agent.FSWrite, Path: "/p", Access: rw}, agent.FSRule{Kind: agent.FSDenyWrite, Path: "/p/docs"}), "/p/docs/a", true, true, ""},
		{"a write entry beneath a deny_write reopens the write", table(agent.FSRule{Kind: agent.FSWrite, Path: "/p", Access: rw},
			agent.FSRule{Kind: agent.FSDenyWrite, Path: "/p/docs"}, agent.FSRule{Kind: agent.FSWrite, Path: "/p/docs/out", Access: rw}), "/p/docs/out/a", true, false, "/p/docs/out"},
	} {
		t.Run(c.name, func(t *testing.T) {
			held, by := RefusalHeld(c.rt, c.path, c.write)
			if held != c.held || by != c.reopen {
				t.Fatalf("RefusalHeld = %v %q, want %v %q", held, by, c.held, c.reopen)
			}
		})
	}
	if held, _ := RefusalHeld(nil, "/p", false); held {
		t.Error("a nil table holds a refusal")
	}
}
