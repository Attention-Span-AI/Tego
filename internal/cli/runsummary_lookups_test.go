// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"crypto/rand"
	"path/filepath"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestRefusedClauseSaysAddressLookupsApart: the closing line counts what the agent tried. The connects a name lookup
// makes to compare addresses sent nothing, so they follow in words of their own and are not in the rule's count.
func TestRefusedClauseSaysAddressLookupsApart(t *testing.T) {
	for _, tc := range []struct {
		name  string
		tcp   int
		want  string
		total int
	}{
		{"beside a refused connect", 1, "refused 1 (no rule allows it 1) and 2 address lookups that sent nothing", 3},
		{"alone", 0, "refused 0 and 2 address lookups that sent nothing", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := t.TempDir()
			var host [32]byte
			rid, err := identity.NewRunID(host, time.Now(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			id := string(rid)
			dir := filepath.Join(base, id)
			w, err := ledger.Open(dir, record.RunRef{ID: id, Agent: "svc"}, ledger.WithAnchor(ledger.NewFileChainAnchor(filepath.Join(base, "chain.log"))))
			if err != nil {
				t.Fatal(err)
			}
			if err := w.WriteRunStart(record.RunStartPayload{Command: []string{"node", "fetch.js"}, Cwd: "/w/proj", Tier: "landlock", Capture: "off"}); err != nil {
				t.Fatal(err)
			}
			refuse := func(p record.NetPayload) {
				e := &record.Event{Kind: record.KindNet, Source: record.SourceSupervisor, PID: 1, TID: 1, Verdict: record.VerdictRefused,
					Rule: "unmatched", Reason: record.ReasonNetNotAllowed, Attr: record.Unattributed(), Authority: record.AuthorityRule}
				if err := e.SetPayload(p); err != nil {
					t.Fatal(err)
				}
				if err := w.Append(e); err != nil {
					t.Fatal(err)
				}
			}
			refuse(record.NetPayload{Proto: "udp", Dst: "203.0.113.9:0"})
			refuse(record.NetPayload{Proto: "udp", Dst: "203.0.113.11:0"})
			for range tc.tcp {
				refuse(record.NetPayload{Proto: "tcp", Dst: "203.0.113.10:443"})
			}
			if err := w.Close(record.RunEndPayload{Reason: record.RunEndExit}); err != nil {
				t.Fatal(err)
			}
			rc, err := receiptOf(t.Context(), dir)
			if err != nil {
				t.Fatal(err)
			}
			if got := refusedClause(rc); got != tc.want || rc.Refusals.Total != tc.total {
				t.Errorf("refusedClause = %q with total %d, want %q with %d", got, rc.Refusals.Total, tc.want, tc.total)
			}
		})
	}
}
