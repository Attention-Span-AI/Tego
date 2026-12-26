// SPDX-License-Identifier: AGPL-3.0-only

package runtime

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/internal/runtime/ask"
	"github.com/attention-span-ai/tego/internal/runtime/cgroup"
	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// What a run tells its launcher of a held request is the word every page shows for it: a file open an fs.ask entry
// holds is a write, and one an fs.ask_read entry holds is a read. The launcher's desktop notice prints the word as it
// is given, and is not given the rule (ADR 0122).
func TestAskPendingIsToldTheWordThePagesShow(t *testing.T) {
	const id = "r-00000000-000000000000a-askwrd"
	dir := filepath.Join(t.TempDir(), id)
	w, err := ledger.Open(dir, record.RunRef{ID: id, Agent: "ask-test"}, ledger.WithAnchor(nopAnchor{}))
	if err != nil {
		t.Fatal(err)
	}
	if err = w.WriteRunStart(record.RunStartPayload{Command: []string{"true"}, Tier: "landlock"}); err != nil {
		t.Fatal(err)
	}
	cg, err := unifiedAskCgroup(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	told := make(chan AskPending, 1)
	r := newTestRunner(Deps{Clock: fixedClock{at: time.Now()}, Enforce: tierBackend{backend.TierLandlock, backend.Matrix(backend.TierLandlock)},
		AskPending: func(p AskPending) { told <- p }})
	r.writer, r.dir, r.cg = w, dir, cgroup.Cgroup{Path: "/sys/fs/cgroup" + cg, ID: 1}
	r.rt = &agent.RuleTable{Contract: &agent.Contract{Name: "ask-words"}, Record: agent.RecordSummary,
		AskConfig: &agent.AskConfig{Timeout: agent.Duration(time.Minute), MaxPending: 1}}
	r.handle, r.notifyFD = tier1Handle{}, sys.InertForTest(3)
	if err = r.startAsk(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.stopAsk(); _ = w.Close(record.RunEndPayload{Reason: record.RunEndExit}) })

	for _, c := range []struct{ name, rule, want string }{
		{"an fs.ask entry holds a write", "fs.ask[./out/]", "write"},
		{"an fs.ask_read entry holds a read", "fs.ask_read[./secrets/]", "read"},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan struct{})
			go func() {
				defer close(done)
				_, _ = r.askBroker.Request(ctx, ask.Request{Op: "open", Hold: ask.HoldOpen, Rule: c.rule, Target: "/tmp/x", PID: os.Getpid(), TID: os.Getpid()})
			}()
			// The request is withdrawn before the next one: the broker holds one at a time here.
			defer func() { cancel(); <-done }()
			if p := testutil.Await(t, told, "the launcher to be told of the held request"); p.Op != c.want {
				t.Errorf("told %q for a held open under %s, want %q", p.Op, c.rule, c.want)
			}
		})
	}
}
