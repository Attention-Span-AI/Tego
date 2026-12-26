// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/attention-span-ai/tego/internal/contracts"
	"github.com/attention-span-ai/tego/internal/control/rules"
)

// TestADraftNotCheckedYetSaysStillChecking: while the machine is too busy to check a draft, the builder says "Still
// checking" and offers no Save, with no error; the next ask finds the answer and offers Save; the same unfinished
// check, asked again for a minute, is a failure. A real compile error is a failure at once.
func TestADraftNotCheckedYetSaysStillChecking(t *testing.T) {
	f := newRulesFix(t)
	rs := f.withSetup(t)
	var busy atomic.Bool
	busy.Store(true)
	rs.Compile = func(context.Context, rules.CheckContext, []byte) error {
		if busy.Load() {
			return contracts.CompileNotFinished(context.DeadlineExceeded)
		}
		return nil
	}
	dir := filepath.Join(filepath.Dir(f.proj), "busy-proj")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	q := url.Values{"dir": {dir}, "preset": {"no-secrets"}, "cmd": {"sh"}, "preview": {"1"}}
	_, body := f.get(t, "/rules/new?"+q.Encode())
	for _, bad := range []string{"Create agent.yaml", "Fix the problems above", "error:", "did not finish in time"} {
		if strings.Contains(body, bad) {
			t.Errorf("while checking, the page shows %q", bad)
		}
	}
	if !strings.Contains(body, "data-checking") || !strings.Contains(body, "Still checking") {
		t.Error("the page does not say it is still checking")
	}

	busy.Store(false)
	_, body = f.get(t, "/rules/new?"+q.Encode())
	if strings.Contains(body, "data-checking") || !strings.Contains(body, "Create agent.yaml") {
		t.Error("the check answered, and the page still says checking or offers no Save")
	}

	busy.Store(true)
	q.Set("waited", "60")
	_, body = f.get(t, "/rules/new?"+q.Encode())
	if strings.Contains(body, "data-checking") || strings.Contains(body, "Create agent.yaml") || !strings.Contains(body, "did not finish in time") {
		t.Error("after a minute of asking the unfinished check is not a failure in its own words")
	}

	rs.Compile = func(context.Context, rules.CheckContext, []byte) error { return os.ErrInvalid }
	q.Del("waited")
	_, body = f.get(t, "/rules/new?"+q.Encode())
	if strings.Contains(body, "data-checking") || strings.Contains(body, "Create agent.yaml") {
		t.Error("a compile error is shown as still checking, or offers Save")
	}
}
