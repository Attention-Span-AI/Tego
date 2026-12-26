// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/contracts"
	"github.com/attention-span-ai/tego/internal/control/rules"
	"github.com/attention-span-ai/tego/internal/testutil"
)

// TestBuilderStillCheckingInChrome: a draft the machine was too busy to check yet shows "Still checking…" with no error
// and no Save, the page asks again by itself, and the Save form appears once the check answers, with no click.
func TestBuilderStillCheckingInChrome(t *testing.T) {
	c := placeChrome(t)
	f := newChangeFix(t)
	var busy atomic.Bool
	var asked atomic.Int64
	busy.Store(true)
	f.svc.Compile = func(context.Context, rules.CheckContext, []byte) error {
		asked.Add(1)
		if busy.Load() {
			return contracts.CompileNotFinished(context.DeadlineExceeded)
		}
		return nil
	}
	s, addr, _ := liveServer(t, f.root, 10*time.Second, 30*time.Second)
	s.cfg.Setup, s.cfg.Rules, s.cfg.Machine = f.svc, f.svc, f.svc.Machine
	dir := filepath.Join(filepath.Dir(f.proj), "checking-proj")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, w := range []int{1280, 390} {
		for _, scheme := range []string{"light", "dark"} {
			t.Run(fmt.Sprintf("%d/%s", w, scheme), func(t *testing.T) {
				busy.Store(true)
				asked.Store(0)
				q := url.Values{"mode": {"blank"}, "dir": {dir}, "name": {"checking"}, "to": {"project"}, "cmd": {"/bin/sh"}, "preview": {"1"}}
				tb := sweepTab(t, c, t.Name(), w, 900, scheme)
				defer c.closeTarget(t, tb.target)
				c.call(t, tb.session, "Page.navigate", map[string]any{"url": a1URL(addr, "/rules/new?"+q.Encode())})
				tb.until(t, "the draft is still being checked", `document.readyState==='complete' && !!document.querySelector('#builder-result [data-checking]')`)
				if tb.eval(t, `!document.querySelector('#builder-save form') && !Array.from(document.querySelectorAll('.err')).some(e=>e.checkVisibility()) && /Still checking/.test(document.getElementById('builder-save').textContent)`) != "true" {
					t.Error("while checking the page offers Save, shows an error, or does not say it is still checking")
				}
				pageChecks(t, tb, "builder, still checking", w, fmt.Sprintf("dash-builder-checking-%d-%s", w, scheme), "#builder-save")
				first := asked.Load()
				testutil.Eventually(t, func() bool { return asked.Load() >= first+2 }, "the page asks again by itself")
				busy.Store(false)
				tb.until(t, "Save appears with no click", `!document.querySelector('[data-checking]') && !!document.querySelector('#builder-save form [name=base]')`)
				pageChecks(t, tb, "builder, checked", w, fmt.Sprintf("dash-builder-checked-%d-%s", w, scheme), "#builder-save")
			})
		}
	}
}
