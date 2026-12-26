// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

import (
	"context"
	"fmt"
	"os"
	"testing"

	"github.com/attention-span-ai/tego/internal/guide"
	"github.com/attention-span-ai/tego/internal/guide/guidetest"
)

// phoneIntroWords is the most words a page may show above its first row, card or form at 390 px ("about 25": the
// banner of a waiting request is counted apart, and the page's tab strip and the figures of its summary count).
const phoneIntroWords = 30

// Item 10: for every page of the inventory at 390 px, the words above the first row, card or form of real content. The
// test logs each page's count (WALK lines) and fails over phoneIntroWords.
func TestPhoneLessWalkInChrome(t *testing.T) {
	v := richAgentsView()
	v.DiscoveryNotice, v.DiscoveryTruncated = "", false
	fresh := guidetest.Make(t, guidetest.Fresh)
	for _, scene := range []struct {
		name  string
		p     *phoneLess
		pages []struct{ name, path string }
	}{
		{"", newPhoneLess(t, v), phoneWalkPages(v)},
		{"store notice: ", newPhoneLess(t, richAgentsView()), []struct{ name, path string }{{"agents", "/agents"}}},
		{"no check yet: ", newPhoneLessRoot(t, Config{Guide: func(context.Context) guide.Inputs { return fresh.Inputs(t) }}, fresh.Ledger),
			[]struct{ name, path string }{{"overview", "/"}, {"agents", "/agents"}, {"guide", "/guide"}}},
	} {
		for _, pg := range scene.pages {
			t.Run(scene.name+pg.name, func(t *testing.T) {
				tb := scene.p.open(t, pg.path, 390, "light")
				defer scene.p.close(t, tb)
				pre := readPreamble(t, tb)
				t.Logf("WALK %-34s words=%3d banner=%3d first=%s :: %s", scene.name+pg.name, pre.Words, pre.Banner, pre.First, pre.Text)
				scene.p.shot(t, tb, fmt.Sprintf("walk-%s%s-390-light", scene.name, pg.name))
				if os.Getenv("UI2_SHOTS") != "" {
					dark := scene.p.open(t, pg.path, 390, "dark")
					scene.p.shot(t, dark, fmt.Sprintf("walk-%s%s-390-dark", scene.name, pg.name))
					scene.p.close(t, dark)
				}
				if pre.Words > phoneIntroWords {
					t.Errorf("%d words above the first row, card or form (at most %d): %s", pre.Words, phoneIntroWords, pre.Text)
				}
				if pre.Banner > 16 {
					t.Errorf("the banner of a waiting request is %d words, at most 16", pre.Banner)
				}
			})
		}
	}
}
