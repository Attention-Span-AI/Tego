// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"cmp"
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// The tests describe a source tree with every level, whichever edition they run in; this file's name the other.
func init() {
	backend.RebuildAdvice = cmp.Or(backend.RebuildAdvice, "use a tego built with the BPF objects")
}

// The Model routes page is a layer an edition may leave out with its files, so the tests that walk every page
// reach its fixtures here: model_routes_test.go and model_routes_chrome_test.go set them from init.
var (
	routesTest struct {
		fixture, live func(*testing.T) string
	}
	// startingWordsLayers are a layer's words for a change refused while its run starts, by name.
	startingWordsLayers = map[string]func(error) string{}
)

const (
	routesRun      = "r-aaaaaaaa-0000000000005-routes"
	routesEndpoint = "api.anthropic.com:443"
)

// absentPage reports whether path is a page this edition leaves out.
func absentPage(path string) bool {
	return strings.HasPrefix(path, "/routes") && routesTest.fixture == nil
}

// presentPages is paths without those this edition leaves out.
func presentPages(paths ...string) []string { return slices.DeleteFunc(paths, absentPage) }

// TestTheDashboardOffersOnlyTheEditionsLevels: without Plus and Max the page that makes a contract shows no
// live mode to choose, This machine lists Basic alone, and the Glossary says what the edition has.
func TestTheDashboardOffersOnlyTheEditionsLevels(t *testing.T) {
	f := newChangeFix(t)
	f.s.cfg.Setup = f.svc // without it the page that makes a contract offers nothing at all
	s, c := f.s, f.c
	const (
		choice   = `<details class="builder-options" hidden`
		compared = "Compare modes"
	)
	if body := getRaw(t, s, c, "/rules/new"); strings.Contains(body, choice) || !strings.Contains(body, compared) {
		t.Fatal("the full edition does not offer the live modes: this test reads nothing")
	}
	if n := len(tierFacts(nil)); n != 3 {
		t.Fatalf("the full edition lists %d levels", n)
	}
	was := backend.RebuildAdvice
	t.Cleanup(func() { backend.RebuildAdvice = was })
	backend.RebuildAdvice = ""
	if body := getRaw(t, s, c, "/rules/new"); !strings.Contains(body, choice) || strings.Contains(body, compared) {
		t.Error("the page that makes a contract offers a live mode this edition cannot run")
	}
	if ts := tierFacts(nil); len(ts) != 1 || ts[0].Name != "landlock" {
		t.Errorf("This machine lists %+v", ts)
	}
	if body := getRaw(t, s, c, "/glossary"); strings.Contains(body, `id="model-route"`) != (routesTest.fixture != nil) {
		t.Error("the Glossary has the model route's word exactly when the page is there")
	}
	if body := getRaw(t, s, c, "/glossary"); !strings.Contains(body, "This edition of Tego runs rules at Basic") {
		t.Error("the Glossary does not say which level this edition has")
	}
}
