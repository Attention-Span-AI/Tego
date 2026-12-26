// SPDX-License-Identifier: AGPL-3.0-only

package cli

import "testing"

func guideDumbRoutes() []guidePTYRoute {
	return []guidePTYRoute{{"dumb", []guidePTYStep{
		{"Which agent do you want to supervise?", "2\n"},
		{startKeys, "c\n"}, {"What do you want to change?", "3\n"},
		{"How do you want to log in to Claude Code?", "2\n"},
		{"Paste your Anthropic API key", "test-token\n"},
		{startKeys, "c\n"}, {"What do you want to change?", "1\n"},
		{"Which project should Claude Code work in?", "2\n"},
		{startKeys, "c\n"}, {"What do you want to change?", "2\n"},
		{"Which rules should Claude Code follow?", "3\n"},
		{"Which rules?", "0\n"},
		{"Other hosts it may reach", ""},
	}}}
}

func TestGuideDumbInterrupt(t *testing.T) {
	for _, route := range guideDumbRoutes() {
		for _, target := range []int{0, 1, 4, 12} {
			for _, how := range []string{"key", "signal", "term", "double", "hup"} {
				t.Run(route.steps[target].prompt+"/"+how, func(t *testing.T) { t.Parallel(); runGuidePTY(t, route, target, how, false) })
			}
		}
	}
}
