// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"maps"
	"slices"
	"strings"

	"github.com/attention-span-ai/tego/internal/registry"
	"github.com/attention-span-ai/tego/internal/shellword"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// usualWords are other tools' words for what a tego command does.
var usualWords = map[string]string{
	"claude-code": "claude",
	"install":     "setup",
	"list":        "session list",
	"login":       "setup",
	"logs":        "session show --last",
	"ls":          "session list",
	"ps":          "session list",
	"remove":      "uninstall",
	"sessions":    "session list",
	"ui":          "dashboard",
	"upgrade":     "update",
}

// insteadOf is what to type instead of word, which is no command of cmds. The word may also be what a command takes: a
// rules file, saved rules, or a program that is to run under rules.
func insteadOf(word string, cmds []Command) string {
	shown := record.Printable(shellword.Quote(word))
	if strings.HasSuffix(word, ".yaml") || savedRulesNamed(word) {
		return "to start an agent under these rules: tego run " + shown
	}
	if _, usual := usualWords[word]; !usual && !strings.Contains(word, "/") {
		if _, err := guideLookPath(word); err == nil {
			return "to start " + shown + " under rules: tego setup, then choose Another program"
		}
	}
	known := slices.Collect(maps.Keys(usualWords))
	for _, c := range cmds {
		if !c.Hidden && !strings.Contains(c.Name, " ") {
			known = append(known, c.Name)
		}
	}
	near := nearWord(word, known)
	if near == "" {
		return "run tego help for the list"
	}
	if c, ok := usualWords[near]; ok {
		near = c
	}
	return "did you mean tego " + near + "?"
}

// nearWord is the one of known that word is probably a slip for, or the start of, "" when none is close.
func nearWord(word string, known []string) string {
	if len(word) >= 3 {
		begun := slices.DeleteFunc(slices.Sorted(slices.Values(known)), func(k string) bool { return !strings.HasPrefix(k, word) })
		if len(begun) > 0 && !slices.ContainsFunc(begun, func(k string) bool { return !strings.HasPrefix(k, begun[0]) }) {
			return begun[0] // the only one, or the start of the others: session of sessions
		}
	}
	within := 2
	if len(word) < 5 {
		within = 1
	}
	return agent.Nearest(word, known, within)
}

// savedRulesNamed reports whether word names rules of the person or of the project here.
func savedRulesNamed(word string) bool {
	if !registry.IsName(word) {
		return false
	}
	m, _, err := loadMachine(config.TrustWarn)
	if err != nil {
		return false
	}
	places, rerr := registryPlaces(m)
	return rerr == nil && slices.Contains(places.AllNames(), word)
}
