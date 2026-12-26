// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/attention-span-ai/tego/internal/setup"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
	"github.com/attention-span-ai/tego/pkg/spec/subpath"
)

// screenRow is one line of the start screen: a few words, and what the rules allow under them.
type screenRow struct {
	name   string
	values []string
}

// rulesPlace is what the rows need to name a path the way a person does: the project and the home with their links
// followed, and the folder Tego keeps for the agent's login ("" for none).
type rulesPlace struct{ project, home, kept, agent string }

// rulesRows says what the compiled rules rt allow. It reads only rt, never what was asked for, so a row cannot say less
// than the run will allow; what it cannot name in other words it shows as it is written.
func rulesRows(rt *agent.RuleTable, at rulesPlace) []screenRow {
	rows := append([]screenRow{{"Changes files in", writeWords(rt, at)}}, readsRows(rt)...)
	rows = append(rows, screenRow{"Reaches", netWords(rt)})
	if len(rt.FSAsk) > 0 || len(rt.NetAsk) > 0 || rt.HasAskRead() {
		rows = append(rows, screenRow{"Asks you first", []string{"before some files or addresses"}})
	}
	return rows
}

// writeWords are the places rt lets the agent change, the project first. A place inside another one listed is left out,
// and so are the devices every program uses.
func writeWords(rt *agent.RuleTable, at rulesPlace) []string {
	var paths []string
	for _, r := range rt.FS {
		if r.Kind == agent.FSWrite && !standardDevice(r.Path) {
			paths = append(paths, r.Resolved)
		}
	}
	slices.Sort(paths)
	paths = slices.Compact(paths)
	paths = slices.DeleteFunc(slices.Clone(paths), func(p string) bool {
		return slices.ContainsFunc(paths, func(o string) bool { return o != p && subpath.Within(p, o) })
	})
	elsewhere := slices.DeleteFunc(slices.Clone(paths), func(p string) bool { return subpath.Within(p, at.project) })
	paths = append(slices.DeleteFunc(paths, func(p string) bool { return !subpath.Within(p, at.project) }), elsewhere...)
	words := make([]string, len(paths))
	for i, p := range paths {
		if words[i] = tildeHome(p, at.home); p == at.kept {
			words[i] = at.agent + "'s own folder"
		}
	}
	if len(words) == 0 {
		return []string{"no folder"}
	}
	return words
}

// standardDevice reports whether p is a device that programs write to and that holds nothing: no place of a person's.
func standardDevice(p string) bool {
	return slices.Contains([]string{"/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom", "/dev/tty", "/dev/pts", "/dev/ptmx"}, p)
}

// readsRows say whether the places of the built-in list, which hold secrets, are closed to the agent, and on a line
// below where they are not.
func readsRows(rt *agent.RuleTable) []screenRow {
	places := []string{"your saved logins and keys, and this project's .env files"}
	if fs := rt.DecisionContract().FS; fs != nil && fs.DenyRead != nil && len(fs.DenyRead) == 0 {
		return []screenRow{{"Can also read", places}}
	}
	rows, but := []screenRow{{"Never reads", places}}, ""
	if rt.Reads.Mode == agent.ReadsDirect {
		but = " outside the folders above"
	}
	if len(rt.AskReadRelaxes) > 0 {
		but += " unless you say yes"
	}
	if but != "" {
		rows = append(rows, screenRow{"", []string{strings.TrimSpace(but)}})
	}
	return rows
}

// secretsOpen says, of the warnings of a compile, that a place the reads row names may be readable all the same, and ""
// when none says so.
func secretsOpen(ds []agent.Diagnostic) string {
	for _, d := range ds {
		if d.Code != agent.CodeUnenforced || d.Severity != agent.SeverityWarning {
			continue
		}
		switch {
		case strings.Contains(d.Message, "deny_read scan for .env files"):
			return "Tego could not look through all of this project, so the agent may be able to read a .env file in it."
		case strings.HasPrefix(d.Message, "deny_read "):
			return "The agent can read one of those places all the same: a program or folder these rules allow holds it."
		}
	}
	return ""
}

// hostWords are the names a person knows the agents' own hosts by.
var hostWords = map[string]string{
	"api.anthropic.com:443": "Claude's API",
	"api.openai.com:443":    "OpenAI's API",
	"chatgpt.com:443":       "ChatGPT",
	"auth.openai.com:443":   "ChatGPT",
}

// netWords are the places rt lets the agent connect to, each once, the agents' own hosts first and the servers it starts
// itself (net.own_servers) last.
func netWords(rt *agent.RuleTable) []string {
	if rt.NetUnrestricted() {
		return []string{"any address on the internet and on your network"}
	}
	var own, others []string
	add := func(raw, host string, port int) {
		word, to := raw, &others
		if host != "" && port != 0 { // 0 is every port of the host, which the rules' own words say
			at := host + ":" + strconv.Itoa(port)
			if word = hostWords[at]; word != "" {
				to = &own
			} else if word = setup.RegistryLabel(at); word == "" {
				word = strings.TrimSuffix(at, ":443")
			}
		}
		if !slices.Contains(*to, word) {
			*to = append(*to, word)
		}
	}
	for _, r := range rt.Net {
		if r.Verdict == agent.VerdictAllow {
			add(r.Raw, r.Host, r.Port)
		}
	}
	for _, m := range rt.DecisionContract().Models {
		add("", m.Host, m.Port)
	}
	words := slices.Concat(own, others)
	if slices.ContainsFunc(rt.Reach, rt.OwnServersAt) {
		words = append(words, "servers it starts on this computer")
	}
	if len(words) == 0 {
		return []string{"nothing"}
	}
	return words
}

const (
	rowName  = 22 // the width of a row's name
	rowWidth = 52 // where its values go on in a next line, so that the screen fits a window of 80 columns
	rowItems = 12 // the most values one row lists
)

// lines are r as the screen prints it: the values with commas, broken between two of them.
func (r screenRow) lines() []string {
	values := r.values
	if more := len(values) - rowItems; more > 0 {
		values = append(slices.Clone(values[:rowItems]), fmt.Sprintf("and %d more", more))
	}
	var lines []string
	name, line := r.name, ""
	for i, v := range values {
		v = record.Printable(v)
		if i < len(values)-1 {
			v += ","
		}
		if line != "" && len(line)+1+len(v) > rowWidth {
			lines = append(lines, fmt.Sprintf("%-*s%s", rowName, name, line))
			name, line = "", ""
		}
		line = strings.TrimSpace(line + " " + v)
	}
	return append(lines, fmt.Sprintf("%-*s%s", rowName, name, line))
}
