// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// An agent is named after its project's folder (agentNameFor). Two agents in one project, or two projects whose folders
// have one name, are two agents: the second gets a name of its own, so setting it up never asks to replace the first.

// maxAgentName is the longest name an agent may have (identity.ParseAgentID).
const maxAgentName = 40

// nameBeside is the name for an agent that starts program in the folder abs: name, unless another agent has it. Then
// the folder above the project (work-app) or the program (app-codex) says which one this is, and after those a number.
// note says what has the name already, since the person will see two agents from now on; "" when nothing has.
func nameBeside(m *config.Machine, name, program, abs string) (free, note string) {
	base := name
	inFolder, withProgram := false, false
	for i := 2; i < 100; i++ {
		folder, runs := agentAt(m, name)
		otherFolder := folder != "" && !sameDir(folder, abs)
		if !otherFolder && (runs == "" || runs == program) {
			return name, note
		}
		if note == "" {
			note = name + " is there already and stays as it is: it runs " + programLabel(runs)
			if otherFolder {
				note = name + " is there already and stays as it is: it works in " + tildeHome(folder, m.Home)
			}
		}
		switch {
		case otherFolder && !inFolder:
			inFolder = true
			name = joinName(agentNameFor(filepath.Dir(abs)), name)
		case !otherFolder && !withProgram:
			withProgram = true
			name = joinName(name, agentNameFor(program))
		default:
			name = joinName(base, strconv.Itoa(i))
		}
	}
	return base, "" // saveAgent and projectFor then ask before anything is replaced
}

// joinName is a and b with a dash between them. The longer half gives way to the limit of a name, and both when each
// would take more than half of it.
func joinName(a, b string) string {
	room := maxAgentName - len("-")
	a = strings.TrimRight(a[:min(len(a), max(room-len(b), room/2))], "-")
	b = strings.TrimRight(b[:min(len(b), room-len(a))], "-")
	return a + "-" + b
}

// agentAt is what the agent called name works in and starts: "" for a folder or a program that cannot be told, and for
// both when there is no such agent.
func agentAt(m *config.Machine, name string) (folder, program string) {
	if savedRulesFile(m, name) == "" {
		return "", ""
	}
	folder = userLinks(m).folder(name) // no link, or one to a folder that is gone: the project is not another one
	if c := registryRules(m, name); c != nil {
		program = programOf(c.Command)
	} else {
		program = programInText(m, name)
	}
	return folder, program
}

// programInText is the program of the one agent that the text of the rules called name speaks of, for rules that do not
// load: "" when it speaks of none or of several.
func programInText(m *config.Machine, name string) string {
	file, err := agentFile(m, name)
	if err != nil {
		return ""
	}
	text, err := readRulesPath(file)
	if err != nil {
		return ""
	}
	found := ""
	for _, a := range guideAgents {
		if a.harness == "" || !regexp.MustCompile(`\b`+regexp.QuoteMeta(a.command)+`\b`).Match(text) {
			continue
		}
		if found != "" {
			return ""
		}
		found = a.command
	}
	return found
}

// programOf is the program a command starts, without its folder. A line with shell characters is kept as
// /bin/sh -c LINE (setup.Compose), and there it is the line's first word.
func programOf(argv []string) string {
	if len(argv) == 3 && argv[0] == "/bin/sh" && argv[1] == "-c" {
		argv = strings.Fields(argv[2])
	}
	if len(argv) == 0 {
		return ""
	}
	return filepath.Base(argv[0])
}

// programLabel is a program's name for a person: the guide's own name for an agent it knows.
func programLabel(program string) string {
	for _, a := range guideAgents {
		if a.harness != "" && a.command == program {
			return a.label
		}
	}
	return program
}
