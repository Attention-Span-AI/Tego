// SPDX-License-Identifier: AGPL-3.0-only

package setup

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"

	"github.com/attention-span-ai/tego/internal/agentknow"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/presets"
)

// contractText is what render writes: a header saying what each preset promises and what is always on, then each
// section opened by a comment saying why it is there and each generated entry closed by a comment naming the flag or
// the project marker it came from. Lists are aligned so the reasons read as a column. The bytes are deterministic for
// the same inputs (golden tests in testdata/compose/).
type contractText struct {
	name                                 string
	ps                                   []presets.Preset
	argv                                 []string
	demo, reads                          bool
	hasModels                            bool // the agent's model is reached through the capture forwarder
	ownServers                           bool // the agent may run servers of its own (net.own_servers, ADR 0206)
	limits                               limits
	writes, hosts, envSet, pass, askRead []entry
	denyRead                             []entry
	held                                 []entry // the places of the agent's own folder it loads at its next start
	heldBy                               *agentknow.Agent
	heldKept                             bool    // held is in the folder of its kept login, where Tego makes nothing
	keep                                 []entry // env.keep, written only for a contract with no pass list
}

func (t contractText) has(preset string) bool {
	for _, p := range t.ps {
		if p.Name == preset {
			return true
		}
	}
	return false
}

func (t contractText) render() []byte {
	var b strings.Builder
	t.header(&b)
	t.command(&b)
	t.fsSection(&b)
	t.netSection(&b)
	t.passSection(&b)
	t.askSection(&b)
	if len(t.pass) == 0 {
		t.envSection(&b)
	}
	t.limitsSection(&b)
	return []byte(b.String())
}

// header is the opening comment, the name and the presets the contract extends.
func (t contractText) header(b *strings.Builder) {
	var names, refs []string
	for _, p := range t.ps {
		names = append(names, p.Name)
		refs = append(refs, p.Ref())
	}
	fmt.Fprintf(b, "%s --preset %s.\n", Marker, strings.Join(names, ","))
	b.WriteString("# Edit freely: `tego rules check agent.yaml` shows what will be enforced, and `tego rules check --merged agent.yaml`\n")
	b.WriteString("# prints the one rule file with every preset laid in (docs/user/presets.md).\n#\n")
	b.WriteString("# What the presets promise:\n")
	for _, p := range t.ps {
		fmt.Fprintf(b, "#   %s@%d: %s.\n", p.Ref(), p.Revision, p.Promise)
	}
	b.WriteString("#\n# Always on, preset or not: the host's local daemon sockets (docker, the D-Bus bus, ssh-agent) are refused,\n")
	b.WriteString("# since host_sockets is not set (ADR 0070), and the agent cannot gain privilege: no_new_privs is set on every\n")
	b.WriteString("# run and setuid binaries do not raise it.\n\n")
	b.WriteString("version: 0\n")
	fmt.Fprintf(b, "name: %s\n\n", strconv.Quote(t.name))
	b.WriteString("# The presets this contract builds on, in a fixed order. Their lists and this file's add up; pin one to the\n")
	b.WriteString("# revision you reviewed with tego/<preset>@<n> to keep later releases from changing it.\n")
	fmt.Fprintf(b, "extends: [%s]\n\n", strings.Join(refs, ", "))
}

// command is the program tego starts, and the reason: reads switch when asked for.
func (t contractText) command(b *strings.Builder) {
	if t.demo {
		b.WriteString("# The program tego starts. This is a short demo of the presets in sh; replace it with your agent, for\n")
		b.WriteString("# example [\"claude\"] or [\"codex\"].\n")
	} else {
		b.WriteString("# The program tego starts (--command).\n")
	}
	if t.demo && len(t.argv) == 3 && t.argv[0] == "/bin/sh" && strings.Contains(t.argv[2], "\n") && blockSafe(t.argv[2]) {
		// The demo script reads best as a literal block, one shell line per line; its lines are init's own, none
		// empty or indented, so the block's indentation is unambiguous. A --command line stays one quoted string, and so
		// does a script whose first --write folder has a name a block cannot carry.
		b.WriteString("command:\n  - /bin/sh\n  - -c\n  - |\n")
		for line := range strings.SplitSeq(t.argv[2], "\n") {
			fmt.Fprintf(b, "    %s\n", line)
		}
	} else {
		quoted := make([]string, len(t.argv))
		for i, a := range t.argv {
			quoted[i] = strconv.Quote(a)
		}
		fmt.Fprintf(b, "command: [%s]\n", strings.Join(quoted, ", "))
	}
	if t.reads {
		b.WriteString("\nreason:\n")
		fmt.Fprintf(b, "  # A read this contract refuses is recorded at tier landlock too, under every record level (%s).\n", agent.ReasonReadCost)
		b.WriteString("  reads: on\n")
	}
}

// blockSafe reports whether script reads back whole from a literal block: each line holds printable characters only (YAML
// ends a line at more than a newline), is not empty and starts with no space.
func blockSafe(script string) bool {
	for line := range strings.SplitSeq(script, "\n") {
		if line == "" || line[0] == ' ' || strings.ContainsFunc(line, func(r rune) bool { return !unicode.IsPrint(r) }) {
			return false
		}
	}
	return true
}

// fsSection is fs: with the folders the agent may write and the paths a person is asked about before a read.
func (t contractText) fsSection(b *strings.Builder) {
	if len(t.writes) > 0 {
		b.WriteString("\n# Where the agent may write; a folder covers everything beneath it.")
		if t.has("repo-only-writes") {
			b.WriteString(" repo-only-writes refuses every\n# write outside these entries.\n")
		} else {
			b.WriteString(" Every write outside these entries is\n# refused.\n")
		}
		b.WriteString("fs:\n  write:\n")
		writeList(b, "    ", t.writes)
	}
	if len(t.denyRead) > 0 { // with a kept login, whose folder is a write entry: fs: is open
		b.WriteString("  # Not readable, beside the presets' and Tego's own list. An entry must name what is there: when you delete one of\n")
		b.WriteString("  # these, delete its line too.\n")
		b.WriteString("  deny_read:\n")
		writeList(b, "    ", t.denyRead)
	}
	if len(t.held) > 0 {
		name := t.heldBy.Display
		if t.heldKept {
			fmt.Fprintf(b, "  # %s loads these at its next start, in another project too, so no run may make or change them. At the\n", name)
			b.WriteString("  # no-root level: " + agent.UserDenyWriteLabel + ".\n")
		} else {
			fmt.Fprintf(b, "  # %s loads these at its next start, with that run's rules and keys, so no run may change them. Tego makes\n", name)
			b.WriteString("  # the ones that are not there. At the no-root level: " + agent.UserDenyWriteLabel + ".\n")
		}
		for _, l := range t.heldBy.Needs.HeldNote {
			fmt.Fprintf(b, "  # %s\n", l)
		}
		b.WriteString("  deny_write:\n")
		writeList(b, "    ", t.held)
	}
	if len(t.askRead) > 0 {
		if len(t.writes) == 0 {
			b.WriteString("\nfs:\n")
		}
		b.WriteString("  # A person is asked before each read of these (the dashboard's Approvals, or tego ask).\n")
		b.WriteString("  ask_read:\n")
		writeList(b, "    ", t.askRead)
	}
}

// netSection is net: with the hosts the agent may reach, or a comment saying why none is listed, and own_servers for an
// agent that may change the project.
func (t contractText) netSection(b *strings.Builder) {
	servers := ""
	if t.ownServers { // the comment stands on the key's own line: an entry added later goes above that line
		servers = "  own_servers: true   # the agent may run its own servers on this computer (npm run dev, a test's web server) and connect to them\n"
	}
	switch {
	case len(t.hosts) > 0:
		b.WriteString("\n# The hosts the agent may reach.")
		if t.has("no-prod") {
			b.WriteString(" no-prod refuses every other host.")
		}
		b.WriteString("\nnet:\n" + servers + "  allow:\n")
		writeList(b, "    ", t.hosts)
	case t.has("no-prod") && t.hasModels:
		b.WriteString("\n# No direct hosts were granted. The model below is reached through the capture forwarder.\n")
		if servers != "" {
			b.WriteString("net:\n" + servers)
		}
	case t.has("no-prod"):
		b.WriteString("\n# No --allow-host was given, so no-prod refuses every host, the agent's model included. Name the ones it\n")
		b.WriteString("# needs, for example:\n# net:\n#   allow:\n#     - \"api.example.com:443\"\n")
	default:
		// Written out, though a contract with no net: section refuses the same hosts (ADR 0179): the file then says
		// where a host goes, and a run does not open with the net-default warning.
		if t.hasModels {
			b.WriteString("\n# The hosts the agent may reach directly: none. The model below is reached through the capture forwarder.\n")
		} else {
			b.WriteString("\n# The hosts the agent may reach: none, so every host is refused.\n")
		}
		b.WriteString("# Add each host it needs as \"host:port\", for example \"api.example.com:443\".\nnet:\n" + servers + "  allow: []\n")
	}
}

// passSection is env: with the variables the agent gets from the shell, and the ones Tego sets. env: is written only
// with an entry under it: a key with only comments beneath it is a YAML null.
func (t contractText) passSection(b *strings.Builder) {
	if len(t.pass) == 0 {
		return
	}
	b.WriteString("\nenv:\n  # Variables the agent gets from the shell that starts it, on top of the presets' list.\n  pass:\n")
	writeList(b, "    ", t.pass)
	if len(t.envSet) > 0 {
		b.WriteString("  # Variables tego sets for the agent, so its temporary files and caches land in folders it may write.\n")
		b.WriteString("  set:\n")
		t.writeSet(b)
	}
}

// askSection is how long an ask waits, and the tier that enforces asks.
func (t contractText) askSection(b *strings.Builder) {
	if len(t.askRead) == 0 {
		return
	}
	b.WriteString("\n# How long an ask waits for a person before it is refused.\nask:\n  timeout: 5m\n")
	b.WriteString("\n# A read held for a person is a Landlock feature: pin the tier so the asks are enforced, not refused.\ntier: landlock\n")
}

// envSection is env: for a contract with no variable passed: what no-secrets leaves out, and the variables Tego sets.
func (t contractText) envSection(b *strings.Builder) {
	if t.has("no-secrets") && len(t.envSet) == 0 {
		b.WriteString("\n# no-secrets passes only its allow-list of variables (PATH, HOME, LANG and the like). Add each name your\n")
		b.WriteString("# agent needs, its API key for example (the lists add up):\n")
		b.WriteString("# env:\n#   pass:\n#     - ANTHROPIC_API_KEY\n")
	}
	if len(t.envSet) == 0 && len(t.keep) == 0 {
		return
	}
	b.WriteString("\nenv:\n")
	if t.has("no-secrets") {
		b.WriteString("  # no-secrets passes only its allow-list of variables (PATH, HOME, LANG and the like). Add each name your\n")
		b.WriteString("  # agent needs, its API key for example (the lists add up):\n")
		b.WriteString("  # pass:\n  #   - ANTHROPIC_API_KEY\n")
	}
	if len(t.keep) > 0 {
		b.WriteString("  # The agent's sign-in. A run leaves out every variable of yours that looks like a credential, except the\n")
		b.WriteString("  # ones named here.\n")
		b.WriteString("  keep:\n")
		writeList(b, "    ", t.keep)
	}
	if len(t.envSet) == 0 {
		return
	}
	b.WriteString("  # Variables tego sets for the agent, so its temporary files and caches land in folders it may write.\n")
	b.WriteString("  set:\n")
	t.writeSet(b)
}

// writeSet writes the variables Tego sets, each with its reason above it so the value stays easy to edit. One without a
// reason has that of the variable before it.
func (t contractText) writeSet(b *strings.Builder) {
	for _, e := range t.envSet {
		if e.why != "" {
			fmt.Fprintf(b, "    # %s\n", e.why)
		}
		k, v, _ := strings.Cut(e.value, "=")
		fmt.Fprintf(b, "    %s: %s\n", k, strconv.Quote(v))
	}
}
