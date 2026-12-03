// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"fmt"
	"strconv"
	"strings"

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
	writes, hosts, envSet, pass, askRead []entry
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
	if t.demo && len(t.argv) == 3 && t.argv[0] == "/bin/sh" && strings.Contains(t.argv[2], "\n") {
		// The demo script reads best as a literal block, one shell line per line; its lines are init's own, none
		// empty or indented, so the block's indentation is unambiguous. A --command line stays one quoted string.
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
	if len(t.askRead) > 0 {
		if len(t.writes) == 0 {
			b.WriteString("\nfs:\n")
		}
		b.WriteString("  # A person is asked before each read of these (the dashboard's Approvals, or tego ask).\n")
		b.WriteString("  ask_read:\n")
		writeList(b, "    ", t.askRead)
	}
}

// netSection is net: with the hosts the agent may reach, or a comment saying why none is listed.
func (t contractText) netSection(b *strings.Builder) {
	switch {
	case len(t.hosts) > 0:
		b.WriteString("\n# The hosts the agent may reach.")
		if t.has("no-prod") {
			b.WriteString(" no-prod refuses every other host.")
		}
		b.WriteString("\nnet:\n  allow:\n")
		writeList(b, "    ", t.hosts)
	case t.has("no-prod") && t.hasModels:
		b.WriteString("\n# No direct hosts were granted. The model below is reached through the capture forwarder.\n")
	case t.has("no-prod"):
		b.WriteString("\n# No --allow-host was given, so no-prod refuses every host, the agent's model included. Name the ones it\n")
		b.WriteString("# needs, for example:\n# net:\n#   allow:\n#     - \"api.example.com:443\"\n")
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
	if len(t.envSet) == 0 {
		return
	}
	b.WriteString("\nenv:\n")
	if t.has("no-secrets") {
		b.WriteString("  # no-secrets passes only its allow-list of variables (PATH, HOME, LANG and the like). Add each name your\n")
		b.WriteString("  # agent needs, its API key for example (the lists add up):\n")
		b.WriteString("  # pass:\n  #   - ANTHROPIC_API_KEY\n")
	}
	b.WriteString("  # Variables tego sets for the agent, so its temporary files and caches land in folders it may write.\n")
	b.WriteString("  set:\n")
	t.writeSet(b)
}

// writeSet writes the variables Tego sets, each with its reason above it so the value stays easy to edit.
func (t contractText) writeSet(b *strings.Builder) {
	for _, e := range t.envSet {
		k, v, _ := strings.Cut(e.value, "=")
		fmt.Fprintf(b, "    # %s\n    %s: %s\n", e.why, k, strconv.Quote(v))
	}
}
